"""Compare standalone VMDK recovery artifacts and manifests with Python."""

import argparse
import csv
import hashlib
import json
import os
from pathlib import Path
import platform
import random
import shutil
import statistics
import struct
import subprocess
import sys
import tempfile
import time
import zlib

from ntfs_mft import (LIVE_NAME, ROOT, file_outputs, filename_value, fixture as ntfs_fixture,
                      mft_record, nonresident_attr, resident_attr)
from recover_vdi_chain import same
from recover_vhd import candidate_host, candidates_agree
from vmdk_views import GRAIN, write_sparse
from amanecer.fs import ntfs

HOST_OFFSET = 1 << 20


def write_stream(path, grains, footer, cid="45671234", parent=None, grain_size=GRAIN):
    head = bytearray(grain_size)
    flags = 1 | (1 << 16) | (1 << 17) | (4 if 0 in grains else 0)
    directory = 0xFFFFFFFFFFFFFFFF if footer else 2
    struct.pack_into("<4sIIQQQQIQQQ", head, 0, b"KDMV", 3, flags, len(grains) * (grain_size // 512),
                     grain_size // 512, 1, 1, 128, 0, directory, grain_size // 512)
    head[73:77] = b"\n \r\n"
    struct.pack_into("<H", head, 77, 1)
    desc = (f'# Disk DescriptorFile\nCID={cid}\nparentCID={parent[0] if parent else "ffffffff"}\n'
            'createType="streamOptimized"\n')
    if parent:
        desc += f'parentFileNameHint="{parent[1]}"\n'
    encoded_desc = desc.encode()
    head[512:512 + len(encoded_desc)] = encoded_desc
    payload = bytearray()
    if not footer:
        struct.pack_into("<I", head, 1024, 3)
    for i, grain in enumerate(grains):
        if grain is None:
            continue
        if grain == 0:
            assert not footer
            struct.pack_into("<I", head, 1536 + i * 4, 1)
            continue
        if not footer:
            struct.pack_into("<I", head, 1536 + i * 4, (len(head) + len(payload)) // 512)
        data = zlib.compress(grain)
        chunk = struct.pack("<QI", i * (grain_size // 512), len(data)) + data
        payload += chunk.ljust((len(chunk) + 511) // 512 * 512, b"\0")
    if footer:
        repeat = bytearray(head[:512])
        struct.pack_into("<Q", repeat, 56, 2)
        payload += struct.pack("<QII", 1, 0, 3).ljust(512, b"\0") + repeat
    path.write_bytes(head + payload + bytes(512))


def workloads(root, qemu):
    ntfs, *_ = ntfs_fixture(root)
    guest = ntfs.read_bytes()
    sparse = root / "monolithic.vmdk"
    chunks = [guest[i:i + GRAIN] for i in range(0, len(guest), GRAIN)]
    write_sparse(sparse, [chunk if any(chunk) else None for chunk in chunks], "45671234")
    yield "monolithic sparse with NTFS", sparse, guest, ["--extract", "--deleted"], None
    yield "fragmented sparse with NTFS", sparse, guest, ["--extract", "--deleted"], GRAIN + 24576

    random_grain = random.Random(2025).randbytes(GRAIN)
    data = [b"A" * GRAIN, None, random_grain, b"D" * GRAIN]
    expected = b"".join(item if item is not None else bytes(GRAIN) for item in data)
    for footer in (False, True):
        stream = root / f"stream-{footer}.vmdk"
        write_stream(stream, data, footer)
        yield "stream with footer" if footer else "stream with header tables", stream, expected, [], None
        yield ("fragmented stream with footer" if footer else "fragmented stream with header tables",
               stream, expected, [], GRAIN + 32768)
        if not footer:
            yield "stream with a grain at the fragment boundary", stream, expected, [], GRAIN

    if qemu:
        stream = root / "qemu-stream.vmdk"
        subprocess.run([qemu, "convert", "-f", "raw", "-O", "vmdk", "-o", "subformat=streamOptimized",
                        ntfs, stream], check=True, capture_output=True, timeout=60)
        yield "QEMU stream with NTFS", stream, guest, ["--extract", "--deleted", "--carve"], None


def partial_workloads(root):
    grain = [(b"A" * GRAIN), random.Random(2029).randbytes(GRAIN), b"D" * GRAIN]
    for footer in (False, True):
        stream = root / f"damaged-{footer}.vmdk"
        write_stream(stream, grain, footer)
        original = stream.read_bytes()
        prefix = original[:-512]
        image = root / "host-damaged.raw"
        image.write_bytes(bytes(HOST_OFFSET) + prefix + (b"\xff" * 512))
        yield (
            f"overwritten end marker ({'footer' if footer else 'header tables'})",
            image, prefix, b"".join(grain), {"payload_blocks_fully_mapped": 3},
        )

    stream = root / "gap.vmdk"
    write_stream(stream, grain, False)
    original = stream.read_bytes()
    second, third = (value * 512 for value in struct.unpack_from("<II", original, 1536 + 4))
    image = root / "host-gap.raw"
    image.write_bytes(bytes(HOST_OFFSET) + original[:second] + (b"\xff" * (third - second)) + original[third:])
    recovered = original[:second] + bytes(third - second) + original[third:]
    yield (
        "overwritten grain followed by a verified table location",
        image, recovered, grain[0] + bytes(GRAIN) + grain[2],
        {
            "payload_blocks_present": 3,
            "payload_blocks_fully_mapped": 2,
            "payload_blocks_incomplete": [1],
            "unconfirmed_file_ranges": [{"file_offset": second, "length": third - second}],
        },
    )


def tableless_workloads(root):
    grains = [b"A" * GRAIN, random.Random(2030).randbytes(GRAIN), b"D" * GRAIN]
    stream = root / "tableless.vmdk"
    write_stream(stream, grains, False)
    original = stream.read_bytes()
    second, third = (value * 512 for value in struct.unpack_from("<II", original, 1536 + 4))
    # Destroy both the primary grain directory/table and the terminal marker.
    # The VMDK header and its descriptor are still readable.
    prefix = original[:1024] + bytes(1024) + original[2048:-512]
    tail = b"\xff" * 512
    image = root / "host-tableless.raw"
    image.write_bytes(bytes(HOST_OFFSET) + prefix + tail)
    yield ("erased grain tables and overwritten end marker", image, prefix, b"".join(grains),
           {"payload_blocks_present": 3, "payload_blocks_fully_mapped": 3})

    cut = GRAIN + 32768
    with image.open("wb") as host:
        host.seek(HOST_OFFSET)
        host.write(prefix[:cut])
        host.seek(4 << 20)
        host.write(prefix[cut:] + tail)
    yield ("split grain with erased tables and overwritten end marker", image, prefix, b"".join(grains),
           {"payload_blocks_present": 3, "payload_blocks_fully_mapped": 3})

    damaged = prefix[:second + 12] + b"\xff" * (third - second - 12) + prefix[third:]
    image.write_bytes(bytes(HOST_OFFSET) + damaged + tail)
    recovered = prefix[:second] + bytes(third - second) + prefix[third:]
    yield ("overwritten grain payload without tables or end marker", image, recovered,
           grains[0] + bytes(GRAIN) + grains[2], {
               "payload_blocks_present": 2,
               "payload_blocks_fully_mapped": 2,
               "unconfirmed_file_ranges": [{"file_offset": second, "length": third - second}],
           })


def tableless_ntfs(root):
    path, volume, *_ = ntfs_fixture(root)
    guest = bytearray(path.read_bytes())
    grain_start = 2 << 20
    entry = volume.mft_offset(16)  # an existing live file record
    rec_size = volume.boot.record_size
    victim = "unavailable.bin"
    attrs = (resident_attr(ntfs.AT_FILE_NAME, filename_value(victim, 5, volume.cluster), 0)
             + nonresident_attr(ntfs.AT_DATA, "", 0, grain_start // volume.cluster, volume.cluster))
    guest[entry:entry + rec_size] = mft_record(16, rec_size, volume.boot.bytes_per_sector, attrs, flags=1)
    guest[grain_start:grain_start + GRAIN] = random.Random(2031).randbytes(GRAIN)
    chunks = [bytes(guest[i:i + GRAIN]) for i in range(0, len(guest), GRAIN)]
    stream = root / "tableless-ntfs.vmdk"
    write_stream(stream, [chunk if any(chunk) else None for chunk in chunks], False)
    original = stream.read_bytes()
    damaged, = struct.unpack_from("<I", original, 1536 + (grain_start // GRAIN) * 4)
    damaged *= 512
    size, = struct.unpack_from("<I", original, damaged + 8)
    after = damaged + ((12 + size + 511) // 512) * 512
    assert after < len(original) - 512
    prefix = original[:1024] + bytes(1024) + original[2048:-512]
    image = root / "host-tableless-ntfs.raw"
    image.write_bytes(bytes(HOST_OFFSET) + prefix[:damaged + 12] + b"\xff" * (after - damaged - 12)
                      + prefix[after:] + b"\xff" * 512)
    recovered = prefix[:damaged] + bytes(after - damaged) + prefix[after:]
    guest[grain_start:grain_start + GRAIN] = bytes(GRAIN)
    checks = {
        "guest_file_verdicts": {f"/{victim}": "lost", LIVE_NAME: "intact (resident)"},
        "unconfirmed_file_ranges": [{"file_offset": damaged, "length": after - damaged}],
    }
    return "tableless damaged NTFS guest file verdicts", image, recovered, bytes(guest), ["--extract"], checks


def stream_prefix(container):
    """The end marker may be followed by padding in an intact VMDK file."""
    flags, = struct.unpack_from("<I", container, 8)
    directory, overhead = struct.unpack_from("<QQ", container, 56)
    if not flags & (1 << 16) and directory != 0xffffffffffffffff:
        return container
    offset = overhead * 512
    while offset + 512 <= len(container):
        sectors, size, kind = struct.unpack_from("<QII", container, offset)
        if size:
            offset += (size + 12 + 511) // 512 * 512
        elif kind:
            offset += (1 + sectors) * 512
        else:
            return container[:offset + 512]
    raise ValueError("test fixture has no stream end marker")


def capture(root, command, image, container, expected, extra, checks=None):
    destination = root / "output"
    env = dict(os.environ, AMANECER_IMPL="python", AMANECER_NATIVE="1")
    flags = ["--no-host-fs", "--no-headerless", "--capacity", "none", "--only", str(HOST_OFFSET), *extra]
    args = ["recover", str(image), "-o", str(destination), "--format", "vmdk", "--json", *flags]
    start = time.perf_counter()
    process = subprocess.run([*command, *args], cwd=ROOT, env=env, capture_output=True, timeout=60)
    elapsed = (time.perf_counter() - start) * 1000
    assert process.returncode == 0, (process.stdout, process.stderr)
    envelope = json.loads(process.stdout)
    assert envelope["ok"]
    disk = destination / "vmdk00_100000"
    assert (disk / "guest.raw").read_bytes() == expected
    assert (disk / "recovered.vmdk").read_bytes() == container
    expected_verdicts = (checks or {}).get("guest_file_verdicts", {})
    if expected_verdicts:
        with (disk / "files-0.csv").open(newline="", encoding="utf-8") as file:
            verdicts = {record["path"]: record["status"] for record in csv.DictReader(file)}
        for path, status in expected_verdicts.items():
            assert verdicts[path] == status, (path, verdicts[path], status)
    manifest = json.loads((destination / "amanecer-run.json").read_bytes())["deterministic"]
    manifest.pop("software")
    hashes = file_outputs(destination)
    for record in manifest["outputs"]:
        if Path(record["path"]).name != "report.json":
            continue
        payload = (destination / record["path"]).read_bytes()
        assert record["size"] == len(payload)
        assert record["sha256"] == hashlib.sha256(payload).hexdigest()
        report = json.loads(payload)
        for key, value in (checks or {}).items():
            if key != "guest_file_verdicts":
                assert report[key] == value, (key, report[key], value)
        assert report["sha256_guest_raw"] == hashlib.sha256(expected).hexdigest()
        assert report["sha256_recovered_container"] == hashlib.sha256(container).hexdigest()
        assert report.pop("amanecer_version") == envelope["amanecer_version"]
        canonical = json.dumps(report, ensure_ascii=True, indent=2)
        encoded = canonical.encode()
        record.update(sha256=hashlib.sha256(encoded).hexdigest(), size=len(encoded))
        hashes[record["path"]] = record["sha256"]
    shutil.rmtree(destination)
    return elapsed, (envelope["result"], manifest, hashes)


def check_truncated(root, command):
    stream = root / "truncated-stream.vmdk"
    write_stream(stream, [b"A" * GRAIN, b"B" * GRAIN, b"D" * GRAIN], False)
    original = stream.read_bytes()
    # A complete first grain, followed by an incomplete declared grain.
    prefix = original[:GRAIN + 512]
    image = root / "truncated-host.raw"
    image.write_bytes(bytes(HOST_OFFSET) + prefix + original[len(prefix):len(prefix) + 16])
    checks = {
        "payload_blocks_present": 3,
        "payload_blocks_fully_mapped": 1,
        "payload_blocks_incomplete": [1, 2],
        "notes": [
            f"stream ends without an end-of-stream marker at file offset {len(prefix):#x}: no continuation found",
            "grain directory lists 3 grains; 1 placed",
        ],
    }
    capture(root, command, image, prefix, b"A" * GRAIN + bytes(2 * GRAIN), [], checks)
    # EOF on a grain boundary keeps the survivor and records the absent EOS.
    image.write_bytes(bytes(HOST_OFFSET) + prefix)
    capture(root, command, image, prefix, b"A" * GRAIN + bytes(2 * GRAIN), [], checks)


def check_foreign_stream(root, command):
    original = root / "fragment-source.vmdk"
    grains = [bytes([65 + i]) * GRAIN for i in range(12)]
    write_stream(original, grains, True)
    data = original.read_bytes()
    boundary = GRAIN + 4096
    prefix = data[:boundary]
    image = root / "uncertain-continuation.raw"
    with image.open("wb") as host:
        host.seek(HOST_OFFSET)
        host.write(prefix)
        host.write(b"\xff" * 512)
        host.seek(4 << 20)
        # A valid marker and payload at the same LBA can be from a different
        # stream. The rest of this acquisition supplies no corroboration.
        host.write(data[boundary:boundary + 512])
    capture(root, command, image, prefix, b"".join(grains[:8]) + bytes(4 * GRAIN), [],
            {"payload_blocks_fully_mapped": 8, "payload_blocks_incomplete": []})


def check_corrupt_table(root, command):
    stream = root / "corrupt-table.vmdk"
    grain = b"A" * GRAIN
    write_stream(stream, [grain], False)
    original = stream.read_bytes()
    prefix = original[:1536] + b"\xff" * 512 + original[2048:-512]
    image = root / "host-corrupt-table.raw"
    image.write_bytes(bytes(HOST_OFFSET) + prefix + b"\xff" * 512)
    capture(root, command, image, prefix, grain, [], {
        "payload_blocks_present": 1,
        "payload_blocks_fully_mapped": 1,
        "warnings": ["grain directory is inconsistent; using surviving grain markers"],
    })


def check_unsupported(root, command):
    stream = root / "without-verified-grains.vmdk"
    write_stream(stream, [b"A" * GRAIN], False)
    stream.write_bytes(stream.read_bytes()[:GRAIN] + b"\xff" * 512)
    destination = root / "unsupported-output"
    proc = subprocess.run([*command, "recover", str(stream), "-o", str(destination), "--format", "vmdk",
                           "--image-format", "raw", "--no-host-fs", "--capacity", "none", "--no-headerless", "--json"],
                          cwd=ROOT, capture_output=True, timeout=60)
    reply = json.loads(proc.stdout)
    # The candidate is reported and passed over, so that it cannot end a recovery of others.
    assert proc.returncode == 0 and reply["ok"], (reply, proc.stderr)
    (report,) = destination.glob("*/report.json")
    assert json.loads(report.read_bytes())["notes"] == [
        "stream-optimized VMDK has no verified surviving grains; nothing assembled"], report.read_text()
    assert sorted(p.name for p in report.parent.iterdir()) == ["report.json"]


def check_candidates(root, commands):
    """One candidate's damaged metadata does not end the recovery of the others, and both CLIs
    make the same of it."""
    launchers = list(commands.values())
    grains = [bytes([65 + index]) * GRAIN for index in range(6)]
    path = root / "candidate.vmdk"
    write_stream(path, grains, True)
    good = path.read_bytes()
    bad = bytearray(good)
    struct.pack_into("<Q", bad, 64, 0)
    notes = candidates_agree(root, launchers, "stream without a metadata area",
                             candidate_host(root, "no-overhead.raw", good, bytes(bad)))
    assert len(notes) == 3, notes
    bad = bytearray(good)
    bad[-512:] = b"\xff" * 512
    notes = candidates_agree(root, launchers, "stream with a damaged end marker",
                             candidate_host(root, "no-end.raw", good, bytes(bad)))
    # The header repeated in the cut stream's footer is a candidate of its own.
    assert len(notes) == 3 and any(
        found and found[0].startswith("stream ends without an end-of-stream marker")
        for found in notes.values()), notes
    write_stream(path, grains, False)
    tabled = path.read_bytes()
    bad = bytearray(tabled)
    struct.pack_into("<Q", bad, 56, 1 << 62)
    notes = candidates_agree(root, launchers, "stream whose grain directory lies past every offset",
                             candidate_host(root, "far-directory.raw", tabled, bytes(bad)))
    assert len(notes) == 2, notes
    descriptor = ('# Disk DescriptorFile\nversion=1\nCID=fffffffe\nparentCID=ffffffff\n'
                  'createType="monolithicFlat"\nRW 99999999999 FLAT "big-flat.vmdk" 0\n').encode()
    notes = candidates_agree(root, launchers, "descriptor of more blocks than a map holds",
                             candidate_host(root, "big-descriptor.raw", good, descriptor.ljust(4096, b"\0")))
    assert ["cannot interpret container metadata; nothing assembled"] in notes.values(), notes
    assert len(notes) == 2, notes
    print("VMDK candidates with damaged metadata are reported or recovered; the others are recovered")


def all_workloads(root, qemu):
    for name, path, expected, extra, cut in workloads(root, qemu):
        original = path.read_bytes()
        container = stream_prefix(original)
        image = root / "host.raw"
        with image.open("wb") as stream:
            stream.seek(HOST_OFFSET)
            if cut is None:
                stream.write(original)
            else:
                stream.write(original[:cut])
                if cut == GRAIN:
                    stream.write(b"\xff" * 512)
                stream.seek(4 << 20)
                stream.write(original[cut:])
        yield name, image, container, expected, extra, None
    for name, image, container, expected, checks in partial_workloads(root):
        yield name, image, container, expected, [], checks
    for name, image, container, expected, checks in tableless_workloads(root):
        yield name, image, container, expected, [], checks
    yield tableless_ntfs(root)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rust", required=True, type=lambda path: Path(path).resolve())
    parser.add_argument("--qemu-img")
    parser.add_argument("--repeats", type=int, default=0)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if args.repeats < 0 or (args.output and not args.repeats):
        parser.error("sample output requires positive --repeats")
    reports = []
    with tempfile.TemporaryDirectory(prefix="amanecer-vmdk-recovery-") as folder:
        root = Path(folder)
        commands = {"python": [sys.executable, "-m", "amanecer"], "rust": [str(args.rust)]}
        for name, image, container, expected, extra, checks in all_workloads(root, args.qemu_img):
            _, reference = capture(root, commands["python"], image, container, expected, extra, checks)
            _, actual = capture(root, commands["rust"], image, container, expected, extra, checks)
            same(reference, actual, name)
            print(f"VMDK {name}: recovered bytes, reports, and manifest match")
            if args.repeats:
                samples = {mode: [] for mode in commands}
                for i in range(args.repeats):
                    for mode in commands if i % 2 == 0 else reversed(commands):
                        elapsed, actual = capture(root, commands[mode], image, container, expected, extra, checks)
                        same(reference, actual, name)
                        samples[mode].append(round(elapsed, 4))
                medians = {mode: statistics.median(values) for mode, values in samples.items()}
                print(medians)
                reports.append(dict(workload=name, input_bytes=image.stat().st_size, guest_bytes=len(expected),
                                    median_ms=medians, samples_ms=samples))
        check_truncated(root, commands["rust"])
        print("VMDK truncated streams preserve verified bytes and report each missing declared grain")
        check_foreign_stream(root, commands["rust"])
        check_corrupt_table(root, commands["rust"])
        check_unsupported(root, commands["rust"])
        check_candidates(root, commands)
    if args.output:
        report = dict(platform=platform.platform(), python=platform.python_version(),
                      repeats=args.repeats, workloads=reports)
        args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
