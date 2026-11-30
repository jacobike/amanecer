"""Compare native and reference VSS reads and shadow commands on known-answer fixtures."""

import argparse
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

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "tests/forensic")]

from amanecer.core.image import Image
from amanecer.fs import vss
from vsswriter import write_vss

MIB = 1 << 20
BLOCK = vss.BLOCK
BASE = MIB
SIZE = 16 * MIB
MERGED_VOLUME = "shadow-100000-01.raw"
MERGED_DISK = "shadow-100000-01-disk.raw"


def fixture():
    rng = random.Random(42)
    oldest = bytearray(rng.randbytes(8 * MIB) + bytes(8 * MIB))
    oldest[3:11] = b"NTFS    "
    struct.pack_into("<HB", oldest, 11, 512, 8)
    struct.pack_into("<Q", oldest, 40, SIZE // 512)
    oldest[64], oldest[68] = 246, 1
    oldest[510:512] = b"\x55\xaa"
    newest = bytearray(oldest)
    current = bytearray(newest)
    newest[4 * BLOCK:5 * BLOCK] = b"A" * BLOCK
    current[3 * BLOCK:4 * BLOCK] = b"B" * BLOCK
    current[4 * BLOCK:5 * BLOCK] = b"C" * BLOCK
    in_use = set(range(SIZE // BLOCK))
    write_vss(current, [bytes(oldest), bytes(newest)], [in_use, in_use - {7}],
              [(8 * MIB, MIB)], [(9 * MIB, 6 * MIB)],
              [133000000000000123, 133000000600000000], exclude={0})
    catalog, = struct.unpack_from("<Q", current, vss.HEADER_OFFSET + 48)
    old_entry = catalog + 256
    new_entry = catalog + 512
    old_list, = struct.unpack_from("<Q", current, old_entry + 8)
    new_list, = struct.unpack_from("<Q", current, new_entry + 8)
    store_header, = struct.unpack_from("<Q", current, old_entry + 32)
    name = "HÔTE 🗂".encode("utf-16-le")
    struct.pack_into("<H", current, store_header + 128 + 64, len(name))
    current[store_header + 128 + 66:store_header + 128 + 66 + len(name)] = name

    def append(block_list, original, relative, physical, flags, mask=0):
        for pos in range(block_list + 128, block_list + BLOCK, 32):
            if not any(current[pos:pos + 32]):
                struct.pack_into("<QQQII", current, pos, original, relative, physical, flags, mask)
                return
        raise AssertionError("fixture descriptor block full")

    # An older forwarder goes to an original offset preserved by the newer store.
    append(old_list, 2 * BLOCK, 3 * BLOCK, 0, vss.F_FORWARDER)
    # Unused and duplicate rows must not override the first regular descriptor.
    append(old_list, 6 * BLOCK, 0, 15 * MIB, vss.F_NOT_USED)
    append(old_list, 4 * BLOCK, 0, 15 * MIB, 0)
    # Newest copy drops unused guest block 7, then applies overlapping sector overlays.
    current[15 * MIB:15 * MIB + BLOCK] = b"D" * BLOCK
    current[15 * MIB + BLOCK:15 * MIB + 2 * BLOCK] = b"E" * BLOCK
    append(new_list, 7 * BLOCK, 0, 15 * MIB, vss.F_OVERLAY, 0x80000001)
    append(new_list, 7 * BLOCK, 0, 15 * MIB + BLOCK, vss.F_OVERLAY, 1)

    old_truth, new_truth = bytearray(current), bytearray(current)
    old_truth[BLOCK:8 * MIB] = oldest[BLOCK:8 * MIB]
    new_truth[BLOCK:8 * MIB] = newest[BLOCK:8 * MIB]
    old_truth[2 * BLOCK:3 * BLOCK] = newest[3 * BLOCK:4 * BLOCK]
    new_truth[7 * BLOCK:8 * BLOCK] = b"E" * 512 + bytes(BLOCK - 1024) + b"D" * 512
    prefix = bytearray(BASE)
    prefix[450] = 7
    struct.pack_into("<II", prefix, 454, BASE // 512, SIZE // 512)
    prefix[510:512] = b"\x55\xaa"
    suffix = b"partition-tail" * 100
    disk = bytes(prefix + current) + suffix
    return disk, (bytes(old_truth), bytes(new_truth)), bytes(prefix) + new_truth + suffix, (catalog, old_entry, new_entry)


def state(volume):
    return volume.base, volume.volume_size, volume.version, volume.catalog_offset, volume.max_size, \
        volume.volume_id, volume.storage_volume_id, volume.notes, [s.summary() for s in volume.stores]


def compare_reads(path, expected, whole_disk):
    with Image(str(path)) as image:
        os.environ.update(AMANECER_IMPL="rust", AMANECER_NATIVE="1")
        reference = vss.VSSVolume(image.read, BASE, SIZE)
        native = vss.open_volume(image.read, BASE, SIZE)
        assert isinstance(native, vss._NativeVolume)
        assert state(reference) == state(native)
        for index, truth in enumerate(expected):
            ref, snap = reference.snapshot(index), native.snapshot(index)
            for start, length in ((0, SIZE), (-11, BLOCK + 13), (3 * BLOCK - 7, BLOCK + 41),
                                  (7 * BLOCK + 500, BLOCK + 97), (SIZE - 4, 10), (SIZE + 1, 4)):
                end = start + length
                valid = truth[max(start, 0):max(end, 0)]
                want = bytes(min(length, max(-start, 0))) + valid
                assert snap.read(start, length) == ref.read(start, length) == want.ljust(length, b"\0")
            assert snap._reference is None
        shadow = vss.ShadowImage(image, native, 1)
        assert shadow.read(BASE - 5, 17) == whole_disk[BASE - 5:BASE + 12]
        assert shadow.read(BASE + SIZE - 3, 20) == whole_disk[BASE + SIZE - 3:BASE + SIZE + 17]


def compare_damaged(raw, offsets):
    catalog, old_entry, new_entry = offsets
    damaged = bytearray(raw)
    # Damaged chains still return usable metadata with the reference warnings.
    struct.pack_into("<Q", damaged, BASE + catalog + 40, 15 * MIB)
    struct.pack_into("<Q", damaged, BASE + old_entry + 32, 15 * MIB)
    struct.pack_into("<Q", damaged, BASE + old_entry + 8, 15 * MIB)
    struct.pack_into("<Q", damaged, BASE + new_entry + 48, 15 * MIB)
    read = lambda start, size: bytes(damaged[start:start + size]).ljust(size, b"\0")
    reference = vss.VSSVolume(read, BASE, SIZE)
    native = vss.open_volume(read, BASE, SIZE)
    assert isinstance(native, vss._NativeVolume)
    assert state(reference) == state(native)
    assert reference.notes == ["catalog block at 0xf00000 is not a catalog block"]
    assert reference.stores[0].notes == ["store header block missing", "store block list breaks at 0xf00000"]
    assert reference.stores[1].notes == ["store bitmap breaks at 0xf00000"]

    struct.pack_into("<Q", damaged, BASE + catalog + 40, catalog)
    reference = vss.VSSVolume(read, BASE, SIZE)
    native = vss.open_volume(read, BASE, SIZE)
    assert not reference.notes and state(reference) == state(native)


def run(root, path, args, mode, binary, expected_code=0):
    env = dict(os.environ, AMANECER_IMPL=mode, AMANECER_NATIVE="1")
    launcher = [str(binary)] if binary and mode == "rust" else [sys.executable, "-m", "amanecer"]
    command = [*launcher, "shadows", args[0], str(path), *args[1:], "--json"]
    start = time.perf_counter()
    completed = subprocess.run(command, cwd=ROOT, env=env, capture_output=True, timeout=120)
    ms = (time.perf_counter() - start) * 1000
    envelope = json.loads(completed.stdout)
    assert completed.returncode == envelope["exit_code"] == expected_code, (envelope, completed.stderr)
    assert envelope["ok"] == (expected_code == 0)
    meta = (envelope["result"], envelope["error"], completed.stderr)
    output = root / "shadow"
    manifest = None
    if envelope["manifest"] is not None:
        manifest_path = Path(envelope["manifest"]["path"])
        manifest = json.loads(manifest_path.read_bytes())["deterministic"]
        manifest.pop("software")
        # Preserve the compact envelope shape, including when extra output hashes
        # are present only in the detailed manifest.
        compact = [{k: o[k] for k in ("path", "size", "sha256")} for o in manifest["outputs"]]
        assert envelope["manifest"]["outputs"] == compact
        manifest_path.unlink()
        manifest_path.with_suffix(".txt").unlink(missing_ok=True)
    stored = {}
    if output.exists():
        for file in output.iterdir():
            digest = hashlib.sha256()
            with file.open("rb") as opened:
                for chunk in iter(lambda: opened.read(MIB), b""):
                    digest.update(chunk)
            stored[file.name] = digest.hexdigest()
        shutil.rmtree(output)
    return ms, (meta, manifest, stored)


def compare_standalone_edges(root, path, binary):
    env = dict(os.environ, AMANECER_IMPL="python", AMANECER_NATIVE="0")
    args = ["shadows", "list", str(path), "--no-hash-inputs"]
    reference = subprocess.run([sys.executable, "-m", "amanecer", *args], cwd=ROOT, env=env,
                               check=True, capture_output=True, timeout=120)
    native = subprocess.run([str(binary), *args], cwd=ROOT, env=env,
                            check=True, capture_output=True, timeout=120)
    assert reference.stdout.splitlines() == native.stdout.splitlines()
    no_vss = root / "no-vss.raw"
    no_vss.write_bytes(bytes(BLOCK))
    for args in (["list", "--no-hash-inputs"], ["list", "--log", str(root / "list.json")],
                 ["extract", "--output", str(root / "shadow"), "--no-hash-inputs"]):
        assert run(root, no_vss, args, "python", binary, expected_code=3)[1] == \
            run(root, no_vss, args, "rust", binary, expected_code=3)[1]
    existing = root / "existing.json"
    existing.write_text("evidence")
    for args in (["list", "--log", str(existing)], ["list", "--log", str(path)],
                 ["extract", "--output", str(path)],
                 ["extract", "--output", str(root / "shadow"), "--strict"],
                 ["extract", "--output", str(root / "shadow"), "--strict", "--log", str(root / "strict.json")]):
        assert run(root, path, args, "python", binary, expected_code=2)[1] == \
            run(root, path, args, "rust", binary, expected_code=2)[1], args
    assert existing.read_text() == "evidence"
    print("standalone text output, no-header failures and output refusals matched")


def compare_recover(root, binary=None, repeats=0):
    from ntfs_mft import file_outputs, filename_value, fixture as ntfs_fixture, mft_record, nonresident_attr, resident_attr
    from amanecer.fs import ntfs

    path, ntfs_volume, _, _, record_size, sector_size = ntfs_fixture(root)
    live = bytearray(path.read_bytes().ljust(SIZE, b"\0"))
    struct.pack_into("<Q", live, 40, SIZE // 512)
    host_offset = 7 * MIB
    vdi = bytearray(1024)
    struct.pack_into("<IIII", vdi, 0x40, 0xBEDA107F, 0x10001, 384, 1)
    struct.pack_into("<II", vdi, 0x154, 512, 1024)
    struct.pack_into("<QIIII", vdi, 0x170, 1536, 512, 0, 3, 2)
    struct.pack_into("<III", vdi, 512, 1, 0xffffffff, 0)
    vdi += b"U" * 512 + b"V" * 512
    mft_slot = 24
    mft = ntfs_volume.mft_offset(mft_slot)
    attrs = (resident_attr(ntfs.AT_FILE_NAME, filename_value("old.vdi", 5, len(vdi)), 0)
             + nonresident_attr(ntfs.AT_DATA, "", 0, host_offset // ntfs_volume.cluster, len(vdi)))
    live[mft:mft + record_size] = mft_record(mft_slot, record_size, sector_size, attrs, flags=1)
    live[host_offset:host_offset + len(vdi)] = vdi
    current = bytearray(live)
    current[mft:mft + record_size] = mft_record(mft_slot, record_size, sector_size, attrs)
    current[host_offset:host_offset + len(vdi)] = bytes(len(vdi))
    no_shadows = bytes(current)
    write_vss(current, [bytes(live)], [set(range(SIZE // BLOCK))], [(8 * MIB, MIB)],
              [(9 * MIB, 6 * MIB)], [133000000000000000], exclude={0})
    path = root / "recover-shadow.raw"
    path.write_bytes(current)
    output = root / "recovered"
    expected = b"V" * 512 + bytes(512) + b"U" * 512
    def recover(engine, *, flags=(), code=0, store=0, current=False):
        env = dict(os.environ, AMANECER_IMPL=engine if engine != "standalone" else "rust", AMANECER_NATIVE="1")
        launcher = [str(binary)] if engine == "standalone" else [sys.executable, "-m", "amanecer"]
        command = [*launcher, "recover", str(path), "--output", str(output), "--format", "vdi",
                   "--only", hex(host_offset), "--capacity", "none", "--no-headerless", "--no-hash-inputs",
                   "--json", *flags]
        start = time.perf_counter()
        proc = subprocess.run(command, cwd=ROOT, env=env, capture_output=True, timeout=120)
        elapsed = (time.perf_counter() - start) * 1000
        envelope = json.loads(proc.stdout)
        assert proc.returncode == envelope["exit_code"] == code and envelope["ok"] == (code == 0), (envelope, proc.stderr)
        manifest = json.loads(Path(envelope["manifest"]["path"]).read_bytes())["deterministic"]
        manifest.pop("software")
        outputs = {file.replace(os.sep, "/"): digest for file, digest in file_outputs(output).items()}
        if code == 0:
            folders = [f"shadow00_vdi00_{host_offset:x}"]
            if current:
                folders.insert(0, f"vdi00_{host_offset:x}")
                assert any("an older host file-system record" in line for line in envelope["result"]["lines"])
            for name in folders:
                folder = output / name
                assert (folder / "guest.raw").read_bytes() == expected
                assert (folder / "recovered.vdi").read_bytes() == vdi
                report_path = folder / "report.json"
                report_raw = report_path.read_bytes()
                report = json.loads(report_raw)
                if name.startswith("shadow"):
                    assert report["shadow_copy"]["index"] == store
                else:
                    assert "shadow_copy" not in report
                relative = report_path.relative_to(output).as_posix()
                item = next(row for row in manifest["outputs"] if row["path"] == relative)
                assert item["sha256"] == hashlib.sha256(report_raw).hexdigest() and item["size"] == len(report_raw)
                report.pop("amanecer_version")
                normalized = json.dumps(report, ensure_ascii=True, indent=2).encode()
                if report_raw.count(b"\r\n"):
                    normalized = normalized.replace(b"\n", b"\r\n")
                item.update(sha256=hashlib.sha256(normalized).hexdigest(), size=len(normalized))
                outputs[relative] = item["sha256"]
        shutil.rmtree(output)
        return elapsed, (envelope["result"], envelope["error"], proc.stderr, manifest, outputs)

    _, reference = recover("python")
    assert recover("rust")[1] == reference
    native = "standalone" if binary else "rust"
    if binary:
        shadow = recover(native)[1]
        assert shadow == reference, next((a, b) for a, b in zip(shadow, reference) if a != b)
    for flags, code in ((["--shadows", "none"], 3), (["--no-mft-hint"], 0)):
        assert recover("python", flags=flags, code=code)[1] == recover(native, flags=flags, code=code)[1]
    print("recover from shadow matched bytes, reports, manifests and shadow flags")
    results = None
    if binary and repeats:
        samples = {"python": [], "rust": []}
        for trial in range(repeats):
            order = ("python", "rust") if trial % 2 == 0 else ("rust", "python")
            for engine in order:
                elapsed, outcome = recover("standalone" if engine == "rust" else engine)
                assert outcome == reference
                samples[engine].append(round(elapsed, 4))
        medians = {engine: statistics.median(points) for engine, points in samples.items()}
        print(medians, "ms")
        results = dict(workload="recover --shadows auto", output_bytes=len(expected) + len(vdi),
                       median_ms=medians, samples_ms=samples)
    in_use = set(range(SIZE // BLOCK))
    overwritten_record = bytearray(live)
    overwritten_record[mft:mft + record_size] = bytes(record_size)
    write_vss(overwritten_record, [bytes(live)], [in_use], [(8 * MIB, MIB)], [(9 * MIB, 6 * MIB)],
              [133000000000000000], exclude={0})
    path = root / "recover-shadow-hint.raw"
    path.write_bytes(overwritten_record)
    assert recover("python", current=True)[1] == recover(native, current=True)[1]
    kept = bytearray(live)
    write_vss(kept, [bytes(live)], [in_use], [(8 * MIB, MIB)], [(9 * MIB, 6 * MIB)],
              [133000000000000000], exclude={0})
    path = root / "recover-shadow-live.raw"
    path.write_bytes(kept)
    assert recover("python", code=3)[1] == recover(native, code=3)[1]
    print("historical MFT hints matched and a VDI still live today was skipped")
    # A second snapshot is the first usable NTFS view. Reports retain the VSS
    # catalog index while directory names use the ordinal among usable snapshots.
    broken_boot = bytearray(live)
    broken_boot[3:11] = b"corrupt!"
    partition = bytearray(no_shadows)
    write_vss(partition, [bytes(broken_boot), bytes(live)], [in_use, in_use], [(8 * MIB, MIB)],
              [(9 * MIB, 6 * MIB)], [132999999990000000, 133000000000000000])
    prefix = bytearray(BASE)
    prefix[450] = 7
    struct.pack_into("<II", prefix, 454, BASE // 512, SIZE // 512)
    prefix[510:512] = b"\x55\xaa"
    path = root / "partition-shadow-recovery.raw"
    path.write_bytes(prefix + partition)
    host_offset += BASE
    assert recover("python", store=1)[1] == recover(native, store=1)[1]
    print("partitioned recovery preserved the store index after skipping an invalid older NTFS boot")
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repeats", type=int, default=0)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--rust", type=Path, help="standalone Rust binary for command parity and timing")
    args = parser.parse_args()
    if args.repeats < 0 or (args.output and not args.repeats):
        parser.error("--output requires positive --repeats")

    raw, expected, disk, offsets = fixture()
    with tempfile.TemporaryDirectory(prefix="amanecer-vss-") as work:
        root = Path(work)
        path = root / "shadow-host.raw"
        path.write_bytes(raw)
        compare_reads(path, expected, disk)
        compare_damaged(raw, offsets)

        output = str(root / "shadow")
        extract = ["extract", "--output", output, "--index", "1", "--volume-offset", hex(BASE), "--no-hash-inputs"]
        cases = [
            ("shadows list", ["list", "--no-hash-inputs"], {}),
            ("shadows extract", extract, {MERGED_VOLUME: expected[1]}),
            ("shadows extract --whole-disk", [*extract, "--whole-disk"], {MERGED_DISK: disk}),
        ]
        binary = args.rust.resolve() if args.rust else None
        if binary:
            compare_standalone_edges(root, path, binary)
            cases += [
                ("shadows list --log", ["list", "--log", str(root / "list.json"), "--no-hash-inputs"], {}),
                ("shadows extract --extra-hashes", [*extract, "--extra-hashes", "--no-run-summary"],
                 {MERGED_VOLUME: expected[1]}),
            ]
        rows = []
        for label, flags, known in cases:
            _, python = run(root, path, flags, "python", binary)
            _, rust = run(root, path, flags, "rust", binary)
            assert rust == python, label
            for name, data in known.items():
                assert rust[2][name] == hashlib.sha256(data).hexdigest()
            print(label, "matched metadata, known bytes and deterministic records")
            if args.repeats and label in ("shadows list", "shadows extract", "shadows extract --whole-disk"):
                samples = {"python": [], "rust": []}
                for trial in range(args.repeats):
                    order = ("python", "rust") if trial % 2 == 0 else ("rust", "python")
                    for engine in order:
                        ms, result = run(root, path, flags, engine, binary)
                        assert result == python, (label, engine)
                        samples[engine].append(round(ms, 4))
                medians = {engine: statistics.median(series) for engine, series in samples.items()}
                print(medians, "ms")
                rows.append(dict(workload=label, output_bytes=sum(map(len, known.values())), median_ms=medians,
                                 samples_ms=samples))
        recovery = compare_recover(root, binary, args.repeats)
        if recovery:
            rows.append(recovery)
        if args.output:
            result = dict(platform=platform.platform(), python=platform.python_version(), repeats=args.repeats,
                          rust_path="standalone" if binary else "Python CLI with Rust VSS engine",
                          image_bytes=len(raw), workloads=rows)
            args.output.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
