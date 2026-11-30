"""Check native headerless NTFS recovery against known bytes and Python."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import statistics
import struct
import subprocess
import sys
import tempfile
import time

from ntfs_mft import COMPRESSED, DECODED, LIVE_NAME, PAYLOAD, ROOT, file_outputs, fixture, ntfs

MIB = 1 << 20


def fixtures(root):
    volume_path, *_ = fixture(root)
    guest = volume_path.read_bytes()
    contiguous = root / "contiguous.raw"
    contiguous.write_bytes(bytes(MIB) + guest + bytes(2 * MIB))
    split = root / "split.raw"
    cut = 32 << 10
    with split.open("wb") as stream:
        stream.seek(MIB)
        stream.write(guest[:cut])
        stream.seek(4 * MIB)
        stream.write(guest[cut:])
        stream.write(bytes(MIB))
    blank = root / "blank.raw"
    blank.write_bytes(bytes(MIB))
    combined = root / "combined.raw"
    allocated = bytearray(guest)
    volume = ntfs.GuestVolume(lambda offset, length: bytes(allocated[offset:offset + length]).ljust(length, b'\0'))
    bitmap = volume.record(6).data_attr()
    bitmap_offset = bitmap.runs[0][1] * volume.cluster
    for file in volume.files():
        for _, length, offset in file.extents:
            if offset is not None:
                for cluster in range(offset // volume.cluster, (offset + length - 1) // volume.cluster + 1):
                    allocated[bitmap_offset + cluster // 8] |= 1 << (cluster % 8)
    vdi = bytearray(4096)
    struct.pack_into("<IIII", vdi, 0x40, 0xBEDA107F, 0x10001, 384, 1)
    struct.pack_into("<II", vdi, 0x154, 512, len(vdi))
    struct.pack_into("<QIIII", vdi, 0x170, 4096, 4096, 0, 1, 1)
    with combined.open("wb") as stream:
        stream.seek(MIB)
        stream.write(allocated)
        stream.seek(16 * MIB)
        stream.write(vdi + b"V" * 4096)
    packed = root / "packed.raw"
    block = 64 << 10
    clusters_per_block = block // volume.cluster
    clusters = volume.boot.total_sectors // volume.boot.sectors_per_cluster
    backup = (volume.boot.volume_size - 512) // block
    allocated_bitmap = volume._bitmap()
    with packed.open("wb") as stream:
        stream.seek(MIB)
        for index in range(9 * MIB // block):
            first = index * clusters_per_block
            last = first + clusters_per_block
            if index not in (0, backup) and last <= clusters and not any(
                    allocated_bitmap[at // 8] & (1 << (at % 8)) for at in range(first, last)):
                continue
            stream.write(allocated[index * block:(index + 1) * block].ljust(block, b'\0'))
        stream.write(bytes(3 * MIB))
    allocated_host = root / "ntfs-host.raw"
    host_boot = bytearray(guest[:512])
    struct.pack_into("<Q", host_boot, 40, (32 * MIB - 512) // 512)
    with allocated_host.open("wb") as stream:
        stream.write(host_boot)
        stream.write(guest[512:])
        stream.seek(16 * MIB)
        stream.write(guest)
        stream.truncate(32 * MIB)
    # Headerless reserves enough disk space for the backup sector and one MiB of slack.
    expected = guest + bytes(MIB)
    yield "contiguous NTFS guest fallback", contiguous, [], expected
    yield "fragmented NTFS guest forced", split, ["--headerless"], expected
    yield "VDI plus independently recovered NTFS guest", combined, ["--headerless"], allocated + bytes(MIB)
    yield "dense NTFS guest without unallocated blocks", packed, [], allocated + bytes(MIB)
    yield "NTFS guest in NTFS host free space", allocated_host, [], expected
    yield "no guest in image", blank, [], None


def capture(root, launcher, source, flags, expected):
    destination = root / "out"
    args = ["recover", str(source), "--output", str(destination), "--image-format", "raw",
            "--shadows", "none", "--capacity", "none",
            "--no-hash-inputs", "--extract", "--verbose", "--json", *flags]
    if source.stem != "ntfs-host":
        args.append("--no-host-fs")
    start = time.perf_counter()
    command = subprocess.run([*launcher, *args], cwd=ROOT, capture_output=True, timeout=120,
                             env=dict(os.environ, AMANECER_IMPL="python", AMANECER_NATIVE="1"))
    elapsed = (time.perf_counter() - start) * 1000
    assert command.returncode == (3 if expected is None else 0), (command.stdout, command.stderr)
    body = json.loads(command.stdout)
    summary = (destination / "summary.json").read_bytes()
    reports = {}
    if expected is not None:
        entries = json.loads(summary)
        [guest] = [item for item in entries if item["format"] == "guest"]
        start = (16 if source.stem == "ntfs-host" else 1) * MIB
        assert guest["format"] == "guest" and guest["header"] == start + 16384
        directory = Path(guest["dir"])
        assert (directory / "guest.raw").read_bytes() == expected
        assert (directory / "files-0" / LIVE_NAME[1:]).read_bytes() == PAYLOAD
        assert (directory / "files-0" / COMPRESSED[1:]).read_bytes() == DECODED
        report = (directory / "report.json").read_bytes()
        assert json.loads(report)["mode"] == "headerless"
        if source.stem == "split":
            assert any(row["source"] == "anchor-vote" and row["host_offset"] == 4 * MIB
                       for row in json.loads(report)["fragments"])
        if source.stem == "combined":
            assert [item["format"] for item in entries] == ["vdi", "guest"]
            assert (Path(entries[0]["dir"]) / "guest.raw").read_bytes() == b"V" * 4096
            assert any(line.startswith("front-to-back layout") for line in body["result"]["lines"])
        if source.stem == "packed":
            details = json.loads(report)["format_details"]
            assert details["dense"] and details["block_size_used"] == 64 << 10
    else:
        assert json.loads(summary) == []
        assert body["error"]["message"] == "no container or guest volume found"
    manifest = json.loads((destination / "amanecer-run.json").read_bytes())["deterministic"]
    manifest.pop("software")
    hashes = file_outputs(destination)
    marker = b'"amanecer_version": ' + json.dumps(body["amanecer_version"]).encode()
    for record in manifest["outputs"]:
        if Path(record["path"]).name != "report.json":
            continue
        report = (destination / record["path"]).read_bytes()
        assert record["size"] == len(report) and record["sha256"] == hashlib.sha256(report).hexdigest()
        assert report.count(marker) == 1
        report = report.replace(marker, b'"amanecer_version": "version"')
        reports[record["path"]] = report
        hashes[record["path"]] = hashlib.sha256(report).hexdigest()
        record.update(sha256=hashes[record["path"]], size=len(report))
    shutil.rmtree(destination)
    return elapsed, {"stdout": body["result"], "manifest": manifest, "hashes": hashes, "reports": reports, "summary": summary}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rust", type=Path, required=True)
    parser.add_argument("--repeats", type=int, default=0)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if args.repeats < 0 or (args.output and not args.repeats):
        parser.error("sample output requires positive --repeats")
    launchers = {"python": [sys.executable, "-m", "amanecer"], "rust": [str(args.rust.resolve())]}
    benchmark = []
    with tempfile.TemporaryDirectory(prefix="amanecer-headerless-") as folder:
        root = Path(folder)
        for label, source, flags, guest in fixtures(root):
            snapshots = {engine: capture(root, launcher, source, flags, guest)[1]
                         for engine, launcher in launchers.items()}
            for key in snapshots["python"]:
                assert snapshots["python"][key] == snapshots["rust"][key], (label, key, snapshots["python"][key], snapshots["rust"][key])
            print(label, "matched recovered files, stdout, reports, and manifest")
            if not args.repeats or guest is None:
                continue
            samples = {engine: [] for engine in launchers}
            for trial in range(args.repeats):
                for engine in launchers if trial % 2 == 0 else reversed(launchers):
                    ms, snapshot = capture(root, launchers[engine], source, flags, guest)
                    assert snapshot == snapshots[engine]
                    samples[engine].append(round(ms, 5))
            medians = {engine: statistics.median(values) for engine, values in samples.items()}
            print(label, "medians in ms", medians)
            benchmark.append(dict(workload=label, evidence_bytes=source.stat().st_size,
                                  recovered_bytes=len(guest), median_ms=medians, samples_ms=samples))
    if args.output:
        data = dict(platform=platform.platform(), python=platform.python_version(), repeats=args.repeats,
                    workloads=benchmark)
        args.output.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
