"""Verify recovery from discarded and wrapped media through both CLIs."""

import argparse
import csv
from dataclasses import dataclass
import hashlib
from itertools import chain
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

from ntfs_mft import (LIVE_NAME, PAYLOAD, ROOT, filename_value, fixture,
                      mft_record, nonresident_attr, resident_attr)
from amanecer.fs import ntfs
from capacity import ntfs_fixture
from diffgen import write_vhdx
import recover_headerless_capacity
from recover_qcow2 import stored_clusters
from recover_vhd import dynamic_vhd
from vmdk_views import GRAIN, write_sparse

MIB = 1 << 20
OFFSET = MIB
PERIOD = 64 * MIB
CUTOFF = 4 * MIB
FILE = "physical-tail.txt"
DATA = b"Text beyond the discard boundary.\n"


@dataclass
class Workload:
    name: str
    image: Path
    setting: str
    offset: int
    index: int
    guest: bytes
    mode: str
    format: str = "vdi"
    only: bool = True
    host_fs: bool = False
    aliases: tuple[int, ...] = ()


def evidence(root):
    volume, *_ = fixture(root)
    guest = bytearray(volume.read_bytes())
    fs = ntfs.GuestVolume(lambda offset, n: bytes(guest[offset:offset + n]), 0)
    cluster = 7 * MIB // fs.cluster
    record = fs.mft_offset(16)
    attrs = (resident_attr(ntfs.AT_FILE_NAME, filename_value(FILE, 5, len(DATA)), 0)
             + nonresident_attr(ntfs.AT_DATA, "", 0, cluster, len(DATA)))
    guest[record:record + fs.boot.record_size] = mft_record(
        16, fs.boot.record_size, fs.boot.bytes_per_sector, attrs, flags=1)
    guest[cluster * fs.cluster:cluster * fs.cluster + len(DATA)] = DATA
    header = bytearray(4096)
    struct.pack_into("<IIII", header, 0x40, 0xBEDA107F, 0x10001, 384, 1)
    struct.pack_into("<II", header, 0x154, 512, len(header))
    struct.pack_into("<QIIII", header, 0x170, len(guest), len(guest), 0, 1, 1)
    container = header + guest

    discard = root / "discard.raw"
    # The acquisition even contains a false surviving copy beyond capacity.
    with discard.open("wb") as stream:
        stream.seek(OFFSET)
        stream.write(container)
        stream.truncate(32 * MIB)
    trimmed = CUTOFF - OFFSET - len(header)
    wanted_discard = bytes(guest[:trimmed]) + bytes(len(guest) - trimmed)
    yield Workload("explicit discard", discard, "discard:4M", OFFSET, 0, wanted_discard, "discard")

    wrap = root / "wrap.raw"
    region = bytearray(PERIOD)
    region[OFFSET:OFFSET + len(container)] = container
    for index in range(16, 64):
        # Independent nonconstant sample windows allow auto detection.
        region[index * MIB:(index + 1) * MIB] = ((bytes((index,)) + bytes(range(256))) * 4096)[:MIB]
    with wrap.open("wb") as stream:
        stream.write(region)
        stream.write(region)
    yield Workload("explicit wrap alias", wrap, "wrap:0x4000000", PERIOD + OFFSET, 1, guest, "wrap")
    yield Workload("detected wrap", wrap, "auto", OFFSET, 0, guest, "wrap")

    auto_discard = ntfs_fixture(root, wrap, "auto-discard")
    start = 27 * MIB
    cut = 32 * MIB - start
    stored = container[:cut - 2] + b"XY"
    with auto_discard.open("r+b") as stream:
        stream.seek(start)
        stream.write(stored)
    expected = stored[len(header):] + bytes(len(container) - cut)
    yield Workload("detected discard on NTFS host", auto_discard, "auto", start, 1, expected,
                   "discard", host_fs=True)

    seam = root / "seam.raw"
    cut = 2 * MIB
    offset = PERIOD - cut
    with seam.open("wb") as stream:
        stream.write(container[cut:])
        stream.seek(offset)
        stream.write(container[:cut])
        stream.truncate(2 * PERIOD)
    yield Workload("container crosses physical seam", seam, "wrap:64M", offset, 0, guest, "wrap")

    header_seam = root / "header-seam.raw"
    prefix = 64
    period = PERIOD + prefix
    offset = period - prefix
    with header_seam.open("wb") as stream:
        stream.write(container[prefix:])
        stream.seek(offset)
        stream.write(container[:prefix])
        stream.truncate(2 * period)
    yield Workload("VDI signature starts after physical seam", header_seam, f"wrap:{period}",
                   offset, 0, guest, "wrap")

    vhdx = root / "guest.vhdx"
    write_vhdx(vhdx, len(guest), MIB,
               {block // MIB: (guest[block:block + MIB], None) for block in range(0, len(guest), MIB)})
    vmdk = root / "guest.vmdk"
    grains = [bytes(guest[block:block + GRAIN]) for block in range(0, len(guest), GRAIN)]
    write_sparse(vmdk, [grain if any(grain) else None for grain in grains], "45671234")
    qcluster = 64 << 10
    qcow2 = stored_clusters(len(guest), enumerate(bytes(guest[i:i + qcluster])
                                                 for i in range(0, len(guest), qcluster)))
    media_by_kind = {"vhd": dynamic_vhd(guest), "vhdx": vhdx.read_bytes(),
                     "vmdk": vmdk.read_bytes(), "qcow2": qcow2}
    for kind, media in media_by_kind.items():
        copied = root / f"wrapped-{kind}.raw"
        period = 16 * MIB
        assert OFFSET + len(media) < period
        with copied.open("wb") as stream:
            for step in (0, period):
                stream.seek(step + OFFSET)
                stream.write(media)
            stream.truncate(2 * period)
        yield Workload(f"wrapped {kind.upper()}", copied, "wrap:16M", OFFSET, 0, guest, "wrap",
                       format=kind, only=kind != "vhdx")



    mft = fs.mft_offset(0)
    raw_discard = root / "headerless-discard.raw"
    with raw_discard.open("wb") as stream:
        stream.seek(OFFSET)
        stream.write(guest)
        stream.truncate(16 * MIB)
    kept = CUTOFF - OFFSET
    expected = bytes(guest[:kept]) + bytes(len(guest) + MIB - kept)
    yield Workload("headerless NTFS on discard", raw_discard, "discard:4M", OFFSET + mft,
                   0, expected, "discard", format="guest", only=False)

    raw_wrap = root / "headerless-wrap.raw"
    period = 16 * MIB
    start = 14 * MIB
    cut = period - start
    with raw_wrap.open("wb") as stream:
        stream.write(guest[cut:])
        stream.seek(start)
        stream.write(guest[:cut])
        stream.truncate(2 * period)
    yield Workload("headerless NTFS crosses wrapping seam", raw_wrap, "wrap:16M", start + mft,
                   0, guest + bytes(MIB), "wrap", format="guest", only=False,
                   aliases=(start + mft + period,))


def capture(root, launcher, workload):
    output = root / "result"
    args = [*launcher, "recover", str(workload.image), "-o", str(output), "--image-format", "raw",
            "--capacity", workload.setting, "--shadows", "none", "--extract", "--json",
            "--headerless" if workload.format == "guest" else "--no-headerless"]
    if not workload.host_fs:
        args.append("--no-host-fs")
    if workload.only:
        args += ["--only", str(workload.offset)]
    start = time.perf_counter()
    p = subprocess.run(args, cwd=ROOT, capture_output=True, timeout=90,
                       env=dict(os.environ, AMANECER_IMPL="python"))
    elapsed = (time.perf_counter() - start) * 1000
    assert p.returncode == 0, (workload.name, p.stdout, p.stderr)
    body = json.loads(p.stdout)
    assert body["ok"] and body["result"]["lines"][0].startswith(f"counterfeit capacity ({workload.mode})")
    summary = json.loads((output / "summary.json").read_bytes())
    offsets = (workload.offset, *workload.aliases)
    assert [item["header"] for item in summary] == list(offsets), (workload.name, summary)
    reports = {}
    for index, offset in enumerate(offsets, workload.index):
        directory = output / f"{workload.format}{index:02}_{offset:x}"
        assert (directory / "guest.raw").read_bytes() == workload.guest, (workload.name, launcher, body["result"])
        report_path = directory / "report.json"
        report = json.loads(report_path.read_bytes())
        expected_header = offset - PERIOD if workload.name == "explicit wrap alias" else offset
        assert report["header_host_offset"] == expected_header, report
        if workload.format == "guest":
            note = "medium wraps every" if workload.mode == "wrap" else "medium stores only"
            assert any(line.startswith(note) for line in report["notes"]), report["notes"]
        reports[report_path.relative_to(output).as_posix()] = report
        with (directory / "files-0.csv").open(encoding="utf-8", newline="") as stream:
            rows = {row["path"]: row for row in csv.DictReader(stream)}
        row = rows[f"/{FILE}"]
        if workload.mode == "wrap":
            assert (directory / "files-0" / FILE).read_bytes() == DATA
            assert not row["status"].startswith("intact"), row
        else:
            assert row["stored"] == "0.0" and row["status"] == "lost", row
            assert not (directory / "files-0" / FILE).exists()
        assert (directory / "files-0" / LIVE_NAME[1:]).read_bytes() == PAYLOAD
    manifest = json.loads((output / "amanecer-run.json").read_bytes())["deterministic"]
    manifest.pop("software")
    hashed_input = hashlib.sha256()
    with workload.image.open("rb") as stream:
        for data in iter(lambda: stream.read(MIB), b""):
            hashed_input.update(data)
    assert manifest["inputs"][0]["sha256"] == hashed_input.hexdigest()
    hashes = {}
    for record in manifest["outputs"]:
        path = output / record["path"]
        raw = path.read_bytes()
        assert hashlib.sha256(raw).hexdigest() == record["sha256"]
        if record["path"] in reports:
            report = reports[record["path"]]
            report.pop("amanecer_version")
            normalized = json.dumps(report, ensure_ascii=True, indent=2).encode()
            record.update(size=len(normalized), sha256=hashlib.sha256(normalized).hexdigest())
        hashes[record["path"]] = record["sha256"]
    shutil.rmtree(output)
    return elapsed, (body["result"], summary, manifest, hashes)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rust", required=True, type=lambda path: Path(path).resolve())
    parser.add_argument("--repeats", type=int, default=0)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if args.repeats < 0 or (args.output and not args.repeats):
        parser.error("sample output requires positive --repeats")
    commands = {"python": [sys.executable, "-m", "amanecer"], "rust": [str(args.rust)]}
    results = []
    with tempfile.TemporaryDirectory(prefix="amanecer-recover-capacity-") as folder:
        root = Path(folder)
        cases = chain(
            ((capture, workload) for workload in evidence(root)),
            ((recover_headerless_capacity.capture, workload)
             for workload in recover_headerless_capacity.media(root)),
        )
        for recover, workload in cases:
            expected = None
            samples = {name: [] for name in commands}
            for trial in range(max(args.repeats, 1)):
                for engine in commands if trial % 2 == 0 else reversed(commands):
                    elapsed, actual = recover(root, commands[engine], workload)
                    samples[engine].append(round(elapsed, 4))
                    if expected is None:
                        expected = actual
                    assert actual == expected, (workload.name, engine, actual[0], expected[0],
                                                [key for key in actual[2] if actual[2][key] != expected[2][key]])
            print(f"{workload.name} matched recovered bytes, verdicts and manifests")
            results.append(dict(workload=workload.name, input_bytes=workload.image.stat().st_size,
                                samples_ms=samples, median_ms={k: statistics.median(v) for k,v in samples.items()}))
        recover_headerless_capacity.check_shifted_alignment(root)
    if args.output:
        args.output.write_text(json.dumps(dict(platform=platform.platform(), python=platform.python_version(),
                                               repeats=args.repeats, workloads=results), indent=2) + "\n")


if __name__ == "__main__":
    main()
