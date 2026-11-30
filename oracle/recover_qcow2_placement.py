"""Exercise QCOW2 placement against independent NTFS guest and container bytes."""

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
from dataclasses import dataclass

from ntfs_mft import (COMPRESSED, DECODED, LIVE_NAME, NAME, PAYLOAD, filename_value,
                      fixture, mft_record, ntfs, resident_attr)
from amanecer.core.host import free_map, host_volume
from amanecer.core.image import Image
from refs_gen import build as build_refs
from recover_qcow2 import MIB, ROOT, difference, header, normalized_outputs, stored_clusters


HOST_CLUSTER = 4096
QCOW2_CLUSTER = 1 << 16
CASES = ("anchor-vote", "continuation", "mft-split-l2", "free-split-l2", "refs-host")


@dataclass
class Workload:
    name: str
    image: Path
    header_offset: int
    guest: bytes
    container: bytes
    flags: list[str]
    fragments: list[tuple[int, int, int, str, int, int]]
    unconfirmed: list[tuple[int, int]]
    lines: tuple[str, ...]


def fragmented(root, guest, name):
    cluster = QCOW2_CLUSTER
    container = stored_clusters(len(guest), enumerate(guest[i:i + cluster] for i in range(0, len(guest), cluster)))
    first, second = MIB, 12 * MIB + MIB // 4
    cut = 3 * cluster + (24576 if name == "anchor-vote" else 16384)
    image = root / f"{name}.raw"
    with image.open("xb") as out:
        out.seek(first)
        out.write(container[:cut])
        out.seek(second)
        out.write(container[cut:])
    if name == "anchor-vote":
        fragments = [(0, cut, first, "header-fragment", 9, 0),
                     (cut, len(container) - cut, second, "anchor-vote", 21, 0)]
        unconfirmed = [(220208, cut)]
        lines = (
            "fragment 0: file [0, 0.211 MiB) at host 1.000 MiB",
            "fragment: file [0.211, 8.188) MiB at host 12.250 MiB via anchor-vote; anchors 25 match / 1 mismatch",
        )
    else:
        vote_end = 241664
        fragments = [(0, cut, first, "header-fragment", 1, 0),
                     (cut, vote_end - cut, second, "anchor-vote", 22, 0),
                     (vote_end, len(container) - vote_end, second + vote_end - cut, "continuation", 7, 0)]
        unconfirmed = [(197120, cut), (239664, vote_end)]
        lines = (
            "fragment 0: file [0, 0.203 MiB) at host 1.000 MiB",
            "fragment: file [0.203, 0.230) MiB at host 12.250 MiB via anchor-vote; anchors 27 match / 1 mismatch",
            "fragment: file [0.230, 8.188) MiB at host 12.277 MiB via continuation; anchors 7 match / 0 mismatch",
        )
    return Workload(name, image, first, guest, bytes(container), ["--no-host-fs"], fragments, unconfirmed, lines)


def sparse_qcow2(guest):
    """Write L1 and dense refcounts before L2 so Python can size the file without L2."""
    cluster = QCOW2_CLUSTER
    container = bytearray(5 * cluster)
    header(container, len(guest), 16, cluster)
    struct.pack_into(">QI", container, 48, 2 * cluster, 1)
    struct.pack_into(">Q", container, cluster, 4 * cluster)
    struct.pack_into(">Q", container, 2 * cluster, 3 * cluster)
    for offset in range(0, len(guest), cluster):
        block = guest[offset:offset + cluster]
        if any(block):
            struct.pack_into(">Q", container, 4 * cluster + offset // cluster * 8, len(container))
            container += block.ljust(cluster, b"\0")
    for index in range(len(container) // cluster):
        struct.pack_into(">H", container, 3 * cluster + 2 * index, 1)
    return container


def deleted_runlist(size, pieces):
    runlist = bytearray()
    previous_lcn = 0
    for host, length in pieces:
        assert host % HOST_CLUSTER == length % HOST_CLUSTER == 0
        lcn = host // HOST_CLUSTER
        runlist += struct.pack("<BHh", 0x22, length // HOST_CLUSTER, lcn - previous_lcn)
        previous_lcn = lcn
    runlist.append(0)
    attr = bytearray((64 + len(runlist) + 7) // 8 * 8)
    struct.pack_into("<IIBBH", attr, 0, ntfs.AT_DATA, len(attr), 1, 0, 64)
    struct.pack_into("<QQH", attr, 16, 0, size // HOST_CLUSTER - 1, 64)
    struct.pack_into("<QQQ", attr, 40, size, size, size)
    attr[64:64 + len(runlist)] = runlist
    return attr


def split_l2(root, guest, volume, name):
    media = bytearray(guest)
    container = sparse_qcow2(guest)
    cut = 4 * QCOW2_CLUSTER
    first, second = 6 * MIB, 1478656
    pieces = ((first, cut), (second, len(container) - cut))
    free = volume.free_extents()
    assert all(any(start <= host and host + size <= start + length for start, length in free) for host, size in pieces)
    filename = "deleted.qcow2"
    slot = volume.mft_offset(24)
    attrs = resident_attr(ntfs.AT_FILE_NAME, filename_value(filename, 5, len(container)), 0)
    attrs += deleted_runlist(len(container), pieces)
    record = mft_record(24, volume.boot.record_size, volume.boot.bytes_per_sector, attrs)
    media[slot:slot + len(record)] = record
    media[first:first + cut] = container[:cut]
    media[second:second + len(container) - cut] = container[cut:]
    image = root / f"{name}.raw"
    flags = ["--host-offset", "0", "--shadows", "none"]
    if name == "free-split-l2":
        # The next host cluster belongs to another file. The host free-space
        # map bounds fragment zero even when recovery disregards MFT hints.
        allocated = (first + cut) // volume.cluster
        bitmap = volume.record(6).data_attr().runs[0][1] * volume.cluster
        media[bitmap + allocated // 8] |= 1 << (allocated % 8)
        image.write_bytes(media)
        tail = 2818560
        fragments = [
            (0, cut, first, "header-fragment", 0, 0),
            (cut, tail - cut, second, "free-extent-start", 29, 0),
            (tail, len(container) - tail, second + tail - cut, "continuation-weak", 1, 0),
        ]
        lines = (
            "fragment 0: file [0, 0.250 MiB) at host 6.000 MiB",
            "block tables re-read: 39 blocks known",
            "fragment: file [0.250, 2.688) MiB at host 1.410 MiB via free-extent-start; anchors 1 match / 0 mismatch",
            "fragment: file [2.688, 2.750) MiB at host 3.848 MiB via continuation (last resort); anchors 1 match / 0 mismatch",
        )
        return Workload(name, image, first, guest, bytes(container), [*flags, "--no-mft-hint"],
                        fragments, [(719920, len(container))], lines)
    image.write_bytes(media)
    fragments = [(0, cut, first, "host-mft-record", 0, 0),
                 (cut, len(container) - cut, second, "host-mft-record", 30, 0)]
    lines = (
        "container metadata read through the host record's extents (the header's fragment is shorter)",
        "fragment 0: file [0, 1.996 MiB) at host 6.000 MiB",
        "host file-system record 'deleted.qcow2' of the deleted file survives: 2 of its 2 extents kept",
    )
    return Workload(name, image, first, guest, bytes(container), flags,
                    fragments, [(0, cut)], lines)


def refs_host(root, guest):
    media, _ = build_refs()
    path = root / "refs-host.raw"
    path.write_bytes(media)
    container = sparse_qcow2(guest)
    with Image(str(path)) as image:
        volume = host_volume(image, 0)
        assert volume is not None and volume.kind == "refs"
        first = next(start for start, size in free_map(volume) if size >= len(container))
    with path.open("r+b") as stream:
        stream.seek(first)
        stream.write(container)
    fragments = [(0, len(container), first, "header-fragment", 30, 0)]
    return Workload("refs-host", path, first, guest, bytes(container),
                    ["--host-offset", "0", "--shadows", "none"], fragments, [],
                    (f"fragment 0: file [0, 2.750 MiB) at host {first / MIB:.3f} MiB",))


def run(workload, command, destination):
    args = ["recover", str(workload.image), "-o", str(destination), "--format", "qcow2", "--image-format", "raw",
            "--only", str(workload.header_offset), "--no-headerless", "--capacity", "none", "--no-hash-inputs",
            "--extract", "--deleted", "--json", *workload.flags]
    env = dict(os.environ, AMANECER_IMPL="python", AMANECER_NATIVE="0")
    start = time.perf_counter()
    proc = subprocess.run([*command, *args], cwd=ROOT, env=env, capture_output=True, timeout=120)
    elapsed = (time.perf_counter() - start) * 1000
    envelope = json.loads(proc.stdout)
    assert proc.returncode == 0 and envelope["ok"], (envelope, proc.stderr)
    artifacts, = destination.glob("qcow2*")
    assert (artifacts / "guest.raw").read_bytes() == workload.guest
    assert (artifacts / "recovered.qcow2").read_bytes() == workload.container
    assert (artifacts / "files-0" / LIVE_NAME[1:]).read_bytes() == PAYLOAD
    assert (artifacts / "files-0" / COMPRESSED[1:]).read_bytes() == DECODED
    assert (artifacts / "deleted-0" / NAME).read_bytes() == PAYLOAD
    report = json.loads((artifacts / "report.json").read_bytes())
    assert report["sha256_guest_raw"] == hashlib.sha256(workload.guest).hexdigest()
    assert report["sha256_recovered_container"] == hashlib.sha256(workload.container).hexdigest()
    assert report["guest_ntfs_volumes"] == [0]
    fields = ("file_offset", "length", "host_offset", "source", "anchors_match", "anchors_mismatch")
    actual_fragments = [tuple(fragment[key] for key in fields) for fragment in report["fragments"]]
    assert actual_fragments == workload.fragments, (actual_fragments, workload.fragments)
    assert [(x["file_offset"], x["file_offset"] + x["length"]) for x in report["unconfirmed_file_ranges"]] == workload.unconfirmed
    result = envelope["result"]
    if workload.name == "refs-host":
        assert result["lines"][0].startswith("host: ReFS ")
    assert all(line in result["lines"] for line in workload.lines), result
    manifest = json.loads((destination / "amanecer-run.json").read_bytes())["deterministic"]
    manifest.pop("software")
    outputs = normalized_outputs(destination, manifest)
    shutil.rmtree(destination)
    return elapsed, (result, manifest, outputs)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rust", type=lambda value: Path(value).resolve(), help="compare a standalone Rust executable against Python")
    parser.add_argument("--case", choices=CASES, action="append")
    parser.add_argument("--repeats", type=int, default=0)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if args.repeats < 0 or (args.repeats and not args.rust) or (args.output and not args.repeats):
        parser.error("paired samples require --rust and positive --repeats")
    commands = {"python": [sys.executable, "-m", "amanecer"]}
    if args.rust:
        commands["rust"] = [str(args.rust)]
    rows = []
    with tempfile.TemporaryDirectory(prefix="amanecer-qcow2-placement-") as folder:
        root = Path(folder)
        source, volume, *_ = fixture(root)
        guest = source.read_bytes()
        for name in args.case or CASES:
            if name.endswith("split-l2"):
                workload = split_l2(root, guest, volume, name)
            elif name == "refs-host":
                workload = refs_host(root, guest)
            else:
                workload = fragmented(root, guest, name)
            output = root / "recovered"
            _, reference = run(workload, commands["python"], output)
            if args.rust:
                _, actual = run(workload, commands["rust"], output)
                assert actual == reference, (name, difference(reference, actual))
                print(name, "matched Python placement, reports, manifest, and extracted bytes")
            else:
                print(name, "Python confirmed the known fragmented container and guest bytes")
            if args.repeats:
                samples = {mode: [] for mode in commands}
                for index in range(args.repeats):
                    for mode in commands if index % 2 == 0 else reversed(commands):
                        elapsed, actual = run(workload, commands[mode], output)
                        assert actual == reference, (name, difference(reference, actual))
                        samples[mode].append(round(elapsed, 4))
                medians = {mode: statistics.median(values) for mode, values in samples.items()}
                print(medians)
                rows.append(dict(workload=name, median_ms=medians, samples_ms=samples,
                                 image_bytes=workload.image.stat().st_size, guest_bytes=len(workload.guest)))
            workload.image.unlink()
    if args.output:
        report = dict(platform=platform.platform(), python=platform.python_version(), repeats=args.repeats, workloads=rows)
        args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
