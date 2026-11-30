"""Verify fragmented QCOW2 deflate and Zstandard guest recovery against known bytes."""

import argparse
import hashlib
import json
from pathlib import Path
import platform
import statistics
import struct
import sys
import tempfile
import zlib

import zstandard

from ntfs_mft import fixture
from recover_qcow2 import MIB, difference, header
from recover_qcow2_placement import HOST_CLUSTER, QCOW2_CLUSTER, Workload, run as capture


CODECS = ("deflate", "zstd")
MODES = ("anchor-vote", "free-extent-start")
CASES = tuple(f"{codec}-{mode}" for codec in CODECS for mode in MODES)


def deflate(block):
    stream = zlib.compressobj(wbits=-12)
    return stream.compress(block) + stream.flush()


def compressed_image(guest, codec):
    cluster = QCOW2_CLUSTER
    encode = deflate if codec == "deflate" else zstandard.compress
    data = bytearray(3 * cluster)
    header(data, len(guest), 16, cluster, compression=(codec == "zstd"))
    struct.pack_into(">Q", data, cluster, 2 * cluster)
    streams = []
    for offset in range(0, len(guest), cluster):
        block = guest[offset:offset + cluster]
        if not any(block):
            continue
        coded = encode(block)
        length = (len(coded) + 511) // 512 * 512
        # 64 KiB clusters use 8 bits for the count of sectors minus one.
        assert 0 < length <= 256 * 512
        start = len(data)
        descriptor = (1 << 62) | ((length // 512 - 1) << 54) | start
        struct.pack_into(">Q", data, 2 * cluster + offset // cluster * 8, descriptor)
        streams.append((start, start + length, hashlib.sha256(block).digest()))
        data += coded.ljust(length, b"\0")
    return bytes(data), streams


def fragmented(root, guest, volume, codec, mode):
    name = f"{codec}-{mode}"
    image = root / f"{name}.raw"
    container, streams = compressed_image(guest, codec)
    cut = 3 * QCOW2_CLUSTER
    if mode == "anchor-vote":
        first, second = MIB, 12 * MIB + MIB // 4
        with image.open("xb") as out:
            out.seek(first)
            out.write(container[:cut])
            out.seek(second)
            out.write(container[cut:])
        flags = ["--no-host-fs"]
        unconfirmed = [(0, cut)]
    else:
        # The boundary runs through one compressed stream. The two surviving
        # free-space runs, established by $Bitmap, determine its two pieces.
        cut += 2 * HOST_CLUSTER
        first, second = 6 * MIB, 1478656
        free = volume.free_extents()
        assert volume.cluster == HOST_CLUSTER
        assert all(any(start == host and size <= length for start, length in free)
                   for host, size in ((first, cut + HOST_CLUSTER), (second, len(container) - cut)))
        media = bytearray(guest)
        bitmap = volume.record(6).data_attr().runs[0][1] * HOST_CLUSTER
        bit = (first + cut) // HOST_CLUSTER
        media[bitmap + bit // 8] |= 1 << (bit % 8)
        media[first:first + cut] = container[:cut]
        media[second:second + len(container) - cut] = container[cut:]
        image.write_bytes(media)
        flags = ["--host-offset", "0", "--shadows", "none", "--no-mft-hint"]
        unconfirmed = []
        assert sum(start < cut < end for start, end, _ in streams) == 1

    fully_before = sum(end <= cut for _, end, _ in streams)
    crossing = sum(start < cut < end for start, end, _ in streams)
    after = len(streams) - fully_before - crossing
    distinct_payloads = {digest for start, _, digest in streams if start >= cut}
    assert len(distinct_payloads) >= 2
    fragments = [(0, cut, first, "header-fragment", fully_before, crossing),
                 (cut, len(container) - cut, second, mode, after, 0)]
    lines = (
        f"fragment 0: file [0, {cut / MIB:.3f} MiB) at host {first / MIB:.3f} MiB",
        f"fragment: file [{cut / MIB:.3f}, {len(container) / MIB:.3f}) MiB at host {second / MIB:.3f} MiB "
        f"via {mode}; anchors {after} match / 0 mismatch",
    )
    return Workload(name, image, first, guest, container, flags, fragments, unconfirmed, lines), len(streams)


def run(workload, codec, count, command, destination):
    elapsed, result = capture(workload, command, destination)
    report_path, = (path for path in result[2] if path.startswith("qcow2") and path.endswith("/report.json"))
    report = json.loads(result[2][report_path])
    assert report["format_details"]["compression"] == codec
    assert report["format_details"]["compressed_clusters"] == count
    assert report["payload_blocks_present"] == report["payload_blocks_fully_mapped"] == count
    assert report["payload_blocks_incomplete"] == []
    return elapsed, result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rust", type=lambda value: Path(value).resolve())
    parser.add_argument("--case", choices=CASES, action="append", help="select specific placement cases")
    parser.add_argument("--repeats", type=int, default=0)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if args.repeats < 0 or (args.repeats and not args.rust) or (args.output and not args.repeats):
        parser.error("paired samples require --rust and positive --repeats")
    commands = {"python": [sys.executable, "-m", "amanecer"]}
    if args.rust:
        commands["rust"] = [str(args.rust)]
    rows = []
    with tempfile.TemporaryDirectory(prefix="amanecer-qcow2-compressed-placement-") as folder:
        root = Path(folder)
        source, volume, *_ = fixture(root)
        guest = source.read_bytes()
        for case in args.case or CASES:
            codec, mode = case.split("-", 1)
            workload, count = fragmented(root, guest, volume, codec, mode)
            out = root / "recover output"
            _, reference = run(workload, codec, count, commands["python"], out)
            if args.rust:
                _, actual = run(workload, codec, count, commands["rust"], out)
                assert actual == reference, (case, difference(reference, actual))
                print(case, "matched Python placement, guest and container bytes, reports, and manifest")
            else:
                print(case, "Python confirmed known compressed container and guest bytes")
            if args.repeats:
                samples = {mode: [] for mode in commands}
                for index in range(args.repeats):
                    for launch in commands if index % 2 == 0 else reversed(commands):
                        elapsed, actual = run(workload, codec, count, commands[launch], out)
                        assert actual == reference, (case, difference(reference, actual))
                        samples[launch].append(round(elapsed, 4))
                medians = {mode: statistics.median(values) for mode, values in samples.items()}
                print(medians)
                rows.append(dict(workload=case, median_ms=medians, samples_ms=samples,
                                 compressed_clusters=count, input_bytes=workload.image.stat().st_size,
                                 container_bytes=len(workload.container), guest_bytes=len(workload.guest)))
            workload.image.unlink()
    if args.output:
        report = dict(platform=platform.platform(), python=platform.python_version(), repeats=args.repeats, workloads=rows)
        args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
