"""Compare the native container artifact writer with Python Result.write."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import statistics
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from amanecer.containers.common.assemble import Result
from amanecer.containers.common.layout import Layout
from amanecer.core.image import Image
from amanecer.core.mapping import Extent, FileMap

BLOCK = 8 << 20
HEADER = 4096


def make_host(path):
    with path.open("xb") as host:
        host.seek(HEADER)
        host.write(b"first fragment".ljust(HEADER, b"\0"))
        host.write(bytes(range(256)) * (BLOCK // 256))
        host.seek(16 << 20)
        host.write(b"R" * (BLOCK - HEADER))


def reference(host, output):
    output.mkdir()
    fragments = [
        Extent(0, HEADER + BLOCK, HEADER, "header-fragment"),
        Extent(2 * HEADER + BLOCK, BLOCK - HEADER, 16 << 20, "anchor-vote"),
    ]
    layout = Layout("vdi", 3 * BLOCK, BLOCK, {0: HEADER + BLOCK, 2: HEADER},
                    HEADER + 2 * BLOCK, "Tést\x7f", details=dict(
                        image_type=1, block_size=BLOCK, uuid_create="",
                        uuid_linkage=None, blocks_allocated=2, log_replay=True,
                    ))
    # Add a synthetic overlay to exercise replayed media and the overlay visible to the guest.
    layout.overlay = [(HEADER - 1, b"late"), (layout.file_size, b"tail")]
    with Image(str(host), "raw") as image:
        result = Result(HEADER, layout, FileMap(image, fragments), layout.file_size,
                        guest_volumes=[0], notes=["split fixture 🗂"], unconfirmed=[(16, 100)])
        result.fragments = [dict(file_offset=extent.file_offset, length=extent.length,
                                 host_offset=extent.host_offset, source=extent.source,
                                 anchors_match=matches, anchors_mismatch=mismatches)
                            for extent, (matches, mismatches) in zip(fragments, [(8, 0), (3, 1)])]
        report = result.write(str(output), dict(source_image=str(host), amanecer_version="fixture"))
        assert report["payload_blocks_present"] == 2
        assert report["payload_blocks_fully_mapped"] == 1
        assert report["payload_blocks_incomplete"] == [0]


def snapshots(folder):
    result = {}
    for path in folder.iterdir():
        with path.open("rb") as stream:
            result[path.name] = (path.stat().st_size, hashlib.file_digest(stream, "sha256").hexdigest())
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    actions = parser.add_mutually_exclusive_group(required=True)
    actions.add_argument("--rust", type=lambda value: Path(value).resolve(),
                        help="path to the Rust recovery_artifacts example")
    actions.add_argument("--reference", type=Path, nargs=2, help=argparse.SUPPRESS)
    parser.add_argument("--repeats", type=int, default=0)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if args.reference:
        reference(*args.reference)
        return
    if args.repeats < 0 or (args.output and not args.repeats):
        parser.error("--output requires a positive --repeats")
    with tempfile.TemporaryDirectory(prefix="amanecer-recovery-artifacts-") as directory:
        root = Path(directory)
        host = root / "söurce.raw"
        make_host(host)
        expected, actual = root / "python", root / "rust"
        reference(host, expected)
        subprocess.run([args.rust, host, actual], check=True, timeout=60)
        got = snapshots(actual)
        assert got == snapshots(expected), (got, snapshots(expected))
        report = json.loads((actual / "report.json").read_bytes())
        assert got["recovered.vdi"] == (HEADER + 2 * BLOCK, report["sha256_recovered_container"])
        assert got["guest.raw"] == (3 * BLOCK, report["sha256_guest_raw"])
        assert got["recovered-replayed.vdi"] == (HEADER + 2 * BLOCK + 4,
                                                report["sha256_recovered_container_replayed"])
        repeated = subprocess.run([args.rust, host, actual], capture_output=True, timeout=60)
        assert repeated.returncode != 0 and got == snapshots(actual)
        with (actual / "guest.raw").open("rb") as raw:
            raw.seek(BLOCK)
            assert raw.read(BLOCK) == bytes(BLOCK)
        if args.repeats:
            commands = {"python": [sys.executable, Path(__file__).resolve(), "--reference"],
                        "rust": [args.rust]}
            env = dict(os.environ, AMANECER_IMPL="python")
            samples = {engine: [] for engine in commands}
            destination = root / "benchmark"
            for i in range(args.repeats + 1):
                for engine in commands if i % 2 == 0 else reversed(commands):
                    start = time.perf_counter()
                    subprocess.run([*commands[engine], host, destination], env=env, check=True, timeout=60)
                    elapsed = round((time.perf_counter() - start) * 1000, 4)
                    if i:
                        samples[engine].append(elapsed)
                    assert snapshots(destination) == got
                    shutil.rmtree(destination)
            median = {engine: statistics.median(values) for engine, values in samples.items()}
            print("Recovery artifact writer medians in ms", median)
            if args.output:
                report = dict(platform=platform.platform(), python=platform.python_version(), repeats=args.repeats,
                              input_bytes=host.stat().st_size,
                              output_bytes=sum(size for size, _ in got.values()),
                              median_ms=median, samples_ms=samples)
                args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print("Fragmented sparse media, guest, replayed overlay and report matched Python byte for byte")


if __name__ == "__main__":
    main()
