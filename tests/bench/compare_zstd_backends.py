#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Compare the QCOW2 reader with a candidate Zstandard backend."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import random
import statistics
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[2]


def generate(root, qemu):
    raw = root / "workload.raw"
    disk = root / "workload.qcow2"
    random_bytes = random.Random(741)
    chunk = b"".join(random_bytes.randbytes(800) + bytes([index % 256]) * 224
                     for index in range(1024))
    expected = hashlib.sha256()
    with raw.open("wb") as stream:
        for index in range(64):
            block = index.to_bytes(8, "little") + chunk[8:]
            stream.write(block)
            expected.update(block)
    subprocess.run([qemu, "convert", "-c", "-O", "qcow2", "-o", "compression_type=zstd",
                    str(raw), str(disk)], check=True, timeout=90)
    return disk, raw.stat().st_size, expected.hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--before", type=lambda value: Path(value).resolve(), required=True,
                        help="release read_media example from the libzstd build")
    parser.add_argument("--after", type=lambda value: Path(value).resolve(), required=True,
                        help="release read_media example built with the candidate decoder")
    parser.add_argument("--candidate", default="zstd-rs 0.1.0")
    parser.add_argument("--qemu-img", default="qemu-img")
    parser.add_argument("--repeats", type=int, default=11)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if args.repeats < 1:
        parser.error("--repeats must be positive")

    env = dict(os.environ, AMANECER_IMPL="python", AMANECER_NATIVE="0")
    qemu = subprocess.check_output([args.qemu_img, "--version"], text=True, timeout=30).splitlines()[0]
    with tempfile.TemporaryDirectory(prefix="amanecer-zstd-benchmark-") as directory:
        disk, expanded_bytes, expected = generate(Path(directory), args.qemu_img)
        commands = {
            "existing_c_zstd": [str(args.before), str(disk), "--sha256"],
            "candidate_rust_zstd": [str(args.after), str(disk), "--sha256"],
            "python": [sys.executable, str(ROOT / "oracle/qcow2_views.py"), "--digest", str(disk)],
        }
        samples = {name: [] for name in commands}
        for trial in range(args.repeats + 1):
            for name in (commands if trial % 2 == 0 else reversed(commands)):
                started = time.perf_counter()
                actual = subprocess.check_output(commands[name], cwd=ROOT, env=env, text=True,
                                                 timeout=90).strip()
                elapsed = 1000 * (time.perf_counter() - started)
                if actual != expected:
                    raise RuntimeError(f"{name} produced {actual!r}, expected {expected}")
                if trial:
                    samples[name].append(round(elapsed, 4))

        result = dict(platform=platform.platform(), python=platform.python_version(), qemu=qemu,
                      repeats=args.repeats, candidate=args.candidate, expanded_bytes=expanded_bytes,
                      evidence_bytes=disk.stat().st_size, sha256=expected,
                      median_ms={name: statistics.median(values) for name, values in samples.items()},
                      samples_ms=samples)
    report = json.dumps(result, indent=2) + "\n"
    if args.output:
        args.output.write_text(report, encoding="utf-8")
    print(report, end="")


if __name__ == "__main__":
    main()
