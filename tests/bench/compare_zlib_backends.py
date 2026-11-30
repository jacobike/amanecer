#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Time byte-identical salvage through the stock C and Rust zlib encoders."""

import argparse
import json
from pathlib import Path
import platform
import statistics
import sys
import tempfile
import zlib

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "oracle"))
from salvage_png_standalone import fixtures as png  # noqa: E402
from salvage_standalone import command  # noqa: E402
from salvage_zip_standalone import fixtures as zipfiles  # noqa: E402


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--before", type=lambda value: Path(value).resolve(strict=True),
                        required=True, help="release CLI linked to stock C zlib")
    parser.add_argument("--after", type=lambda value: Path(value).resolve(strict=True),
                        required=True, help="release CLI with the Rust zlib encoder")
    parser.add_argument("--repeats", type=int, default=11)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if args.repeats < 1:
        parser.error("--repeats must be positive")

    versions = {
        "native_c_zlib": (args.before, "standalone"),
        "native_rust_zlib": (args.after, "standalone"),
        "python": (args.before, "python"),
    }
    workloads = []
    for name, fixture in [("PNG salvage", png), ("ZIP/ODF/Office salvage", zipfiles)]:
        with tempfile.TemporaryDirectory(prefix="amanecer-zlib-backend-bench-") as tmp:
            folder = Path(tmp).resolve()
            inputs, *_ = fixture(folder)
            samples = {version: [] for version in versions}
            reference = None
            for trial in range(args.repeats + 1):
                order = versions if trial % 2 == 0 else reversed(versions)
                for version in order:
                    binary, mode = versions[version]
                    elapsed, snapshot = command(folder, binary, [inputs.name], mode)
                    if reference is None:
                        reference = snapshot
                    assert snapshot == reference, (name, version)
                    if trial:
                        samples[version].append(round(elapsed, 4))
            input_bytes = sum(path.stat().st_size for path in inputs.rglob("*") if path.is_file())
            workloads.append(dict(workload=name, input_bytes=input_bytes, samples_ms=samples,
                                  median_ms={key: statistics.median(times) for key, times in samples.items()}))
    report = dict(platform=platform.platform(), python=platform.python_version(),
                  reference_zlib=zlib.ZLIB_RUNTIME_VERSION, repeats=args.repeats, workloads=workloads)
    document = json.dumps(report, indent=2) + "\n"
    if args.output:
        args.output.write_text(document, encoding="utf-8")
    print(document, end="")


if __name__ == "__main__":
    main()
