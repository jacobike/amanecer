"""Compare standalone headerless XFS placement, extraction and provenance."""

import argparse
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

from recover_qcow2 import MIB, ROOT, difference, normalized_outputs
from xfs_fixtures import guest_fixture


def workload(root, version, layout):
    first_group, _, files = guest_fixture(root, version)
    split = layout == "separated allocation groups"
    dense = layout == "dense front-to-back"
    second_group = b""
    if split:
        first_group = bytearray(first_group)
        struct.pack_into(">Q", first_group, 8, 2 * len(first_group) // 4096)
        struct.pack_into(">I", first_group, 88, 2)
        second_group = bytearray(len(first_group))
        second_group[:1536] = first_group[:1536]
        for header in (512, 1024):
            struct.pack_into(">I", second_group, header + 8, 1)
    grain = 64 << 10
    stored = None
    if dense:
        first_group = bytearray(first_group)
        stored = [offset for offset in range(0, len(first_group), grain)
                  if any(first_group[offset:offset + grain])]
        free = [offset // 4096 for offset in range(0, len(first_group), grain) if offset not in stored]
        tree = 3 * 4096
        struct.pack_into(">H", first_group, tree + 6, len(free))
        for index, block in enumerate(free):
            struct.pack_into(">II", first_group, tree + 56 + 8 * index, block, grain // 4096)
    image = root / "xfs-acquisition.raw"
    with image.open("wb") as stream:
        stream.seek(MIB)
        if stored is None:
            stream.write(first_group)
        else:
            for offset in stored:
                stream.write(first_group[offset:offset + grain])
        if split:
            stream.seek(12 * MIB)
            stream.write(second_group)
        stream.write(bytes((10 if dense else 2) * MIB))
    expected = bytes(first_group) + bytes(second_group) + bytes(MIB)
    output = root / "recovery"
    args = ["recover", str(image), "-o", str(output), "--image-format", "raw", "--shadows", "none",
            "--no-host-fs", "--headerless", "--capacity", "none", "--no-hash-inputs",
            "--extract", "--verbose", "--json"]

    def recover(command):
        start = time.perf_counter()
        process = subprocess.run([*command, *args], cwd=ROOT, capture_output=True, timeout=120,
                                 env=dict(os.environ, AMANECER_IMPL="python", AMANECER_NATIVE="0"))
        elapsed = (time.perf_counter() - start) * 1000
        body = json.loads(process.stdout)
        assert process.returncode == 0 and body["ok"], (body, process.stderr)
        [entry] = json.loads((output / "summary.json").read_bytes())
        assert entry["format"] == "guest" and entry["header"] == MIB
        directory = Path(entry["dir"])
        assert (directory / "guest.raw").read_bytes() == expected
        for name, content in files.items():
            assert (directory / "files-0" / name).read_bytes() == content, name
        report = json.loads((directory / "report.json").read_bytes())
        assert report["mode"] == "headerless" and report["format_details"]["guest_fs"] == "xfs"
        assert any(row["source"] == "seed-xfs-sb0" for row in report["fragments"])
        if split:
            assert any(row["source"] == "seed-xfs-ag1" and row["host_offset"] == 12 * MIB
                       for row in report["fragments"])
        if dense:
            assert report["format_details"]["dense"] and report["format_details"]["block_size_used"] == grain
        manifest = json.loads((output / "amanecer-run.json").read_bytes())["deterministic"]
        manifest.pop("software")
        outputs = normalized_outputs(output, manifest)
        shutil.rmtree(output)
        return elapsed, (body["result"], manifest, outputs)

    return image, recover


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rust", type=lambda path: Path(path).resolve(), required=True)
    parser.add_argument("--repeats", type=int, default=0)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if args.repeats < 0 or (args.output and not args.repeats):
        parser.error("sample output requires positive --repeats")
    commands = {"python": [sys.executable, "-m", "amanecer"], "rust": [str(args.rust)]}
    rows = []
    with tempfile.TemporaryDirectory(prefix="amanecer-headerless-xfs-") as folder:
        for version, layout in ((4, "contiguous"), (5, "contiguous"), (5, "separated allocation groups"),
                                (5, "dense front-to-back")):
            name = f"headerless XFS v{version} {layout}"
            root = Path(folder) / name
            root.mkdir()
            image, recover = workload(root, version, layout)
            _, reference = recover(commands["python"])
            _, actual = recover(commands["rust"])
            assert actual == reference, (name, difference(reference, actual))
            print(name, "matched guest bytes, extracted paths, reports, and manifest")
            if not args.repeats:
                continue
            samples = {mode: [] for mode in commands}
            for index in range(args.repeats):
                for mode in commands if index % 2 == 0 else reversed(commands):
                    elapsed, actual = recover(commands[mode])
                    assert actual == reference, (name, difference(reference, actual))
                    samples[mode].append(round(elapsed, 4))
            medians = {mode: statistics.median(times) for mode, times in samples.items()}
            print(medians)
            rows.append(dict(workload=name, input_bytes=image.stat().st_size, median_ms=medians, samples_ms=samples))
    if args.output:
        result = dict(platform=platform.platform(), python=platform.python_version(), repeats=args.repeats, workloads=rows)
        args.output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
