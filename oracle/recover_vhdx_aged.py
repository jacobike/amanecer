"""Benchmark exact recovery of the generated aged real-1 VHDX host."""

import argparse
import csv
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
OPTIONS = [
    "--format", "vhdx", "--only", "800804864", "--capacity", "none", "--shadows", "none",
    "--no-headerless", "--no-hash-inputs", "--no-guest", "--extract", "--json",
]


def digest(data):
    return hashlib.sha256(data).hexdigest()


def capture(launcher, image, destination, truth):
    args = [*launcher, "recover", str(image), "-o", str(destination), *OPTIONS]
    env = dict(os.environ, AMANECER_IMPL="python", AMANECER_NATIVE="1")
    start = time.perf_counter()
    process = subprocess.run(args, env=env, cwd=ROOT, capture_output=True, timeout=300)
    elapsed = time.perf_counter() - start
    assert process.returncode == 0, (process.stdout, process.stderr)
    body = json.loads(process.stdout)
    assert body["ok"], body
    [summary] = json.loads((destination / "summary.json").read_bytes())
    recovery = destination / Path(summary["dir"]).name
    report = json.loads((recovery / "report.json").read_bytes())
    [volume] = report["guest_ntfs_volumes"]
    assert volume == 1048576, report
    csv_path = recovery / f"files-{volume:x}.csv"
    extraction_path = recovery / f"files-{volume:x}-extracted.json"
    verdicts = csv_path.read_bytes()
    extraction = extraction_path.read_bytes()
    with csv_path.open(encoding="utf-8", newline="") as stream:
        rows = list(csv.DictReader(stream))
    counts = {"known": 0, "extracted": 0, "exact": 0, "false_intact": 0}
    extracted = {}
    for row in rows:
        known = truth.get(row["path"].lstrip("/"))
        counts["known"] += int(known is not None)
        actual = None
        if row["extracted_as"]:
            counts["extracted"] += 1
            actual = digest((recovery / row["extracted_as"]).read_bytes())
            assert actual == row["sha256"], row
            extracted[row["path"]] = actual
        if known is not None and actual == known:
            counts["exact"] += 1
        elif known is not None and row["status"].startswith("intact"):
            counts["false_intact"] += 1
    assert counts == {"known": 168, "extracted": 152, "exact": 144, "false_intact": 0}, counts
    assert len(report["fragments"]) == 26, report["fragments"]
    assert report["sha256_recovered_container"] == (
        "c053cc6eb5f761e45ee69f815f662e999d2a69f342aed9161497a99551c98ef9"
    )
    version = report.pop("amanecer_version")
    snapshot = (report, counts, verdicts, extraction, extracted)
    shutil.rmtree(destination)
    return round(elapsed, 4), version, snapshot


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", required=True, type=lambda path: Path(path).resolve())
    parser.add_argument("--truth", required=True, type=Path)
    parser.add_argument("--rust", required=True, type=lambda path: Path(path).resolve())
    parser.add_argument("--repeats", type=int, default=3)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    if args.repeats <= 0:
        parser.error("repeats must be positive")
    truth = json.loads(args.truth.read_bytes())
    launchers = {"python": [sys.executable, "-m", "amanecer"], "rust": [str(args.rust)]}
    order = []
    samples = {name: [] for name in launchers}
    versions = {}
    reference = None
    with tempfile.TemporaryDirectory(prefix="amanecer-aged-vhdx-bench-") as folder:
        destination = Path(folder) / "result"
        for iteration in range(args.repeats):
            pair = ("python", "rust") if iteration % 2 == 0 else ("rust", "python")
            order.append(list(pair))
            for name in pair:
                seconds, version, snapshot = capture(launchers[name], args.image, destination, truth["files"])
                if reference is None:
                    reference = snapshot
                assert snapshot == reference, (iteration, name, "recovery output changed")
                samples[name].append(seconds)
                versions[name] = version
                print(f"Pair {iteration + 1}, {name}: {seconds:.4f} s, output parity", flush=True)
    report, counts, verdicts, extraction, _ = reference
    medians = {name: statistics.median(values) for name, values in samples.items()}
    result = {
        "workload": "generated real-1 aged NTFS host without its VHDX MFT runlist",
        "platform": platform.platform(),
        "python_version": platform.python_version(),
        "versions": versions,
        "input_file": args.image.name,
        "image_bytes": args.image.stat().st_size,
        "generation_parameters": truth["params"],
        "recovery_options": OPTIONS,
        "python_environment": {"AMANECER_IMPL": "python", "AMANECER_NATIVE": "1"},
        "reproduction": (
            "python oracle/recover_vhdx_aged.py --image REAL_1/host-nomft.raw "
            "--truth REAL_1/truth.json --rust rust/target/release/amanecer "
            "--repeats 3 --output research/data/bench-rust-recover-vhdx-aged.json"
        ),
        "repeats": args.repeats,
        "sample_order": order,
        "wall_seconds": samples,
        "median_wall_seconds": medians,
        "median_speedup": round(medians["python"] / medians["rust"], 4),
        "truth": counts,
        "guest_volume": report["guest_ntfs_volumes"][0],
        "fragments": len(report["fragments"]),
        "sha256_recovered_vhdx": report["sha256_recovered_container"],
        "sha256_verdict_csv": digest(verdicts),
        "sha256_extraction_report": digest(extraction),
    }
    args.output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(f"Median wall time, Python {medians['python']:.4f} s, Rust {medians['rust']:.4f} s")


if __name__ == "__main__":
    main()
