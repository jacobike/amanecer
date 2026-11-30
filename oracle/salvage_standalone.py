"""Compare standalone JPEG salvage with the Python CLI and benchmark the same command."""

from __future__ import annotations

import argparse
import importlib.util
import json
import os
from pathlib import Path
import platform
import random
import shutil
import statistics
import subprocess
import sys
import tempfile
import time

from salvage import ROOT, gen


def command(tmp, binary, paths, engine, *, extra=(), status=0):
    out = tmp / "out"
    args = ["salvage", *map(str, paths), "-o", "out", "--json", *extra]
    launcher = [str(binary)] if engine == "standalone" else [sys.executable, "-m", "amanecer"]
    env = dict(os.environ, AMANECER_IMPL="rust" if engine == "python_rust" else "python",
               AMANECER_NATIVE="0" if engine == "python" else "1",
               PYTHONPATH=os.pathsep.join(filter(None, (str(ROOT), os.environ.get("PYTHONPATH")))))
    start = time.perf_counter()
    proc = subprocess.run([*launcher, *args], cwd=tmp, env=env, capture_output=True, timeout=120)
    elapsed = (time.perf_counter() - start) * 1000
    assert proc.returncode == status, (args, proc.stdout, proc.stderr)
    reply = json.loads(proc.stdout)
    assert reply.pop("amanecer_version")
    assert reply["ok"] == (status == 0)
    assert reply["exit_code"] == status
    for path in out.rglob("*"):
        if path.is_file():
            mode = 0o444 if "--read-only-outputs" in extra else 0o644
            if os.name == "posix":
                assert path.stat().st_mode & 0o777 == mode, (path, mode)
    if reply["manifest"] is None:
        return elapsed, (reply, proc.stderr)
    manifest_path = Path(reply["manifest"]["path"])
    doc = json.loads(manifest_path.read_bytes())
    assert reply["manifest"]["deterministic_sha256"] == doc["deterministic_sha256"]
    deterministic = doc["deterministic"]
    deterministic.pop("software")
    reply["manifest"]["deterministic_sha256"] = None
    verify = subprocess.run([str(binary), "verify-output", str(manifest_path), "--json"],
                            capture_output=True, check=True, timeout=120)
    assert json.loads(verify.stdout)["result"]["verified"]
    files = {path.relative_to(out).as_posix(): path.read_bytes()
             for path in out.rglob("*") if path.is_file()
             and path.name not in {"amanecer-run.json", "amanecer-run.txt"}}
    shutil.rmtree(out)
    if not manifest_path.is_relative_to(out):
        manifest_path.unlink()
        manifest_path.with_suffix(".txt").unlink(missing_ok=True)
    return elapsed, (reply, deterministic, proc.stderr, files)


def fixtures(folder):
    rng = random.Random(8849)
    tree = folder / "JPEGs"
    (tree / "inside").mkdir(parents=True)
    clean = gen.make_jpeg(rng, scan=512 << 10)
    partial = gen.make_jpeg(rng, scan=1 << 20, restart=True)
    damaged = gen.encrypt(partial, [(len(partial) * 3 // 4, 4096)], rng)
    footer = b"0" * 112 + b"LYNX"
    (tree / "part.jpg").write_bytes(damaged)
    (tree / "inside" / "café.jfif").write_bytes(b"FIDEL.CA" + b"\x00" * 1016 + clean + footer)
    (tree / "data").write_bytes(clean)
    (folder / "part.jpg").write_bytes(clean)
    (folder / "unreadable.jpg").write_bytes(b"x" * 2048)
    (folder / "other.bin").write_bytes(bytes(32))
    (folder / "candidate.jpg").write_bytes(gen.medusa_like(clean, 3, rng)[0])
    (folder / "empty").mkdir()
    return ["JPEGs", "part.jpg", "part.jpg", "unreadable.jpg"]


def check_cases(folder, binary, many):
    for paths, options, status in (
        (many, (), 0),
        (many, ("--identify",), 0),
        (["unreadable.jpg"], (), 3),
        (["empty"], (), 3),
        (["JPEGs"], ("--format=jpeg", "--fill=drop", "--no-keystream", "--extra-hashes",
                    "--no-hash-inputs", "--log=custom.json", "--no-run-summary", "--read-only-outputs"), 0),
    ):
        _, reference = command(folder, binary, paths, "python", extra=options, status=status)
        _, actual = command(folder, binary, paths, "standalone", extra=options, status=status)
        assert actual == reference, (paths, options, tuple(i for i, (a, b) in enumerate(zip(actual, reference)) if a != b))
        if paths == many and not options:
            reports = json.loads(actual[-1]["salvage-report.json"])
            assert {"JPEGs/data.salvaged", "JPEGs/inside/café.salvaged.jfif", "JPEGs/part.salvaged.jpg",
                    "part.salvaged.jpg", "part.salvaged (2).jpg"} <= actual[-1].keys()
            by_name = {Path(report["input"]).name: report for report in reports}
            assert by_name["café.jfif"]["prepended_header"]["length"] == 1024
            assert by_name["café.jfif"]["appended_trailer"]["length"] == 116
            assert [m["confidence"] for m in by_name["café.jfif"]["identified"]] == ["high", "high", "medium"]
            assert by_name["unreadable.jpg"]["output"] is None

    for paths, status in (
        (["other.bin"], 3),
        (["JPEGs", "other.bin"], 0),
        (["candidate.jpg"], 3),
    ):
        _, reference = command(folder, binary, paths, "python", status=status)
        _, actual = command(folder, binary, paths, "standalone", status=status)
        assert reference == actual, paths
        reports = {Path(row["input"]).name: row for row in json.loads(actual[-1]["salvage-report.json"])}
        if paths == ["candidate.jpg"]:
            assert reports["candidate.jpg"]["footer"]["family_row"] == "Medusa"
            assert reports["candidate.jpg"]["output"] is None
        else:
            assert reports["other.bin"]["note"] == "no format-specific salvage; damage map only"

    rng = random.Random(804)
    original = (b"\0\x05\x81" * 29027)[:-2]
    encrypted, regions = gen.medusa_like(original, 4, rng)
    (folder / "unknown.bin").write_bytes(encrypted)
    _, reference = command(folder, binary, ["unknown.bin"], "python")
    _, actual = command(folder, binary, ["unknown.bin"], "standalone")
    assert reference == actual
    expected = bytearray(original)
    for offset, length in regions:
        end = min(offset + length, len(expected))
        expected[offset:end] = bytes(end - offset)
    assert bytes(expected) == actual[-1]["unknown.salvaged.bin"]

    for paths, extra, message in (
        (["part.jpg"], ("--strict",), "refused because of --strict"),
        (["JPEGs"], ("--output=JPEGs/nested-out",), "overlaps input"),
    ):
        _, (reply, stderr) = command(folder, binary, paths, "standalone", extra=extra, status=2)
        assert message in reply["error"]["message"] and message.encode() in stderr
        assert reply["manifest"] is None and not (folder / "out").exists()
    assert not (folder / "JPEGs" / "nested-out").exists()
    (folder / "out").mkdir()
    sentinel = folder / "out" / "sentinel"
    sentinel.write_bytes(b"keep")
    _, (reply, _) = command(folder, binary, ["part.jpg"], "standalone", status=2)
    assert "is not empty" in reply["error"]["message"]
    assert sentinel.read_bytes() == b"keep"
    shutil.rmtree(folder / "out")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rust", type=Path, required=True)
    parser.add_argument("--repeats", type=int, default=0)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if args.repeats < 0 or (args.output and not args.repeats):
        parser.error("--output requires positive --repeats")
    binary = args.rust.resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="amanecer-salvage-standalone-") as tmp:
        folder = Path(tmp).resolve()
        inputs = fixtures(folder)
        check_cases(folder, binary, inputs)
        print("Standalone JPEG salvage matches recovered bytes, reports, manifests, and exit statuses.")
        if not args.repeats:
            return
        engines = ("python", "standalone")
        if importlib.util.find_spec("amanecer_engine"):
            engines = ("python", "python_rust", "standalone")
        samples = {engine: [] for engine in engines}
        _, expected = command(folder, binary, inputs, "python")
        for i in range(args.repeats):
            for engine in engines if i % 2 == 0 else reversed(engines):
                elapsed, actual = command(folder, binary, inputs, engine)
                assert actual == expected
                samples[engine].append(round(elapsed, 4))
        median = {engine: statistics.median(times) for engine, times in samples.items()}
        print(median, "ms")
        if args.output:
            paths = [folder / name for name in inputs]
            input_bytes = sum(path.stat().st_size if path.is_file() else
                              sum(child.stat().st_size for child in path.rglob("*") if child.is_file())
                              for path in paths)
            workload = dict(workload="mixed JPEG inputs and recursive JPEG salvage", input_bytes=input_bytes,
                            median_ms=median, samples_ms=samples)
            report = dict(platform=platform.platform(), python=platform.python_version(),
                          repeats=args.repeats, workloads=[workload])
            args.output.write_text(json.dumps(report, indent=2) + "\n")


if __name__ == "__main__":
    main()
