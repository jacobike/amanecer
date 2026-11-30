"""Compare standalone text salvage and mixed JPEG/text directories with the Python CLI."""

from __future__ import annotations

import argparse
import importlib.util
import json
from pathlib import Path
import platform
import random
import statistics
import tempfile

from salvage_standalone import command, gen


def fixtures(folder):
    rng = random.Random(3781)
    mixed = folder / "evidence"
    (mixed / "nested").mkdir(parents=True)
    raw = gen.text(rng, 2 << 20)
    damaged = gen.encrypt(raw, gen.regions("percent-spread", len(raw), rng), rng)
    (mixed / "damaged.txt").write_bytes(damaged)
    text = gen.text(rng, (2 << 20) - 600)
    (mixed / "document.log").write_bytes(gen.medusa_like(text, 6, rng)[0])
    (mixed / "empty.txt").touch()
    unicode_text = "áé漢🦋e\u0301\u034f\tسلام\r\n" * 23
    (mixed / "nested" / "unicode-window").write_bytes(unicode_text.encode())
    (mixed / "nested" / "candidate.txt").write_bytes(
        ("\u00a0\u2028\u200d\u0378\U0001fae8 " + unicode_text).encode())
    # Alien signature in an otherwise arbitrary extension tests explicit format selection.
    (folder / "override.pdf").write_bytes(b"%PDF-1.7\nordinary text\n")
    (mixed / "nested" / "recover.jpg").write_bytes(gen.make_jpeg(rng, scan=25 << 10, restart=True))
    header = b"FIDEL.CA" + bytes(1016)
    (mixed / "nested" / "prefix.txt").write_bytes(header + raw[:1024] + b"~~!!~~!")
    return ["evidence", "evidence/nested/candidate.txt", "evidence/nested/candidate.txt"]


def patterns(folder):
    shape = folder / "shapes"
    shape.mkdir()
    rng = random.Random(91)
    clean = b"a" * (1 << 18)
    for label in (*gen.PATTERNS, "full"):
        ranges = gen.regions(label, len(clean), rng)
        data = bytearray(clean)
        for start, length in ranges:
            data[start:start + length] = bytes(min(length, len(data) - start))
        (shape / f"{label}.txt").write_bytes(data)
    for label, ranges in [
        ("single", [(16384, 4096)]),
        ("tiered", [(16384, 4096), (344064, 4096), (671744, 4096)]),
        ("head-tiered", [(0, 65536), (98304, 4096), (425984, 4096), (753664, 4096)]),
    ]:
        data = bytearray(b"a" * 1_000_000)
        for start, length in ranges:
            data[start:start + length] = bytes(length)
        (shape / f"{label}.txt").write_bytes(data)
    return ["shapes"]


def compare(folder, binary, sources, options=()):
    _, python = command(folder, binary, sources, "python", extra=options)
    _, rust = command(folder, binary, sources, "standalone", extra=options)
    if rust != python:
        fields = [i for i, (a, b) in enumerate(zip(rust, python)) if a != b]
        if rust[-1].get("salvage-report.json") != python[-1].get("salvage-report.json"):
            actual = json.loads(rust[-1]["salvage-report.json"])
            expected = json.loads(python[-1]["salvage-report.json"])
            for a, b in zip(actual, expected):
                if a != b:
                    raise AssertionError((options, a, b))
            raise AssertionError((options, rust[-1]["salvage-report.json"], python[-1]["salvage-report.json"]))
        raise AssertionError((options, fields))
    return rust


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rust", required=True, type=Path)
    parser.add_argument("--repeats", type=int, default=0)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if args.repeats < 0 or (args.output and not args.repeats):
        parser.error("--output requires positive --repeats")
    binary = args.rust.resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="amanecer-salvage-text-") as tmp:
        folder = Path(tmp).resolve()
        sources = fixtures(folder)
        expected = compare(folder, binary, sources)
        files = expected[-1]
        assert files["evidence/empty.salvaged.txt"] == b""
        assert files["evidence/nested/unicode-window.salvaged"] == (folder / "evidence/nested/unicode-window").read_bytes()
        assert "candidate.salvaged (2).txt" in files
        assert files["evidence/nested/recover.salvaged.jpg"].endswith(b"\xff\xd9")
        reports = {Path(entry["input"]).name: entry for entry in json.loads(files["salvage-report.json"])}
        assert reports["damaged.txt"]["damaged_runs"] and reports["candidate.txt"]["damaged_runs"]
        assert reports["document.log"]["footer"]["family_row"] == "Medusa"
        assert reports["document.log"]["known_encrypted_regions"]
        assert reports["prefix.txt"]["prepended_header"]["length"] == 1024
        assert reports["prefix.txt"]["trailer_markers"][0]["offset"] == 1024
        for options in [("--fill=zero",), ("--fill=drop",), ("--identify",)]:
            compare(folder, binary, sources, options)
        rng = random.Random(82)
        short = b"short plaintext\n" * 450
        encrypted, _ = gen.medusa_like(short, 2, rng)
        (folder / "short.txt").write_bytes(encrypted)
        compact = compare(folder, binary, ["short.txt"], ("--fill=zero",))
        assert compact[-1]["short.salvaged.txt"] == bytes(len(short))
        short_report, = json.loads(compact[-1]["salvage-report.json"])
        assert len(short_report["known_encrypted_regions"]) == 2 and short_report["pattern"]["runs"] == 1
        compare(folder, binary, ["override.pdf"], ("--format=text", "--fill=drop"))
        summary = compare(folder, binary, patterns(folder), ("--identify",))
        shapes = {entry["pattern"]["pattern"] for entry in json.loads(summary[-1]["salvage-report.json"])}
        assert {"full", "head-only", "head-percent", "fixed-stripe", "fixed-count", "percent-spread",
                "growing-gap", "irregular", "single-region", "size-tiered-skip", "head+size-tiered-skip"} <= shapes, shapes
        print("Standalone text and mixed JPEG/text salvage match recovered bytes, reports, and manifests.")
        if not args.repeats:
            return
        engines = ("python", "standalone")
        if importlib.util.find_spec("amanecer_engine"):
            engines = ("python", "python_rust", "standalone")
        samples = {engine: [] for engine in engines}
        for i in range(args.repeats):
            for engine in engines if i % 2 == 0 else reversed(engines):
                elapsed, actual = command(folder, binary, sources, engine)
                assert actual == expected
                samples[engine].append(round(elapsed, 4))
        median = {engine: statistics.median(times) for engine, times in samples.items()}
        print(median, "ms")
        if args.output:
            paths = [folder / name for name in sources]
            count = sum(path.stat().st_size if path.is_file() else
                        sum(child.stat().st_size for child in path.rglob("*") if child.is_file())
                        for path in paths)
            workload = dict(workload="mixed JPEG/text tree with inferred and footer-declared damage",
                            input_bytes=count, median_ms=median, samples_ms=samples)
            report = dict(platform=platform.platform(), python=platform.python_version(),
                          repeats=args.repeats, workloads=[workload])
            args.output.write_text(json.dumps(report, indent=2) + "\n")


if __name__ == "__main__":
    main()
