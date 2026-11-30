"""Compare standalone PST and OST salvage with the Python CLI."""

from __future__ import annotations

import argparse
import importlib.util
import json
from pathlib import Path
import platform
import statistics
import tempfile

from salvage_standalone import command
from pst_rebuild import pstgen, zero_btree_pages


def fixtures(folder):
    tree = folder / "mail"
    (tree / "nested").mkdir(parents=True)
    for filename, layout, compression in (
        ("archive.pst", "512", False),
        ("nested/mail.ost", "4k", "all"),
    ):
        path = tree / filename
        pstgen.sample(str(path), layout, 1, compression, messages=32, seed=5, heap_block=800)
        original = path.read_bytes()
        if layout == "512":
            # No original index survives. The remaining verified blocks
            # still contain enough properties to infer message nodes.
            original = bytes(564) + zero_btree_pages(original, layout)[564:]
        path.write_bytes(original + b"HERMES" + bytes(67))
    (tree / "nested" / "note.txt").write_bytes(b"mail archive note\n")
    return tree


def compare(folder, binary, paths, options=()):
    _, python = command(folder, binary, paths, "python", extra=options)
    _, standalone = command(folder, binary, paths, "standalone", extra=options)
    if python != standalone:
        ours = json.loads(standalone[-1]["salvage-report.json"])
        theirs = json.loads(python[-1]["salvage-report.json"])
        for left, right in zip(ours, theirs):
            assert left == right, (options, left, right)
        assert standalone == python, (
            options,
            [name for name, data in standalone[-1].items() if python[-1].get(name) != data],
        )
    return standalone


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rust", type=Path, required=True)
    parser.add_argument("--repeats", type=int, default=0)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if args.repeats < 0 or (args.output and not args.repeats):
        parser.error("--output requires positive --repeats")
    binary = args.rust.resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="amanecer-salvage-pst-") as tmp:
        folder = Path(tmp).resolve()
        tree = fixtures(folder)
        sources = [tree.name]
        baseline = compare(folder, binary, sources)
        outputs = baseline[-1]
        reports = {Path(entry["input"]).name: entry for entry in json.loads(outputs["salvage-report.json"])}
        assert reports["archive.pst"]["rebuild"]["inferred_nodes"]["inferred"]
        for source, destination, layout in (
            ("archive.pst", "mail/archive.salvaged.pst", "unicode"),
            ("mail.ost", "mail/nested/mail.salvaged.ost", "unicode-4k"),
        ):
            assert outputs[destination].startswith(b"!BDN")
            report = reports[source]
            assert report["rebuild"]["layout"] == layout
            assert report["rebuild"]["size"] == len(outputs[destination])
            assert report["trailer_stripped"] == 73
            assert report["survived_fraction"] is None
            assert report["identified"][0]["family_row"] == "Ryuk"
        identify = compare(folder, binary, sources, ("--identify",))
        assert set(identify[-1]) == {"salvage-report.json", "output-safety.json"}
        compare(folder, binary, ["mail/archive.pst"], ("--format=pst",))
        print("Standalone PST and OST salvage match repaired archives, reports, and deterministic manifests.")
        if not args.repeats:
            return
        engines = ("python", "standalone")
        if importlib.util.find_spec("amanecer_engine"):
            engines = ("python", "python_rust", "standalone")
        samples = {engine: [] for engine in engines}
        for i in range(args.repeats):
            for engine in engines if i % 2 == 0 else reversed(engines):
                elapsed, actual = command(folder, binary, sources, engine)
                assert actual == baseline
                samples[engine].append(round(elapsed, 4))
        median = {engine: statistics.median(times) for engine, times in samples.items()}
        print(median, "ms")
        if args.output:
            size = sum(path.stat().st_size for path in tree.rglob("*") if path.is_file())
            workload = dict(workload="PST with lost indexes and 4K OST with trailer metadata",
                            input_bytes=size, median_ms=median, samples_ms=samples)
            report = dict(platform=platform.platform(), python=platform.python_version(),
                          repeats=args.repeats, workloads=[workload])
            args.output.write_text(json.dumps(report, indent=2) + "\n")


if __name__ == "__main__":
    main()
