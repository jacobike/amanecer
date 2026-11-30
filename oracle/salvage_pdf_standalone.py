"""Compare standalone PDF rebuilding, reports, and manifest bytes with Python."""

from __future__ import annotations

import argparse
import importlib.util
import json
from pathlib import Path
import platform
import random
import statistics
import tempfile

from salvage_pdf import object_bytes, stream_bytes, structural_fixture
from salvage_standalone import command, gen


def fixtures(folder):
    rng = random.Random(474)
    tree = folder / "documents"
    (tree / "nested").mkdir(parents=True)
    original, _ = gen.make_pdf(rng, pages=1000)
    length = len(original)
    ranges = [(start, 256) for start in range(length // 4, length - 256, 2017)]
    (tree / "partial.pdf").write_bytes(gen.encrypt(original, ranges, rng))
    (tree / "nested" / "revision.pdf").write_bytes(structural_fixture())
    (tree / "nested" / "note.txt").write_bytes(b"text beside PDFs\n")
    return tree


def compare(folder, binary, paths, options=(), status=0):
    _, expected = command(folder, binary, paths, "python", extra=options, status=status)
    _, actual = command(folder, binary, paths, "standalone", extra=options, status=status)
    if expected != actual:
        ours = json.loads(actual[-1]["salvage-report.json"])
        theirs = json.loads(expected[-1]["salvage-report.json"])
        for left, right in zip(ours, theirs):
            assert left == right, (options, left, right)
        assert actual == expected, (
            options,
            [name for name, data in actual[-1].items() if expected[-1].get(name) != data],
        )
    return actual


def xref(data):
    x = int(data.rsplit(b"startxref\n", 1)[1].splitlines()[0])
    header, count, first, *tail = data[x:].splitlines()
    assert header == b"xref" and first == b"0000000000 65535 f "
    zero, entries = map(int, count.split())
    assert zero == 0 and tail[entries - 1] == b"trailer"
    for object_id, line in enumerate(tail[:entries - 1], 1):
        offset, generation, flag = line.split()
        if flag == b"n":
            assert data[int(offset):].startswith(b"%d %d obj\n" % (object_id, int(generation)))
    return entries


def page_tree_cases(folder, binary):
    a = object_bytes(0, b"<< /Unused true >>")
    a += object_bytes(1, b"<< /Type /Catalog /Pages 123 0 R >>")
    a += object_bytes(9, b"<< /Type /Page /Parent 88 0 R /Contents 21 0 R /Resources << /Font << /F1 4 0 R >> >> >>")
    a += object_bytes(5, b"<< /Type /Page /Parent 77 0 R >>")
    a += object_bytes(4, b"<< /Title (example) >>")
    a += b"trailer\n<< /Info 0004 3 R >>\n%%EOF"
    (folder / "parents.pdf").write_bytes(a)

    b = b"%PDF-1.6\n" + object_bytes(1, b"<< /Type /Catalog /Pages 2 0 R >>")
    b += object_bytes(2, b"<< /Type /Pages /Kids [7 0 R 3 0 R 4 0 R 8 0 R] /Count 4 >>")
    b += object_bytes(7, b"<< /Type /Pages /Kids [2 0 R] /Count 1 >>")
    b += object_bytes(3, b"<< /Type /Page /Parent 2 0 R /Contents [5 0 R 6 0 R] >>")
    b += object_bytes(4, b"<< /Type /Page /Parent 2 0 R >>")
    b += object_bytes(5, stream_bytes(b"/Length 3", b"abc"))
    b += b"%%EOF\n"
    wrapped = b"FIDEL.CA" + bytes(1016) + b + b"LYNX" + bytes(112)
    (folder / "cycle.bin").write_bytes(wrapped)
    c = object_bytes(5, b"<< /Type /Page >>")
    (folder / "catalog-lost.pdf").write_bytes(c)

    result = compare(folder, binary, ["parents.pdf", "cycle.bin", "catalog-lost.pdf"])
    outputs = result[-1]
    parents = outputs["parents.salvaged.pdf"]
    assert b"<< /Type /Pages /Kids [5 0 R 9 0 R] /Count 2 >>" in parents
    assert b"/Info 0004 0 R" in parents and b"0 0 obj\n" in parents
    for path in ("parents.salvaged.pdf", "cycle.salvaged.bin", "catalog-lost.salvaged.pdf"):
        assert xref(outputs[path]) > 1
    reports = {Path(report["input"]).name: report for report in json.loads(outputs["salvage-report.json"])}
    cycle = reports["cycle.bin"]
    assert cycle["placeholder_page_objects"] == [3, 8]
    assert cycle["pages_lost_listed_in_page_tree"] == 1
    assert cycle["appended_trailer"]["length"] == 116 and cycle["prepended_header"]["length"] == 1024
    assert reports["catalog-lost.pdf"]["notes"][-1] == "document catalog rebuilt"

    (folder / "empty.pdf").write_bytes(object_bytes(9, b"<< /Retained true >>") + b"9 1 obj\n<<")
    missing = compare(folder, binary, ["empty.pdf"], status=3)
    report, = json.loads(missing[-1]["salvage-report.json"])
    assert report["objects_found"] == 2 and report["objects_kept"] == 1

    large_lengths = structural_fixture().replace(
        b"/Length 4 7 R", b"/Length " + b"0" * 28 + b"4 7 R"
    ).replace(b"/Length 1 >>", b"/Length " + b"9" * 40 + b" >>")
    (folder / "long-lengths.pdf").write_bytes(large_lengths)
    recovered = compare(folder, binary, ["long-lengths.pdf"])
    report, = json.loads(recovered[-1]["salvage-report.json"])
    assert report["lost"]["6"] == "stream length does not match"

    oversized = object_bytes(1, b"<< /Type /Catalog >>") + object_bytes(11_000_000, b"<< >>")
    (folder / "sparse.pdf").write_bytes(oversized)
    _, (failure, _) = command(folder, binary, ["sparse.pdf"], "standalone", status=2)
    assert "xref entry limit" in failure["error"]["message"]
    (folder / "out").rmdir()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rust", type=Path, required=True)
    parser.add_argument("--repeats", type=int, default=0)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if args.repeats < 0 or (args.output and not args.repeats):
        parser.error("--output requires positive --repeats")
    binary = args.rust.resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="amanecer-pdf-standalone-") as tmp:
        folder = Path(tmp).resolve()
        tree = fixtures(folder)
        sources = [tree.name]
        baseline = compare(folder, binary, sources)
        files = baseline[-1]
        assert xref(files["documents/partial.salvaged.pdf"]) > 1000
        assert xref(files["documents/nested/revision.salvaged.pdf"]) == 13
        reports = {Path(row["input"]).name: row for row in json.loads(files["salvage-report.json"])}
        assert 0 < reports["partial.pdf"]["pages_placeholder"] < reports["partial.pdf"]["pages_kept"]
        assert reports["revision.pdf"]["framing_checked_only"] == [8]
        identified = compare(folder, binary, sources, ("--identify",))
        assert set(identified[-1]) == {"salvage-report.json", "output-safety.json"}
        page_tree_cases(folder, binary)
        print("Standalone PDF salvage matches PDF bytes, xrefs, placeholders, reports, and deterministic manifests.")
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
            workload = dict(workload="mixed tree with damaged PDF and incremental revisions",
                            input_bytes=size, median_ms=median, samples_ms=samples)
            report = dict(platform=platform.platform(), python=platform.python_version(),
                          repeats=args.repeats, workloads=[workload])
            args.output.write_text(json.dumps(report, indent=2) + "\n")


if __name__ == "__main__":
    main()
