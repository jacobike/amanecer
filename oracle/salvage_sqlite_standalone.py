"""Compare standalone SQLite recovery, database contents, and manifests with Python."""

from __future__ import annotations

import argparse
from contextlib import closing
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import platform
import random
import sqlite3
import statistics
import tempfile

from salvage_standalone import command, gen
from amanecer.salvage import sqlite as parser


def quote(name):
    return '"' + name.replace('"', '""') + '"'


def logical_dump(data):
    if not data:
        return None
    with closing(sqlite3.connect(":memory:")) as db:
        db.deserialize(data)
        assert db.execute("PRAGMA integrity_check").fetchone() == ("ok",)
        schema = db.execute("SELECT type, name, tbl_name, sql FROM sqlite_schema ORDER BY rowid").fetchall()
        tables = {name: db.execute("SELECT * FROM " + quote(name)).fetchall()
                  for kind, name, *_ in schema if kind == "table"}
        return schema, tables


def normalize(snapshot, paths):
    reply, manifest, stderr, files = copy.deepcopy(snapshot)
    files.pop("salvage-report.json")
    for path in paths:
        files.pop(path)
    for entry in (*reply["manifest"]["outputs"], *manifest["outputs"]):
        if entry["path"] in paths or entry["path"] == "salvage-report.json":
            entry.pop("size")
            entry.pop("sha256")
    return reply, manifest, stderr, files


def sqlite_outputs(snapshot):
    report = json.loads(snapshot[-1]["salvage-report.json"])
    result = {}
    for entry in report:
        if entry["format"] == "sqlite" and entry["output"]:
            path = Path(entry["output"]).relative_to("out").as_posix()
            data = snapshot[-1][path]
            assert entry["output_size"] == len(data) and entry["output_sha256"] == hashlib.sha256(data).hexdigest()
            entry.pop("output_size")
            entry.pop("output_sha256")
            result[path] = data
    return report, result


def writer_version(data):
    return int.from_bytes(data[96:100], "big")


def verify(expected, actual):
    reference_reports, reference = sqlite_outputs(expected)
    actual_reports, recovered = sqlite_outputs(actual)
    assert actual_reports == reference_reports, (actual_reports, reference_reports)
    assert recovered.keys() == reference.keys()
    differing_writers = set()
    for path in reference:
        old, new = reference[path], recovered[path]
        if writer_version(old) == writer_version(new):
            assert old == new, (path, len(old), len(new), writer_version(old),
                                list((i, a, b) for i, (a, b) in enumerate(zip(old, new)) if a != b)[:16])
        else:
            assert logical_dump(old) == logical_dump(new), path
            differing_writers.add(path)
    if differing_writers:
        # SQLite records the genuine runtime writer version. Keep the original
        # checksums and verify both manifests before comparing logical parity.
        assert normalize(expected, differing_writers) == normalize(actual, differing_writers)
    else:
        assert actual == expected
    return differing_writers


def compare(folder, binary, sources, options=(), status=0):
    _, python = command(folder, binary, sources, "python", extra=options, status=status)
    _, standalone = command(folder, binary, sources, "standalone", extra=options, status=status)
    return python, standalone, verify(python, standalone)


def fixtures(folder):
    rng = random.Random(5942)
    tree = folder / "databases"
    (tree / "nested").mkdir(parents=True)
    original, inserted = gen.make_sqlite(rng, rows=8000)
    damage = [(offset, 4096) for offset in range(20480, len(original), 131072)]
    (tree / "partial.sqlite").write_bytes(gen.encrypt(original, damage, rng))
    (tree / "nested" / "header-lost.db").write_bytes(gen.encrypt(original, [(0, 4096)], rng))
    (tree / "nested" / "note.txt").write_bytes(b"database folder\n")
    return tree, inserted


def edge_cases(folder, binary):
    path = folder / "data.sqlite"
    deleted = {2, 39, 166, 203}
    originals = {}
    with closing(sqlite3.connect(path)) as db:
        db.executescript("""
        PRAGMA page_size=1024;
        PRAGMA secure_delete=OFF;
        CREATE TABLE z_notes(id INTEGER PRIMARY KEY, msg TEXT UNIQUE, rating REAL, payload BLOB);
        CREATE TABLE auxiliary(id INTEGER PRIMARY KEY AUTOINCREMENT, label TEXT NOT NULL);
        CREATE INDEX by_rating ON z_notes(rating);
        """)
        for i in range(1, 241):
            label = f"café {i} 蛍"
            blob = bytes.fromhex("010200") * 7
            rating = i * (1e-6 if i % 3 == 0 else 1.0)
            originals[i] = (i, label, rating, blob)
            db.execute("INSERT INTO z_notes VALUES (?, ?, ?, ?)", originals[i])
        db.execute("INSERT INTO auxiliary(label) VALUES ('autoincrement')")
        db.executemany("DELETE FROM z_notes WHERE id=?", [(i,) for i in deleted])
        db.commit()
    _, output, _ = compare(folder, binary, [path.name], ("--format=sqlite",))
    schema, tables = logical_dump(output[-1]["data.salvaged.sqlite"])
    assert {"by_rating", "sqlite_autoindex_z_notes_1"} <= {name for kind, name, *_ in schema if kind == "index"}
    actual = {row[0]: row for row in tables["z_notes"]}
    assert not deleted.intersection(actual)
    assert actual
    assert all(actual[i] == originals[i] for i in actual)

    wide = folder / "wide.sqlite"
    values = ("café 蛍 " * 900, -8_000_000, b"AB" * 3000)
    with closing(sqlite3.connect(wide)) as db:
        db.execute("PRAGMA page_size=1024")
        db.execute("CREATE TABLE notes(id INTEGER PRIMARY KEY, msg TEXT, n INTEGER, b BLOB)")
        db.execute("INSERT INTO notes VALUES (1, ?, 0, NULL)", ("prefix " * 22,))
        db.execute("INSERT INTO notes VALUES (2, ?, ?, ?)", values)
        db.commit()
    _, output, _ = compare(folder, binary, [wide.name])
    assert (2, *values) in logical_dump(output[-1]["wide.salvaged.sqlite"])[1]["notes"]
    damaged = bytearray(wide.read_bytes())
    leaf = parser.parse_page(bytes(damaged), 2, 1024, 1024, None)
    page = next(cell[3] for cell in leaf.cells if cell[0] == 2)
    assert page is not None
    damaged[(page - 1) * 1024:page * 1024] = random.Random(239).randbytes(1024)
    (folder / "overflow.db").write_bytes(damaged)
    _, output, _ = compare(folder, binary, ["overflow.db"])
    report, = json.loads(output[-1]["salvage-report.json"])
    assert report["rows_dropped_overflow"] > 0
    assert 2 not in {row[0] for row in logical_dump(output[-1]["overflow.salvaged.db"])[1]["notes"]}

    (folder / "tiny.sqlite").write_bytes(b"short")
    compare(folder, binary, ["tiny.sqlite"], status=3)

    hostile = folder / "guarded.sqlite"
    target = folder / "external.sqlite"
    with closing(sqlite3.connect(hostile)) as db:
        db.execute("CREATE TABLE notes(label TEXT)")
        db.execute("PRAGMA writable_schema=ON")
        db.execute("UPDATE sqlite_schema SET sql=? WHERE name='notes'",
                   (f"CREATE TABLE notes AS SELECT load_extension('{target.as_posix()}')",))
        db.commit()
    _, result = command(folder, binary, [hostile.name], "standalone")
    report, = json.loads(result[-1]["salvage-report.json"])
    assert report["schema_errors"] and not target.exists()
    assert result[-1]["guarded.salvaged.sqlite"] == b""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rust", required=True, type=Path)
    parser.add_argument("--repeats", type=int, default=0)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if args.repeats < 0 or (args.output and not args.repeats):
        parser.error("--output requires positive --repeats")
    binary = args.rust.resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="amanecer-salvage-sqlite-") as tmp:
        folder = Path(tmp).resolve()
        tree, source_rows = fixtures(folder)
        sources = [tree.name]
        reference, actual, different = compare(folder, binary, sources)
        files = actual[-1]
        _, tables = logical_dump(files["databases/partial.salvaged.sqlite"])
        assert 0 < len(tables["notes"]) < len(source_rows)
        assert all(source_rows[row[0]] == row for row in tables["notes"])
        headerless = logical_dump(files["databases/nested/header-lost.salvaged.db"])[1]
        assert headerless["amanecer_lost_and_found"]
        for _, rowid, columns, raw in headerless["amanecer_lost_and_found"]:
            items = json.loads(raw)
            assert len(items) == columns and str(rowid).isdigit()
        _, identified, _ = compare(folder, binary, sources, ("--identify",))
        assert set(identified[-1]) == {"salvage-report.json", "output-safety.json"}
        edge_cases(folder, binary)
        if different:
            print("Standalone SQLite recovery matches logical contents, reports, and verified manifests across writer versions.")
        else:
            print("Standalone SQLite recovery matches database bytes, reports, and deterministic manifests.")
        if not args.repeats:
            return
        engines = ("python", "standalone")
        if importlib.util.find_spec("amanecer_engine"):
            engines = ("python", "python_rust", "standalone")
        samples = {engine: [] for engine in engines}
        for i in range(args.repeats):
            for engine in engines if i % 2 == 0 else reversed(engines):
                elapsed, result = command(folder, binary, sources, engine)
                verify(reference, result)
                samples[engine].append(round(elapsed, 4))
        median = {engine: statistics.median(times) for engine, times in samples.items()}
        print(median, "ms")
        if args.output:
            size = sum(path.stat().st_size for path in tree.rglob("*") if path.is_file())
            workload = dict(workload="partly damaged and headerless SQLite databases",
                            input_bytes=size, median_ms=median, samples_ms=samples)
            report = dict(platform=platform.platform(), python=platform.python_version(),
                          sqlite_python=sqlite3.sqlite_version,
                          sqlite_standalone=writer_version(files["databases/partial.salvaged.sqlite"]),
                          byte_parity=not different, repeats=args.repeats, workloads=[workload])
            args.output.write_text(json.dumps(report, indent=2) + "\n")


if __name__ == "__main__":
    main()
