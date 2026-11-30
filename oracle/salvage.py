"""Compare native PNG, JPEG, text, ZIP and SQLite salvage through the Python CLI."""

from __future__ import annotations

import argparse
import io
import json
import os
from pathlib import Path
import platform
import random
import shutil
import sqlite3
import statistics
import subprocess
import sys
import tempfile
import time
from unittest.mock import patch
import zipfile

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "tests")]
import salvage_gen as gen
from amanecer.core import native as kernels
from amanecer.salvage import core, images, regions, sqlite, zipfmt


def fixture_cases():
    for name in ("png", "jpeg"):
        for seed, pattern in enumerate((*gen.PATTERNS, "full")):
            rnd = random.Random(441 + seed)
            for restart in (False, True):
                original = gen.make_png(rnd, w=160, h=96)[0] if name == "png" else gen.make_jpeg(rnd, restart=restart)
                start = len(original) // 3 if restart else 0
                yield name, gen.encrypt(original, gen.regions(pattern, len(original), rnd, start), rnd)
        rnd = random.Random(225)
        original = gen.make_png(rnd, w=64, h=96)[0] if name == "png" else gen.make_jpeg(rnd, restart=True)
        for size in (0, 1, 8, 27, 53, len(original) // 2, len(original) - 2):
            yield name, original[:size]
        yield name, original + b"~~!!~~!"


def check_binding():
    import amanecer_engine

    for kind, raw in fixture_cases():
        fn = images.png_salvage if kind == "png" else images.jpeg_salvage
        name = f"salvage_{kind}"
        with patch.dict(os.environ, AMANECER_IMPL="python", AMANECER_NATIVE="1"):
            expected = fn(raw)
        with (patch.dict(os.environ, AMANECER_IMPL="rust", AMANECER_NATIVE="1"),
              patch.object(amanecer_engine, name, wraps=getattr(amanecer_engine, name)) as native):
            assert fn(raw) == expected, (kind, len(raw))
            native.assert_called_once()
    language = "Un café à Québec. 蛍が飛ぶ。\tשלום\n".encode()
    text_inputs = [language, language[1:-1], language + b"\xff\xee\0",
                   b"\xff" * 128 + language + b"\0" * 128]
    rng = random.Random(724)
    for pattern in (*gen.PATTERNS, "full"):
        raw = language * 171
        text_inputs.append(gen.encrypt(raw, gen.regions(pattern, len(raw), rng), rng))
    for raw in text_inputs:
        with patch.dict(os.environ, AMANECER_IMPL="python", AMANECER_NATIVE="1"):
            damage = regions.text_damage(raw)
            expected = [core._text_salvage(raw, fill) for fill in ("marker", "zero", "drop")]
        with (patch.dict(os.environ, AMANECER_IMPL="rust", AMANECER_NATIVE="1"),
              patch.object(amanecer_engine, "salvage_text_damage", wraps=amanecer_engine.salvage_text_damage) as scanner,
              patch.object(amanecer_engine, "salvage_render_text", wraps=amanecer_engine.salvage_render_text) as writer):
            assert regions.text_damage(raw) == damage
            assert [core._text_salvage(raw, fill) for fill in ("marker", "zero", "drop")] == expected
            assert scanner.call_count == 4
            assert writer.call_count == 3

    class Stream(io.BytesIO):
        def seek(self, *_args):
            raise OSError("streaming output")

    buffer = Stream()
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("cafés/café.txt", b"first entry " * 600)
        archive.writestr("notes.txt", b"second entry " * 400)
    raw = buffer.getvalue()
    # Remove the central directory and first local header in separate variants.
    # Also exercise the extra-candidate path with an intact decrypted copy.
    local = raw.index(zipfmt.LFH)
    for sample in (raw, raw[:raw.index(zipfmt.CDH)], bytes(30) + raw[local + 30:]):
        with patch.dict(os.environ, AMANECER_IMPL="python", AMANECER_NATIVE="1"):
            expected = zipfmt.salvage(sample, extra=(("fixture", raw),))
        with (patch.dict(os.environ, AMANECER_IMPL="rust", AMANECER_NATIVE="1"),
              patch.object(amanecer_engine, "salvage_zip_members", wraps=amanecer_engine.salvage_zip_members) as native):
            assert zipfmt.salvage(sample, extra=(("fixture", raw),)) == expected
            assert native.call_count == 2

    raw, _ = gen.make_sqlite(random.Random(254), rows=96)
    with patch.dict(os.environ, AMANECER_IMPL="python"):
        expected = [sqlite.parse_page(raw, page, 4096, 4096, None) for page in range(1, len(raw) // 4096 + 1)]
    with (patch.dict(os.environ, AMANECER_IMPL="rust", AMANECER_NATIVE="1"),
          patch.object(amanecer_engine, "salvage_sqlite_page", wraps=amanecer_engine.salvage_sqlite_page) as parser,
          patch.object(amanecer_engine, "salvage_sqlite_record", wraps=amanecer_engine.salvage_sqlite_record) as decoder):
        for no, reference in enumerate(expected, 1):
            recovered = sqlite.parse_page(raw, no, 4096, 4096, None)
            assert vars(recovered) == vars(reference)
        assert sqlite.salvage(raw)[1]["tables"]["notes"] == 96
        assert parser.call_count > 0 and decoder.call_count > 0

    # Cross-page payloads exercise the local-size formula and the native
    # record reader on completed overflow data.
    with tempfile.TemporaryDirectory(prefix="amanecer-sqlite-pages-") as temp:
        path = Path(temp) / "wide.sqlite"
        connection = sqlite3.connect(path)
        connection.execute("PRAGMA page_size=1024")
        connection.execute("CREATE TABLE notes(id INTEGER PRIMARY KEY, msg TEXT, n INTEGER, b BLOB)")
        connection.execute("INSERT INTO notes VALUES (1, ?, 0, NULL)", ("prefix " * 22,))
        connection.execute("INSERT INTO notes VALUES (2, ?, ?, ?)",
                           ("café 蛍 " * 900, -8_000_000, b"AB" * 3000))
        connection.commit()
        connection.close()
        raw = path.read_bytes()
        with patch.dict(os.environ, AMANECER_IMPL="python"):
            expected = sqlite.salvage(raw)
        with patch.dict(os.environ, AMANECER_IMPL="rust", AMANECER_NATIVE="1"):
            assert sqlite.salvage(raw) == expected
        path = path.with_name("recovered.sqlite")
        path.write_bytes(expected[0])
        connection = sqlite3.connect(path)
        assert connection.execute("SELECT msg, n, b FROM notes WHERE id=2").fetchone() == (
            "café 蛍 " * 900, -8_000_000, b"AB" * 3000)
        connection.close()


def command(folder, sources, engine, *, identify=False, fill="marker"):
    out = folder / "results"
    args = [sys.executable, "-m", "amanecer", "salvage", *map(str, sources), "-o", str(out),
            "--json", "--no-keystream", "--fill", fill]
    if identify:
        args += ["--identify"]
    env = dict(os.environ, AMANECER_IMPL="rust" if engine == "rust" else "python",
               AMANECER_NATIVE="0" if engine == "python" else "1")
    start = time.perf_counter()
    proc = subprocess.run(args, cwd=ROOT, env=env, capture_output=True, check=True, timeout=120)
    elapsed = (time.perf_counter() - start) * 1000
    reply = json.loads(proc.stdout)
    assert reply["ok"], reply
    manifest = json.loads(Path(reply["manifest"]["path"]).read_bytes())["deterministic"]
    manifest.pop("software")
    files = {p.relative_to(out).as_posix(): p.read_bytes() for p in out.rglob("*") if p.is_file()
             and p.name not in {"amanecer-run.json", "amanecer-run.txt"}}
    shutil.rmtree(out)
    return elapsed, (reply["result"], manifest, files)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repeats", type=int, default=0)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if args.repeats < 0 or (args.output and not args.repeats):
        parser.error("--output requires positive --repeats")
    check_binding()
    with tempfile.TemporaryDirectory(prefix="amanecer-salvage-images-") as tmp:
        folder = Path(tmp)
        rng = random.Random(444)
        original_png, _, _ = gen.make_png(rng, w=1024, h=2048)
        png = folder / "partial.png"
        png.write_bytes(gen.encrypt(original_png, [(len(original_png) * 3 // 4, 2048)], rng))
        original_jpeg = gen.make_jpeg(rng, scan=1024 * 1024, restart=True)
        jpeg = folder / "partial.jpg"
        jpeg.write_bytes(gen.encrypt(original_jpeg, [(len(original_jpeg) * 3 // 4, 2048)], rng))
        text = folder / "partial.txt"
        plain = gen.text(rng, 4 << 20)
        text.write_bytes(gen.encrypt(plain, gen.regions("percent-spread", len(plain), rng), rng))
        exact = folder / "footer.txt"
        exact.write_bytes(gen.medusa_like(gen.text(rng, 4 << 20), 6, rng)[0])
        zip_source = folder / "partial.odt"
        original_zip = gen.make_zip(rng, odf=True, n=240)[0]
        zip_source.write_bytes(gen.encrypt(original_zip, [(0, 4096), (80_000, 2048)], rng))
        db = folder / "partial.sqlite"
        original_db = gen.make_sqlite(rng, rows=8000)[0]
        db.write_bytes(gen.encrypt(original_db, [(p, 4096) for p in range(20_480, len(original_db), 131_072)], rng))
        results = []
        for workload, sources in (("damaged PNG and JPEG", [png, jpeg]),
                                  ("text with inferred and footer-declared damage", [text, exact]),
                                  ("damaged ODF archive", [zip_source]),
                                  ("damaged SQLite database", [db])):
            _, expected = command(folder, sources, "python")
            _, actual = command(folder, sources, "rust")
            assert actual == expected, (workload, "CLI report or recovered bytes differ")
            _, reports = command(folder, sources, "python", identify=True)
            _, native_reports = command(folder, sources, "rust", identify=True)
            assert reports == native_reports, (workload, "identify report differs")
            assert {f"{p.stem}.salvaged{p.suffix}" for p in sources} <= set(actual[-1])
            if sources[0] == text:
                by_name = {Path(r["input"]).name: r for r in json.loads(actual[-1]["salvage-report.json"])}
                assert by_name[exact.name]["known_encrypted_regions"]
                assert by_name[text.name]["damaged_runs"] > 0
                for fill in ("zero", "drop"):
                    assert command(folder, sources, "python", fill=fill)[1] == command(
                        folder, sources, "rust", fill=fill)[1]
            print(workload + ": recovered bytes, reports, and deterministic manifests match.")
            if not args.repeats:
                continue
            engines = ("python", "python_reference", "rust") if kernels.HAVE_NATIVE else ("python", "rust")
            samples = {engine: [] for engine in engines}
            for i in range(args.repeats):
                for engine in engines if i % 2 == 0 else reversed(engines):
                    elapsed, actual = command(folder, sources, engine)
                    assert actual == expected
                    samples[engine].append(round(elapsed, 4))
            median = {engine: statistics.median(times) for engine, times in samples.items()}
            print(median, "ms")
            results.append(dict(workload=workload, input_bytes=sum(p.stat().st_size for p in sources),
                                median_ms=median, samples_ms=samples))
        if args.output:
            report = dict(platform=platform.platform(), python=platform.python_version(),
                          repeats=args.repeats, workloads=results)
            args.output.write_text(json.dumps(report, indent=2) + "\n")


if __name__ == "__main__":
    main()
