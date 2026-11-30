"""Compare Rust and Python PDF salvage through the Python CLI."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import platform
import random
import statistics
import tempfile
from unittest.mock import patch
import zlib

from salvage import command, gen, kernels
from amanecer.salvage import pdf


def object_bytes(number, body, generation=0):
    return b"%d %d obj\n" % (number, generation) + body + b"\nendobj\n"


def stream_bytes(dictionary, payload):
    return b"<< " + dictionary + b" >>\nstream\r\n" + payload + b"\rendstream"


def structural_fixture():
    flate = zlib.compress(b"BT (surviving stream) Tj ET")
    return b"".join((
        b"%PDF-1.7\n",
        object_bytes(1, b"<< /Type /Catalog /Pages 2 0 R >>"),
        object_bytes(2, b"<< /Type /Pages /Kids [] /Count 0 >>"),
        object_bytes(3, stream_bytes(b"/Length 4 7 R /Filter /FlateDecode", flate)),
        object_bytes(4, str(len(flate)).encode(), generation=7),
        object_bytes(5, stream_bytes(b"/Length %d /Filter /FlateDecode" % len(flate), flate[:-1] + bytes([flate[-1] ^ 1]))),
        object_bytes(6, stream_bytes(b"/Length 1", b"abc")),
        object_bytes(7, stream_bytes(b"/Length 64", bytes(range(64)))),
        object_bytes(8, stream_bytes(b"/Length 3 /Filter [/FlateDecode /DCTDecode]", b"abc")),
        object_bytes(8, b"<< /Revision (literal with [ and << and \\) ) >>", generation=1),
        b"9 0 obj\n<< /Broken 1 >>\n",
        b"10\v00001\fobj\n<< /Length 0 >>\nendobj\n",
        object_bytes(11, b"<<< marker with overlapping delimiters >>"),
        object_bytes(12, b"<< /Latest good >>"),
        object_bytes(13, b"<< /Broken [ >>"),
        b"12 1 obj\n<< /Latest missing its end >>",
        b"\n%%EOF\n",
    ))


def check_binding():
    import amanecer_engine as engine

    original = structural_fixture()
    expected = pdf._python_objects(original)
    _count, _numbers, kept, lost, framing = expected
    assert kept[3][2] == zlib.compress(b"BT (surviving stream) Tj ET")
    assert kept[8][0] == kept[10][0] == 1
    assert framing == [8]
    assert lost == {
        5: "stream does not inflate",
        6: "stream length does not match",
        7: "unfiltered stream holds random bytes",
        9: "no endobj",
        12: "no endobj",
        13: "object syntax damaged",
    }
    assert kept[12][1].strip() == b"<< /Latest good >>"

    source = original.replace(b"/Length 1 >>", b"/Length 100000000000000000000000000000000000000 >>")
    assert engine.salvage_pdf_objects(source, pdf.looks_random) is None
    with (
        patch.dict("os.environ", AMANECER_IMPL="rust", AMANECER_NATIVE="1"),
        patch.object(engine, "salvage_pdf_objects", wraps=engine.salvage_pdf_objects) as native_call,
    ):
        assert pdf._validated_objects(original) == expected
        native_call.assert_called_once()
        assert pdf._validated_objects(source) == pdf._python_objects(source)
        assert native_call.call_count == 2

    rng = random.Random(495)
    cases = [b"", b"7 0 obj\nendstream\nendobj", b"11111111111 0 obj\nendobj\n2 0 obj\nendobj"]
    large_stream = zlib.compress(b"repeated Flate payload" * 150_000)
    with_dictionary = zlib.compressobj(zdict=b"Flate")
    needs_dictionary = with_dictionary.compress(b"Flate Flate") + with_dictionary.flush()
    flate_cases = [large_stream, large_stream[:-1], large_stream + b"\x00", needs_dictionary]
    sample = zlib.compress(gen.text(rng, 1024))
    for _ in range(64):
        corrupted = bytearray(sample)
        corrupted[rng.randrange(len(corrupted))] ^= 1 << rng.randrange(8)
        flate_cases.append(bytes(corrupted))
    for payload in flate_cases:
        cases.append(object_bytes(1, stream_bytes(b"/Length %d /Filter /FlateDecode" % len(payload), payload)))
    for pattern in (*gen.PATTERNS, "full"):
        source, _ = gen.make_pdf(rng, pages=15)
        for start in (0, len(source) // 3):
            damage = gen.regions(pattern, len(source), rng, start=start)
            cases.append(gen.encrypt(source, damage, rng))
    alphabet = b"\x00\x0a\x0d\x0b\xff()\\[]<><>/ LengthDecode0123"
    for _ in range(256):
        body = bytes(rng.choice(alphabet) for _ in range(rng.randrange(256)))
        cases.append(object_bytes(1, body) + object_bytes(2, b"12"))
    for index, data in enumerate(cases):
        assert engine.salvage_pdf_objects(data, pdf.looks_random) == pdf._python_objects(data), index


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repeats", type=int, default=0)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if args.repeats < 0 or (args.output and not args.repeats):
        parser.error("--output requires positive --repeats")
    check_binding()
    with tempfile.TemporaryDirectory(prefix="amanecer-salvage-pdf-") as tmp:
        folder = Path(tmp)
        rng = random.Random(474)
        original, _ = gen.make_pdf(rng, pages=1000)
        damaged = folder / "partial.pdf"
        length = len(original)
        ranges = [(start, 256) for start in range(length // 4, length - 256, 2017)]
        damaged.write_bytes(gen.encrypt(original, ranges, rng))
        structural = folder / "structure.pdf"
        structural.write_bytes(structural_fixture())
        sources = [damaged, structural]
        _, expected = command(folder, sources, "python")
        _, actual = command(folder, sources, "rust")
        assert actual == expected
        assert {"partial.salvaged.pdf", "structure.salvaged.pdf"} <= set(actual[-1])
        assert command(folder, sources, "python", identify=True)[1] == command(
            folder, sources, "rust", identify=True)[1]
        by_name = {Path(r["input"]).name: r for r in json.loads(actual[-1]["salvage-report.json"])}
        assert 0 < by_name[damaged.name]["pages_placeholder"] < by_name[damaged.name]["pages_kept"]
        assert by_name[structural.name]["framing_checked_only"] == [8]
        print("PDF objects, recovered bytes, reports, and deterministic manifests match.")
        if not args.repeats:
            return
        engines = ("python", "python_reference", "rust") if kernels.HAVE_NATIVE else ("python", "rust")
        samples = {engine: [] for engine in engines}
        for i in range(args.repeats):
            for engine in engines if i % 2 == 0 else reversed(engines):
                elapsed, actual = command(folder, sources, engine)
                assert actual == expected
                samples[engine].append(round(elapsed, 4))
        median = {engine: statistics.median(times) for engine, times in samples.items()}
        print(median, "ms")
        if args.output:
            workload = dict(workload="partly damaged PDF and structural PDF edge cases",
                            input_bytes=sum(p.stat().st_size for p in sources),
                            median_ms=median, samples_ms=samples)
            result = dict(platform=platform.platform(), python=platform.python_version(),
                          repeats=args.repeats, workloads=[workload])
            args.output.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
