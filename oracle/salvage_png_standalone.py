"""Compare standalone PNG repair, verified recovery, and manifest bytes with the Python CLI."""

from __future__ import annotations

import argparse
import importlib.util
import json
from pathlib import Path
import platform
import random
import statistics
import struct
import tempfile
import zlib

from salvage_standalone import command, gen
from amanecer.salvage.images import PNG_SIG, png_chunks


def filtered_header(width, height, depth=8, channels=0, interlace=0):
    return struct.pack(">IIBBBBB", width, height, depth, channels, 0, 0, interlace)


def repeated_key_fixture(rng):
    width, height = 96, 64
    period = 192
    first = 64
    raw = bytearray(rng.randbytes((width + 1) * height))
    # The single stored DEFLATE block starts 7 bytes into IDAT, at absolute offset 48.
    for offset in range(first - 48, len(raw) - 64, period):
        raw[offset:offset + 64] = bytes(64)
    for i in range(0, len(raw), width + 1):
        raw[i] = 0
    original = (PNG_SIG + gen._png_chunk(b"IHDR", filtered_header(width, height))
                + gen._png_chunk(b"IDAT", zlib.compress(raw, 0)) + gen._png_chunk(b"IEND", b""))
    assert original[first:first + 64] == bytes(64)
    key = rng.randbytes(64)
    damage = [(offset, min(len(key), len(original) - offset)) for offset in range(first, len(original), period)]
    encrypted = gen.encrypt(original, damage, rng, reuse_key=key)
    return original, encrypted


def fixtures(folder):
    rng = random.Random(77869)
    tree = folder / "images"
    (tree / "nested").mkdir(parents=True)
    original, raw, row = gen.make_png(rng, w=1024, h=1024, idat=4096)
    chunks, _ = png_chunks(original)
    idat = [entry for entry in chunks if entry[1] == b"IDAT"]
    crop = gen.encrypt(original, [(idat[len(idat) * 3 // 4][0] + 32, 3000)], rng)
    (tree / "crop.png").write_bytes(crop)
    parted = bytearray(original)
    offset = idat[-1][0]
    parted[offset:offset + 4] = b"\xff" * 4
    (tree / "resync.png").write_bytes(parted)
    (tree / "nested" / "prefix").write_bytes(b"FIDEL.CA" + bytes(1016) + original + b"LYNX" + bytes(112))
    (tree / "nested" / "text.txt").write_bytes(b"text beside the PNG\n")
    (tree / "nested" / "jpeg.jpg").write_bytes(gen.make_jpeg(rng, scan=20 << 10))
    expected, encoded = repeated_key_fixture(rng)
    (tree / "reuse.png").write_bytes(encoded)
    return tree, raw, row, expected


def compare(folder, binary, sources, options=(), status=0):
    _, expected = command(folder, binary, sources, "python", extra=options, status=status)
    _, actual = command(folder, binary, sources, "standalone", extra=options, status=status)
    if actual != expected:
        ours = json.loads(actual[-1]["salvage-report.json"])
        theirs = json.loads(expected[-1]["salvage-report.json"])
        for left, right in zip(ours, theirs):
            assert left == right, (options, left, right)
        assert actual == expected, (options, "manifest, recovered bytes or report serialization differ")
    return actual


def verify_pixels(files, path, raw, row):
    chunks, _ = png_chunks(files[path])
    assert all(entry[3] for entry in chunks)
    height, = struct.unpack(">I", chunks[0][2][4:8])
    assert zlib.decompress(b"".join(entry[2] for entry in chunks if entry[1] == b"IDAT")) == raw[:height * row]
    return height


def failure_cases(folder, binary):
    rng = random.Random(710)
    original, raw, row = gen.make_png(rng, w=120, h=150)
    iend = gen._png_chunk(b"IEND", b"")
    compress = zlib.compress(raw)
    header = gen._png_chunk(b"IHDR", filtered_header(120, 150, channels=2))
    interlaced = gen._png_chunk(b"IHDR", filtered_header(120, 150, channels=2, interlace=1))
    (folder / "bad-signature.png").write_bytes(bytes(1024))
    (folder / "bad-checksum.png").write_bytes(PNG_SIG + header + gen._png_chunk(b"IDAT", compress[:-1] + bytes([compress[-1] ^ 1])) + iend)
    (folder / "bad-interlace.png").write_bytes(PNG_SIG + interlaced + gen._png_chunk(b"IDAT", compress[:8192]) + iend)
    first = next(chunk[0] for chunk in png_chunks(original)[0] if chunk[1] == b"IDAT")
    (folder / "first-idat.png").write_bytes(gen.encrypt(original, [(first + 10, 1)], rng))
    (folder / "no-data.png").write_bytes(PNG_SIG + header + iend)
    (folder / "no-ihdr.png").write_bytes(PNG_SIG + gen._png_chunk(b"IDAT", compress) + iend)
    (folder / "medusa.png").write_bytes(gen.medusa_like(original, 5, rng)[0])
    sources = ["bad-signature.png", "bad-checksum.png", "bad-interlace.png", "first-idat.png", "no-data.png",
               "no-ihdr.png", "medusa.png"]
    result = compare(folder, binary, sources, ("--no-keystream",), status=3)
    reports = {Path(row["input"]).name: row for row in json.loads(result[-1]["salvage-report.json"])}
    assert reports["bad-checksum.png"]["reason"] == "no complete row decodes"
    assert reports["bad-interlace.png"]["reason"] == "interlaced image with damaged data: rows cannot be cut"
    assert reports["first-idat.png"]["reason"] == "the first image data chunk fails its CRC"
    assert reports["medusa.png"]["footer"]["family_row"] == "Medusa"
    (folder / "truncated.png").write_bytes(PNG_SIG + header + gen._png_chunk(b"IDAT", compress[:-1]))
    repaired = compare(folder, binary, ["truncated.png"], ("--format=png",))
    assert verify_pixels(repaired[-1], "truncated.salvaged.png", raw, row) == 150
    report, = json.loads(repaired[-1]["salvage-report.json"])
    assert report["logical_end"] is None and report["note"]
    (folder / "malformed.png").write_bytes(PNG_SIG + gen._png_chunk(b"IHDR", bytes(12)) + iend)
    _, (error, _) = command(folder, binary, ["malformed.png"], "standalone", status=2)
    assert "invalid PNG IHDR length" in error["error"]["message"]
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
    with tempfile.TemporaryDirectory(prefix="amanecer-salvage-png-") as tmp:
        folder = Path(tmp).resolve()
        tree, raw, row, expected = fixtures(folder)
        sources = [tree.name]
        baseline = compare(folder, binary, sources)
        files = baseline[-1]
        assert 0 < verify_pixels(files, "images/crop.salvaged.png", raw, row) < 1024
        assert 0 < verify_pixels(files, "images/resync.salvaged.png", raw, row) < 1024
        assert files["images/reuse.salvaged.png"] == expected
        reports = {Path(report["input"]).name: report for report in json.loads(files["salvage-report.json"])}
        assert reports["reuse.png"]["recovered_by_keystream_reuse"]
        assert reports["prefix"]["appended_trailer"]["length"] == 116
        uncorrected = compare(folder, binary, sources, ("--no-keystream",))
        assert "images/reuse.salvaged.png" not in uncorrected[-1]
        identify = compare(folder, binary, sources, ("--identify",))
        assert set(identify[-1]) == {"salvage-report.json", "output-safety.json"}
        failure_cases(folder, binary)
        print("Standalone PNG salvage matches recovered bytes, CRCs, rows, reports, and deterministic manifests.")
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
            workload = dict(workload="mixed tree with cropped, resynchronized and keystream-repaired PNG inputs",
                            input_bytes=size, median_ms=median, samples_ms=samples)
            report = dict(platform=platform.platform(), python=platform.python_version(),
                          zlib=zlib.ZLIB_RUNTIME_VERSION, repeats=args.repeats, workloads=[workload])
            args.output.write_text(json.dumps(report, indent=2) + "\n")


if __name__ == "__main__":
    main()
