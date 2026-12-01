"""Differential checks and benchmarks for Rust recovery content operations."""

import argparse
import csv
import hashlib
import io
import json
import os
from pathlib import Path
import platform
import random
import statistics
import struct
import sys
import tempfile
import time
import warnings
import zipfile
import zlib

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from amanecer.core.signatures import MAGIC, TAIL, TEXT, is_text, signature_check  # noqa: E402
from amanecer.core.safepath import safe_parts  # noqa: E402
from amanecer.fs import files, ntfs  # noqa: E402
from amanecer.fs.deleted import Allocation, DeletedFile, content_checks, verdict  # noqa: E402
from amanecer.fs.deleted.cli import _row, write_inventory  # noqa: E402
from amanecer_engine import (check_file_extents, choose_deleted_verdict, choose_guest_verdict,
                             copy_file_extents, decode_ntfs_compressed, deleted_inventory_json,
                             measure_deleted_file, recovery_content, recovery_csv,
                             recovery_path_parts)  # noqa: E402


def png_chunk(kind, data):
    return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))


def png_image(extra=b""):
    # One independently generated grayscale pixel and optional ancillary data.
    head = png_chunk(b"IHDR", struct.pack(">2I5B", 1, 1, 8, 0, 0, 0, 0))
    pixel = png_chunk(b"IDAT", zlib.compress(b"\x00\x80"))
    return b"\x89PNG\r\n\x1a\n" + head + pixel + extra + png_chunk(b"IEND", b"")


class Nonseekable(io.BytesIO):
    def seek(self, *_args):
        raise OSError("this stream is not seekable")


def zipped(data, *, duplicate=False, comment=False, descriptor=False, method=zipfile.ZIP_DEFLATED):
    raw = Nonseekable() if descriptor else io.BytesIO()
    with zipfile.ZipFile(raw, "w", compression=method) as out:
        out.writestr("embedded.dat", data)
        if duplicate:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", UserWarning)
                out.writestr("embedded.dat", data[::-1])
        if comment:
            out.comment = b"created by the recovery oracle"
    return raw.getvalue()


def fragments(data):
    midpoint = len(data) // 2
    physical = data[midpoint:] + bytes(47) + data[:midpoint]
    return (lambda offset, count: physical[offset:offset + count]), [
        (0, midpoint, len(data) - midpoint + 47),
        (midpoint, len(data) - midpoint, 0),
    ]


def checksum_cases():
    png = png_image()
    damaged = bytearray(png)
    damaged[20] ^= 1
    data = bytes(range(256)) * 64
    archive = zipped(data)
    bad_zip = bytearray(zipped(data, method=zipfile.ZIP_STORED))
    bad_zip[50] ^= 1
    missing_eocd = archive[:-22] + bytes(22)
    incomplete_eocd = archive[:-16]
    cases = [
        ("png", png, (True, True)),
        ("png", bytes(damaged), (False, False)),
        ("png", png + b"tail", (True, False)),
        ("png", png[:-3], (False, False)),
        ("docx", archive, (True, True)),
        ("zip", bytes(bad_zip), (False, False)),
        ("zip", missing_eocd, (False, False)),
        ("zip", incomplete_eocd, (False, False)),
        ("zip", b"PK\x03\x04", (False, False)),
        ("zip", zipped(data, descriptor=True), (True, True)),
        ("zip", zipped(data, comment=True), (True, False)),
        ("zip", zipped(data, duplicate=True), (True, True)),
        ("zip", zipped(data, method=zipfile.ZIP_BZIP2), (True, True)),
    ]
    for ext, data, expected in cases:
        read, runs = fragments(data)
        if ext == "zip" and (not expected[0] or b"created by the recovery oracle" in data):
            assert check_file_extents(read, runs, len(data), False) == expected
        for mode in ("python", "rust"):
            os.environ["AMANECER_IMPL"] = mode
            assert files.extent_checksums(read, runs, len(data), ext) == expected, (ext, mode, expected)
    for ext, data in (("png", png), ("zip", archive), ("zip", zipped(data, descriptor=True))):
        read, runs = fragments(data)
        assert check_file_extents(read, runs, len(data), ext == "png") == (True, True)
        evidence = DeletedFile(f"/resident.{ext}", len(data), runs, assumed=True)
        alloc = Allocation(0, 512, b"\xff" * 32, 256)
        assert verdict(read, evidence, alloc).status == "intact (checksums)"


def lznt1_chunk(byte):
    # One literal followed by a distance-one reference that fills a 4 KiB chunk.
    return struct.pack("<HBBH", 0xb003, 2, byte, 4092)


def compression_case():
    physical = (lznt1_chunk(65) + lznt1_chunk(66)).ljust(4096, b"\0") + b"C" * 8192
    read = lambda offset, count: physical[offset:offset + count]
    runs = [(0, 4096, 0), (4096, 4096, None), (8192, 8192, 4096), (16384, 8192, None)]
    expected = b"A" * 4096 + b"B" * 4096 + b"C" * 8192 + bytes(8192)
    assert decode_ntfs_compressed(read, runs, len(expected), 8192) == expected
    for mode in ("python", "rust"):
        os.environ["AMANECER_IMPL"] = mode
        assert ntfs.decode_compressed(read, runs, len(expected), 8192) == expected
        corrupt = struct.pack("<HBB", 0xb001, 1, 0xff)
        padded = corrupt.ljust(4096, b"\0")
        try:
            ntfs.decode_compressed(lambda o, n: padded[o:o + n], [(0, 4096, 0)], 8192, 8192)
        except ValueError as e:
            assert str(e) == "truncated LZNT1 token"
        else:
            raise AssertionError("truncated token was accepted")


def extraction_case(root):
    physical = b"ABCDEFG"
    read = lambda offset, count: physical[offset:offset + count]
    runs = [(10, 9, 3), (0, 3, 0), (3, 7, None)]
    want = b"ABC" + bytes(7) + b"DEFG"
    with (root / "native.raw").open("xb") as output:
        assert copy_file_extents(read, output, runs, len(want))
    for mode in ("python", "rust"):
        os.environ["AMANECER_IMPL"] = mode
        path = root / f"{mode}.raw"
        with path.open("xb") as output:
            files.copy_mapped_runs(output, read, runs, len(want))
        assert path.read_bytes() == want


def allocation_cases():
    rng = random.Random(21)
    for _ in range(300):
        origin, unit, count = rng.randrange(32), rng.randrange(1, 48), rng.randrange(128)
        bits = rng.randbytes(rng.randrange(17))
        allocation = Allocation(origin, unit, bits, count)
        size = rng.randrange(2000)
        runs = [(rng.randrange(2200), rng.randrange(666), rng.choice((None, rng.randrange(3000))))
                for _ in range(8)]
        lengths = [(max(0, min(length, size - start)), source) for start, length, source in runs
                   if source is not None]
        want = (sum(n for n, _ in lengths),
                sum(allocation.allocated_bytes(source, n) for n, source in lengths))
        assert measure_deleted_file(runs, size, (origin, unit, bits, count)) == want
    # Ranges a stale record can name: at the end of the address space, and from inside the
    # map to far past it.
    top = (1 << 64) - 1
    for runs, size, allocation in (
        ([(0, 1000, top - 10)], 1000, Allocation(0, 4096, b"\xff", 8)),
        ([(0, 1000, top - 10)], 1000, Allocation(top - 4095, 4096, b"\x01", 1)),
        ([(0, 40000, 6001)], 40000, Allocation(4096, 4096, b"\x02", 8)),
        ([(0, top, 1)], top, Allocation(4096, 1 << 62, b"\x03", 2)),
        ([(0, top, 0)], top, Allocation(0, 1, b"\xa5", 8)),
    ):
        want = (sum(n for _, n, _ in runs),
                sum(allocation.allocated_bytes(source, n) for _, n, source in runs))
        assert measure_deleted_file(runs, size, (allocation.origin, allocation.unit, allocation.bm,
                                                 allocation.n)) == want, (runs, want)


def verdict_cases():
    os.environ["AMANECER_IMPL"] = "python"
    human = "the report contains mixed-case text and numbers 12345\r\n" * 4
    rng = random.Random(42)
    samples = [human.encode(), human.encode("utf-16"), b"\xfe\xff" + human.encode("utf-16-be"),
               b"\xff" * 200, bytes(210), b"valid\0text"]
    samples.extend(rng.randbytes(n) for n in (1, 32, 63, 64, 100, 512))
    for ext, prefixes in MAGIC.items():
        for prefix in (*prefixes, b"BAD!"):
            # Keep checksum layouts untiled here so this exercise isolates the signature.
            trailer = TAIL.get(ext, (0, b""))[1]
            evidence = prefix.ljust(511, b"x") + trailer
            read = lambda o, n: evidence[o:o + n].ljust(n, b"\0")
            runs = [(0, 2, 0)]
            expected = content_checks(read, f"a.{ext}", len(evidence), runs)
            native = recovery_content(read, runs, len(evidence), ext, False)
            assert (native[4], native[0], native[1], native[3]) == expected, (ext, prefix)
            guest_sig = signature_check(ext, evidence[:512])
            native_guest = recovery_content(read, runs, len(evidence), ext, True)
            assert native_guest[0] == (guest_sig is not None)
            assert native_guest[4] == (["signature"] if guest_sig is False else [])
    for ext in TEXT | {"doc", "xls", "ppt", "msg"}:
        for sample in samples:
            read = lambda o, n: sample[o:o + n].ljust(n, b"\0")
            native = recovery_content(read, [(0, len(sample), 0)], len(sample), ext, True)
            sig = signature_check(ext, sample)
            expected = ["text"] if ext in TEXT and not is_text(sample) else []
            if sig is False:
                expected.append("signature")
            assert native == (sig is not None, False, False, False, expected), (ext, sample)

    pdf = b"%PDF-" + b"abcde" * 128 + b"%%EOF"
    png = png_image()
    for extension, data in (("pdf", pdf), ("png", png), ("zip", zipped(pdf))):
        raw = data.ljust(max(512, len(data)), b"\0")
        read = lambda o, n: raw[o:o + n].ljust(n, b"\0")
        size = len(data)
        cases = (DeletedFile(f"/hi.{extension}", size, [(0, size, 0)]),
                 DeletedFile(f"/hi.{extension}", size, [(0, size, 0)], assumed=True),
                 DeletedFile(f"/hi.{extension}", size, [(0, 4, 0)]),
                 DeletedFile("resident.txt", 4, [], resident=b"test"),
                 DeletedFile("resident.txt", 5, [], resident=b"test"),
                 DeletedFile("resident.txt", 4, [], resident=b"test", resident_state="torn"),
                 DeletedFile("resident.txt", 4, [], resident=b"test", resident_state="reallocated"),
                 DeletedFile("name-only.txt", 4, [], name_only=True),
                 DeletedFile("overclaimed.txt", 67 << 20, [(0, 2, 0)]),
                 DeletedFile("empty.txt", 0, []))
        for item in cases:
            for alloc in (None, Allocation(0, 512, b"\xff", 8)):
                expected = verdict(read, item, alloc)
                bitmap = None if alloc is None else (alloc.origin, alloc.unit, alloc.bm, alloc.n)
                resident = None if item.resident is None else len(item.resident)
                located, overwritten, failed, status = choose_deleted_verdict(
                    read, item.path, item.size, item.extents,
                    (resident, item.assumed, item.name_only, item.resident_state), bitmap)
                assert (round(located, 4), round(overwritten, 4), failed, status) == (
                    expected.located, expected.overwritten, expected.checks_failed, expected.status)
    # Records a damaged volume can hold: content placed at the end of the address space, and
    # overlapping extents that add up to more than 64 bits. Each gets the reference's verdict.
    edge, top = (1 << 64) - 11, (1 << 64) - 1
    read = lambda o, n: bytes(n)
    hostile = [(DeletedFile(f"/edge.{extension}", 1000, [(0, 1000, edge)]), alloc)
               for extension in ("bin", "pdf", "png", "txt", "zip")
               for alloc in (None, Allocation(0, 4096, b"\xff", 8))]
    hostile += [(DeletedFile("/twice.bin", top, [(0, top, 0), (0, top, 0)]), alloc)
                for alloc in (None, Allocation(0, 4096, b"\xff", 8))]
    for item, alloc in hostile:
        expected = verdict(read, item, alloc)
        bitmap = None if alloc is None else (alloc.origin, alloc.unit, alloc.bm, alloc.n)
        native = choose_deleted_verdict(read, item.path, item.size, item.extents, (None, False, False, ""), bitmap)
        assert native is not None, item
        located, overwritten, failed, status = native
        assert (round(located, 4), round(overwritten, 4), failed, status) == (
            expected.located, expected.overwritten, expected.checks_failed, expected.status), item
    for stored, unconf, wrap, stale, checks, expected in (
        (0, False, False, False, (True, False, False, False, True), "lost"),
        (0.5, False, False, False, (True, False, False, False, False), "partial"),
        (1, False, False, False, (True, False, False, False, True), "damaged"),
        (1, True, False, False, (True, True, True, True, False), "intact (checksums)"),
        (1, True, False, True, (True, True, True, True, False), "intact (older version)"),
        (1, True, False, False, (True, True, True, False, False), "unconfirmed"),
        (1, False, True, False, (True, True, False, False, False), "unconfirmed"),
        (1, False, False, False, (True, True, False, False, False), "intact"),
        (1, False, False, False, (True, False, False, False, False), "complete (unchecked)"),
    ):
        assert choose_guest_verdict(stored, unconf, wrap, stale, len(pdf), checks) == expected


def report_cases(root):
    rows = [[], [""], ["a,\nb\r", '"quoted"', "a\0b", "emoji 🧩"], ["1", "True", ""]]
    reference = io.StringIO(newline="")
    csv.writer(reference).writerows(rows)
    assert recovery_csv(rows) == reference.getvalue().encode()
    inventory = {
        "0x20": [],
        "0x0": [dict(path="/🧩/\r\n\"a\0", size=(1 << 64) - 1, located=0.0001, overwritten=-0.0,
                     checks_failed=["signature"], status="damaged", source="mft", ident="1",
                     assumed=False, notes=["l'art", "日本語"], block_size=4096,
                     extents=[dict(file_offset=0, length=5, volume_offset=-4096, first_block=-1, block_count=1),
                              dict(file_offset=5, length=(1 << 64) - 6, volume_offset=None, first_block=None,
                                   block_count=None)],
                     times=[dict(source="$FILE_NAME", field="created", value="1601-01-01T00:00:00.0000001Z",
                                 zone="UTC", raw="0100000000000000", resolution="100 ns", note=None),
                            dict(source="inode", field="created", value=None, zone=None, raw=None,
                                 resolution=None, note="not recorded: the inode has no creation-time field")]),
                dict(path="/ledger", size=None, located=0.0, overwritten=0.0, checks_failed=[], status="lost",
                     source="dirent", ident="inode:0", assumed=False, notes=[], block_size=1024, extents=[],
                     times=[])],
    }
    expected = json.dumps(inventory, ensure_ascii=False, indent=1).encode()
    assert deleted_inventory_json([(k, [_row(v) for v in values])
                                   for k, values in inventory.items()]) == expected
    for mode in ("python", "rust"):
        os.environ["AMANECER_IMPL"] = mode
        path = root / f"{mode}.csv"
        files.write_csv_report(path, rows[0], iter(rows[1:]))
        assert path.read_bytes() == reference.getvalue().encode()
        path = root / f"{mode}.json"
        write_inventory(path, inventory)
        assert path.read_bytes() == expected.replace(b"\n", os.linesep.encode("ascii"))


def path_cases():
    paths = [
        "", "...", "../..", "//.././ROOT/C:/Documents/report", r"C:\Temp\AUX.txt",
        "  NUL  .txt. ", "CONIN$/ConOut$.zip/com¹.doc/lpt³", "a\0b\tc\n99\x7f",
        " .bashrc.  ", "." * 220 + "name", "prefix." + "版" * 100, "𐀀" * 80 + ".pdf",
        "a" * 200, "a" * 201, "basename" * 50 + "." + "b" * 31,
        "basename" * 50 + "." + "b" * 32, "十/十二\\十三",
    ]
    rng = random.Random(41)
    alphabet = " ./\\:*?<>\0\x1f\t!.xCō十🧩１２𐀀"
    paths += ["".join(rng.choices(alphabet, k=rng.randrange(205))) for _ in range(180)]
    for separators in ("/", "/\\", "⊥.", "[\\"):
        for path in paths:
            os.environ["AMANECER_IMPL"] = "python"
            expected = safe_parts(path, seps=separators)
            assert recovery_path_parts(path, separators) == expected, (path, separators, expected)
            os.environ["AMANECER_IMPL"] = "rust"
            assert safe_parts(path, seps=separators) == expected
            assert all(0 < len(part.encode()) <= 200 and part not in (".", "..") for part in expected)
    for mode in ("python", "rust"):
        os.environ["AMANECER_IMPL"] = mode
        assert safe_parts("/tmp/\ud800.exe") == ["tmp", "_.exe"]


def timings(name, fn, expected, repeats):
    samples = {"python": [], "rust": []}
    for i in range(repeats + 1):
        for mode in (("python", "rust") if i % 2 == 0 else ("rust", "python")):
            os.environ["AMANECER_IMPL"] = mode
            start = time.perf_counter()
            result = fn()
            elapsed = time.perf_counter() - start
            assert result == expected, (name, mode)
            if i:
                samples[mode].append(round(elapsed * 1000, 4))
    return dict(workload=name, median_ms={m: statistics.median(v) for m, v in samples.items()}, samples_ms=samples)


def benchmark(root, repeats):
    mib = 1 << 20
    data = random.Random(91).randbytes(16 * mib)
    rows = []
    png = png_image(png_chunk(b"tEXt", b"Comment\0" + b"X" * (16 * mib)))
    for label, media, extension in (("PNG checksums, 16 MiB", png, "png"),
                                    ("ZIP checksums, 16 MiB deflated", zipped(data), "zip")):
        read, runs = fragments(media)
        rows.append(timings(label, lambda: files.extent_checksums(read, runs, len(media), extension),
                            (True, True), repeats))
    packet = (lznt1_chunk(65) + lznt1_chunk(66)).ljust(4096, b"\0")
    runs = [(i * 8192, 4096, 0) for i in range(512)]
    expected = (b"A" * 4096 + b"B" * 4096) * 512
    rows.append(timings("LZNT1 recovery, 4 MiB logical",
                        lambda: ntfs.decode_compressed(lambda o, n: packet[o:o + n], runs, len(expected), 8192),
                        expected, repeats))
    extent_size = 256 * mib
    bitmap = random.Random(125).randbytes(extent_size // 4096 // 8)
    allocation = Allocation(0, 4096, bitmap, extent_size // 4096)
    evidence = DeletedFile("large.bin", extent_size, [(0, extent_size, 0)])
    os.environ["AMANECER_IMPL"] = "python"
    verdict_work = lambda: verdict(lambda _offset, n: bytes(n), evidence, allocation)
    wanted = verdict_work()
    rows.append(timings("Deleted-file coverage, 256 MiB bitmap-backed extent", verdict_work, wanted, repeats))
    read, runs = fragments(data)
    runs = [(offset + (mib if i else 0), n, source) for i, (offset, n, source) in enumerate(runs)]
    length = len(data) + mib + (2 << 20)
    output = root / "timed.raw"

    def extract():
        with output.open("xb") as fd:
            files.copy_mapped_runs(fd, read, runs, length)

    # Hashing and removal run after the timed copy. Use the same output destination
    # and verify independent expected bytes in every iteration.
    samples = {"python": [], "rust": []}
    midpoint = len(data) // 2
    want = hashlib.sha256(data[:midpoint] + bytes(mib) + data[midpoint:] + bytes(2 << 20)).digest()
    for i in range(repeats + 1):
        for mode in (("python", "rust") if i % 2 == 0 else ("rust", "python")):
            os.environ["AMANECER_IMPL"] = mode
            start = time.perf_counter()
            extract()
            elapsed = (time.perf_counter() - start) * 1000
            assert hashlib.sha256(output.read_bytes()).digest() == want
            output.unlink()
            if i:
                samples[mode].append(round(elapsed, 4))
    rows.append(dict(workload="Sparse extent-writer path, 16 MiB mapped",
                     median_ms={m: statistics.median(v) for m, v in samples.items()}, samples_ms=samples))

    count = 10_000
    header = ["path", "size", "located", "overwritten", "status"]
    inventory = {"0x0": [
        dict(path=f'/Documents/Disk evidence, set {i % 15}/Example "{i}".pdf', size=18432 + i,
             located=1.0, overwritten=0.0123, checks_failed=[], status="partial",
             source="mft", ident=str(i + 32), assumed=False, notes=["allocation map available"])
        for i in range(count)
    ]}
    csv_rows = [[row[key] for key in header] for row in inventory["0x0"]]
    reference = io.StringIO(newline="")
    csv.writer(reference).writerows([header, *csv_rows])

    for name, destination, write, expected in (
        ("Deleted-file CSV, 10,000 records", root / "timed.csv",
         lambda path: files.write_csv_report(path, header, csv_rows), reference.getvalue().encode()),
        ("Deleted-file JSON, 10,000 records", root / "timed.json",
         lambda path: write_inventory(path, inventory),
         json.dumps(inventory, indent=1, ensure_ascii=False).replace("\n", os.linesep).encode()),
    ):
        samples = {"python": [], "rust": []}
        for i in range(repeats + 1):
            for mode in (("python", "rust") if i % 2 == 0 else ("rust", "python")):
                os.environ["AMANECER_IMPL"] = mode
                start = time.perf_counter()
                write(destination)
                elapsed = (time.perf_counter() - start) * 1000
                assert destination.read_bytes() == expected
                destination.unlink()
                if i:
                    samples[mode].append(round(elapsed, 4))
        rows.append(dict(workload=name,
                         median_ms={m: statistics.median(v) for m, v in samples.items()}, samples_ms=samples))
    return dict(platform=platform.platform(), python=platform.python_version(), repeats=repeats, workloads=rows)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--repeats", type=int, default=0)
    args = parser.parse_args()
    if args.repeats < 0 or (args.output and args.repeats == 0):
        parser.error("--output requires positive --repeats")
    os.environ["AMANECER_NATIVE"] = "1"
    with tempfile.TemporaryDirectory(prefix="amanecer-content-") as directory:
        root = Path(directory)
        checksum_cases()
        compression_case()
        allocation_cases()
        extraction_case(root)
        verdict_cases()
        report_cases(root)
        path_cases()
        print("Recovery evidence, verdicts, reports, output paths, LZNT1 output and sparse file bytes match")
        if args.repeats:
            report = benchmark(root, args.repeats)
            for row in report["workloads"]:
                print(row["workload"], row["median_ms"], "ms")
            if args.output:
                args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
