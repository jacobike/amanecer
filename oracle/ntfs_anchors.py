"""Compare ordered NTFS guest anchors and fragmented recovery across engines."""

import argparse
from collections import defaultdict
import hashlib
from io import BytesIO
import json
from pathlib import Path
import platform
import statistics
import struct
import tempfile
import time
from unittest.mock import patch
import zipfile
import zlib

from ntfs_mft import filename_value, fixture, mft_record, nonresident_attr, ntfs, resident_attr
from recover_placement import fragmented_vdi, recover
from amanecer.fs.anchors import build_anchors, file_content_anchors
import amanecer_engine

TEXT_FILE = "café résumés.txt"
TEXT_CONTENT = b"The native anchor plan retains the data attribute and both names.\n" * 4

OBSERVE = """
import os, runpy
from pathlib import Path
import amanecer_engine
native = amanecer_engine.ntfs_guest_anchor_plan
content = amanecer_engine.guest_content_anchors
calls = content_calls = 0
def observed(*args):
    global calls
    result = native(*args)
    calls += bool(result)
    return result
def observed_content(*args):
    global content_calls
    result = content(*args)
    content_calls += bool(result)
    return result
amanecer_engine.ntfs_guest_anchor_plan = observed
amanecer_engine.guest_content_anchors = observed_content
try:
    runpy.run_module('amanecer', run_name='__main__')
finally:
    Path(os.environ['AMANECER_ORACLE_PLACEMENT']).write_text(f'{calls} {content_calls}')
"""


def guest_fixture(root):
    path, *_ = fixture(root)
    base = 8192
    disk = bytearray(base) + path.read_bytes()
    def read(offset, length):
        return bytes(disk[offset:offset + length]).ljust(length, b'\0')
    volume = ntfs.GuestVolume(read, base)
    cluster = volume.boot.cluster
    record = volume.boot.record_size
    sector = volume.boot.bytes_per_sector
    free = next(offset for offset, length in volume.free_extents() if length >= 12 * cluster)
    lcn = (free - base) // cluster
    bitmap = volume.record(0)
    mft_bitmap = next(attr for attr in bitmap.attrs if attr.type == ntfs.AT_BITMAP)
    bits = base + mft_bitmap.runs[0][1] * cluster
    assert volume.mft_offset(24) is not None and volume.mft_offset(25) is not None
    disk[bits + 3] |= 3

    def set_record(number, attrs, flags):
        offset = volume.mft_offset(number)
        disk[offset:offset + record] = mft_record(number, record, sector, attrs, flags=flags)

    def index_with(bitmap_attr):
        alloc = nonresident_attr(ntfs.AT_INDEX_ALLOCATION, "$I30", 0, lcn + 4, 4 * cluster)
        mapping_offset = struct.unpack_from("<H", alloc, 32)[0]
        alloc[mapping_offset + 1] = 4
        set_record(24, alloc + bitmap_attr, 3)

    names = (resident_attr(ntfs.AT_FILE_NAME, filename_value("C~1.TXT", 5, len(TEXT_CONTENT)), 0)
             + resident_attr(ntfs.AT_FILE_NAME, filename_value(TEXT_FILE, 5, len(TEXT_CONTENT)), 1))
    data = nonresident_attr(ntfs.AT_DATA, "", 0, lcn + 10, len(TEXT_CONTENT))
    set_record(25, names + data, 1)
    text_at = free + 10 * cluster
    disk[text_at:text_at + len(TEXT_CONTENT)] = TEXT_CONTENT
    for i in (0, 2):
        index_at = free + (4 + i) * cluster
        disk[index_at:index_at + 4] = b"INDX"
        struct.pack_into("<Q", disk, index_at + 16, i)
    disk[free + 8 * cluster] = 0b0101
    saved_mft_bitmap = bytes(disk[bits:bits + cluster])
    return disk, volume, index_with, (base, cluster, free, lcn, bits, saved_mft_bitmap, text_at)


def snapshot(rows, read):
    def predicates(anchor):
        data = read(anchor.vofs, anchor.length)
        blank = bytes(anchor.length)
        file_zero = b"FILE" + bytes(44)
        index_zero = b"INDX" + bytes(28)
        changed = data[:-1] + bytes([data[-1] ^ 1]) if data else data
        return [anchor.check(sample) for sample in (data, blank, changed, file_zero, index_zero)]
    return [(a.vofs, a.length, a.weight, a.kind, a.search, a.key, a.search_prefix, a.index,
             a.weak, a.specific, predicates(a)) for a in rows]


def anchor_fn(volume, guest_read, mapped, mode, max_records):
    with patch.dict("os.environ", AMANECER_IMPL=mode, AMANECER_NATIVE="1"):
        return build_anchors(guest_read, volume, max_records, mapped)


def named_index_bitmap():
    attr = resident_attr(ntfs.AT_BITMAP, b"\x05", 1)
    name = "$I30".encode("utf-16-le")
    attr[24:24] = name
    struct.pack_into("<I", attr, 4, len(attr))
    struct.pack_into("<BH", attr, 9, len(name) // 2, 24)
    struct.pack_into("<H", attr, 20, 24 + len(name))
    return attr


def check_anchors(root, repeats):
    disk, volume, index_with, offsets = guest_fixture(root)
    base, cluster, free, lcn, bits, saved_mft_bitmap, text_at = offsets
    read = volume.read_src
    reference_native = amanecer_engine.ntfs_guest_anchor_plan
    results = []
    for bitmap_name, bitmap in (
        ("resident index bitmap", named_index_bitmap()),
        ("nonresident index bitmap", nonresident_attr(ntfs.AT_BITMAP, "$I30", 0, lcn + 8, 1)),
        ("unreadable index bitmap", b""),
    ):
        index_with(bitmap)
        for map_name, mapped in (("no mapping callback", None), ("mapped", lambda *_: True),
                                 ("partly mapped", lambda offset, _: offset < base + 8 * cluster)):
            for mft_known in (True, False):
                disk[bits:bits + cluster] = saved_mft_bitmap if mft_known else bytes(cluster)
                with patch.object(amanecer_engine, "ntfs_guest_anchor_plan", wraps=reference_native) as spy:
                    python = anchor_fn(volume, read, mapped, "python", 200_000)
                    rust = anchor_fn(volume, read, mapped, "rust", 200_000)
                    assert spy.call_count == 1
                assert snapshot(rust, read) == snapshot(python, read), (bitmap_name, map_name, mft_known)
                assert [(a.vofs, a.kind) for a in rust[:2]] == [(base, "boot"), (base + volume.boot.volume_size, "boot-backup")]
                assert [a.vofs for a in rust if a.kind == "text" and a.vofs == text_at] == [text_at]
                offsets = [a.vofs for a in rust if a.kind == "indx" and free + 4 * cluster <= a.vofs < free + 8 * cluster]
                expected = range(4) if not bitmap else (0, 2)
                assert offsets == [free + (4 + i) * cluster for i in expected], (bitmap_name, offsets)
        for limit in (0, 3, 18, 25):
            assert snapshot(anchor_fn(volume, read, None, "rust", limit), read) == \
                snapshot(anchor_fn(volume, read, None, "python", limit), read)
    print("Native NTFS guest anchor ordering and predicates matched with allocated and unknown bitmaps")

    if repeats:
        index_with(nonresident_attr(ntfs.AT_BITMAP, "$I30", 0, lcn + 8, 1))
        disk[bits:bits + cluster] = saved_mft_bitmap
        known = snapshot(anchor_fn(volume, read, None, "python", 200_000), read)
        timings = defaultdict(list)
        for trial in range(repeats):
            for engine in ("python", "rust") if trial % 2 == 0 else ("rust", "python"):
                with patch.dict("os.environ", AMANECER_IMPL=engine, AMANECER_NATIVE="1"):
                    start = time.perf_counter()
                    rows = build_anchors(read, volume)
                    timings[engine].append(round((time.perf_counter() - start) * 1000, 5))
                assert snapshot(rows, read) == known
        results.append(report("NTFS guest anchor generation", timings, anchors=len(known)))
    return results


def report(workload, samples, **fields):
    medians = {engine: statistics.median(values) for engine, values in samples.items()}
    print(workload, "medians in ms", medians)
    return dict(workload=workload, median_ms=medians, samples_ms=samples, **fields)


def content_cases():
    zip_stream = BytesIO()
    with zipfile.ZipFile(zip_stream, "w", compression=zipfile.ZIP_STORED) as archive:
        archive.writestr("café.txt", b"A" * 96_000)
    zipped = zip_stream.getvalue()
    pdf = bytearray(8192)
    pdf[:8] = b"%PDF-1.7"
    pdf[100:110] = b"\v1 0 obj\n "
    xref = b"xref\n0 2\n0000000000 65535 f \n0000000100 00000 n \n"
    pdf[3500:3500 + len(xref)] = xref
    end = b"startxref\n3500\n%%EOF\n"
    pdf[-len(end):] = end

    def png_chunk(kind, data):
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))

    png = (b"\x89PNG\r\n\x1a\n" + png_chunk(b"IHDR", bytes(13))
           + png_chunk(b"tEXt", bytes(467)) + png_chunk(b"IDAT", bytes(64)) + png_chunk(b"IEND", b""))
    assert png[516:520] == b"IDAT"
    text = ("Evidence remains readable across guest boundaries.\r\n" * 24).encode("utf-16")
    return (
        ("café.ZIP", zipped, 4096, [0], ["magic:zip", "format:zip", "tail:zip"]),
        ("offset.pdf", bytes(pdf), 256, [0], ["magic:pdf", "format:pdf", "tail:pdf"]),
        ("xref.pdf", bytes(pdf), 256, [3500 // 256], ["magic:pdf", "format:pdf", "tail:pdf"]),
        ("chunk.png", png, 512, [1], ["magic:png", "format:png", "tail:png"]),
        ("old.doc", text, 512, [], ["magic:doc"]),
        ("body.CSV", text, 512, [], ["text"] * ((len(text) + 448) // 512)),
        ("nested.name.JPEG", b"\xff\xd8\xff" + b"\0" * 100 + b"\xff\xd9", 512, [], ["magic:jpeg", "tail:jpeg"]),
    )


def check_content(repeats):
    native = amanecer_engine.guest_content_anchors
    samples = defaultdict(list)
    for name, contents, cluster, missing, kinds in content_cases():
        base = 4096

        def read(offset, length):
            return contents[offset - base:offset - base + length].ljust(length, b'\0')

        def mapped(offset, _):
            return (offset - base) // cluster not in missing

        args = (read, name, len(contents), [(0, len(contents), base)], cluster, mapped)
        with patch.dict("os.environ", AMANECER_IMPL="python", AMANECER_NATIVE="1"):
            expected = snapshot(file_content_anchors(*args), read)
        with patch.dict("os.environ", AMANECER_IMPL="rust", AMANECER_NATIVE="1"), \
             patch.object(amanecer_engine, "guest_content_anchors", wraps=native) as spy:
            anchors = file_content_anchors(*args)
            assert spy.call_count == 1 and snapshot(anchors, read) == expected, name
        assert [anchor.kind for anchor in anchors] == kinds, name
        for anchor in anchors:
            assert anchor.check(read(anchor.vofs, anchor.length)) is (None if name == "old.doc" else True), name
        for trial in range(repeats):
            for engine in ("python", "rust") if trial % 2 == 0 else ("rust", "python"):
                with patch.dict("os.environ", AMANECER_IMPL=engine, AMANECER_NATIVE="1"):
                    start = time.perf_counter()
                    rows = snapshot(file_content_anchors(*args), read)
                    elapsed = (time.perf_counter() - start) * 1000
                assert rows == expected
                samples[(trial, engine)].append(elapsed)
    print("Generic file magic, UTF-16 text, tail, ZIP, PDF and PNG anchors matched")
    if repeats:
        totals = {engine: [round(sum(samples[trial, engine]), 5) for trial in range(repeats)]
                  for engine in ("python", "rust")}
        return [report("Guest file content anchors and checks", totals, files=len(content_cases()))]
    return []


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repeats", type=int, default=0)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if args.repeats < 0 or (args.output and not args.repeats):
        parser.error("sample output requires positive --repeats")
    with tempfile.TemporaryDirectory(prefix="amanecer-guest-anchors-") as folder:
        root = Path(folder)
        results = check_anchors(root, args.repeats)
        results.extend(check_content(args.repeats))
        host, _, geometry = fragmented_vdi(root)
        disk, volume, _, _ = guest_fixture(root)
        guest = bytes(disk[volume.base:])
        first, second, end_of_header_fragment = geometry
        header_length = 4096
        cut = end_of_header_fragment - header_length
        with host.open("r+b") as stream:
            stream.seek(first + header_length)
            stream.write(guest[:cut])
            stream.seek(second)
            stream.write(guest[cut:])
        _, expected = recover(root, host, guest, geometry, "python")
        with patch("recover_placement.OBSERVE", OBSERVE):
            _, actual = recover(root, host, guest, geometry, "rust", observe=True)
        assert actual == expected
        name = str(Path(f"vdi00_{first:x}") / "files-0" / TEXT_FILE)
        assert actual[2][name] == hashlib.sha256(TEXT_CONTENT).hexdigest()
        print("Fragmented VDI recovery exercised native NTFS anchors and matched bytes, reports and manifests")
        if args.repeats:
            timings = defaultdict(list)
            for trial in range(args.repeats):
                for engine in ("python", "rust") if trial % 2 == 0 else ("rust", "python"):
                    elapsed, snapshot = recover(root, host, guest, geometry, engine)
                    assert snapshot == expected
                    timings[engine].append(round(elapsed, 5))
            results.append(report("Fragmented VDI recover with NTFS anchors", timings, recovered_bytes=len(guest)))
        if args.output:
            data = dict(platform=platform.platform(), python=platform.python_version(), repeats=args.repeats,
                        workloads=results)
            args.output.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
