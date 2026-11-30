"""PNG and JPEG: keep only the parts the format itself verifies.

PNG  every chunk carries a CRC-32. The output keeps IHDR, the CRC-valid chunks before the image
     data, and the longest run of IDAT chunks from the first one that all pass their CRC. If the
     run is cut short, the image data is decompressed as far as it goes and the image is cut to
     the complete rows (non-interlaced images), with a new IHDR height and fresh CRCs. Nothing
     that failed a CRC is ever kept.
JPEG the marker segments before the scan are walked by their lengths; inside the entropy-coded
     scan, 0xFF may only be followed by 0x00, a restart marker RST0-7 (in sequence) or EOI.
     Ciphertext breaks that within a few hundred bytes. The output keeps the headers and the
     scan up to the last restart marker (or byte) before the first violation, then EOI, so
     decoders show the verified top of the image. JPEG has no checksum: "verified" here means
     "obeys the marker rules", which is weaker than a CRC, and the report says so.
"""
from __future__ import annotations

import struct
import zlib

from ..fs.ntfs import rust_selected

PNG_SIG = b"\x89PNG\r\n\x1a\n"


def _chunk(typ: bytes, body: bytes) -> bytes:
    return struct.pack(">I", len(body)) + typ + body + struct.pack(">I", zlib.crc32(typ + body) & 0xFFFFFFFF)


def png_chunks(data: bytes, start: int = 8):
    """[(offset, type, body, crc_ok)] walking by lengths; stops where the walk breaks."""
    out, pos = [], start
    while pos + 12 <= len(data):
        ln, typ = struct.unpack_from(">I4s", data, pos)
        if ln > len(data) - pos - 12 or not typ.isalpha():
            break
        body = data[pos + 8:pos + 8 + ln]
        crc, = struct.unpack_from(">I", data, pos + 8 + ln)
        out.append((pos, typ, body, crc == zlib.crc32(typ + body) & 0xFFFFFFFF))
        pos += 12 + ln
        if typ == b"IEND":
            break
    return out, pos


def _resync_chunks(data: bytes, start: int):
    """After the length walk breaks (a chunk header was encrypted), find later chunks whose CRC
    still matches, by searching for chunk type names."""
    out = []
    for typ in (b"IDAT", b"IEND", b"tEXt", b"iTXt", b"zTXt"):
        i = data.find(typ, start)
        while i >= 4:
            ln, = struct.unpack_from(">I", data, i - 4)
            if ln <= len(data) - i - 8:
                body = data[i + 4:i + 4 + ln]
                crc, = struct.unpack_from(">I", data, i + 4 + ln)
                if crc == zlib.crc32(typ + body) & 0xFFFFFFFF:
                    out.append((i - 4, typ, body, True))
            i = data.find(typ, i + 1)
    return sorted(out)


def _decompress_prefix(stream):
    codec = zlib.decompressobj()
    try:
        return codec.decompress(stream), codec.eof
    except zlib.error:
        return b"", False


def png_salvage(data: bytes):
    if rust_selected():
        try:
            from amanecer_engine import salvage_png
        except ImportError:
            pass
        else:
            result = salvage_png(data, _decompress_prefix, zlib.compress)
            if result is not None:
                return result
    if data[:8] != PNG_SIG:
        return None, dict(format="png", verified_fraction=0.0, reason="PNG signature unreadable")
    chunks, end = png_chunks(data)
    if end < len(data) and (not chunks or chunks[-1][1] != b"IEND"):
        chunks += [c for c in _resync_chunks(data, end) if c[0] >= end]
    ok_bytes = sum(12 + len(b) for _o, _t, b, ok in chunks if ok) + 8
    ihdr = next((c for c in chunks if c[1] == b"IHDR" and c[3]), None)
    rep = dict(format="png", chunks=len(chunks), chunks_crc_ok=sum(1 for c in chunks if c[3]),
               chunks_bad=[f"{t.decode('latin-1')}@{o}" for o, t, _b, ok in chunks if not ok],
               verified_fraction=round(min(1.0, ok_bytes / len(data)), 4), verified_by="chunk CRC-32")
    logical_end = chunks[-1][0] + 12 + len(chunks[-1][2]) if chunks and chunks[-1][1] == b"IEND" else None
    rep["logical_end"] = logical_end
    if ihdr is None:
        rep["reason"] = "IHDR lost: image dimensions unknown"
        return None, rep
    w, h, depth, ctype, _c, _f, interlace = struct.unpack(">IIBBBBB", ihdr[2])
    first_idat = next((i for i, c in enumerate(chunks) if c[1] == b"IDAT"), None)
    if first_idat is None:
        rep["reason"] = "no image data chunk survived"
        return None, rep
    pre = [c for c in chunks[:first_idat] if c[3] and c[1] != b"IHDR"]
    run = []
    for c in chunks[first_idat:]:
        if c[1] != b"IDAT":
            break
        if not c[3]:
            break
        run.append(c)
    all_idat = [c for c in chunks if c[1] == b"IDAT"]
    if not run:
        rep["reason"] = "the first image data chunk fails its CRC"
        return None, rep
    stream = b"".join(c[2] for c in run)
    complete = len(run) == len(all_idat) and all(c[3] for c in all_idat)
    raw, ended = _decompress_prefix(stream)
    channels = {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}.get(ctype, 1)
    rowbytes = 1 + (w * channels * depth + 7) // 8
    rows = min(h, len(raw) // rowbytes)
    if complete and ended and rows == h:
        out = PNG_SIG + _chunk(b"IHDR", ihdr[2]) + b"".join(_chunk(t, b) for _o, t, b, _ok in pre) + \
            b"".join(_chunk(b"IDAT", c[2]) for c in all_idat) + _chunk(b"IEND", b"")
        rep.update(rows_kept=h, rows_total=h, survived_fraction=1.0)
        return out, rep
    if interlace:
        rep["reason"] = "interlaced image with damaged data: rows cannot be cut"
        return None, rep
    if rows == 0:
        rep["reason"] = "no complete row decodes"
        return None, rep
    new_ihdr = struct.pack(">IIBBBBB", w, rows, depth, ctype, 0, 0, 0)
    out = PNG_SIG + _chunk(b"IHDR", new_ihdr) + b"".join(_chunk(t, b) for _o, t, b, _ok in pre) + \
        _chunk(b"IDAT", zlib.compress(raw[:rows * rowbytes])) + _chunk(b"IEND", b"")
    rep.update(rows_kept=rows, rows_total=h, survived_fraction=round(rows / h, 4),
               note="image cut to the rows decoded from CRC-valid data")
    return out, rep


# ---- JPEG --------------------------------------------------------------------------------------
def jpeg_salvage(data: bytes):
    if rust_selected():
        try:
            from amanecer_engine import salvage_jpeg
        except ImportError:
            pass
        else:
            return salvage_jpeg(data)
    rep = dict(format="jpeg", verified_by="marker structure (JPEG has no checksum)")
    if data[:3] != b"\xff\xd8\xff":
        rep.update(survived_fraction=0.0, reason="SOI/first marker unreadable")
        return None, rep
    pos, header_end, restart = 2, None, False
    while pos + 4 <= len(data):
        if data[pos] != 0xFF:
            rep.update(survived_fraction=0.0, reason=f"marker structure broken at {pos}")
            return None, rep
        m = data[pos + 1]
        if m == 0xFF:
            pos += 1
            continue
        ln, = struct.unpack_from(">H", data, pos + 2)
        if ln < 2:
            rep.update(survived_fraction=0.0, reason=f"bad segment length at {pos}")
            return None, rep
        if m == 0xDD:
            restart = True
        if m not in (0xC0, 0xC1, 0xC2, 0xC4, 0xDB, 0xDD, 0xDA, 0xFE) and not (0xE0 <= m <= 0xEF) \
                and not (0xC3 <= m <= 0xCF):
            rep.update(survived_fraction=0.0, reason=f"unknown marker FF{m:02X} at {pos}")
            return None, rep
        pos += 2 + ln
        if m == 0xDA:
            header_end = pos
            break
    if header_end is None:
        rep.update(survived_fraction=0.0, reason="no start-of-scan segment")
        return None, rep
    # entropy-coded data: find the first marker-rule violation
    i, expect_rst, eoi, bad, rsts = header_end, 0, None, None, [header_end]
    n = len(data)
    while i < n - 1:
        j = data.find(b"\xff", i)
        if j < 0 or j >= n - 1:
            break
        nb = data[j + 1]
        if nb == 0x00:
            i = j + 2
        elif 0xD0 <= nb <= 0xD7 and nb - 0xD0 == expect_rst:
            expect_rst = (expect_rst + 1) % 8
            rsts.append(j + 2)
            i = j + 2
        elif nb == 0xD9:
            if j + 2 >= n - 0x1000:        # EOI where the file ends (an appended trailer may follow)
                eoi = j
            else:                          # an FF D9 in the middle is random bytes, not the end
                bad = j
            break
        elif nb == 0xFF:
            i = j + 1
        else:
            bad = j
            break
    # ciphertext starts before the violation it causes (one is expected about every 266 random
    # bytes in fully encrypted data, sparser under stripes); keep only data at least MARGIN bytes before it
    MARGIN = 8192
    if bad is None and eoi is not None:
        out = data[:eoi + 2]
        rep.update(survived_fraction=1.0, scan_bytes_kept=eoi - header_end, logical_end=eoi + 2)
    else:
        stop = (bad if bad is not None else n) - MARGIN
        last_good = max([r for r in rsts if r <= stop] or [header_end]) if restart else max(header_end, stop)
        out = data[:last_good] + b"\xff\xd9"
        rep.update(survived_fraction=round(last_good / n, 4), scan_bytes_kept=last_good - header_end,
                   note="scan cut before the first marker-rule violation" +
                        (" at the last restart marker" if restart else ""))
    return out, rep
