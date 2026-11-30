"""Anchors from inside guest files, using each format's own structure.

Where part of a file is already readable, its format often says where its other parts must be:
  ZIP (and DOCX/XLSX/PPTX/ODT/JAR): the central directory at the end lists every local header's
      offset and name;
  PDF: the cross-reference table lists every object's offset ("N 0 obj");
  PNG: chunks are length-prefixed and CRC-checked, so walking them from the start predicts where
      the next chunk header lies, and its CRC confirms a placement.
Each yields (file_offset, length, check) for a position the caller then maps to the virtual disk.
"""
from __future__ import annotations

import re
import struct
import zlib

ZIP_EXT = {"zip", "docx", "xlsx", "pptx", "odt", "ods", "odp", "jar", "epub", "apk"}
PNG_TYPES = {b"IHDR", b"PLTE", b"IDAT", b"IEND", b"tEXt", b"zTXt", b"iTXt", b"pHYs", b"gAMA", b"cHRM", b"sRGB",
             b"iCCP", b"bKGD", b"tIME", b"sBIT", b"hIST", b"tRNS", b"sPLT", b"eXIf"}


def zip_anchors(read, mapped, size: int, limit: int = 2000):
    tail_n = min(size, 65557)
    if not mapped(size - tail_n, tail_n):
        return []
    tail = read(size - tail_n, tail_n)
    i = tail.rfind(b"PK\x05\x06")
    if i < 0 or i + 22 > len(tail):
        return []
    n_ent, cd_size, cd_off = struct.unpack_from("<HII", tail, i + 10)
    if cd_off + cd_size > size or not mapped(cd_off, cd_size):
        return []
    cd = read(cd_off, cd_size)
    out, p = [], 0
    while p + 46 <= len(cd) and cd[p:p + 4] == b"PK\x01\x02" and len(out) < limit:
        nlen, xlen, clen = struct.unpack_from("<HHH", cd, p + 28)
        lo, = struct.unpack_from("<I", cd, p + 42)
        name = cd[p + 46:p + 46 + nlen]
        if lo + 30 + nlen <= size and not mapped(lo, 30 + nlen):
            out.append((lo, 30 + nlen, lambda x, nm=name: x[:4] == b"PK\x03\x04" and x[30:30 + len(nm)] == nm))
        p += 46 + nlen + xlen + clen
    return out


def pdf_anchors(read, mapped, size: int, limit: int = 5000):
    tail_n = min(size, 2048)
    if not mapped(size - tail_n, tail_n):
        return []
    m = list(re.finditer(rb"startxref\s+(\d+)", read(size - tail_n, tail_n)))
    if not m:
        return []
    x = int(m[-1].group(1))
    if x >= size:
        return []
    if not mapped(x, 4):
        return [(x, 4, lambda b: b[:4] == b"xref")]
    tab = read(x, min(size - x, 20 * limit + 64))
    out = []
    obj = 0
    for line in re.finditer(rb"(\d{10}) (\d{5}) ([nf])", tab):
        off, kind = int(line.group(1)), line.group(3)
        if kind == b"n" and 0 < off < size and not mapped(off, 16):
            out.append((off, 16, lambda b, k=obj: re.match(rb"\s*%d\s+\d+\s+obj" % k, b) is not None))
        obj += 1
        if len(out) >= limit:
            break
    return out


def png_anchors(read, mapped, size: int, max_chunks: int = 100000):
    if size < 33 or not mapped(0, 8) or read(0, 8) != b"\x89PNG\r\n\x1a\n":
        return []
    pos = 8
    for _ in range(max_chunks):
        if pos + 12 > size:
            return []
        if not mapped(pos, 8):
            want = min(size - pos, 1 << 20)

            def check(b, room=want):
                if len(b) < 12:
                    return False
                ln, typ = struct.unpack_from(">I4s", b)
                if typ not in PNG_TYPES:
                    return False
                if 12 + ln > len(b):
                    return True            # header plausible; chunk too long to verify here
                return struct.unpack_from(">I", b, 8 + ln)[0] == zlib.crc32(b[4:8 + ln]) & 0xFFFFFFFF
            return [(pos, want, check)]
        ln, typ = struct.unpack(">I4s", read(pos, 8))
        if typ not in PNG_TYPES or ln > size:
            return []
        if typ == b"IEND":
            return []
        pos += 12 + ln
    return []


def anchors_for(ext: str, read, mapped, size: int):
    if ext in ZIP_EXT:
        return zip_anchors(read, mapped, size)
    if ext == "pdf":
        return pdf_anchors(read, mapped, size)
    if ext == "png":
        return png_anchors(read, mapped, size)
    return []
