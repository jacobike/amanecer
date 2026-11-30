"""Synthetic test material for `amanecer salvage`: generated files of each format, and the partial
encryption pattern classes of research/intermittent-encryption.md, scaled down to test-file
sizes. Encryption is simulated by XOR with a pseudo-random keystream; every byte is generated."""
from __future__ import annotations

import io
import random
import sqlite3
import struct
import tempfile
import os
import zipfile
import zlib

WORDS = ("alpha bravo charlie delta echo foxtrot golf hotel india juliet kilo lima mike november oscar "
         "papa quebec romeo sierra tango uniform victor whiskey xray yankee zulu").split()


def text(R, n):
    out = []
    size = 0
    while size < n:
        line = " ".join(R.choice(WORDS) for _ in range(R.randint(4, 14))) + ".\n"
        out.append(line)
        size += len(line)
    return "".join(out)[:n].encode()


def make_zip(R, odf=False, n=24):
    buf = io.BytesIO()
    members = {}
    with zipfile.ZipFile(buf, "w") as z:
        if odf:
            zi = zipfile.ZipInfo("mimetype")
            zi.compress_type = zipfile.ZIP_STORED
            z.writestr(zi, b"application/vnd.oasis.opendocument.text")
            members["mimetype"] = b"application/vnd.oasis.opendocument.text"
        else:
            members["[Content_Types].xml"] = b'<?xml version="1.0"?><Types>' + text(R, 600) + b"</Types>"
            z.writestr("[Content_Types].xml", members["[Content_Types].xml"])
        for i in range(n):
            name = f"word/part{i:02d}.xml"
            body = b"<w:document>" + text(R, R.randint(2000, 12000)) + b"</w:document>"
            stored = i % 5 == 3
            zi = zipfile.ZipInfo(name)
            zi.compress_type = zipfile.ZIP_STORED if stored else zipfile.ZIP_DEFLATED
            if i % 7 == 6:                       # a member with zero runs (like an uncompressed image)
                body = bytes(4096) + text(R, 512) + bytes(8192)
                zi.compress_type = zipfile.ZIP_STORED
            z.writestr(zi, body)
            members[name] = body
    return buf.getvalue(), members


def _png_chunk(t, b):
    return struct.pack(">I", len(b)) + t + b + struct.pack(">I", zlib.crc32(t + b) & 0xFFFFFFFF)


def make_png(R, w=256, h=256, idat=4096):
    rows = []
    for y in range(h):
        rows.append(b"\x00" + bytes(((x * 3 + y) % 256 if c == 0 else (x ^ y) % 256 if c == 1 else (y * 2) % 256)
                                    for x in range(w) for c in range(3)))
    raw = b"".join(rows)
    z = zlib.compress(raw, 6)
    out = b"\x89PNG\r\n\x1a\n" + _png_chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0))
    out += _png_chunk(b"tEXt", b"Comment\x00synthetic test image")
    for i in range(0, len(z), idat):
        out += _png_chunk(b"IDAT", z[i:i + idat])
    return out + _png_chunk(b"IEND", b""), raw, w * 3 + 1


def make_jpeg(R, scan=120_000, restart=True):
    """Structurally valid baseline JPEG: real marker segments; the entropy-coded data is random with
    0xFF byte-stuffing and in-sequence restart markers. (Not decodable to a picture.)"""
    seg = lambda m, b: b"\xff" + bytes([m]) + struct.pack(">H", len(b) + 2) + b      # noqa: E731
    out = b"\xff\xd8" + seg(0xE0, b"JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00")
    out += seg(0xDB, b"\x00" + bytes(range(1, 65)))
    out += seg(0xC0, b"\x08\x01\x00\x01\x00\x03\x01\x11\x00\x02\x11\x00\x03\x11\x00")
    out += seg(0xC4, b"\x00" + bytes([0, 1, 5, 1, 1, 1, 1, 1, 1] + [0] * 7) + bytes(range(12)))
    if restart:
        out += seg(0xDD, struct.pack(">H", 4))
    out += seg(0xDA, b"\x03\x01\x00\x02\x11\x03\x11\x00\x3f\x00")
    body, k = bytearray(), 0
    while len(body) < scan:
        piece = bytes(R.getrandbits(8) for _ in range(900))
        body += piece.replace(b"\xff", b"\xff\x00")
        if restart:
            body += bytes([0xFF, 0xD0 + k % 8])
            k += 1
    return out + bytes(body) + b"\xff\xd9"


def make_pdf(R, pages=40):
    objs = {}
    objs[1] = b"<< /Type /Catalog /Pages 2 0 R >>"
    kids = []
    n = 3
    for p in range(pages):
        content = b"BT /F1 12 Tf 72 720 Td (" + text(R, 1500).replace(b"\n", b" ") + b") Tj ET"
        z = zlib.compress(content)
        objs[n + 1] = b"<< /Length %d /Filter /FlateDecode >>\nstream\n" % len(z) + z + b"\nendstream"
        objs[n] = b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents %d 0 R " \
                  b"/Resources << /Font << /F1 %d 0 R >> >> >>" % (n + 1, 3 + 2 * pages)
        kids.append(n)
        n += 2
    objs[n] = b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>"
    objs[2] = b"<< /Type /Pages /Kids [" + b" ".join(b"%d 0 R" % k for k in kids) + b"] /Count %d >>" % pages
    out = bytearray(b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n")
    offs = {}
    for k in sorted(objs):
        offs[k] = len(out)
        out += b"%d 0 obj\n" % k + objs[k] + b"\nendobj\n"
    x = len(out)
    out += b"xref\n0 %d\n0000000000 65535 f \n" % (max(objs) + 1)
    for k in range(1, max(objs) + 1):
        out += b"%010d 00000 n \n" % offs[k]
    out += b"trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n" % (max(objs) + 1, x)
    return bytes(out), objs


def make_sqlite(R, rows=3000):
    fd, p = tempfile.mkstemp(suffix=".db")
    os.close(fd)
    try:
        con = sqlite3.connect(p)
        con.execute("PRAGMA page_size=4096")
        con.execute("CREATE TABLE notes(id INTEGER PRIMARY KEY, title TEXT, body TEXT, n INTEGER)")
        con.execute("CREATE TABLE tags(name TEXT, weight REAL)")
        data = []
        for i in range(1, rows + 1):
            data.append((i, " ".join(R.choice(WORDS) for _ in range(3)), text(R, R.randint(40, 300)).decode(), i * 7))
        con.executemany("INSERT INTO notes VALUES (?,?,?,?)", data)
        con.executemany("INSERT INTO tags VALUES (?,?)", [(w, i / 3) for i, w in enumerate(WORDS)])
        con.commit()
        con.close()
        return open(p, "rb").read(), {r[0]: r for r in data}
    finally:
        os.unlink(p)


# ---- the pattern classes (research/intermittent-encryption.md), scaled to small files -----------
def regions(pattern: str, size: int, R=None, start: int = 0):
    """[(offset, length)] to encrypt. With `start`, the pattern is laid over [start, size) only
    (to test what survives before and between damaged regions when the head is intact)."""
    if start:
        return [(s + start, n) for s, n in regions(pattern, size - start, R)]
    R = R or random.Random(0)
    out = []
    if pattern == "full":
        return [(0, size)]
    if pattern == "head-only":
        return [(0, min(size, 4096))]
    if pattern == "head-percent":                  # first 60% (8 KiB chunks in the source family)
        return [(0, size * 60 // 100)]
    if pattern == "fixed-stripe":                  # 64 encrypted / 128 skipped
        return [(p, 64) for p in range(0, size, 192)]
    if pattern == "fixed-stripe-16":               # every other 16 bytes
        return [(p, 16) for p in range(0, size, 32)]
    if pattern == "head+stripe":                   # 5000-byte head, then 64 / 128
        return [(0, 5000)] + [(p, 64) for p in range(5000 + 128, size, 192)]
    if pattern == "grouped":                       # before-group then repeating skip/after groups of chunks
        c = 2048
        out = [(0, 3 * c)]
        p = 3 * c + 4 * c
        while p < size:
            out.append((p, 3 * c))
            p += 7 * c
        return out
    if pattern == "percent-spread":                # 10 blocks, first 20% of each encrypted
        blk = size // 10
        return [(i * blk, blk // 5) for i in range(10)]
    if pattern == "fixed-count":                   # 4 chunks at floor(size/4)*i
        c = 8192
        return [((size // 4) * i, c) for i in range(4)]
    if pattern == "size-tiered-skip":              # encrypt 4 KiB, skip a size-dependent amount
        skip = 16384 if size < 200_000 else 65536
        return [(p, 4096) for p in range(0, size, 4096 + skip)]
    if pattern == "growing-gap":                   # 4 KiB chunks; gaps 4, 8, 12 KiB ...
        p, g = 0, 4096
        while p < size:
            out.append((p, 4096))
            p += 4096 + g
            g += 4096
        return out
    if pattern == "random":
        p = 0
        while p < size:
            n = R.randint(64, 3000)
            out.append((p, n))
            p += n + R.randint(500, 20000)
        return out
    if pattern == "threshold":                     # below the threshold the whole file is encrypted
        return [(0, size)] if size < 1 << 20 else [(0, 4096)]
    if pattern == "adaptive":                      # picks a mode by size, as the adaptive families do
        return regions("full" if size < 20_000 else "fixed-stripe" if size < 200_000 else "percent-spread", size)
    raise ValueError(pattern)


PATTERNS = ["head-only", "head-percent", "fixed-stripe", "fixed-stripe-16", "head+stripe", "grouped",
            "percent-spread", "fixed-count", "size-tiered-skip", "growing-gap", "random", "threshold", "adaptive"]


def encrypt(data: bytes, regs, R, reuse_key: bytes | None = None) -> bytes:
    out = bytearray(data)
    for s, n in regs:
        n = max(0, min(n, len(data) - s))
        ks = (reuse_key * (n // len(reuse_key) + 1))[:n] if reuse_key else R.randbytes(n)
        out[s:s + n] = bytes(a ^ b for a, b in zip(out[s:s + n], ks))
    return bytes(out)


def damaged(regs, a, b):
    return any(s < b and a < s + n for s, n in regs)


def medusa_like(data: bytes, n: int, R, field_at: int = 24) -> bytes:
    """The published Medusa layout (see amanecer/salvage/families.py): 4096-byte blocks, first block
    of every cycle of n encrypted, plus the final cycle's last block; PKCS#7 padding when the last
    block is short; a 344-byte footer. The footer's field offsets are not public in readable form;
    this synthetic footer puts the original size (u64) at `field_at` and n (u32) right after it,
    the rest random."""
    from amanecer.salvage.families import medusa_regions
    regs = medusa_regions(len(data), n)
    body = bytearray(data)
    last = len(data) % 4096
    if last:
        body += bytes([16 - last % 16]) * (16 - last % 16)
    for s, ln in regs:
        body[s:s + ln] = R.randbytes(ln)
    foot = bytearray(R.randbytes(344))
    struct.pack_into("<QI", foot, field_at, len(data), n)
    return bytes(body + foot), regs
