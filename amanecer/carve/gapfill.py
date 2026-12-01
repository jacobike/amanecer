"""Foreign sectors inside a carved span: a file split into sector-aligned fragments with other data
between them, carved as one run from its header, holds that data. Whole sectors inside the span
that are foreign by evidence of their own (ASCII text with the word separators carver text runs
need, or one byte repeated: unwritten or wiped space) are gap candidates. They are removed only when that makes the file pass
a check of its family that the run with them fails:

  JPEG  the first scan Huffman-decodes to exactly the MCU count of its frame, every restart
        interval to DRI MCUs (carve.jpegdec.scan_ok)
  PNG   every chunk CRC-32 (the walk is `checked`)
  GIF   every image's LZW code stream decodes to exactly width x height pixels
  TIFF  IFD0 parses, names the image size and a strip or tile table whose entries all lie in the
        file; every ASCII value stored outside its entry ends with NUL, an XMP packet starts
        with '<' and an ICC profile holds 'acsp' at byte 36
  HEIF  every 'hvc1' item named by iinf and placed by iloc is a chain of length-prefixed NAL units
        that tiles its extents exactly
  BMP   uncompressed (BI_RGB, BI_BITFIELDS, 8 to 32 bits): with row padding, every padding byte
        is zero; without, only runs after which the bytes continue the row above at least twice
        as closely (sum of absolute byte differences over one row) as the run itself does are
        candidates, and every join must still show it. A uniform image gives the run no worse a
        fit, so it is never cut.

A file that passes its check with the sectors in place is never cut, and nothing is removed from a
family without a check. The runs found in the span are tried all together, then without the first
one, without the first two, and so on (text inside a header, such as XMP in a TIFF, comes first).
Removing runs can move the end of a file whose header states its size: the bytes that come into
the span are searched for more runs, which are removed as well only when the file still passes
without them. The search is charged to the file's work budget (carver.Budget): every sector
looked at, every walk and every check.

Prior work: PhotoRec's brute-force mode for fragmented JPEGs, Garfinkel's Bifragment Gap Carving
(DFRWS 2007, section 5.2.1) and Scalpel3's JPEG gap search (arXiv 2608.20363, section 6.2). The BMP
row test is a form of the pixel continuity of Memon and Pal (IEEE Trans. Image Processing 15(2),
2006) and Pal, Sencar and Memon (DFRWS 2008).
"""
from __future__ import annotations

import struct

from . import jpegdec
from . import validators as VAL

FAMILIES = {"jpeg", "png", "gif", "bmp", "tiff", "bmff"}
MAX_RUNS = 16           # more foreign runs than this inside one file are not a few gaps
MAX_ROUNDS = 8
ROWS = "rows"           # BMP evidence judged join by join
SECTOR = 512


_ASCII = bytes(range(0x20, 0x7F)) + b"\t\n\r"
_SPACE = b" \t\n\r"


def foreign(b: bytes) -> bool:
    """A whole sector that holds one byte repeated, or ASCII text: printable characters, tabs and
    line ends only, with at least one space, tab, CR or LF in 80 bytes (the separators carver text
    runs need). Image samples and compressed data pass as text far less often than under the
    control-byte test alone, which takes every byte above 0x7F for a character."""
    if len(b) != SECTOR:
        return False
    if b.count(b[:1]) == SECTOR:
        return True
    return not b.translate(None, _ASCII) and (SECTOR - len(b.translate(None, _SPACE))) * 80 >= SECTOR


def _runs(stream, a, b, work):
    """Maximal runs [(start, end)] of foreign sectors at stream sector boundaries from a, among the
    sectors that end by b; a run that reaches b goes on while the sectors stay foreign. Returns
    (runs, where the search stopped)."""
    pos = -(-a // SECTOR) * SECTOR
    stop = min(b, stream.size) // SECTOR * SECTOR
    runs, start = [], pos
    while True:
        if pos + SECTOR > stream.size or pos >= stop and not (runs and runs[-1][1] == pos):
            break
        if foreign(stream.read(pos, SECTOR)):
            if runs and runs[-1][1] == pos:
                runs[-1] = (runs[-1][0], pos + SECTOR)
            else:
                runs.append((pos, pos + SECTOR))
        pos += SECTOR
    work.charge(max(pos - start, 0))
    return runs, max(pos, start)


def _pieces(st, cut):
    pieces, removed = [(0, st)], 0
    for a, b in cut:
        pieces.append((a - st - removed, b))
        removed += b - a
    return pieces


def _to_stream(pieces, off):
    i = len(pieces) - 1
    while pieces[i][0] > off:
        i -= 1
    return pieces[i][1] + off - pieces[i][0]


def _body(fam, r):
    """The first file offset where a gap may start: the entropy-coded data of a JPEG (APPn
    segments hold text), the sector after the header for the rest; None when the family's check
    cannot apply."""
    if fam == "jpeg":
        c = jpegdec.header(r.read(0, 1 << 18))
        return None if c is None or not c.mcus else c.start
    return SECTOR


def _tiff_reach(r):
    """The end of IFD0's entry count, from a TIFF header whose IFD offset lies in range."""
    h = r.read(0, 8)
    if len(h) < 8 or h[:4] not in (b"II*\0", b"MM\0*"):
        return None
    first = struct.unpack_from("<I" if h[:2] == b"II" else ">I", h, 4)[0]
    return first + 2 if 8 <= first and first + 2 <= r.limit else None


def excise(stream, st, sig, v, lim, work):
    """(V, pieces) of the file at stream offset st with foreign runs removed, or None. v: the
    walk of the whole run (None when it did not parse); work: a carver.Budget."""
    from .carver import JOIN_COST
    fam = sig.name
    if fam not in FAMILIES:
        return None
    orig = VAL.Reader(stream.read, st, lim)
    if v is None:
        if fam != "tiff":
            return None
        reach, state = _tiff_reach(orig), False
        if reach is None:
            return None
    elif v.level == "checked":
        return None
    elif v.level == "structure":
        if fam == "bmff" and v.kind not in ("heic", "avif"):
            return None
        reach, state = v.length, None
    elif v.level == "partial":
        if fam == "bmff" and v.kind not in ("heic", "avif"):
            return None
        reach, state = max(v.good, v.fail) + 1 + SECTOR, False     # and the sector after the break
    else:
        return None
    body = _body(fam, orig)
    if body is None:
        return None
    # an unpadded BMP: a run is a candidate only when the bytes after it continue the row above
    # better than it does (image samples that read as text fail this)
    g = _bmp_rows(orig, min(reach, lim)) if fam == "bmp" else None
    keep = (lambda run: _row_run_ok(stream, st, g, run)) if g and g[1] == g[3] else None
    runs, scanned = _runs(stream, st + max(body, SECTOR), st + reach, work)
    if keep:
        runs = [run for run in runs if keep(run)]
    if not runs or len(runs) > MAX_RUNS or work.spent:
        return None
    if state is None:
        work.charge(JOIN_COST + v.length)
        state = evidence(fam, orig, v)
        if state is True or state is None:
            return None
    fn = getattr(VAL, sig.validator)
    for i in range(len(runs)):
        got = _attempt(stream, st, sig, fn, runs[i:], scanned, work, keep)
        if got is not None or work.spent:
            return got
    return None


def _row_run_ok(stream, st, g, run):
    off, stride, _rows, _used = g
    a, b = run
    k = min(stride, 1 << 16)
    if a - st < off + stride:
        return False
    above, during, after = stream.read(a - stride, k), stream.read(a, k), stream.read(b, k)
    if len(above) != k or len(during) != k or len(after) != k:
        return False
    return 2 * sum(abs(x - y) for x, y in zip(after, above)) < sum(abs(x - y) for x, y in zip(during, above))


def _attempt(stream, st, sig, fn, cut, scanned, work, keep):
    """Walk the file with the runs in `cut` removed. The bytes the walk reaches beyond what was
    searched are searched for more runs, which are removed too, for at most MAX_ROUNDS walks; the
    last layout whose whole walk passes its check is the answer (a run found further on is kept
    out only when the file still passes without it)."""
    from .carver import JOIN_COST, Fragments
    cut, best = list(cut), None
    for _round in range(MAX_ROUNDS):
        pieces = _pieces(st, cut)
        lo, so = pieces[-1]
        lim = min(sig.max_size, stream.size - so + lo)
        if lim <= lo:
            return best
        try:
            w = fn(Fragments(stream, pieces, lim))
        except (ValueError, IndexError, struct.error, OverflowError, MemoryError, RecursionError):
            w = None
        work.spend(w, lo)
        if w is None or work.spent:
            return best
        whole = w.level in ("checked", "structure")
        if whole and w.length and w.length > lo:
            work.charge(JOIN_COST + w.length)
            new = Fragments(stream, pieces, w.length)
            e = evidence(sig.name, new, w)
            if e == ROWS:
                e = _rows_better(stream, new, w.length, pieces)
            if e is True:
                best = (w, pieces)
            if work.spent:
                return best
        end = _to_stream(pieces, w.length if whole else max(w.good, w.fail) + 1 + SECTOR)
        if end <= scanned:
            return best
        more, scanned = _runs(stream, scanned, end, work)
        if keep:
            more = [run for run in more if keep(run)]
        if not more:
            return best
        if more[0][0] == cut[-1][1]:
            cut[-1] = (cut[-1][0], more[0][1])
            more = more[1:]
        cut += more
        if len(cut) > MAX_RUNS or work.spent:
            return best
    return best


def evidence(fam, r, v):
    """True / False: the file of walk v read through r passes / fails its family's check; None: no
    check applies; ROWS: an uncompressed BMP without row padding (judged join by join)."""
    try:
        if fam == "jpeg":
            c = jpegdec.header(r.read(0, 1 << 18))
            if c is None or not c.mcus:
                return None
            return jpegdec.scan_ok(c, r.read(c.start, v.length - c.start))
        if fam == "png":
            return v.level == "checked"
        if fam == "gif":
            return gif_ok(r.read(0, v.length))
        if fam == "bmp":
            return bmp_ok(r, v.length)
        if fam == "tiff":
            return tiff_ok(r, v.length)
        if fam == "bmff":
            return heif_ok(r, v.length)
    except (ValueError, IndexError, struct.error, OverflowError, MemoryError, RecursionError):
        return False
    return None


# ---------------------------------------------------------------- GIF ------------------------------
def gif_ok(b: bytes):
    """Every image of the GIF (GIF89a specification, appendix F: variable-length LZW) decodes to
    exactly its width x height pixels before its end code (or the end of its data), and the
    blocks lead to the trailer."""
    if len(b) < 13:
        return False
    p = 13 + (3 << ((b[10] & 7) + 1) if b[10] & 0x80 else 0)
    images = 0
    while p < len(b):
        t = b[p]
        if t == 0x3B:
            return images > 0
        if t == 0x21:
            p += 2
            while p < len(b) and b[p]:
                p += 1 + b[p]
            p += 1
            continue
        if t != 0x2C or p + 11 > len(b):
            return False
        w, h, flags = struct.unpack_from("<HHB", b, p + 5)
        p += 10 + (3 << ((flags & 7) + 1) if flags & 0x80 else 0)
        if p >= len(b):
            return False
        mcs, p = b[p], p + 1
        data = bytearray()
        while p < len(b) and b[p]:
            data += b[p + 1:p + 1 + b[p]]
            p += 1 + b[p]
        p += 1
        if not 2 <= mcs <= 8 or not _lzw_count(data, mcs, w * h):
            return False
        images += 1
    return False


def _lzw_count(data, mcs, want):
    """True when the LZW codes in data (LSB first; code size grows when the next code reaches
    2**size, up to 12 bits) give exactly `want` pixels before the end code or the end of data."""
    clear = 1 << mcs
    eoi = clear + 1
    size, nxt, prev, out = mcs + 1, eoi + 1, -1, 0
    lens = [1] * clear + [0] * (4096 - clear)
    acc = have = i = 0
    n = len(data)
    while True:
        while have < size:
            if i >= n:
                return out == want
            acc |= data[i] << have
            i += 1
            have += 8
        code = acc & ((1 << size) - 1)
        acc >>= size
        have -= size
        if code == clear:
            size, nxt, prev = mcs + 1, eoi + 1, -1
            continue
        if code == eoi:
            return out == want
        if prev < 0:
            if code > clear:
                return False
            out += 1
        else:
            if code < nxt:
                k = lens[code]
            elif code == nxt:
                k = lens[prev] + 1
            else:
                return False
            if nxt < 4096:
                lens[nxt] = lens[prev] + 1
                nxt += 1
                if nxt == 1 << size and size < 12:
                    size += 1
            out += k
        if out > want:
            return False
        prev = code


# ---------------------------------------------------------------- BMP ------------------------------
def _bmp_rows(r, length):
    """(pixel offset, stride, rows, bytes per row) of an uncompressed BMP whose pixel array lies in
    the file, or None."""
    h = r.read(0, 54)
    if len(h) < 54:
        return None
    off, dib = struct.unpack_from("<II", h, 10)
    if dib == 12:
        return None
    w, hh, _planes, bpp, comp = struct.unpack_from("<iiHHI", h, 18)
    if comp not in (0, 3) or bpp not in (8, 16, 24, 32) or w <= 0 or hh == 0:
        return None
    stride = (w * bpp + 31) // 32 * 4
    if off + stride * abs(hh) > length:
        return None
    return off, stride, abs(hh), (w * bpp + 7) // 8


def bmp_ok(r, length):
    g = _bmp_rows(r, length)
    if g is None:
        return None
    off, stride, rows, used = g
    if stride == used:
        return ROWS
    for y in range(rows):
        pad = r.read(off + y * stride + used, stride - used)
        if len(pad) != stride - used or pad.count(0) != len(pad):
            return False
    return True


def _rows_better(stream, new, length, pieces):
    """At every join of a BMP without row padding the bytes after the removed run differ from the
    row above at most half as much as the run itself does."""
    off, stride, rows, _used = _bmp_rows(new, length)
    k = min(stride, 1 << 16)
    for i in range(1, len(pieces)):
        j = pieces[i][0]
        if j < off + stride or j + k > off + stride * rows:
            return False
        above, after = new.read(j - stride, k), new.read(j, k)
        run = stream.read(_to_stream(pieces[:i], j), k)
        if len(above) != k or len(after) != k or len(run) != k:
            return False
        d_run = sum(abs(x - y) for x, y in zip(run, above))
        d_new = sum(abs(x - y) for x, y in zip(after, above))
        if 2 * d_new >= d_run:
            return False
    return True


# ---------------------------------------------------------------- TIFF -----------------------------
def tiff_ok(r, length):
    """IFD0 (TIFF 6.0 section 2) has 1..999 entries, ImageWidth and ImageLength, and a strip
    (StripOffsets, StripByteCounts) or tile table of equal non-zero counts whose every entry lies
    inside the file after the header, and every ASCII value longer than 4 bytes ends with NUL."""
    h = r.read(0, 8)
    if len(h) < 8 or h[:4] not in (b"II*\0", b"MM\0*"):
        return False
    e = "<" if h[:2] == b"II" else ">"
    first = struct.unpack_from(e + "I", h, 4)[0]
    if first < 8 or first + 2 > length:
        return False
    n = struct.unpack_from(e + "H", r.read(first, 2))[0]
    if not 0 < n < 1000 or first + 2 + 12 * n > length:
        return False
    raw = r.read(first + 2, 12 * n)
    tags = {}
    for i in range(n):
        tag, typ, cnt = struct.unpack_from(e + "HHI", raw, 12 * i)
        tags[tag] = (typ, cnt, raw[12 * i + 8:12 * i + 12])

    def values(tag):
        typ, cnt, field = tags[tag]
        if typ not in (3, 4) or not 0 < cnt < 1 << 16:
            return None
        fmt = e + ("H" if typ == 3 else "I") * cnt
        sz = struct.calcsize(fmt)
        if sz <= 4:
            return struct.unpack_from(fmt, field)
        at = struct.unpack_from(e + "I", field)[0]
        if at + sz > length:
            return None
        b = r.read(at, sz)
        return struct.unpack(fmt, b) if len(b) == sz else None
    if 256 not in tags or 257 not in tags:
        return False
    for tag, (typ, cnt, field) in tags.items():
        at = struct.unpack_from(e + "I", field)[0]
        if typ == 2 and cnt > 4:                     # ASCII ends with NUL (section 2, type 2)
            if at + cnt > length or r.read(at + cnt - 1, 1) != b"\0":
                return False
        elif tag == 700 and typ in (1, 7) and cnt > 4:   # XMP: an XML packet
            if at + cnt > length or r.read(at, 1) != b"<":
                return False
        elif tag == 34675 and typ == 7 and cnt >= 128:   # ICC profile: 'acsp' at byte 36 (ICC.1 7.2)
            if at + cnt > length or r.read(at + 36, 4) != b"acsp":
                return False
    pairs = [(a, c) for a, c in ((273, 279), (324, 325)) if a in tags and c in tags]
    if not pairs:
        return False
    for a, c in pairs:
        offs, counts = values(a), values(c)
        if offs is None or counts is None or len(offs) != len(counts):
            return False
        if any(o < 8 or o + k > length for o, k in zip(offs, counts)):
            return False
    return True


# ---------------------------------------------------------------- HEIF -----------------------------
def _boxes(b, p, end):
    """(type, body start, body end) of the boxes in b[p:end]; stops at one that does not fit."""
    while p + 8 <= end:
        sz, typ = struct.unpack_from(">I4s", b, p)
        hdr = 8
        if sz == 1:
            if p + 16 > end:
                return
            sz, hdr = struct.unpack_from(">Q", b, p + 8)[0], 16
        elif sz == 0:
            sz = end - p
        if sz < hdr or p + sz > end:
            return
        yield typ, p + hdr, p + sz
        p += sz


def _uint(b, p, n):
    return int.from_bytes(b[p:p + n], "big") if p + n <= len(b) else None


def heif_ok(r, length):
    """Every 'hvc1' item of the HEIF file (ISO/IEC 23008-12; iinf and iloc per ISO/IEC 14496-12
    8.11) is stored in the file (construction method 0) and its extents hold a chain of NAL units
    with 4-byte lengths (ISO/IEC 14496-15) that ends exactly at the end of the last one; None when
    the file names no such item or its tables cannot be read."""
    meta = None
    p = 0
    while p + 8 <= length:
        h = r.read(p, 16)
        sz, typ = struct.unpack_from(">I4s", h)
        hdr = 8
        if sz == 1:
            if len(h) < 16:
                return None
            sz, hdr = struct.unpack_from(">Q", h, 8)[0], 16
        elif sz == 0:
            sz = length - p
        if sz < hdr or p + sz > length:
            return None
        if typ == b"meta":
            meta = (p + hdr, p + sz)
            break
        p += sz
    if meta is None or meta[1] - meta[0] > 1 << 20:
        return None
    b = r.read(meta[0], meta[1] - meta[0])
    hvc1, places = set(), {}
    for typ, a, z in _boxes(b, 4, len(b)):
        if typ == b"iinf" and a + 4 <= z:
            q = a + 4 + (2 if b[a] == 0 else 4)
            for t2, a2, z2 in _boxes(b, q, z):
                if t2 == b"infe" and a2 + 4 <= z2 and b[a2] >= 2:
                    w = 2 if b[a2] == 2 else 4
                    if a2 + 4 + w + 6 <= z2 and b[a2 + 4 + w + 2:a2 + 4 + w + 6] == b"hvc1":
                        hvc1.add(_uint(b, a2 + 4, w))
        elif typ == b"iloc":
            got = _iloc(b, a, z)
            if got is None:
                return None
            places = got
    if not hvc1:
        return None
    for item in sorted(hvc1):
        if item not in places:
            return None
        method, extents = places[item]
        if method != 0 or not extents:
            return None
        data = bytearray()
        for o, n in extents:
            if n <= 0 or o + n > length:
                return False
            data += r.read(o, n)
        q = 0
        while q < len(data):
            if q + 5 > len(data):
                return False
            n = int.from_bytes(data[q:q + 4], "big")
            if n == 0 or q + 4 + n > len(data) or data[q + 4] & 0x80:
                return False
            q += 4 + n
    return True


def _iloc(b, a, z):
    """{item_ID: (construction method, [(offset, length)])} from an iloc box body, or None."""
    if a + 8 > z:
        return None
    v = b[a]
    if v > 2:
        return None
    osz, lsz, bsz = b[a + 4] >> 4, b[a + 4] & 15, b[a + 5] >> 4
    isz = b[a + 5] & 15 if v in (1, 2) else 0
    if any(x not in (0, 4, 8) for x in (osz, lsz, bsz, isz)):
        return None
    w = 2 if v < 2 else 4
    count = _uint(b, a + 6, w)
    if count is None:
        return None
    q = a + 6 + w
    out = {}
    for _ in range(count):
        item = _uint(b, q, w)
        q += w
        method = 0
        if v in (1, 2):
            method = _uint(b, q, 2)
            if method is None:
                return None
            method &= 15
            q += 2
        q += 2                                       # data_reference_index
        base = _uint(b, q, bsz) if bsz else 0
        q += bsz
        n = _uint(b, q, 2)
        q += 2
        if item is None or base is None or n is None:
            return None
        ext = []
        for _ in range(n):
            q += isz
            o, ln = _uint(b, q, osz) if osz else 0, _uint(b, q + osz, lsz) if lsz else 0
            if o is None or ln is None or q + osz + lsz > z:
                return None
            q += osz + lsz
            ext.append((base + o, ln))
        out[item] = (method, ext)
    return out
