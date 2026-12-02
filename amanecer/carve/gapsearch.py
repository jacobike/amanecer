"""Gaps of any content inside a carved span, located by the file's own format.

A file split into sector-aligned fragments with other data between them, carved as one run from its
header, holds that data. carve.gapfill removes such data when it is foreign by its own content
(text, one repeated byte); here the data may be anything (random, compressed, part of another
file), and only the format locates where the file breaks and where it resumes:

  JPEG  the first scan is Huffman-decoded (T.81 F.2.2) up to the first code no table holds, the
        first DC size above 11, the first block past 63 coefficients or the first marker inside an
        MCU; the break lies at a sector boundary at or before that byte
  GIF   every image's LZW code stream (GIF89a appendix F) is decoded through its data sub-blocks up
        to the first code past the table, the first pixel past width x height, the first
        sub-block after a shorter one (a sub-block shorter than the image's first is its last) or
        the first block that is no extension, image or trailer
  TIFF  IFD0 is read at its stated offset or whole sectors past it (writers that place it after the
        image data); every strip, Deflate or LZW coded, must inflate or decode to exactly the bytes
        its rows hold (zlib's Adler-32 for Deflate, the end code for LZW, TIFF 6.0 section 13), and
        a strip that does not is where the file breaks
  BMP   (uncompressed, 8 to 32 bits) and uncompressed TIFF: each sector of the pixel rows is
        compared with the bytes one row above it (sum of absolute differences); a sector that
        differs at least twice as much as the sector before it is where the rows may break

From a JPEG or GIF break, every split at a sector (cluster) boundary from the break back over
MAX_SPLITS units (for JPEG from REACH bytes past it, what the failing symbol may have read) is
tried with every gap of 1 to max_gap units, as in Garfinkel's bifragment gap carving (DFRWS 2007,
section 5.2.1). Each join is walked on from the state of the walk at its split; the joins whose
walk holds furthest past the split (CAP bytes at the most) are followed first, DESCENTS of them
with an equal share of the work left each, and the next break is searched the same way, for at
most four pieces. When the run as one piece walked to an end marker, the joins that hold beyond
those followed are walked to that end, with a quarter of the work left, for one that passes.
A TIFF strip that fails is joined at the smallest whole-sector shift at which it or a later strip
decodes, with the split the first sector boundary at which the strips between decode. A BMP or
uncompressed TIFF break is joined at the gap after which the sector continues the row above most
closely, kept only when it differs from the row above less than half as much as every removed
sector does from the row above where it would lie, and the whole row after the join continues
the row above (rows_hold).

A file is kept only when the whole of it then passes its format's check (JPEG scan to its MCU
count, GIF LZW pixel counts, TIFF strips, BMP zero row padding; without padding, the rows at every
join) and failed it as one run: a file that passes as is is never cut. The search is deterministic
and charged to the file's work budget (carver.Budget): TRY_COST plus the bytes walked for every
join tried, TRY_COST plus the strip for every TIFF strip decoded, the bytes compared for every row
test, and JOIN_COST plus the file's length for every whole-file check. The Rust implementation
(carve/gapsearch.rs) takes the same joins and charges the same work.
"""
from __future__ import annotations

import bisect
import operator
import struct
import zlib

from . import gapfill, jpegdec
from . import validators as VAL

FAMILIES = {"jpeg", "gif", "bmp", "tiff"}
MAX_SPLITS = 8          # units before a break where a split is tried
CAP = 4096              # bytes a join must hold past its split to rank with the best
DESCENTS = 4            # joins followed from one break
MAX_PIECES = 4
TRY_COST = 1024         # charged for every join tried, besides the bytes its walk covers
WINDOW = 1 << 20        # JPEG scan data decoded per read
MARGIN = 4096           # an MCU of at most 10 blocks never takes more bytes than this
KEEP = 1 << 20          # checkpoints kept this far before where a walk stops
NEXT_STRIPS = 8         # strips after a failing one in which a TIFF's shift is looked for

PASS, FAIL, HELD, STOP = 0, 1, 2, 3
ERRORS = (ValueError, IndexError, struct.error, OverflowError, MemoryError, RecursionError, zlib.error)


class Walk:
    """status: PASS (the format's walk reached the end of the file at `at`), FAIL (it breaks at
    logical offset `at`) or HELD (no break before `at`, the cap); cks: [(key, state)] sorted by
    key, states the walk can resume from that read no byte at or after `key`."""

    __slots__ = ("status", "at", "cks", "keys")

    def __init__(self, status, at, cks):
        self.status, self.at, self.cks, self.keys = status, at, cks, None

    def resume(self, s):
        """The last checkpoint that reads nothing at or after s, or None (start over)."""
        if self.keys is None:
            self.keys = [k for k, _ in self.cks]
        i = bisect.bisect_right(self.keys, s) - 1
        return self.cks[i] if i >= 0 else None


def _trim(cks, at):
    """The checkpoints from KEEP bytes before `at` on, and the last one before that."""
    i = bisect.bisect_left([k for k, _ in cks], at - KEEP)
    return cks[max(0, i - 1):]


def search(stream, st, sig, v, lim, unit, max_gap, work):
    """(V, pieces) of the file at stream offset st with gaps removed, or None. v: the walk of the
    whole run (None when it did not parse); work: a carver.Budget."""
    from .carver import Fragments
    fam = sig.name
    if fam not in FAMILIES or v is not None and v.level == "checked":
        return None
    r = Fragments(stream, [(0, st)], lim)
    try:
        if fam == "tiff":
            return _tiff(stream, st, sig, v, lim, unit, max_gap, work)
        if v is None:
            return None
        if fam == "bmp":
            if v.level != "structure":
                return None
            g = gapfill._bmp_rows(r, v.length)
            if g is None:
                return None
            work.charge(_join_cost() + v.length)
            if gapfill.bmp_ok(r, v.length) is True:
                return None
            return _rows(stream, st, sig, unit, max_gap, work, g[0], g[1], g[2], None)
        walker = JpegWalker() if fam == "jpeg" else GifWalker()
        if fam == "jpeg" and _jpeg_head(r) is None:
            return None
        first = walker.walk(r, None, lim)
        work.charge(TRY_COST + first.at)
        if first.status != FAIL:
            return None
        if v.level == "structure":
            work.charge(_join_cost() + v.length)
            if gapfill.evidence(fam, Fragments(stream, [(0, st)], v.length), v) is not False:
                return None
        end = st + v.length if v.level == "structure" else None
        return _level(stream, sig, walker, [(0, st)], first, unit, max_gap, work, end)
    except ERRORS:
        return None


def _join_cost():
    from .carver import JOIN_COST
    return JOIN_COST


def _level(stream, sig, walker, pieces, res, unit, max_gap, work, end):
    """Joins after the break of walk `res` over `pieces`: (V, pieces) of the first layout whose
    whole file passes, or None. end: the stream offset where the run as one piece ended (its end
    marker), or None."""
    from .carver import Budget, Fragments
    lo, so = pieces[-1]
    base = so - lo
    top = (base + res.at + walker.REACH) // unit * unit - base
    splits = list(range(top, lo, -unit))[:MAX_SPLITS]
    old = Fragments(stream, pieces, min(sig.max_size, stream.size - so + lo))
    cks = {s: walker.at_split(old, res, s, work) for s in splits}
    ranked = []
    for g in range(1, max_gap + 1):
        for s in splits:
            if work.spent:
                return None
            at = base + s + g * unit
            if at >= stream.size:
                continue
            cand = pieces + [(s, at)]
            limit = min(sig.max_size, stream.size - at + s)
            ck = cks[s]
            w = _walk(walker, Fragments(stream, cand, limit), ck, min(limit, s + CAP), s)
            work.charge(TRY_COST + max(0, w.at - (ck[0] if ck else 0)))
            if w.status == PASS:
                got = _final(stream, sig, cand, work, None)
                if got is not None:
                    return got
                continue
            prog = CAP if w.status == HELD else min(CAP, w.at - s)
            if prog > 0:
                ranked.append((-prog, g, -s, cand, ck, limit, w.status == HELD))
    ranked.sort(key=lambda t: t[:3])
    if end is not None and len(ranked) > DESCENTS:
        # the file's end is known (the run walked to an end marker): the joins that hold beyond
        # those followed are walked to it, with a quarter of the work left, for one that passes
        part = max(0, work.left) // 4
        share = Budget(part)
        for t in ranked[DESCENTS:]:
            if not t[6]:
                continue
            if share.spent:
                break
            s, cand, ck, limit = -t[2], t[3], t[4], t[5]
            stop = end - (cand[-1][1] - cand[-1][0])
            if stop <= s:
                continue
            w = _walk(walker, Fragments(stream, cand, limit), ck, min(limit, stop), s)
            share.charge(TRY_COST + max(0, w.at - (ck[0] if ck else 0)))
            if w.status == PASS:
                got = _final(stream, sig, cand, share, None)
                if got is not None:
                    work.charge(part - max(0, share.left))
                    return got
        work.charge(part - max(0, share.left))
    ranked = ranked[:DESCENTS]
    for i, (_p, _g, ms, cand, ck, limit, _held) in enumerate(ranked):
        if work.spent:
            return None
        # each join followed may spend an equal share of what is left
        part = max(0, work.left) // (len(ranked) - i)
        share = Budget(part)
        s = -ms
        w = _walk(walker, Fragments(stream, cand, limit), ck, limit, s)
        share.charge(TRY_COST + max(0, w.at - (ck[0] if ck else 0)))
        got = None
        if w.status == PASS:
            got = _final(stream, sig, cand, share, None)
        elif w.status == FAIL and w.at > s and len(cand) < MAX_PIECES:
            got = _level(stream, sig, walker, cand, w, unit, max_gap, share, end)
        work.charge(part - max(0, share.left))
        if got is not None:
            return got
    return None


def _walk(walker, r, ck, cap, s):
    try:
        return walker.walk(r, ck, cap)
    except ERRORS:
        return Walk(FAIL, s, [])


def _final(stream, sig, pieces, work, check):
    """(V, pieces) when the file read through `pieces` validates whole and passes its family's
    check (check(reader, V) for TIFF, carve.gapfill.evidence otherwise), else None."""
    from .carver import Fragments
    lo, so = pieces[-1]
    limit = min(sig.max_size, stream.size - so + lo)
    if limit <= lo:
        return None
    try:
        w = getattr(VAL, sig.validator)(Fragments(stream, pieces, limit))
    except ERRORS:
        w = None
    work.spend(w, lo)
    if w is None or w.level not in ("checked", "structure") or not w.length or w.length <= lo:
        return None
    work.charge(_join_cost() + w.length)
    r = Fragments(stream, pieces, w.length)
    try:
        if check is not None:
            e = check(r, w)
        else:
            e = gapfill.evidence(sig.name, r, w)
            if e == gapfill.ROWS:
                g = gapfill._bmp_rows(r, w.length)
                e = g is not None and rows_hold(stream, r, pieces, g[0], g[1], g[2])
    except ERRORS:
        return None
    return (w, pieces) if e is True else None


# ---------------------------------------------------------------- JPEG -----------------------------
class JpegWalker:
    """Huffman decoding of the first scan (baseline and extended sequential). A state is (byte
    offset, bit in that byte, MCUs done, the tables) at the start of every MCU. A walk that fails
    at a byte read the symbol there and up to REACH bytes after it."""

    REACH = 4

    @staticmethod
    def at_split(_r, res, s, _work):
        return res.resume(s)

    def walk(self, r, ck, cap):
        w = self._walk(r, ck, cap)
        w.cks = _trim(w.cks, w.at)
        return w

    @staticmethod
    def _walk(r, ck, cap):
        if ck is None:
            head = _jpeg_head(r)
            if not isinstance(head, tuple):
                return Walk(FAIL, head or 0, [])
            pos, bit, mcu = head[0].start, 0, 0
        else:
            pos, bit, mcu, head = ck[1]
        c, blocks = head
        total, dri = c.mcus, c.dri
        end = min(cap, r.limit)
        cks = []
        while True:
            if pos >= end:
                return Walk(HELD if end < r.limit else FAIL, end, cks)
            want = min(total, (mcu // dri + 1) * dri) if dri else total
            span = min(WINDOW, end - pos)
            # a window that reaches the cap reads MARGIN bytes past it, so the MCUs that start
            # before the cap decode whole
            ext = span + MARGIN if pos + span >= end and end < r.limit else span
            raw = r.read(pos, ext + 1)
            short = len(raw) < ext
            n = min(len(raw), ext)
            seg, stuffs, i, marker = bytearray(), [], 0, -1
            while True:
                j = raw.find(b"\xff", i, n)
                if j < 0:
                    seg += raw[i:n]
                    break
                if j + 1 >= len(raw):           # the last byte there is: data, not a marker
                    seg += raw[i:j + 1]
                    break
                if raw[j + 1] == 0:
                    seg += raw[i:j + 1]
                    stuffs.append(len(seg))
                    i = j + 2
                    if i >= n:
                        break
                    continue
                seg += raw[i:j]
                marker = j
                break
            reaches = short or pos + span >= end
            final = marker >= 0 or short or reaches and end >= r.limit
            status, used, mcu, marks = _mcus(seg, bit, blocks, mcu, want, final)

            def at(u, pos=pos, stuffs=stuffs):
                k = u >> 3
                return pos + k + bisect.bisect_right(stuffs, k)
            cks = _trim(cks, pos)
            for u, m in marks:
                cks.append((at(u) + (1 if u & 7 else 0), (at(u), u & 7, m, head)))
            if status == FAIL:
                return Walk(FAIL, at(used) if used is not None else pos + (marker if marker >= 0 else n), cks)
            if status == HELD:
                if reaches:
                    return Walk(HELD, at(used), cks)
                pos, bit = at(used), used & 7
                continue
            if marker < 0:
                return Walk(FAIL, at(used), cks)
            m = pos + marker
            while r.read(m + 1, 1) == b"\xff":         # fill bytes before a marker (B.1.1.2)
                m += 1
            if mcu == total:
                return Walk(PASS, pos + marker, cks)
            if r.read(m + 1, 1) != bytes([0xD0 + (mcu // dri - 1) % 8]):
                return Walk(FAIL, pos + marker, cks)
            pos, bit = m + 2, 0


def _jpeg_head(r):
    """((Ctx, block tables) of the first scan), or the offset where the marker segments before
    it break, or None when they hold nothing this decoder reads (progressive, no frame size)."""
    c = jpegdec.header(r.read(0, 1 << 18))
    if c is not None and c.mcus:
        luts = {}
        for key in sorted({(0, td) for _c, td, _a in c.scan} | {(1, ta) for _c, _t, ta in c.scan}):
            luts[key] = jpegdec._lookup(c.dht[key])
            if luts[key] is None:
                return None
        return c, [(luts[(0, td)], luts[(1, ta)]) for _c, td, ta in c.scan]
    if c is not None:
        return None
    p = 2
    while p < 1 << 18:
        m = r.read(p, 4)
        if len(m) < 4 or m[0] != 0xFF:
            return p
        t = m[1]
        if t == 0xFF:
            p += 1
            continue
        n = struct.unpack_from(">H", m, 2)[0]
        if t in (0x00, 0x01, 0xD8, 0xD9) or 0xD0 <= t <= 0xD7 or n < 2:
            return p
        if t in (0xC2, 0xC3) or 0xC5 <= t <= 0xCF and t not in (0xC8, 0xCC):
            return None
        if t == 0xDA:
            return p
        p += 2 + n
    return None


def _mcus(seg, bit, blocks, mcu, want, final):
    """Decode MCUs from bit `bit` of seg (stuffing removed) until `want` are done. Returns
    (status, bit offset, MCUs done, [(bit offset, MCU) of checkpoints]). FAIL: at that bit offset,
    or at the marker that ends seg when the offset is None. HELD: seg is not final and the next MCU
    may need bytes past it (its start). PASS: want reached with less than a byte of 1-bits left in
    a final seg."""
    n = len(seg)
    nbits = n * 8
    data = bytes(seg)           # bits past its end read as 1-bits
    used, marks = bit, []
    acc, have, i = int.from_bytes(data[0:4].ljust(4, b"\xff"), "big") & ((1 << (32 - bit)) - 1), 32 - bit, 4
    stop = nbits if final else nbits - MARGIN * 8
    while mcu < want:
        if final and used > stop:
            return FAIL, None, mcu, marks
        if not final and used >= stop:
            return HELD, used, mcu, marks
        marks.append((used, mcu))
        for dc, ac in blocks:
            if have < 32:
                acc = (acc & ((1 << have) - 1)) << 32 | int.from_bytes(data[i:i + 4].ljust(4, b"\xff"), "big")
                i += 4
                have += 32
            e = dc[(acc >> (have - 16)) & 0xFFFF]
            if not e or (e & 255) > 11:
                return FAIL, used if used < nbits else None, mcu, marks
            s = e & 255
            have -= (e >> 8) + s
            used += (e >> 8) + s
            k = 1
            while k < 64:
                if have < 32:
                    acc = (acc & ((1 << have) - 1)) << 32 | int.from_bytes(data[i:i + 4].ljust(4, b"\xff"), "big")
                    i += 4
                    have += 32
                e = ac[(acc >> (have - 16)) & 0xFFFF]
                if not e:
                    return FAIL, used if used < nbits else None, mcu, marks
                rs = e & 255
                s = rs & 15
                if s == 0:
                    have -= e >> 8
                    used += e >> 8
                    if rs != 0xF0:
                        break
                    k += 16
                else:
                    k += rs >> 4
                    if k > 63:
                        return FAIL, used if used < nbits else None, mcu, marks
                    have -= (e >> 8) + s
                    used += (e >> 8) + s
                    k += 1
            if k > 64:
                return FAIL, used if used < nbits else None, mcu, marks
        mcu += 1
    if used > nbits:
        return FAIL, None, mcu, marks
    left = nbits - used
    if not final or left >= 8 or left and data[n - 1] & ((1 << left) - 1) != (1 << left) - 1:
        return FAIL, used, mcu, marks
    return PASS, used, mcu, marks


# ---------------------------------------------------------------- GIF ------------------------------
class GifWalker:
    """The blocks of a GIF and the LZW code stream of every image through its data sub-blocks.
    A state inside an image's data is (offset of the next byte, bytes left in its sub-block, bit
    buffer, bits in it, pixels decoded, pixels wanted, minimum code size, sub-block size, images so
    far, code size, next code, previous code, code lengths, end code seen); one is taken at every
    clear code (code lengths None: a fresh table), and at a split on request. A walk that fails
    at a byte read nothing at or after it."""

    REACH = 0

    def at_split(self, r, res, s, work):
        """A state whose next byte is s, walked from the last checkpoint before s; else that
        checkpoint."""
        ck = res.resume(s)
        if ck is None:
            return None
        try:
            w = self.walk(r, ck, r.limit, s)
        except ERRORS:
            return ck
        work.charge(max(0, s - ck[0]))
        return w.cks[-1] if w.status == STOP else ck

    def walk(self, r, ck, cap, stop=-1):
        cks = []
        end = min(cap, r.limit)
        if ck is None:
            h = r.read(0, 13)
            if len(h) < 13 or h[:6] not in (b"GIF87a", b"GIF89a"):
                return Walk(FAIL, 0, cks)
            p, frames, img = 13 + (3 << ((h[10] & 7) + 1) if h[10] & 0x80 else 0), 0, None
        else:
            p, img, frames = ck[1][0], ck[1], ck[1][8]
        while True:
            if img is None:
                if p >= end:
                    return Walk(HELD if end < r.limit else FAIL, end, cks)
                t = r.read(p, 1)
                if t == b";":
                    return Walk(PASS, p + 1, cks) if frames else Walk(FAIL, p, cks)
                if t == b"!":
                    p += 2
                    while True:
                        if p >= end:
                            return Walk(HELD if end < r.limit else FAIL, end, cks)
                        b = r.read(p, 1)
                        if not b:
                            return Walk(FAIL, p, cks)
                        p += 1 + b[0]
                        if not b[0]:
                            break
                    continue
                if t != b",":
                    return Walk(FAIL, p, cks)
                d = r.read(p, 11)
                if len(d) < 11:
                    return Walk(FAIL, p, cks)
                w, hh, flags = struct.unpack_from("<HHB", d, 5)
                p += 10 + (3 << ((flags & 7) + 1) if flags & 0x80 else 0)
                b = r.read(p, 1)
                if not b or not 2 <= b[0] <= 8:
                    return Walk(FAIL, p, cks)
                p += 1
                frames += 1
                img = (p, 0, 0, 0, 0, w * hh, b[0], 0, frames, 0, 0, -1, None, False)
            status, p = _gif_image(r, img, end, stop, cks)
            if status is not None:
                return Walk(status, p, cks)
            img = None


def _gif_image(r, img, end, stop, cks):
    """Decode one image's data sub-blocks from state img. (None, offset after its block
    terminator) when it holds exactly its pixels, else (status, offset); (STOP, stop) with the
    state appended to cks when the next byte to read is `stop`."""
    p, left, acc, have, out, want, mcs, bs, frames, size, nxt, prev, lens, done = img
    clear = 1 << mcs
    eoi = clear + 1
    if lens is None:
        size, nxt, prev = mcs + 1, eoi + 1, -1
        lens = [1] * clear + [0] * (4096 - clear)
    else:
        lens = list(lens)
    while True:
        if left == 0:
            if p == stop:
                cks.append((p, (p, 0, acc, have, out, want, mcs, bs, frames, size, nxt, prev, tuple(lens), done)))
                return STOP, p
            if p >= end:
                return (HELD if end < r.limit else FAIL), end
            b = r.read(p, 1)
            if not b:
                return FAIL, p
            p += 1
            if b[0] == 0:
                return (None, p) if done or out == want else (FAIL, p - 1)
            if bs < 0:
                return FAIL, p - 1
            if not bs:
                bs = b[0]
            elif b[0] != bs:
                bs = -1                     # a shorter sub-block is the image's last
            left = b[0]
        n = left if not p < stop < p + left else stop - p
        chunk = r.read(p, n)
        if len(chunk) < n:
            return FAIL, p + len(chunk)
        if done:
            p += n
            left -= n
            if p == stop:
                cks.append((p, (p, left, acc, have, out, want, mcs, bs, frames, size, nxt, prev, tuple(lens), done)))
                return STOP, p
            continue
        for x in chunk:
            p += 1
            left -= 1
            acc |= x << have
            have += 8
            while have >= size:
                code = acc & ((1 << size) - 1)
                acc >>= size
                have -= size
                if code == clear:
                    size, nxt, prev = mcs + 1, eoi + 1, -1
                    cks.append((p, (p, left, acc, have, out, want, mcs, bs, frames, size, nxt, prev, None, False)))
                    continue
                if code == eoi:
                    if out != want:
                        return FAIL, p
                    done = True
                    break
                if prev < 0:
                    if code > clear:
                        return FAIL, p
                    out += 1
                else:
                    if code < nxt:
                        k = lens[code]
                    elif code == nxt:
                        k = lens[prev] + 1
                    else:
                        return FAIL, p
                    if nxt < 4096:
                        lens[nxt] = lens[prev] + 1
                        nxt += 1
                        if nxt == 1 << size and size < 12:
                            size += 1
                    out += k
                if out > want:
                    return FAIL, p
                prev = code
            if done:
                break
        if done:
            skip = left if not p < stop < p + left else stop - p
            p += skip
            left -= skip
        if p == stop:
            cks.append((p, (p, left, acc, have, out, want, mcs, bs, frames, size, nxt, prev, tuple(lens), done)))
            return STOP, p


# ---------------------------------------------------------------- rows (BMP, TIFF) -----------------
def _dist(a, b):
    return sum(map(abs, map(operator.sub, a, b)))


def _row_cost(r, x, stride, unit):
    """Sum of absolute differences between the unit at logical x and the bytes one row above."""
    a, b = r.read(x, unit), r.read(x - stride, unit)
    return _dist(a, b) if len(a) == unit and len(b) == unit else None


def _rows(stream, st, sig, unit, max_gap, work, off, stride, rows, check):
    """Joins in the pixel rows [off, off + stride * rows) of the file at st: at a unit that
    differs from the row above at least twice as much as the unit before it, the gap after which
    the unit continues the row above most closely. (V, pieces) or None."""
    from .carver import Fragments
    end = off + stride * rows
    pieces = [(0, st)]
    x = off + stride
    x += -(st + x) % unit
    prev = None
    while x + unit <= end and not work.spent:
        lo, so = pieces[-1]
        r = Fragments(stream, pieces, stream.size - so + lo)
        cur = _row_cost(r, x, stride, unit)
        work.charge(2 * unit)
        if cur is None:
            return None
        if prev is not None and cur >= 2 * prev and cur > 0 and len(pieces) < MAX_PIECES:
            got = _row_join(stream, pieces, r, x, cur, stride, unit, max_gap, work)
            if got is not None:
                # the rows may break one unit later, the unit at x being the file's own: a join
                # there that resumes elsewhere wins when its removed bytes fit the row above at
                # least twice as much worse, relative to the join, as those of the join at x
                nxt = _row_cost(r, x + unit, stride, unit)
                work.charge(2 * unit)
                later = None if nxt is None else _row_join(stream, pieces, r, x + unit, nxt, stride, unit, max_gap, work)
                if (later is not None and later[0][-1][1] != got[0][-1][1] + unit
                        and nxt * got[1] > 2 * cur * later[1]):
                    x, got = x + unit, later
                pieces, cur = got
        prev = cur
        x += unit
    if len(pieces) == 1 or work.spent:
        return None
    if check is None:
        return _final(stream, sig, pieces, work, None)
    return _final(stream, sig, pieces, work, lambda rr, w: check(rr, w, pieces))


def _row_join(stream, pieces, r, x, cur, stride, unit, max_gap, work):
    """(pieces with a join at x, its cost) for the gap whose next unit differs least from the row
    above x, when that is less than half the difference of every unit it removes from the row
    above where it would lie, and the whole row after the join continues the row above; else
    None."""
    from .carver import Fragments
    lo, so = pieces[-1]
    p = so + x - lo
    best = bg = None
    for g in range(1, min(max_gap, (stream.size - p) // unit - 1) + 1):
        cand = pieces + [(x, p + g * unit)]
        c = _row_cost(Fragments(stream, cand, stream.size - p - g * unit + x), x, stride, unit)
        work.charge(2 * unit)
        if c is not None and (best is None or c < best):
            best, bg = c, g
    if best is None or 2 * best >= cur:
        return None
    # a removed unit is no row of the image: it differs from the bytes one row above where it
    # would lie (as the file reads with the join) more than twice as much as the join does
    new = pieces + [(x, p + bg * unit)]
    nr = Fragments(stream, new, stream.size - p - bg * unit + x)
    for j in range(bg):
        a, b = stream.read(p + j * unit, unit), nr.read(x + j * unit - stride, unit)
        work.charge(2 * unit)
        if len(a) != unit or len(b) != unit or 2 * best >= _dist(a, b):
            return None
    # the whole row after the join continues the row above, as rows_hold judges it
    k = min(stride, 1 << 16)
    above = r.read(x - stride, k)
    after = nr.read(x, k)
    run = stream.read(p, k)
    work.charge(3 * k)
    if len(above) != k or len(after) != k or len(run) != k or 2 * _dist(after, above) >= _dist(run, above):
        return None
    return new, best


def rows_hold(stream, new, pieces, off, stride, rows):
    """At every join the row of bytes after it differs from the row above at most half as much
    as the removed bytes at the join do (carve.gapfill's test for BMP rows, any row layout)."""
    from .gapfill import _to_stream
    k = min(stride, 1 << 16)
    for i in range(1, len(pieces)):
        j = pieces[i][0]
        if j < off + stride or j + k > off + stride * rows:
            return False
        above, after = new.read(j - stride, k), new.read(j, k)
        run = stream.read(_to_stream(pieces[:i], j), k)
        if len(above) != k or len(after) != k or len(run) != k:
            return False
        if 2 * _dist(after, above) >= _dist(run, above):
            return False
    return True


# ---------------------------------------------------------------- TIFF -----------------------------
TYPES = {1: 1, 2: 1, 3: 2, 4: 4, 5: 8, 6: 1, 7: 1, 8: 2, 9: 4, 10: 8, 11: 4, 12: 8, 13: 4}


class Tiff:
    """IFD0 of a TIFF read at shift `shift` past its stated offset: strips [(offset, bytes, bytes
    decoded)] in offset order, compression and the row geometry."""

    def __init__(self, e, first, shift):
        self.e, self.first, self.shift = e, first, shift
        self.strips, self.comp, self.stride, self.rows = [], 1, 0, 0


def _ifd(read, e, first, shift):
    """Tiff from IFD0 at stream bytes read(first + shift ...), or None: 1 to 999 entries in strictly
    ascending tag order with known types, the image size, one sample plane, strips (not tiles) of
    equal counts whose bytes lie after the header, and sample sizes that are whole bytes."""
    nb = read(first + shift, 2)
    if len(nb) < 2:
        return None
    n = struct.unpack(e + "H", nb)[0]
    if not 0 < n < 1000:
        return None
    raw = read(first + shift + 2, 12 * n)
    if len(raw) < 12 * n:
        return None
    tags, last = {}, -1
    for i in range(n):
        tag, typ, cnt = struct.unpack_from(e + "HHI", raw, 12 * i)
        if tag <= last or typ not in TYPES:
            return None
        last = tag
        tags[tag] = (typ, cnt, raw[12 * i + 8:12 * i + 12])

    def values(tag, default=None):
        if tag not in tags:
            return default
        typ, cnt, field = tags[tag]
        if typ not in (3, 4) or not 0 < cnt < 1 << 20:
            return None
        fmt = e + ("H" if typ == 3 else "I") * cnt
        sz = struct.calcsize(fmt)
        if sz <= 4:
            return list(struct.unpack_from(fmt, field))
        b = read(struct.unpack_from(e + "I", field)[0] + shift, sz)
        return list(struct.unpack(fmt, b)) if len(b) == sz else None
    w, h = values(256), values(257)
    offs, counts = values(273), values(279)
    comp, spp = values(259, [1]), values(277, [1])
    bps, rps, planar = values(258, [1]), values(278, [0xFFFFFFFF]), values(284, [1])
    if None in (w, h, offs, counts, comp, spp, bps, rps, planar) or len(offs) != len(counts):
        return None
    if not offs or 322 in tags or planar[0] != 1 or not w[0] or not h[0] or not rps[0]:
        return None
    if any(b % 8 for b in bps) or len(bps) not in (1, spp[0]):
        return None
    t = Tiff(e, first, shift)
    t.comp = comp[0]
    t.stride = w[0] * sum(bps if len(bps) == spp[0] else bps * spp[0]) // 8
    t.rows = h[0]
    per = min(rps[0], h[0])
    order = sorted(range(len(offs)), key=lambda k: offs[k])
    for k in order:
        if offs[k] < 8 or not counts[k]:
            return None
        t.strips.append((offs[k], counts[k], min(per, max(0, h[0] - k * per)) * t.stride))
    return t


def _strip_ok(t, data, want):
    """A strip's bytes decode to exactly `want` bytes: Deflate (zlib stream, Adler-32, nothing
    after it) or LZW (TIFF 6.0 section 13, ending with the end code)."""
    if t.comp in (8, 32946):
        if len(data) < 2 or data[0] & 15 != 8 or (data[0] << 8 | data[1]) % 31:
            return False
        d = zlib.decompressobj()
        try:
            out = d.decompress(data, want + 1)
        except zlib.error:
            return False
        return d.eof and len(out) == want and not d.unused_data and not d.unconsumed_tail
    if t.comp == 5:
        return _tlzw(data, want)
    return False


def _tlzw(data, want):
    """True when the TIFF LZW codes in data (most significant bit first, 9 to 12 bits, the width
    growing one code early) give exactly `want` bytes before the end code."""
    n = len(data)
    if n < 2 or data[0] != 0x80 or data[1] & 0x80:         # starts with a clear code
        return False
    acc = have = i = out = 0
    size, nxt, prev = 9, 258, -1
    lens = [1] * 256 + [0] * (4096 - 256)
    while True:
        while have < size:
            if i >= n:
                return False
            acc = (acc << 8 | data[i]) & 0xFFFFFF
            i += 1
            have += 8
        code = (acc >> (have - size)) & ((1 << size) - 1)
        have -= size
        if code == 256:
            size, nxt, prev = 9, 258, -1
            continue
        if code == 257:
            return out == want
        if prev < 0:
            if code > 255:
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
                if nxt + 1 >= 1 << size and size < 12:
                    size += 1
            out += k
        if out > want:
            return False
        prev = code


def _tiff(stream, st, sig, v, lim, unit, max_gap, work):
    from .carver import Fragments
    h = stream.read(st, 8)
    if len(h) < 8 or h[:4] not in (b"II*\0", b"MM\0*"):
        return None
    e = "<" if h[:2] == b"II" else ">"
    first = struct.unpack_from(e + "I", h, 4)[0]
    if first < 8:
        return None

    def read(o, n):
        return stream.read(st + o, n) if st + o < stream.size else b""
    t = None
    for k in range((MAX_PIECES - 1) * max_gap + 1):
        if st + first + k * unit >= stream.size:
            break
        work.charge(TRY_COST)
        t = _ifd(read, e, first, k * unit)
        if t is not None:
            break
    if t is None or work.spent:
        return None
    if t.comp == 1:
        a = t.strips[0][0]
        if any(o != a + sum(c for _o, c, _w in t.strips[:i]) for i, (o, _c, _w) in enumerate(t.strips)):
            return None
        if sum(c for _o, c, _w in t.strips) < t.stride * t.rows or t.shift:
            return None
        return _rows(stream, st, sig, unit, max_gap, work, a, t.stride, t.rows,
                     lambda r, w, pieces: rows_hold(stream, r, pieces, a, t.stride, t.rows))
    if t.comp not in (5, 8, 32946):
        return None

    def ok_at(k, sh):
        o, c, want = t.strips[k]
        work.charge(TRY_COST + c)
        return _strip_ok(t, read(o + sh, c), want)

    def ok_in(k, pieces):
        o, c, want = t.strips[k]
        lo, so = pieces[-1]
        work.charge(TRY_COST + c)
        return _strip_ok(t, Fragments(stream, pieces, stream.size - so + lo).read(o, c), want)
    pieces, sh, k = [(0, st)], 0, 0
    total = t.shift
    while k < len(t.strips):
        if work.spent:
            return None
        if ok_at(k, sh):
            k += 1
            continue
        if len(pieces) >= MAX_PIECES:
            return None
        found = None
        for j in range(k, min(len(t.strips), k + NEXT_STRIPS)):
            for g in range(1, max_gap + 1):
                if total and sh + g * unit > total:
                    break
                if work.spent:
                    return None
                if ok_at(j, sh + g * unit):
                    found = (j, sh + g * unit)
                    break
            if found:
                break
        if found is None:
            return None
        j, sh2 = found
        lo = t.strips[k - 1][0] + t.strips[k - 1][1] if k else t.strips[0][0]
        hi = t.strips[j][0]
        base = st                       # logical 0 of the pieces so far, before shift sh
        s = lo + (-(base + sh + lo) % unit)
        join = None
        while s <= hi:
            cand = pieces + [(s, st + s + sh2)]
            if all(ok_in(m, cand) for m in range(k, j)):
                join = cand
                break
            if work.spent:
                return None
            s += unit
        if join is None:
            return None
        pieces, sh, k = join, sh2, j + 1
    if total != sh:
        if sh > total or len(pieces) >= MAX_PIECES:
            return None
        last = t.strips[-1][0] + t.strips[-1][1]
        s = last + (-(st + sh + last) % unit)
        if s > first:
            return None
        pieces = pieces + [(s, st + s + total)]
    if len(pieces) == 1:
        return None
    return _final(stream, sig, pieces, work, lambda r, w: _tiff_check(r, w, t))


def _tiff_check(r, w, t):
    """IFD0 read through r (no shift) gives the same strips, and every strip decodes."""
    u = _ifd(r.read, t.e, t.first, 0)
    if u is None or u.strips != t.strips:
        return False
    return all(_strip_ok(t, r.read(o, c), want) for o, c, want in t.strips)
