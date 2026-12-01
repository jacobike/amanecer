"""Reassembly of a PNG stored in fragments in any order, one chunk CRC-32 at a time (PNG 3rd ed. 5.3).

The chunks are walked from the signature. Where a chunk fails (an implausible header or a CRC-32
that does not match), the fragment ends at a sector boundary s inside that chunk or its header,
and the continuation is back-solved from chunk headers found elsewhere:

  1. Two pieces. A header at stream position p (of a type the file has used so far, IDAT or IEND)
     that is the failing chunk's own header or the one after it implies the continuation's
     displacement: the bytes after s lie at s + d with d = p - (logical position of that header).
     d must keep the fragment sector-aligned (a multiple of 512). The nearest MAX_PLACES
     displacements are tried with every split s; the join is kept only when exactly one (s, d)
     lets the chunk pass its CRC-32.
  2. Three pieces, when no two-piece join passes and the chunk's header is whole: the chunk breaks
     at s1, continues in a middle fragment of L bytes at sector t1, and ends in a third fragment
     that is followed by a chunk header at p. CRC-32 is linear over GF(2): with crc32 prefix values
     P at every sector boundary of the window, the CRC of any sector-aligned stretch [i, i + L)
     is P[i + L] ^ shift(L, P[i]), where shift(n, .) is the crc32_combine operator (appending n
     bytes). For each L the CRC the middle piece must have is solved from the chunk's stored CRC,
     the known first piece and the third piece implied by p, and looked up among all stretches of
     that length. The join is kept only when exactly one (s1, t1, L, p) passes. A chunk split over
     four or more fragments is not searched: one CRC-32 cannot single out two unknown pieces.

The whole file is then validated by validators.png. Every boundary is where a CRC-32 passes, so
nothing is guessed; a file missing a fragment stays partial.

Prior work: the three-piece join by CRC-32 linearity is the method of Scalpel3's PNG carving
(Waguespack et al., arXiv 2608.20363, 2026, section 6.1); syntactical PNG carving is also described
by Hilgert, Lambertz, Rybalka and Schell, Digital Investigation 29 (2019) S22-S30.
"""
from __future__ import annotations

import operator
import struct
import zlib

from .zipfrag import Index, _Logical

WINDOW = 64 << 20
MAX_PIECES = 64
MAX_PLACES = 64               # displacements tried per break
CHECK_BYTES = 1 << 30         # chunk bytes checked per file (each check charged its length + 12)
STRETCHES = 1 << 24           # stretch CRCs evaluated per file by the three-piece search
SIG = b"\x89PNG\r\n\x1a\n"
S = 512


def _header(h):
    """(length, type) of a plausible chunk header, or None (as validators.png reads one)."""
    if len(h) < 8:
        return None
    ln, typ = struct.unpack(">I4s", h)
    if ln > 1 << 31 or not typ.isalpha():
        return None
    return ln, typ


def _chunk_ok(read, at):
    """(length, type) of the chunk at logical `at` when its CRC-32 holds, else None."""
    hd = _header(read(at, 8))
    if hd is None:
        return None
    ln, typ = hd
    crc, q, left = zlib.crc32(typ), at + 8, ln
    while left:
        b = read(q, min(left, 1 << 20))
        if not b:
            return None
        crc = zlib.crc32(b, crc)
        q += len(b)
        left -= len(b)
    s = read(q, 4)
    if len(s) < 4 or struct.unpack(">I", s)[0] != crc & 0xFFFFFFFF:
        return None
    return hd


# CRC-32 over GF(2). A linear map on 32-bit values is a list of 32 columns (the images of each
# bit); zlib.crc32(A + B) == shift(len(B), zlib.crc32(A)) ^ zlib.crc32(B).

def _times(cols, v):
    out, i = 0, 0
    while v:
        if v & 1:
            out ^= cols[i]
        v >>= 1
        i += 1
    return out


def _compose(a, b):
    """The map a after b."""
    return [_times(a, c) for c in b]


def _powers():
    m = [0xEDB88320] + [1 << i for i in range(31)]        # one zero bit appended
    for _ in range(3):
        m = _compose(m, m)                                # one zero byte
    out = []
    for _ in range(48):
        out.append(m)
        m = _compose(m, m)
    return out


_POW2 = _powers()                                         # shift by 2**i bytes


def _shift_cols(n):
    cols, i = [1 << b for b in range(32)], 0
    while n:
        if n & 1:
            cols = _compose(_POW2[i], cols)
        n >>= 1
        i += 1
    return cols


def _inverse(cols):
    pairs = [(cols[i], 1 << i) for i in range(32)]
    for j in range(32):
        k = next(k for k in range(j, 32) if pairs[k][0] >> j & 1)
        pairs[j], pairs[k] = pairs[k], pairs[j]
        for k in range(32):
            if k != j and pairs[k][0] >> j & 1:
                pairs[k] = (pairs[k][0] ^ pairs[j][0], pairs[k][1] ^ pairs[j][1])
    return [pairs[j][1] for j in range(32)]


def _tables(cols):
    return [[_times(cols, v << 8 * b) for v in range(256)] for b in range(4)]


class Prefix:
    """zlib.crc32 of stream[origin : origin + 512 k] for k = 0..n (origin and the end sector-aligned)."""

    def __init__(self, stream, origin, end):
        self.origin, self.p, c = origin, [0], 0
        for q in range(origin, end, 1 << 20):
            b = stream.read(q, min(1 << 20, end - q))
            for k in range(0, len(b) - S + 1, S):
                c = zlib.crc32(b[k:k + S], c)
                self.p.append(c)
            if len(b) % S:
                break
        self.planes = [bytes(c >> 8 * k & 255 for c in self.p) for k in range(4)]   # byte k of each value


class Indexes:
    def __init__(self, stream):
        self.stream, self.by_type, self.prefix = stream, {}, None

    def find(self, typ, lo, hi):
        if typ not in self.by_type:
            self.by_type[typ] = Index(self.stream, typ)
        return self.by_type[typ].find(lo, hi)

    def prefixes(self, lo, hi):
        if self.prefix is None or (self.prefix.origin, self.prefix_end) != (lo, hi):
            self.prefix, self.prefix_end = Prefix(self.stream, lo, hi), hi
        return self.prefix


class _Spent(Exception):
    pass


def reassemble(stream, st, max_size, indexes):
    """(pieces [(logical start, stream offset)], length) of the PNG whose signature is at stream
    offset st, or None."""
    if stream.read(st, 8) != SIG:
        return None
    lo, hi = max(0, st - WINDOW) // S * S, min(stream.size, st + WINDOW)
    pieces, types = [(0, st)], {b"IDAT", b"IEND"}
    budget, p = [CHECK_BYTES, STRETCHES], 8
    while p < max_size:
        read = _Logical(stream, pieces).read
        hd = _chunk_ok(read, p)
        if hd is not None:
            types.add(hd[1])
            p += 12 + hd[0]
            if hd[1] == b"IEND":
                break
            continue
        if len(pieces) >= MAX_PIECES:
            return None
        try:
            got = _place(stream, indexes, pieces, p, types, lo, hi, budget)
        except _Spent:
            return None
        if got is None:
            return None
        pieces += got
    else:
        return None
    out = [(at, at + d) for at, d in pieces]
    spans = sorted((out[i][1], out[i][1] + (out[i + 1][0] if i + 1 < len(out) else p) - out[i][0])
                   for i in range(len(out)))
    if spans[0][0] < 0 or max(e for _s, e in spans) > stream.size:
        return None
    if any(spans[i][1] > spans[i + 1][0] for i in range(len(spans) - 1)):
        return None
    return out, p


def _heads(stream, indexes, types, lo, hi):
    """Stream positions of plausible chunk headers of the given types in [lo, hi)."""
    out = set()
    for typ in types:
        for t in indexes.find(typ, lo, hi):
            if t >= 4 and _header(stream.read(t - 4, 8)) is not None:
                out.add(t - 4)
    return sorted(out)


def _place(stream, indexes, pieces, cs, types, lo, hi, budget):
    """The pieces [(logical start, displacement)] that continue the file so that the chunk at
    logical cs passes, or None."""
    last, cur = pieces[-1]
    read = _Logical(stream, pieces).read
    hd = _header(read(cs, 8))
    if hd is not None:
        targets = [cs, cs + 12 + hd[0]]
        top = cs + 12 + hd[0]
    else:
        targets, top = [cs], cs + 7
    splits = [s for s in range(top // S * S, cs - 1, -S) if s > last]
    if not splits:
        return None
    heads = _heads(stream, indexes, types, lo, hi)
    places = {h - target for target in targets for h in heads}
    places = sorted((d for d in places if d % S == 0 and d != cur), key=lambda x: (abs(x - cur), x))
    hits = set()
    for d in places[:MAX_PLACES]:
        for s in splits:
            joined = _Logical(stream, pieces + [(s, d)]).read
            h2 = _header(joined(cs, 8))
            budget[0] -= 12 + (h2[0] if h2 else 0)
            if budget[0] < 0:
                raise _Spent
            if h2 is not None and _chunk_ok(joined, cs) is not None:
                hits.add((s, d))
    if hits:
        return [hits.pop()] if len(hits) == 1 else None
    if hd is None:
        return None
    got = _middle(stream, indexes, pieces, cs, 12 + hd[0], heads, lo, hi, budget)
    return got


def _spans(pieces, upto):
    """Stream spans [(start, end)] of the pieces, the last one ending at logical `upto`."""
    return [(at + d, (pieces[i + 1][0] if i + 1 < len(pieces) else upto) + d)
            for i, (at, d) in enumerate(pieces)]


def _middle(stream, indexes, pieces, cs, whole, heads, lo, hi, budget):
    """Three-piece join of the chunk of `whole` bytes at logical cs (header in the current piece)
    by CRC algebra: [(s1, t1 - s1), (s1 + L, d2)] when exactly one middle piece passes."""
    last, _cur = pieces[-1]
    read = _Logical(stream, pieces).read
    end = cs + whole - 4                                  # logical position of the stored CRC
    splits = [s for s in range(-(-(cs + 8) // S) * S, end - S, S) if s > last]
    if not splits:
        return None
    pre = indexes.prefixes(lo, hi)
    n = len(pre.p) - 1
    by_residue = {}
    for h in heads:
        by_residue.setdefault(h % S, []).append(h)
    a_crc = {s: zlib.crc32(read(cs + 4, s - cs - 4)) for s in splits}
    unshift, hits = {}, set()
    for m in range(1, (end - splits[0] - 1) // S + 1):
        L = m * S
        shift_l = _shift_cols(L)
        queries = {}
        for s1 in splits:
            c_len = end - s1 - L                          # chunk data bytes in the third piece
            if c_len <= 0:
                continue
            for p in by_residue.get((c_len + 4) % S, ()):  # the third piece starts at p - c_len - 4
                t2 = p - c_len - 4
                if t2 < lo:
                    continue
                tail = stream.read(t2, c_len + 4)
                if len(tail) < c_len + 4:
                    continue
                if c_len not in unshift:
                    unshift[c_len] = _inverse(_shift_cols(c_len))
                stored = struct.unpack(">I", tail[c_len:])[0]
                want = _times(unshift[c_len], stored ^ zlib.crc32(tail[:c_len])) ^ _times(shift_l, a_crc[s1])
                queries.setdefault(want, []).append((s1, t2, p))
        if not queries or n < m:
            continue
        budget[1] -= n - m + 1
        if budget[1] < 0:
            raise _Spent
        x, k = operator.xor, n - m + 1
        tb, pl = _tables(shift_l), pre.planes
        shifted = map(x, map(x, map(tb[0].__getitem__, pl[0][:k]), map(tb[1].__getitem__, pl[1][:k])),
                      map(x, map(tb[2].__getitem__, pl[2][:k]), map(tb[3].__getitem__, pl[3][:k])))
        stretch = list(map(x, pre.p[m:], shifted))
        for want, cands in queries.items():
            i = -1
            while True:
                try:
                    i = stretch.index(want, i + 1)
                except ValueError:
                    break
                for s1, t2_, p in cands:
                    hit = _check3(stream, pieces, cs, s1, pre.origin + i * S, L, t2_, p)
                    if hit is not None:
                        hits.add(hit)
    if len(hits) != 1:
        return None
    s1, t1, L, d2 = hits.pop()
    return [(s1, t1 - s1), (s1 + L, d2)]


def _check3(stream, pieces, cs, s1, t1, L, t2, p):
    """(s1, t1, L, d2) when the middle piece [t1, t1 + L) and the third piece from t2 (up to the
    header at p) overlap neither each other nor the pieces before, and the chunk passes."""
    spans = _spans(pieces, s1) + [(t1, t1 + L), (t2, p)]
    spans.sort()
    if any(spans[i][1] > spans[i + 1][0] for i in range(len(spans) - 1)):
        return None
    d2 = t2 - (s1 + L)
    if _chunk_ok(_Logical(stream, pieces + [(s1, t1 - s1), (s1 + L, d2)]).read, cs) is None:
        return None
    return s1, t1, L, d2
