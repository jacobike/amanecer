"""Reassembly of a ZIP archive (and OOXML, ODF, JAR, EPUB, APK) stored in fragments in any order,
guided by its central directory (PKWARE APPNOTE.TXT 6.3.10, 4.3.7 and 4.3.12).

  1. The end-of-central-directory records within WINDOW bytes on either side of the local header
     that starts the archive are tried nearest first (at most MAX_EOCD). The central directory
     must lie whole right before the record and list a member at offset 0 whose name, method,
     CRC-32 and sizes are those of that local header.
  2. Every member's local header is looked for in the same window, at a position that keeps the
     member on a sector-aligned fragment: stream offset minus logical offset is a multiple of
     512. A header at the displacement of the member before it is taken first; otherwise the one
     nearest to that displacement.
  3. Members found at the same displacement lie in one fragment. Between two that differ, the
     fragment boundary is the sector boundary at which every member in between decompresses
     (stored or deflate) to its stated CRC-32 and size; a range where two or more members fail
     both ways holds a fragment with no local header and is not searched.
  4. The reassembled bytes are validated as a whole by validators.zip_; checked when the member
     CRCs cover every byte.

Nothing is guessed: each boundary is where CRC-32s pass, so an archive missing a fragment, or
with a member method that cannot be checked here, stays partial.

Prior work: Garfinkel, "Carving contiguous and fragmented files with fast object validation",
DFRWS 2007, section 4.2 (ZIP validation from the end and central directory records, and offsets
from self-referential structures).
"""
from __future__ import annotations

import bisect
import struct
import zlib

WINDOW = 64 << 20             # search distance on either side of the archive's first byte
BLOCK = 16 << 20              # unit of the signature index
MAX_EOCD = 16                 # end records tried per archive
MAX_DIRECTORY = 16 << 20      # largest central directory read
MAX_PIECES = 64
LOC, CEN, END, DESC = b"PK\x03\x04", b"PK\x01\x02", b"PK\x05\x06", b"PK\x07\x08"


class Index:
    """Positions of a byte pattern in the stream, found one BLOCK at a time and kept."""

    def __init__(self, stream, pattern):
        self.stream, self.pattern, self.blocks = stream, pattern, {}

    def find(self, lo, hi):
        out = []
        for b in range(lo // BLOCK, -(-hi // BLOCK)):
            if b not in self.blocks:
                base = b * BLOCK
                buf = self.stream.read(base, BLOCK + len(self.pattern) - 1)
                got, i = [], buf.find(self.pattern)
                while 0 <= i < BLOCK:
                    got.append(base + i)
                    i = buf.find(self.pattern, i + 1)
                self.blocks[b] = got
            out += [p for p in self.blocks[b] if lo <= p < hi]
        return out


class Indexes:
    def __init__(self, stream):
        self.loc, self.end = Index(stream, LOC), Index(stream, END)


def _local(h):
    """(flags, method, crc, compressed, uncompressed, name length, extra length) or None."""
    if len(h) < 30 or h[:4] != LOC:
        return None
    return struct.unpack_from("<HH4xIIIHH", h, 6)


def _directory(cd, count):
    """[(offset, flags, method, crc, compressed, uncompressed, name)] or None."""
    out, p = [], 0
    while p < len(cd):
        if cd[p:p + 4] != CEN or p + 46 > len(cd):
            return None
        flags, method, crc, csz, usz, nl, xl, cl = struct.unpack_from("<HH4xIIIHHH", cd, p + 8)
        off = struct.unpack_from("<I", cd, p + 42)[0]
        name = cd[p + 46:p + 46 + nl]
        if len(name) < nl:
            return None
        out.append((off, flags, method, crc, csz, usz, name))
        p += 46 + nl + xl + cl
    return out if p == len(cd) and len(out) == count else None


def _matches(h, name, entry):
    loc = _local(h)
    if loc is None:
        return False
    flags, method, crc, csz, usz, nl, _xl = loc
    _off, _f, e_method, e_crc, e_csz, e_usz, e_name = entry
    if method != e_method or name != e_name or nl != len(e_name):
        return False
    return bool(flags & 8) or (crc, csz, usz) == (e_crc, e_csz, e_usz)


def _member_ok(read, entry, at, end):
    """The member whose local header is at logical `at` decompresses to its stated CRC-32 and size
    and ends (with its data descriptor) by `end`. read(offset, n) reads the logical file."""
    _off, flags, method, crc, csz, usz, name = entry
    h = read(at, 30)
    loc = _local(h)
    if loc is None or flags & 1 or method not in (0, 8) or 0xFFFFFFFF in (csz, usz):
        return False
    if not _matches(h, read(at + 30, loc[5]), entry):
        return False
    p = at + 30 + loc[5] + loc[6]
    stop = p + csz
    if stop > end:
        return False
    d = zlib.decompressobj(-15) if method == 8 else None
    c, n, q = 0, 0, p
    while q < stop:
        b = read(q, min(1 << 20, stop - q))
        if not b:
            return False
        q += len(b)
        if d is None:
            o = b
        else:
            try:
                o = d.decompress(b)
            except zlib.error:
                return False
            if d.eof and (d.unused_data or q < stop):
                return False
        c, n = zlib.crc32(o, c), n + len(o)
    if d is not None and not d.eof or c != crc or n != usz:
        return False
    if flags & 8:
        t = read(stop, 16)
        t = t[4:] if t[:4] == DESC else t
        if len(t) < 12 or struct.unpack_from("<III", t) != (crc, csz, usz):
            return False
    return True


class _Logical:
    """Reader over pieces [(logical start, displacement)]: logical x is stream x + displacement."""

    def __init__(self, stream, pieces):
        self.stream, self.pieces = stream, pieces
        self.starts = [p[0] for p in pieces]

    def read(self, off, n):
        out = []
        end = off + n
        while off < end:
            i = bisect.bisect_right(self.starts, off) - 1
            hi = self.starts[i + 1] if i + 1 < len(self.pieces) else end
            k = min(end, hi) - off
            at = off + self.pieces[i][1]
            b = self.stream.read(at, k) if at >= 0 else b""
            out.append(b)
            if len(b) < k:
                break
            off += k
        return b"".join(out)


class Budget:
    """Bytes of member data left to check for one archive (each check is charged the member's
    compressed size, at least 4 KiB): a bound on the search, not a result."""

    def __init__(self, n):
        self.n = n

    def take(self, n):
        self.n -= max(n, 4096)
        return self.n >= 0


def _boundary(stream, members, a, b, da, db, lo, hi, ends, budget):
    """[(logical start, displacement)] of the pieces from the one at displacement da (holding
    member a) to the one at db (whose first located member, or the directory, is at hi): one split
    where members a..b-1 pass their checks read across it, or, when one member needs two, a middle
    piece starting at one of `ends` (sector-rounded physical ends of pieces already placed) or at
    the end of the da piece. None if nothing passes."""
    def start(j):
        return members[j][0] if j < b else hi

    def ok(j, pieces):
        if not budget.take(members[j][4]):
            raise _Spent
        return _member_ok(_Logical(stream, pieces).read, members[j], members[j][0], start(j + 1))
    j1 = a
    while j1 < b and ok(j1, [(0, da)]):
        j1 += 1
    j2 = b - 1
    while j2 >= a and ok(j2, [(0, db)]):
        j2 -= 1
    if j1 > j2:                                   # the split is where one member's header starts
        for x in range(j2 + 1, j1 + 1):
            if start(x) % 512 == 0 and lo < start(x) <= hi:
                return [(start(x), db)]
        return None
    if j1 < j2:
        return None
    first, last = start(j1), start(j1 + 1)
    # A piece lies inside the stream: the da piece ends by stream.size and the db piece starts at
    # or after 0, so the splits tried grow with the stream, not with the stated directory offset.
    top = min((last - 1) // 512 * 512, (stream.size - da) // 512 * 512)
    splits = range(top, first, -512)
    for s in splits:
        if s + db < 0:
            break
        if ok(j1, [(0, da), (s, db)]):
            return [(s, db)]
    for s1 in splits:
        cut = s1 + da                             # physical end of the da piece
        starts = sorted(set(ends) | {cut})
        for fm in starts:
            if fm == cut:
                continue
            for pb in starts:
                s2 = pb - db
                if pb == fm or not s1 < s2 < last or s2 % 512:
                    continue
                if ok(j1, [(0, da), (s1, fm - s1), (s2, db)]):
                    return [(s1, fm - s1), (s2, db)]
    return None


class _Spent(Exception):
    pass


CHECK_BYTES = 4 << 30         # member bytes checked per archive


def _layout(stream, st, indexes, members, cd_off, cd_delta, total, lo, hi):
    """Pieces [(logical start, stream offset)] or None."""
    locs = indexes.loc.find(lo, hi)
    by_residue = {}
    for p in locs:
        by_residue.setdefault(p % 512, []).append(p)
    anchors = [(0, st, 0)]                        # (logical, displacement, member index)
    for i in range(1, len(members)):
        entry = members[i]
        at, prev = entry[0], anchors[-1][1]
        want = at + prev
        cands = []
        for p in by_residue.get(want % 512, ()):
            h = stream.read(p, 30)
            loc = _local(h)
            if loc and _matches(h, stream.read(p + 30, loc[5]), entry):
                cands.append(p)
        if cands:
            p = min(cands, key=lambda q: (abs(q - want), q))
            anchors.append((at, p - at, i))
    pieces = [(0, st)]                            # displacements until the end
    ends = [-(-(total + cd_delta) // 512) * 512]
    budget = Budget(CHECK_BYTES)
    for k in range(1, len(anchors) + 1):
        a_at, da, ai = anchors[k - 1]
        if k < len(anchors):
            b_at, db, bi = anchors[k]
        else:
            b_at, db, bi = cd_off, cd_delta, len(members)
        if da == db:
            continue
        try:
            got = _boundary(stream, members, ai, bi, da, db, a_at, b_at, ends, budget)
        except _Spent:
            return None
        if got is None:
            return None
        for s, d in got:
            prev_start, prev_d = pieces[-1]
            ends.append(-(-(s + prev_d) // 512) * 512)
            pieces.append((s, d))
        if len(pieces) > MAX_PIECES:
            return None
    return [(at, at + d) for at, d in pieces]


def reassemble(stream, st, max_size, indexes):
    """(pieces [(logical start, stream offset)], length) of the archive whose first local header is
    at stream offset st, or None."""
    h = stream.read(st, 30)
    loc = _local(h)
    if loc is None:
        return None
    name = stream.read(st + 30, loc[5])
    lo, hi = max(0, st - WINDOW), min(stream.size, st + WINDOW)
    ends = sorted(indexes.end.find(lo, hi), key=lambda e: (abs(e - st), e))
    for e in ends[:MAX_EOCD]:
        rec = stream.read(e, 22)
        if len(rec) < 22:
            continue
        disk, cd_disk, _n, count, cd_size, cd_off, clen = struct.unpack_from("<HHHHIIH", rec, 4)
        if disk or cd_disk or not count or cd_size > MAX_DIRECTORY or cd_size > e:
            continue
        total = cd_off + cd_size + 22 + clen
        if total > max_size or len(stream.read(e + 22, clen)) < clen:
            continue
        members = _directory(stream.read(e - cd_size, cd_size), count)
        if not members:
            continue
        members.sort()
        if members[0][0] != 0 or not _matches(h, name, members[0]) or members[-1][0] >= cd_off:
            continue
        if any(members[i][0] == members[i + 1][0] for i in range(len(members) - 1)):
            continue
        pieces = _layout(stream, st, indexes, members, cd_off, e - cd_size - cd_off, total, lo, hi)
        if pieces is None:
            continue
        spans = sorted((pieces[i][1], pieces[i][1] + (pieces[i + 1][0] if i + 1 < len(pieces) else total)
                        - pieces[i][0]) for i in range(len(pieces)))
        if spans[0][0] < 0 or max(e for _s, e in spans) > stream.size:
            continue
        if any(spans[i][1] > spans[i + 1][0] for i in range(len(spans) - 1)):
            continue
        return pieces, total
    return None
