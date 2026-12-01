"""Two-fragment recovery of QuickTime / ISO base media files whose movie box follows the media data.

When the top-level walk breaks right after 'mdat', the 'moov' box is looked for a whole number of
sectors later: that offset gives the gap. The split is then bounded by the chunk offset tables
(ISO/IEC 14496-12 8.7.5 'stco' / 'co64'): every chunk of a track whose samples have a recognisable
start (MPEG-4 Part 2 start codes, AVC length-prefixed NAL units, H.263 picture start codes, JPEG
SOI, MPEG audio frame headers) must be found at its stated offset before the split and gap bytes
later after it. Among the sector boundaries that satisfy every chunk, a boundary where another
file's header starts is preferred (the gap holds another file); otherwise the latest one is taken
and the output says the split is uncertain. Nothing here verifies the media content, so a join is
never more than "structure".
"""
from __future__ import annotations

import struct

from . import validators as VAL

CONTAINERS = {b"moov", b"trak", b"mdia", b"minf", b"stbl", b"edts", b"dinf"}
MAX_SEARCH = 256 << 20


def _boxes(b, p, end):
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


def tracks(moov: bytes):
    """[(sample format, [chunk offsets])] of every track in a 'moov' box body."""
    out = []

    def walk(p, end, cur):
        for typ, a, e in _boxes(moov, p, end):
            if typ == b"trak":
                t = {"fmt": None, "chunks": []}
                walk(a, e, t)
                out.append((t["fmt"], t["chunks"]))
            elif typ in CONTAINERS:
                walk(a, e, cur)
            elif cur is not None and typ == b"stsd" and e - a >= 16:
                cur["fmt"] = moov[a + 12:a + 16]
            elif cur is not None and typ in (b"stco", b"co64") and e - a >= 8:
                n = struct.unpack_from(">I", moov, a + 4)[0]
                w = 4 if typ == b"stco" else 8
                n = min(n, (e - a - 8) // w)
                cur["chunks"] = list(struct.unpack_from(">%d%s" % (n, "I" if w == 4 else "Q"), moov, a + 8))
    walk(0, len(moov), None)
    return out


def _sample_start_ok(fmt, d):
    if len(d) < 8:
        return False
    if fmt in (b"mp4v", b"MP4V"):
        return d[:3] == b"\0\0\1" and (d[3] in (0xB0, 0xB3, 0xB5, 0xB6) or d[3] <= 0x2F)
    if fmt in (b"avc1", b"avc3"):
        n = struct.unpack_from(">I", d)[0]
        return 1 <= n <= 1 << 24 and not d[4] & 0x80 and 1 <= d[4] & 0x1F <= 23
    if fmt in (b"s263", b"h263", b"H263"):
        return d[:2] == b"\0\0" and d[2] & 0xFC == 0x80
    if fmt in (b"jpeg", b"mjpa", b"mjpb"):
        return d[:3] == b"\xff\xd8\xff"
    if fmt in (b".mp3", b"ms\x00\x55"):
        return VAL.mpa_frame_len(d[:4]) is not None
    return None                                     # no recognisable sample start


def two_fragments(stream, st, v, kind, header_at, max_size):
    """(extents, length, meta) or None. v: the partial walk; header_at(stream offset) -> bool."""
    E = v.fail                                      # logical end of the media data: moov should be here
    if E <= 16:
        return None
    base = st + E
    pos, gap = base, None
    while pos < min(stream.size, base + MAX_SEARCH):
        b = stream.read(pos, 1 << 20)
        if len(b) <= 8:
            break
        i = b.find(b"moov", 4)
        while i >= 0:
            o = pos + i - 4
            if (o - base) % 512 == 0 and o > base:
                sz = struct.unpack_from(">I", b, i - 4)[0]
                if 16 <= sz <= 64 << 20:
                    gap = o - base
                    break
            i = b.find(b"moov", i + 1)
        if gap is not None:
            break
        pos += len(b) - 8
    if gap is None:
        return None
    hb = stream.read(base + gap, 8)
    msz = struct.unpack_from(">I", hb)[0]
    moov = stream.read(base + gap + 8, msz - 8)
    if len(moov) != msz - 8:
        return None
    length = E + msz
    while True:                                     # trailing top-level boxes (free, skip, uuid)
        t = stream.read(st + length + gap, 8)
        if len(t) < 8 or t[4:8] not in (b"free", b"skip", b"uuid", b"wide"):
            break
        n = struct.unpack_from(">I", t)[0]
        if n < 8:
            break
        length += n
    if length > max_size:
        return None
    A, B, checked = 8, E, 0                         # split s: A < s <= B
    for fmt, chunks in tracks(moov):
        if _sample_start_ok(fmt, b"\0" * 8) is None:
            continue
        for o in chunks:
            if not 8 <= o < E:
                continue
            ok_b = _sample_start_ok(fmt, stream.read(st + o, 8))
            ok_a = _sample_start_ok(fmt, stream.read(st + o + gap, 8))
            checked += 1
            if not ok_a:
                A = max(A, o)
            if not ok_b:
                B = min(B, o)
    if not checked or A >= B:
        return None
    cands = [s for s in range(-(-(st + A + 1) // 512) * 512, st + B + 1, 512)]
    if not cands:
        return None
    meta = {}
    pick = [c for c in cands if header_at(c)]
    if pick:
        s = pick[0] - st
    else:
        s = cands[-1] - st
        if len(cands) > 1:
            meta["split"] = f"uncertain: any sector boundary in +{cands[0] - st}..+{s}"
    exts = stream.extents(st, s) + stream.extents(st + s + gap, length - s)
    meta["fragments"] = f"split at +{s}, gap {gap} bytes"
    return exts, length, meta


def unplaced(stream, st, length):
    """For a movie whose top-level boxes give a consistent end: (good, bad) when a chunk offset
    (stco / co64) inside the file does not hold a sample start of its track's format, bad being
    the smallest such offset and good the largest offset before it that does (0 if none); None
    when every recognisable chunk is in place or nothing can be checked. A movie whose media data
    is interrupted by another file, or missing a fragment, fails here although its box sizes
    add up."""
    p, moov = 0, None
    while p + 8 <= length:
        h = stream.read(st + p, 16)
        if len(h) < 8:
            break
        sz, typ = struct.unpack_from(">I4s", h)
        hdr = 8
        if sz == 1:
            if len(h) < 16:
                break
            sz, hdr = struct.unpack_from(">Q", h, 8)[0], 16
        elif sz == 0:
            sz = length - p
        if sz < hdr or p + sz > length:
            break
        if typ == b"moov":
            if sz - hdr <= MAX_MOVIE:
                moov = stream.read(st + p + hdr, sz - hdr)
            break
        p += sz
    if not moov:
        return None
    ok, bad = [], []
    for fmt, chunks in tracks(moov):
        if _sample_start_ok(fmt, b"\0" * 8) is None:
            continue
        for o in chunks:
            if 8 <= o < length:
                (ok if _sample_start_ok(fmt, stream.read(st + o, 8)) else bad).append(o)
    if not bad:
        return None
    b = min(bad)
    return max([o for o in ok if o < b], default=0), b


MAX_MOVIE = 64 << 20
