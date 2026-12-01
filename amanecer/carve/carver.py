"""Signature carving over a byte source, optionally restricted to unallocated space.

  1. The source is seen as a Stream: the concatenation of the ranges to search (the whole image, or a
     file system's free clusters). A file deleted from free space whose neighbours are still live is
     contiguous in this stream even though it is fragmented on disk, which is how allocated-space
     exclusion and fragmentation help each other.
  2. Every header pattern of the signature table is searched (core.native find_all when the source
     is an mmap-able image and the extension is built; bytes.find in windows otherwise). A family
     whose header has no fixed bytes names a probe that is run over every sector instead.
  3. Candidates are validated in order; a file accepted as `checked` or `structure` claims its
     range, and later candidates inside it are skipped (embedded thumbnails, archive members).
  4. When a fragment-capable validator breaks (a CRC fails, JPEG restart markers jump), bifragment
     gap carving (Garfinkel, "Carving contiguous and fragmented files with fast object validation",
     DFRWS 2007) tries every split at a cluster boundary between the last good offset and the
     failure, and every gap of 1..max_gap clusters, and keeps the first join the validator accepts.

Status (never `intact` unless a check over the whole content passed):
  intact               the validator's whole-content check passed ("checked")
  complete (unchecked) the structure gives a consistent end; nothing verifies the content
  partial              the start is valid, the end was not found (written up to the failure)
"""
from __future__ import annotations

import bisect
import struct
import time
from dataclasses import dataclass, field

from . import bmfffrag
from . import validators as VAL
from .signatures import TABLE, Sig


class Stream:
    """Concatenated source ranges: runs of (source offset, length)."""

    def __init__(self, read, runs):
        self.src = read
        self.runs = [(o, n) for o, n in runs if n > 0]
        self.starts, pos = [], 0
        for o, n in self.runs:
            self.starts.append(pos)
            pos += n
        self.size = pos

    def read(self, off, n):
        out = []
        end = min(off + n, self.size)
        while off < end:
            i = bisect.bisect_right(self.starts, off) - 1
            o, ln = self.runs[i]
            k = min(end, self.starts[i] + ln) - off
            out.append(self.src(o + off - self.starts[i], k))
            off += k
        return b"".join(out)

    def to_src(self, off):
        i = bisect.bisect_right(self.starts, off) - 1
        return self.runs[i][0] + off - self.starts[i]

    def extents(self, off, n):
        """[(source offset, length)] backing stream [off, off+n)."""
        out, end = [], min(off + n, self.size)
        while off < end:
            i = bisect.bisect_right(self.starts, off) - 1
            o, ln = self.runs[i]
            k = min(end, self.starts[i] + ln) - off
            s = o + off - self.starts[i]
            if out and out[-1][0] + out[-1][1] == s:
                out[-1] = (out[-1][0], out[-1][1] + k)
            else:
                out.append((s, k))
            off += k
        return out


@dataclass
class Carved:
    offset: int                 # source offset of the first byte
    length: int
    type: str
    status: str
    level: str
    extents: list               # [(source offset, length)]
    meta: dict = field(default_factory=dict)
    fragments: int = 1
    family: str = ""

    @property
    def name(self):
        return f"carved/{self.type}/{self.offset:012x}.{self.type}"


STATUS = {"checked": "intact", "structure": "complete (unchecked)", "unchecked": "complete (unchecked)",
          "partial": "partial", "handoff": "handoff"}


def _search(stream, sigs, find_all=None, log=None):
    """Sorted [(stream offset, Sig)] candidates."""
    pats = [(s, po, pat) for s in sigs for po, pat in s.heads]
    out = []
    W = 16 << 20
    if find_all is not None:
        for (o, n), base in zip(stream.runs, stream.starts):
            for s, po, pat in pats:
                for h in find_all(pat, 1, o + po, o + n):
                    st = h - po
                    if st >= o and st % s.align == 0:
                        out.append((base + st - o, s))
    else:
        k = max(len(p) + po for _s, po, p in pats)
        for (o, n), base in zip(stream.runs, stream.starts):
            pos = o
            while pos < o + n:
                m = min(W, o + n - pos)
                buf = stream.src(pos, m + k)[:o + n - pos]
                for s, po, pat in pats:
                    i = buf.find(pat)
                    while 0 <= i < m + po:
                        st = pos + i - po
                        if st >= o and st < pos + m and st % s.align == 0:
                            out.append((base + st - o, s))
                        i = buf.find(pat, i + 1)
                pos += m
    for s in sigs:
        if not s.probe:
            continue
        probe = getattr(VAL, s.probe)
        for (o, n), base in zip(stream.runs, stream.starts):
            pos = o + -o % 512
            while pos + 512 <= o + n:
                m = min(W, (o + n - pos) // 512 * 512)
                out += [(base + pos + i - o, s) for i in probe(stream.src(pos, m))]
                pos += m
    out = sorted(set((a, s.name) for a, s in out))
    from .signatures import BY_NAME
    return [(a, BY_NAME[n]) for a, n in out]


class TwoFragments:
    """Reader over [0, split) at start and [split, ...) at start + split + gap (stream offsets)."""

    def __init__(self, stream, start, split, gap, limit):
        self.stream, self.start, self.split, self.gap = stream, start, split, gap
        self.limit = limit

    def read(self, off, n):
        if off < 0 or off >= self.limit or n <= 0:
            return b""
        n = min(n, self.limit - off)
        if off + n <= self.split:
            return self.stream.read(self.start + off, n)
        if off >= self.split:
            return self.stream.read(self.start + off + self.gap, n)
        a = self.split - off
        return self.stream.read(self.start + off, a) + self.stream.read(self.start + self.split + self.gap, n - a)


SEARCH_SECONDS = 8.0        # per broken candidate: a bound on the fragment search, not a result


class Fragments:
    """Reader over pieces [(logical start, stream offset)]; the last piece runs to `limit`."""

    def __init__(self, stream, pieces, limit):
        self.stream, self.pieces, self.limit = stream, pieces, limit
        self.starts = [p[0] for p in pieces]
        self.start = pieces[0][1]

    def read(self, off, n):
        if off < 0 or off >= self.limit or n <= 0:
            return b""
        end, out = min(off + n, self.limit), []
        while off < end:
            i = bisect.bisect_right(self.starts, off) - 1
            lo, so = self.pieces[i]
            hi = self.starts[i + 1] if i + 1 < len(self.pieces) else end
            k = min(end, hi) - off
            out.append(self.stream.read(so + off - lo, k))
            off += k
        return b"".join(out)


MULTI = {"png", "zip", "flv", "jpeg"}       # a partial walk's last good offset is evidence a join held


def multifragment(stream, start, sig, v, cluster, max_gap, max_pieces=4, budget=6000, seconds=SEARCH_SECONDS):
    """Files in three or more pieces (Garfinkel's bifragment search generalised, one join at a
    time): at each break, every split between the last good offset and the failure and every gap of
    1..max_gap clusters is tried; a join that walks on past the split (the next PNG chunk CRC, ZIP
    member CRC, FLV tag chain or, for JPEG, a restart interval that decodes) is kept and the search
    continues from its next break. The file is accepted only when the whole walk passes as for two
    fragments. (V, pieces) or None."""
    fn = getattr(VAL, sig.validator)
    pieces, cur, tries = [(0, start)], v, 0
    t_end = time.monotonic() + seconds
    while len(pieces) < max_pieces:
        lo_l = pieces[-1][0]
        lo = max(cur.good, lo_l + 1)
        hi = max(cur.fail, cur.good + 1)
        splits = [b for b in range(-(-hi // cluster) * cluster, lo // cluster * cluster - 1, -cluster) if b > lo_l][:32]
        nxt = None
        for gap in range(cluster, max_gap * cluster + 1, cluster):
            for sp in splits:
                tries += 1
                if tries > budget or time.monotonic() > t_end:
                    return None
                ls, so = pieces[-1]
                cand = pieces + [(sp, so + (sp - ls) + gap)]
                lim = min(sig.max_size, stream.size - cand[-1][1] + sp)
                if lim <= sp:
                    continue
                w = fn(Fragments(stream, cand, lim))
                if w is None:
                    continue
                ok_join = sig.name != "jpeg" or _rst_continues(Fragments(stream, cand, lim), sp)
                if not ok_join:
                    continue
                if w.level in ("checked", "structure") and w.length and w.length > sp:
                    if len(cand) > 2 and (w.level == "checked" or w.meta.get("_joincheck") or sig.name == "jpeg"):
                        return w, cand
                    continue
                if w.level == "partial" and w.good >= sp + 512 and w.fail > cur.fail:
                    nxt = (cand, w)
                    break
            if nxt:
                break
        if nxt is None:
            return None
        pieces, cur = nxt
    return None


def bifragment(stream, start, sig, v, cluster, max_gap, budget=4096, embedded=(), seconds=SEARCH_SECONDS):
    """Garfinkel's bifragment gap carving: (V, split, gap) of the first accepted join, or None.
    embedded: [(split, gap)] where another validated file starts inside this one's range; the gap
    is that file's length (rounded up to sectors), the PhotoRec heuristic for a file interrupted by
    another one. Those are tried first, with a few sectors of slack."""
    fn = getattr(VAL, sig.validator)
    lo = (start + max(v.good, 1)) // cluster * cluster
    hi = -(-(start + max(v.fail, v.good + 1)) // cluster) * cluster
    splits = [b - start for b in range(hi, lo - 1, -cluster) if b - start > 0][:32]
    tries = 0
    hint = v.meta.get("_gap")
    gaps = [hint] if hint else [g * cluster for g in range(1, max_gap + 1)]
    if hint:
        splits = [b - start for b in range(hi, lo - 1, -512) if b - start > 0][:4096]
    pairs = [(sp, gap + k * 512, True) for sp, gap in embedded for k in range(9)]
    rest = [(sp, gap, False) for gap in gaps for sp in splits]
    if cluster < 4096:
        # with no file system the unit is a sector, but most media still allocate 4 KiB clusters:
        # joins on 4 KiB boundaries are tried first
        rest.sort(key=lambda t: (start + t[0]) % 4096 != 0 or t[1] % 4096 != 0)
    pairs += rest
    t_end = time.monotonic() + seconds
    for sp, gap, emb in pairs:
        tries += 1
        if tries > budget or time.monotonic() > t_end:
            return None
        lim = min(sig.max_size, stream.size - start - gap)
        if lim <= sp:
            continue
        w = fn(TwoFragments(stream, start, sp, gap, lim))
        if w is not None and w.level in ("checked", "structure") and w.length and w.length > sp:
            if sig.name == "pdf" and not VAL.pdf_join_ok(TwoFragments(stream, start, sp, gap, w.length), w.length, sp):
                continue
            if (w.level == "checked" or w.meta.get("_joincheck") or emb
                    or sig.name == "jpeg" and _rst_continues(TwoFragments(stream, start, sp, gap, w.length), sp)):
                return w, sp, gap
    return None


MIN_TEXT_RUN = 1024     # text runs shorter than this are dropped unless asked for (carve --keep-small-text)
TEXT_FAMILIES = {"html", "eml", "mbox"}      # lengths cut from text runs, not stated by the file
EMBED_JOIN = {"jpeg", "ole", "pdf", "zip", "png", "gzip", "flv"}


def _embedded(stream, cands, st, sig, v, lim, cache):
    """[(split, gap)]: other candidates that start inside [st, st + fail] and validate to a whole
    file; the interrupted file may resume right after them."""
    i = bisect.bisect_right(cands, (st, "\xff"), key=lambda c: (c[0], c[1].name))
    end = st + max(v.fail, v.good) + 512
    out = []
    while i < len(cands) and cands[i][0] <= end and len(out) < 8:
        o, s2 = cands[i]
        i += 1
        if o <= st or o % 512:
            continue
        if o not in cache:
            try:
                w = getattr(VAL, s2.validator)(VAL.Reader(stream.read, o, min(s2.max_size or 4096, stream.size - o)))
            except (ValueError, IndexError, struct.error, OverflowError, MemoryError, RecursionError):
                w = None
            cache[o] = -(-w.length // 512) * 512 if w is not None and w.length and w.level in (
                "checked", "structure") else None
        if cache[o]:
            out.append((o - st, cache[o]))
    return out


def _rst_continues(r, split):
    """JPEG join check: the first restart marker after the split continues the RST0..7 cycle of the
    last one before it, and the restart interval that holds the split Huffman-decodes to exactly
    its MCU count (carve.jpegdec). A JPEG without restart markers gives no evidence, so no join
    is accepted; one whose tables cannot be decoded here (progressive) falls back to the cycle and
    to the interval holding no marker or zero run."""
    from . import jpegdec
    a = max(0, split - (1 << 16))
    b = r.read(a, split - a + (1 << 16))
    before = after = None
    bi = i = b.find(b"\xff")
    while 0 <= i < len(b) - 1:
        if 0xD0 <= b[i + 1] <= 0xD7:
            if a + i < split:
                before, bi = b[i + 1], i
            else:
                after = b[i + 1]
                break
        i = b.find(b"\xff", i + 2)
    if before is None or after is None or (after - before) & 7 != 1:
        return False
    ctx = jpegdec.header(r.read(0, 1 << 18))
    if ctx is not None and ctx.dri:
        return jpegdec.interval_ok(ctx, b[bi + 2:i])
    seg = b[split - a:i]
    if bytes(64) in seg:
        return False
    j = seg.find(b"\xff")
    while 0 <= j < len(seg) - 1:
        if seg[j + 1] not in (0x00, 0xFF):
            return False
        j = seg.find(b"\xff", j + 2)
    return True


def carve(read, size, runs=None, sigs=None, cluster=4096, max_gap=256, find_all=None, fragments=True,
          text=False, log=None, min_text=MIN_TEXT_RUN):
    """Carve `read` (size bytes). runs: [(offset, length)] to search (default: everything).
    text: also carve plain-text runs that no signature claims (adjacent runs are merged and runs
    shorter than `min_text` bytes dropped; min_text=0 keeps every run). Returns [Carved]."""
    stream = Stream(read, runs if runs is not None else [(0, size)])
    sigs = sigs or TABLE
    cands = _search(stream, sigs, find_all)
    out, claimed, soft = [], 0, False
    seen, cache, starts = set(), {}, None
    for st, sig in cands:
        # a sector-aligned header in the last partial sector of a claimed file is a new file (a text
        # run's end is not exact)
        if st < claimed and not (soft and st % 512 == 0 and claimed - st < 512) or (st, sig.name) in seen:
            continue
        seen.add((st, sig.name))
        fn = getattr(VAL, sig.validator)
        lim = min(sig.max_size or 4096, stream.size - st)
        try:
            v = fn(VAL.Reader(stream.read, st, lim))
        except (ValueError, IndexError, struct.error, OverflowError, MemoryError, RecursionError):
            v = None
        if v is None:
            continue
        if v.level == "handoff":
            out.append(Carved(stream.to_src(st), 0, v.kind, "handoff", "handoff", [], v.meta, 1, sig.name))
            continue
        frags = 1
        exts = None
        # a PDF walk gives a split only with a gap hint (its xref or stated length sits whole sectors
        # further); without one it scanned to the limit and every split is a guess
        if v.level == "partial" and fragments and sig.fragments and (sig.name != "pdf" or "_gap" in v.meta):
            emb = _embedded(stream, cands, st, sig, v, lim, cache) if sig.name in EMBED_JOIN else []
            got = bifragment(stream, st, sig, v, cluster, max_gap, embedded=emb)
            if got is not None:
                w, sp, gap = got
                v, frags = w, 2
                exts = stream.extents(st, sp) + stream.extents(st + sp + gap, w.length - sp)
                v.meta["fragments"] = f"split at +{sp}, gap {gap} bytes"
            elif sig.name in MULTI:
                got = multifragment(stream, st, sig, v, cluster, max_gap)
                if got is not None:
                    v, pieces = got
                    frags = len(pieces)
                    exts = []
                    for i, (lo, so) in enumerate(pieces):
                        hi = pieces[i + 1][0] if i + 1 < len(pieces) else v.length
                        exts += stream.extents(so, hi - lo)
                    v.meta["fragments"] = "; ".join(f"+{lo} at {stream.to_src(so):#x}" for lo, so in pieces)
        if v.level == "partial" and fragments and sig.name in ("qt", "bmff"):
            if starts is None:
                starts = {a for a, _s in cands}
            got = bmfffrag.two_fragments(stream, st, v, v.kind, starts.__contains__, sig.max_size)
            if got is not None:
                exts, n, meta = got
                v, frags = VAL.V(n, "structure", v.kind, meta), 2
        if v.level == "partial":
            n = max(v.good, 0)
            if n < 4096:
                continue
            length = min(n, lim)
        else:
            length = v.length
        if not length:
            continue
        if exts is None:
            exts = stream.extents(st, length)
        meta = {k: x for k, x in v.meta.items() if not k.startswith("_")}
        c = Carved(stream.to_src(st), length, v.kind, STATUS[v.level], v.level, exts, meta, frags, sig.name)
        out.append(c)
        if v.level in ("checked", "structure", "unchecked") and frags == 1:
            claimed = st + length
            soft = sig.name in TEXT_FAMILIES
        if log:
            log(f"{c.offset:#014x} {c.type:6s} {length:12d}  {c.status}")
    if text:
        out += _text_runs(stream, out, cluster, min_text)
    return sorted(out, key=lambda c: c.offset)


def _text_runs(stream, carved, unit, min_text=MIN_TEXT_RUN):
    """Plain-text runs in stream space that no other carved file covers: complete (unchecked).
    A run that stops at a NUL or an odd sector and is followed by another run in the next unit
    (what a binary stream with printable stretches produces) is one output, not many; runs shorter
    than min_text bytes are noise and are left out."""
    from ..core.signatures import is_text
    taken = sorted((stream_off, n) for stream_off, n in _stream_spans(stream, carved))
    out, pos, i = [], 0, 0
    while pos < stream.size:
        while i < len(taken) and taken[i][0] + taken[i][1] <= pos:
            i += 1
        if i < len(taken) and taken[i][0] <= pos:
            pos = -(-(taken[i][0] + taken[i][1]) // unit) * unit
            continue
        b = stream.read(pos, unit)
        if b and b[0] >= 9 and is_text(b[:512]):
            v = VAL.text(VAL.Reader(stream.read, pos, min(64 << 20, stream.size - pos)))
            if v and v.length >= 64:
                nxt = -(-(pos + v.length) // unit) * unit
                if out and out[-1][1] == pos:           # starts in the unit after the previous run's end
                    out[-1][1] = nxt
                    out[-1][2] += v.length
                    out[-1][3] += stream.extents(pos, v.length)
                else:
                    out.append([pos, nxt, v.length, list(stream.extents(pos, v.length))])
                pos = nxt
                continue
        pos += unit
    return [Carved(stream.to_src(a), n, "txt", "complete (unchecked)", "unchecked", ex, {}, 1, "text")
            for a, _e, n, ex in out if n >= min_text]


def _stream_spans(stream, carved):
    # map carved source extents back to stream offsets (runs are sorted and disjoint)
    for c in carved:
        for so, n in c.extents:
            for (o, ln), base in zip(stream.runs, stream.starts):
                if o <= so < o + ln:
                    yield base + so - o, n
                    break


def write(read, carved, outdir, report_name="carved.csv"):
    """Write carved files to outdir/carved/<type>/<offset>.<ext> and a CSV report; returns rows."""
    import csv
    import json
    import os
    from ..core.safepath import open_new
    rows = []
    for c in carved:
        row = dict(file="", offset=c.offset, length=c.length, type=c.type, status=c.status, check=c.level,
                   fragments=c.fragments, extents=";".join(f"{o:#x}+{n}" for o, n in c.extents),
                   metadata=json.dumps(c.meta, ensure_ascii=False) if c.meta else "")
        if c.status != "handoff" and c.length:
            d = os.path.join(outdir, "carved", c.type)
            os.makedirs(d, exist_ok=True)
            f, dst = open_new(os.path.join(d, f"{c.offset:012x}.{c.type}"))
            with f:
                if not c.extents and c.meta.get("photorec_file"):      # --engine photorec: its file
                    with open(os.path.join(outdir, c.meta["photorec_file"]), "rb") as src:
                        for b in iter(lambda: src.read(8 << 20), b""):
                            f.write(b)
                for o, n in c.extents:
                    p = 0
                    while p < n:
                        k = min(8 << 20, n - p)
                        f.write(read(o + p, k))
                        p += k
            row["file"] = os.path.relpath(dst, outdir)
        rows.append(row)
    with open(os.path.join(outdir, report_name), "x", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0]) if rows else ["file"])
        w.writeheader()
        w.writerows(rows)
    return rows
