"""Stream-optimized VMDK: layout from the grain markers, and reassembly of a deleted,
fragmented stream-optimized extent (including one inside an OVA archive).

Every grain identifies itself: its marker gives the grain's LBA and compressed size, and the
zlib stream behind it must inflate to exactly one grain. So the file can be followed marker by
marker. Where the walk stops (a host fragment ends, or the clusters were overwritten), the next
fragment is found by searching the host for grain markers whose LBA continues the sequence.
A grain cut by the fragment boundary is joined from both sides: the split point must fall on a
host cluster boundary in both fragments, and the joined stream must inflate. If the grain
directory is readable (qemu-img writes it at the start, VMware tools at the end) it says
exactly which grain comes next and where it lies in the file.
"""
from __future__ import annotations

import bisect
import struct
from collections import defaultdict
from dataclasses import dataclass

from ...core.mapping import Extent, FileMap
from ..common import codec
from ..common.assemble import Result
from ..common.layout import Layout
from . import format as vmdk

SECTOR = 512
ZLIB_HEADERS = (b"\x78\x9c", b"\x78\xda", b"\x78\x01", b"\x78\x5e")


@dataclass
class StreamResult(Result):
    footer_host: int | None = None


def _footer_alias(fmap: FileMap, size: int, info) -> int | None:
    """Locate a repeated stream header in a mapped footer followed by the end marker."""
    if info.gd_offset != vmdk.GD_AT_END or size < info.overhead * SECTOR + 3 * SECTOR:
        return None
    start = size - 3 * SECTOR
    extent = fmap.locate(start)
    if extent is None or extent.file_end < size:
        return None
    marker = fmap.read(start, SECTOR)
    footer = fmap.read(start + SECTOR, SECTOR)
    end = fmap.read(start + 2 * SECTOR, SECTOR)
    if vmdk.parse_marker(marker) != ("meta", 3, 1) or vmdk.parse_marker(end) != ("meta", 0, 0):
        return None
    original = fmap.read(0, SECTOR)
    # Only the grain directory offsets change in the repeated sparse extent header.
    if original[:48] != footer[:48] or original[64:] != footer[64:]:
        return None
    directory, = struct.unpack_from("<Q", footer, 56)
    if not 0 < directory * SECTOR < start + SECTOR:
        return None
    return extent.host_offset + start + SECTOR - extent.file_offset


def pad(n: int) -> int:
    return -(-n // SECTOR) * SECTOR


def grain_ok(buf: bytes, info, lba: int, size: int) -> bool:
    gb = info.grain_size * SECTOR
    want = min(gb, (info.capacity - lba) * SECTOR)
    out = codec.inflate(buf[12:12 + size], "zlib", gb)
    return out is not None and len(out) >= want


def item_at(read, pos: int, info):
    """The stream item at file offset pos: ("grain", lba, size, length) / ("meta", type, sectors,
    length) / None. A grain is returned even if its data does not inflate (the caller checks)."""
    m = vmdk.parse_marker(read(pos, SECTOR))
    if m is None:
        return None
    gb = info.grain_size * SECTOR
    if m[0] == "grain":
        _k, lba, size = m
        if lba % info.grain_size or lba >= info.capacity or size > gb + 2048:
            return None
        return "grain", lba, size, pad(12 + size)
    _k, t, sectors = m
    if sectors > (1 << 20):
        return None
    return "meta", t, sectors, SECTOR * (1 + sectors)


def walk(read, start: int, end: int, info, expect=None):
    """Follow markers from file offset start while they check out and lie below end (and, given
    `expect` {grain: file offset} from a grain directory, sit where the directory says).
    Returns (grains {grain: file offset of marker}, stop offset, last item, eos, footer info)."""
    grains, pos, last, footer = {}, start, None, None
    while pos < end:
        it = item_at(read, pos, info)
        if it is None:
            return grains, pos, last, False, footer
        if pos + it[3] > end:
            return grains, pos, last, False, footer
        if it[0] == "grain":
            if expect and expect.get(it[1] // info.grain_size, pos) != pos:
                return grains, pos, last, False, footer
            if not grain_ok(read(pos, it[3]), info, it[1], it[2]):
                return grains, pos, last, False, footer
            grains[it[1] // info.grain_size] = pos
        elif it[1] == 0:
            return grains, pos + SECTOR, it, True, footer
        elif it[1] == 3:
            footer = vmdk.parse_header(read(pos + SECTOR, SECTOR))
        last = it
        pos += it[3]
    return grains, pos, last, False, footer


def layout_from(read, info, grains: dict, file_size: int, warnings=()) -> Layout:
    gb = info.grain_size * SECTOR
    offs = sorted(grains.values())
    nxt = dict(zip(offs, offs[1:]))
    comp = {}
    end = 0
    for g, o in grains.items():
        mk = read(o, 12)
        lba, size = struct.unpack_from("<QI", mk)
        if lba == g * info.grain_size and 0 < size <= gb + 2048:
            n = size + 4
            end = max(end, o + pad(12 + size))
        else:
            n = min(nxt.get(o, o + gb + 2048) - o, gb + 2048) - 8
            end = max(end, o + 8 + n)
        comp[g] = (o + 8, n, "vmdk-grain", struct.pack("<Q", g * info.grain_size))
    L = Layout("vmdk", info.capacity * SECTOR, gb, {}, max(file_size, end), "", list(warnings),
               dict(version=info.version, flags=info.flags, grain_size=gb, stream_optimized=True,
                    descriptor=info.descriptor[:2000]),
               metadata_end=info.overhead * SECTOR, compressed=comp, reparse=True)
    return L


def stream_layout(read, info) -> Layout:
    """Layout of a stream-optimized extent through read(): from the grain directory when it is
    readable, else from walking the markers as far as they are mapped."""
    if info.gd_offset != vmdk.GD_AT_END and info.grains:
        L = layout_from(read, info, info.grains, 0, info.warnings)
        L.file_size = max(L.file_size + SECTOR, (info.gd_used + 1) * SECTOR)        # + end-of-stream marker
        L.details["tables"] = "grain directory (header)"
        return L
    grains, stop, _last, eos, footer = walk(read, info.overhead * SECTOR, 1 << 62, info)
    w = list(info.warnings)
    if footer is not None and footer.valid and footer.gd_offset not in (0, vmdk.GD_AT_END):
        footer.descriptor = info.descriptor
        full = vmdk.read_tables(read, footer)
        grains = {**grains, **full.grains}
    if not eos:
        w.append(f"stream walk stopped at file offset {stop:#x} (end of the mapped part or a damaged grain)")
    L = layout_from(read, info, grains, stop, w)
    L.details["tables"] = "grain markers" + (" (to end of stream)" if eos else "")
    return L


class StreamAssembler:
    """Reassemble a deleted stream-optimized extent by following its grain markers."""

    def __init__(self, image, header_host, host_free=(), cluster=4096, log=print, host_limit=None, hint=()):
        self.img, self.h0, self.cluster, self.log = image, header_host, cluster, log
        self.host_free = sorted(host_free or [])
        self.host_limit = min(image.size, host_limit or image.size)
        self.info = vmdk.parse_header(image.read(header_host, SECTOR))
        self._cands = None
        self._starts = [o for o, _ in self.host_free]

    def _extent(self, h):
        i = bisect.bisect_right(self._starts, h) - 1
        if i >= 0 and h < self.host_free[i][0] + self.host_free[i][1]:
            return self.host_free[i]
        return None

    def _room(self, h):
        e = self._extent(h)
        return e[0] + e[1] if e else self.host_limit

    def _in_free(self, h):
        return not self.host_free or self._extent(h) is not None

    def candidates(self):
        """lba -> [host offsets] of sector-aligned grain markers followed by a zlib header."""
        if self._cands is None:
            c = defaultdict(list)
            info = self.info
            for zh in ZLIB_HEADERS:
                for x in self.img.find_all(zh):
                    h = x - 12
                    if h < 0 or h % SECTOR or not self._in_free(h):
                        continue
                    lba, size = struct.unpack_from("<QI", self.img.read(h, 12))
                    if lba % info.grain_size == 0 and lba < info.capacity and 0 < size <= info.grain_size * SECTOR + 2048:
                        c[lba].append(h)
            self._cands = c
        return self._cands

    def run(self) -> Result:
        img, info, C = self.img, self.info, self.cluster
        gs = info.grain_size
        notes = []
        # Header area: the header plus overhead (descriptor, and with qemu the grain directory).
        h0 = self.h0
        meta = info.overhead * SECTOR
        fm = FileMap(img, [Extent(0, min(meta, self._room(h0) - h0), h0, "header-fragment")])
        if fm.mapped(0, meta) < meta:
            notes.append("header area of the stream crosses a fragment boundary; tables there may be incomplete")
        # Expected grain order from a grain directory in the header area, if any.
        pinfo = vmdk.parse(fm.read)
        full = pinfo if info.gd_offset != vmdk.GD_AT_END and pinfo.grains else None
        expect = sorted((o, g) for g, o in (full.grains.items() if full else []))
        exp_off = {g: o for o, g in expect}
        fpos, hpos, fstart, hstart = meta, h0 + meta, 0, h0
        used = [(h0, h0 + meta)]
        lost, approx = [], []
        last_lba = -1
        seen = {}
        frags = 1
        while True:
            end = self._room(hpos)
            read = lambda o, n, b=hpos - fpos: img.read(o + b, n)
            grains, stop, lastit, eos, _ft = walk(read, fpos, fpos + (end - hpos), info, exp_off)
            for g, o in grains.items():
                last_lba = max(last_lba, g * gs)
                seen[g] = o
            hstop = hpos + (stop - fpos)
            if eos:
                fm.add(Extent(fstart, stop - fstart, hstart, "stream-walk"))
                used.append((hstart, hstop))
                break
            # The walk broke at file offset `stop`. What lies there?
            it = item_at(read, stop, info) if hstop + 16 <= end else None
            nxt = self._next(stop, hstop, it, last_lba, used, exp_off)
            if nxt is None:
                fm.add(Extent(fstart, stop - fstart, hstart, "stream-walk"))
                used.append((hstart, hstop))
                if hstop + 16 <= end or self.host_free:
                    notes.append(f"stream ends without an end-of-stream marker at file offset {stop:#x}: "
                                 f"no continuation found")
                break
            kind, boundary_f, x_host, y_host, y_file, why = nxt
            if kind == "join" and y_file > stop and it is not None and it[0] == "grain":
                seen[it[1] // gs] = stop                   # the grain joined across the boundary
                last_lba = max(last_lba, it[1])
            fm.add(Extent(fstart, boundary_f - fstart, hstart, "stream-walk"))
            used.append((hstart, hstart + boundary_f - fstart))
            if kind == "skip":
                lost.append((boundary_f, y_file))
                approx.append(y_file)
            self.log(f"stream: fragment {frags} ends at file {boundary_f:#x}; next at host {x_host:#x} ({why})")
            frags += 1
            fstart, hstart = (boundary_f, x_host) if kind == "join" else (y_file, y_host)
            fpos, hpos = y_file, y_host
            if len(fm.extents) > 100000:
                break
        size = max(e.file_end for e in fm.extents)
        grains = {**seen, **(full.grains if full else {})}
        L = layout_from(fm.read, info, grains, size, (full.warnings if full else []))
        L.zero = set(full.zero_grains) if full else set()
        L.details["tables"] = "grain directory (header)" if expect else "grain markers"
        L.ids = stream_ids(pinfo)
        res = StreamResult(h0, L, fm, L.file_size, footer_host=_footer_alias(fm, size, info) if eos else None)
        res.notes += L.warnings + notes
        if lost:
            res.notes.append(f"{len(lost)} stretch(es) of the stream could not be followed (overwritten or "
                             f"missing); later grains were placed by their markers, their file offsets "
                             f"{'from the grain directory' if exp_off else 'are approximate'}")
            res.unconfirmed = [(a, b) for a, b in lost if b > a]
        if expect:
            miss = [g for _o, g in expect if g not in L.compressed or fm.mapped(L.compressed[g][0], 12) < 12]
            res.notes.append(f"grain directory lists {len(expect)} grains; {len(expect) - len(miss)} placed")
        from ...fs.partitions import find_ntfs_volumes
        res.guest_volumes = list(find_ntfs_volumes(res.virtual_reader(), L.virtual_size))
        res.fragments = [dict(file_offset=e.file_offset, length=e.length, host_offset=e.host_offset,
                              source=e.source) for e in fm.extents]
        return res

    def _next(self, stop, hstop, it, last_lba, used, exp_off):
        """Where the stream continues after a break at file offset `stop` (host hstop):
        ("join", boundary file offset, next fragment host start X, host of the next item Y, its file
        offset, why) when a grain cut by the boundary is joined, or ("skip", ...) when the
        stretch in between is lost."""
        info, C, img = self.info, self.cluster, self.img
        gs = info.grain_size
        cands = self.candidates()

        def free_of_used(h):
            return not any(a <= h < b for a, b in used)
        order = sorted(l for l in cands if l > last_lba)
        # 1. A grain at `stop` whose marker survives but whose data runs past the boundary.
        if it is not None and it[0] == "grain":
            P = it[3]
            head_max = P
            for lba in order[:64]:
                for Y in cands[lba]:
                    if not free_of_used(Y):
                        continue
                    for b in range((hstop // C + 1) * C, hstop + head_max, C):
                        t = hstop + P - b
                        X = Y - t
                        if X % C or X < 0 or not free_of_used(X):
                            continue
                        buf = img.read(hstop, P - t) + img.read(X, t)
                        if grain_ok(buf, info, it[1], it[2]):
                            return "join", stop + P - t, X, Y, stop + P, f"grain {it[1] // gs} joined across the boundary"
        # 2. The boundary falls exactly at `stop` (cluster-aligned): the next fragment starts with an item.
        if hstop % C == 0:
            want = None
            if exp_off:
                later = sorted((o, g) for g, o in exp_off.items() if o >= stop)
                want = later[0] if later else None
            for lba in order[:64]:
                for Y in cands[lba]:
                    if Y % C or not free_of_used(Y):
                        continue
                    if want and lba != want[1] * gs:
                        continue
                    b = img.read(Y, 12)
                    sz, = struct.unpack_from("<I", b, 8)
                    if grain_ok(img.read(Y, pad(12 + sz)), info, lba, sz):
                        return "join", stop, Y, Y, stop, f"grain {lba // gs} starts the next fragment"
        # 3. Lost stretch: continue at the next grain found anywhere, by its LBA.
        for lba in order[:64]:
            for Y in cands[lba]:
                if not free_of_used(Y):
                    continue
                b = img.read(Y, 12)
                sz, = struct.unpack_from("<I", b, 8)
                if grain_ok(img.read(Y, pad(12 + sz)), info, lba, sz):
                    yf = exp_off.get(lba // gs, stop + (it[3] if it else 0))
                    return "skip", stop, Y, Y, max(yf, stop), f"grain {lba // gs} found by its marker; stretch lost"
        return None


def stream_ids(info):
    cid = info.desc("CID")
    return {"vmdk_cid": cid.lower()} if cid else {}
