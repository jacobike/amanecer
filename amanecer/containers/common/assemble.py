"""Reassemble a deleted container file from host free space, for any block-mapped format.

Strategy:
1. Fragment 0 is placed from a located structure: the container header (VHDX,
   VHD, VMDK), or for raw/fixed disks a partition table whose partitions check
   out. Its block table is normally in the first few MiB, so it is readable.
2. Through the block table (a `Layout`) part of the guest disk is readable; its
   NTFS metadata yields anchors (see fs/anchors.py) at known virtual offsets.
3. Each anchor translates, through the layout, to an offset inside the container
   file. For any candidate placement of a file range on the host, anchors are
   checked: matches support it, mismatches refute it and bound fragments.
4. Unmapped file ranges are filled with the best-scoring candidate placement,
   drawn from host free-extent starts and from host-wide searches for anchor
   content (guest FILE records by number, INDX blocks by VCN, boot copies).

Counterfeit media that wrap (see core/image.CappedImage) are handled by
considering every logical alias x + k*R of a physical hit: they read the same
bytes, but only the true one lies in a host free extent of the right size.

Prior work for the record-number votes: RecuperaBit (Lazzarotto, 2016) groups carved MFT records by
the position of record 0 they imply and matches index records to infer NTFS geometry; RAID
recovery orders stripe blocks by MFT record-number continuity (R-Studio, "Finding RAID parameters").
"""
from __future__ import annotations

import bisect
import dataclasses
import struct
from dataclasses import dataclass, field
from typing import Callable

from ...core.mapping import Extent, FileMap
from ...core.reconstruction import Reconstruction
from ...fs import anchors as anc
from ...fs import ntfs
from ...fs.guest import open_volume, probe
from ...fs.partitions import data_partition_starts, find_volumes
from . import codec
from .layout import ABSENT, COMPRESSED, STORED, Layout, overlay_read

MiB = 1 << 20


@dataclass
class Evidence:
    f: int
    weight: float
    anchor: anc.Anchor
    ambiguous: bool = False     # in a block whose sector bitmap is not read yet


@dataclass
class Result(Reconstruction):
    header_host: int
    layout: Layout
    fmap: FileMap
    file_size: int
    guest_volumes: list = field(default_factory=list)
    fragments: list = field(default_factory=list)   # dicts with stats
    notes: list = field(default_factory=list)
    unconfirmed: list = field(default_factory=list)  # file ranges [a, b) at fragment edges no evidence fixes

    @property
    def kind(self) -> str:
        return self.layout.kind

    @property
    def virtual_size(self) -> int:
        return self.layout.virtual_size

    def virtual_reader(self):
        return make_vreader(self.fmap, self.layout)

    def host_ranges(self, voffset: int, length: int):
        L = self.layout
        out, pos, end = [], voffset, voffset + length
        while pos < end:
            st, info, take = L.segment(pos, end)
            if st == COMPRESSED:
                f, n = info[0], info[1]
                c = L.compressed[pos // L.block_size]
                pre = c[3] if len(c) > 3 else b""
                ok = (self.fmap.mapped(f - len(pre), n + len(pre)) == n + len(pre)
                      and self.fmap.read(f - len(pre), len(pre)) == pre
                      and codec.inflate(self.fmap.read(f, n), info[2], L.block_size, exact=False) is not None
                      and len(codec.inflate(self.fmap.read(f, n), info[2], L.block_size)) >=
                      min(L.block_size, L.virtual_size - (pos // L.block_size) * L.block_size))
                out.append((pos, take, self.fmap.host_offset(f) if ok else None))
            elif st != STORED:
                out.append((pos, take, None))
            else:
                fo, done = info, 0
                while done < take:
                    x = self.fmap.locate(fo + done)
                    if x is None:
                        nxt = min([y.file_offset for y in self.fmap.extents if y.file_offset > fo + done]
                                  + [fo + take])
                        n = nxt - (fo + done)
                        if L.overlay and _covered(self._patches(), fo + done, n):
                            # supplied by the replayed log: stored where the log lies on the host
                            out.append((pos + done, n, self._log_host()))
                        else:
                            out.append((pos + done, n, None))
                    else:
                        n = min(x.file_end, fo + take) - (fo + done)
                        out.append((pos + done, n, x.host_offset + fo + done - x.file_offset))
                    done += n
            pos += take
        return out

    def _patches(self):
        if self.__dict__.get("_pkey") is not self.layout.overlay:
            self._pidx, self._pkey = _patched_index(self.layout.overlay), self.layout.overlay
        return self._pidx

    def _log_host(self):
        lo = (self.layout.details.get("log_replay") or {}).get("log_offset")
        h = self.fmap.host_offset(lo) if lo is not None else None
        return h if h is not None else 0

    def unconfirmed_bytes(self, voffset: int, length: int) -> int:
        """How many bytes of a virtual range fall into file ranges whose placement no evidence fixes."""
        if not self.unconfirmed:
            return 0
        n, pos, end = 0, voffset, voffset + length
        while pos < end:
            st, info, take = self.layout.segment(pos, end)
            if st == STORED:
                f = info
                n += sum(max(0, min(b, f + take) - max(a, f)) for a, b in self.unconfirmed)
            elif st == COMPRESSED and any(a < info[0] + info[1] and info[0] < b for a, b in self.unconfirmed):
                n += take
            pos += take
        return n

    def bitmap_unconfirmed(self, block: int) -> bool:
        """Does the sector bitmap of a partially present block lie where no evidence fixes the
        placement? Which of the block's sectors this file holds is then a guess."""
        L = self.layout
        if not self.unconfirmed or L.partial_table is None or block not in L.partial:
            return False
        t = L.partial_table(block)
        return t is not None and any(a < t[0] + t[1] and t[0] < b for a, b in self.unconfirmed)

    def write(self, outdir: str, extra: dict | None = None, guest_raw: bool = True) -> dict:
        import os
        from . import export
        if self.layout.kind == "?":              # nothing was assembled: the report alone says so
            os.makedirs(outdir, exist_ok=True)
            return export.write_report(self, os.path.join(outdir, "report.json"),
                                       dict(sha256_recovered_container=None, sha256_guest_raw=None, **(extra or {})))
        csha = None if self.layout.details.get("no_container") else \
            export.write_container(self, os.path.join(outdir, f"recovered.{self.kind}"))
        if csha and self.layout.overlay and self.layout.details.get("log_replay"):
            extra = dict(extra or {}, sha256_recovered_container_replayed=export.write_container(
                self, os.path.join(outdir, f"recovered-replayed.{self.kind}"), replayed=True))
        gsha = export.write_virtual_disk(self, os.path.join(outdir, "guest.raw")) if guest_raw else None
        return export.write_report(self, os.path.join(outdir, "report.json"),
                                   dict(sha256_recovered_container=csha, sha256_guest_raw=gsha, **(extra or {})))

    def block_status(self):
        """Per stored block: fraction of its file bytes that are mapped."""
        return {b: self.fmap.mapped(f, n) / n for b, f, n in self.layout.stored_ranges()}


def make_vreader(fmap: FileMap, L: Layout, base=None):
    """read(v, n) on the virtual disk held by one container file. Absent blocks read from
    `base` (the parent's virtual reader in a differencing chain), or as zeros."""
    cache: dict = {}
    read = overlay_read(fmap.read, L.overlay)
    unknown = set(L.details.get("bitmap_unknown", ()))

    def unpack(f, n, cod, pre=b""):
        k = (f, n, cod, pre)
        if k not in cache:
            if len(cache) > 64:
                cache.clear()
            ok = not pre or read(f - len(pre), len(pre)) == pre      # e.g. the grain marker names this grain
            cache[k] = (codec.inflate(read(f, n), cod, L.block_size) if ok else None) or b""
        return cache[k]

    def read_compressed(block, within, length):
        data = unpack(*L.compressed[block])[within:within + length]
        return data.ljust(length, b"\0")

    def read_decrypted(file_offset, guest_offset, length):
        prefix = guest_offset % 512
        sectors = -(-(prefix + length) // 512) * 512
        raw = read(file_offset - prefix, sectors)
        return L.decrypt(file_offset - prefix, guest_offset - prefix, raw)[prefix:prefix + length]

    def vread(v: int, n: int) -> bytes:
        out = bytearray(n)
        pos = v
        while pos < v + n:
            st, info, take = L.segment(pos, v + n)
            if st == STORED:
                if L.decrypt is not None:          # whole 512-byte sectors (file and guest align)
                    out[pos - v:pos - v + take] = read_decrypted(info, pos, take)
                else:
                    out[pos - v:pos - v + take] = read(info, take)
                if unknown and base is not None and pos // L.block_size in unknown:
                    # sector bitmap not read yet: a zero sector is more likely one the child does not hold
                    for s in range(pos - pos % 512, pos + take, 512):
                        a, b = max(s, pos), min(s + 512, pos + take)
                        if not any(out[a - v:b - v]):
                            out[a - v:b - v] = base(a, b - a)
            elif st == COMPRESSED:
                d = unpack(*info[:3], L.compressed[pos // L.block_size][3:4][0] if len(
                    L.compressed[pos // L.block_size]) > 3 else b"")[info[3]:info[3] + take]
                out[pos - v:pos - v + len(d)] = d
            elif st == ABSENT and base is not None:
                out[pos - v:pos - v + take] = base(pos, take)
            pos += take
        return bytes(out)
    if ntfs.rust_selected() and not (unknown and base is not None):
        try:
            from amanecer_engine import RecoveryDisk
            native = RecoveryDisk((L.virtual_size, L.block_size, L.identity), L.blocks,
                                  list(L.compressed), L.partial, (sorted(L.zero), L.zero_partial))
        except (ImportError, ValueError, OverflowError):
            return vread

        def native_read(v: int, n: int) -> bytes:
            if v >= 0 and n >= 0 and v + n < 1 << 64:
                data = native.read((v, n), read, base, read_compressed if L.compressed else None,
                                   read_decrypted if L.decrypt is not None else None)
                if data is not None:
                    return data
            return vread(v, n)
        return native_read
    return vread


def _patched_index(overlay):
    return sorted((o, o + len(b)) for o, b in overlay) if overlay else []


def _overlaps_patch(idx, f, n):
    i = bisect.bisect_right(idx, (f + n, f + n)) - 1
    while i >= 0:
        a, b = idx[i]
        if b > f and a < f + n:
            return True
        if a < f - (1 << 20):                     # patches are at most a few sectors long
            return False
        i -= 1
    return False


def _covered(idx, f, n):
    """Is file range [f, f+n) entirely covered by patches?"""
    pos = f
    for a, b in idx:
        if b <= pos:
            continue
        if a > pos:
            return False
        pos = b
        if pos >= f + n:
            return True
    return pos >= f + n


def _subtract(extents, holes):
    """Free extents [(o, n)] minus host ranges [(h, n)]."""
    if not holes:
        return extents
    out = []
    for o, n in extents:
        segs = [(o, o + n)]
        for h, m in holes:
            nxt = []
            for a, b in segs:
                if h >= b or h + m <= a:
                    nxt.append((a, b))
                    continue
                if a < h:
                    nxt.append((a, h))
                if h + m < b:
                    nxt.append((h + m, b))
            segs = nxt
        out += [(a, b - a) for a, b in segs]
    return out


def _host_index(image, sig: bytes, field_off: int, fmt: str, align: int = 512):
    idx: dict[int, list[int]] = {}
    for h in image.find_all(sig, align=align):
        val = struct.unpack_from(fmt, image.read(h + field_off, struct.calcsize(fmt)))[0]
        idx.setdefault(val, []).append(h)
    return idx


class Assembler:
    MIN_SUPPORT = 4.0       # net specific-anchor weight below which a whole placement counts as unconfirmed
    PRECHECK = 64           # anchors (spread over the gap) tried per candidate before full scoring
    TOP_CANDIDATES = 200    # anchor-vote positions scored per gap
    MIN_WEAK = 1.5          # last-resort threshold; such placements are always marked unconfirmed
    WEAK_CAP = 2.0          # most that weak (unchecksummed structural) anchors add to one placement: below
    #                         MIN_ACCEPT and MIN_SUPPORT, so they never accept or confirm a placement alone
    precheck_continuations = True   # last-resort continuations, too, must match one of the gap's anchors
    MIN_ACCEPT = 2.5        # net specific-anchor weight (after multiplicity discount) to accept a voted placement:
    #                         at least two independent checks, e.g. a file's signature and its end marker

    """parse(read) -> Layout is called on the container file as far as it is mapped.
    known: extra (file_offset, length, host_offset) pieces located independently (e.g. a VHD footer).
    host_limit: end of the host volume's last whole cluster, used when there is no free-space map.
    hint: extents (file_offset, length, host_offset) from a surviving host MFT record of the deleted file.
    Each is kept unless the guest's anchors contradict it; the rest is reassembled as usual.
    base: the parent's virtual reader when the container is a differencing disk: the guest is then
    read through the chain, so its metadata (and the anchors it yields) is complete."""

    def __init__(self, image, header_host: int, parse: Callable[[Callable], Layout], host_free=None,
                 cluster: int = 4096, log=print, max_anchors: int = 400000, known=(), host_limit=None, hint=(), base=None, exclude=()):
        self.base = base                     # parent's virtual reader, for a differencing disk
        self.img, self.h0, self.parse, self.cluster, self.log = image, header_host, parse, cluster, log
        self.host_limit = min(image.size, host_limit or image.size)   # end of usable host clusters
        # host ranges another container is known to occupy (a parent placed on the same host):
        # never part of this one, and they bound free extents
        # (on a wrapping medium only the logical ranges themselves: aliases of the parent's ranges may
        # be where the child truly lies)
        self.exclude = sorted((h, n) for h, n in exclude if n > 0)
        self.host_free = _subtract(sorted(host_free or []), self.exclude)
        self.max_anchors = max_anchors
        self.known = list(known)
        self.hint = list(hint)
        self._file_idx = self._indx_idx = None
        self._placement_type = None
        self._placement_source = self._placement_engine = None
        if ntfs.rust_selected():
            try:
                from amanecer_engine import PlacementEvidence
            except ImportError:
                pass
            else:
                self._placement_type = PlacementEvidence
        cap = getattr(image, "capacity", None)
        self.wrap = cap if cap is not None and getattr(image, "mode", "") == "wrap" else None

    # -- host free space helpers ------------------------------------------------
    def _free_extent_at(self, h: int):
        """The host free extent containing h (binary search over the sorted extents)."""
        starts = self.__dict__.get("_free_starts_sorted")
        if starts is None:
            starts = self._free_starts_sorted = [o for o, _ in self.host_free]
        i = bisect.bisect_right(starts, h) - 1
        if i >= 0:
            o, ln = self.host_free[i]
            if o <= h < o + ln:
                return o, ln
        return None

    def _host_end(self) -> int:
        """Where a placement must end at the latest."""
        return self.img.size

    def _room(self, h: int) -> int:
        """Contiguous bytes available from host offset h (free extent remainder, or to image end)."""
        fe = self._free_extent_at(h)
        if fe:
            return fe[0] + fe[1] - h
        return max(0, self.host_limit - h)

    def _aliases(self, h: int):
        """Logical host offsets that read the same physical bytes as h (only h unless the medium wraps)."""
        if not self.wrap:
            return [h]
        p = h % self.wrap
        return list(range(p, self.img.size, self.wrap))

    def _base_map(self, fmap):
        for f, n, h in self.known:
            fmap.add(Extent(f, n, h, "located"))
        return fmap

    # -- main -------------------------------------------------------------------
    def _start(self):
        """(layout, fragment-0 host offset, provisional length) for the best alias of the header."""
        best = None
        for h0 in self._aliases(self.h0):
            room = self._room(h0)
            probe = self._base_map(FileMap(self.img, [Extent(0, room, h0, "header-fragment", 0.5)]))
            L = self.parse(probe.read)
            if (not L or not L.block_size) and self.wrap is None:
                L = self._hint_layout()       # metadata beyond a short header fragment
            if not L or not L.block_size:
                continue
            n0 = min(L.file_size, room)
            if self.wrap is None:
                return self._through_hint(L, h0, n0, probe)
            # on a wrapping medium every alias reads alike; prefer the one whose free extent fits
            self.layout = L
            fmap = self._base_map(FileMap(self.img, [Extent(0, n0, h0, "header-fragment")]))
            evid = self._gather(fmap, Result(h0, L, fmap, L.file_size))
            end0 = self._fragment_end(0, h0, n0, evid)
            key = (end0, self._free_extent_at(h0) is not None, -h0)
            if best is None or key > best[0]:
                best = (key, L, h0, n0)
        return (best[1], best[2], best[3]) if best else (None, self.h0, 0)

    def _hint_layout(self):
        """The layout read through the host record's extents alone (the header fragment holds too little)."""
        if not self.hint:
            return None
        cands = self.hint if isinstance(self.hint[0][0], str) else [("", None, self.hint)]
        try:
            _n, _s, extents, _c = self._pick_hint(max((c[1] or 0) for c in cands))
            hm = self._base_map(FileMap(self.img, [Extent(f, n, h, "host-mft-record") for f, n, h in extents]))
            L = self.parse(hm.read)
        except (ValueError, IndexError, OSError):
            return None
        return L if L and L.block_size else None

    def _through_hint(self, L, h0, n0, probe):
        """When the header's own fragment is shorter than the container's metadata (a file system with
        large clusters whose first extent ends early), the metadata and block table are read through
        the host record's extents instead, which are exact. Kept only if that reads more."""
        if not self.hint:
            return L, h0, n0
        try:
            name, size, extents, _c = self._pick_hint(L.file_size)
            if size is not None and abs(size - L.file_size) > max(L.file_size // 8, 1 << 20):
                return L, h0, n0
            hm = self._base_map(FileMap(self.img, [Extent(f, n, h, "host-mft-record") for f, n, h in extents]))
            L2 = self.parse(hm.read)
        except (ValueError, IndexError, OSError):
            return L, h0, n0
        if L2 and L2.block_size == L.block_size and L2.virtual_size == L.virtual_size and \
                len(L2.blocks) + len(L2.compressed) > len(L.blocks) + len(L.compressed):
            self.log("container metadata read through the host record's extents (the header's fragment is shorter)")
            return L2, h0, n0
        return L, h0, n0

    def run(self) -> Result:
        img = self.img
        L, h0, n0 = self._start()
        if L is None:
            L = Layout("?", 0, 0, {}, 0, warnings=["cannot interpret container metadata"])
            res = Result(self.h0, L, FileMap(img), 0)
            res.notes.append("cannot interpret container metadata; nothing assembled")
            return res
        self.layout = L
        fsize = L.file_size
        res = Result(h0, L, FileMap(img, name=L.creator), fsize)
        res.notes += L.warnings
        if h0 != self.h0:
            res.notes.append(f"header read at physical {self.h0 / MiB:.3f} MiB placed at logical alias "
                             f"{h0 / MiB:.3f} MiB (wrapping medium)")

        fmap = self._initial_map(res, h0, n0)

        banned, scores = set(), {}
        # Several passes: a gap that found no placement is retried once later placements have made
        # more of the guest readable (and so produced more evidence for it).
        self._min_accept = self.MIN_ACCEPT
        last_resort = False
        # Until a partially present block's sector bitmap is read, which of its sectors the file
        # holds is a guess. The guess is not used to place anything while the bitmap can be placed.
        bitmaps_first = True
        for _pass in range(6):
            placed, unplaced_notes, deferred = 0, [], False
            fmap.extents = [e for e in fmap.extents if e.host_offset >= 0]
            for _round in range(self._rounds()):
                evid = self._gather(fmap, res)       # more guest metadata may now be readable
                if self._revalidate(fmap, evid, banned):
                    evid = self._gather(fmap, res)
                if bitmaps_first and any(e.ambiguous for e in evid):
                    deferred = True
                    evid = [e for e in evid if not e.ambiguous]
                gap = self._first_gap(fmap, fsize)
                if gap is None:
                    break
                F, G = gap
                cand = self._candidates(F, G, evid, fmap)
                best = None
                gap_all = [e for e in evid if F <= e.f < G]
                step = max(1, len(gap_all) // self.PRECHECK)
                gap_ev = gap_all[::step]                  # a sample spread over the whole gap
                for stage in (0, 1):
                    if stage:
                        if best is not None or not last_resort:
                            break
                        # Nothing fits, even as a last resort, with the gap starting where its free extent does. The gap's
                        # head may be lost (overwritten after deletion): the next surviving piece
                        # then starts at a free-extent start, somewhere inside the gap.
                        seen = {b for b, _w in cand}
                        cand = [(b, w) for b, w in self._block_start_candidates(F, G, fmap, evid) if b not in seen]
                    for base, why in cand:
                        if (F, base) in banned:
                            continue
                        # cheap pre-check: a candidate must satisfy at least one of the gap's first anchors
                        if gap_ev and not (why == "continuation" and last_resort and not self.precheck_continuations) \
                                and not any(self._check_at_host(e, e.f + base) for e in gap_ev):
                            continue
                        s, n_match, n_miss, start, end = self._score(F, G, base, evid, why.startswith("free-extent-start"),
                                                                     why == "continuation" and last_resort)
                        if s <= 0:
                            continue
                        # Of two placements with equal evidence, the one that reaches the end of the gap
                        # wins: it needs no further fragment between itself and the next known piece.
                        if best is not None and (s < best[0] or (s == best[0] and not (end == G > best[6]))):
                            continue
                        if (start, base) in banned:
                            continue          # a placement dropped earlier may start inside the gap
                        if self.exclude and any(h < end + base and start + base < h + n for h, n in self.exclude):
                            continue
                        ov = self._overlapping(fmap, start + base, end - start)
                        # A placement may displace earlier, weaker reassembled placements it overlaps in host
                        # space; fixed pieces (header, located, MFT hint, seeds) are never displaced.
                        if ov and not all(x.source.replace("-weak", "") in self.REASSEMBLED + ("next-block",)
                                          and scores.get((x.file_offset, x.host_offset), 0) < s for x in ov):
                            continue
                        best = (s, base, why, n_match, n_miss, start, end, ov)
                if best is None:
                    unplaced_notes.append(f"no placement found for file range [{F / MiB:.3f}, {G / MiB:.3f}) MiB")
                    fmap.add(Extent(F, G - F, -1, "unplaced", 0.0))   # sentinel, removed below
                    continue
                s, base, why, nm, nx, F, end, ov = best
                for x in ov:
                    fmap.extents.remove(x)
                    banned.add((x.file_offset, x.host_offset - x.file_offset))
                    fmap.extents = [e for e in fmap.extents if not (e.host_offset < 0 and e.file_offset < x.file_end
                                                                     and x.file_offset < e.file_end)]
                    self.log(f"displaced: file [{x.file_offset / MiB:.3f}, {x.file_end / MiB:.3f}) MiB at host "
                             f"{x.host_offset / MiB:.3f} MiB (weaker than the new placement)")
                conf = nm / max(1, nm + nx)
                fmap.add(Extent(F, end - F, F + base, why + ("-weak" if last_resort else ""), conf))
                scores[(F, F + base)] = s
                placed += 1
                if self.layout.reparse:
                    # block tables outside fragment 0 may have become readable
                    L2 = self.parse(fmap.read)
                    grew = (len(L2.blocks) + len(L2.compressed) > len(self.layout.blocks) + len(self.layout.compressed)
                            or len(L2.details.get("bitmap_unknown", ())) < len(self.layout.details.get("bitmap_unknown", ()))
                            # a format's own count of structures still unread (qcow2 snapshot tables)
                            or L2.details.get("pending", 0) < self.layout.details.get("pending", 0)
                            or (L2.decrypt is not None and self.layout.decrypt is None)
                            ) if L2 and L2.block_size and self._plausible(L2) else False
                    if grew:
                        self._adopt(res, L2)
                        fsize = res.file_size
                        self.__dict__.pop("_comp_key", None)
                        self.log(f"block tables re-read: {len(L2.blocks) + len(L2.compressed)} blocks known")
                self.log(f"fragment: file [{F / MiB:.3f}, {end / MiB:.3f}) MiB at host {(F + base) / MiB:.3f} MiB "
                         f"via {why}{' (last resort)' if last_resort else ''}; anchors {nm} match / {nx} mismatch")
            if not placed:
                if bitmaps_first and deferred:
                    bitmaps_first = False
                    continue
                if last_resort:
                    break
                # Last resort: accept weaker placements (one specific check). They are always reported
                # as unconfirmed, so no file in them can be called intact.
                last_resort, self._min_accept = True, self.MIN_WEAK
        res.notes += unplaced_notes
        fmap.extents = [e for e in fmap.extents if e.host_offset >= 0]
        res.fmap = fmap
        if self.layout.parent or self.layout.reparse:
            # sector bitmaps and late block tables: read them from the final mapping
            L2 = self.parse(fmap.read)
            if L2 and L2.block_size == self.layout.block_size and L2.virtual_size == self.layout.virtual_size \
                    and self._plausible(L2):
                self._adopt(res, L2)
        evid = self._gather(fmap, res)
        res.fragments = self._fragment_stats(fmap, evid)
        res.unconfirmed = self._unconfirmed(fmap, evid)
        unknown = self.layout.details.get("bitmap_unknown")
        if unknown:
            # blocks whose sector bitmap was never read: which sectors are the child's is unknown
            L = self.layout
            res.unconfirmed = sorted(res.unconfirmed + [(L.blocks[b], L.blocks[b] + L.block_size)
                                                        for b in unknown if b in L.blocks])
        if res.unconfirmed:
            res.notes.append(f"{sum(b - a for a, b in res.unconfirmed) / MiB:.1f} MiB of the container lie at "
                             f"fragment edges that no anchor or free-space boundary fixes; files there are "
                             f"marked 'unconfirmed'")
        cap = getattr(img, "capacity", None)
        if self.wrap:
            res.notes.append(f"medium wraps every {cap / MiB:.0f} MiB; container ranges past it were read "
                             f"modulo the capacity and kept only where anchors confirm them")
        elif cap is not None:
            beyond = sum(max(0, e.host_offset + e.length - max(e.host_offset, cap)) for e in fmap.extents)
            res.notes.append(f"medium stores only the first {cap / MiB:.0f} MiB; {beyond / MiB:.1f} MiB of the "
                             f"container lies beyond it and reads as zeros")
        return res

    def _rounds(self) -> int:
        """Placements tried per pass."""
        return 256

    def _plausible(self, L2) -> bool:
        """Block tables read through a wrong placement (on a wrapping medium, typically) name blocks
        at arbitrary offsets: a container larger than the whole host image cannot be on it."""
        return L2.file_size <= max(self.img.size, self.layout.file_size)

    def _adopt(self, res, L2) -> None:
        """Use block tables read again through a larger map. They may name blocks past the size known
        so far (a qcow2's last compressed clusters, after its last L2 table): without them the
        rebuilt file is cut short. Warnings of the earlier parse that no longer hold are dropped."""
        old = set(self.layout.warnings)
        res.notes = [n for n in res.notes if n not in old or n in L2.warnings] + \
                    [w for w in L2.warnings if w not in res.notes]
        self.layout = res.layout = L2
        res.file_size = max(res.file_size, L2.file_size)

    def _initial_map(self, res, h0: int, n0: int) -> FileMap:
        """The map the gap-filling loop starts from: fragment 0 at the header, the MFT hint, seeds."""
        img, L = self.img, self.layout
        fmap = self._base_map(FileMap(img, [Extent(0, n0, h0, "header-fragment")]))
        evid = self._gather(fmap, res)
        end0 = self._fragment_end(0, h0, n0, evid)
        fmap = self._base_map(FileMap(img, [Extent(0, end0, h0, "header-fragment")]))
        self.log(f"fragment 0: file [0, {end0 / MiB:.3f} MiB) at host {h0 / MiB:.3f} MiB")
        if self.hint:
            fmap = self._apply_hint(fmap, res)
        if not self._gather(fmap, res) and not res.guest_volumes or self._data_volume_missing(fmap, res):
            # Blocks were allocated out of virtual order (as by a running guest), so the guest file
            # system is not readable from fragment 0. Nothing then confirms fragment 0 beyond the
            # container's own metadata: cut it back to that, and seed the guest from host-wide searches.
            meta = min(end0, max(L.metadata_end, self.cluster))
            trial = self._base_map(FileMap(img, [Extent(0, meta, h0, "header-fragment")]))
            for f, n, h, why in self._seeds(trial):
                if not self._host_overlaps(trial, h, n):
                    trial.add(Extent(f, n, h, why, 0.5))
                    self.log(f"seed: file [{f / MiB:.3f}, {(f + n) / MiB:.3f}) MiB at host {h / MiB:.3f} MiB via {why}")
            ev = self._gather(trial, res)
            if ev:
                # with the guest readable, fragment 0 can be bounded by anchors again
                end1 = self._fragment_end(0, h0, n0, ev)
                hdr = next(x for x in trial.extents if x.source == "header-fragment")
                trial.extents.remove(hdr)
                rest = [x for x in trial.extents if x.file_offset < end1 and x.file_end > meta]
                end1 = min([end1] + [x.file_offset for x in rest if x.file_offset >= meta])
                # Fixed only as far as specific anchors confirm it. Past the last confirmed anchor the
                # host may hold other blocks of this same container (blocks out of virtual order), which
                # contradict nothing: that part is kept as a continuation, which a stronger placement
                # claiming the same host range displaces.
                c = self.cluster
                ok = [e.f + e.anchor.length for e in ev if meta <= e.f < end1 and e.anchor.specific
                      and not e.anchor.weak and self._check_at_host(e, h0 + e.f)]
                fixed = min(max(meta, end1), max([meta] + [-(-x // c) * c for x in ok]))
                trial.add(Extent(0, fixed, h0, "header-fragment"))
                if end1 > fixed:
                    trial.add(Extent(fixed, end1 - fixed, h0 + fixed, "continuation", 0.5))
                fmap = trial
                res.notes.append("guest file system located by host-wide search (blocks out of virtual order)")
            else:
                self._gather(fmap, res)
                res.notes.append("guest file system not readable from fragment 0 and no seed found")

        return fmap

    REASSEMBLED = ("anchor-vote", "free-extent-start", "free-extent-start-block", "free-extent-end", "continuation")

    def _revalidate(self, fmap, evid, banned) -> bool:
        """Evidence grows as more of the guest becomes readable. A placement made earlier may now meet
        anchors it could not be checked against when it was accepted (inodes or directory blocks that
        only a later placement made known). Cut every reassembled placement back to just before its
        first sustained contradiction; the rest becomes a gap again and the same placement is not
        retried for it."""
        changed = False
        c = self.cluster
        meta = -(-max(self.layout.metadata_end, c) // c) * c
        for x in list(fmap.extents):
            if x.host_offset < 0:
                continue
            # Fragment 0 was bounded by the anchors known when it was placed (its free extent's end, or
            # with no free-space map nothing at all); past the container's own metadata it is checked
            # again like any placement (block tables read since may contradict it).
            hdr = x.source == "header-fragment" and x.file_offset == 0 and x.file_end > meta
            if not hdr and x.source.replace("-weak", "") not in self.REASSEMBLED:
                continue
            if x.source.replace("-weak", "") == "anchor-vote" and not self._still_supported(x, evid):
                # Accepted on anchors that more of the container's tables since read no longer put
                # there: nothing supports it any more. It becomes a gap again.
                fmap.extents.remove(x)
                banned.add((x.file_offset, x.host_offset - x.file_offset))
                self.log(f"dropped: file [{x.file_offset / MiB:.3f}, {x.file_end / MiB:.3f}) MiB at host "
                         f"{x.host_offset / MiB:.3f} MiB (no anchor supports it any more)")
                changed = True
                continue
            end = self._fragment_end(x.file_offset, x.host_offset, x.length, evid)
            if hdr:
                end = max(end, meta)
            if end >= x.file_end:
                continue
            base = x.host_offset - x.file_offset
            fmap.extents.remove(x)
            banned.add((end, base))
            if end > x.file_offset:
                fmap.add(Extent(x.file_offset, end - x.file_offset, x.host_offset, x.source, x.confidence))
            # The contradiction may be confined to the middle of the placement: a vote's base can be
            # right for its tail (a later true fragment) and wrong for its head. Keep a tail that
            # anchors confirm again, with no contradiction anywhere after its start.
            tail = self._confirmed_tail(end, x.file_end, base, evid)
            if tail is not None:
                fmap.add(Extent(tail, x.file_end - tail, tail + base, "continuation" if hdr else x.source,
                                x.confidence))
                self.log(f"kept: file [{tail / MiB:.3f}, {x.file_end / MiB:.3f}) MiB of that placement "
                         f"(anchors confirm it again after the contradiction)")
            fmap.extents = [e for e in fmap.extents if not (e.host_offset < 0 and e.file_offset < x.file_end
                                                             and end < e.file_end)]
            self.log(f"trimmed: file [{x.file_offset / MiB:.3f}, {x.file_end / MiB:.3f}) MiB at host "
                     f"{x.host_offset / MiB:.3f} MiB now ends at {end / MiB:.3f} MiB (new evidence contradicts it)")
            changed = True
        return changed

    def _still_supported(self, x, evid) -> bool:
        """Does any specific anchor inside placement x still match at its host position?"""
        base = x.host_offset - x.file_offset
        return any(self._check_at_host(e, e.f + base) for e in evid
                   if x.file_offset <= e.f < x.file_end and e.anchor.specific and not e.anchor.weak)

    def _confirmed_tail(self, lo: int, hi: int, base: int, evid, need: int = 3):
        """Start of the part of [lo, hi) that, placed at `base`, begins at a specific matching anchor
        and has at least `need` of them and no mismatch from there on (cluster-aligned), or None."""
        res = [(e.f, self._check_at_host(e, e.f + base)) for e in evid
               if lo <= e.f < hi and not e.anchor.weak and e.anchor.specific]
        last_bad = max((f for f, r in res if r is False), default=None)
        if last_bad is None:
            return None
        good = [f for f, r in res if f > last_bad and r]
        if len(good) < need:
            return None
        # from the first confirming anchor on: what lies between it and the contradiction is unknown
        c = self.cluster
        start = max((good[0] // c) * c, (last_bad // c + 1) * c)
        return start if start < hi else None

    def _pick_hint(self, want):
        """(name, size, extents, candidates): the host record whose size fits the container best (a
        container extension breaks ties)."""
        cands = self.hint if self.hint and isinstance(self.hint[0][0], str) else [("", None, self.hint)]
        exts = (".vhdx", ".avhdx", ".vhd", ".avhd", ".vmdk")
        name, size, extents = min(cands, key=lambda c: (abs((c[1] or want) - want) > max(want // 8, 1 << 20),
                                                        not c[0].lower().endswith(exts), abs((c[1] or want) - want)))
        return name, size, extents, cands

    def _apply_hint(self, fmap, res):
        """Use a surviving host MFT runlist: place every extent it lists, then drop the ones the
        guest's anchors contradict (for example where the clusters were reused after deletion)."""
        name, size, extents, cands = self._pick_hint(self.layout.file_size)
        want = self.layout.file_size
        if size is not None and abs(size - want) > max(want // 8, 1 << 20):
            res.notes.append(f"host file-system records start at the header, but none fits the container's size "
                             f"({len(cands)} checked); not used")
            return fmap
        hm = self._base_map(FileMap(self.img, [Extent(f, n, h, "host-mft-record") for f, n, h in extents]))
        evid = self._gather(hm, res)
        keep, dropped = [], 0
        for x in hm.extents:
            w = 0.0
            for e in evid:
                if x.file_offset <= e.f < x.file_end and e.anchor.specific:
                    r = self._check_at_host(e, x.host_offset + e.f - x.file_offset)
                    w += 0 if r is None else (e.weight if r else -e.weight)
            if w < 0:
                dropped += 1
            else:
                keep.append(x)
        out = self._base_map(FileMap(self.img, keep))
        res.notes.append(f"host file-system record {name!r} of the deleted file survives: {len(keep)} of its {len(hm.extents)} "
                         f"extents kept" + (f", {dropped} contradicted by guest anchors" if dropped else ""))
        self.log(res.notes[-1])
        return out

    # -- seeding when fragment 0 holds no guest file system -----------------------
    def _block_range(self, fo: int, host: int):
        """The container block holding file offset fo, as (file_start, length, host_start), clipped to the
        host free extent around `host` (the hit that placed it)."""
        L = self.layout
        bs = L.block_size
        start = fo - (fo % bs if L.identity else next((fo - f for f in L.blocks.values() if f <= fo < f + bs), 0))
        f0, f1 = start, start + bs
        fe = self._free_extent_at(host)
        if fe:
            f0 = max(f0, fo - (host - fe[0]))
            f1 = min(f1, fo + (fe[0] + fe[1] - host))
        else:
            f1 = min(f1, fo + self.host_limit - host)
        f0 = max(f0, fo - host)                     # never before the start of the host image
        return f0, f1 - f0, host - (fo - f0)

    def _free_hits(self, needle: bytes, align: int):
        for o, ln in (self.host_free or [(0, self.host_limit)]):
            yield from self.img.find_all(needle, align=align, start=o, end=o + ln)

    def _free_hits_at(self, needle: bytes, sig_off: int, align: int = 512, limit: int = 200000):
        """Host offsets s in free space, s % align == 0, where `needle` reads at s + sig_off."""
        n = 0
        for o, ln in (self.host_free or [(0, self.host_limit)]):
            for h in self.img.find_all(needle, 1, o + sig_off, o + ln):
                s = h - sig_off
                if s % align == 0:
                    yield s
                    n += 1
                    if n >= limit:
                        return

    def _partitions(self, out):
        """(start, size) of the partitions a GPT or MBR found in free space lists; seeds the block holding
        virtual sector 0/1 when one is found."""
        L = self.layout
        parts = []
        fo_gpt = L.file_offset(512)
        if fo_gpt is not None:
            for h in self._free_hits(b"EFI PART", 512):
                g = self.img.read(h, 512)
                ent_lba, n_ent, ent_sz = struct.unpack_from("<QII", g, 72)
                if not (ent_sz >= 128 and 0 < n_ent <= 1024 and ent_lba == 2):
                    continue
                # A host with several guests holds several primary GPTs that differ only in GUIDs and
                # sizes (Windows writes the same layout to every small disk). Only a GPT whose backup
                # header sits in this virtual disk's last sector describes this disk.
                alt_lba = struct.unpack_from("<Q", g, 32)[0]
                if L.virtual_size and alt_lba != L.virtual_size // 512 - 1:
                    continue
                ents = self.img.read(h + 512, min(n_ent, 128) * ent_sz)
                for k in range(min(n_ent, 128)):
                    e = ents[k * ent_sz:(k + 1) * ent_sz]
                    if e[:16] != bytes(16):
                        first, last = struct.unpack_from("<QQ", e, 32)
                        parts.append((first * 512, (last - first + 1) * 512))
                if parts:
                    out.append(self._block_range(fo_gpt, h) + ("seed-gpt",))
                    return parts
        return parts

    def _mbr_parts(self, size: int, slack: int):
        """Partitions of an MBR in free space whose length is in [size, size + slack): searched by the
        partition's sector count, which is specific, rather than by the common 55 AA signature."""
        L = self.layout
        fo0 = L.file_offset(0)
        if fo0 is None:
            return []
        found = []
        for nsect in range(size // 512, (size + slack) // 512 + 1):
            needle = struct.pack("<I", nsect)
            for i in range(4):
                for s in self._free_hits_at(needle, 446 + 16 * i + 12, 512, 2000):
                    m = self.img.read(s, 512)
                    if m[510:512] != b"\x55\xaa" or m[446 + 16 * i] not in (0, 0x80) or m[446 + 16 * i + 4] == 0:
                        continue
                    st = struct.unpack_from("<I", m, 446 + 16 * i + 8)[0] * 512
                    if st:
                        found.append((st, nsect * 512, self._block_range(fo0, s) + ("seed-mbr",)))
        return found

    def _volume_starts(self, parts, size: int, slack: int, hidden=None):
        """[(virtual start, [extra seeds])] where a volume of `size` bytes may start: a GPT/MBR partition
        that fits it (and starts at `hidden`, when the volume records where it starts), or the whole disk."""
        vs = [(st, []) for st, ln in parts if size <= ln <= size + slack and (hidden is None or st == hidden)]
        if vs or parts:
            return vs
        vs = [(st, [seed]) for st, ln, seed in self._mbr_parts(size, slack) if hidden is None or st == hidden]
        if hidden:
            vs.append((hidden, []))
        return vs + [(0, [])]

    def _data_volume_missing(self, fmap, res) -> bool:
        """Guest volumes are readable from fragment 0, but none of the partitions the table lists as
        holding data (only an EFI system partition, say): the data volume's blocks lie elsewhere."""
        if not res.guest_volumes:
            return False
        vread = make_vreader(fmap, self.layout, self.base)
        data = data_partition_starts(vread, self.layout.virtual_size)
        return bool(data) and not any(o in res.guest_volumes for o in data)

    def _seeds(self, fmap):
        """Seed placements from host-wide searches of free space, for a guest whose file system is not
        readable from fragment 0. A GPT or MBR places virtual sector 0 and gives the partitions. Then,
        per guest file system, the structures that name their own place in the volume:
          NTFS   boot sector (hidden sectors = partition start) and MFT record 0 (its runlist must start
                 at the boot sector's $MFT);
          ext    primary and backup superblocks (s_block_group_nr says which group's; backups must carry
                 the primary's UUID); the descriptor table follows each;
          XFS    each AG's superblock copy, with the AGF after it naming the AG (sb UUID must agree);
          FAT32  boot sector (hidden sectors) with FSInfo and the FATs that follow it;
          FAT12/16  boot sector (hidden sectors);
          exFAT  boot region (PartitionOffset) and its checksum sector.
        Each combination is scored by the anchors the guest volume then confirms; the best per volume
        start is kept."""
        out = []
        parts = self._partitions(out)
        cands = []
        cands += self._seed_ntfs(parts)
        cands += self._seed_ext(parts)
        cands += self._seed_xfs(parts)
        cands += self._seed_fat(parts)
        best = {}
        L = self.layout

        def with_seeds(seeds):
            fm = FileMap(self.img, list(fmap.extents))
            for x in out + seeds:
                if not self._host_overlaps(fm, x[2], x[1]):
                    fm.add(Extent(x[0], x[1], x[2], x[3]))
            return fm
        # A combination counts by what it adds: evidence from other volumes already readable (an EFI
        # system partition whose FAT copies disagree on a wrapping medium) is the same in every
        # combination and must not decide whether the seeds are accepted.
        fm0 = with_seeds([])
        base = self._seed_score(fm0, self._gather(fm0, Result(self.h0, L, fm0, L.file_size)))
        for V, seeds in cands:
            fm = with_seeds(seeds)
            evid = self._gather(fm, Result(self.h0, L, fm, L.file_size))
            score = self._seed_score(fm, evid) - base
            if score > 0 and (V not in best or score > best[V][0]):
                best[V] = (score, seeds)
        for V in sorted(best):
            out += best[V][1]
        return out

    def _seed_score(self, fm, evid) -> float:
        strong = weak = 0.0
        for e in evid:
            x = fm.locate(e.f)
            if x is not None and e.anchor.specific:
                r = self._check_at_host(e, x.host_offset + e.f - x.file_offset)
                v = 0 if r is None else (e.weight if r else -e.weight)
                if e.anchor.weak:
                    weak += v
                else:
                    strong += v
        return strong + min(weak, self.WEAK_CAP)

    def _seed_ntfs(self, parts):
        L, cands, mft0 = self.layout, [], []
        for h in self._free_hits(b"\xeb\x52\x90NTFS    ", 512):
            boot = ntfs.parse_boot(self.img.read(h, 512), 0)
            if boot is None:
                continue
            hidden = struct.unpack_from("<I", self.img.read(h + 0x1C, 4))[0] * 512
            size = boot.volume_size
            # where this volume starts on the virtual disk: the GPT partition whose size fits it
            # (and whose start equals the recorded hidden sectors, when Windows recorded them)
            vs = [st for st, ln in parts if size <= ln <= size + 2 * boot.cluster and (not hidden or st == hidden)]
            if not vs and hidden and not parts:
                vs = [hidden]
            for V in vs:
                for role, vb in (("seed-ntfs-boot", V), ("seed-ntfs-backup-boot", V + size)):
                    fo_b = L.file_offset(vb)
                    fo_m = L.file_offset(V + boot.mft_lcn * boot.cluster)
                    if fo_b is None or fo_m is None:
                        continue
                    if not mft0:
                        mft0 = [hm for hm in self._free_hits(b"FILE", 1024)
                                if struct.unpack_from("<I", self.img.read(hm + 44, 4))[0] == 0]
                    for hm in mft0:
                        rec = ntfs.parse_record(self.img.read(hm, 1024), 0, boot.bytes_per_sector)
                        d = rec.data_attr() if rec else None
                        if d is None or d.resident or not d.runs or d.runs[0][1] != boot.mft_lcn:
                            continue
                        cands.append((V, [self._block_range(fo_b, h) + (role,),
                                          self._block_range(fo_m, hm) + ("seed-mft",)]))
        return cands

    MAX_SEED_VOLUMES = 16       # primary superblocks per file-system kind tried as seeds

    def _seed_ext(self, parts):
        """ext2/3/4: a superblock is 1024 bytes at volume offset 1024 (group 0) or at the start of a backup
        group; s_block_group_nr (offset 90) names the group, s_uuid (104) the volume."""
        from ...fs import ext4
        L, cands = self.layout, []
        prim, backups = [], {}
        for s in self._free_hits_at(b"\x53\xef", 56, 512):
            sb = self.img.read(s, 1024)
            log, bpg, ipg = struct.unpack_from("<I", sb, 24)[0], struct.unpack_from("<I", sb, 32)[0], \
                struct.unpack_from("<I", sb, 40)[0]
            if log > 6 or not bpg or not ipg or struct.unpack_from("<I", sb, 76)[0] > 1:
                continue
            g = struct.unpack_from("<H", sb, 90)[0]
            if g == 0:
                prim.append(s)
            else:
                backups.setdefault((sb[104:120], g), []).append(s)
        for s in prim[:self.MAX_SEED_VOLUMES]:
            sb = self.img.read(s, 1024)
            bs = 1024 << struct.unpack_from("<I", sb, 24)[0]
            blocks = struct.unpack_from("<I", sb, 4)[0]
            if struct.unpack_from("<I", sb, 96)[0] & ext4.INCOMPAT_64BIT:
                blocks |= struct.unpack_from("<I", sb, 336)[0] << 32
            fdb, bpg = struct.unpack_from("<I", sb, 20)[0], struct.unpack_from("<I", sb, 32)[0]
            size, uuid = blocks * bs, sb[104:120]
            for V, extra in self._volume_starts(parts, size, max(bs, 1 << 20)):
                fo = L.file_offset(V + 1024)
                if fo is None:
                    continue
                seeds = extra + [self._block_range(fo, s) + ("seed-ext-superblock",)]
                rt = self._ext_root_table(s, sb, bs)
                if rt is not None:
                    fo_t = L.file_offset(V + rt[0])
                    if fo_t is not None:
                        seeds.append(self._block_range(fo_t, rt[1]) + ("seed-ext-root-inode",))
                for (u, g), hs in backups.items():
                    if u != uuid:
                        continue
                    fo_b = L.file_offset(V + (g * bpg + fdb) * bs)
                    if fo_b is not None and len(hs) == 1:   # several copies: let the loop decide by anchors
                        seeds.append(self._block_range(fo_b, hs[0]) + (f"seed-ext-backup-sb{g}",))
                cands.append((V, seeds))
        return cands

    def _ext_root_table(self, s, sb, bs):
        """(volume offset, host offset) of the start of group 0's inode table, found on the host: the
        slot of inode 2 (the root) holds a directory inode and the slot of inode 11 (lost+found) another.
        Needed without metadata_csum, where nothing else names the inode table's place."""
        isz = struct.unpack_from("<H", sb, 88)[0] if struct.unpack_from("<I", sb, 76)[0] >= 1 else 128
        fdb = struct.unpack_from("<I", sb, 20)[0]
        gd = self.img.read(s - 1024 + (fdb + 1) * bs, 64)
        t = struct.unpack_from("<I", gd, 8)[0]
        if struct.unpack_from("<I", sb, 96)[0] & 0x80 and struct.unpack_from("<H", sb, 254)[0] >= 64:
            t |= struct.unpack_from("<I", gd, 40)[0] << 32
        if not t or isz < 128:
            return None
        hits = []
        for h in self._free_hits_at(b"\xed\x41", isz, 512, 5000):
            x2, x11 = self.img.read(h + isz, 128), self.img.read(h + 10 * isz, 128)
            if (struct.unpack_from("<H", x11, 0)[0] & 0xF000 == 0x4000 and struct.unpack_from("<H", x2, 26)[0] >= 3
                    and not struct.unpack_from("<I", x2, 20)[0]):
                hits.append(h)
        return (t * bs, hits[0]) if len(hits) == 1 else None

    def _seed_xfs(self, parts):
        """XFS: every AG starts with a superblock copy; the AGF one sector later names the AG (agf_seqno)."""
        L, cands = self.layout, []
        prim, secondary = [], {}
        for s in self._free_hits(b"XFSB", 512):
            sb = self.img.read(s, 512)
            bs, sect = struct.unpack_from(">I", sb, 4)[0], struct.unpack_from(">H", sb, 102)[0]
            if not 512 <= bs <= 65536 or sect not in (512, 1024, 2048, 4096):
                continue
            agf = self.img.read(s + sect, 512)
            if agf[:4] != b"XAGF":
                continue
            agno = struct.unpack_from(">I", agf, 8)[0]
            if agno == 0:
                prim.append(s)
            else:
                secondary.setdefault((sb[32:48], agno), []).append(s)
        for s in prim[:self.MAX_SEED_VOLUMES]:
            sb = self.img.read(s, 512)
            bs = struct.unpack_from(">I", sb, 4)[0]
            size, uuid = struct.unpack_from(">Q", sb, 8)[0] * bs, sb[32:48]
            agblocks = struct.unpack_from(">I", sb, 84)[0]
            for V, extra in self._volume_starts(parts, size, max(bs, 1 << 20)):
                fo = L.file_offset(V)
                if fo is None:
                    continue
                seeds = extra + [self._block_range(fo, s) + ("seed-xfs-sb0",)]
                for (u, agno), hs in secondary.items():
                    fo_a = L.file_offset(V + agno * agblocks * bs)
                    if u == uuid and fo_a is not None and len(hs) == 1:
                        seeds.append(self._block_range(fo_a, hs[0]) + (f"seed-xfs-ag{agno}",))
                cands.append((V, seeds))
        return cands

    def _seed_fat(self, parts):
        """FAT32 boot sector ("FAT32   " at 82; hidden sectors at 0x1C), exFAT boot sector ("EXFAT   "
        at 3; PartitionOffset at 64) and FAT12/16 boot sector ("FAT12   " or "FAT16   " at 54, a label
        the BPB checks and the cluster count must confirm; hidden sectors at 0x1C). FAT32 and exFAT
        backups lie in the same container block; FAT12/16 have none."""
        from ...fs import fat
        L, cands = self.layout, []
        hits = [(s, "fat32") for s in self._free_hits_at(b"FAT32   ", 82, 512, 5000)]
        hits += [(s, "exfat") for s in self._free_hits(b"\xeb\x76\x90EXFAT   ", 512)][:5000]
        hits += [(s, "fat1x") for s in self._free_hits_at(b"FAT1", 54, 512, 5000)]
        for s, kind in hits[:4 * self.MAX_SEED_VOLUMES]:
            b = self.img.read(s, 512)
            if kind == "fat1x":
                kind = fat.probe_fat1216(b)
            if kind in ("fat32", "fat12", "fat16") and (kind != "fat32" or fat.probe_fat32(b)):
                bps = struct.unpack_from("<H", b, 11)[0]
                size = (struct.unpack_from("<H", b, 19)[0] or struct.unpack_from("<I", b, 32)[0]) * bps
                hidden = struct.unpack_from("<I", b, 0x1C)[0] * 512
            elif kind == "exfat" and fat.probe_exfat(b):
                size = struct.unpack_from("<Q", b, 72)[0] << b[108]
                hidden = struct.unpack_from("<Q", b, 64)[0] * 512
            else:
                continue
            vol = fat.Volume(lambda o, n, s=s: self.img.read(s + o, n), 0)
            # the first FAT starts with the media descriptor entry and an end-of-chain entry
            # (FAT32 entry width; a FAT12/16 FAT is found by continuation from its boot sector)
            fat_hits = [] if vol.root_region else [
                h for h in self._free_hits(b"\xf8\xff\xff", 512)
                if self.img.read(h + 4, 4) in (b"\xff\xff\xff\x0f", b"\xff\xff\xff\xff")][:4]
            root_hits = []
            if kind == "exfat":
                # the root directory holds the allocation-bitmap entry (type 0x81), whose length follows
                # from the cluster count: specific enough to search for
                needle = struct.pack("<Q", (vol.nclusters + 7) // 8)
                for k in range(8):
                    for h in self._free_hits_at(needle, 32 * k + 24, 512, 50):
                        if self.img.read(h + 32 * k, 1) == b"\x81" and h % vol.cluster in (0, 512):
                            root_hits.append(h)
                root_hits = root_hits[:4]
            # Linux mkfs tools record the partition start only when told; 0 then says nothing
            for V, extra in self._volume_starts(parts, size, 1 << 20, hidden or None):
                fo = L.file_offset(V)
                if fo is None:
                    continue
                base = extra + [self._block_range(fo, s) + (f"seed-{kind}-boot",)]
                fo_f = L.file_offset(V + vol.fat_off)
                fo_r = None if vol.root_region else L.file_offset(V + vol.coff(vol.root))
                for hf in ([None] + fat_hits if fo_f is not None else [None]):
                    for hr in ([None] + root_hits if fo_r is not None else [None]):
                        sd = list(base)
                        if hf is not None:
                            sd.append(self._block_range(fo_f, hf) + (f"seed-{kind}-fat",))
                        if hr is not None:
                            sd.append(self._block_range(fo_r, hr) + (f"seed-{kind}-root",))
                        cands.append((V, sd))
        return cands

    # -- evidence ---------------------------------------------------------------
    def _gather(self, fmap: FileMap, res: Result) -> list[Evidence]:
        L = self.layout
        vread = make_vreader(fmap, L, self.base)
        out = [Evidence(f, a.weight, a) for f, a in self._compressed_anchors()]
        # structural checks the format itself supplies (e.g. a VHDX sector bitmap block)
        out += [Evidence(c[0], c[3], anc.Anchor(-1, c[1], c[2], c[3], c[4], scan=c[5] if len(c) > 5 else None))
                for c in L.checks]
        res.guest_volumes = []
        vols = find_volumes(vread, L.virtual_size)
        # volumes located by other means (headerless recovery: the guest's boot sector in host free space)
        vols += [v for v in getattr(self, "extra_volumes", ()) if v not in vols and probe(vread(v, 4096))]
        for vo in vols:
            try:
                vol = open_volume(vread, vo)
            except (ValueError, struct.error):
                continue
            res.guest_volumes.append(vo)
            def vmapped(v, n, L=L, fmap=fmap):
                f = L.file_offset(v)
                return f is not None and fmap.locate(f) is not None and fmap.locate(f + n - 1) is not None
            unknown = set(L.details.get("bitmap_unknown", ()))
            patched = _patched_index(L.overlay)
            for a in vol.anchors(vread, self.max_anchors, vmapped):
                f = L.file_offset(a.vofs)
                if f is not None and not (patched and _overlaps_patch(patched, f, a.length)):
                    # (bytes the replayed log supplies are not on the host at that place: no evidence)
                    ambiguous = bool(unknown) and a.vofs // L.block_size in unknown
                    if ambiguous:
                        # the sector may not be in this file: zeros there are no evidence either way
                        a = dataclasses.replace(a, check=lambda x, c=a.check: None if not any(x) else c(x))
                    out.append(Evidence(f, a.weight, a, ambiguous))
        out.sort(key=lambda e: e.f)
        return out

    def _compressed_anchors(self):
        """Each compressed block is its own evidence: placed right, its bytes are a complete stream
        that inflates to exactly one block."""
        L = self.layout
        if not L.compressed:
            return []
        key = id(L)
        if self.__dict__.get("_comp_key") != key:
            out = []
            for b, c in L.compressed.items():
                f, n, cod = c[0], c[1], c[2]
                pre = c[3] if len(c) > 3 else b""
                want = min(L.block_size, L.virtual_size - b * L.block_size)
                chk = (lambda x, c=cod, w=want, p=pre: x[:len(p)] == p and (lambda d: d is not None and len(d) >= w)(
                    codec.inflate(x[len(p):], c, L.block_size)))
                out.append((f - len(pre), anc.Anchor(b * L.block_size, len(pre) + n, chk, 2.0, "compressed",
                                                     search=pre or None)))
            self._comp_key, self._comp = key, out
        return self._comp

    def _check_at_host(self, ev: Evidence, host: int):
        if host < 0 or host + ev.anchor.length > self.img.size:
            return None
        cap = getattr(self.img, "capacity", None)
        if cap is not None and getattr(self.img, "no_evidence_beyond", True) and host + ev.anchor.length > cap:
            return None          # never stored on a counterfeit medium: no evidence either way
        dec = getattr(self.layout, "decrypt_file", None)
        if dec is not None and ev.f >= 0:
            # an encrypted container: the anchor's bytes are checked as the guest would read them
            a = ev.f % 512
            raw = self.img.read(host - a, -(-(a + ev.anchor.length) // 512) * 512)
            return ev.anchor.check(dec(ev.f - a, raw)[a:a + ev.anchor.length])
        return ev.anchor.check(self.img.read(host, ev.anchor.length))

    def _fragment_end(self, F: int, host: int, limit: int, evid, window: int = 6) -> int:
        """End of a fragment placed at file F -> host `host`, at most F+limit."""
        native = self._native_placement(evid)
        if native is not None:
            return native.fragment_end((F, host, limit), window, self._check_at_host)
        base = host - F
        # weak (unchecksummed) anchors neither end nor extend a fragment: a stray mismatch among them
        # (an inode freed since) must not cut a well-confirmed fragment
        rel = [e for e in evid if F <= e.f < F + limit and not e.anchor.weak]
        res = [(e.f, self._check_at_host(e, e.f + base)) for e in rel]
        last_ok = F
        for i, (f, r) in enumerate(res):
            if r:
                last_ok = f
                continue
            if r is False:
                nxt = [x for _, x in res[i:i + window] if x is not None]
                if nxt and sum(1 for x in nxt if x is False) >= max(2, (len(nxt) + 1) // 2):
                    # The boundary lies in (last_ok, f]. Nothing inside that span says which fragment
                    # it belongs to; fragments are long, so it is more likely the continuation of
                    # this one. End at the cluster holding the first sustained contradiction.
                    c = self.cluster
                    return max(F + c, (f // c) * c, ((last_ok // c) + 1) * c)
        return F + limit

    def _native_placement(self, evid):
        if self._placement_type is None or not isinstance(evid, list):
            return None
        if self._placement_source is not evid:
            try:
                rows = [(e.f, e.anchor.length, e.weight, e.anchor.specific, e.anchor.weak) for e in evid]
                self._placement_engine = self._placement_type(evid, rows, self.host_free, self._host_end(), self.cluster)
            except (ValueError, OverflowError):
                self._placement_engine = None
            self._placement_source = evid
        return self._placement_engine

    @staticmethod
    def _overlapping(fmap: FileMap, h: int, n: int) -> list:
        return [e for e in fmap.extents if e.host_offset >= 0 and e.host_offset < h + n and h < e.host_offset + e.length]

    @staticmethod
    def _host_overlaps(fmap: FileMap, h: int, n: int) -> bool:
        return any(e.host_offset < h + n and h < e.host_offset + e.length for e in fmap.extents if e.host_offset >= 0)

    def _first_gap(self, fmap: FileMap, fsize: int):
        pos = 0
        for e in fmap.extents:
            if e.file_offset > pos:
                if self.layout.needed(pos, e.file_offset):
                    return pos, e.file_offset
            pos = max(pos, e.file_end)
        if pos < fsize and self.layout.needed(pos, fsize):
            return pos, fsize
        return None

    def _candidates(self, F: int, G: int, evid, fmap):
        cands: dict[int, str] = {}
        # Without a free-space map, a neighbouring placement simply continuing is the commonest layout.
        # (With a map, placements already run to the end of their free extent; going further would
        # cross space the host marks as in use.)
        if not self.host_free or getattr(self, "always_continue", False):
            for e in fmap.extents:
                if e.host_offset >= 0 and (e.file_end == F or e.file_offset == G):
                    cands[e.host_offset - e.file_offset] = "continuation"
        else:
            # A placement that ended inside a free extent stopped at the file size then known, not at
            # the host's edge: when re-read block tables make the file longer, it may simply go on.
            for e in fmap.extents:
                he = e.host_offset + e.length
                if e.host_offset >= 0 and e.file_end == F and any(o < he < o + ln for o, ln in self.host_free):
                    cands.setdefault(e.host_offset - e.file_offset, "continuation")
            # Likewise a placement whose host start lies inside a free extent may begin earlier in the
            # file than the anchors that placed it: the gap before it may run on into it.
            for e in fmap.extents:
                if e.host_offset > 0 and e.file_offset == G and self._free_extent_at(e.host_offset - 1) is not None \
                        and e.source.replace("-weak", "") in self.REASSEMBLED:
                    cands.setdefault(e.host_offset - e.file_offset, "continuation")
            # A seed (one block found by a host-wide search) stops at its block's end, not at its free
            # extent's: the rest of that free extent is the likeliest place for its neighbour (Windows
            # writes a dynamic container's header and BAT in one place and all its data in another).
            for e in fmap.extents:
                if e.host_offset < 0 or not e.source.startswith("seed"):
                    continue
                if e.file_end == F and self._free_extent_at(e.host_offset + e.length) is not None:
                    cands.setdefault(e.host_offset - e.file_offset, "continuation")
                elif e.file_offset == G and e.host_offset > 0 and self._free_extent_at(e.host_offset - 1) is not None:
                    cands.setdefault(e.host_offset - e.file_offset, "continuation")
        for o, ln in self.host_free:              # fragment starting at a free-extent start
            if not any(e.host_offset <= o < e.host_offset + e.length for e in fmap.extents):
                cands.setdefault(o - F, "free-extent-start")
        if G < self.layout.file_size and any(e.file_offset == G and e.host_offset >= 0 for e in fmap.extents):
            # a fragment ending where the next placed one starts, at a free-extent end
            for o, ln in self.host_free:
                if not self._host_overlaps(fmap, o + ln - 1, 1):
                    cands.setdefault(o + ln - G, "free-extent-end")
        gap_ev = [e for e in evid if F <= e.f < G]
        votes: dict[int, float] = {}
        if any(e.anchor.kind in ("mft", "mftmirr") for e in gap_ev):
            if self._file_idx is None:
                self._file_idx = _host_index(self.img, b"FILE", 44, "<I")
        if any(e.anchor.kind == "indx" for e in gap_ev):
            if self._indx_idx is None:
                self._indx_idx = _host_index(self.img, b"INDX", 16, "<Q")
        n_comp = n_enc = 0
        enc = getattr(self.layout, "decrypt_file", None) is not None
        for e in gap_ev[:20000]:
            hits = []
            if e.anchor.kind == "compressed":
                n_comp += 1
                if n_comp > 8:             # each grain-marker search scans the host; a few locate the gap
                    continue
            sig = e.anchor.search_prefix
            if sig:
                hits = self._sig_hits(sig)
            elif e.anchor.search:
                hits = list(self.img.find_all(e.anchor.search, align=512))[:50]
            elif e.anchor.scan is not None:
                hits = self._scan_hits(e)
            elif (self.wrap or not self.host_free) and (
                    (e.anchor.kind == "compressed" and n_comp <= 2)
                    or (enc and e.anchor.specific and not e.anchor.weak and (n_enc := n_enc + 1) <= 3)):
                # A bare compressed stream (qcow2) names no signature to search for, and an encrypted
                # container's anchors cannot be searched for in its ciphertext; with no free-space map
                # there is no free-extent start to try either. Fragments start on host clusters: the
                # anchor lies at the same offset within a host cluster as within the file.
                hits = self._stream_hits(e)
            elif e.anchor.kind in ("mft", "mftmirr"):
                hits = [h for h in self._file_idx.get(e.anchor.key, [])
                        if e.anchor.check(self.img.read(h, 48))][:50]
            elif e.anchor.index is not None:
                # by key when the structure names itself; otherwise every copy of the signature,
                # kept only where the anchor's own check (e.g. a checksum bound to its owner) holds
                pool = (self._index(e.anchor.index).get(e.anchor.key, []) if e.anchor.key is not None
                        else [h for v in self._index(e.anchor.index).values() for h in v][:20000])
                hits = [h for h in pool if e.anchor.check(self.img.read(h, e.anchor.length))][:50]
            w = e.weight / max(1, len(hits))          # an anchor found in many places votes weakly for each
            for h in hits:
                votes[h - e.f] = votes.get(h - e.f, 0) + w
        top = self.TOP_CANDIDATES * (len(self._aliases(0)) if self.wrap else 1)
        for base, _w in sorted(votes.items(), key=lambda x: -x[1])[:top]:
            cands.setdefault(base, "anchor-vote")
        return list(cands.items())

    MAX_START_PAIRS = 400000                    # (free-extent start, file cluster) pairs tried per gap

    def _block_start_candidates(self, F: int, G: int, fmap, evid):
        """Placements that start the gap's next surviving piece at a free-extent start (one not
        covered yet) at a host-cluster position inside the gap, not at its first byte (the gap's head
        was overwritten after deletion, and the piece holds no anchor that names a signature to
        search for). A pair is proposed when the first two anchors after that position hold there."""
        if self.layout.identity or not self.host_free:
            return []
        rel = [e for e in evid if F <= e.f < G and not e.anchor.weak]
        if len(rel) < 2:
            return []
        fs = [e.f for e in rel]
        c, out = self.cluster, []
        starts = [o for o, _ln in self.host_free if not self._host_overlaps(fmap, o, 1)]
        first = -(-(F + 1) // c) * c
        if len(starts) * max(0, (G - first) // c) > self.MAX_START_PAIRS:
            return []
        for o in starts:
            fe = self._free_extent_at(o)
            for f in range(first, G, c):
                i = bisect.bisect_left(fs, f)
                if i + 1 >= len(fs) or fs[i + 1] - f >= fe[1]:
                    break
                base = o - f
                if self._check_at_host(rel[i], rel[i].f + base) and self._check_at_host(rel[i + 1], rel[i + 1].f + base):
                    out.append((base, "free-extent-start-block"))
        return out

    SCAN_LIMIT = 1 << 31                        # bytes of free space a scan anchor may search

    def _scan_hits(self, e):
        """Host offsets in free space (host-cluster aligned) where a scan anchor's structure is found."""
        key = ("scan", e.f)
        cache = self.__dict__.setdefault("_scan_cache", {})
        if key not in cache:
            a, c, hits, done = e.anchor, self.cluster, [], 0
            for o, ln in (self.host_free or [(0, self.img.size)]):
                h = -(-o // c) * c
                while h + a.length <= o + ln and done < self.SCAN_LIMIT and len(hits) < 50:
                    if a.scan(self.img.read(h, 64)) and a.check(self.img.read(h, a.length)):
                        hits.append(h)
                    h += c
                    done += c
            cache[key] = hits
        return cache[key]

    def _stream_hits(self, e, limit: int = 50):
        """Host offsets where anchor `e` holds (a compressed stream inflates as it should; an encrypted
        container's anchor decrypts to what it should be), at its file offset's position within a host
        cluster (cached)."""
        cache = self.__dict__.setdefault("_stream_cache", {})
        if e.f not in cache:
            a, c, hits = e.anchor, self.cluster, []
            for o, ln in (self.host_free or [(0, self.host_limit)]):
                h = -(-(o - e.f % c) // c) * c + e.f % c
                while h + a.length <= o + ln and len(hits) < limit:
                    if self._check_at_host(e, h):
                        hits.append(h)
                    h += c
            cache[e.f] = hits
        return cache[e.f]

    def _index(self, spec):
        """Host-wide index of a self-identifying structure (see Anchor.index), by key, cached."""
        cache = self.__dict__.setdefault("_idx_cache", {})
        if spec not in cache:
            sig, sig_off, field_off, fmt, align = spec
            idx: dict = {}
            n = 0
            for h in self.img.find_all(sig):
                s = h - sig_off
                if s < 0 or s % align:
                    continue
                v = struct.unpack_from(fmt, self.img.read(s + field_off, struct.calcsize(fmt)))[0]
                idx.setdefault(v, []).append(s)
                n += 1
                if n > 2_000_000:
                    break
            cache[spec] = idx
        return cache[spec]

    def _sig_hits(self, sig: bytes):
        """Sector-aligned host offsets in free space that start with `sig` (cached). Sector, not host
        cluster, alignment: a VHD puts a 512-byte sector bitmap before each data block, so the guest's
        clusters sit 512 bytes off the host's cluster grid."""
        cache = self.__dict__.setdefault("_sig_cache", {})
        if sig not in cache:
            hits = []
            for o, ln in (self.host_free or [(0, self.img.size)]):
                for h in self.img.find_all(sig, align=512, start=o, end=o + ln):
                    hits.append(h)
                    if len(hits) > 200000:
                        break
            cache[sig] = hits
        return cache[sig]

    def _bounds(self, F: int, G: int, base: int, evid, allow_text: bool = False, continuation: bool = False):
        """File range [s, e) within gap [F, G) that a placement `base` can cover: limited by the
        host free extent it lands in and trimmed where anchors disagree."""
        rel = [e for e in evid if F <= e.f < G]
        support = [e.f for e in rel if (allow_text or e.anchor.specific) and self._check_at_host(e, e.f + base)]
        if not support and not continuation:
            return None
        pivot = support[0] if support else F
        fe = self._free_extent_at(pivot + base)
        if fe is None and (self.wrap or getattr(self, "require_free", False)) and self.host_free:
            return None          # an alias outside host free space (the true alias is scored separately), or,
            #                      with no container header to start from, space the host holds in use
        lo, hi = (fe[0] - base, fe[0] + fe[1] - base) if fe else (-base, self._host_end() - base)
        lo, hi = self._clip(pivot, max(lo, F), min(hi, G), base)
        # trim on the left: walk down from the pivot until sustained mismatches
        c = self.cluster
        left = [x for x in rel if lo <= x.f < pivot and not x.anchor.weak][::-1]
        start = lo
        for i, x in enumerate(left):
            if self._check_at_host(x, x.f + base) is False:
                nxt = [self._check_at_host(y, y.f + base) for y in left[i:i + 6]]
                nxt = [v for v in nxt if v is not None]
                if sum(1 for v in nxt if v is False) >= max(2, (len(nxt) + 1) // 2):
                    start = ((x.f // c) + 1) * c
                    break
        end = self._fragment_end(start, start + base, hi - start, evid)
        return (start, end) if end > start else None

    def _edge_fixed(self, a, b) -> bool:
        """Is the boundary between adjacent extents a and b fixed by something other than anchors?"""
        return False

    def _clip(self, pivot: int, lo: int, hi: int, base: int = 0):
        """Further bounds on a placement around file offset `pivot` (none here; see guest.py)."""
        return lo, hi

    def _score(self, F: int, G: int, base: int, evid, at_free_start: bool = False, continuation: bool = False):
        """Net anchor weight of placing gap [F, G) at host offset F + base, with its bounds.
        Plausible-text checks alone establish a placement only when it starts exactly at a host
        free-extent start (the free-space map then supplies the specific evidence)."""
        if type(self)._bounds is Assembler._bounds and type(self)._fragment_end is Assembler._fragment_end:
            native = self._native_placement(evid)
            if native is not None:
                return native.score((F, G, base), (at_free_start, continuation,
                                   bool(self.wrap or getattr(self, "require_free", False))),
                                    (getattr(self, "_min_accept", self.MIN_ACCEPT), self.WEAK_CAP),
                                    self._check_at_host, self._multiplicity, self._clip)
        b = self._bounds(F, G, base, evid, at_free_start, continuation)
        if b is None:
            return 0, 0, 0, F, F
        F0, end = b
        if F0 + base < 0 or end + base > self._host_end():
            return 0, 0, 0, F, F
        nm = nx = 0
        s = spec = weak = 0.0
        for e in evid:
            if F0 <= e.f < end:
                r = self._check_at_host(e, e.f + base)
                if r is None:
                    continue
                w = e.weight / self._multiplicity(e) if r else e.weight
                if r:
                    nm += 1
                else:
                    nx += 1
                if e.anchor.weak:
                    weak += w if r else -w
                    continue
                s += w if r else -w
                if e.anchor.specific:
                    spec += w if r else -w
        weak = min(weak, self.WEAK_CAP)            # unchecksummed structure: counts, but never on its own
        s += weak
        spec += weak
        at_start = at_free_start and (F0 + base) in self._free_starts()
        # A voted placement needs real evidence: specific anchors worth MIN_ACCEPT after discounting
        # ones that also match elsewhere on the host. Plausible text alone never suffices, except at a
        # free-extent start, where the free-space map supplies the specific evidence.
        if continuation and nx == 0 and end > F0:
            return max(s, 1e-6), nm, nx, F0, end          # last resort: extend a neighbour, nothing against it
        if spec < getattr(self, "_min_accept", self.MIN_ACCEPT) and not (at_start and spec >= 0 and s > 0):
            return 0, nm, nx, F0, end
        return s, nm, nx, F0, end

    def _free_starts(self):
        fs = self.__dict__.get("_fs_cache")
        if fs is None:
            fs = self._fs_cache = {o for o, _ in self.host_free}
        return fs

    def _multiplicity(self, e) -> int:
        """How many places on the host satisfy this anchor's structural predicate (a guest MFT record
        number, an index block's VCN, a boot sector). Copies of the same volume (an older copy of the
        disk, a clone) all match; such evidence is worth less for any one placement."""
        k = e.anchor.kind
        cache = self.__dict__.setdefault("_mult_cache", {})
        key = (k, e.anchor.key, e.anchor.search)
        if key in cache:
            return cache[key]
        n = 1
        if k in ("mft", "mftmirr") and e.anchor.key is not None:
            if self._file_idx is None:
                self._file_idx = _host_index(self.img, b"FILE", 44, "<I")
            n = max(1, len(self._file_idx.get(e.anchor.key, [])))
        elif e.anchor.index is not None and e.anchor.key is not None:
            n = max(1, sum(1 for h in self._index(e.anchor.index).get(e.anchor.key, [])
                           if e.anchor.check(self.img.read(h, e.anchor.length))))
        elif k in ("boot", "boot-backup") and e.anchor.search:
            n = max(1, sum(1 for _ in self.img.find_all(e.anchor.search, align=512)))
        cache[key] = n
        return n

    def _unconfirmed(self, fmap: FileMap, evid):
        """Edges between adjacent fragments where neither a free-extent boundary nor anchors on both
        sides pin the boundary: the span from the last anchor confirming the earlier fragment to the
        first anchor confirming the later one."""
        ext = sorted(fmap.extents, key=lambda e: e.file_offset)
        native = self._native_placement(evid)
        if native is not None:
            rows = [(x.file_offset, x.length, x.host_offset, x.source) for x in ext]
            return native.unconfirmed(rows, ext, (self.wrap, self.MIN_SUPPORT, self.WEAK_CAP),
                                      self._check_at_host, self._edge_fixed)
        free_starts = {o for o, _ in self.host_free}
        free_ends = {o + ln for o, ln in self.host_free}
        out = []
        for a, b in zip(ext, ext[1:]):
            if a.file_end != b.file_offset:
                continue
            if a.host_offset + a.length in free_ends or b.host_offset in free_starts:
                continue
            if self._edge_fixed(a, b):
                continue
            ok_a = [e.f + e.anchor.length for e in evid if a.file_offset <= e.f < a.file_end
                    and self._check_at_host(e, a.host_offset + e.f - a.file_offset)]
            ok_b = [e.f for e in evid if b.file_offset <= e.f < b.file_end
                    and self._check_at_host(e, b.host_offset + e.f - b.file_offset)]
            lo = max(ok_a) if ok_a else a.file_offset
            hi = min(ok_b) if ok_b else b.file_end
            if hi > lo:
                out.append((lo, hi))
        # On a wrapping medium two parts of the container that land on the same physical flash cannot
        # both hold their original bytes: mark both as unconfirmed.
        if self.wrap:
            R = self.wrap
            phys = []
            for x in ext:
                h, f, n = x.host_offset, x.file_offset, x.length
                while n > 0:
                    p = h % R
                    k = min(n, R - p)
                    phys.append((p, p + k, f))
                    h, f, n = h + k, f + k, n - k
            phys.sort()
            for i, (a0, a1, fa) in enumerate(phys):
                for b0, b1, fb in phys[i + 1:]:
                    if b0 >= a1:
                        break
                    lo, hi = max(a0, b0), min(a1, b1)
                    if hi > lo:
                        out.append((fa + lo - a0, fa + hi - a0))
                        out.append((fb + lo - b0, fb + hi - b0))
        # Mapped host space that the host now marks as in use has been written to since the deletion
        # (or the map is wrong there): unconfirmed.
        if self.host_free:
            for x in ext:
                if x.source == "located":       # located independently of the free-space map
                    continue
                h, end = x.host_offset, x.host_offset + x.length
                pos = h
                while pos < end:
                    fe = self._free_extent_at(pos)
                    if fe:
                        pos = min(end, fe[0] + fe[1])
                        continue
                    nxt = min([o for o, _ in self.host_free if o > pos] + [end])
                    nxt = min(nxt, end)
                    out.append((x.file_offset + pos - h, x.file_offset + nxt - h))
                    pos = nxt
        # placements resting on little evidence are unconfirmed as a whole
        for x in ext:
            if x.source.endswith("-weak"):
                out.append((x.file_offset, x.file_end))
                continue
            if x.source == "header-fragment" or x.source == "located":
                continue
            w = weak = 0.0
            for e in evid:
                if x.file_offset <= e.f < x.file_end and e.anchor.specific:
                    r = self._check_at_host(e, x.host_offset + e.f - x.file_offset)
                    v = 0 if r is None else (e.weight if r else -e.weight)
                    if e.anchor.weak:
                        weak += v
                    else:
                        w += v
            if w + min(weak, self.WEAK_CAP) < self.MIN_SUPPORT:
                out.append((x.file_offset, x.file_end))
        out.sort()
        merged = []
        for a, b in out:
            if merged and a <= merged[-1][1]:
                merged[-1] = (merged[-1][0], max(merged[-1][1], b))
            else:
                merged.append((a, b))
        return merged

    def _fragment_stats(self, fmap: FileMap, evid):
        native = self._native_placement(evid)
        if native is not None:
            rows = [(x.file_offset, x.length, x.host_offset, x.source) for x in fmap.extents]
            counts = native.fragment_stats(rows, self._check_at_host)
            return [dict(file_offset=f, length=n, host_offset=h, source=source, anchors_match=match,
                         anchors_mismatch=mismatch) for (f, n, h, source), (match, mismatch) in zip(rows, counts)]
        out = []
        for x in fmap.extents:
            nm = nx = 0
            for e in evid:
                if x.file_offset <= e.f < x.file_end:
                    r = self._check_at_host(e, x.host_offset + e.f - x.file_offset)
                    nm += r is True
                    nx += r is False
            out.append(dict(file_offset=x.file_offset, length=x.length, host_offset=x.host_offset,
                            source=x.source, anchors_match=nm, anchors_mismatch=nx))
        return out
