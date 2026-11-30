"""Host-image helpers shared by commands: locate the host file system, its
allocated ranges, and wrap the image for a counterfeit medium."""
from __future__ import annotations

import struct

from ..fs import ntfs
from ..fs.partitions import find_ntfs_volumes
from . import capacity
from .image import CappedImage

MiB = 1 << 20
REFS_ERROR = ""          # why the last ReFS host volume could not be used, for the report


def host_volume(img, offset: int | None = None):
    """The host volume (NTFS, or ReFS 3.x) for its free-space map, live files and runlist hints,
    or None."""
    v = _ntfs_volume(img, offset)
    return v if v is not None else _refs_volume(img, offset)


def _refs_volume(img, offset):
    from ..fs import refs
    b = refs.parse_boot(img.read(offset, 512), offset) if offset is not None else refs.find(img)
    if b is None:
        return None
    if ntfs.rust_selected():
        try:
            from amanecer_engine import RefsHost
            native = RefsHost.open(img.read, b.offset, img.size)
            if native is not None:
                return _RustRefsHost(img, b, native)
        except (ImportError, ValueError, OverflowError):
            pass
    try:
        return refs.RefsVolume(img.read, b.offset, b, size_limit=img.size)
    except (ValueError, struct.error) as e:
        global REFS_ERROR
        REFS_ERROR = f"ReFS {b.version} at {b.offset:#x}: metadata not readable ({e})"
        return None


class _RustRefsHost:
    kind = "refs"

    def __init__(self, img, boot, native):
        self._image = img
        self.base, self.boot = boot.offset, boot
        self._native = native
        self._reference = None
        self._space = None
        self._space_read = False

    def _fallback(self):
        from ..fs.refs import RefsVolume
        if self._reference is None:
            self._reference = RefsVolume(self._image.read, self.base, self.boot, size_limit=self._image.size)
        return self._reference

    def _query(self, method, *args):
        try:
            return getattr(self._native, method)(*args)
        except (ValueError, OverflowError):
            return None

    def _free_space(self):
        if not self._space_read:
            self._space = self._query("free_space")
            self._space_read = True
        return self._space

    def bitmap_consistent(self):
        space = self._free_space()
        return space[0] if space is not None else self._fallback().bitmap_consistent()

    def free_extents(self):
        space = self._free_space()
        return space[1] if space is not None else self._fallback().free_extents()

    def is_live(self, header_host):
        live = self._query("is_live", header_host)
        return self._fallback().is_live(header_host) if live is None else live

    def runlist_hint(self, header_host):
        hints = self._query("runlist_hint", header_host)
        return self._fallback().runlist_hint(header_host) if hints is None else hints


def _ntfs_volume(img, offset):
    cands = [offset] if offset is not None else [0]
    if offset is None:
        s0 = img.read(0, 512)
        if s0[510:512] == b"\x55\xaa" and not ntfs.parse_boot(s0):
            cands = find_ntfs_volumes(img.read, img.size) or [0]
    for o in cands:
        try:
            return ntfs.Volume(img.read, o)
        except ValueError:
            continue
    # Primary boot sector gone (e.g. overwritten by a wrapping fake drive): the
    # backup copy sits in the sector just past the volume, usually the image's last.
    b = ntfs.parse_boot(img.read(img.size - 512, 512))
    if b and img.size - 512 - b.volume_size >= 0:
        try:
            return ntfs.Volume(img.read, img.size - 512 - b.volume_size, boot=b)
        except ValueError:
            pass
    return None


def allocated(vol, size: int):
    """Host byte ranges the file system marks allocated (complement of free space)."""
    out, pos = [], vol.base
    for o, ln in sorted(vol.free_extents()):
        if o > pos:
            out.append((pos, o - pos))
        pos = max(pos, o + ln)
    end = min(size, vol.base + vol.boot.volume_size)
    if end > pos:
        out.append((pos, end - pos))
    return out


def parse_size(x: str) -> int:
    x = x.strip().upper()
    mult = {"K": 1 << 10, "M": 1 << 20, "G": 1 << 30, "T": 1 << 40}
    return int(float(x[:-1]) * mult[x[-1]]) if x and x[-1] in mult else int(x, 0)


def detect_capacity(img, vol):
    return capacity.detect(img, allocated(vol, img.size) if vol else None)


def capacity_view(raw, vol, spec: str = "auto"):
    """(image to use, CapacityReport or None). spec: auto | none | SIZE | wrap:SIZE | discard:SIZE."""
    if spec == "none":
        return raw, None
    if spec == "auto":
        cap = detect_capacity(raw, vol)
    else:
        mode, _, sz = spec.rpartition(":")
        cap = capacity.CapacityReport(raw.size, parse_size(sz), mode or "discard", ["set on the command line"])
    if cap.real_capacity is None:
        return raw, cap
    return CappedImage(raw, cap.real_capacity, "wrap" if cap.mode == "wrap" else "discard"), cap


def usable_end(vol) -> int | None:
    """Host byte offset where the volume's last whole cluster ends (the backup boot sector lies beyond)."""
    if vol is None:
        return None
    cl = vol.boot.cluster
    return vol.base + vol.boot.volume_size // cl * cl


def runlist_hint(vol, header_host: int, max_records: int = 2_000_000):
    """Host MFT records (usually deleted ones) whose file starts at header_host, as
    [(name, data_size, [(file_offset, length, host_offset)])]. This is what an ordinary undelete
    uses. There can be several: an older deleted file that once occupied the same clusters keeps its
    record too. The assembler picks the one that fits the container and checks every extent."""
    if vol is None:
        return []
    if getattr(vol, "kind", "ntfs") == "refs":
        return vol.runlist_hint(header_host)
    cl = vol.boot.cluster
    out = []
    for n in range(min(vol.mft_record_count(), max_records)):
        r = vol.record(n)
        if r is None or r.is_dir:
            continue
        d = r.data_attr()
        if d is None or d.resident or not d.runs:
            continue
        ex = ntfs.runs_to_extents(d.runs, cl, vol.base)
        if not ex or ex[0][2] != header_host:
            continue
        out.append((r.best_name() or "", d.data_size,
                    [(fo, min(ln, d.data_size - fo), h) for fo, ln, h in ex if h is not None and fo < d.data_size]))
    return out


def is_live(vol, header_host: int, max_records: int = 2_000_000) -> bool:
    """True if an in-use host MFT record says a file starts at header_host: the container is a live
    file, not a deleted one. (Its first cluster being allocated is not enough: new files reuse freed
    clusters.)"""
    if vol is None:
        return False
    if getattr(vol, "kind", "ntfs") == "refs":
        return vol.is_live(header_host)
    cl = vol.boot.cluster
    for n in range(min(vol.mft_record_count(), max_records)):
        r = vol.record(n)
        if r is None or not r.in_use or r.is_dir:
            continue
        d = r.data_attr()
        if d is None or d.resident or not d.runs:
            continue
        ex = ntfs.runs_to_extents(d.runs, cl, vol.base)
        if ex and ex[0][2] == header_host:
            return True
    return False


def free_map(vol):
    """The host's free extents, or [] when there is no volume or its $Bitmap fails a consistency
    check (then the assembler works without a free-space map rather than with a wrong one)."""
    if vol is None or not vol.bitmap_consistent():
        return []
    return vol.free_extents()


def runlist_hints_at(vol, image, header_host: int):
    """runlist_hint for the header and, on a wrapping counterfeit medium, every logical alias of it
    (the header is found at a physical offset; the MFT records the logical one)."""
    cap = getattr(image, "capacity", None) if getattr(image, "mode", "") == "wrap" else None
    if not cap:
        return runlist_hint(vol, header_host)
    out = []
    for a in range(header_host % cap, image.size, cap):
        out += runlist_hint(vol, a)
    return out
