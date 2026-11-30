"""Anchors: facts of the form "the bytes at virtual-disk offset V must satisfy P".

They are derived from the guest file system (found through whatever part of the
container is already mapped) and are used to place, verify and bound the
remaining fragments of the container on the host.
"""
from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import Callable

from ..core.signatures import MAGIC, OLE_NAMES, TAIL, TEXT, is_text, signature_check
from . import formats, ntfs


@dataclass
class Anchor:
    vofs: int                       # offset on the virtual disk
    length: int                     # bytes the predicate needs
    check: Callable[[bytes], bool]  # True if the bytes are what the guest expects
    weight: float
    kind: str
    search: bytes | None = None     # exact byte string at vofs, usable for host-wide search
    key: int | None = None          # e.g. the MFT record number an 'mft' anchor expects
    search_prefix: bytes | None = None  # signature to look for at cluster-aligned host offsets
    # (signature, its offset in the structure, key field offset, struct format, alignment): a
    # self-identifying structure the assembler can look up host-wide by `key` (as MFT records by number)
    index: tuple | None = None
    # A structural check that no checksum backs (ext2/3, XFS v4, FAT directory sanity): any structure of
    # the same kind passes it. Such anchors count, but their total for one placement is capped, so they
    # can never confirm a placement on their own (see assemble.Assembler.WEAK_CAP).
    weak: bool = False
    # A structure with no signature but a check specific enough to search for: scan(first 64 bytes)
    # is a cheap pre-filter, run at every host-cluster boundary in free space; where it passes, the
    # full check decides (a qcow2 L2 table the L1 names but that is not mapped yet).
    scan: Callable[[bytes], bool] | None = None

    @property
    def specific(self) -> bool:
        """False for checks that any data of the same kind passes (plausible text); such anchors
        may add to a placement's score but cannot establish one on their own."""
        return self.kind != "text"


def _mk_magic(sigs, ext=None):
    if ext is not None:
        return lambda b: signature_check(ext, b)
    return lambda b: any(b.startswith(s) for s in sigs)


def _index_bitmap(vread, rec, cl: int, base: int):
    """The directory's $I30 $BITMAP (one bit per index buffer in use), or None if it is absent or
    unreadable (then every allocated buffer is expected to hold an INDX block)."""
    a = next((x for x in rec.attrs if x.type == ntfs.AT_BITMAP and x.name == "$I30"), None)
    if a is None:
        return None
    if a.resident:
        return a.value or None
    out = bytearray()
    for _vb, length, host in ntfs.runs_to_extents(a.runs, cl, base):
        if host is None:
            return None
        out += vread(host, length)
    return bytes(out[:a.data_size]) or None


def _boot_anchor(offset, prefix, kind):
    return Anchor(offset, 512, lambda x: x[:80] == prefix, 5, kind, prefix)


def _mft_anchor(offset, number, kind):
    if kind == "mft" and number >= 16:
        # A slot can be formatted but unused and numbered 0, even when the
        # bitmap was unreadable or read through the wrong placement.
        check = lambda x: x[:4] == b"FILE" and struct.unpack_from("<I", x, 44)[0] in (number, 0)
    else:
        check = lambda x: x[:4] == b"FILE" and struct.unpack_from("<I", x, 44)[0] == number
    return Anchor(offset, 48, check, 1.0 if kind == "mft" else 2.0, kind, key=number)


def _index_anchor(offset, vcn):
    return Anchor(offset, 32, lambda x: x[:4] == b"INDX" and struct.unpack_from("<Q", x, 16)[0] == vcn,
                  2.0, "indx")


def _materialize_ntfs_anchors(plan, prefix, vread, cluster, vmapped):
    out = []
    for kind, *fields in plan:
        if kind in ("boot", "boot-backup"):
            out.append(_boot_anchor(fields[0], prefix, kind))
        elif kind in ("mft", "mftmirr"):
            out.append(_mft_anchor(*fields, kind))
        elif kind == "indx":
            out.append(_index_anchor(*fields))
        elif kind == "file":
            out.extend(file_content_anchors(vread, *fields, cluster, vmapped))
    return out


def build_anchors(vread, vol: ntfs.Volume, max_records: int = 200000, vmapped=None) -> list[Anchor]:
    """Anchors from one guest NTFS volume (ext4.Volume.anchors and xfs.Volume.anchors do the same for
    Linux guests) (vol.read_src must be the virtual-disk reader).
    vmapped(voffset, n), if given, says whether a virtual range is already readable; it enables
    anchors from inside files (fs/formats.py)."""
    b = vol.boot
    rs, cl, base = b.record_size, b.cluster, vol.base
    prefix = vread(base, 512)[:80]
    if ntfs.rust_selected() and type(vol) in (ntfs.Volume, ntfs.GuestVolume):
        try:
            from amanecer_engine import ntfs_guest_anchor_plan
        except ImportError:
            pass
        else:
            if 0 <= base <= 2**64 - 1:
                plan = ntfs_guest_anchor_plan(vol.read_src, vread, base, min(max(0, max_records), 2**64 - 1), vmapped)
                if plan is not None:
                    return _materialize_ntfs_anchors(plan, prefix, vread, cl, vmapped)

    # Boot sector and its backup at the end of the volume. (A place that a damaged boot sector puts
    # past what a 64-bit offset reaches is on no disk: no anchor.)
    A = [_boot_anchor(base, prefix, "boot")]
    if base + b.volume_size < 1 << 64:
        A.append(_boot_anchor(base + b.volume_size, prefix, "boot-backup"))

    # Every MFT record slot is an anchor: record n carries its own number.
    in_use = vol.mft_in_use() or None      # an empty set means the $MFT bitmap is not readable yet
    for n in range(min(vol.mft_record_count(), max_records)):
        if in_use is not None and n not in in_use:
            continue
        off = vol.mft_offset(n)
        if off is None:
            continue
        if n >= 16 and in_use is None and vmapped is not None and vmapped(off, 48) and vol.read_src(off, 4) != b"FILE":
            continue                        # an unused slot already readable as empty: no evidence
        A.append(_mft_anchor(off, n, "mft"))
    # $MFTMirr holds copies of the first records.
    for n in range(4):
        if base + b.mftmirr_lcn * cl + n * rs < 1 << 64:
            A.append(_mft_anchor(base + b.mftmirr_lcn * cl + n * rs, n, "mftmirr"))

    # Walk readable records: directory index buffers and file content.
    for n in range(min(vol.mft_record_count(), max_records)):
        rec = vol.record(n)
        if rec is None or not rec.in_use or rec.torn:
            continue
        for a in rec.attrs:
            if a.resident:
                continue
            exts = ntfs.runs_to_extents(a.runs, cl, base)
            if a.type == ntfs.AT_INDEX_ALLOCATION and a.name == "$I30":
                isz = b.index_size
                # Windows allocates index buffers ahead of use and leaves the unused ones
                # uninitialised (zeros or stale bytes); the $I30 $BITMAP (resident or not) says which
                # ones hold an INDX block. Without a readable bitmap every buffer is assumed in use.
                used = _index_bitmap(vread, rec, cl, base)
                for vbyte, length, host in exts:
                    if host is None:
                        continue
                    for k in range(0, length, isz):
                        if vbyte + k >= a.data_size:
                            break
                        blk = (vbyte + k) // isz
                        if not index_buffer_in_use(used, blk):
                            continue
                        vcn = (vbyte + k) // cl if isz >= cl else (vbyte + k) // isz
                        A.append(_index_anchor(host + k, vcn))
            elif a.type == ntfs.AT_DATA and a.name == "" and n >= 16 and not (a.compressed or a.encrypted):
                # (compressed or EFS-encrypted clusters do not hold the content: its signature, end
                # marker and text would contradict a correct placement)
                A += file_content_anchors(vread, rec.best_name(), a.data_size, exts, cl, vmapped)
    return A


def index_buffer_in_use(bitmap: bytes | None, i: int) -> bool:
    """Is index buffer i of a directory in use per its $BITMAP:$I30 (None: bitmap unknown, assume so)?"""
    if bitmap is None:
        return True
    return i // 8 < len(bitmap) and bool(bitmap[i // 8] >> (i % 8) & 1)


def file_content_anchors(vread, name: str, size: int, exts, cl: int, vmapped=None) -> list[Anchor]:
    """Anchors from a guest file's content, for any guest file system: its type's signature at the
    start, its end marker, plausible text, and format-internal structure (fs/formats.py).
    exts: [(file offset, length, virtual-disk offset or None)]."""
    if ntfs.rust_selected() and 0 <= size < 2**64 and 0 < cl < 2**64 and isinstance(exts, (list, tuple)):
        try:
            from amanecer_engine import guest_content_anchors
        except ImportError:
            pass
        else:
            if all(0 <= v < 2**64 and 0 <= ln < 2**64 and (h is None or 0 <= h < 2**64) for v, ln, h in exts):
                plan = guest_content_anchors(vread, name, size, exts, cl, vmapped)
                if plan is not None:
                    return [Anchor(o, n, check.check, w, kind, search_prefix=prefix)
                            for o, n, w, kind, prefix, check in plan]
    A: list[Anchor] = []
    ext = name.rsplit(".", 1)[-1].lower() if "." in name else ""
    first = next((h for v, ln, h in exts if v == 0 and h is not None), None)
    if first is None:
        return A
    if ext in MAGIC:
        sigs = MAGIC[ext]
        A.append(Anchor(first, min(512, max(size, 16)) if ext in OLE_NAMES else 16, _mk_magic(sigs, ext), 1.5, "magic:" + ext,
                        search_prefix=sigs[0] if len(sigs[0]) >= 3 else None))
    if ext in TEXT:
        # every cluster of a text file is text; sparser for very large files
        step = cl if size <= 4 << 20 else cl * 16
        for vbyte, length, host in exts:
            if host is None:
                continue
            for k in range(0, min(length, size - vbyte), step):
                n_check = min(512, size - vbyte - k)
                if n_check >= 64:
                    A.append(Anchor(host + k, n_check, is_text, 0.5, "text"))
    if vmapped is not None and ext in formats.ZIP_EXT | {"pdf", "png"}:
        fmap_ = [(v, min(ln, size - v), h) for v, ln, h in exts if h is not None and v < size]

        def to_v(fo, fm=fmap_):
            for v, ln, h in fm:
                if v <= fo < v + ln:
                    return h + fo - v
            return None

        def fread(fo, n, to_v=to_v):
            out = bytearray()
            while n > 0:
                vv = to_v(fo)
                if vv is None:
                    return bytes(out) + bytes(n)
                k = min(n, cl - fo % cl)
                out += vread(vv, k); fo += k; n -= k
            return bytes(out)

        def fmapped(fo, n, to_v=to_v):
            for q in range(fo - fo % cl, fo + n, cl):
                vv = to_v(q)
                if vv is None or not vmapped(vv, 1):
                    return False
            return True
        for fo, ln, chk in formats.anchors_for(ext, fread, fmapped, size):
            vv = to_v(fo)
            if vv is not None and (fo % cl) + ln <= cl * 256 and to_v(fo + ln - 1) == vv + ln - 1:
                A.append(Anchor(vv, ln, chk, 1.5, "format:" + ext))
    if ext in TAIL and size > TAIL[ext][0]:
        win, marker = TAIL[ext]
        endv = size - win
        for vbyte, length, host in exts:
            if host is not None and vbyte <= endv and size <= vbyte + length:
                A.append(Anchor(host + endv - vbyte, win, lambda x, m=marker: m in x, 1.0, "tail:" + ext))
    return A
