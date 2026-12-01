"""Deleted files on FAT12, FAT16, FAT32 and exFAT.

FAT12/16/32 (Microsoft FAT specification, 2000): deleting a file sets the first byte of its short entry
(and of each long-name entry before it) to 0xE5 and frees its FAT chain (entries zeroed). What
survives: the rest of the short name, attributes, first cluster (high and low words) and size, and
the long-name entries. The long name is accepted only when some first character makes the short
name's checksum equal the one each long-name entry records; otherwise the short name is reported
with "_" for its lost first character. With the chain gone, the clusters are *assumed* contiguous
from the first cluster (the assumption TSK and most tools make; flagged `assumed`).

exFAT (Microsoft exFAT specification, 2019): deleting clears the InUse bit (0x80) of every entry in
the set (0x85 -> 0x05, 0xC0 -> 0x40, 0xC1 -> 0x41) and the clusters' allocation-bitmap bits. The
set's checksum, recomputed with the InUse bits restored, proves the set is whole. A stream entry
with NoFatChain gives exact contiguous placement; otherwise the FAT chain is used when it is still
present and has the right length, else contiguity is assumed.

Deleted subdirectories are searched as well (their clusters assumed contiguous, up to 64). On
FAT12/16 the root directory is the fixed region before cluster 2, searched like any directory.
Allocation now: FAT12/16/32 entries != 0; exFAT allocation bitmap.

Timestamps come from the short entry (FAT12/16/32: local time, no offset recorded) or the file directory
entry (exFAT: local time with a UTC offset that counts only when its valid bit is set).
"""
from __future__ import annotations

import struct

from ..fat import _u, entry_set_checksum, lfn_checksum
from . import Allocation, DeletedFile, times as T


def allocation(vol) -> Allocation:
    n = vol.nclusters
    bm = bytearray((n + 7) // 8)
    if vol.kind != "exfat":
        for c in range(2, n + 2):
            v = vol.entry(c)
            if v is None:
                break
            if v:
                i = c - 2
                bm[i >> 3] |= 1 << (i & 7)
    else:
        list(vol.dir_entries(vol.root))           # fills vol.bitmap
        if vol.bitmap:
            c, ln, _ = vol.bitmap
            raw = vol.read(vol.coff(c), min(ln, (n + 7) // 8))
            bm[:len(raw)] = raw
    return Allocation(vol.base + vol.heap, vol.cluster, bm, n)


def _dir_data(vol, first, size, contiguous, max_clusters=1 << 16):
    if vol.root_region and first == 0:
        return vol.root_data()
    if contiguous:
        n = -(-size // vol.cluster) if size else 64
        cl = list(range(first, min(first + min(n, max_clusters), vol.nclusters + 2)))
    else:
        cl = vol.chain(first, max_clusters)
    return b"".join(vol.read(vol.coff(c), k * vol.cluster) for c, k in vol.runs(cl))


def _fat32_deleted(data, first_cluster):
    """(name, attr, first cluster, size, long name verified, short entry) per deleted short entry."""
    lfn = []
    for p in range(0, len(data) - 31, 32):
        e = data[p:p + 32]
        if e[0] == 0:
            return
        if e[11] == 0x0F:
            lfn.append(e)
            continue
        if e[0] != 0xE5 or e[11] & 0x08 or e[11] & 0xC0:
            lfn = []
            continue
        if any(c < 0x20 for c in e[1:11]):
            lfn = []
            continue
        name, verified = None, False
        if lfn:
            chk = lfn[-1][13]
            if all(x[13] == chk for x in lfn):
                for c in list(range(0x21, 0x7F)) + list(range(0x80, 0x100)):
                    if lfn_checksum(bytes([c]) + e[1:11]) == chk:
                        raw = b"".join(x[1:11] + x[14:26] + x[28:32] for x in reversed(lfn))
                        name = raw.decode("utf-16-le", "replace").split("\0")[0]
                        verified = bool(name)
                        break
        if not name:
            base, ext = (b"_" + e[1:8]).rstrip(b" "), e[8:11].rstrip(b" ")
            if e[12] & 0x08:
                base = base.lower()
            if e[12] & 0x10:
                ext = ext.lower()
            name = (base + (b"." + ext if ext else b"")).decode("latin-1")
        lfn = []
        yield name, e[11], first_cluster(e), _u("<I", e, 28), verified, e


def _exfat_deleted(data):
    """(name, is_dir, first cluster, size, contiguous, file entry) per deleted entry set whose
    checksum holds with the InUse bits restored. NameLength counts UTF-16 code units."""
    p = 0
    while p + 32 <= len(data):
        t = data[p]
        if t == 0:
            return
        if t == 0x05:
            n = data[p + 1]
            if 2 <= n <= 18 and p + 32 * (n + 1) <= len(data):
                raw = bytearray(data[p:p + 32 * (n + 1)])
                for k in range(n + 1):
                    raw[32 * k] |= 0x80
                if entry_set_checksum(bytes(raw)) == _u("<H", raw, 2) and raw[32] == 0xC0:
                    st = raw[32:64]
                    nl = st[3]
                    name = b"".join(raw[32 * k + 2:32 * k + 32] for k in range(2, n + 1)
                                    if raw[32 * k] == 0xC1)[:2 * nl].decode("utf-16-le", "replace")
                    yield (name, bool(_u("<H", raw, 4) & 0x10), _u("<I", st, 20), _u("<Q", st, 24), bool(st[1] & 2),
                           bytes(raw[:32]))
                    p += 32 * (n + 1)
                    continue
        p += 32


def deleted(vol, alloc=None) -> list[DeletedFile]:
    out = []
    dirs = [(path, fc, sz, cg, False) for path, is_dir, fc, sz, cg in vol.walk() if is_dir]
    seen = {fc for _p, fc, *_ in dirs}
    while dirs:
        path, fc, sz, cg, was_deleted = dirs.pop()
        if not 2 <= fc < vol.nclusters + 2 and not (vol.root_region and fc == 0 and not path):
            continue
        data = _dir_data(vol, fc, sz, cg or was_deleted, 64 if was_deleted else 1 << 16)
        if vol.kind != "exfat":
            ents = ((n, bool(a & 0x10), c, s, False, v, T.fat32(e)) for n, a, c, s, v, e in _fat32_deleted(data, vol.first_cluster))
        else:
            ents = ((n, d, c, s, g, True, T.exfat(e)) for n, d, c, s, g, e in _exfat_deleted(data))
        for name, is_dir, first, size, contig, verified, stamps in ents:
            p = f"{path}/{name}"
            if is_dir:
                if first not in seen and 2 <= first < vol.nclusters + 2:
                    seen.add(first)
                    dirs.append((p, first, size if vol.kind == "exfat" else 0, True, True))
                continue
            notes, assumed = [], False
            if vol.kind != "exfat" and not verified:
                notes.append("first character of the name lost (0xE5)")
            n = -(-size // vol.cluster)
            if not first or not size:
                out.append(DeletedFile(p, size, [], None, "dirent", f"cluster:{first}",
                                       notes, name_only=bool(size), times=stamps))
                continue
            if contig:
                cl = list(range(first, min(first + n, vol.nclusters + 2)))
            else:
                ch = vol.chain(first, n) if vol.kind == "exfat" else []
                if len(ch) == n and n > 1:
                    cl = ch
                    notes.append("FAT chain still present")
                else:
                    cl = list(range(first, min(first + n, vol.nclusters + 2)))
                    if n > 1:
                        assumed = True
                        notes.append("clusters assumed contiguous (FAT chain freed)")
            out.append(DeletedFile(p, size, vol.extents_of(cl, size), None, "dirent", f"cluster:{first}", notes,
                                   assumed=assumed, times=stamps))
    return out
