"""Deleted files on XFS.

Layout from "XFS Algorithms & Data Structures" (xfs-documentation) and libxfs/xfs_format.h.

Evidence used:
  * Inodes in allocated inode chunks (from each AG's inode B+tree) that the directory tree does not
    reach and whose mode is clear (freed) or link count zero, but whose data-fork literal area still
    holds extent records. Freeing an inode clears the mode, size and extent count but on disk the
    extent records usually survive, so they are read without trusting di_nextents: records are taken
    while they are plausible (start block inside an AG, length > 0, logical offsets increasing).
    The size is then unknown: it is the extents' length in whole blocks (placement `assumed`), cut
    to the content's own length when a structure walker for its type finds one (carve/validators).
  * Directory data blocks: removing an entry turns it into a free region whose tag overwrites the
    first 4 bytes (the high half of the inode number); the low 32 bits, the name length and the name
    survive and are matched against the freed inodes. Short-form (in-inode) directories close the gap
    on removal, so names there are lost.
  * The free-space B+tree (by block, AB3B/ABTB) now: blocks not in it are in use, so a freed file's
    blocks that are allocated again count as overwritten.
A chunk whose 64 inodes were all freed is removed from the inode B+tree (unless mounted with ikeep)
and its inodes are not searched.
Timestamps are those of the inode on disk now (the freed inode keeps them); a file found in the
log only gives them when its slot still holds an inode core.
"""
from __future__ import annotations

import struct

from ..xfs import S_IFDIR, S_IFMT, S_IFREG, _u
from . import Allocation, DeletedFile, times as T


def _clear(bm, a, b):
    """Clear bits [a, b) of bm, whole bytes at a time in the middle."""
    while a < b and a & 7:
        bm[a >> 3] &= ~(1 << (a & 7)) & 0xFF
        a += 1
    if b - a >= 8:
        bm[a >> 3:b >> 3] = bytes((b >> 3) - (a >> 3))
        a = b & ~7
    while a < b:
        bm[a >> 3] &= ~(1 << (a & 7)) & 0xFF
        a += 1


def allocation(vol) -> Allocation:
    nb = vol.agcount << vol.agblklog
    bm = bytearray(b"\xff" * ((vol.agcount * vol.agblocks + 7) // 8 + 1))
    hdr = 56 if vol.v5 else 16
    unit_index = lambda agno, agbno: agno * vol.agblocks + agbno

    def clear(i):
        bm[i >> 3] &= ~(1 << (i & 7)) & 0xFF
    for agno in range(vol.agcount):
        agf = vol.read(vol.ag_off(agno) + vol.sectsize, vol.sectsize)
        if agf[:4] != b"XAGF" or _u(">I", agf, 8) != agno:
            continue
        stack, seen = [(_u(">I", agf, 16), _u(">I", agf, 28) - 1)], 0
        while stack and seen < 100000:
            agbno, lvl = stack.pop()
            seen += 1
            if not 0 < agbno < vol.agblocks or lvl < 0:
                continue
            b = vol.read(vol.ag_off(agno) + agbno * vol.bs, vol.bs)
            if b[:4] not in (b"AB3B", b"ABTB") or _u(">H", b, 4) != lvl:
                continue
            n = _u(">H", b, 6)
            if lvl == 0:
                for i in range(min(n, (vol.bs - hdr) // 8)):
                    s, c = struct.unpack_from(">II", b, hdr + 8 * i)
                    _clear(bm, unit_index(agno, s), unit_index(agno, min(s + c, vol.agblocks)))
            else:
                mx = (vol.bs - hdr) // 12
                for i in range(min(n, mx)):
                    stack.append((_u(">I", b, hdr + mx * 8 + 4 * i), lvl - 1))
    # Allocation units are AG-major block indexes; the volume offset of unit i is linear because
    # every AG is agblocks long, so origin/unit describe it exactly.
    _ = nb
    return Allocation(vol.base, vol.bs, bm, vol.agcount * vol.agblocks)


def _stale_extents(vol, x):
    f = x[vol.core:vol.isz] if not x[82] else x[vol.core:vol.core + x[82] * 8]
    out, last = [], -1
    for i in range(len(f) // 16):
        l0, l1 = struct.unpack_from(">QQ", f, 16 * i)
        if not l0 and not l1:
            break
        off = (l0 & ((1 << 63) - 1)) >> 9
        sb = ((l0 & 0x1FF) << 43) | (l1 >> 21)
        cnt = l1 & 0x1FFFFF
        o = vol.fsb_off(sb)
        if o is None or not cnt or off <= last or cnt > vol.agblocks or l0 >> 63:
            break
        out.append((off, cnt, o))
        last = off + cnt - 1
    return out


def inode_times(vol, ino: int, x: bytes | None = None) -> list:
    """Timestamps of inode ino as its slot holds them now."""
    if x is None:
        o = vol.ino_off(ino)
        x = vol.read(o, vol.isz) if o is not None else b""
    if len(x) < vol.core or x[:2] != b"IN" or vol.v5 and _u(">Q", x, 152) != ino:
        return [T.absent("inode", k, "not recorded: the inode slot holds no inode core")
                for k in ("created", "modified", "changed", "accessed")]
    return T.xfs(x, vol.v5)


def _true_length(vol, ext: str, exts, size: int):
    from ...carve.validators import length_of
    from ..files import ExtentFile
    if not ext:
        return None
    try:
        return length_of(ext, ExtentFile(vol.read, exts, size), size)
    except Exception:                           # a validator meeting hostile bytes: no length
        return None


class Log:
    """Inode copies from the XFS log: inodes[ino] = [(lsn, mode, size, extents)], dirs[ino] =
    [(lsn, short-form directory bytes)]."""

    def __init__(self, vol):
        self.inodes, self.dirs, self.blocks = {}, {}, []
        sb = vol.sb
        start, nblk = _u(">Q", sb, 48), _u(">I", sb, 96)
        o = vol.fsb_off(start) if start else None
        if o is None or not 0 < nblk < 1 << 22:
            return
        size, pos = nblk * vol.bs, 0
        while pos < size:
            d = vol.read(o + pos, min(8 << 20, size - pos))
            if not d:
                break
            i = 0
            while True:
                i = d.find(b"\xfe\xed\xba\xbe", i)
                if i < 0:
                    break
                if (pos + i) % 512 == 0:
                    self._record(vol, o + pos + i)
                i += 4
            pos += len(d)

    def _record(self, vol, at):
        h = vol.read(at, 512)
        ver, ln = _u(">I", h, 8), _u(">I", h, 12)
        lsn = _u(">Q", h, 16)
        if ver not in (1, 2) or not 0 < ln <= 1 << 21:
            return
        hsize = _u(">I", h, 320) if ver == 2 else 32768
        nhdr = max(1, -(-hsize // 32768)) if ver == 2 else 1
        if nhdr > 64:
            return
        cyc = list(struct.unpack_from(">64I", h, 44))
        for k in range(1, nhdr):
            x = vol.read(at + 512 * k, 512)
            cyc += list(struct.unpack_from(">64I", x, 4))
        body = bytearray(vol.read(at + 512 * nhdr, ln))
        for k in range(min(len(body) // 512, len(cyc))):
            body[512 * k:512 * k + 4] = struct.pack(">I", cyc[k])
        self._ops(vol, bytes(body), lsn, _u(">I", h, 40))

    def _ops(self, vol, b, lsn, nops):
        p, pend = 0, {}
        for _ in range(min(nops, 1 << 16)):
            if p + 12 > len(b):
                return
            tid, ln = struct.unpack_from(">II", b, p)
            flags = b[p + 9]
            data = b[p + 12:p + 12 + ln]
            p += 12 + ln
            if flags & 0x0C:                              # a region split across records: skip it
                pend.pop(tid, None)
                continue
            st = pend.get(tid)
            if st is not None:
                st[1].append(data)
                if len(st[1]) == st[0]["n"]:
                    self._item(vol, st[0], st[1], lsn)
                    del pend[tid]
                continue
            if len(data) in (52, 56) and struct.unpack_from("<H", data, 0)[0] == 0x123B:
                n, fields = struct.unpack_from("<HI", data, 2)
                ino = struct.unpack_from("<Q", data, 16 if len(data) == 56 else 12)[0]
                if 2 <= n <= 4:
                    pend[tid] = ({"n": n - 1, "fields": fields, "ino": ino}, [])
            elif len(data) >= 24 and struct.unpack_from("<H", data, 0)[0] == 0x123C:
                # xfs_buf_log_format: type, size, flags, len (512-byte units), blkno, map size, map
                n, _fl, blen = struct.unpack_from("<HHH", data, 2)
                msize = struct.unpack_from("<I", data, 16)[0]
                if 2 <= n <= 64 and 0 < blen <= 128 and 20 + 4 * msize <= len(data):
                    bits = int.from_bytes(data[20:20 + 4 * msize], "little")
                    pend[tid] = ({"n": n - 1, "buf": (blen, bits)}, [])

    def _item(self, vol, f, regs, lsn):
        if "buf" in f:
            # regions are the runs of set bits of the dirty map, 128 bytes per bit
            blen, bits = f["buf"]
            buf = bytearray(blen * 512)
            runs, c, k = [], 0, 0
            while c < blen * 4 and k < len(regs):
                if bits >> c & 1:
                    s = c
                    while c < blen * 4 and bits >> c & 1:
                        c += 1
                    r = regs[k][:(c - s) * 128]
                    buf[s * 128:s * 128 + len(r)] = r
                    k += 1
                else:
                    c += 1
            if buf[:4] in (b"XDB3", b"XDD3", b"XD2B", b"XD2D") and bits & 1:
                self.blocks.append((lsn, bytes(buf[:vol.dirbs] if len(buf) >= vol.dirbs else buf)))
            return
        core = regs[0]
        if len(core) < 100 or core[:2] != b"NI":            # 'IN' as a little-endian host u16
            return
        mode, fmt = struct.unpack_from("<H", core, 2)[0], core[5]
        size = struct.unpack_from("<Q", core, 56)[0]
        ino = f["ino"]
        fork = regs[1] if len(regs) > 1 and f["fields"] & 0x0E else b""
        if mode & S_IFMT == S_IFREG and fmt == 2 and f["fields"] & 0x4 and fork:
            ext = []
            for i in range(len(fork) // 16):
                l0, l1 = struct.unpack_from(">QQ", fork, 16 * i)
                off = (l0 & ((1 << 63) - 1)) >> 9
                sb = ((l0 & 0x1FF) << 43) | (l1 >> 21)
                cnt = l1 & 0x1FFFFF
                o = vol.fsb_off(sb)
                if o is None or not cnt:
                    break
                ext.append((off, cnt, None if l0 >> 63 else o))
            if ext and size:
                self.inodes.setdefault(ino, []).append((lsn, mode, size, ext))
        elif mode & S_IFMT == S_IFDIR and fmt == 1 and f["fields"] & 0x2 and fork:
            self.dirs.setdefault(ino, []).append((lsn, fork))


def deleted(vol, alloc=None) -> list[DeletedFile]:
    live, live_dirs = {}, []
    for ino, x, path in vol.walk():
        live[ino] = path
        if _u(">H", x, 2) & S_IFMT == S_IFDIR:
            live_dirs.append((ino, x))
    names = {}                                 # low 32 bits of inode -> (dir ino, name)
    for ino, x in live_dirs:
        if x[5] == 1:
            continue
        size = _u(">Q", x, 56)
        from ..xfs import DIR_LEAF_OFFSET
        for fo, ln, o in vol.extents(vol.bmap(ino, x), min(size, DIR_LEAF_OFFSET)):
            if o is None:
                continue
            for k in range((-fo) % vol.dirbs, ln, vol.dirbs):
                _free_names(vol, vol.read(o + k, vol.dirbs), ino, names)
    lognames = {}
    log = Log(vol)
    for dino, copies in log.dirs.items():
        for _lsn, sf in sorted(copies, key=lambda t: t[0]):
            for c, name in vol._shortform(sf):
                names.setdefault(c & 0xFFFFFFFF, (dino, name))
                lognames[c] = (dino, name)
    for _lsn, b in sorted(log.blocks, key=lambda t: t[0]):     # logged directory data blocks
        owner = _u(">Q", b, 40) if vol.v5 else None
        if owner is None:
            continue
        for c, name in vol._data_entries(b):
            if name not in (".", ".."):
                lognames[c] = (owner, name)

    def path_of(ino, depth=0):
        if ino in live:
            return live[ino]
        dn = lognames.get(ino) or names.get(ino & 0xFFFFFFFF)
        if not dn or depth > 64:
            return f"$Orphan/inode-{ino}"
        return path_of(dn[0], depth + 1) + "/" + dn[1]
    out, done = [], set(live)
    for ino, copies in sorted(log.inodes.items()):
        if ino in live:
            continue
        lsn, mode, size, ext = max(copies, key=lambda t: t[0])
        done.add(ino)
        out.append(DeletedFile(path_of(ino), size, vol.extents(ext, size), None, "log", f"inode:{ino}",
                               [f"inode and extents from the log (lsn {lsn >> 32}:{lsn & 0xFFFFFFFF})"],
                               times=inode_times(vol, ino)))
    for ino in vol.chunk_inodes(vol.inode_chunks()):
        if ino in done:
            continue
        o = vol.ino_off(ino)
        if o is None:
            continue
        x = vol.read(o, vol.isz)
        if x[:2] != b"IN" or (vol.v5 and _u(">Q", x, 152) != ino):
            continue
        mode = _u(">H", x, 2)
        if mode & S_IFMT not in (0, S_IFREG):
            continue
        if x[5] != 2:
            continue
        ext = _stale_extents(vol, x)
        if not ext:
            continue
        size = _u(">Q", x, 56)
        notes, assumed = [], False
        path = path_of(ino)
        if not size:
            assumed = True
            size = (max(off + cnt for off, cnt, _o in ext)) * vol.bs
            exts = vol.extents(ext, size)
            e = path.rsplit("/", 1)[-1].rsplit(".", 1)[-1].lower() if "." in path.rsplit("/", 1)[-1] else ""
            t = _true_length(vol, e, exts, size)
            if t:
                size = t
                notes.append("size from the content's own structure (inode size cleared)")
            else:
                notes.append("size rounded up to whole blocks (inode size cleared)")
        out.append(DeletedFile(path, size, vol.extents(ext, size), None, "inode", f"inode:{ino}", notes,
                               assumed=assumed, times=inode_times(vol, ino, x)))
    return out


def _free_names(vol, b, dino, names):
    hdr = 64 if vol.v5 else 16
    if b[:4] not in (b"XDB3", b"XDD3", b"XD2B", b"XD2D"):
        return
    end = len(b)
    if b[:4] in (b"XDB3", b"XD2B"):
        end = len(b) - 8 - 8 * _u(">I", b, len(b) - 8)
    p = hdr
    while hdr <= p < end - 8:
        if _u(">H", b, p) == 0xFFFF:
            ln = _u(">H", b, p + 2)
            if ln < 8 or ln % 8:
                return
            q = p
            while q + 10 <= p + ln:                 # a free region can hold several removed entries
                lo, nl = _u(">I", b, q + 4), b[q + 8]
                nm = b[q + 9:q + 9 + nl]
                if not nl or q + 9 + nl > p + ln or not all(32 <= c and c != 47 for c in nm):
                    break
                names.setdefault(lo, (dino, nm.decode("utf-8", "replace")))
                q += (8 + 1 + nl + (1 if vol.ftype else 0) + 2 + 7) // 8 * 8
            p += ln
            continue
        nl = b[p + 8]
        if nl == 0:
            return
        p += (8 + 1 + nl + (1 if vol.ftype else 0) + 2 + 7) // 8 * 8
