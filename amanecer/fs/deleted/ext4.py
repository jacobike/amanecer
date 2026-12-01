"""Deleted files on ext2/3/4.

Layout from the kernel's ext4 documentation (Documentation/filesystems/ext4/) and the JBD2 format
(include/linux/jbd2.h; "Journal (jbd2)" in the same documentation).

Evidence used:
  * Inode table slots that the inode bitmap marks free but that still hold a regular-file inode with
    a deletion time and a usable block map. ext2/3 keep the block pointers; debugfs and crashes leave
    ext4 extents in place; a kernel unlink on ext4 truncates first, zeroing the size and the extent
    header's entry count, so for those the journal is the evidence:
  * jbd2 journal copies: every descriptor block lists the file-system blocks whose new contents
    follow it. An inode-table block logged before the delete still holds the file's old inode (size,
    extents); extent-tree leaf blocks and directory blocks are logged the same way. The newest copy
    whose inode has a non-empty block map is used.
  * Directory entries: a deleted entry is merged into the previous entry's rec_len, so its inode
    number, name length and name usually survive in that slack; journal copies of directory blocks
    hold them intact. These give names and parent directories (".." entries give the tree). Every
    block of a live directory is read; a block other than the first must hold a whole, consistent
    record chain. A deleted directory whose inode still has a block map (ext2/3) is read the same
    way, so names inside it are found too.
    The ext2 driver clears the inode number of every entry it removes, and ext3/4 clear it for the
    first entry of a block. Such a name cannot be paired with an inode: it is reported on its own
    (`lost`, ident inode:0), as are names whose inode is free but holds no block map any more
    (ext3/4 clear it on unlink); `$Orphan/inode-N` is used only when no name names the inode.
  * Block bitmaps now: blocks of a deleted file that are marked in use again were reallocated.
  * Orphaned indirect blocks (ext2/3 only): the ext4 driver, which also mounts ext2/3, zeroes the
    inode's size and block pointers on unlink but leaves the contents of the freed indirect blocks.
    A free block that reads as a plausible pointer list (ascending, inside the volume, pointing at
    mostly free blocks) gives the file's blocks from logical block 12 on (or 12 + per for a double
    indirect block). The 12 direct blocks are assumed to be the 12 free blocks just before the first
    pointer (skipping the indirect block itself) only when all of them are free; otherwise they are
    left unlocated. Name, size and the direct blocks are not recorded anywhere: such files go under
    $Orphan/, their size is the mapped blocks with trailing zero bytes trimmed, and they are marked
    assumed (never plain `intact`).
"""
from __future__ import annotations

import struct

from ..ext4 import BG_BLOCK_UNINIT, BG_INODE_UNINIT, FL_EXTENTS, INCOMPAT_EXTENTS, FL_INLINE, S_IFDIR, S_IFMT, S_IFREG
from . import Allocation, DeletedFile, times as T

JMAGIC = 0xC03B3998
_REG_HI = bytes(1 if 0x80 <= c <= 0x8F else 0 for c in range(256))
_DIR_HI = bytes(1 if 0x40 <= c <= 0x4F else 0 for c in range(256))
DEAD_DIR_BLOCKS = 256                                  # blocks read of one deleted directory


def allocation(vol) -> Allocation:
    nb = vol.blocks
    bm = bytearray((nb + 7) // 8)
    fdb = vol.first_data_block
    for g in range(vol.groups):
        d = vol.desc(g)
        if len(d) < 32:
            break
        flags = struct.unpack_from("<H", d, 18)[0]
        start = g * vol.bpg + fdb
        bb = vol._lohi(d, 0, 32)
        if flags & BG_BLOCK_UNINIT or not 0 < bb < nb:
            continue
        raw = vol.read(vol.base + bb * vol.bs, vol.bpg // 8)
        cnt = min(vol.bpg, len(raw) * 8, nb - start)
        if start % 8 == 0 and cnt % 8 == 0:              # aligned: copy the bitmap bytes
            bm[start >> 3:(start + cnt) >> 3] = raw[:cnt >> 3]
            continue
        for i in range(cnt):
            if raw[i >> 3] >> (i & 7) & 1:
                c = start + i
                bm[c >> 3] |= 1 << (c & 7)
    for c in range(fdb):
        bm[c >> 3] |= 1 << (c & 7)
    return Allocation(vol.base, vol.bs, bm, nb)


class Journal:
    """jbd2 journal: {file-system block: [(transaction sequence, block bytes)]} of logged copies."""

    def __init__(self, vol):
        self.copies = {}
        j = struct.unpack_from("<I", vol.sb, 224)[0] if vol.compat & 0x4 else 0
        x = vol.inode(j) if j else None
        if x is None:
            return
        size = vol.size_of(x)
        ex = [e for e in vol.extents(vol.block_map(j, x), size) if e[2] is not None]
        bs = vol.bs
        blocks = []                                     # journal block -> volume byte offset
        for fo, ln, vo in ex:
            for k in range(0, ln, bs):
                blocks.append(vo + k)
        if not blocks:
            return
        jsb = vol.read(blocks[0], 1024)
        if struct.unpack_from(">I", jsb)[0] != JMAGIC or struct.unpack_from(">I", jsb, 4)[0] not in (3, 4):
            return
        jbs, maxlen, first = struct.unpack_from(">III", jsb, 12)
        if jbs != bs:
            return
        incompat = struct.unpack_from(">I", jsb, 0x28)[0] if struct.unpack_from(">I", jsb, 4)[0] == 4 else 0
        b64, csum2, csum3 = incompat & 0x2, incompat & 0x8, incompat & 0x10
        if csum3:
            tagsz = 16
        else:
            tagsz = 12 + (2 if csum2 else 0) - (0 if b64 else 4)
        n = min(len(blocks), maxlen or len(blocks))
        # Scan every block for a descriptor (whatever the head says: old transactions are the point)
        i = max(1, first)
        while i < n:
            hdr = vol.read(blocks[i], bs)
            magic, btype, seq = struct.unpack_from(">III", hdr)
            if magic != JMAGIC or btype != 1:
                i += 1
                continue
            p, k, tags = 12, i + 1, []
            while p + tagsz <= bs - (4 if csum2 or csum3 else 0):
                if csum3:
                    lo, flags, hi = struct.unpack_from(">III", hdr, p)
                else:
                    lo, _c, flags = struct.unpack_from(">IHH", hdr, p)
                    hi = struct.unpack_from(">I", hdr, p + 8)[0] if b64 else 0
                blk = lo | (hi << 32 if b64 else 0)
                p += tagsz
                if not flags & 2:
                    p += 16
                tags.append((blk, flags))
                if flags & 8:
                    break
            for blk, flags in tags:
                pos = k if k < n else first + (k - n)
                if pos < n and blk < vol.blocks:
                    data = bytearray(vol.read(blocks[pos], bs))
                    if flags & 1:
                        data[0:4] = struct.pack(">I", JMAGIC)
                    self.copies.setdefault(blk, []).append((seq, bytes(data)))
                k += 1
            i = k

    def latest(self, blk):
        c = self.copies.get(blk)
        return max(c, key=lambda t: t[0])[1] if c else None


def _extent_leaves(vol, n, x, journal):
    """Block map from the inode's extent tree; an index block that does not hold a valid node
    on disk any more is taken from the newest journal copy that does."""
    out = []

    def node(b, depth_lim):
        if len(b) < 12:
            return
        magic, ent, mx, depth = struct.unpack_from("<HHHH", b)
        if magic != 0xF30A or ent > mx or 12 + 12 * ent > len(b) or depth > depth_lim:
            return
        for k in range(ent):
            p = 12 + 12 * k
            if depth == 0:
                lblk, ln, hi, lo = struct.unpack_from("<IHHI", b, p)
                un = ln > 32768
                ln = ln - 32768 if un else ln
                pb = (hi << 32) | lo
                out.append((lblk, ln, None if un or not 0 < pb < vol.blocks else pb))
            else:
                _l, lo, hi = struct.unpack_from("<IIH", b, p)
                pb = (hi << 32) | lo
                if not 0 < pb < vol.blocks:
                    continue
                child = vol.read(vol.base + pb * vol.bs, vol.bs)
                ok = struct.unpack_from("<HHHH", child)
                if ok[0] != 0xF30A or ok[1] == 0 or ok[3] != depth - 1:
                    jc = None
                    for _s, c in sorted(journal.copies.get(pb, ()), reverse=True):
                        h = struct.unpack_from("<HHHH", c)
                        if h[0] == 0xF30A and h[1] and h[3] == depth - 1:
                            jc = c
                            break
                    if jc is None:
                        continue
                    child = jc
                node(child, depth - 1)
    node(x[40:100], 5)
    return out


def _usable(vol, x) -> bool:
    if len(x) < 128 or struct.unpack_from("<H", x, 0)[0] & S_IFMT != S_IFREG:
        return False
    flags = struct.unpack_from("<I", x, 32)[0]
    if flags & FL_INLINE:
        return vol.size_of(x) > 0
    if flags & FL_EXTENTS:
        m, ent, mx, dep = struct.unpack_from("<HHHH", x, 40)
        return m == 0xF30A and 0 < ent <= mx <= 4 and dep <= 5
    return any(struct.unpack_from("<15I", x, 40))


def _dir_usable(x) -> bool:
    """A free directory inode that still has a size and a block map."""
    if len(x) < 128 or struct.unpack_from("<H", x, 0)[0] & S_IFMT != S_IFDIR:
        return False
    if not struct.unpack_from("<I", x, 4)[0] | struct.unpack_from("<I", x, 108)[0] << 32:
        return False
    flags = struct.unpack_from("<I", x, 32)[0]
    if flags & FL_INLINE:
        return False
    if flags & FL_EXTENTS:
        m, ent, mx, dep = struct.unpack_from("<HHHH", x, 40)
        return m == 0xF30A and 0 < ent <= mx <= 4 and dep <= 5
    return any(struct.unpack_from("<15I", x, 40))


def _bmap(vol, n, x, journal):
    if struct.unpack_from("<I", x, 32)[0] & FL_EXTENTS:
        return _extent_leaves(vol, n, x, journal)
    return vol._indirect(x, None)


class _InodeUse:
    """Is inode n allocated? Per group, from its inode bitmap when readable (and its checksum holds
    under metadata_csum); otherwise every slot below the group's high-water mark counts as used.
    Read lazily, one group at a time (a damaged descriptor table can claim millions of inodes)."""

    def __init__(self, vol):
        self.vol, self.cache = vol, {}

    def __call__(self, n):
        v = self.vol
        g, i = divmod(n - 1, v.ipg)
        if g not in self.cache:
            if len(self.cache) > 4096:
                self.cache.clear()
            d = v.desc(g)
            bm, hw = None, v.ipg
            if len(d) >= 32:
                ib = v._lohi(d, 4, 36)
                if 0 < ib < v.blocks:
                    bm = v.read(v.base + ib * v.bs, v.ipg // 8)
                    if v.csum and not v._bitmap_ok(d, bm, 0x1A, 0x3A, v.ipg // 8):
                        bm = None
                if bm is None and v.ro & 0x410:
                    unused = struct.unpack_from("<H", d, 28)[0]
                    if v.ds >= 64:
                        unused |= struct.unpack_from("<H", d, 50)[0] << 16
                    hw = max(0, v.ipg - unused)
            self.cache[g] = (bm, hw)
        bm, hw = self.cache[g]
        if bm is not None:
            return bool(bm[i >> 3] >> (i & 7) & 1) if (i >> 3) < len(bm) else True
        return i < hw


def _add(names, ino, d, nm):
    lst = names.setdefault(ino, [])
    if (d, nm) not in lst:
        lst.append((d, nm))


def _choose(vol, cands, x, dir_mtime):
    """An inode number can have names in several directories' slack (it was reused). Prefer the name
    whose extension's signature matches the content, then the directory changed last at or after the
    inode's change time (the unlink updates both)."""
    from ...core.signatures import MAGIC
    if len(cands) == 1:
        return cands[0]
    ctime = _time(x, 12, 0x84)
    head = None
    if not struct.unpack_from("<I", x, 32)[0] & FL_INLINE:
        bm = _bmap(vol, 0, x, _NOJ)
        first = next((pb for lb, ln, pb in bm if lb == 0 and pb), None)
        if first:
            head = vol.read(vol.base + first * vol.bs, 64)

    def score(c):
        d, nm = c
        ext = nm.rsplit(".", 1)[-1].lower() if "." in nm else ""
        sig = 1 if head is not None and ext in MAGIC and any(head.startswith(m) for m in MAGIC[ext]) else 0
        mt = dir_mtime.get(d, 0)
        return (sig, mt >= ctime, -abs(mt - ctime))
    return max(cands, key=score)


def _time(x, off, extra):
    """Seconds (with the nanoseconds of the inode's extra fields when it has them)."""
    t = struct.unpack_from("<I", x, off)[0]
    if len(x) >= extra + 4 and len(x) > 128 and struct.unpack_from("<H", x, 128)[0] >= extra + 4 - 128:
        t += (struct.unpack_from("<I", x, extra)[0] >> 2) / 1e9
    return t


class _NoJournal:
    copies = {}


_NOJ = _NoJournal()


def _name(vol, b, q, nl, ft):
    """The name of a removed entry at q, or None: printable bytes, valid UTF-8, a file type
    (or a zero high byte of the name length without the filetype feature)."""
    t = b[q + 7]
    if ft and not 1 <= t <= 7 or not ft and t:
        return None
    nm = bytes(b[q + 8:q + 8 + nl])
    if not all(c >= 32 and c != 47 for c in nm):
        return None
    try:
        return nm.decode("utf-8")
    except UnicodeDecodeError:
        return None


def _chain_ok(vol, b) -> bool:
    """Every record of the block is well formed and the records tile it exactly."""
    p = 0
    while p + 8 <= len(b):
        ino, rl, nl = struct.unpack_from("<IHB", b, p)
        if rl < 8 or rl % 4 or p + rl > len(b) or 8 + nl > rl or ino > vol.inodes_count:
            return False
        p += rl
    return p == len(b)


def _add_zero(zero, d, nm, directory=False):
    """A cleared entry names a file unless its file type says directory."""
    if directory:
        return
    if (d, nm) not in zero:
        zero.append((d, nm))


def _dir_names(vol, b, names, parents, owner=None, zero=None):
    """Entries of one directory block, live and in rec_len slack: names[ino] = (dir ino, name);
    removed entries whose inode number is cleared go to zero as (dir ino, name). A block that does
    not start with "." belongs to `owner` when its record chain is whole."""
    bs, ft = len(b), vol.incompat & 0x2
    p = 0
    me = None
    if bs >= 24:
        ino, rl, nl = struct.unpack_from("<IHB", b, 0)
        if nl == 1 and b[8:9] == b"." and 12 <= rl <= bs - 12:
            me = ino
            ino2, rl2, nl2 = struct.unpack_from("<IHB", b, rl)
            if nl2 == 2 and b[rl + 8:rl + 10] == b"..":
                parents[me] = ino2
    if me is not None and owner is not None and me != owner:
        return
    if me is None:
        if owner is None or not _chain_ok(vol, b):
            return
        me = owner
    while p + 8 <= bs:
        ino, rl, nl = struct.unpack_from("<IHB", b, p)
        if rl < 8 or p + rl > bs:
            return
        named = None
        if ino and nl and 8 + nl <= rl:
            nm = b[p + 8:p + 8 + nl]
            if nm not in (b".", b".."):
                _add(names, ino, me, nm.decode("utf-8", "replace"))
        elif not ino and nl and 8 + nl <= rl and zero is not None:
            named = _name(vol, b, p, nl, ft)
            if named is not None:
                _add_zero(zero, me, named, ft and b[p + 7] == 2)
        real = (8 + nl + 3) & ~3 if ino or named is not None else 0
        q = p + max(real, 12 if p == 0 else real)
        while q + 8 <= p + rl:                 # slack: deleted entries
            dino, drl, dnl = struct.unpack_from("<IHB", b, q)
            if 0 < dino <= vol.inodes_count and dnl and q + 8 + dnl <= p + rl and drl >= 8 + dnl and \
                    (not ft or b[q + 7] <= 7):
                nm = b[q + 8:q + 8 + dnl]
                if all(c >= 32 and c != 47 for c in nm):
                    _add(names, dino, me, nm.decode("utf-8", "replace"))
                    q += (8 + dnl + 3) & ~3
                    continue
            if not dino and dnl and zero is not None and drl >= 8 + dnl and not drl % 4 and q + drl <= p + rl:
                nm = _name(vol, b, q, dnl, ft)
                if nm is not None:
                    _add_zero(zero, me, nm, ft and b[q + 7] == 2)
                    q += (8 + dnl + 3) & ~3
                    continue
            q += 4
        p += rl


def inode_times(vol, n: int) -> list:
    """Timestamps of inode n as its slot holds them now."""
    x = vol.inode(n)
    return T.ext(x) if x is not None and len(x) >= 128 else []


def deleted(vol, alloc=None) -> list[DeletedFile]:
    live = {}
    live_dirs = []
    for n, x, path in vol.walk():
        live[n] = path
        if struct.unpack_from("<H", x, 0)[0] & S_IFMT == S_IFDIR:
            live_dirs.append((n, x))
    used = _InodeUse(vol)
    journal = Journal(vol)
    names, parents, zero = {}, {}, []
    for n, x in live_dirs:
        if struct.unpack_from("<I", x, 32)[0] & FL_INLINE:
            continue
        for fo, ln, vo in vol.extents(vol.block_map(n, x), vol.size_of(x)):
            if vo is None:
                continue
            for k in range(0, ln, vol.bs):
                _dir_names(vol, vol.read(vo + k, vol.bs), names, parents, n, zero)
    for blk, cs in journal.copies.items():
        for _s, c in cs:
            _dir_names(vol, c, names, parents, None, zero)

    dir_mtime = {n: _time(x, 16, 0x88) for n, x in live_dirs}

    def path_of(n, x=None, depth=0):
        if n in live:
            return live[n]
        if n not in names or depth > 64:
            return f"$Orphan/inode-{n}"
        d, nm = _choose(vol, names[n], x, dir_mtime) if x is not None else names[n][-1]
        return f"{path_of(d, None, depth + 1)}/{nm}" if d != 2 else f"/{nm}"

    # inode table: free slots holding a usable regular-file inode, or a directory with a block map
    cands, tables, dead_dirs = {}, set(), []
    for g in range(vol.groups):
        d = vol.desc(g)
        if len(d) < 32 or struct.unpack_from("<H", d, 18)[0] & BG_INODE_UNINIT:
            continue
        t = vol.inode_table(g)
        if not 0 < t < vol.blocks or t in tables:
            continue                                  # a table named twice is a damaged descriptor
        tables.add(t)
        raw = vol.read(vol.base + t * vol.bs, vol.ipg * vol.isz)
        # only slots whose mode says "regular file" (high byte 0x80-0x8F) are looked at
        hb = raw[1::vol.isz].translate(_REG_HI)
        i = hb.find(1)
        while i >= 0:
            n = g * vol.ipg + i + 1
            j, i = i, hb.find(1, i + 1)
            if used(n) or n in live or n < 11:
                continue
            x = raw[j * vol.isz:(j + 1) * vol.isz]
            if _usable(vol, x) and vol.size_of(x):
                cands[n] = (x, "inode", [])
        dh = raw[1::vol.isz].translate(_DIR_HI)
        i = dh.find(1)
        while i >= 0:
            n = g * vol.ipg + i + 1
            j, i = i, dh.find(1, i + 1)
            if n < 11 or n in live or used(n):
                continue
            x = raw[j * vol.isz:(j + 1) * vol.isz]
            if _dir_usable(x):
                dead_dirs.append((n, x))
    # journal copies of inode-table blocks
    import bisect
    per = vol.bs // vol.isz
    tlen = -(-vol.ipg // per)                        # inode-table blocks per group
    starts = sorted((vol.inode_table(g), g) for g in range(vol.groups) if 0 < vol.inode_table(g) < vol.blocks) \
        if journal.copies else []
    keys = [t for t, _g in starts]
    for blk, cs in journal.copies.items():
        i = bisect.bisect_right(keys, blk) - 1
        if i < 0 or blk >= keys[i] + tlen:
            continue
        g, k = starts[i][1], blk - keys[i]
        for seq, c in sorted(cs, key=lambda s: s[0]):
            for i in range(per):
                n = g * vol.ipg + k * per + i + 1
                if used(n) or n in live or n < 11 or n in cands and cands[n][1] == "inode":
                    continue
                x = c[i * vol.isz:(i + 1) * vol.isz]
                if len(x) >= 128 and struct.unpack_from("<H", x, 0)[0] & S_IFMT == S_IFDIR:
                    dir_mtime[n] = max(dir_mtime.get(n, 0), _time(x, 16, 0x88))
                if _usable(vol, x) and vol.size_of(x):
                    cands[n] = (x, "journal", [f"inode from journal transaction {seq}"])
    for n, x in dead_dirs:
        blocks = [vo + k for _fo, ln, vo in vol.extents(vol.block_map(n, x), vol.size_of(x)) if vo is not None
                  for k in range(0, ln, vol.bs)]
        for vo in blocks[:DEAD_DIR_BLOCKS]:
            _dir_names(vol, vol.read(vo, vol.bs), names, parents, n, zero)
    out = []
    claimed = set()
    for n, (x, src, notes) in sorted(cands.items()):
        if not struct.unpack_from("<I", x, 32)[0] & (FL_EXTENTS | FL_INLINE):
            claimed.update(q for q in struct.unpack_from("<3I", x, 88) if q)
        size = vol.size_of(x)
        flags = struct.unpack_from("<I", x, 32)[0]
        p = path_of(n, x)
        stamps = T.ext(x) if src == "inode" else inode_times(vol, n)
        torn = vol.csum and src == "inode" and not vol.inode_csum_ok(n, x)
        if flags & FL_INLINE:
            if size <= 60:
                out.append(DeletedFile(p, size, [], x[40:40 + size], src, f"inode:{n}", notes, times=stamps,
                                       resident_state="torn" if torn else "" if vol.csum and src == "inode"
                                       else "unchecked"))
            continue
        if torn:
            notes = notes + ["inode checksum does not match"]
        bm = _bmap(vol, n, x, journal)
        out.append(DeletedFile(p, size, vol.extents(bm, size), None, src, f"inode:{n}", notes, times=stamps))
    # names whose inode is free but holds no block map, then names with a cleared inode number
    paths = {f.path for f in out}
    for n in sorted(names):
        if n in cands or n in live or n < 11 or used(n):
            continue
        x = vol.inode(n)
        if x is None or len(x) < 128 or struct.unpack_from("<H", x, 0)[0] & S_IFMT == S_IFDIR:
            continue
        for d, nm in names[n]:
            p = f"{path_of(d, None, 1)}/{nm}" if d != 2 else f"/{nm}"
            if p in paths:
                continue
            paths.add(p)
            out.append(DeletedFile(p, vol.size_of(x), [], None, "dirent", f"inode:{n}",
                                   ["name from a deleted directory entry; the inode holds no block map"],
                                   name_only=True, times=T.ext(x)))
    for d, nm in zero:
        p = f"{path_of(d, None, 1)}/{nm}" if d != 2 else f"/{nm}"
        if p in paths:
            continue
        paths.add(p)
        out.append(DeletedFile(p, None, [], None, "dirent", "inode:0",
                               ["name from a deleted directory entry whose inode number is cleared: "
                                "size, placement and times not recorded"], name_only=True))
    if alloc is not None and not vol.incompat & INCOMPAT_EXTENTS:   # ext2/3
        out += _orphan_indirect(vol, alloc, claimed)
    return out


_MAX_CARVE = 1 << 20                                   # free blocks examined at most


def _pointer_list(vol, alloc, b, raw):
    """Nonzero pointer prefix of block b if it reads as a plausible indirect block, else None."""
    per = vol.bs // 4
    arr = struct.unpack_from(f"<{per}I", raw)
    k = 0
    while k < per and arr[k]:
        k += 1
    if k < 2 or any(arr[k:]):
        return None
    ptrs = arr[:k]
    lo = max(1, vol.first_data_block)
    if any(not lo <= q < vol.blocks or q == b for q in ptrs) or len(set(ptrs)) != k:
        return None
    if sum(1 for i in range(k - 1) if ptrs[i + 1] > ptrs[i]) < (k - 1) * 3 // 4:
        return None                                    # ascending-ish
    if sum(1 for q in ptrs if not alloc.used(q)) * 2 < k:
        return None                                    # mostly free
    return ptrs


def _orphan_indirect(vol, alloc, claimed) -> list[DeletedFile]:
    bs, per = vol.bs, vol.bs // 4
    lists = {}
    seen = 0
    for off, ln in alloc.free_ranges():
        b0 = (off - vol.base) // bs
        for b in range(b0, b0 + ln // bs):
            if seen >= _MAX_CARVE:
                break
            seen += 1
            if b < max(1, vol.first_data_block) or b in claimed:
                continue
            ptrs = _pointer_list(vol, alloc, b, vol.read(vol.base + b * bs, bs))
            if ptrs:
                lists[b] = ptrs
    # a double indirect block: every pointer names another pointer list
    double = {b: ptrs for b, ptrs in lists.items() if all(q in lists for q in ptrs)}
    children = {q for ptrs in double.values() for q in ptrs}
    out = []
    for b in sorted(lists):
        if b in children or b in claimed:
            continue
        if b in double:
            bmap = [(12 + per + i * per + j, 1, q) for i, c in enumerate(double[b]) for j, q in enumerate(lists[c])]
            note = "double indirect block"
        else:
            bmap = [(12 + j, 1, q) for j, q in enumerate(lists[b])]
            note = "single indirect block"
        notes = [f"orphaned {note} {b}: name, size and inode not recorded"]
        if b not in double:
            p0 = bmap[0][2]
            run = [q for q in range(p0 - 13, p0) if q != b][-12:] if p0 - 1 == b else list(range(p0 - 12, p0))
            if len(run) == 12 and run[0] >= max(1, vol.first_data_block) and \
                    not any(alloc.used(q) or q in lists for q in run):
                bmap = [(i, 1, q) for i, q in enumerate(run)] + bmap
                notes.append("direct blocks assumed: the 12 free blocks before the first pointer")
            else:
                notes.append("direct blocks (first 12) not located")
        last = max(bmap)
        tail = vol.read(vol.base + last[2] * bs, bs).rstrip(b"\0")
        size = last[0] * bs + len(tail)
        out.append(DeletedFile(f"$Orphan/indirect-{b}", size, vol.extents(bmap, size), None,
                               "indirect-block", f"block:{b}", notes, assumed=True))
    return out
