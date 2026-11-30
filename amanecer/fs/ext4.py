"""Minimal, defensive ext2/3/4 parsing for guest anchoring and file mapping.

Layout from the Linux kernel's on-disk format documentation ("ext4 Data Structures and
Algorithms", Documentation/filesystems/ext4/ in the kernel tree) and e2fsprogs. Used:
  superblock (and its backups in groups 0, 1 and powers of 3, 5, 7 with sparse_super, or the two
      groups s_backup_bgs names with sparse_super2), group descriptors and their backup copies,
  inode tables (inode n lives at a computable offset; with metadata_csum its CRC-32C covers the
      inode number, so a checked inode proves its own position),
  block and inode bitmaps (CRC-32C in the group descriptor),
  extent tree nodes (magic 0xF30A; checksum tail bound to the owning inode) and indirect blocks,
  directory blocks (first block starts with "." naming the directory's inode; leaf checksum tail).
Without metadata_csum (ext2, ext3, older ext4) only consistency is left: inode sanity in its table slot,
extent header depth/entries, indirect-block pointers, rec_len chains, the journal superblock. Those
anchors are weak (fs/anchors.Anchor.weak).
Every value read from the image is bounds-checked; anything odd is skipped, never guessed.
"""
from __future__ import annotations

import struct

from ..core.crc import crc32c_raw
from .guest import GuestFile

MAGIC = 0xEF53
INCOMPAT_FILETYPE, INCOMPAT_EXTENTS, INCOMPAT_64BIT, INCOMPAT_FLEX_BG = 0x2, 0x40, 0x80, 0x200
INCOMPAT_META_BG, INCOMPAT_CSUM_SEED = 0x10, 0x2000
RO_SPARSE_SUPER, RO_GDT_CSUM, RO_METADATA_CSUM = 0x1, 0x10, 0x400
COMPAT_SPARSE_SUPER2 = 0x200
FL_INDEX, FL_EXTENTS, FL_INLINE = 0x1000, 0x80000, 0x10000000
BG_INODE_UNINIT, BG_BLOCK_UNINIT = 0x1, 0x2
S_IFMT, S_IFDIR, S_IFREG = 0xF000, 0x4000, 0x8000


def probe(buf: bytes) -> bool:
    """buf: at least the first 2048 bytes of a volume."""
    return len(buf) >= 2048 and struct.unpack_from("<H", buf, 1024 + 56)[0] == MAGIC and \
        struct.unpack_from("<I", buf, 1024 + 24)[0] <= 6


def _is_backup_group(g: int) -> bool:
    if g in (0, 1):
        return True
    for p in (3, 5, 7):
        x = p
        while x < g:
            x *= p
        if x == g:
            return True
    return False


class Volume:
    kind = "ext4"

    def __init__(self, read, base: int = 0):
        self.read, self.base = read, base
        sb = read(base + 1024, 1024)
        if len(sb) < 1024 or struct.unpack_from("<H", sb, 56)[0] != MAGIC:
            raise ValueError("no ext superblock")
        self.sb = sb
        u = lambda f, o: struct.unpack_from(f, sb, o)[0]
        log = u("<I", 24)
        if log > 6:
            raise ValueError("implausible block size")
        self.bs = 1024 << log
        self.inodes_count = u("<I", 0)
        self.first_data_block = u("<I", 20)
        self.bpg, self.ipg = u("<I", 32), u("<I", 40)
        self.cpg = u("<I", 36) or self.bpg
        self.rev = u("<I", 76)
        self.isz = u("<H", 88) if self.rev >= 1 else 128
        self.compat, self.incompat, self.ro = u("<I", 92), u("<I", 96), u("<I", 100)
        self.uuid = sb[104:120]
        blocks = u("<I", 4)
        if self.incompat & INCOMPAT_64BIT:
            blocks |= u("<I", 336) << 32
        self.blocks = blocks
        self.ds = u("<H", 254) if self.incompat & INCOMPAT_64BIT else 32
        if self.bpg == 0 or self.ipg == 0 or self.isz < 128 or self.isz > self.bs or self.ds < 32:
            raise ValueError("implausible ext geometry")
        # each group's bitmaps are one block; descriptors are 32 or 64 bytes (up to 1024 allowed)
        if self.ipg > 8 * self.bs or self.bpg > 8 * self.bs or self.ds > 1024 or self.ds & (self.ds - 1):
            raise ValueError("implausible ext geometry")
        self.groups = -(-(blocks - self.first_data_block) // self.bpg)
        if not 0 < self.groups < 1 << 24 or self.groups * self.ds > 64 << 20:
            raise ValueError("implausible group count")
        self.csum = bool(self.ro & RO_METADATA_CSUM)
        self.seed = (u("<I", 624) if self.incompat & INCOMPAT_CSUM_SEED
                     else crc32c_raw(0xFFFFFFFF, self.uuid))
        self.backup_bgs = (u("<I", 588), u("<I", 592))
        self.gdt_block = self.first_data_block + 1
        self.gdt = read(base + self.gdt_block * self.bs, self.groups * self.ds)
        self.cluster = self.bs

    @property
    def volume_size(self) -> int:
        return self.blocks * self.bs

    # -- geometry ---------------------------------------------------------------
    def desc(self, g: int) -> bytes:
        return self.gdt[g * self.ds:(g + 1) * self.ds]

    def _lohi(self, d: bytes, lo: int, hi: int) -> int:
        v = struct.unpack_from("<I", d, lo)[0]
        if self.ds >= 64:
            v |= struct.unpack_from("<I", d, hi)[0] << 32
        return v

    def inode_table(self, g: int) -> int:
        return self._lohi(self.desc(g), 8, 40)

    def backup_groups(self) -> list[int]:
        if self.compat & COMPAT_SPARSE_SUPER2:
            return [g for g in sorted(set(self.backup_bgs)) if 0 < g < self.groups]
        if self.ro & RO_SPARSE_SUPER:
            return [g for g in range(1, self.groups) if _is_backup_group(g)]
        return list(range(1, self.groups))

    def sb_offset(self, g: int) -> int:
        if g == 0:
            return self.base + 1024
        return self.base + (g * self.bpg + self.first_data_block) * self.bs

    def inode_offset(self, n: int) -> int | None:
        if not 0 < n <= self.inodes_count:
            return None
        g, i = divmod(n - 1, self.ipg)
        if g >= self.groups:
            return None
        t = self.inode_table(g)
        if not 0 < t < self.blocks:
            return None
        return self.base + t * self.bs + i * self.isz

    def inode(self, n: int) -> bytes | None:
        o = self.inode_offset(n)
        return None if o is None else self.read(o, self.isz)

    # -- checksums ----------------------------------------------------------------
    def inode_seed(self, n: int, gen: int) -> int:
        return crc32c_raw(crc32c_raw(self.seed, struct.pack("<I", n)), struct.pack("<I", gen))

    def inode_csum_ok(self, n: int, x: bytes) -> bool:
        if len(x) < self.isz:
            return False
        gen = struct.unpack_from("<I", x, 100)[0]
        has_hi = self.isz > 128 and struct.unpack_from("<H", x, 128)[0] >= 4
        b = bytearray(x[:self.isz])
        b[0x7C:0x7E] = b"\0\0"
        if has_hi:
            b[0x82:0x84] = b"\0\0"
        c = crc32c_raw(self.inode_seed(n, gen), bytes(b))
        stored = struct.unpack_from("<H", x, 0x7C)[0]
        if has_hi:
            return stored | (struct.unpack_from("<H", x, 0x82)[0] << 16) == c
        return stored == c & 0xFFFF

    def sb_csum_ok(self, x: bytes) -> bool:
        return struct.unpack_from("<I", x, 1020)[0] == crc32c_raw(0xFFFFFFFF, x[:1020])

    # -- in-use inodes ----------------------------------------------------------
    def _bitmap_ok(self, d: bytes, bm: bytes, lo: int, hi: int, nbytes: int) -> bool:
        c = crc32c_raw(self.seed, bm[:nbytes])
        stored = struct.unpack_from("<H", d, lo)[0]
        if self.ds >= 64:
            return stored | (struct.unpack_from("<H", d, hi)[0] << 16) == c
        return stored == c & 0xFFFF

    def inodes_in_use(self, mapped=None, limit: int | None = None) -> list[int]:
        """Inode numbers that are allocated, from each group's inode bitmap when it is readable and
        its checksum holds; otherwise up to the group's high-water mark (ipg - itable_unused), which
        the kernel maintains with gdt_csum/metadata_csum. Groups never initialised give none."""
        out = []
        for g in range(self.groups):
            if limit is not None and len(out) >= limit:
                break
            d = self.desc(g)
            if len(d) < 32:
                break
            flags = struct.unpack_from("<H", d, 18)[0]
            if flags & BG_INODE_UNINIT:
                continue
            ib = self._lohi(d, 4, 36)
            bm = None
            if 0 < ib < self.blocks and (mapped is None or mapped(self.base + ib * self.bs, self.bs)):
                bm = self.read(self.base + ib * self.bs, self.ipg // 8)
                if self.csum and not self._bitmap_ok(d, bm, 0x1A, 0x3A, self.ipg // 8):
                    bm = None
            if bm is not None:
                for i in range(min(self.ipg, len(bm) * 8)):
                    if bm[i >> 3] >> (i & 7) & 1:
                        out.append(g * self.ipg + i + 1)
            elif self.ro & (RO_GDT_CSUM | RO_METADATA_CSUM):
                unused = struct.unpack_from("<H", d, 28)[0]
                if self.ds >= 64:
                    unused |= struct.unpack_from("<H", d, 50)[0] << 16
                n = max(0, self.ipg - unused)
                if limit is not None:
                    n = min(n, limit - len(out))
                out += range(g * self.ipg + 1, g * self.ipg + 1 + n)
        return out if limit is None else out[:limit]

    # -- block maps ---------------------------------------------------------------
    def block_map(self, n: int, x: bytes, nodes=None):
        """[(logical block, count, physical block or None)] for inode n (raw inode x).
        nodes, if a list, collects (byte offset, check) for each tree block (extent node or
        indirect block) the map passes through, readable or not."""
        flags = struct.unpack_from("<I", x, 32)[0]
        gen = struct.unpack_from("<I", x, 100)[0]
        if flags & FL_EXTENTS:
            out = []
            self._extent_node(n, gen, x[40:100], None, out, nodes, 0)
            return out
        return self._indirect(x, nodes)

    def _ext_check(self, n: int, gen: int, depth: int):
        bs, csum = self.bs, self.csum
        seed = self.inode_seed(n, gen) if csum else 0

        def check(b):
            if len(b) < 12 or struct.unpack_from("<HHHH", b) [0] != 0xF30A:
                return False
            _m, ent, mx, dep = struct.unpack_from("<HHHH", b)
            if dep != depth or ent > mx or 12 + 12 * mx + 4 > bs:
                return False
            if csum:
                t = 12 + 12 * mx
                return struct.unpack_from("<I", b, t)[0] == crc32c_raw(seed, b[:t])
            return True
        return check

    def _extent_node(self, n, gen, b, expect_depth, out, nodes, level):
        if level > 6 or len(b) < 12:
            return
        magic, ent, mx, depth = struct.unpack_from("<HHHH", b)
        if magic != 0xF30A or ent > mx or 12 + 12 * ent > len(b) or (expect_depth is not None and depth != expect_depth):
            return
        for k in range(ent):
            p = 12 + 12 * k
            if depth == 0:
                lblk, ln, hi, lo = struct.unpack_from("<IHHI", b, p)
                uninit = ln > 32768
                ln = ln - 32768 if uninit else ln
                pb = (hi << 32) | lo
                out.append((lblk, ln, None if uninit or not 0 < pb < self.blocks else pb))
            else:
                lblk, lo, hi = struct.unpack_from("<IIH", b, p)
                pb = (hi << 32) | lo
                if not 0 < pb < self.blocks:
                    continue
                off = self.base + pb * self.bs
                chk = self._ext_check(n, gen, depth - 1)
                if nodes is not None:
                    nodes.append((off, chk))
                child = self.read(off, self.bs)
                if chk(child):
                    self._extent_node(n, gen, child, depth - 1, out, nodes, level + 1)

    def _indirect(self, x, nodes):
        out, per = [], self.bs // 4
        logical_end = -(-self.size_of(x) // self.bs)
        ptrs = struct.unpack_from("<15I", x, 40)
        for i in range(min(12, logical_end)):
            if ptrs[i]:
                out.append((i, 1, ptrs[i] if ptrs[i] < self.blocks else None))

        visited = set()

        def walk(pb, level, lstart):
            if lstart >= logical_end or not 0 < pb < self.blocks or pb in visited or len(visited) >= 1 << 20:
                return
            visited.add(pb)
            off = self.base + pb * self.bs
            if nodes is not None:
                nodes.append((off, None))
            span = per ** level
            count = min(per, -(-(logical_end - lstart) // span))
            data = self.read(off, self.bs)
            if len(data) < count * 4:
                return
            arr = struct.unpack_from(f"<{count}I", data)
            for k, q in enumerate(arr):
                if not 0 < q < self.blocks:
                    continue
                if level == 0:
                    out.append((lstart + k, 1, q))
                else:
                    walk(q, level - 1, lstart + k * span)
        walk(ptrs[12], 0, 12)
        walk(ptrs[13], 1, 12 + per)
        walk(ptrs[14], 2, 12 + per + per * per)
        return out

    def extents(self, bmap, size: int):
        """Byte extents [(file offset, length, volume-relative byte offset or None)] covering
        [0, size), holes included as None (they read as zeros)."""
        bs, out, pos = self.bs, [], 0
        merged = []
        for lb, ln, pb in sorted(bmap, key=lambda t: (t[0], t[1])):
            if merged and pb is not None and merged[-1][2] is not None and \
                    merged[-1][0] + merged[-1][1] == lb and merged[-1][2] + merged[-1][1] == pb:
                merged[-1][1] += ln
            else:
                merged.append([lb, ln, pb])
        for lb, ln, pb in merged:
            fo = lb * bs
            if fo >= size:
                break
            if fo > pos:
                out.append((pos, fo - pos, None))
            ln_b = min(ln * bs, size - fo)
            out.append((fo, ln_b, None if pb is None else self.base + pb * bs))
            pos = fo + ln_b
        if pos < size:
            out.append((pos, size - pos, None))
        return out

    # -- directories ------------------------------------------------------------
    def size_of(self, x: bytes) -> int:
        return struct.unpack_from("<I", x, 4)[0] | (struct.unpack_from("<I", x, 108)[0] << 32)

    def dir_entries(self, b: bytes):
        p, ft = 0, self.incompat & INCOMPAT_FILETYPE
        while p + 8 <= len(b):
            ino, rl, nl = struct.unpack_from("<IHB", b, p)
            if not ft:
                nl = struct.unpack_from("<H", b, p + 6)[0]
            if rl < 8 or p + rl > len(b) or 8 + nl > rl:
                return
            if ino and nl:
                yield ino, b[p + 8:p + 8 + nl].decode("utf-8", "replace"), b[p + 7] if ft else 0
            p += rl

    def walk(self, max_files: int = 2_000_000):
        """Yield (inode number, raw inode, path) for every directory and file reachable from the
        root, reading through whatever is mapped."""
        seen, stack = {2}, [(2, "")]
        self.named = {2: 2}                     # inode -> file type its directory entry gives (2 = dir)
        self.links = {}                         # inode -> further names of a hard-linked file
        while stack and len(seen) < max_files:
            n, path = stack.pop()
            x = self.inode(n)
            if x is None:
                continue
            yield n, x, path
            mode = struct.unpack_from("<H", x, 0)[0]
            if mode & S_IFMT != S_IFDIR:
                continue
            flags = struct.unpack_from("<I", x, 32)[0]
            if flags & FL_INLINE:
                continue
            for fo, ln, vo in self.extents(self.block_map(n, x), self.size_of(x)):
                if vo is None:
                    continue
                for k in range(0, ln, self.bs):
                    for ino, name, _t in self.dir_entries(self.read(vo + k, self.bs)):
                        if name in (".", "..") or ino > self.inodes_count:
                            continue
                        if ino in seen:
                            if _t != 2 and ino != 2:            # a hard link: one more name, same file
                                self.links.setdefault(ino, []).append(f"{path}/{name}")
                            continue
                        seen.add(ino)
                        self.named[ino] = _t
                        stack.append((ino, f"{path}/{name}"))

    def files(self) -> list[GuestFile]:
        out, by_ino = [], {}
        for n, x, path in self.walk():
            mode = struct.unpack_from("<H", x, 0)[0]
            if mode & S_IFMT != S_IFREG or not path:
                continue
            if self.csum and not self.inode_csum_ok(n, x):
                continue                                # unreadable or wrong inode: skip, don't guess
            size = self.size_of(x)
            flags = struct.unpack_from("<I", x, 32)[0]
            if flags & FL_INLINE:
                if size <= 60:
                    by_ino[n] = GuestFile(path, size, [], x[40:40 + size])
                    out.append(by_ino[n])
                continue
            by_ino[n] = GuestFile(path, size, self.extents(self.block_map(n, x), size))
            out.append(by_ino[n])
        # every further name of a hard-linked file, as a file of its own (as ls and TSK list them);
        # names are found during the walk, possibly after the inode itself
        for n, paths in self.links.items():
            gf = by_ino.get(n)
            if gf is not None:
                out += [GuestFile(p, gf.size, gf.extents, gf.resident) for p in paths]
        return out

    def _dir_check(self, seed: int, indexed: bool):
        """A directory leaf block: its checksum tail (bound to the directory's inode) holds. In an
        htree directory some blocks are interior index nodes with no such tail; those give no
        evidence either way (None) rather than a contradiction."""
        bs = self.bs

        def check(b):
            if len(b) < bs:
                return False
            if b[bs - 12:bs - 4] == b"\0\0\0\0\x0c\0\0\xde":
                return struct.unpack_from("<I", b, bs - 4)[0] == crc32c_raw(seed, b[:bs - 12])
            if indexed and struct.unpack_from("<IH", b) == (0, bs):
                return None
            return False
        return check

    # -- checks that no checksum backs (ext2/3, ext4 without metadata_csum) -------
    FT_MODE = {1: 0x8000, 2: 0x4000, 3: 0x2000, 4: 0x6000, 5: 0x1000, 6: 0xC000, 7: 0xA000}

    def inode_sane(self, x: bytes, ftype: int = 0) -> bool:
        """An in-use inode whose fields agree with each other (and with its directory entry's type)."""
        if len(x) < 128:
            return False
        mode, links = struct.unpack_from("<H", x, 0)[0], struct.unpack_from("<H", x, 26)[0]
        if mode & S_IFMT not in self.FT_MODE.values() or not links or struct.unpack_from("<I", x, 20)[0]:
            return False
        if ftype in self.FT_MODE and mode & S_IFMT != self.FT_MODE[ftype]:
            return False
        flags = struct.unpack_from("<I", x, 32)[0]
        if flags & FL_INLINE:
            return True
        if flags & FL_EXTENTS:
            m, ent, mx, dep = struct.unpack_from("<HHHH", x, 40)
            return m == 0xF30A and ent <= mx == 4 and dep <= 5
        if mode & S_IFMT == 0xA000 and self.size_of(x) < 60:
            return True                                   # fast symlink: target stored in i_block
        return all(p < self.blocks for p in struct.unpack_from("<15I", x, 40))

    def _indirect_check(self):
        blocks, per = self.blocks, self.bs // 4
        unpack = struct.Struct(f"<{per}I").unpack_from

        def check(b):
            if len(b) < 4 * per:
                return False
            arr = unpack(b)
            if not 0 < arr[0] < blocks:
                return False
            try:
                end = arr.index(0)
            except ValueError:
                return max(arr) < blocks
            return not any(arr[end:]) and max(arr[:end]) < blocks
        return check

    def _dirent_chain_ok(self, b: bytes):
        p, bs, ft = 0, self.bs, self.incompat & INCOMPAT_FILETYPE
        if len(b) < bs:
            return False
        while p < bs:
            if p + 8 > bs:
                return False
            ino, rl, nl, t = struct.unpack_from("<IHBB", b, p)
            if rl < 8 or rl % 4 or p + rl > bs or 8 + nl > rl or ino > self.inodes_count or (ft and t > 7):
                return False
            p += rl
        return True

    def _weak_anchors(self, vread, max_records, vmapped):
        """Without metadata_csum, inode table slots can only be checked for consistency: the inode is in use,
        its fields agree with each other and its mode with the type its directory entry records. Any
        in-use inode of the same type passes, so these are weak."""
        from .anchors import Anchor
        A = []
        list(self.walk(max_records))                  # fills self.named
        want = dict(self.named)
        first_ino = struct.unpack_from("<I", self.sb, 84)[0] if self.rev >= 1 else 11
        for n in self.inodes_in_use(vmapped, max_records):
            if n >= first_ino:                        # reserved inodes (bad blocks, resize, ...) vary
                want.setdefault(n, 0)
        j = struct.unpack_from("<I", self.sb, 224)[0] if self.compat & 0x4 else 0
        for n, ft in sorted(want.items())[:max_records]:
            o = self.inode_offset(n)
            if o is not None:
                A.append(Anchor(o, self.isz, lambda x, ft=ft: self.inode_sane(x, ft), 0.25, "ext4-inode-weak",
                                weak=True))
        # the journal superblock (ext3/ext4 has_journal): magic, superblock type, block size
        if j:
            x = self.inode(j)
            if x is not None and self.inode_sane(x):
                ex = self.extents(self.block_map(j, x), self.bs)
                if ex and ex[0][2] is not None:
                    bs = self.bs
                    A.append(Anchor(ex[0][2], 16, lambda b: b[:4] == b"\xc0\x3b\x39\x98"
                                    and struct.unpack_from(">I", b, 4)[0] in (3, 4)
                                    and struct.unpack_from(">I", b, 12)[0] == bs, 1.5, "ext-journal"))
        return A

    # -- anchors ------------------------------------------------------------------
    def anchors(self, vread, max_records: int = 200000, vmapped=None):
        from .anchors import Anchor, file_content_anchors
        A = []
        uuid, bs = self.uuid, self.bs
        SBIDX = (b"\x53\xef", 56, 90, "<H", 512)

        def sb_check(g):
            return lambda x: len(x) >= 120 and struct.unpack_from("<H", x, 56)[0] == MAGIC and \
                x[104:120] == uuid and struct.unpack_from("<H", x, 90)[0] == g
        for g in [0] + self.backup_groups():
            A.append(Anchor(self.sb_offset(g), 1024, sb_check(g), 5, "ext4-sb", key=g, index=SBIDX))
            if g:
                # the backup descriptor table: block locations are fixed at mkfs time
                per = min(self.groups, bs // self.ds)
                want = [self.desc(k)[:12] for k in range(per)]
                gdt_off = self.base + (g * self.bpg + self.first_data_block + 1) * bs
                A.append(Anchor(gdt_off, per * self.ds,
                                lambda x, w=want, ds=self.ds: all(x[k * ds:k * ds + 12] == w[k] for k in range(len(w))),
                                2, "ext4-gdt"))
        if self.csum:
            for g in range(self.groups):
                d = self.desc(g)
                flags = struct.unpack_from("<H", d, 18)[0]
                bb, ib = self._lohi(d, 0, 32), self._lohi(d, 4, 36)
                if not flags & BG_BLOCK_UNINIT and 0 < bb < self.blocks:
                    A.append(Anchor(self.base + bb * bs, self.cpg // 8,
                                    lambda x, d=d: self._bitmap_ok(d, x, 0x18, 0x38, self.cpg // 8), 1.5, "ext4-bitmap"))
                if not flags & BG_INODE_UNINIT and 0 < ib < self.blocks:
                    A.append(Anchor(self.base + ib * bs, self.ipg // 8,
                                    lambda x, d=d: self._bitmap_ok(d, x, 0x1A, 0x3A, self.ipg // 8), 1.5, "ext4-bitmap"))
            # inode table slots: a checked inode proves its own number, so its position
            for n in self.inodes_in_use(vmapped, max_records):
                o = self.inode_offset(n)
                if o is not None:
                    A.append(Anchor(o, self.isz, lambda x, n=n: self.inode_csum_ok(n, x), 1.0, "ext4-inode", key=n))
        if not self.csum:
            A += self._weak_anchors(vread, max_records, vmapped)
        indirect_check = self._indirect_check()
        for n, x, path in self.walk(max_records):
            if self.csum and not self.inode_csum_ok(n, x):
                continue
            if not self.csum and not self.inode_sane(x, self.named.get(n, 0)):
                continue
            mode = struct.unpack_from("<H", x, 0)[0]
            flags = struct.unpack_from("<I", x, 32)[0]
            if flags & FL_INLINE:
                continue
            nodes = []
            bmap = self.block_map(n, x, nodes)
            for off, chk in nodes:
                if chk is not None and self.csum:
                    A.append(Anchor(off, bs, chk, 2.0, "ext4-extent", index=(b"\x0a\xf3", 0, 0, "<H", bs)))
                elif chk is not None:            # header consistency only: any extent node of that depth passes
                    A.append(Anchor(off, bs, chk, 0.5, "ext4-extent-weak", weak=True))
                else:                            # an indirect block of a file without holes
                    A.append(Anchor(off, bs, indirect_check, 0.5, "ext4-indirect-weak", weak=True))
            size = self.size_of(x)
            ex = self.extents(bmap, size)
            if mode & S_IFMT == S_IFDIR:
                gen = struct.unpack_from("<I", x, 100)[0]
                seed = self.inode_seed(n, gen) if self.csum else None
                for fo, ln, vo in ex:
                    if vo is None:
                        continue
                    for k in range(0, ln, bs):
                        if fo + k == 0:
                            # "." names the directory itself: exact bytes, so searchable host-wide
                            dot = struct.pack("<IHBB", n, 12, 1, 2 if self.incompat & INCOMPAT_FILETYPE else 0) + b".\0\0\0"
                            A.append(Anchor(vo, 12, lambda b, n=n: len(b) >= 12 and struct.unpack_from("<I", b)[0] == n
                                            and b[6] == 1 and b[8:9] == b".", 2.0, "ext4-dir", search=dot))
                        elif seed is not None:
                            A.append(Anchor(vo + k, bs, self._dir_check(seed, bool(flags & FL_INDEX)), 2.0, "ext4-dir",
                                            index=(b"\x0c\0\0\xde", bs - 8, bs - 4, "<I", bs)))
                        else:                    # rec_len chain tiles the block exactly: weak
                            A.append(Anchor(vo + k, bs, self._dirent_chain_ok, 0.5, "ext4-dir-weak", weak=True))
            elif mode & S_IFMT == S_IFREG and path:
                A += file_content_anchors(vread, path.rsplit("/", 1)[-1], size, ex, bs, vmapped)
        return A
