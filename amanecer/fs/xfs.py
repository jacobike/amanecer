"""Minimal, defensive XFS parsing for guest anchoring and file mapping.

Layout from the XFS Algorithms & Data Structures document (kernel.org, "XFS Filesystem
Structure", xfs-documentation) and xfsprogs' libxfs/xfs_format.h. All fields are big-endian.
Used:
  per-AG headers: superblock copy (XFSB), AGF (XAGF, its AG number), AGI (XAGI, its AG number);
  inode B+tree blocks (IAB3/FIB3) and free-space/rmap B+tree roots, which on v5 file systems carry
      their own disk address (blkno), the file system UUID and the owning AG;
  inode chunks: every v5 inode ("IN") records its own inode number (di_ino);
  inode data forks: extent lists and bmap B+tree blocks (BMA3, blkno + owner inode);
  directory blocks (XDB3/XDD3/XDF3 and the leaf/node blocks), with blkno and owner inode.
On v4 (non-CRC) file systems the self-identifying fields are absent. There the AG headers still name
their AG, and the first directory block's "." entry names its directory; everything else (inode slots,
B+tree blocks by level and record order, directory blocks by magic and entry chain) is only
self-consistency and gives weak anchors (fs/anchors.Anchor.weak). Anything implausible is skipped,
never guessed.
"""
from __future__ import annotations

import struct

from .guest import GuestFile

S_IFMT, S_IFDIR, S_IFREG = 0xF000, 0x4000, 0x8000
DIR_LEAF_OFFSET = 32 << 30          # logical byte offset where directory leaf blocks begin
INCOMPAT_FTYPE, INCOMPAT_SPINODES = 0x1, 0x2


def probe(buf: bytes) -> bool:
    return len(buf) >= 512 and buf[:4] == b"XFSB" and 512 <= struct.unpack_from(">I", buf, 4)[0] <= 65536


def _u(f, b, o):
    return struct.unpack_from(f, b, o)[0]


class Volume:
    kind = "xfs"

    def __init__(self, read, base: int = 0):
        self.read, self.base = read, base
        sb = read(base, 512)
        if not probe(sb):
            raise ValueError("no XFS superblock")
        self.sb = sb
        self.bs = _u(">I", sb, 4)
        self.dblocks = _u(">Q", sb, 8)
        self.uuid = sb[32:48]
        self.rootino = _u(">Q", sb, 56)
        self.agblocks, self.agcount = _u(">I", sb, 84), _u(">I", sb, 88)
        self.version = _u(">H", sb, 100)
        self.sectsize, self.isz, self.inopblock = _u(">H", sb, 102), _u(">H", sb, 104), _u(">H", sb, 106)
        self.blocklog, self.inopblog, self.agblklog = sb[120], sb[123], sb[124]
        self.dirblklog = sb[192]
        self.incompat = _u(">I", sb, 216)
        self.v5 = (self.version & 0xF) == 5
        if not (self.agblocks and 0 < self.agcount < 1 << 20 and self.isz >= 256 and self.inopblock
                and 1 << self.blocklog == self.bs and self.sectsize >= 512 and self.dirblklog < 8):
            raise ValueError("implausible XFS geometry")
        self.ftype = bool(self.incompat & INCOMPAT_FTYPE) or (self.v5 is False and bool(_u(">I", sb, 200) & 0x200))
        self.core = 176 if self.v5 else 100
        self.dirbs = self.bs << self.dirblklog
        self.cluster = self.bs

    @property
    def volume_size(self) -> int:
        return self.dblocks * self.bs

    # -- addresses ----------------------------------------------------------------
    def ag_off(self, agno: int) -> int:
        return self.base + agno * self.agblocks * self.bs

    def fsb_off(self, fsb: int) -> int | None:
        agno, agbno = fsb >> self.agblklog, fsb & ((1 << self.agblklog) - 1)
        if agno >= self.agcount or agbno >= self.agblocks:
            return None
        return self.ag_off(agno) + agbno * self.bs

    def daddr(self, off: int) -> int:
        return (off - self.base) // 512

    def ino_off(self, ino: int) -> int | None:
        agno = ino >> (self.agblklog + self.inopblog)
        agino = ino & ((1 << (self.agblklog + self.inopblog)) - 1)
        agbno, k = agino >> self.inopblog, agino & (self.inopblock - 1)
        if agno >= self.agcount or agbno >= self.agblocks:
            return None
        return self.ag_off(agno) + agbno * self.bs + k * self.isz

    def inode(self, ino: int) -> bytes | None:
        o = self.ino_off(ino)
        if o is None:
            return None
        x = self.read(o, self.isz)
        return x if x[:2] == b"IN" and (not self.v5 or _u(">Q", x, 152) == ino) else None

    # -- inode B+trees ------------------------------------------------------------
    def _sblock_check(self, magics, d, agno):
        uuid, v5 = self.uuid, self.v5
        return lambda b: len(b) >= 56 and b[:4] in magics and (
            not v5 or (_u(">Q", b, 16) == d and b[32:48] == uuid and _u(">I", b, 48) == agno))

    def inode_chunks(self, nodes=None):
        """[(first inode number, holemask bits set => 4-inode hole)] for every allocated chunk,
        walking each AG's inode B+tree from its AGI. nodes collects (offset, check, daddr, magic)."""
        out = []
        hdr = 56 if self.v5 else 16
        for agno in range(self.agcount):
            agi = self.read(self.ag_off(agno) + 2 * self.sectsize, self.sectsize)
            if agi[:4] != b"XAGI" or _u(">I", agi, 8) != agno:
                continue
            root, level = _u(">I", agi, 20), _u(">I", agi, 24)
            stack = [(root, level - 1)]
            seen = 0
            while stack and seen < 100000:
                agbno, lvl = stack.pop()
                seen += 1
                if not 0 < agbno < self.agblocks or lvl < 0:
                    continue
                off = self.ag_off(agno) + agbno * self.bs
                magic = b"IAB3" if self.v5 else b"IABT"
                chk = self._sblock_check((magic,), self.daddr(off), agno)
                if nodes is not None:
                    nodes.append((off, chk, magic))
                b = self.read(off, self.bs)
                if not chk(b) or _u(">H", b, 4) != lvl:
                    continue
                n = _u(">H", b, 6)
                if lvl == 0:
                    for i in range(min(n, (self.bs - hdr) // 16)):
                        p = hdr + 16 * i
                        start = _u(">I", b, p)
                        hole = _u(">H", b, p + 4) if self.incompat & INCOMPAT_SPINODES else 0
                        out.append(((agno << (self.agblklog + self.inopblog)) | start, hole))
                else:
                    mx = (self.bs - hdr) // 8
                    for i in range(min(n, mx)):
                        stack.append((_u(">I", b, hdr + mx * 4 + 4 * i), lvl - 1))
        return out

    def chunk_inodes(self, chunks):
        for first, hole in chunks:
            for i in range(64):
                if not hole >> (i // 4) & 1:
                    yield first + i

    # -- data forks ---------------------------------------------------------------
    def _fork(self, x: bytes) -> bytes:
        fo = x[82]
        end = self.core + fo * 8 if fo else self.isz
        return x[self.core:end]

    @staticmethod
    def _recs(b: bytes, p: int, n: int):
        for i in range(n):
            if p + 16 * i + 16 > len(b):
                return
            l0, l1 = struct.unpack_from(">QQ", b, p + 16 * i)
            yield (l0 & ((1 << 63) - 1)) >> 9, ((l0 & 0x1FF) << 43) | (l1 >> 21), l1 & 0x1FFFFF, l0 >> 63

    def bmap(self, ino: int, x: bytes, nodes=None):
        """[(logical block, count, volume byte offset or None)] of the inode's data fork."""
        fmt = x[5]
        f = self._fork(x)
        out = []
        if fmt == 2:
            n = _u(">I", x, 76)
            for off, sb, cnt, unwritten in self._recs(f, 0, min(n, len(f) // 16)):
                o = self.fsb_off(sb)
                out.append((off, cnt, None if unwritten or o is None else o))
        elif fmt == 3 and len(f) >= 4:
            level, n = _u(">H", f, 0), _u(">H", f, 2)
            mx = (len(f) - 4) // 16
            ptrs = [_u(">Q", f, 4 + mx * 8 + 8 * i) for i in range(min(n, mx))]
            self._bmbt(ino, ptrs, level - 1, out, nodes, 0)
        return out

    def _bmbt(self, ino, ptrs, level, out, nodes, depth):
        if depth > 8 or level < 0:
            return
        hdr = 72 if self.v5 else 24
        for p in ptrs:
            off = self.fsb_off(p)
            if off is None:
                continue
            d, uuid, v5 = self.daddr(off), self.uuid, self.v5
            magic = b"BMA3" if v5 else b"BMAP"
            chk = (lambda b, d=d, lv=level: len(b) >= hdr and b[:4] == magic and _u(">H", b, 4) == lv and (
                not v5 or (_u(">Q", b, 24) == d and b[40:56] == uuid and _u(">Q", b, 56) == ino)))
            if nodes is not None:
                nodes.append((off, chk, magic))
            b = self.read(off, self.bs)
            if not chk(b):
                continue
            n = _u(">H", b, 6)
            if level == 0:
                for lo, sb, cnt, unwritten in self._recs(b, hdr, min(n, (self.bs - hdr) // 16)):
                    o = self.fsb_off(sb)
                    out.append((lo, cnt, None if unwritten or o is None else o))
            else:
                mx = (self.bs - hdr) // 16
                self._bmbt(ino, [_u(">Q", b, hdr + mx * 8 + 8 * i) for i in range(min(n, mx))],
                           level - 1, out, nodes, depth + 1)

    def extents(self, bmap, size: int):
        bs, out, pos = self.bs, [], 0
        for lb, cnt, o in sorted(bmap, key=lambda t: t[0]):
            fo = lb * bs
            if fo >= size:
                break
            if fo > pos:
                out.append((pos, fo - pos, None))
            n = min(cnt * bs, size - fo)
            if out and o is not None and out[-1][2] is not None and out[-1][0] + out[-1][1] == fo \
                    and out[-1][2] + out[-1][1] == o:
                out[-1] = (out[-1][0], out[-1][1] + n, out[-1][2])
            else:
                out.append((fo, n, o))
            pos = fo + n
        if pos < size:
            out.append((pos, size - pos, None))
        return out

    # -- directories --------------------------------------------------------------
    def _shortform(self, f: bytes):
        if len(f) < 6:
            return
        count, i8 = f[0], f[1]
        isz = 8 if i8 else 4
        p = 2 + isz
        for _ in range(count or i8):
            if p + 3 > len(f):
                return
            nl = f[p]
            name = f[p + 3:p + 3 + nl]
            q = p + 3 + nl + (1 if self.ftype else 0)
            if q + isz > len(f):
                return
            yield (_u(">Q", f, q) if isz == 8 else _u(">I", f, q)), name.decode("utf-8", "replace")
            p = q + isz

    def _data_entries(self, b: bytes):
        hdr = 64 if self.v5 else 16
        if b[:4] not in (b"XDB3", b"XDD3", b"XD2B", b"XD2D"):
            return
        end = len(b)
        if b[:4] in (b"XDB3", b"XD2B"):
            count = _u(">I", b, len(b) - 8)
            end = len(b) - 8 - 8 * count
        p = hdr
        while hdr <= p < end - 8:
            if _u(">H", b, p) == 0xFFFF:
                ln = _u(">H", b, p + 2)
                if ln < 8 or ln % 8:
                    return
                p += ln
                continue
            ino, nl = _u(">Q", b, p), b[p + 8]
            if nl == 0:
                return
            yield ino, b[p + 9:p + 9 + nl].decode("utf-8", "replace")
            p += (8 + 1 + nl + (1 if self.ftype else 0) + 2 + 7) // 8 * 8

    def dir_entries(self, ino: int, x: bytes):
        if x[5] == 1:
            yield from self._shortform(self._fork(x))
            return
        size = _u(">Q", x, 56)
        for fo, ln, o in self.extents(self.bmap(ino, x), min(size, DIR_LEAF_OFFSET)):
            if o is None:
                continue
            for k in range((-fo) % self.dirbs, ln, self.dirbs):
                yield from self._data_entries(self.read(o + k, self.dirbs))

    def walk(self, max_files: int = 2_000_000):
        seen, stack = {self.rootino}, [(self.rootino, "")]
        self.links = {}                         # inode -> further names (only regular files use them)
        while stack and len(seen) < max_files:
            ino, path = stack.pop()
            x = self.inode(ino)
            if x is None:
                continue
            yield ino, x, path
            if _u(">H", x, 2) & S_IFMT != S_IFDIR:
                continue
            for c, name in self.dir_entries(ino, x):
                if name in (".", ".."):
                    continue
                if c in seen:
                    self.links.setdefault(c, []).append(f"{path}/{name}")
                    continue
                seen.add(c)
                stack.append((c, f"{path}/{name}"))

    def files(self) -> list[GuestFile]:
        out, by_ino = [], {}
        for ino, x, path in self.walk():
            if _u(">H", x, 2) & S_IFMT != S_IFREG or not path:
                continue
            size = _u(">Q", x, 56)
            if x[5] == 1:
                by_ino[ino] = GuestFile(path, size, [], self._fork(x)[:size])
            elif x[5] in (2, 3):
                by_ino[ino] = GuestFile(path, size, self.extents(self.bmap(ino, x), size))
            else:
                continue
            out.append(by_ino[ino])
        for ino, paths in self.links.items():          # hard links: every further name, same file
            gf = by_ino.get(ino)
            if gf is not None:
                out += [GuestFile(p, gf.size, gf.extents, gf.resident) for p in paths]
        return out

    # -- anchors ------------------------------------------------------------------
    def anchors(self, vread, max_records: int = 200000, vmapped=None):
        from .anchors import Anchor, file_content_anchors
        A, uuid, v5, bs = [], self.uuid, self.v5, self.bs
        for agno in range(self.agcount):
            ag = self.ag_off(agno)
            A.append(Anchor(ag, 64, lambda b: b[:4] == b"XFSB" and b[32:48] == uuid, 5, "xfs-sb"))
            A.append(Anchor(ag + self.sectsize, 96, lambda b, a=agno: b[:4] == b"XAGF" and _u(">I", b, 8) == a
                            and (not v5 or b[64:80] == uuid), 3, "xfs-agf", key=agno,
                            index=(b"XAGF", 0, 8, ">I", 512)))
            A.append(Anchor(ag + 2 * self.sectsize, 312, lambda b, a=agno: b[:4] == b"XAGI" and _u(">I", b, 8) == a
                            and (not v5 or b[296:312] == uuid), 3, "xfs-agi", key=agno,
                            index=(b"XAGI", 0, 8, ">I", 512)))
            agf = vread(ag + self.sectsize, self.sectsize)
            if v5 and agf[:4] == b"XAGF" and _u(">I", agf, 8) == agno:
                for root, magic in ((_u(">I", agf, 16), b"AB3B"), (_u(">I", agf, 20), b"AB3C")):
                    if 0 < root < self.agblocks:
                        o = ag + root * bs
                        A.append(Anchor(o, 56, self._sblock_check((magic,), self.daddr(o), agno), 2, "xfs-btree",
                                        key=self.daddr(o), index=(magic, 0, 16, ">Q", 512)))
        nodes = []
        chunks = self.inode_chunks(nodes)
        if not v5:
            A += self._v4_anchors(nodes, chunks, max_records)
        if v5:
            for off, chk, magic in nodes:
                A.append(Anchor(off, 56, chk, 2, "xfs-btree", key=self.daddr(off), index=(magic, 0, 16, ">Q", 512)))
            inos = list(self.chunk_inodes(chunks)) or [self.rootino + i for i in range(64)]
            for ino in inos[:max_records]:
                o = self.ino_off(ino)
                if o is not None:
                    A.append(Anchor(o, 176, lambda b, n=ino: b[:2] == b"IN" and _u(">Q", b, 152) == n, 1.0,
                                    "xfs-inode", key=ino, index=(b"IN", 0, 152, ">Q", 512)))
        for ino, x, path in self.walk(max_records):
            mode = _u(">H", x, 2) & S_IFMT
            if x[5] not in (2, 3):
                continue
            bn = []
            bm = self.bmap(ino, x, bn)
            for off, chk, magic in bn:
                if v5:
                    A.append(Anchor(off, 72, chk, 2, "xfs-bmbt", key=self.daddr(off), index=(magic, 0, 24, ">Q", 512)))
                else:                        # v4: magic and level only
                    A.append(Anchor(off, 72, chk, 0.5, "xfs-bmbt-weak", weak=True))
            size = _u(">Q", x, 56)
            if mode == S_IFDIR and v5:
                for lb, cnt, o in bm:
                    if o is None:
                        continue
                    for k in range(0, cnt * bs, self.dirbs):
                        d = self.daddr(o + k)
                        A.append(Anchor(o + k, 64, lambda b, d=d, n=ino: len(b) >= 56 and (
                            (b[:4] in (b"XDB3", b"XDD3", b"XDF3") and _u(">Q", b, 8) == d and _u(">Q", b, 40) == n)
                            or (b[8:10] in (b"\x3d\xf1", b"\x3d\xff", b"\x3e\xbe")
                                and _u(">Q", b, 16) == d and _u(">Q", b, 48) == n)), 2.0, "xfs-dir"))
            elif mode == S_IFDIR:
                A += self._v4_dir_anchors(ino, bm)
            elif mode == S_IFREG and path:
                A += file_content_anchors(vread, path.rsplit("/", 1)[-1], size, self.extents(bm, size), bs, vmapped)
        return A

    # -- v4 (no CRC): self-consistency only ---------------------------------------
    VALID_MODES = (0x1000, 0x2000, 0x4000, 0x6000, 0x8000, 0xA000, 0xC000)

    def inode_sane(self, x: bytes) -> bool:
        """A v4 inode slot: "IN", a known inode version, and a data-fork format that fits the mode (a free
        slot in an allocated chunk has mode 0)."""
        if len(x) < 100 or x[:2] != b"IN" or x[4] not in (1, 2, 3):
            return False
        mode, fmt = _u(">H", x, 2) & S_IFMT, x[5]
        if mode == 0:
            return True
        if mode not in self.VALID_MODES or fmt > 4:
            return False
        if mode == S_IFREG:
            return fmt in (2, 3)
        if mode == S_IFDIR:
            return fmt in (1, 2, 3)
        return True

    def _v4_anchors(self, nodes, chunks, max_records):
        from .anchors import Anchor
        A, hdr = [], 16
        for off, chk, magic in nodes:
            def tree_ok(b, chk=chk, hdr=hdr):
                if not chk(b):
                    return False
                lvl, n = _u(">H", b, 4), _u(">H", b, 6)
                if lvl > 8 or not 0 < n <= (self.bs - hdr) // (16 if lvl == 0 else 8):
                    return False
                if lvl == 0:                 # records ascend, chunk-aligned, inside the AG
                    starts = [_u(">I", b, hdr + 16 * i) for i in range(n)]
                    lim = self.agblocks << self.inopblog
                    return all(a < c for a, c in zip(starts, starts[1:])) and all(x % 64 == 0 and x < lim for x in starts)
                return True
            A.append(Anchor(off, self.bs, tree_ok, 0.5, "xfs-btree-weak", weak=True))
        for ino in list(self.chunk_inodes(chunks))[:max_records]:
            o = self.ino_off(ino)
            if o is not None:
                A.append(Anchor(o, 100, self.inode_sane, 0.25, "xfs-inode-weak", weak=True))
        return A

    def _v4_dir_anchors(self, ino, bm):
        """v4 directory blocks. The first data block's first entry is "." naming the directory's own inode
        (specific); other data, leaf and node blocks only by magic and a sane entry chain (weak)."""
        from .anchors import Anchor
        if self.v5:
            return []
        A, leaf0 = [], DIR_LEAF_OFFSET // self.bs
        for lb, cnt, o in bm:
            if o is None:
                continue
            for k in range(0, cnt * self.bs, self.dirbs):
                lblk = lb + k // self.bs
                if lblk == 0:
                    A.append(Anchor(o + k, 32, lambda b, n=ino: b[:4] in (b"XD2B", b"XD2D") and _u(">Q", b, 16) == n
                                    and b[24] == 1 and b[25:26] == b".", 1.5, "xfs-dir"))
                elif lblk < leaf0:
                    A.append(Anchor(o + k, self.dirbs, self._v4_data_ok, 0.5, "xfs-dir-weak", weak=True))
                else:
                    A.append(Anchor(o + k, 16, lambda b: b[8:10] in (b"\xd2\xf1", b"\xd2\xff", b"\xfe\xbe"),
                                    0.5, "xfs-dir-weak", weak=True))
        return A

    def _v4_data_ok(self, b: bytes):
        if b[:4] not in (b"XD2B", b"XD2D"):
            return False
        n = 0
        for ino, _name in self._data_entries(b):
            if ino >> (self.agblklog + self.inopblog) >= self.agcount:
                return False
            n += 1
        return n > 0
