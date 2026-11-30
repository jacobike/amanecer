"""ReFS host volumes: detection, and for ReFS 3.x the metadata that recovery needs.

Sources. Volume header, metadata block header and reference, superblock, checkpoint, ministore
(B+-tree) node and record layouts, object identifiers, directory records: Joachim Metz,
"Resilient File System (ReFS)", libfsrefs documentation (github.com/libyal/libfsrefs,
documentation/, GFDL). Checkpoint table list, container (band) address translation, allocators and
copy-on-write behaviour: Prade, Gross and Dewald, "Forensic Analysis of the Resilient File System
(ReFS) Version 3.4", Forensic Science International: Digital Investigation 32 (2020), DFRWS EU;
Nordvik, Georges, Toolan and Axelsson, "Reverse engineering of ReFS", Digital Investigation 30
(2019). Everything below was checked against ReFS 3.14 volumes formatted and written by Windows 11
(4 KiB and 64 KiB clusters, plain ReFS and a Dev Drive), against what Windows itself reported
(FSCTL_GET_VOLUME_BITMAP, `fsutil file queryextents`); see research/validation.md. Where a
field's meaning is inferred from those volumes rather than documented, the comment says so.

Layout summary (all little-endian; "block" = cluster):

  volume header (offset 0, copy in the volume's last sector)
     24 u64 sectors   32 u32 bytes/sector   36 u32 sectors/cluster   40 u8 major   41 u8 minor
     56 u64 serial    64 u64 container size in bytes (3.4 and later)
  superblock: block 30, copies in the volume's third- and second-last block. "SUPB" header (80
     bytes), then at 0x50: volume GUID(16) ... 0x70 u32 offset of the checkpoint block numbers,
     0x74 u32 their count (2).
  checkpoint: one block, "CHKP" header, 0x50 u16 major, minor ...; 0x60 u64 checkpoint clock;
     0x90 u32 count of table references, 0x94 u32 offset of the u32 array of their offsets.
     A table reference is 48 bytes: four u64 block numbers, then a checksum descriptor.
  table references by index: 0 object table, 1 medium allocator, 2 container allocator,
     3 schema, 4 parent-child, 5 object table copy, 6 block reference counts, 7 container table,
     8 its copy, 9 schema copy, 10 container index, 11 integrity state, 12 small allocator.
  page ("MSB+"): 80-byte header whose four block numbers repeat the page's own (virtual) address,
     u64 table id at 0x48. A page is 16 KiB (4 blocks) on 4 KiB clusters, one block on 64 KiB.
     At 0x50 the node: u32 offset of the node header (from 0x50); node header: u32 data start,
     u32 data end, u32 free, u8 level, u8 flags (1 = branch, 2 = root), u16, u32 record-offset
     array offset, u32 record count. Each record offset's low 16 bits point (from the node header)
     to a record: u32 size, u16 key offset, u16 key size, u16 flags, u16 value offset, u16 value size.
     Branch records' values are table references to the child pages.

Virtual block numbers (ReFS 3.x). Metadata references and file extents carry virtual block numbers.
Inferred from the Windows-made volumes: the virtual address space is cut into slots of twice the
container size (2^(log2(container blocks)+1) blocks); slot i maps to the physical range the
container table row with key i gives (its value's last 16 bytes: u64 first physical block, u64
block count). Slots 0 and 1 are identity-mapped (the container table itself lives there).
"""
from __future__ import annotations

import struct
from dataclasses import dataclass, field

MAX_PAGES = 200_000         # bound on pages visited per tree walk (hostile images)
MAX_DEPTH = 12


@dataclass
class RefsBoot:
    offset: int
    bytes_per_sector: int
    sectors_per_cluster: int
    total_sectors: int
    major: int
    minor: int
    serial: int
    container_size: int = 0

    @property
    def cluster(self) -> int:
        return self.bytes_per_sector * self.sectors_per_cluster

    @property
    def volume_size(self) -> int:
        return self.total_sectors * self.bytes_per_sector

    @property
    def version(self) -> str:
        return f"{self.major}.{self.minor}"


def parse_boot(buf: bytes, offset: int = 0) -> RefsBoot | None:
    if len(buf) < 512 or buf[3:11] != b"ReFS\0\0\0\0" or buf[16:20] != b"FSRS":
        return None
    total, bps, spc = struct.unpack_from("<QII", buf, 24)
    if bps not in (512, 1024, 2048, 4096) or spc == 0 or bps * spc not in (4096, 65536):
        return None
    return RefsBoot(offset, bps, spc, total, buf[40], buf[41], struct.unpack_from("<Q", buf, 56)[0],
                    struct.unpack_from("<Q", buf, 64)[0])


def find(img) -> RefsBoot | None:
    """A ReFS volume at offset 0 or in a GPT/MBR partition of the host image."""
    b = parse_boot(img.read(0, 512))
    if b:
        return b
    s0 = img.read(0, 512)
    if s0[510:512] != b"\x55\xaa":
        return None
    starts = []
    hdr = img.read(512, 512)
    if hdr[:8] == b"EFI PART":
        ent_lba, n, esz = struct.unpack_from("<QII", hdr, 72)
        ents = img.read(ent_lba * 512, min(n * esz, 128 * 1024))
        for i in range(min(n, len(ents) // max(esz, 1))):
            first = struct.unpack_from("<Q", ents, i * esz + 32)[0]
            if ents[i * esz:i * esz + 16] != bytes(16):
                starts.append(first * 512)
    else:
        starts = [struct.unpack_from("<I", s0, 446 + 16 * i + 8)[0] * 512 for i in range(4)]
    for o in starts:
        if 0 < o < img.size:
            b = parse_boot(img.read(o, 512), o)
            if b:
                return b
    return None


# --- ministore nodes ----------------------------------------------------------------------------

@dataclass
class Node:
    level: int
    flags: int
    records: list           # [(key bytes, value bytes, record flags)]

    @property
    def is_branch(self) -> bool:
        return bool(self.flags & 1)


def node_flags(buf: bytes, off: int = 0x50) -> tuple:
    """(level, flags) of a node without decoding its records (stream nodes have raw records)."""
    if off + 4 > len(buf):
        raise ValueError("node: truncated")
    nh = off + struct.unpack_from("<I", buf, off)[0]
    if nh + 32 > len(buf) or nh < off + 4:
        raise ValueError("node: header offset out of range")
    return buf[nh + 12], buf[nh + 13]


def parse_node(buf: bytes, off: int = 0x50) -> Node:
    """The node whose u32 'node header offset' sits at buf[off] (0x50 in a page; 0 in an embedded
    node inside a record value). Raises ValueError on anything out of bounds."""
    if off + 4 > len(buf):
        raise ValueError("node: truncated")
    nh = off + struct.unpack_from("<I", buf, off)[0]
    if nh + 32 > len(buf) or nh < off + 4:
        raise ValueError("node: header offset out of range")
    _ds, _de, _fr, level, flags, _u, ros, nro = struct.unpack_from("<IIIBBHII", buf, nh)
    if nro > 65536 or nh + ros + 4 * nro > len(buf):
        raise ValueError("node: record offsets out of range")
    recs = []
    for i in range(nro):
        r = nh + (struct.unpack_from("<I", buf, nh + ros + 4 * i)[0] & 0xFFFF)
        if r + 14 > len(buf):
            raise ValueError("node: record out of range")
        _sz, ko, ks, rf, vo, vs = struct.unpack_from("<IHHHHH", buf, r)
        if r + ko + ks > len(buf) or r + vo + vs > len(buf):
            raise ValueError("node: record key/value out of range")
        recs.append((bytes(buf[r + ko:r + ko + ks]), bytes(buf[r + vo:r + vo + vs]), rf))
    return Node(level, flags, recs)


def ref_blocks(v: bytes, off: int = 0) -> tuple:
    if off + 32 > len(v):
        raise ValueError("table reference truncated")
    return struct.unpack_from("<QQQQ", v, off)


# --- the volume ---------------------------------------------------------------------------------

@dataclass
class RefsFile:
    """A file as a directory table describes it."""
    name: str
    parent: int                          # directory object id
    size: int
    extents: list                        # [(file offset, length, host byte offset)]
    file_id: int = 0                     # u64 at header data +40 (not unique per file on 3.14)
    live: bool = True                    # from the current tables (False: an older table copy)
    clock: int = 0                       # page clock of the table copy it came from
    page: int = 0                        # physical block of that older page
    notes: list = field(default_factory=list)


class RefsVolume:
    """Read-only ReFS 3.x metadata of one volume. Raises ValueError if the volume cannot be read
    consistently (then callers fall back to working without host metadata)."""

    kind = "refs"

    def __init__(self, read, base: int = 0, boot: RefsBoot | None = None, size_limit: int | None = None):
        """size_limit: the image size, if known; a volume header claiming far more than the image
        holds (more than 4x and over 1 GiB) is refused, as is one over 2^32 blocks."""
        self.read, self.base = read, base
        self.boot = boot or parse_boot(read(base, 512), base)
        if self.boot is None:
            raise ValueError("no ReFS volume header")
        vs = self.boot.volume_size
        if vs // self.boot.cluster > 1 << 32 or (size_limit is not None and vs > max(4 * size_limit, 1 << 30)):
            raise ValueError(f"ReFS volume size {vs} implausible for this image")
        if self.boot.major < 3:
            raise ValueError(f"ReFS {self.boot.version}: only 3.x metadata is read")
        cl = self.cluster = self.boot.cluster
        self.nblocks = self.boot.volume_size // cl
        self.page_blocks = max(1, 16384 // cl)
        cb = self.boot.container_size // cl if self.boot.container_size else 0
        if cb <= 0 or cb & (cb - 1):
            raise ValueError("ReFS container size missing or not a power of two")
        self.container_blocks = cb
        self.shift = cb.bit_length()          # log2(cb) + 1
        self.containers: dict[int, int] = {}
        self.checkpoint = self._checkpoint()
        self.refs = self.checkpoint["refs"]
        if len(self.refs) < 13:
            raise ValueError("ReFS checkpoint lists fewer than 13 tables")
        for k, v, _f in self.walk(self.refs[7]):
            if len(k) >= 8 and len(v) >= 16:
                cid = struct.unpack_from("<Q", k)[0]
                start, n = struct.unpack_from("<QQ", v, len(v) - 16)
                if n != cb or start + n > self.nblocks:
                    raise ValueError(f"container {cid}: implausible row ({start:#x}, {n:#x})")
                self.containers[cid] = start
        if not self.containers:
            raise ValueError("ReFS container table empty")

    # -- addressing
    def phys(self, vblock: int) -> int:
        """Physical block for a virtual block number."""
        slot = vblock >> self.shift
        off = vblock & ((1 << self.shift) - 1)
        if slot < 2:
            return vblock
        if off >= self.container_blocks or slot not in self.containers:
            raise ValueError(f"virtual block {vblock:#x}: no container")
        return self.containers[slot] + off

    def phys_extent(self, vblock: int, n: int):
        """[(physical block, count)] for a virtual run (split at container edges)."""
        out = []
        while n > 0:
            slot_end = ((vblock >> self.shift) << self.shift) + (self.container_blocks if (vblock >> self.shift) >= 2 else (1 << self.shift))
            k = min(n, slot_end - vblock)
            if k <= 0:
                raise ValueError("virtual run crosses an unmapped gap")
            p = self.phys(vblock)
            if out and out[-1][0] + out[-1][1] == p:
                out[-1] = (out[-1][0], out[-1][1] + k)
            else:
                out.append((p, k))
            vblock += k
            n -= k
        return out

    def host(self, pblock: int) -> int:
        return self.base + pblock * self.cluster

    # -- superblock and checkpoint
    def _checkpoint(self):
        cl = self.cluster
        cands = []
        for sb in (30, self.nblocks - 3, self.nblocks - 2):
            if not 0 < sb < self.nblocks:
                continue
            s = self.read(self.host(sb), cl)
            if s[:4] != b"SUPB" or struct.unpack_from("<Q", s, 32)[0] != sb:
                continue
            off, cnt = struct.unpack_from("<II", s, 0x70)
            if cnt > 8 or off + 8 * cnt > cl:
                continue
            for i in range(cnt):
                c = struct.unpack_from("<Q", s, off + 8 * i)[0]
                if 0 < c < self.nblocks and c not in [x[1] for x in cands]:
                    p = self.read(self.host(c), cl)
                    if p[:4] == b"CHKP" and struct.unpack_from("<Q", p, 32)[0] == c:
                        cands.append((struct.unpack_from("<Q", p, 0x60)[0], c, p))
        if not cands:
            raise ValueError("no ReFS checkpoint")
        cands.sort(reverse=True)
        self.checkpoints = [(clk, c) for clk, c, _p in cands]
        clk, c, p = cands[0]
        n, ao = struct.unpack_from("<II", p, 0x90)
        if n > 64 or ao + 4 * n > cl:
            raise ValueError("ReFS checkpoint table list out of range")
        refs = []
        for i in range(n):
            o = struct.unpack_from("<I", p, ao + 4 * i)[0]
            if o + 48 > cl:
                raise ValueError("ReFS checkpoint reference out of range")
            refs.append(ref_blocks(p, o))
        return dict(clock=clk, block=c, refs=refs)

    # -- pages and trees
    def page(self, ref) -> bytes:
        """The page a table reference points at; ValueError unless its header names itself."""
        blocks = [b for b in ref[:self.page_blocks]]
        if self.page_blocks > 1 and any(b == 0 for b in blocks):
            raise ValueError("page reference with missing blocks")
        buf = b"".join(self.read(self.host(self.phys(b)), self.cluster) for b in blocks)
        if buf[:4] != b"MSB+":
            raise ValueError(f"no MSB+ page at virtual block {ref[0]:#x}")
        if list(struct.unpack_from("<%dQ" % self.page_blocks, buf, 32)) != blocks:
            raise ValueError(f"page at {ref[0]:#x} names another address")
        return buf

    def page_at(self, pblock: int):
        """A page read straight from physical block pblock (for scans of older copies): (buf,
        virtual blocks, table id, clock) or None."""
        buf = self.read(self.host(pblock), self.cluster * self.page_blocks)
        if buf[:4] != b"MSB+":
            return None
        vb = struct.unpack_from("<%dQ" % self.page_blocks, buf, 32)
        try:
            if self.phys(vb[0]) != pblock:
                return None
        except ValueError:
            return None
        if self.page_blocks > 1:
            rest = b"".join(self.read(self.host(self.phys(b)), self.cluster) for b in vb[1:]) if all(vb[1:]) else None
            if rest is None:
                return None
            buf = buf[:self.cluster] + rest
        return buf, vb, struct.unpack_from("<Q", buf, 0x48)[0], struct.unpack_from("<Q", buf, 0x10)[0]

    def walk(self, ref, _seen=None, _depth=0):
        """Leaf records (key, value, flags) of the tree rooted at ref."""
        seen = set() if _seen is None else _seen
        if ref[0] in seen or len(seen) > MAX_PAGES or _depth > MAX_DEPTH:
            raise ValueError("ReFS tree: cycle or too deep")
        seen.add(ref[0])
        nd = parse_node(self.page(ref))
        if nd.is_branch:
            for _k, v, _f in nd.records:
                yield from self.walk(ref_blocks(v), seen, _depth + 1)
        else:
            yield from nd.records

    # -- allocators -> free space
    def _alloc_rows(self, idx):
        for k, v, _f in self.walk(self.refs[idx]):
            if len(k) < 16 or len(v) < 24:
                continue
            start, n = struct.unpack_from("<QQ", k)
            yield start, n, v

    def allocation(self):
        """(bitmap bytes, block count): bit b set = physical block b in use, from the medium
        allocator. Inferred from the Windows-made volumes: each row covers [start, start+n) with
        value = start, n, u16 free count, u16 flags, u16 bitmap offset (0x18 in practice, with flag
        0x200 in the high bits), u16 used count, then (for partly used ranges) a bitmap. A row
        without a bitmap is all free (free count = min(n, 0xffff)) or all used (free count 0). Rows
        with flag 4 or 8, and the ranges handed to the container and small allocators (shown here as
        all used), are reserved as a whole: Windows' own allocation bitmap (FSCTL_GET_VOLUME_BITMAP)
        reports them used, and they never hold file data, so they are not refined."""
        nb = self.nblocks
        bm = bytearray((nb + 7) // 8)
        covered = bytearray((nb + 7) // 8)

        def mark(b0, cnt, used):
            b0, b1 = max(b0, 0), min(b0 + cnt, nb)
            while b0 < b1:
                if b0 % 8 == 0 and b1 - b0 >= 8:          # whole bytes at a time
                    k = (b1 - b0) // 8
                    bm[b0 // 8:b0 // 8 + k] = (b"\xff" if used else b"\x00") * k
                    covered[b0 // 8:b0 // 8 + k] = b"\xff" * k
                    b0 += 8 * k
                    continue
                if used:
                    bm[b0 >> 3] |= 1 << (b0 & 7)
                else:
                    bm[b0 >> 3] &= ~(1 << (b0 & 7)) & 0xFF
                covered[b0 >> 3] |= 1 << (b0 & 7)
                b0 += 1

        def apply(start, n, v):
            if start >= nb or n == 0 or start + n > nb:
                raise ValueError(f"allocator row out of range ({start:#x}, {n:#x})")
            free, fl, bmo = struct.unpack_from("<HHH", v, 16)
            bmo &= 0xFF
            if fl & 0xC:                      # a container reserved as a whole (Windows reports it used)
                mark(start, n, True)
                return
            if len(v) > 24:
                if bmo < 24 or len(v) < bmo + (n + 7) // 8:
                    raise ValueError("allocator bitmap shorter than its range")
                bits = v[bmo:bmo + (n + 7) // 8]
                ones = sum(bin(x).count("1") for x in bits[:n // 8])
                if n % 8:
                    ones += bin(bits[n // 8] & ((1 << (n % 8)) - 1)).count("1")
                if free != min(n - ones, 0xFFFF):
                    raise ValueError(f"allocator row {start:#x}: bitmap has {n - ones} free, row says {free}")
                if start % 8 == 0 and n % 8 == 0:
                    bm[start // 8:start // 8 + n // 8] = bits[:n // 8]
                    covered[start // 8:start // 8 + n // 8] = b"\xff" * (n // 8)
                else:
                    for i in range(n):
                        mark(start + i, 1, bits[i >> 3] >> (i & 7) & 1)
            elif free == 0:
                mark(start, n, True)
            elif free == min(n, 0xFFFF):
                mark(start, n, False)
            else:
                raise ValueError(f"allocator row {start:#x}: no bitmap and {free} of {n} free")

        for start, n, v in self._alloc_rows(1):
            apply(start, n, v)
        if any(x != 0xFF for x in covered[:nb // 8]):
            raise ValueError("allocators leave blocks undescribed")
        return bytes(bm), nb

    def free_extents(self):
        """[(host byte offset, length)] of free physical blocks."""
        bm, nb = self._alloc_cache()
        out, run = [], None
        import re
        for m in re.finditer(rb"\x00+|[^\x00\xff]", bm):
            for i in range(m.start() * 8, min(m.end() * 8, nb)):
                if not bm[i >> 3] >> (i & 7) & 1:
                    if run and run[1] == i:
                        run[1] = i + 1
                    else:
                        if run:
                            out.append(run)
                        run = [i, i + 1]
        if run:
            out.append(run)
        return [(self.host(a), (b - a) * self.cluster) for a, b in out]

    def _alloc_cache(self):
        if not hasattr(self, "_alloc"):
            self._alloc = self.allocation()
        return self._alloc

    def bitmap_consistent(self) -> bool:
        """Every page the current tables use is marked allocated (a sanity check like NTFS's)."""
        try:
            bm, nb = self._alloc_cache()
        except ValueError:
            return False
        for b in self._metadata_blocks():
            if not (0 <= b < nb) or not bm[b >> 3] >> (b & 7) & 1:
                return False
        return True

    def _metadata_blocks(self):
        out = [30, self.checkpoint["block"]]
        for i in (0, 1, 2, 7, 12):
            for b in self.refs[i][:self.page_blocks]:
                out.append(self.phys(b))
        return out

    # -- directories and files
    def objects(self):
        """{object id: table reference} from the object table."""
        if not hasattr(self, "_objects"):
            out = {}
            for k, v, _f in self.walk(self.refs[0]):
                if len(k) >= 16 and len(v) >= 80:
                    out[struct.unpack_from("<Q", k, 8)[0]] = ref_blocks(v, 32)
            self._objects = out
        return self._objects

    def files(self):
        """Every file the current directory tables list: [RefsFile]."""
        if not hasattr(self, "_files"):
            out = []
            for oid, ref in sorted(self.objects().items()):
                if oid < 0x600:
                    continue
                try:
                    recs = list(self.walk(ref))
                except ValueError:
                    continue
                for k, v, _f in recs:
                    f = self.file_record(k, v, oid)
                    if f is not None:
                        out.append(f)
            self._files = out
        return self._files

    def file_record(self, key: bytes, val: bytes, parent: int, older=None):
        """A directory entry record for a file -> RefsFile (None if it is not a file or unreadable).
        Inferred from the Windows-made volumes (3.14): the value is an embedded node whose header
        data starts at 0x28 (four FILETIMEs, u32 attributes, ...; +40 u64 (the same on every file
        of a volume, so not a file id), +48 u64 data size, +56 u64 allocated size); its records are the attributes. The unnamed data stream is
        the record whose key has type 0x80 at offset 12 and whose value is itself an embedded
        stream node (flags 4) of 24-byte extent records: u64 virtual block, u16 flags, u16 size,
        u64 first file block, u32 block count. Flag 0x20 marks a sparse range (`fsutil` shows LCN
        0xffffffffffffffff there). Larger runlists branch into separate pages."""
        if len(key) < 6 or struct.unpack_from("<HH", key) != (0x30, 1):
            return None
        try:
            name = key[4:].decode("utf-16le")
        except UnicodeDecodeError:
            name = key[4:].decode("utf-16le", "replace")
        try:
            nd = parse_node(val, 0)
            if len(val) < 0x28 + 64:
                return None
            fid, size = struct.unpack_from("<QQ", val, 0x28 + 40)
            runs = None
            for ak, av, _af in nd.records:
                if len(ak) < 16 or struct.unpack_from("<H", ak, 12)[0] != 0x80 or len(av) < 8:
                    continue
                try:
                    _lvl, sfl = node_flags(av, 0)
                except ValueError:
                    continue
                if sfl & 5:
                    runs = self._stream_runs(av, 0, older)
                    break
            if runs is None:
                return None                     # resident or empty
            ext = []
            cl = self.cluster
            for vcn, vlcn, n in sorted(runs):
                fo = vcn * cl
                for pb, k in self.phys_extent(vlcn, n):
                    ln = min(k * cl, size - fo)
                    if ln > 0:
                        ext.append((fo, ln, self.host(pb)))
                    fo += k * cl
            return RefsFile(name, parent, size, ext, fid, older is None)
        except (ValueError, struct.error):
            return None

    def _stream_runs(self, buf, off, older, depth=0):
        """[(first file block, virtual block, count)] of a stream node at buf[off] (embedded, off 0,
        or a page, off 0x50). Branch records are ordinary records whose values reference pages."""
        if depth > MAX_DEPTH:
            raise ValueError("stream tree too deep")
        _lvl, fl = node_flags(buf, off)
        out = []
        if fl & 1:
            for _k, v, _f in parse_node(buf, off).records:
                ref = ref_blocks(v)
                sub_buf = self.page(ref) if older is None else self._older_page(ref, older)
                out += self._stream_runs(sub_buf, 0x50, older, depth + 1)
            return out
        # stream (leaf) records have no record header: 24-byte extents at the record offsets
        nh = off + struct.unpack_from("<I", buf, off)[0]
        ros, nro = struct.unpack_from("<II", buf, nh + 16)
        for i in range(nro):
            r = nh + (struct.unpack_from("<I", buf, nh + ros + 4 * i)[0] & 0xFFFF)
            if r + 24 > len(buf):
                raise ValueError("extent record out of range")
            vlcn, fl, _sz, vcn, n = struct.unpack_from("<QHHQI", buf, r)
            if n == 0 or vlcn == 0 or fl & 0x20:
                continue                         # 0x20: a sparse range (no blocks; vlcn repeats vcn)
            out.append((vcn, vlcn, n))
        return out

    def _older_page(self, ref, older):
        """A page of an older copy: the current translation, checked against the page's own header."""
        return self.page(ref)

    def is_live(self, header_host: int) -> bool:
        return any(f.extents and f.extents[0][2] == header_host for f in self.files())

    def runlist_hint(self, header_host: int):
        """[(name, size, [(file offset, length, host offset)])] for files (live or from older
        directory-table copies) whose data starts at header_host, or whose last 512 bytes lie there
        (a fixed VHD is found by its footer)."""
        out, seen = [], set()
        for f in self.files() + self.older_files():
            if not f.extents:
                continue
            hit = f.extents[0][0] == 0 and f.extents[0][2] == header_host
            if not hit and f.size >= 512:
                fo = f.size - 512
                hit = any(a <= fo < a + n and h + fo - a == header_host for a, n, h in f.extents)
            key = (f.name, f.size, tuple(f.extents))
            if hit and key not in seen:
                seen.add(key)
                out.append((f.name, f.size, f.extents))
        return out

    def metadata_ranges(self):
        """Physical block ranges that hold metadata pages: the ranges the container and small
        allocators manage, and every container that holds a page of the current trees."""
        rng = set()
        for idx in (2, 12):
            try:
                for start, n, _v in self._alloc_rows(idx):
                    rng.add((start, n))
            except ValueError:
                pass
        cb = self.container_blocks
        pages = set()
        for i in range(len(self.refs)):
            try:
                pages.update(self._tree_pages(self.refs[i]))
            except ValueError:
                continue
        for ref in self.objects().values():
            try:
                pages.update(self._tree_pages(ref))
            except ValueError:
                continue
        for pb in pages:
            rng.add((pb // cb * cb, cb))
        merged = []
        for a, n in sorted(rng):
            a, n = max(a, 0), min(a + n, self.nblocks) - max(a, 0)
            if n <= 0:
                continue
            if merged and a <= merged[-1][0] + merged[-1][1]:
                merged[-1][1] = max(merged[-1][1], a + n - merged[-1][0])
            else:
                merged.append([a, n])
        return [(a, n) for a, n in merged]

    def _tree_pages(self, ref, depth=0):
        """Physical first blocks of the pages of a tree."""
        if depth > MAX_DEPTH:
            raise ValueError("ReFS tree too deep")
        out = [self.phys(ref[0])]
        nd = parse_node(self.page(ref))
        if nd.is_branch:
            for _k, v, _f in nd.records:
                out += self._tree_pages(ref_blocks(v), depth + 1)
        return out

    def older_files(self, max_blocks: int = 1 << 20):
        """Files found in directory-table pages that the current tables no longer use (copy-on-write
        leaves the previous page versions in place until the blocks are reused). A page counts only if
        its header names the address it was found at and its table id is a directory's; a file
        found there that the current tables also list (same name, size and placement) is dropped."""
        if hasattr(self, "_older"):
            return self._older
        live = {(f.name, f.size, tuple(f.extents)) for f in self.files()}
        cur_pages = set()
        for ref in self.objects().values():
            try:
                cur_pages.update(self._tree_pages(ref))
            except ValueError:
                pass
        out, seen = [], set()
        self._older_dirs = {}
        pb_step = self.page_blocks
        done = 0
        for a, n in self.metadata_ranges():
            for pb in range(a - a % pb_step, a + n, pb_step):
                done += pb_step
                if done > max_blocks:
                    break
                if pb in cur_pages:
                    continue
                head = self.read(self.host(pb), 0x50)
                if head[:4] != b"MSB+" or struct.unpack_from("<Q", head, 0x48)[0] < 0x600:
                    continue
                got = self.page_at(pb)
                if got is None:
                    continue
                buf, _vb, tid, clock = got
                try:
                    nd = parse_node(buf)
                except ValueError:
                    continue
                if nd.is_branch:
                    continue
                for k, v, _f in nd.records:
                    if len(k) > 4 and len(v) >= 16 and struct.unpack_from("<HH", k) == (0x30, 2):
                        did = struct.unpack_from("<Q", v, 8)[0]       # a (possibly deleted) subdirectory
                        if did not in self.directories():
                            self._older_dirs.setdefault(did, (tid, k[4:].decode("utf-16le", "replace")))
                        continue
                    f = self.file_record(k, v, tid, older=pb)
                    if f is None:
                        continue
                    sig = (f.name, f.size, tuple(f.extents))
                    if sig in live or sig in seen:
                        continue
                    seen.add(sig)
                    f.clock, f.page = clock, pb
                    f.notes.append(f"older copy of directory table {tid:#x} at block {pb:#x}")
                    out.append(f)
        self._older = out
        return out

    def directories(self):
        """{directory object id: (parent object id, name)} from the current tables' directory
        entries (entry type 2; in 3.14 the value's second u64 is the directory's object id, the
        first is 0: the two halves of the 128-bit file system id)."""
        if not hasattr(self, "_dirs"):
            out = {}
            for oid, ref in self.objects().items():
                if oid < 0x600:
                    continue
                try:
                    recs = list(self.walk(ref))
                except ValueError:
                    continue
                for k, v, _f in recs:
                    if len(k) > 4 and len(v) >= 16 and struct.unpack_from("<HH", k) == (0x30, 2):
                        out[struct.unpack_from("<Q", v, 8)[0]] = (oid, k[4:].decode("utf-16le", "replace"))
            self._dirs = out
        return self._dirs

    def path_of(self, parent: int, name: str) -> str:
        parts, d, n = [name], parent, 0
        dirs = dict(getattr(self, "_older_dirs", {}))     # deleted directories named by older pages
        dirs.update(self.directories())
        while d != 0x600 and n < 64:
            if d not in dirs:
                parts.append(f"$Orphan/dir-{d:#x}")
                break
            d, nm = dirs[d]
            parts.append(nm)
            n += 1
        return "/".join(reversed(parts))
