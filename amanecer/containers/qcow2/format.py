"""qcow2 structures (versions 2 and 3), from QEMU's docs/interop/qcow2.txt.

All integers are big-endian. The header at offset 0:
   0 magic "QFI\\xfb"          4 version (2 or 3)
   8 backing_file_offset      16 backing_file_size
  20 cluster_bits             24 size (virtual bytes)
  32 crypt_method             36 l1_size (entries)
  40 l1_table_offset          48 refcount_table_offset
  56 refcount_table_clusters  60 nb_snapshots    64 snapshots_offset
 version 3 only:
  72 incompatible_features (bit 0 dirty, 1 corrupt, 2 external data file, 3 compression type,
     4 extended L2)           80 compatible_features   88 autoclear_features
  96 refcount_order          100 header_length   104 compression_type (0 zlib/deflate, 1 zstd)
Header extensions follow (type, length, data padded to 8 bytes) up to the end of the cluster.

Two-level lookup: guest cluster c -> L1[c / l2_entries] -> L2 table -> L2[c % l2_entries].
  L1 entry: bits 9-55 L2 table offset, bit 63 COPIED.
  L2 entry, standard cluster: bits 9-55 host cluster offset, bit 0 "reads as zeros" (v3),
           bit 62 0, bit 63 COPIED.
  L2 entry, compressed cluster (bit 62 set): with x = 62 - (cluster_bits - 8), bits 0..x-1 the
           host byte offset of the compressed data, bits x..61 the number of additional 512-byte
           sectors it occupies beyond the first.
  Extended L2 (incompatible bit 4): 16-byte entries, the standard 8 bytes then a bitmap: bits
           0-31 subcluster allocated, 32-63 subcluster reads as zeros (32 subclusters per cluster).
Unallocated clusters (offset 0, no zero flag) come from the backing file, if any, else read zero.
Refcounts: refcount table entries point to refcount blocks of 2^refcount_order-bit counts, one
per host cluster.

Internal snapshots ("Snapshot table" in qcow2.txt): nb_snapshots entries from snapshots_offset, each
8-byte aligned:
   0 l1_table_offset (u64)   8 l1_size (u32)   12 id_str_size (u16)   14 name_size (u16)
  16 date_sec (u32)         20 date_nsec      24 vm_clock_nsec (u64)  32 vm_state_size (u32)
  36 extra_data_size (u32)  40 extra data: vm_state_size_large (u64), disk_size (u64, v3: the
     snapshot's virtual size), icount (u64); then the ID string, the name, padding to 8 bytes.
A snapshot's L1 table maps the guest as it was when the snapshot was taken; its clusters are
shared with the active state (refcount > 1) until either side writes them.

Encryption: crypt_method 1 (legacy AES-CBC) or 2 (LUKS, whose header the extension 0x0537be77
locates in the file); see crypto.py.
"""
from __future__ import annotations

import struct
from dataclasses import dataclass, field

MAGIC = b"QFI\xfb"
OFFSET_MASK = 0x00FFFFFFFFFFFE00
COPIED, COMPRESSED = 1 << 63, 1 << 62
INCOMPAT_DIRTY, INCOMPAT_CORRUPT, INCOMPAT_DATA_FILE, INCOMPAT_COMPRESSION, INCOMPAT_EXTL2 = (
    1, 2, 4, 8, 16)
EXT_BACKING_FORMAT, EXT_FEATURE_TABLE, EXT_DATA_FILE = 0xE2792ACA, 0x6803F857, 0x44415441
EXT_CRYPTO = 0x0537BE77
CRYPT_NONE, CRYPT_AES, CRYPT_LUKS = 0, 1, 2
MAX_SNAPSHOTS = 65536                   # QCOW_MAX_SNAPSHOTS in QEMU


@dataclass
class Header:
    valid: bool
    version: int = 0
    backing_file_offset: int = 0
    backing_file_size: int = 0
    cluster_bits: int = 16
    size: int = 0
    crypt_method: int = 0
    l1_size: int = 0
    l1_table_offset: int = 0
    refcount_table_offset: int = 0
    refcount_table_clusters: int = 0
    nb_snapshots: int = 0
    snapshots_offset: int = 0
    incompatible: int = 0
    refcount_order: int = 4
    header_length: int = 72
    compression_type: int = 0

    @property
    def cluster_size(self) -> int:
        return 1 << self.cluster_bits

    @property
    def extended_l2(self) -> bool:
        return bool(self.incompatible & INCOMPAT_EXTL2)

    @property
    def l2_entries(self) -> int:
        return self.cluster_size // (16 if self.extended_l2 else 8)


def parse_header(buf: bytes) -> Header:
    if len(buf) < 72 or buf[:4] != MAGIC:
        return Header(False)
    (ver, bfo, bfs, cb, size, crypt, l1n, l1o, rto, rtc, nsn, sno) = struct.unpack_from(">IQIIQIIQQIIQ", buf, 4)
    h = Header(ver in (2, 3) and 9 <= cb <= 21 and size > 0, ver, bfo, bfs, cb, size, crypt, l1n, l1o, rto, rtc,
               nsn, sno)
    if ver >= 3 and len(buf) >= 104:
        h.incompatible, = struct.unpack_from(">Q", buf, 72)
        h.refcount_order, h.header_length = struct.unpack_from(">II", buf, 96)
        if h.header_length > 104:
            h.compression_type = buf[104]
    if h.valid:
        need = -(-size // h.cluster_size)
        h.valid = l1n * h.l2_entries >= need and l1o % h.cluster_size == 0 and l1o > 0
    return h


@dataclass
class Qcow2Info:
    header: Header
    backing_file: str = ""
    backing_format: str = ""
    data_file: str = ""
    clusters: dict = field(default_factory=dict)      # guest cluster -> host offset (standard)
    compressed: dict = field(default_factory=dict)    # guest cluster -> (host offset, max length)
    zero: set = field(default_factory=set)
    partial: dict = field(default_factory=dict)       # guest cluster -> [(a, b)] allocated subclusters
    zero_partial: dict = field(default_factory=dict)  # guest cluster -> [(a, b)] explicit-zero subclusters
    l2_tables: list = field(default_factory=list)     # host offsets of L2 tables
    l2_unreadable: int = 0
    l2_unread: list = field(default_factory=list)     # host offsets of L2 tables the L1 names but that read as zeros
    refcounts: dict = field(default_factory=dict)     # host cluster index -> refcount (as far as readable)
    warnings: list = field(default_factory=list)
    crypto_header: tuple = ()                         # (offset, length) of the LUKS header in the file
    snapshots: list = field(default_factory=list)     # [Snapshot], as far as the table is readable
    snapshot: "Snapshot | None" = None                # the snapshot this parse reads (None: active state)
    snapshot_table: tuple = ()                        # (offset, length) of the snapshot table
    snapshots_unread: bool = False                    # the header counts snapshots, the table reads as zeros
    snapshot_pending: bool = False                    # a snapshot was asked for and its table is unread
    snapshot_l1_unread: bool = False                  # the snapshot's L1 table reads as zeros


@dataclass
class Snapshot:
    index: int
    id: str
    name: str
    l1_table_offset: int
    l1_size: int
    date_sec: int = 0
    date_nsec: int = 0
    vm_clock_nsec: int = 0
    vm_state_size: int = 0
    disk_size: int = 0                                # 0: not recorded (v2), the header's size applies
    icount: int | None = None

    def summary(self) -> dict:
        import datetime
        return dict(index=self.index, id=self.id, name=self.name, l1_table_offset=self.l1_table_offset,
                    l1_size=self.l1_size, virtual_size=self.disk_size or None,
                    date=datetime.datetime.fromtimestamp(self.date_sec, datetime.timezone.utc).isoformat()
                    if self.date_sec else None,
                    vm_clock_seconds=round(self.vm_clock_nsec / 1e9, 3), vm_state_size=self.vm_state_size)


def parse_snapshots(read, h: Header, warnings=None) -> tuple:
    """([Snapshot], table length) from the snapshot table (stops at the first malformed entry)."""
    out, p = [], h.snapshots_offset
    end = p                             # end of the last entry (its padding may lie past the file's end)
    if not h.nb_snapshots or not p or p % 8:
        return out, 0
    n = min(h.nb_snapshots, MAX_SNAPSHOTS)
    for i in range(n):
        e = read(p, 40)
        if len(e) < 40 or e.count(0) == 40:
            break                       # not mapped (yet): see snapshot_table_check
        l1o, l1n, idn, nmn, ds, dn, vmc, vms, exn = struct.unpack(">QIHHIIQII", e)
        need_l1 = -(-(-(-h.size // h.cluster_size)) // h.l2_entries)
        if exn > 1024 or exn % 8 or l1o % h.cluster_size or not l1o or l1o >= 1 << 44 or l1n > max(4 * need_l1, 64) \
                or idn > 1024 or nmn > 1024:
            if warnings is not None:
                warnings.append(f"snapshot table entry {i} is malformed; {i} of {h.nb_snapshots} read")
            break
        ex = read(p + 40, exn)
        txt = read(p + 40 + exn, idn + nmn)
        sn = Snapshot(i, txt[:idn].decode("utf-8", "replace"), txt[idn:].decode("utf-8", "replace"), l1o, l1n,
                      ds, dn, vmc, vms)
        if exn >= 8:
            sn.vm_state_size = max(vms, struct.unpack_from(">Q", ex, 0)[0])
        if exn >= 16:
            sn.disk_size, = struct.unpack_from(">Q", ex, 8)
        if exn >= 24:
            sn.icount, = struct.unpack_from(">q", ex, 16)
        out.append(sn)
        end = p + 40 + exn + idn + nmn
        p += -(-(40 + exn + idn + nmn) // 8) * 8
    return out, end - h.snapshots_offset


def snapshot_table_check(h: Header):
    """check(bytes) for the first snapshot table entry where the header says the table is: True if
    it is well formed (cluster-aligned L1 big enough for the disk, sane string and extra-data sizes,
    a printable ID), False if not, None for zeros."""
    cs, need = h.cluster_size, -(-h.size // h.cluster_size)

    def check(b: bytes):
        if b.count(0) == len(b):
            return None
        if len(b) < 40:
            return False
        l1o, l1n, idn, nmn, _ds, _dn, _vmc, _vms, exn = struct.unpack_from(">QIHHIIQII", b)
        if not l1o or l1o % cs or not 0 < l1n <= MAX_L1 or l1n * h.l2_entries < need or exn > 1024 or exn % 8:
            return False
        if not 0 < idn <= 64 or nmn > 1024 or 40 + exn + idn > len(b):
            return False
        ident = b[40 + exn:40 + exn + idn]
        return all(32 < c < 127 for c in ident)
    return check


def l1_table_check(h: Header, n: int):
    """check(bytes) for an L1 table: entries cluster-aligned with reserved bits clear, some in use."""
    cs = h.cluster_size

    def check(b: bytes):
        if b.count(0) == len(b):
            return None
        used = 0
        for j in range(min(n, len(b) // 8)):
            v, = struct.unpack_from(">Q", b, 8 * j)
            if not v:
                continue
            if v & 0x7F000000000001FF or (v & OFFSET_MASK) % cs:
                return False
            used += 1
        return used > 0
    return check


def select_snapshot(snaps: list, key) -> "Snapshot | None":
    """The snapshot named by ID or name (an ID match wins, as in qemu-img)."""
    key = str(key)
    for s in snaps:
        if s.id == key:
            return s
    for s in snaps:
        if s.name == key:
            return s
    return None


def _extensions(read, h: Header, info: Qcow2Info):
    off = h.header_length if h.version >= 3 else 72
    if off >= h.cluster_size:           # a header length past the first cluster leaves no room for any
        return
    buf = read(off, h.cluster_size - off)
    p = 0
    while p + 8 <= len(buf):
        t, ln = struct.unpack_from(">II", buf, p)
        if t == 0:
            break
        data = buf[p + 8:p + 8 + ln]
        if t == EXT_BACKING_FORMAT:
            info.backing_format = data.decode("utf-8", "replace")
        elif t == EXT_DATA_FILE:
            info.data_file = data.decode("utf-8", "replace")
        elif t == EXT_CRYPTO and len(data) >= 16:     # (a length running past the cluster cuts the data short)
            info.crypto_header = struct.unpack_from(">QQ", data, 0)
        p += 8 + -(-ln // 8) * 8


MAX_L1 = (32 << 20) // 8


def parse(read, snapshot=None) -> Qcow2Info:
    """Parse the active state, or with `snapshot` (an ID or name) that internal snapshot's L1."""
    h = parse_header(read(0, 4096))
    info = Qcow2Info(h)
    if not h.valid:
        return info
    cs = h.cluster_size
    if h.incompatible & INCOMPAT_DATA_FILE:
        info.warnings.append("guest data lives in an external data file; only metadata is in this file")
    if h.incompatible & INCOMPAT_DIRTY:
        info.warnings.append("dirty flag set (refcounts may be stale; lazy refcounts)")
    if h.incompatible & INCOMPAT_CORRUPT:
        info.warnings.append("image marked corrupt by its writer")
    info.snapshots, tlen = parse_snapshots(read, h, info.warnings)
    if tlen:
        info.snapshot_table = (h.snapshots_offset, tlen)
    # zeros, or a malformed first entry (read through a wrong placement): not read yet
    info.snapshots_unread = bool(h.nb_snapshots and not info.snapshots and h.snapshots_offset
                                 and (read(h.snapshots_offset, 40).count(0) == 40
                                      or snapshot_table_check(h)(read(h.snapshots_offset, 4096)) is False))
    l1_off, l1_size = h.l1_table_offset, h.l1_size
    if snapshot is not None:
        sn = select_snapshot(info.snapshots, snapshot)
        if sn is None and info.snapshots_unread:
            # The table is not mapped yet: read the active state for now (most clusters are shared),
            # and parse again once the table is placed.
            info.warnings.append(f"snapshot table not readable yet; the active state stands in for snapshot "
                                 f"{snapshot!r}")
            info.snapshot_pending = True
        elif sn is None:
            info.warnings.append(f"snapshot {snapshot!r} not in the snapshot table")
            h.valid = False
            return info
        else:
            info.snapshot, l1_off, l1_size = sn, sn.l1_table_offset, sn.l1_size
            if sn.disk_size:
                h.size = sn.disk_size
    elif info.snapshots:
        info.warnings.append(f"{len(info.snapshots)} internal snapshot(s) ("
                             + ", ".join(f"{s.id}:{s.name}" for s in info.snapshots[:8])
                             + "); the active state is read (--snapshot ID|NAME|all for the others)")
    if h.backing_file_offset and 0 < h.backing_file_size < 1024:
        info.backing_file = read(h.backing_file_offset, h.backing_file_size).decode("utf-8", "replace")
    _extensions(read, h, info)
    codec = "zstd" if h.compression_type == 1 else "deflate"
    x = 62 - (h.cluster_bits - 8)
    n_l2 = h.l2_entries
    esz = 16 if h.extended_l2 else 8
    sc = cs // 32
    need = -(-h.size // cs)
    n1 = min(l1_size, -(-need // n_l2))
    if n1 > MAX_L1:                     # qemu refuses L1 tables over 32 MiB
        info.warnings.append(f"L1 table of {n1} entries is implausible; only the first {MAX_L1} read")
        n1 = MAX_L1
    l1 = read(l1_off, 8 * n1)
    if info.snapshot is not None and n1 and l1.count(0) == len(l1):
        info.snapshot_l1_unread = True
    seen_l2 = set()
    l2chk = l2_table_check(h)
    for i in range(n1):
        e, = struct.unpack_from(">Q", l1, 8 * i)
        l2o = e & OFFSET_MASK
        if not l2o or l2o in seen_l2:   # an L2 table is never shared within the active L1
            continue
        seen_l2.add(l2o)
        info.l2_tables.append(l2o)
        raw = read(l2o, cs)
        if raw.count(0) == len(raw) or l2chk(raw) is False:
            # zeros, or malformed entries: read through a wrong placement (or not mapped yet)
            info.l2_unreadable += 1
            info.l2_unread.append(l2o)
            continue
        for j in range(n_l2):
            c = i * n_l2 + j
            if c >= need:
                break
            v, = struct.unpack_from(">Q", raw, esz * j)
            bm = struct.unpack_from(">Q", raw, esz * j + 8)[0] if h.extended_l2 else 0
            if v & COMPRESSED:
                ho = v & ((1 << x) - 1)
                nsec = (v >> x) & ((1 << (62 - x)) - 1)
                info.compressed[c] = (ho, (nsec + 1) * 512 - (ho & 511), codec)
                continue
            ho = v & OFFSET_MASK
            if h.extended_l2:
                alloc, zeros = bm & 0xFFFFFFFF, bm >> 32
                if ho and alloc:
                    info.clusters[c] = ho
                    if alloc != 0xFFFFFFFF:
                        info.partial[c] = _bits(alloc, sc)
                if zeros == 0xFFFFFFFF:
                    info.zero.add(c)
                elif zeros:
                    info.zero_partial[c] = _bits(zeros, sc)
            elif v & 1 and h.version >= 3:
                info.zero.add(c)
            elif ho:
                info.clusters[c] = ho
    if info.l2_unreadable:
        info.warnings.append(f"{info.l2_unreadable} L2 table(s) not readable yet")
    _refcounts(read, h, info)
    return info


def l2_table_check(h: Header):
    """check(bytes) for an L2 table at a place the L1 names: True if every entry is well formed
    (standard: cluster-aligned offset, reserved bits clear; compressed: COPIED clear, offset set) and
    at least four are in use; False if any is malformed; None for zeros (nothing stored there)."""
    cs, esz = h.cluster_size, 16 if h.extended_l2 else 8
    x = 62 - (h.cluster_bits - 8)
    need = h.l2_entries

    def check(b: bytes):
        if b.count(0) == len(b):
            return None
        used = 0
        for j in range(min(need, len(b) // esz)):
            v, = struct.unpack_from(">Q", b, esz * j)
            if not v:
                continue
            if v & COMPRESSED:
                if v >> 63 or not v & ((1 << x) - 1):
                    return False
            elif v & 0x3F000000000001FE or (v & OFFSET_MASK) % cs:
                return False
            used += 1
        return True if used >= 4 else None
    return check


def l2_table_prefilter(h: Header):
    """Cheap test of an L2 table's first eight entries (all well formed, one at least in use), for
    searching a host for an L2 table whose place is not yet known."""
    full = l2_table_check(h)
    return lambda b: any(b[:64]) and full(b[:64] + bytes(64)) is not False


def _bits(mask: int, unit: int) -> list:
    out, s = [], None
    for k in range(33):
        on = k < 32 and (mask >> k) & 1
        if on and s is None:
            s = k
        elif not on and s is not None:
            out.append((s * unit, k * unit))
            s = None
    return out


def _refcounts(read, h: Header, info: Qcow2Info):
    """Refcounts of host clusters, as far as the refcount blocks are readable; used to warn where
    the L2 tables and the refcounts disagree."""
    if not h.refcount_table_offset or h.refcount_order > 6:    # counts are 1 to 64 bits wide
        return
    cs, bits = h.cluster_size, 1 << h.refcount_order
    per_block = cs * 8 // bits
    rt = read(h.refcount_table_offset, min(h.refcount_table_clusters, 64) * cs)
    for i in range(len(rt) // 8):
        rb, = struct.unpack_from(">Q", rt, 8 * i)
        rb &= ~0x1FF
        if not rb:
            continue
        blk = read(rb, cs)
        if blk.count(0) == cs:
            continue
        if bits >= 8:
            vals = struct.unpack(f">{per_block}{ {8: 'B', 16: 'H', 32: 'I', 64: 'Q'}[bits] }", blk)
        else:                                   # sub-byte refcounts: least significant bits first
            per = 8 // bits
            vals = [(b >> (bits * j)) & ((1 << bits) - 1) for b in blk for j in range(per)]
        for k, r in enumerate(vals):
            if r:
                info.refcounts[i * per_block + k] = r
    if info.refcounts:
        bad = sum(1 for ho in info.clusters.values() if (ho // cs) not in info.refcounts)
        if bad:
            info.warnings.append(f"{bad} data cluster(s) have refcount 0 (image not cleanly closed, or "
                                 f"refcount blocks not readable)")
