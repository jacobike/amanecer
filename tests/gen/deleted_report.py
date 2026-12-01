"""Small volumes with deleted files whose report fields are known: names from several scripts
(including characters outside the Basic Multilingual Plane), timestamps, and placement.

Each builder returns (bytes of the volume, expected) where expected maps a reported path to
(ident, size, first block, block count, {field: value}) as `amanecer undelete` should report it;
size and placement are None where the file system records none. Used by tests/test_undelete_report.py
and oracle/undelete.py (Python and Rust must give the same report).
"""
from __future__ import annotations

import struct

# 2012-07-10 12:34:56 local in FAT form; 2011-10-09T18:12:59Z and 2000-02-29T18:13:00Z as epoch seconds
FAT_DATE = (2012 - 1980) << 9 | 7 << 5 | 10
FAT_TIME = 12 << 11 | 34 << 5 | 28
CHANGED, MODIFIED, ACCESSED = 1_318_183_979, 951_847_980, 915_235_200


# -- ext2 --------------------------------------------------------------------------------------
def _entry(inode: int, record: int, kind: int, name: str) -> bytes:
    raw = name.encode("utf-8")
    e = bytearray(record)
    struct.pack_into("<IHBB", e, 0, inode, record, len(raw), kind)
    e[8:8 + len(raw)] = raw
    return bytes(e)


def _inode(mode: int, size: int, blocks=(), timed=True) -> bytes:
    x = bytearray(128)
    struct.pack_into("<HHI", x, 0, mode, 0, size)
    struct.pack_into("<H", x, 26, 1)
    for i, b in enumerate(blocks):
        struct.pack_into("<I", x, 40 + 4 * i, b)
    if timed:
        struct.pack_into("<IIII", x, 8, ACCESSED, CHANGED, MODIFIED, CHANGED)
    return bytes(x)


def ext2_removed_names():
    """An ext2 volume (4 KiB blocks, 128-byte inodes) after the ext2 driver removed files: entries
    merged into the previous entry's rec_len with their inode number kept (alpha, ledger) or cleared
    (Gefäß.txt, 北京.txt, the directory Orion), a second root block whose only entry has a cleared
    inode number (чай.txt), a deleted directory "dead" whose block map survives (서울.txt inside),
    and a free inode with its block map that no name refers to."""
    bs = 4096
    v = bytearray(1000 * bs)
    sb = bytearray(1024)
    struct.pack_into("<II", sb, 0, 8192, 1000)
    struct.pack_into("<III", sb, 20, 0, 2, 0)                  # first data block, log block size
    struct.pack_into("<I", sb, 32, 32768)
    struct.pack_into("<I", sb, 40, 8192)
    struct.pack_into("<H", sb, 56, 0xEF53)
    struct.pack_into("<I", sb, 96, 2)                          # directory entries carry a file type
    v[1024:2048] = sb
    struct.pack_into("<III", v, bs, 22, 21, 20)                # block bitmap, inode bitmap, inode table
    v[21 * bs:21 * bs + 2] = b"\xff\x0f"                       # inodes 1-12 in use
    v[22 * bs:22 * bs + 5] = b"\xff" * 5                       # blocks 0-39 in use

    def put(n, x):
        v[20 * bs + (n - 1) * 128:20 * bs + n * 128] = x
    put(2, _inode(0x41ED, 2 * bs, (30, 31), timed=False))
    put(12, _inode(0x81A4, 5, (33,), timed=False))
    put(13, _inode(0x81A4, 100, (40,)))
    put(14, _inode(0x81A4, 0))
    put(15, _inode(0x41ED, bs, (50,)))
    put(16, _inode(0x81A4, 50, (60,)))
    root = bytearray(b"".join((
        _entry(2, 12, 2, "."), _entry(2, 12, 2, ".."), _entry(12, 16, 1, "keep.txt"),
        _entry(13, 16, 1, "alpha"), _entry(14, 16, 1, "ledger"), _entry(0, 20, 1, "Gefäß.txt"),
        _entry(0, 20, 1, "北京.txt"), _entry(0, 16, 2, "Orion"), _entry(15, 12, 2, "dead"))))
    struct.pack_into("<H", root, 28, bs - 24)                  # keep.txt spans the rest of the block
    v[30 * bs:30 * bs + len(root)] = root
    v[31 * bs:32 * bs] = _entry(0, bs, 1, "чай.txt")
    v[33 * bs:33 * bs + 5] = b"keep\n"
    dead = _entry(15, 12, 2, ".") + _entry(2, 12, 2, "..") + _entry(0, bs - 24, 1, "서울.txt")
    v[50 * bs:50 * bs + len(dead)] = dead
    v[40 * bs:40 * bs + 100] = b"a" * 100
    v[60 * bs:60 * bs + 50] = b"b" * 50
    t = {"modified": "2000-02-29T18:13:00Z", "changed": "2011-10-09T18:12:59Z",
         "accessed": "1999-01-02T00:00:00Z", "deleted": "2011-10-09T18:12:59Z", "created": None}
    expected = {
        "/alpha": ("inode:13", 100, 40, 1, t),
        "$Orphan/inode-16": ("inode:16", 50, 60, 1, t),
        "/ledger": ("inode:14", 0, None, None, t),
        "/Gefäß.txt": ("inode:0", None, None, None, {}),
        "/北京.txt": ("inode:0", None, None, None, {}),
        "/чай.txt": ("inode:0", None, None, None, {}),
        "/dead/서울.txt": ("inode:0", None, None, None, {}),
    }
    return bytes(v), expected


# -- FAT32 -------------------------------------------------------------------------------------
def _lfn_checksum(short: bytes) -> int:
    c = 0
    for x in short[:11]:
        c = (((c & 1) << 7) | (c >> 1)) + x & 0xFF
    return c


def _short(name: bytes, cluster: int, size: int, deleted=True, attrs=0x20) -> bytes:
    e = bytearray(32)
    e[:11] = name
    if deleted:
        e[0] = 0xE5
    e[11] = attrs
    struct.pack_into("<BHHH", e, 13, 178, FAT_TIME, FAT_DATE, FAT_DATE)   # created .78 s past, accessed
    struct.pack_into("<HHHHI", e, 20, cluster >> 16, FAT_TIME, FAT_DATE, cluster & 0xFFFF, size)
    return bytes(e)


def _deleted_lfn(name: str, short: bytes) -> bytes:
    raw = (name + "\0").encode("utf-16-le")
    raw += b"\xff" * (-len(raw) % 26)
    ck = _lfn_checksum(short)
    parts = [raw[i:i + 26] for i in range(0, len(raw), 26)]
    return b"".join(b"\xe5" + p[:10] + bytes((15, 0, ck)) + p[10:22] + b"\0\0" + p[22:] for p in reversed(parts))


def fat32_names():
    """A FAT32 volume (512-byte sectors and clusters) whose root holds deleted files with long
    names from several scripts, one outside the Basic Multilingual Plane, and one short name only."""
    v = bytearray(4 << 20)
    v[510:512] = b"\x55\xaa"
    v[82:90] = b"FAT32   "
    struct.pack_into("<HBHB", v, 11, 512, 1, 32, 2)
    struct.pack_into("<III", v, 32, len(v) // 512, 64, 0)
    struct.pack_into("<I", v, 44, 2)
    heap = (32 + 2 * 64) * 512
    struct.pack_into("<II", v, 32 * 512 + 8, 0x0FFFFFFF, 0)    # root cluster 2: end of chain
    files = [("Gefäß.txt", 10), ("北京.txt", 11), ("חומוס.txt", 12), ("чай.txt", 13), ("𠮟🧩.txt", 14)]
    root = b""
    expected = {}
    for i, (name, cluster) in enumerate(files):
        short = b"FILE%d   TXT" % i
        root += _deleted_lfn(name, short) + _short(short, cluster, 300)
        expected[f"/{name}"] = (f"cluster:{cluster}", 300, (heap // 512) + cluster - 2, 1, {})
        v[heap + (cluster - 2) * 512:heap + (cluster - 2) * 512 + 300] = b"x" * 300
    root += _short(b"LEDGER  TXT", 20, 600)
    expected["/_EDGER.TXT"] = ("cluster:20", 600, heap // 512 + 18, 2, {})
    v[heap:heap + len(root)] = root
    t = {"created": "2012-07-10T12:34:57.78", "modified": "2012-07-10T12:34:56", "accessed": "2012-07-10"}
    for k in expected:
        expected[k] = expected[k][:4] + (t,)
    return bytes(v), expected


# -- exFAT -------------------------------------------------------------------------------------
def _set_checksum(ents: bytes) -> int:
    c = 0
    for i, x in enumerate(ents):
        if i in (2, 3):
            continue
        c = ((c >> 1) | ((c & 1) << 15)) + x & 0xFFFF
    return c


def _exfat_set(name: str, first: int, size: int) -> bytes:
    units = name.encode("utf-16-le")
    n_names = -(-len(units) // 30)
    e = bytearray(32 * (2 + n_names))
    e[0:2] = bytes((0x85, 1 + n_names))
    struct.pack_into("<H", e, 4, 0x20)
    stamp = FAT_DATE << 16 | FAT_TIME
    struct.pack_into("<IIIBBBBB", e, 8, stamp, stamp, stamp, 150, 0, 0x80 | 0x7C, 0x80 | 0x04, 0)
    e[32:36] = bytes((0xC0, 3, 0, len(units) // 2))                # NoFatChain; NameLength in UTF-16 units
    struct.pack_into("<IQ", e, 52, first, size)
    struct.pack_into("<Q", e, 40, size)
    for k in range(n_names):
        e[64 + 32 * k] = 0xC1
        part = units[30 * k:30 * k + 30]
        e[66 + 32 * k:66 + 32 * k + len(part)] = part
    struct.pack_into("<H", e, 2, _set_checksum(bytes(e)))
    for k in range(0, len(e), 32):
        e[k] &= 0x7F
    return bytes(e)


def exfat_names():
    """An exFAT volume (512-byte sectors and clusters) with deleted entry sets named with characters
    outside the Basic Multilingual Plane (NameLength counts UTF-16 code units) and times whose UTC
    offset is recorded (created, -1:00; modified, +1:00) or not (accessed)."""
    v = bytearray(4 << 20)
    v[3:11] = b"EXFAT   "
    v[510:512] = b"\x55\xaa"
    v[108:111] = bytes((9, 0, 1))
    heap = 88 * 512
    units = (len(v) - heap) // 512
    struct.pack_into("<QIIIII", v, 72, len(v) // 512, 24, 64, 88, units, 2)
    bitmap = bytearray(32)
    bitmap[0] = 0x81
    struct.pack_into("<IQ", bitmap, 20, 3, (units + 7) // 8)
    files = [("𠮟🧩.bin", 30, 700), ("서울.txt", 40, 100), ("𝔞" * 20 + ".txt", 50, 10)]
    body = bytes(bitmap) + b"".join(_exfat_set(n, c, s) for n, c, s in files)
    v[heap:heap + len(body)] = body
    struct.pack_into("<I", v, 24 * 512 + 2 * 4, 0x0FFFFFFF)
    for c in (2, 3):
        v[heap + 512 + (c - 2) // 8] |= 1 << ((c - 2) % 8)
    t = {"created": "2012-07-10T13:34:57.50Z", "modified": "2012-07-10T11:34:56.00Z",
         "accessed": "2012-07-10T12:34:56"}
    expected = {f"/{n}": (f"cluster:{c}", s, heap // 512 + c - 2, -(-s // 512), t) for n, c, s in files}
    return bytes(v), expected


# -- NTFS --------------------------------------------------------------------------------------
NTFS_FILETIME = 129_650_853_963_898_090          # 2011-11-06T20:36:36.3898090Z


def _resident(kind: int, value: bytes) -> bytes:
    length = (24 + len(value) + 7) & ~7
    a = bytearray(length)
    struct.pack_into("<IIBBHHH", a, 0, kind, length, 0, 0, 24, 0, 0)
    struct.pack_into("<IH", a, 16, len(value), 24)
    a[24:24 + len(value)] = value
    return bytes(a)


def _record(number: int, flags: int, attrs: list[bytes]) -> bytes:
    r = bytearray(1024)
    body = b"".join(attrs) + struct.pack("<I", 0xFFFFFFFF)
    r[56:56 + len(body)] = body
    r[:4] = b"FILE"
    struct.pack_into("<HH", r, 4, 48, 3)
    struct.pack_into("<HHHHII", r, 16, 1, 1, 56, flags, 56 + len(body) + 4, 1024)
    struct.pack_into("<I", r, 44, number)
    r[48:50] = b"\x07\x07"
    for slot, end in ((50, 512), (52, 1024)):
        r[slot:slot + 2] = r[end - 2:end]
        r[end - 2:end] = b"\x07\x07"
    return bytes(r)


def _file_name(name: str) -> bytes:
    units = name.encode("utf-16-le")
    v = bytearray(66) + units
    struct.pack_into("<Q", v, 0, 5 | 5 << 48)
    struct.pack_into("<QQQQ", v, 8, NTFS_FILETIME, NTFS_FILETIME + 1, NTFS_FILETIME + 2, NTFS_FILETIME + 3)
    v[64:66] = bytes((len(units) // 2, 1))
    return _resident(0x30, bytes(v))


def ntfs_resident():
    """An NTFS volume (4 KiB clusters, 1 KiB records, MFT at cluster 4) with deleted records whose
    content is resident: one whole and free, one that the $MFT bitmap marks in use again, one torn
    (a sector's update sequence number does not match), and one non-resident file."""
    v = bytearray(1 << 20)
    v[3:11] = b"NTFS    "
    struct.pack_into("<HB", v, 11, 512, 8)
    struct.pack_into("<QQQ", v, 40, 2048, 4, 2)
    v[64], v[68] = 0xF6, 0xF4
    v[510:512] = b"\x55\xaa"
    mft_data = bytearray(72)
    struct.pack_into("<IIB", mft_data, 0, 0x80, 72, 1)
    struct.pack_into("<H", mft_data, 32, 64)
    struct.pack_into("<QQQ", mft_data, 40, 16 * 4096, 16 * 4096, 16 * 4096)
    mft_data[64:67] = b"\x11\x10\x04"
    si = _resident(0x10, b"".join(struct.pack("<Q", NTFS_FILETIME + k) for k in range(4)) + bytes(16))
    records = {0: _record(0, 1, [bytes(mft_data), _resident(0xB0, b"\xff\xff\x02\x00")])}
    for n, name, data in ((16, "北京.txt", b"alpha"), (17, "𠮟🧩.txt", b"beta"), (18, "ledger.txt", b"three")):
        records[n] = _record(n, 0, [si, _file_name(name), _resident(0x80, data)])
    torn = bytearray(records[18])
    torn[510] ^= 1
    records[18] = bytes(torn)
    run = bytearray(72)
    struct.pack_into("<IIB", run, 0, 0x80, 72, 1)
    struct.pack_into("<H", run, 32, 64)
    struct.pack_into("<QQQ", run, 40, 8192, 6000, 6000)
    run[64:67] = b"\x11\x02\x40"                                 # two clusters at cluster 64
    records[19] = _record(19, 0, [si, _file_name("Gefäß.bin"), bytes(run)])
    for n, r in records.items():
        v[4 * 4096 + n * 1024:4 * 4096 + (n + 1) * 1024] = r
    t = {"created": "2011-11-06T20:36:36.3898090Z", "modified": "2011-11-06T20:36:36.3898091Z",
         "changed": "2011-11-06T20:36:36.3898092Z", "accessed": "2011-11-06T20:36:36.3898093Z"}
    expected = {
        "/北京.txt": ("mft:16", 5, None, None, t, "intact (resident)"),
        "/𠮟🧩.txt": ("mft:17", 4, None, None, t, "partial"),
        "/ledger.txt": ("mft:18", 5, None, None, t, "damaged"),
        "/Gefäß.bin": ("mft:19", 6000, 64, 2, t, "complete (unchecked)"),
    }
    return bytes(v), expected
