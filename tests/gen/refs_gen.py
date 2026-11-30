"""Minimal synthetic ReFS 3.x volumes for the parser tests and fuzz seeds (no Windows image needed).

Writes only the structures amanecer/fs/refs.py reads, laid out as Windows 11 (ReFS 3.14) lays them
out on the volumes described in research/validation.md: volume header, superblock at
block 30 and two copies near the end, two checkpoints, a container table with the doubled virtual
slot size, the three allocators, the object table, directory tables with file records whose data
stream is an embedded stream node of 24-byte extent records, and (optionally) an older copy of a
directory page that still lists a file deleted since.

    from refs_gen import build
    img, truth = build()            # bytes of a 32 MiB volume, dict of what it contains
"""
from __future__ import annotations

import struct

CL = 4096
PAGE_BLOCKS = 4                     # 16 KiB pages on 4 KiB clusters
CONT = 256                          # container: 256 blocks (1 MiB); virtual slot = 512 blocks
SHIFT = 9


def _node(records, flags=2, level=0, raw=False, hdr_gap=0x28):
    """Node bytes starting with the u32 node-header offset. records: [(key, value, rflags)] or,
    with raw=True, [bytes] stream records."""
    nh = hdr_gap
    body, offs = b"", []
    pos = 32
    for r in records:
        if raw:
            rec = r
        else:
            k, v, rf = r
            rec = struct.pack("<IHHHHH", 16 + len(k) + len(v), 16, len(k), rf, 16 + len(k), len(v)) + b"\0\0" + k + v
        offs.append(pos)
        body += rec
        pos += len(rec)
    ros = pos
    arr = b"".join(struct.pack("<I", o | 0xFFFF0000) for o in offs)
    hdr = struct.pack("<IIIBBHIIII", 32, ros, 0, level, flags, 0, ros, len(offs), ros + len(arr), 0)
    return struct.pack("<I", nh) + bytes(nh - 4) + hdr + body + arr


def _ref(vblocks):
    vb = list(vblocks) + [0] * (4 - len(vblocks))
    return struct.pack("<QQQQ", *vb) + bytes(16)


class Vol:
    def __init__(self, nblocks=8192):
        self.n = nblocks
        self.buf = bytearray(nblocks * CL)
        self.cont = {}                         # slot -> physical start
        self.used = bytearray(nblocks)         # 1 = in use (truth)
        self.clock = 10

    def v2p(self, vb):
        s, o = vb >> SHIFT, vb & ((1 << SHIFT) - 1)
        return vb if s < 2 else self.cont[s] + o

    def put(self, pblock, data):
        self.buf[pblock * CL:pblock * CL + len(data)] = data

    def use(self, pblock, n=1):
        for b in range(pblock, pblock + n):
            self.used[b] = 1

    def page(self, vblock, table_id, node, clock=None, use=True):
        vbs = [vblock + i for i in range(PAGE_BLOCKS)]
        h = bytearray(0x50)
        h[0:4] = b"MSB+"
        struct.pack_into("<I", h, 4, 2)
        struct.pack_into("<Q", h, 0x10, self.clock if clock is None else clock)
        struct.pack_into("<4Q", h, 32, *vbs)
        struct.pack_into("<Q", h, 0x48, table_id)
        data = bytes(h) + node
        assert len(data) <= PAGE_BLOCKS * CL, len(data)
        data += bytes(PAGE_BLOCKS * CL - len(data))
        for i, vb in enumerate(vbs):
            self.put(self.v2p(vb), data[i * CL:(i + 1) * CL])
            if use:
                self.use(self.v2p(vb))
        return vbs


def file_value(fid, size, runs, alloc=None):
    """Directory entry value of a file: embedded node, header data at 0x28, one $DATA attribute
    whose value is an embedded stream node of extent records (vcn, vlcn, count)."""
    recs = [struct.pack("<QHHQI", vlcn, 0x40, 0x18, vcn, n) for vcn, vlcn, n in runs]
    stream = _node(recs, flags=6, raw=True, hdr_gap=0x88)
    akey = struct.pack("<IIHHH", 0x28, 0, 2, 0x8000, 0x80) + bytes(26)
    attrs = [(akey, stream, 1)]
    hdr = bytearray(0x80)
    struct.pack_into("<QQ", hdr, 40, fid, size)
    struct.pack_into("<Q", hdr, 56, alloc if alloc is not None else size)
    nd = _node(attrs, flags=2, hdr_gap=0x28 + 0x80)
    return nd[:4] + bytes(0x24) + bytes(hdr) + nd[0x28 + 0x80:]


def entry_key(kind, name):
    return struct.pack("<HH", 0x30, kind) + name.encode("utf-16le")


def build(deleted_older=True, files=None, seed=1):
    """(image bytes, truth dict)."""
    import random
    R = random.Random(seed)
    v = Vol()
    nb = v.n
    # containers: slot s (s >= 2) -> physical (s - 2) * CONT, except the first two slots' blocks
    for s in range(2, 2 + nb // CONT):
        v.cont[s] = (s - 2) * CONT
    v.use(0, 31)                       # boot area .. superblock
    v.use(nb - 3, 3)
    meta_slot = 2 + 4                  # metadata lives in physical container 4 (blocks 1024..1279)
    meta_v = meta_slot << SHIFT
    nextv = [meta_v]

    def alloc_page():
        x = nextv[0]
        nextv[0] += PAGE_BLOCKS
        return x

    files = files or [("vm", "disk.vhdx", [(0, 2000, 40), (40, 3000, 24)]),     # (dir, name, [(vcn, phys, n)])
                      ("vm", "live.vhdx", [(0, 2500, 16)]),
                      (None, "note.txt", [(0, 2600, 2)])]
    deleted = ("vm", "gone.vhd", [(0, 4100, 32), (32, 4200, 8)])

    def to_v(pblock):
        s = pblock // CONT + 2
        return (s << SHIFT) + pblock % CONT

    truth = {"files": [], "deleted": [], "cluster": CL, "nblocks": nb}

    def file_entry(name, runs, fid):
        vr = [(vcn, to_v(p), n) for vcn, p, n in runs]
        size = sum(n for _v, _p, n in runs) * CL - 100
        return (entry_key(1, name), file_value(fid, size, vr), 1), size

    dirs = {"vm": 0x701}
    root_recs = [(entry_key(2, "vm"), bytes(8) + struct.pack("<Q", 0x701) + bytes(56), 0)]
    vm_recs = []
    for i, (d, name, runs) in enumerate(files):
        rec, size = file_entry(name, runs, 0x100 + i)
        (vm_recs if d == "vm" else root_recs).append(rec)
        for _vcn, p, n in runs:
            v.use(p, n)
        truth["files"].append(dict(path=(d + "/" if d else "") + name, size=size,
                                   extents=[(vcn * CL, n * CL, p * CL) for vcn, p, n in runs]))
    # deleted file's data: on disk (bytes) but free; its record survives in an older vm page
    for _vcn, p, n in deleted[2]:
        for b in range(p, p + n):
            v.put(b, (b"deleted-%d|" % b) * (CL // 16))
    drec, dsize = file_entry(deleted[1], deleted[2], 0x200)
    truth["deleted"].append(dict(path="vm/" + deleted[1], size=dsize,
                                 extents=[(vcn * CL, n * CL, p * CL) for vcn, p, n in deleted[2]]))
    for (d, name, runs) in files:
        for _vcn, p, n in runs:
            for b in range(p, p + n):
                v.put(b, (b"%s-%d|" % (name.encode(), b)).ljust(32, b".") * (CL // 32))
    # directory tables
    root_v, vm_v = alloc_page(), alloc_page()
    v.page(root_v, 0x600, _node(sorted(root_recs, key=lambda r: r[0])))
    v.page(vm_v, 0x701, _node(sorted(vm_recs, key=lambda r: r[0])))
    if deleted_older:                  # an older vm page with the deleted file, in free blocks
        old_v = alloc_page()
        v.page(old_v, 0x701, _node(sorted(vm_recs + [drec], key=lambda r: r[0])), clock=5, use=False)
        truth["older_page"] = v.v2p(old_v)
    # object table
    obj_recs = []
    for oid, ref_v in ((0x600, root_v), (0x701, vm_v)):
        val = bytearray(80)
        val[32:80] = _ref([ref_v + i for i in range(PAGE_BLOCKS)])
        obj_recs.append((struct.pack("<QQ", 0, oid), bytes(val), 0))
    obj_v = alloc_page()
    v.page(obj_v, 0x2, _node(obj_recs))
    # container table at virtual (= physical) blocks 512.. (slot 1, identity mapped)
    crecs = []
    for s, start in sorted(v.cont.items()):
        val = bytearray(160)
        struct.pack_into("<Q", val, 0, s)
        struct.pack_into("<QQ", val, 144, start, CONT)
        crecs.append((struct.pack("<QQ", s, 0), bytes(val), 0))
    cont_v = 512
    v.page(cont_v, 0xB, _node(crecs))
    # allocators: the medium allocator over the whole volume (container 4 handed to the container
    # allocator, shown all used), container allocator rows for container 4
    alloc_v = [alloc_page() for _ in range(3)]
    meta_p = v.v2p(meta_v)
    for i in range(nextv[0] - meta_v):
        v.use(meta_p + i)
    if deleted_older:
        for i in range(PAGE_BLOCKS):
            v.used[truth["older_page"] + i] = 0

    def row(start, n, used):
        ones = sum(used[start:start + n])
        if ones in (0, n) and n > 0 and start % CONT == 0 and n % CONT == 0 and n > CONT:
            return (struct.pack("<QQ", start, n),
                    struct.pack("<QQHHHH", start, n, 0xFFFF if ones == 0 else 0, 2, 0x200,
                                0 if ones == 0 else 0xFFFF), 0)
        bm = bytearray((n + 7) // 8)
        for b in range(n):
            if used[start + b]:
                bm[b >> 3] |= 1 << (b & 7)
        return (struct.pack("<QQ", start, n),
                struct.pack("<QQHHHH", start, n, min(n - ones, 0xFFFF), 1, 0x218, min(ones, 0xFFFF)) + bytes(bm), 0)

    # the checkpoints and superblocks
    ck_blocks = (40, nb - 40)
    for b in ck_blocks:
        v.use(b)
    # Windows reports a range handed to the container or small allocator as used as a whole
    # (FSCTL_GET_VOLUME_BITMAP on the Windows-made volumes), and so does the medium allocator
    used_fine = bytes(v.used)
    v.use(meta_p, CONT)
    v.use(28, 4)
    used_view = bytes(v.used)
    med = []
    free_run = (17 * CONT, 14 * CONT)          # one summary row without a bitmap (all free)
    assert not any(used_view[free_run[0]:sum(free_run)])
    for c in range(0, nb, CONT):
        if free_run[0] <= c < sum(free_run):
            if c == free_run[0]:
                med.append((struct.pack("<QQ", *free_run), struct.pack("<QQHHHH", *free_run, min(free_run[1], 0xFFFF), 2, 0x200, 0), 0))
            continue
        if c == meta_p:
            med.append((struct.pack("<QQ", c, CONT), struct.pack("<QQHHHH", c, CONT, 0, 2, 0x200, 0xFFFF), 0))
        else:
            med.append(row(c, CONT, used_view))
    v.page(alloc_v[0], 0x21, _node(med))
    v.page(alloc_v[1], 0x20, _node([row(meta_p, CONT, used_fine)]))
    v.page(alloc_v[2], 0x22, _node([row(28, 4, used_fine)]))
    refs = [None] * 13
    refs[0] = obj_v
    refs[1], refs[2], refs[12] = alloc_v
    refs[7] = refs[8] = cont_v
    for i in (3, 4, 5, 6, 9, 10, 11):
        refs[i] = obj_v if i == 5 else None
    for clk, b in zip((20, 19), ck_blocks):
        ck = bytearray(CL)
        ck[0:4] = b"CHKP"
        struct.pack_into("<Q", ck, 32, b)
        struct.pack_into("<HH", ck, 0x50, 3, 14)
        struct.pack_into("<Q", ck, 0x60, clk)
        struct.pack_into("<II", ck, 0x90, 13, 0xA8)
        for i in range(13):
            o = 0x110 + 0x30 * i
            struct.pack_into("<I", ck, 0xA8 + 4 * i, o)
            r = refs[i]
            ck[o:o + 48] = _ref([r + j for j in range(PAGE_BLOCKS)] if r is not None else [0])
        v.put(b, bytes(ck))
    for sb in (30, nb - 3, nb - 2):
        s = bytearray(CL)
        s[0:4] = b"SUPB"
        struct.pack_into("<Q", s, 32, sb)
        struct.pack_into("<II", s, 0x70, 0xC0, 2)
        struct.pack_into("<QQ", s, 0xC0, *ck_blocks)
        v.put(sb, bytes(s))
    bs = bytearray(512)
    bs[3:11] = b"ReFS\0\0\0\0"
    bs[16:20] = b"FSRS"
    struct.pack_into("<QII", bs, 24, nb * CL // 512, 512, CL // 512)
    bs[40], bs[41] = 3, 14
    struct.pack_into("<QQ", bs, 56, 0x1234, CONT * CL)
    v.put(0, bytes(bs))
    v.buf[-512:] = bs
    truth["used"] = used_view
    return bytes(v.buf), truth
