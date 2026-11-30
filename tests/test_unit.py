"""Fast unit tests (no Docker). Run: python -m unittest discover -s tests"""
import hashlib
import os
import random
import struct
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from amanecer.containers.vhdx import format as vhdx          # noqa: E402
from amanecer.core import capacity                           # noqa: E402
from amanecer.core.image import CappedImage                  # noqa: E402
from amanecer.core.mapping import Extent, FileMap            # noqa: E402
from amanecer.fs import ntfs                                 # noqa: E402
from amanecer.mail.pst import rebuild as pst                 # noqa: E402

MiB = 1 << 20


class Mem:
    """In-memory image."""
    def __init__(self, b): self.b, self.size, self.path = bytes(b), len(b), "<mem>"
    def read(self, o, n):
        d = self.b[max(0, o):max(0, o) + n] if o >= 0 else b""
        return d + bytes(n - len(d))
    def find_all(self, needle, align=1, start=0, end=None):
        end = self.size if end is None else end
        i = self.b.find(needle, start, end)
        while i >= 0:
            if i % align == 0:
                yield i
            i = self.b.find(needle, i + 1, end)


class Procedural:
    """Large virtual image whose content is generated on demand.
    content(x) gives 4 KiB block x // 4096."""
    def __init__(self, size, content): self.size, self.content, self.path = size, content, "<proc>"
    def read(self, o, n):
        out = bytearray()
        pos = o
        while pos < o + n:
            blk, within = divmod(pos, 4096)
            take = min(4096 - within, o + n - pos)
            out += self.content(blk)[within:within + take]
            pos += take
        return bytes(out)


def rnd(seed):
    return b"".join(hashlib.sha256(f"{seed}:{i}".encode()).digest() for i in range(128))


class TestChecksums(unittest.TestCase):
    def test_crc32c_vector(self):
        self.assertEqual(vhdx.crc32c(b"123456789"), 0xE3069283)

    def test_pst_crc_matches_definition(self):
        # MS-PST CRC: reflected 0xEDB88320, init 0, no final xor
        def ref(b):
            c = 0
            for x in b:
                c ^= x
                for _ in range(8):
                    c = (c >> 1) ^ (0xEDB88320 if c & 1 else 0)
            return c
        for data in (b"", b"a", b"123456789", bytes(range(256))):
            self.assertEqual(pst.crc(data), ref(data))


class TestLinuxGuests(unittest.TestCase):
    def test_crc32c_raw_is_unfinalised(self):
        from amanecer.core.crc import crc32c, crc32c_raw
        self.assertEqual(crc32c_raw(0xFFFFFFFF, b"123456789") ^ 0xFFFFFFFF, crc32c(b"123456789"))

    def test_ext4_backup_groups(self):
        from amanecer.fs.ext4 import _is_backup_group
        self.assertEqual([g for g in range(60) if _is_backup_group(g)], [0, 1, 3, 5, 7, 9, 25, 27, 49])

    def test_ext_indirect_map_respects_file_size(self):
        from amanecer.fs.ext4 import Volume

        volume = Volume.__new__(Volume)
        volume.bs, volume.blocks, volume.base = 1024, 100, 0
        reads = []

        def read(offset, length):
            reads.append(offset)
            return struct.pack("<II", 30, 31).ljust(length, b"\0")

        volume.read = read
        inode = bytearray(128)
        struct.pack_into("<I", inode, 4, 12 * volume.bs + 1)
        struct.pack_into("<II", inode, 88, 20, 21)
        self.assertEqual(volume.block_map(12, inode), [(12, 1, 30)])
        self.assertEqual(reads, [20 * volume.bs])

    def test_xfs_extent_record(self):
        import struct
        from amanecer.fs.xfs import Volume
        off, blk, cnt = 12345, (3 << 20) | 777, 99
        l0 = (off << 9) | (blk >> 43)
        l1 = ((blk & ((1 << 43) - 1)) << 21) | cnt
        rec = struct.pack(">QQ", l0, l1)
        self.assertEqual(list(Volume._recs(rec, 0, 1)), [(off, blk, cnt, 0)])

    def test_refs_boot(self):
        import struct
        from amanecer.fs import refs
        b = bytearray(512)
        b[3:11], b[16:20] = b"ReFS\0\0\0\0", b"FSRS"
        struct.pack_into("<QII", b, 24, 1 << 21, 512, 8)
        b[40], b[41] = 3, 4
        r = refs.parse_boot(bytes(b))
        self.assertEqual((r.cluster, r.volume_size, r.version), (4096, 1 << 30, "3.4"))
        self.assertIsNone(refs.parse_boot(bytes(512)))


class TestNtfs(unittest.TestCase):
    def test_runlist(self):
        # 0x21: 1-byte length, 2-byte offset. run1: 0x18 clusters at 0x5634; run2: 0x10 at +(-0x10)
        data = bytes([0x21, 0x18, 0x34, 0x56, 0x21, 0x10, 0xF0, 0xFF, 0x01, 0x08, 0x00])
        self.assertEqual(ntfs.decode_runlist(data), [(0x18, 0x5634), (0x10, 0x5624), (0x08, None)])

    def test_runs_to_extents(self):
        ex = ntfs.runs_to_extents([(2, 10), (1, None)], 4096, 1000)
        self.assertEqual(ex, [(0, 8192, 1000 + 40960), (8192, 4096, None)])

    def test_runs_no_offset_reaches_are_holes(self):
        # a stale record: runs before the source (the volume starts one cluster in) and past 2^64
        ex = ntfs.runs_to_extents([(1, -1), (1, -2), (1, 1 << 52), (1, (1 << 52) - 2)], 4096, 4096)
        self.assertEqual([h for _v, _n, h in ex], [0, None, None, (1 << 64) - 4096])

    def test_attribute_header_cut_by_the_record_end(self):
        for nonresident in (0, 1):
            rec = bytearray(1024)
            rec[:4] = b"FILE"
            struct.pack_into("<HH", rec, 4, 48, 3)
            struct.pack_into("<HHII", rec, 20, 56, 0, 1024, 1024)
            struct.pack_into("<IIBBHHHIH", rec, 56, 0x80, 952, 0, 0, 24, 0, 0, 5, 24)
            rec[80:85] = b"whole"
            struct.pack_into("<IIB", rec, 1008, 0x80, 16, nonresident)
            r = ntfs.parse_record(bytes(rec))
            self.assertEqual([(a.type, a.value) for a in r.attrs], [(0x80, b"whole")])


class TestFileMap(unittest.TestCase):
    def test_read_and_overlap(self):
        img = Mem(bytes(range(256)) * 16)
        fm = FileMap(img, [Extent(0, 100, 1000), Extent(200, 50, 2000)])
        fm.add(Extent(50, 200, 0))          # overlaps both: only the gap [100, 200) is taken
        self.assertEqual([(e.file_offset, e.length) for e in fm.extents], [(0, 100), (100, 100), (200, 50)])
        self.assertEqual(fm.read(95, 10), img.read(1095, 5) + img.read(50, 5))
        self.assertEqual(fm.read(250, 4), bytes(4))
        self.assertEqual(fm.mapped(0, 300), 250)


class TestCapacity(unittest.TestCase):
    SIZE, REAL = 1024 * MiB, 256 * MiB

    def test_genuine(self):
        img = Procedural(self.SIZE, lambda b: rnd(b)[:4096])
        self.assertIsNone(capacity.detect(img).real_capacity)

    def test_wrap(self):
        R = self.REAL
        img = Procedural(self.SIZE, lambda b: rnd(b % (R // 4096))[:4096])
        rep = capacity.detect(img)
        self.assertEqual((rep.mode, rep.real_capacity), ("wrap", R))

    def test_discard_needs_allocation_evidence(self):
        R = self.REAL
        img = Procedural(self.SIZE, lambda b: rnd(b)[:4096] if b < R // 4096 else bytes(4096))
        self.assertEqual(capacity.detect(img).mode, "unknown")
        rep = capacity.detect(img, allocated=[(0, self.SIZE)])
        self.assertEqual(rep.mode, "discard")
        self.assertTrue(abs(rep.real_capacity - R) <= MiB)

    def test_capped_image(self):
        img = CappedImage(Mem(b"x" * 100), 60)
        self.assertEqual(img.read(50, 20), b"x" * 10 + bytes(10))
        self.assertEqual(img.read(70, 5), bytes(5))


def _block(bid, ib, payload):
    cb = len(payload)
    tot = (cb + 16 + 63) // 64 * 64
    body = payload + bytes(tot - 16 - cb)
    return body + struct.pack("<HHIQ", cb, pst.sig(ib, bid), pst.crc(payload), bid)


def _leaf(ptype, entries, cbent, ib, bid):
    body = b"".join(entries).ljust(488, b"\0") + bytes([len(entries), 488 // cbent, cbent, 0]) + bytes(4)
    return body + bytes([ptype, ptype]) + struct.pack("<HIQ", pst.sig(ib, bid), pst.crc(body), bid)


def _walk(f, ib, cbent):
    """Read all leaf entries of a rebuilt B-tree."""
    f.seek(ib)
    pg = f.read(512)
    ptype, rep = pg[496], pg[497]
    wsig, dcrc, bid = struct.unpack_from("<HIQ", pg, 498)
    assert ptype == rep and dcrc == pst.crc(pg[:496]) and wsig == pst.sig(ib, bid)
    cent, _m, width, level = pg[488:492]
    out = []
    for k in range(cent):
        e = pg[k * width:(k + 1) * width]
        if level == 0:
            out.append(e)
        else:
            out += _walk(f, struct.unpack_from("<Q", e, 16)[0], cbent)
    return out


class TestPstRebuild(unittest.TestCase):
    def test_rebuild_from_surviving_structures(self):
        size = 64 * 1024 * 8
        # A fixed seed: random filler can by chance hold a second block trailer with a wrong CRC.
        rng = random.Random(20261130)
        buf = bytearray(rng.randbytes(size))            # "encrypted" everywhere
        blocks = {}
        ib = 0x8000
        for i in range(60):                             # 60 surviving data blocks
            bid = 0x100 + 4 * i
            payload = rng.randbytes(100 + 37 * i)
            raw = _block(bid, ib, payload)
            buf[ib:ib + len(raw)] = raw
            blocks[bid] = (ib, len(payload))
            ib += len(raw)
        # one destroyed block: trailer present, CRC wrong
        bad = _block(0x900, ib, b"z" * 80)
        buf[ib:ib + len(bad)] = bad[:-16] + bad[-16:-12] + b"\0\0\0\0" + bad[-8:]
        # NBT leaf (older and newer copy of nid 0x21), BBT leaf with cRef
        ib = (ib + 1023) // 512 * 512
        nbt_old = [struct.pack("<QQQII", 0x21, 0x100, 0, 0, 0)]
        nbt_new = [struct.pack("<QQQII", 0x21, 0x104, 0, 0, 0), struct.pack("<QQQII", 0x42, 0x108, 0, 0x21, 0)]
        buf[ib:ib + 512] = _leaf(pst.PT_NBT, nbt_old, 32, ib, 0x2000)
        buf[ib + 512:ib + 1024] = _leaf(pst.PT_NBT, nbt_new, 32, ib + 512, 0x2004)
        ib0, cb0 = blocks[0x100]
        buf[ib + 1024:ib + 1536] = _leaf(pst.PT_BBT, [struct.pack("<QQHHI", 0x100, ib0, cb0, 7, 0)], 24, ib + 1024, 0x2008)
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "x.pst")
            with open(p, "wb") as f:
                f.write(buf)
            st = pst.rebuild(p, log=lambda *a: None)
            self.assertEqual(st["blocks"], 60)
            self.assertEqual(st["nodes"], 2)
            self.assertEqual(st["bad_crc_blocks"], 1)
            with open(p, "rb") as f:
                h = f.read(pst.HEADER_SIZE)
                self.assertEqual(h[:4], b"!BDN")
                self.assertEqual(struct.unpack_from("<I", h, 4)[0], pst.crc(h[8:8 + 471]))
                self.assertEqual(struct.unpack_from("<I", h, 524)[0], pst.crc(h[8:8 + 516]))
                nbt_bid, nbt_ib, bbt_bid, bbt_ib = struct.unpack_from("<QQQQ", h, 216)
                nbt = {struct.unpack_from("<Q", e)[0]: struct.unpack_from("<Q", e, 8)[0] for e in _walk(f, nbt_ib, 32)}
                self.assertEqual(nbt, {0x21: 0x104, 0x42: 0x108})      # newest page wins
                bbt = {struct.unpack_from("<Q", e)[0]: struct.unpack_from("<QHH", e, 8) for e in _walk(f, bbt_ib, 24)}
                self.assertEqual(len(bbt), 60)
                self.assertEqual(bbt[0x100], (ib0, cb0, 7))
                for b, (bi, cb) in blocks.items():
                    self.assertEqual(bbt[b][:2], (bi, cb))




def _encode(b, crypt=1, bid=0):
    from amanecer.mail.pst import crypt as c
    return c.permute_encode(bytes(b)) if crypt == 1 else c.cyclic(bytes(b), bid)


def _heap(allocs, client):
    """Single-block heap-on-node. allocs[0] is the client root (HID 0x20)."""
    body, offs = bytearray(12), []
    for x in allocs:
        offs.append(len(body))
        body += x
    offs.append(len(body))
    ibhnpm = len(body)
    body += struct.pack("<HH", len(allocs), 0) + struct.pack(f"<{len(offs)}H", *offs)
    struct.pack_into("<HBBI", body, 0, ibhnpm, 0xEC, client, 1 << 5)
    return bytes(body)


def _pc(props):
    """Property context. props: [(pid, ptype, bytes|int)]; bytes values go on the heap,
    or into a subnode when given as ("subnode", nid)."""
    allocs = [None, None]                       # 1: BTH header, 2: records
    recs = []
    for pid, ptype, val in sorted(props, key=lambda x: x[0]):
        if isinstance(val, int):
            recs.append(struct.pack("<HHI", pid, ptype, val))
        elif isinstance(val, tuple):
            recs.append(struct.pack("<HHI", pid, ptype, val[1]))
        else:
            allocs.append(val)
            recs.append(struct.pack("<HHI", pid, ptype, len(allocs) << 5))
    allocs[0] = struct.pack("<BBBBI", 0xB5, 2, 6, 0, 2 << 5)
    allocs[1] = b"".join(recs)
    return _heap(allocs, 0xBC)


def _recipient_tc(rows):
    """Table context with the recipient columns used by Outlook. rows: [(type, name, email)]."""
    u = lambda s: s.encode("utf-16-le")
    cols = [(0x67F2, 0x03, 0, 4, 0), (0x67F3, 0x03, 4, 4, 1), (0x0C15, 0x03, 8, 4, 2),
            (0x3001, 0x1F, 12, 4, 3), (0x39FE, 0x1F, 16, 4, 4)]
    allocs = [None, struct.pack("<BBBBI", 0xB5, 4, 4, 0, 0)]            # 1: TCINFO, 2: empty row index BTH
    rowbytes = b""
    for k, (rtype, name, email) in enumerate(rows):
        allocs.append(u(name)); hn = len(allocs) << 5
        allocs.append(u(email)); he = len(allocs) << 5
        rowbytes += struct.pack("<IIIII", k, 0, rtype, hn, he) + bytes([0b11111000])
    allocs.append(rowbytes)
    rows_hid = len(allocs) << 5
    tcinfo = struct.pack("<BB4HIII", 0x7C, len(cols), 20, 20, 20, 21, 2 << 5, rows_hid, 0)
    tcinfo += b"".join(struct.pack("<IHBB", (pid << 16) | pt, ib, cb, bit) for pid, pt, ib, cb, bit in cols)
    allocs[0] = tcinfo
    return _heap(allocs, 0x7C)


class TestRtf(unittest.TestCase):
    # [MS-OXRTFCP] 3.1.1 and 3.1.2
    V1 = bytes.fromhex("2d 00 00 00 2b 00 00 00 4c 5a 46 75 f1 c5 c7 a7 03 00 0a 00 72 63 70 67 31 32 35 42"
                       "32 0a f3 20 68 65 6c 09 00 20 62 77 05 b0 6c 64 7d 0a 80 0f a0")
    V2 = bytes.fromhex("1a 00 00 00 1c 00 00 00 4c 5a 46 75 e2 d4 4b 51 41 00 04 20 57 58 59 5a 0d 6e 7d 01 0e b0")

    def test_spec_vectors(self):
        from amanecer.mail.pst import rtf
        self.assertEqual(rtf.decompress(self.V1), b"{\\rtf1\\ansi\\ansicpg1252\\pard hello world}\r\n")
        self.assertEqual(rtf.decompress(self.V2), b"{\\rtf1 WXYZWXYZWXYZWXYZWXYZ}")
        with self.assertRaises(rtf.RtfError):
            rtf.decompress(self.V1[:12] + b"\0\0\0\0" + self.V1[16:])

    def test_html_deencapsulation(self):
        from amanecer.mail.pst import rtf
        src = (b"{\\rtf1\\ansi\\ansicpg1252\\fromhtml1 \\deff0{\\fonttbl{\\f0\\fswiss Arial;}}"
               b"{\\*\\htmltag19 <html>}{\\*\\htmltag50 <body>}\\htmlrtf {\\b \\htmlrtf0 "
               b"Caf\\'e9 {\\*\\htmltag84 <b>}bold\\u8212?{\\*\\htmltag92 </b>}\\htmlrtf }\\htmlrtf0 "
               b"\\htmlrtf\\par\\htmlrtf0{\\*\\htmltag58 </body>}{\\*\\htmltag27 </html>}}")
        self.assertEqual(rtf.extract(src), ("html", "<html><body>Caf\u00e9 <b>bold\u2014</b></body></html>"))

    def test_plain_rtf_text(self):
        from amanecer.mail.pst import rtf
        src = b"{\\rtf1\\ansi{\\fonttbl{\\f0 Arial;}}{\\colortbl;\\red0;}\\f0 Hello\\par World\\tab!}"
        self.assertEqual(rtf.extract(src), ("rtf", "Hello\r\nWorld\t!"))


class TestPstReader(unittest.TestCase):
    def _build(self, crypt):
        u = lambda s: s.encode("utf-16-le")
        F_NID, M_NID = 0x8022, 0x200024
        A_NID, E_NID, RT_NID, ATT2 = 0x8025, 0x8045, 0x692, 0x8065
        folder = _pc([(0x3001, 0x1F, u("Inbox"))])
        msg = _pc([(0x0037, 0x1F, u("\x01\x04RE: Budget")), (0x1000, 0x1F, u("See attached.")),
                   (0x1035, 0x1F, u("<abc@example.org>")), (0x0E06, 0x40, struct.pack("<Q", 133500000000000000)),
                   (0x1009, 0x102, TestRtf.V1)])
        att = _pc([(0x3707, 0x1F, u("budget.xlsx")), (0x3701, 0x102, b"PK\x03\x04 synthetic"), (0x3705, 0x03, 1)])
        emb_att = _pc([(0x3707, 0x1F, u("Fwd original")), (0x3705, 0x03, 5),
                       (0x3701, 0x0D, struct.pack("<II", E_NID, 0))])
        emb = _pc([(0x0037, 0x1F, u("Original message")), (0x1000, 0x1F, u("inner body"))])
        rtc = _recipient_tc([(1, "Ana Example", "ana@example.org"), (2, "Bo Example", "bo@example.org")])
        buf = bytearray(os.urandom(128 * 1024))
        pos = 0x1000

        def put(bid, payload, internal=False):
            nonlocal pos
            raw = _block(bid, pos, payload if internal else _encode(payload, crypt, bid))
            buf[pos:pos + len(raw)] = raw
            pos += len(raw)
        put(0x104, folder); put(0x108, msg); put(0x10C, att); put(0x110, rtc)
        put(0x114, emb_att); put(0x118, emb)
        # embedded message lives in the attachment's own subnode tree
        put(0x11E, struct.pack("<BBHI", 2, 0, 1, 0) + struct.pack("<QQQ", E_NID, 0x118, 0), internal=True)
        slb = struct.pack("<BBHI", 2, 0, 3, 0) + b"".join(struct.pack("<QQQ", *e) for e in sorted(
            [(A_NID, 0x10C, 0), (RT_NID, 0x110, 0), (ATT2, 0x114, 0x11E)]))
        put(0x122, slb, internal=True)
        pos = (pos + 511) // 512 * 512
        leaf = [struct.pack("<QQQII", F_NID, 0x104, 0, 0, 0), struct.pack("<QQQII", M_NID, 0x108, 0x122, F_NID, 0)]
        buf[pos:pos + 512] = _leaf(pst.PT_NBT, leaf, 32, pos, 0x2000)
        return buf, F_NID, M_NID

    def _check(self, crypt):
        from amanecer.mail.pst.reader import Pst, export
        buf, F_NID, M_NID = self._build(crypt)
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "x.pst")
            with open(p, "wb") as f:
                f.write(buf)
            pst.rebuild(p, crypt=crypt, log=lambda *a: None)
            r = Pst(p)
            self.assertEqual(r.folders()[F_NID][0], "Inbox")
            self.assertEqual(r.message_nids(), [M_NID])
            m = r.message(M_NID)
            r.close()
            st = export(p, os.path.join(d, "out"), log=lambda *a: None)
            files = sorted(os.path.relpath(os.path.join(a, f), os.path.join(d, "out"))
                           for a, _, fs in os.walk(os.path.join(d, "out")) for f in fs)
        self.assertEqual(m["subject"], "RE: Budget")
        self.assertEqual(m["body"], "See attached.")
        self.assertEqual(m["message_id"], "<abc@example.org>")
        self.assertEqual(m["delivered"].year, 2024)
        self.assertEqual([(x["type"], x["name"], x["email"]) for x in m["recipients"]],
                         [("To", "Ana Example", "ana@example.org"), ("Cc", "Bo Example", "bo@example.org")])
        a0, a1 = m["attachments"]
        self.assertEqual((a0["name"], a0["data"]), ("budget.xlsx", b"PK\x03\x04 synthetic"))
        self.assertEqual((a1["name"], a1["message"]["subject"], a1["message"]["body"]),
                         ("Fwd original", "Original message", "inner body"))
        self.assertEqual((st["messages"], st["attachments"], st["embedded_messages"], st["rtf_bodies"]), (1, 1, 1, 1))
        base = "Inbox/000001 RE_ Budget/"
        for f in ("headers.txt", "recipients.tsv", "body.txt", "body.rtf", "att00 budget.xlsx",
                  "att01 Fwd original.msg/headers.txt", "att01 Fwd original.msg/body.txt"):
            self.assertIn(base + f, files)

    def test_permute(self):
        self._check(1)

    def test_cyclic(self):
        self._check(2)


class TestPstCrypt(unittest.TestCase):
    def test_tables_from_spec(self):
        from amanecer.mail.pst import crypt as c
        # [MS-PST] 5.1: first entries of mpbbR, mpbbS, mpbbI
        self.assertEqual(list(c.R[:4]) + list(c.S[:4]) + list(c.I[:4]), [65, 54, 19, 98, 20, 83, 15, 86, 71, 241, 180, 230])
        x = bytes(range(256))
        self.assertEqual(c.cyclic(c.cyclic(x, 0xABCDE), 0xABCDE), x)
        self.assertNotEqual(c.cyclic(x, 1), x)


class TestContainerFormats(unittest.TestCase):
    """Parsers on in-memory headers built from the format specifications."""

    def test_vhd_dynamic_layout(self):
        from amanecer.containers.vhd import format as vf, plugin as vp
        bs, n = 2 * MiB, 4
        ft = bytearray(512)
        ft[:8] = b"conectix"
        struct.pack_into(">IIQI4s", ft, 8, 2, 0x10000, 512, 0, b"qemu")
        struct.pack_into(">QQ", ft, 40, n * bs, n * bs)
        struct.pack_into(">I", ft, 60, vf.TYPE_DYNAMIC)
        struct.pack_into(">I", ft, 64, vf.checksum(ft, 64))
        dh = bytearray(1024)
        dh[:8] = b"cxsparse"
        struct.pack_into(">QQIII", dh, 8, 0xFFFFFFFFFFFFFFFF, 1536, 0x10000, n, bs)
        struct.pack_into(">I", dh, 36, vf.checksum(dh, 36))
        bat = struct.pack(">4I", 4, vf.UNUSED, 4 + 1 + bs // 512, vf.UNUSED)
        f = bytes(ft) + bytes(dh) + bat.ljust(512, b"\xff")
        L = vp.layout(Mem(f + bytes(8 * MiB)).read)
        self.assertEqual((L.virtual_size, L.block_size), (n * bs, bs))
        self.assertEqual(L.blocks, {0: 4 * 512 + 512, 2: (5 + bs // 512) * 512 + 512})
        self.assertEqual(L.file_offset(2 * bs + 7), L.blocks[2] + 7)
        self.assertIsNone(L.file_offset(bs))
        bad = bytearray(ft); bad[100] ^= 1
        self.assertFalse(vf.parse_footer(bytes(bad)).valid)

    def test_vmdk_sparse_layout(self):
        from amanecer.containers.vmdk import plugin as mp
        gs, gtes, cap = 128, 512, 128 * 512 * 2                  # 2 grain tables' worth of sectors
        h = bytearray(512)
        struct.pack_into("<4sIIQQQQIQQQ", h, 0, b"KDMV", 1, 3, cap, gs, 1, 1, gtes, 2, 4, 128)
        h[73:77] = b"\n \r\n"
        f = bytearray(64 * 1024 * 4)
        f[:512] = h
        f[512:512 + 20] = b"# Disk DescriptorFile"
        struct.pack_into("<2I", f, 4 * 512, 8, 0)                # primary GD: GT0 at sector 8, GT1 absent
        struct.pack_into("<2I", f, 2 * 512, 8, 0)                # redundant GD
        struct.pack_into("<3I", f, 8 * 512, 128, 0, 256)          # grains 0 and 2
        L = mp.layout(Mem(bytes(f)).read)
        self.assertEqual((L.virtual_size, L.block_size), (cap * 512, gs * 512))
        self.assertEqual(L.blocks, {0: 128 * 512, 2: 256 * 512})
        self.assertIn("Disk DescriptorFile", L.details["descriptor"])

    def test_qcow2_layout(self):
        """v3 header, one L1 entry, an L2 table with a standard, a zero and a compressed cluster."""
        import zlib
        from amanecer.containers.qcow2 import plugin as qp
        from amanecer.containers.common.assemble import make_vreader
        cb, cs = 16, 1 << 16
        f = bytearray(8 * cs)
        struct.pack_into(">4sIQIIQIIQQIIQ", f, 0, b"QFI\xfb", 3, 0, 0, cb, 4 * cs, 0, 1, cs, 2 * cs, 1, 0, 0)
        struct.pack_into(">QQQII", f, 72, 0, 0, 0, 4, 112)
        struct.pack_into(">Q", f, cs, 3 * cs | 1 << 63)                    # L1[0] -> L2 at cluster 3
        struct.pack_into(">Q", f, 3 * cs, 4 * cs | 1 << 63)                # cluster 0 stored at 4
        struct.pack_into(">Q", f, 3 * cs + 8, 1)                          # cluster 1 reads as zeros
        data = (b"compressible synthetic text " * 3000)[:cs]
        co = zlib.compressobj(6, zlib.DEFLATED, -15)
        z = co.compress(data) + co.flush()
        ho = 5 * cs + 512
        f[ho:ho + len(z)] = z
        x = 62 - (cb - 8)
        nsec = (ho + len(z) - 1) // 512 - ho // 512
        struct.pack_into(">Q", f, 3 * cs + 16, 1 << 62 | nsec << x | ho)  # cluster 2 compressed
        f[4 * cs:5 * cs] = b"\x42" * cs
        fm = FileMap(Mem(bytes(f)), [Extent(0, len(f), 0)])
        L = qp.layout(fm.read)
        self.assertEqual((L.virtual_size, L.block_size, L.blocks, L.zero), (4 * cs, cs, {0: 4 * cs}, {1}))
        self.assertEqual(L.compressed[2][0], ho)
        v = make_vreader(fm, L)
        self.assertEqual(v(0, 4), b"\x42" * 4)
        self.assertEqual(v(2 * cs, cs), data)
        self.assertEqual(v(cs, 8), bytes(8))

    def test_vdi_layout(self):
        from amanecer.containers.vdi import plugin as dp
        bs = 1 << 20
        h = bytearray(512)
        h[:40] = b"<<< Synthetic VM Virtual Disk Image >>>\n"
        struct.pack_into("<II", h, 0x40, 0xBEDA107F, 0x00010001)
        struct.pack_into("<III", h, 0x48, 0x180, 1, 0)
        struct.pack_into("<II", h, 0x154, 512, 1024)
        struct.pack_into("<QIIII", h, 0x170, 4 * bs, bs, 0, 4, 2)
        h[0x188:0x198] = bytes(range(16))
        f = bytearray(1024 + 2 * bs)
        f[:512] = h
        struct.pack_into("<4I", f, 512, 1, 0xFFFFFFFF, 0, 0xFFFFFFFE)
        L = dp.layout(Mem(bytes(f)).read)
        self.assertEqual(L.blocks, {0: 1024 + bs, 2: 1024})
        self.assertEqual(L.virtual_size, 4 * bs)
        self.assertTrue(L.ids["vdi_uuid"])

    def test_vhdx_metadata_in_later_host_extent(self):
        sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "gen"))
        import diffgen
        from amanecer.containers.vhdx import plugin

        cluster = 64 << 10
        first_length = 5 * cluster
        first_host, second_host = MiB, 2 * MiB
        payload = b"synthetic guest data".ljust(MiB, b"\0")
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "split.vhdx")
            diffgen.write_vhdx(path, MiB, MiB, {0: (payload, None)})
            with open(path, "rb") as source:
                container = source.read()
        host = bytearray(second_host + len(container) - first_length)
        host[first_host:first_host + first_length] = container[:first_length]
        host[second_host:] = container[first_length:]
        hint = [(0, first_length, first_host),
                (first_length, len(container) - first_length, second_host)]
        free = [(host_offset, length) for _, length, host_offset in hint]
        recovered = plugin.reconstruct(Mem(bytes(host)), first_host, free, cluster, hint=hint, log=lambda *args: None)
        self.assertIsNotNone(recovered)
        self.assertEqual(recovered.file_size, len(container))
        self.assertTrue(recovered.fmap.read(0, recovered.file_size) == container)

    def test_vhdx_differencing_and_chain(self):
        """An .avhdx written from MS-VHDX by tests/gen/diffgen.py over a parent: sector bitmaps,
        parent locator linkage, and the merged guest."""
        sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "gen"))
        import diffgen
        from amanecer.containers.common import chain
        from amanecer.containers.vhdx.assemble import layout
        bs, vs = 2 * MiB, 4 * MiB
        parent = bytes(range(256)) * (vs // 256)
        with tempfile.TemporaryDirectory() as d:
            pdwg = diffgen.write_vhdx(os.path.join(d, "p.vhdx"), vs, bs, {0: (parent[:bs], None), 1: (parent[bs:], None)})
            child = bytearray(parent)
            child[4096:8192] = b"\x11" * 4096                         # block 0: sectors 8..15 changed
            loc = {"parent_linkage": "{" + str(pdwg) + "}", "relative_path": ".\\p.vhdx"}
            diffgen.write_vhdx(os.path.join(d, "c.avhdx"), vs, bs,
                               {0: (bytes(child[:bs]), [(4096, 8192)])}, True, loc, seed=2)
            from amanecer.core.image import Image
            imgs = [Image(os.path.join(d, n), "raw") for n in ("c.avhdx", "p.vhdx")]
            res = []
            for im in imgs:
                fm = FileMap(im, [Extent(0, im.size, 0)])
                res.append(chain.file_result(im, layout(fm.read)))
            self.assertEqual(res[0].layout.partial, {0: [(4096, 8192)]})
            layers = chain.build_chain(res[0], res[1:])
            self.assertEqual(layers[1][2], "vhdx_data_write_guid")
            cr = chain.ChainResult(layers)
            self.assertEqual(cr.virtual_reader()(0, vs), bytes(child))
            served, _z, _a, _b = cr.attribution()
            self.assertEqual(served, [4096, vs - 4096])
            for im in imgs:
                im.close()

    def test_vhdx_chain_tail_not_confirmed(self):
        """A differencing VHDX whose tail (the sector bitmap block) is not placed, or lies where
        nothing fixes its placement and holds another file's bitmap: no file read through the
        partially present block is called intact or complete."""
        sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "gen"))
        from unittest import mock
        import diffgen
        from amanecer.containers.common import chain
        from amanecer.containers.vhdx import plugin
        from amanecer.containers.vhdx.assemble import layout
        from amanecer.fs import files
        from amanecer.fs.guest import GuestFile
        bs, vs = 2 * MiB, 4 * MiB
        parent = bytes(range(256)) * (vs // 256)
        child = bytearray(parent)
        child[4096:8192] = b"\x11" * 4096
        block = bytearray(bs)                                          # sectors the child does not hold: zeros
        block[4096:8192] = child[4096:8192]
        with tempfile.TemporaryDirectory() as d:
            pdwg = diffgen.write_vhdx(os.path.join(d, "p.vhdx"), vs, bs, {0: (parent[:bs], None), 1: (parent[bs:], None)})
            loc = {"parent_linkage": "{" + str(pdwg) + "}", "relative_path": ".\\p.vhdx"}
            diffgen.write_vhdx(os.path.join(d, "c.avhdx"), vs, bs, {0: (bytes(block), [(4096, 8192)])}, True, loc, seed=2)
            with open(os.path.join(d, "p.vhdx"), "rb") as f:
                pfile = f.read()
            with open(os.path.join(d, "c.avhdx"), "rb") as f:
                cfile = f.read()
        tail = len(cfile) - MiB                                        # the sector bitmap block
        pim = Mem(pfile)
        pres = chain.file_result(pim, layout(FileMap(pim, [Extent(0, pim.size, 0)]).read))
        guest = [GuestFile("/kept.bin", 4096, [(0, 4096, 0)]), GuestFile("/changed.bin", 4096, [(0, 4096, 4096)]),
                 GuestFile("/other.bin", 4096, [(0, 4096, bs)])]
        truth = {"/kept.bin": bytes(child[:4096]), "/changed.bin": bytes(child[4096:8192]),
                 "/other.bin": bytes(child[bs:bs + 4096])}

        class Vol:
            def files(self):
                return guest

        def check(cres, vouched):
            cr = chain.ChainResult(chain.build_chain(cres, [pres]))
            self.assertEqual(len(cr.layers), 2)
            vread = cr.virtual_reader()
            with mock.patch.object(files, "open_volume", lambda vread, off: Vol()):
                got = {v.path: v.status for v in files.verdicts(cr, 0)}
            for g in guest:
                right = vread(g.extents[0][2], g.size) == truth[g.path]
                if got[g.path] in ("intact", "complete (unchecked)"):
                    self.assertTrue(right, g.path)
            self.assertEqual({p for p, s in got.items() if s == "complete (unchecked)"}, vouched)
            return got

        # the whole file where it belongs
        cim = Mem(cfile)
        whole = chain.file_result(cim, layout(FileMap(cim, [Extent(0, cim.size, 0)]).read))
        self.assertEqual(whole.layout.partial, {0: [(4096, 8192)]})
        check(whole, {"/kept.bin", "/changed.bin", "/other.bin"})

        # the tail placed where nothing confirms it, on another file's sector bitmap
        wrong = bytearray(cfile)
        wrong[tail:] = bytes(MiB)
        wrong[tail] = 0xFF                                             # sectors 0..7 instead of 8..15
        wim = Mem(wrong)
        res = chain.file_result(wim, layout(FileMap(wim, [Extent(0, wim.size, 0)]).read))
        self.assertEqual(res.layout.partial, {0: [(0, 4096)]})
        res.unconfirmed = [(tail, tail + MiB)]
        got = check(res, {"/other.bin"})
        self.assertEqual(got["/changed.bin"], "unconfirmed")
        self.assertEqual(got["/kept.bin"], "unconfirmed")

        # the tail not placed at all: the host holds the file's head and nothing else of it
        host = bytes(MiB) + cfile[:tail] + bytes(MiB)
        res = plugin.reconstruct(Mem(host), MiB, [(MiB, tail)], 4096, log=lambda *a: None)
        self.assertEqual(res.layout.details["bitmap_unknown"], [0])
        self.assertTrue(any("no placement found" in n for n in res.notes))
        check(res, {"/other.bin"})

    def test_vhdx_unreplayable_log_marks_older_version(self):
        """A VHDX whose header names a log (dirty) that holds no readable active sequence (the log
        region lost): its guest view may be an older version, which the layout and the file
        verdicts say ('intact (older version)'); with no log named, nothing is flagged."""
        sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "gen"))
        import uuid
        import diffgen
        from amanecer.containers.common import chain
        from amanecer.containers.vhdx.assemble import layout
        from amanecer.fs.files import newer_version_may_exist
        from amanecer.core.image import Image
        bs, vs = 2 * MiB, 4 * MiB
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "a.vhdx")
            diffgen.write_vhdx(p, vs, bs, {0: (bytes(range(256)) * (bs // 256), None)})
            with Image(p, "raw") as im:
                clean = chain.file_result(im, layout(FileMap(im, [Extent(0, im.size, 0)]).read))
                self.assertIsNone(newer_version_may_exist(clean))
            with open(p, "rb") as fh:
                f = bytearray(fh.read())
            info = vhdx.parse(lambda o, n: bytes(f[o:o + n]))
            for h in info.headers:
                hb = h.offset
                f[hb + 48:hb + 64] = uuid.uuid4().bytes_le          # LogGuid set: the log is dirty
                f[hb + 4:hb + 8] = bytes(4)
                struct.pack_into("<I", f, hb + 4, vhdx.crc32c(bytes(f[hb:hb + 4096])))
            lo, ll = info.current_header.log_offset, info.current_header.log_length
            f[lo:lo + ll] = bytes(ll)                                  # the log region destroyed
            with open(p, "wb") as fh:
                fh.write(f)
            with Image(p, "raw") as im:
                L = layout(FileMap(im, [Extent(0, im.size, 0)]).read)
                self.assertTrue(L.details["log_dirty"])
                dirty = chain.file_result(im, L)
                self.assertIn("could not be replayed", newer_version_may_exist(dirty))
                self.assertIn("could not be replayed", newer_version_may_exist(chain.ChainResult([(dirty, "a", "")])))

    def test_vhdx_log_replay(self):
        """Log entries built from MS-VHDX 2.3 (data and zero descriptors) are found, checked and
        replayed in sequence order; a stale entry of another log GUID is ignored."""
        import uuid
        from amanecer.containers.vhdx import format as vf, log as vlog
        guid, other = uuid.uuid4(), uuid.uuid4()

        def entry(seq, g, writes, zeros, tail=0):
            nd = len(writes) + len(zeros)
            hl = -(-(64 + 32 * nd) // 4096) * 4096
            e = bytearray(hl + 4096 * len(writes))
            e[:4] = b"loge"
            struct.pack_into("<IIQII", e, 8, len(e), tail, seq, nd, 0)
            e[32:48] = g.bytes_le
            k = 0
            for o, n in zeros:
                d = 64 + 32 * k; k += 1
                e[d:d + 4] = b"zero"
                struct.pack_into("<IQQQ", e, d + 4, 0, n, o, seq)
            for i, (o, data) in enumerate(writes):
                d = 64 + 32 * k; k += 1
                e[d:d + 4] = b"desc"
                struct.pack_into("<I", e, d + 4, struct.unpack_from("<I", data, 4092)[0])
                e[d + 8:d + 16] = data[:8]
                struct.pack_into("<QQ", e, d + 16, o, seq)
                s = hl + 4096 * i
                e[s:s + 4] = b"data"
                struct.pack_into("<I", e, s + 4, seq >> 32)
                e[s + 8:s + 4092] = data[8:4092]
                struct.pack_into("<I", e, s + 4092, seq & 0xFFFFFFFF)
            struct.pack_into("<I", e, 4, vf.crc32c(bytes(e)))
            return bytes(e)
        A, B = bytes(range(256)) * 16, b"\x5a" * 4096
        e1 = entry(7, guid, [(8192, A)], [(4096, 4096)])
        e2 = entry(8, guid, [(8192, B)], [])
        stale = entry(99, other, [(0, A)], [])
        log = bytearray(1 << 20)
        log[:len(e1)] = e1
        log[len(e1):len(e1) + len(e2)] = e2
        log[65536:65536 + len(stale)] = stale
        ents = vlog.find_entries(bytes(log), guid)
        seq = vlog.active_sequence(ents, len(log))
        self.assertEqual([e.sequence for e in seq], [7, 8])
        self.assertEqual(seq[0].writes[0], (8192, A))
        self.assertEqual(seq[0].zeros, [(4096, 4096)])
        self.assertEqual(seq[1].writes[0][1], B)
        bad = bytearray(log); bad[len(e1) + 100] ^= 1        # corrupt entry 8: sequence ends at 7
        self.assertEqual([e.sequence for e in vlog.active_sequence(vlog.find_entries(bytes(bad), guid), len(log))], [7])

    def test_stream_vmdk_fragmented(self):
        """A stream-optimized extent (VMware layout, tables at the end) split over two host
        fragments, the cut inside a grain: the walker joins the grain across the boundary."""
        import random
        import zlib
        from amanecer.containers.vmdk import plugin as mp
        R = random.Random(3)
        gs, ngr = 128, 24                                  # 64 KiB grains
        cap = gs * ngr
        h = bytearray(512)
        struct.pack_into("<4sIIQQQQIQQQ", h, 0, b"KDMV", 3, 0x30001, cap, gs, 1, 1, 512, 0, 0xFFFFFFFFFFFFFFFF, 2)
        h[73:77] = b"\n \r\n"
        struct.pack_into("<H", h, 77, 1)
        f = bytearray(h) + b"# Disk DescriptorFile\nCID=0badc0de\nparentCID=ffffffff\n".ljust(512, b"\0")
        grains = {}
        for g in range(ngr):
            data = (f"grain {g} ".encode() * 9000)[:gs * 512] if g % 3 else R.randbytes(gs * 512)
            grains[g] = data
            z = zlib.compress(data)
            f += (struct.pack("<QI", g * gs, len(z)) + z).ljust(-(-(12 + len(z)) // 512) * 512, b"\0")
        f += bytes(512)                                    # end-of-stream marker
        cut = (len(f) // 2) // 4096 * 4096
        while True:                                        # make the cut fall inside a grain
            off = 1024
            inside = False
            while off < len(f) - 512:
                lba, size = struct.unpack_from("<QI", f, off)
                end = off + -(-(12 + size) // 512) * 512
                if off < cut < end:
                    inside = True
                    break
                off = end
            if inside:
                break
            cut += 4096
        A, B = f[:cut], f[cut:]
        host = bytearray(R.randbytes(4096 * 8)) + A + bytearray(R.randbytes(4096 * 5)) + B + bytes(8192)
        img = Mem(bytes(host))
        res = mp.reconstruct(img, 4096 * 8, [], 4096, log=lambda *a: None)
        v = res.virtual_reader()
        for g in range(ngr):
            self.assertEqual(v(g * gs * 512, gs * 512), grains[g], f"grain {g}")
        self.assertEqual(res.layout.ids.get("vmdk_cid"), "0badc0de")

    def test_vmdk_grain_codec(self):
        import zlib
        from amanecer.containers.common import codec
        g = b"synthetic grain " * 4096
        z = zlib.compress(g)
        self.assertEqual(codec.inflate(struct.pack("<I", len(z)) + z + b"junk", "vmdk-grain", len(g)), g)
        self.assertIsNone(codec.inflate(struct.pack("<I", len(z)) + z[:-10], "vmdk-grain", len(g)))

    def test_wrap_aliases_in_search(self):
        R = 1 << 16
        phys = bytearray(R)
        phys[4096:4100] = b"MARK"
        img = CappedImage(Mem(bytes(phys) * 3), R, "wrap")
        self.assertEqual(list(img.find_all(b"MARK", align=512)), [4096, 4096 + R, 4096 + 2 * R])
        self.assertEqual(img.read(4096 + 2 * R, 4), b"MARK")
        disc = CappedImage(Mem(bytes(phys) * 3), R, "discard")
        self.assertEqual(list(disc.find_all(b"MARK", align=512)), [4096])



class TestHeaderlessAndRepair(unittest.TestCase):
    def test_block_size_inference(self):
        from amanecer.containers.common.guest import infer_block_size
        B = 32 * MiB
        # confirmed spans inside 32 MiB blocks, some crossing 16 MiB midpoints, none crossing 32 MiB
        spans = [(k * B + 1 * MiB, k * B + 30 * MiB) for k in range(6)]
        self.assertEqual(infer_block_size(spans), B)
        self.assertIsNone(infer_block_size(spans[:2]))           # too little evidence

    def test_headerless_ext_guest(self):
        """An ext4 guest whose container header and block table are gone: its non-zero 64 KiB blocks
        lie front to back between random bytes. Located by its superblock, every file reads back."""
        import random
        sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "fuzz"))
        import sparse
        from amanecer.containers.common import guest
        from amanecer.fs.guest import open_volume
        corpus = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fuzz", "corpus")
        with open(os.path.join(corpus, "ext4.raw.seed"), "rb") as f:
            size, segs = sparse.unpack(f.read())
        src = sparse.SparseImage(size, segs)

        def contents(read, vol):
            return {g.path: b"".join(read(h, n) for _o, n, h in g.extents if h is not None) for g in vol.files()}
        want = contents(src.read, open_volume(src.read, 0))
        R, B = random.Random(1), 64 << 10
        host = bytearray(R.randbytes(2 * MiB))
        for k in range(-(-size // B)):
            if any(src.read(k * B, B)):
                host += src.read(k * B, B)
        host += R.randbytes(MiB)
        img = Mem(bytes(host))
        res = guest.recover_headerless(img, [(0, img.size)], 4096, log=lambda *a: None)
        self.assertEqual([r.layout.details["guest_fs"] for r in res], ["ext4"])
        v = res[0].virtual_reader()
        self.assertGreater(len(want), 10)
        self.assertEqual(contents(v, open_volume(v, res[0].guest_volumes[0])), want)

    def test_stripe_patterns(self):
        sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "gen"))
        import encrypt_stripes as es
        n = 100 * MiB
        self.assertEqual(es.ranges("head:1M", n), [(0, MiB)])
        self.assertEqual(sum(ln for _o, ln in es.ranges("dot:1M:4M", n)), 25 * MiB)
        self.assertEqual(len(es.ranges("spread:4:1M", n)), 4)
        self.assertEqual(es.ranges("growing:1M", 20 * MiB)[:3], [(0, MiB), (2 * MiB, MiB), (5 * MiB, MiB)])
        r = es.ranges("random:64K:0.1", n, seed=3)
        self.assertGreaterEqual(sum(ln for _o, ln in r), 0.1 * n)

    def test_ciphertext_like(self):
        import random
        from amanecer.core import entropy
        R = random.Random(1)
        text = (b"The quarterly report lists every budget line and outcome. " * 80)[:4096]
        self.assertFalse(entropy.ciphertext_like(text))
        self.assertTrue(entropy.ciphertext_like(R.randbytes(4096)))
        striped = bytearray(text)
        striped[1000:1064] = R.randbytes(64)                     # a 64-byte stripe inside text
        self.assertTrue(entropy.ciphertext_like(bytes(striped)))
        self.assertFalse(entropy.ciphertext_like(bytes(4096)))

    def test_bat_entry_checks(self):
        from amanecer.containers.repair import _bat_entry_ok
        fsize = 100 * MiB
        self.assertTrue(_bat_entry_ok((8 << 20) | 6, fsize))
        self.assertTrue(_bat_entry_ok(2, fsize))                  # zero block, no offset
        self.assertFalse(_bat_entry_ok((8 << 20) | 6 | (1 << 7), fsize))   # reserved bit
        self.assertFalse(_bat_entry_ok((200 << 20) | 6, fsize))   # past the end of the file
        self.assertFalse(_bat_entry_ok(4, fsize))                 # undefined state

    def test_checksums_cover_file(self):
        import io
        import zipfile
        from amanecer.fs.files import checksums_cover_file
        bio = io.BytesIO()
        with zipfile.ZipFile(bio, "w", zipfile.ZIP_DEFLATED) as z:
            z.writestr("a.xml", "<a>" + "x" * 5000 + "</a>")
            z.writestr("b.xml", "<b/>")
        data = bio.getvalue()
        self.assertTrue(checksums_cover_file("docx", data))
        bad = bytearray(data)
        bad[40] ^= 1
        self.assertFalse(checksums_cover_file("docx", bytes(bad)))
        self.assertFalse(checksums_cover_file("docx", data + b"junk"))
class TestFatAndWeak(unittest.TestCase):
    def test_lfn_checksum(self):
        from amanecer.fs import fat
        # long-name checksum per the FAT specification: rotate right, add each 8.3 byte
        c = 0
        for x in b"README  TXT":
            c = ((c >> 1) | ((c & 1) << 7)) + x & 0xFF
        self.assertEqual(fat.lfn_checksum(b"README  TXT"), c)

    def test_exfat_entry_set_checksum_skips_its_own_field(self):
        from amanecer.fs import fat
        e = bytearray(64); e[0] = 0x85; e[1] = 1; e[32] = 0xC0
        c = fat.entry_set_checksum(bytes(e))
        e[2:4] = b"\xff\xff"
        self.assertEqual(fat.entry_set_checksum(bytes(e)), c)

    def test_weak_anchors_cannot_accept_or_confirm(self):
        from amanecer.containers.common.assemble import Assembler
        self.assertLess(Assembler.WEAK_CAP, Assembler.MIN_ACCEPT)
        self.assertLess(Assembler.WEAK_CAP, Assembler.MIN_SUPPORT)


if __name__ == "__main__":
    unittest.main()
