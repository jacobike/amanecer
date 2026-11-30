"""Layouts of containers and volumes not written by the project's generator (Windows-written VHDs and VHDXs
from the dfvfs test data, vendor cloud images; see research/validation.md). Each is
built here as a small synthetic case: no external data."""
import os
import struct
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from amanecer.containers.vhd import format as vhdfmt, plugin as vhdplugin  # noqa: E402
from amanecer.fs import anchors, ntfs  # noqa: E402

CL = 4096


def fname(parent: int, name: str) -> ntfs.Attr:
    v = parent.to_bytes(6, "little") + bytes(58) + bytes([len(name), 1]) + name.encode("utf-16-le")
    return ntfs.Attr(ntfs.AT_FILE_NAME, "", True, v)


def rec(n, attrs, is_dir=False):
    return ntfs.FileRecord(n * 1024, n, 1 | (2 if is_dir else 0), True, is_dir, 0, attrs, False)


class FakeVolume(ntfs.GuestVolume):
    """A GuestVolume over given records, with a 4 KiB cluster and 4 KiB index buffers."""

    def __init__(self, recs, disk=b""):
        self.recs, self.base, self.disk = recs, 0, disk
        self.boot = ntfs.Boot(0, 512, 8, 2048 * 8, 4, 2, 1024, 4096, 0)

    def record(self, n):
        return self.recs.get(n)

    def mft_in_use(self):
        return set(self.recs)

    def mft_record_count(self):
        return max(self.recs) + 1

    def mft_offset(self, n):
        return 4 * CL + n * 1024

    def read_src(self, o, n):
        return self.disk[o:o + n].ljust(n, b"\0")


class TestPreallocatedIndex(unittest.TestCase):
    """Windows allocates $I30 index buffers ahead of use (the root directory of a small volume
    gets 16 clusters, one in use) and leaves the unused ones zeroed. Only the buffers the $BITMAP
    marks in use are anchors: a zeroed, unused buffer must not contradict a correct placement."""

    def anchors_for(self, bitmap_attr):
        alloc = ntfs.Attr(ntfs.AT_INDEX_ALLOCATION, "$I30", False, runs=[(16, 0x20)], data_size=16 * CL)
        attrs = [fname(5, "."), alloc] + ([bitmap_attr] if bitmap_attr else [])
        vol = FakeVolume({5: rec(5, attrs, True)})
        disk = bytearray(0x40 * CL)
        disk[0x20 * CL:0x20 * CL + 4] = b"INDX"            # only VCN 0 is in use
        vread = lambda o, n: bytes(disk[o:o + n]).ljust(n, b"\0")
        return [a for a in anchors.build_anchors(vread, vol) if a.kind == "indx"]

    def test_unused_buffers_give_no_anchor(self):
        bm = ntfs.Attr(ntfs.AT_BITMAP, "$I30", True, b"\x01\x00\x00\x00\x00\x00\x00\x00")
        ind = self.anchors_for(bm)
        self.assertEqual([a.vofs for a in ind], [0x20 * CL])

    def test_nonresident_bitmap(self):
        bm = ntfs.Attr(ntfs.AT_BITMAP, "$I30", False, runs=[(1, 0x30)], data_size=8)
        alloc = ntfs.Attr(ntfs.AT_INDEX_ALLOCATION, "$I30", False, runs=[(16, 0x20)], data_size=16 * CL)
        vol = FakeVolume({5: rec(5, [fname(5, "."), alloc, bm], True)})
        disk = bytearray(0x40 * CL)
        disk[0x30 * CL] = 0b101                                 # buffers 0 and 2
        vread = lambda o, n: bytes(disk[o:o + n]).ljust(n, b"\0")
        got = [a.vofs for a in anchors.build_anchors(vread, vol) if a.kind == "indx"]
        self.assertEqual(got, [0x20 * CL, 0x22 * CL])

    def test_without_bitmap_every_buffer_is_expected(self):
        self.assertEqual(len(self.anchors_for(None)), 16)


class TestSystemDirectoryPaths(unittest.TestCase):
    """Files below $Extend (record 11), such as $Extend/$RmMetadata/$Repair on every Windows
    volume, are listed with the $Extend component."""

    def test_extend_component_kept(self):
        data = ntfs.Attr(ntfs.AT_DATA, "", True, b"", data_size=0)
        recs = {11: rec(11, [fname(5, "$Extend")], True),
                30: rec(30, [fname(11, "$RmMetadata")], True),
                31: rec(31, [fname(30, "$Repair"), data]),
                40: rec(40, [fname(5, "a.txt"), ntfs.Attr(ntfs.AT_DATA, "", True, b"hi", data_size=2)])}
        names = sorted(f.path for f in FakeVolume(recs).files())
        self.assertEqual(names, ["/$Extend/$RmMetadata/$Repair", "/a.txt"])


class Mem:
    def __init__(self, b): self.b, self.size, self.path = bytes(b), len(b), "<mem>"
    def read(self, o, n): return self.b[o:o + n].ljust(n, b"\0")
    def find_all(self, needle, align=1, start=0, end=None):
        i = self.b.find(needle, start, self.size if end is None else end)
        while i >= 0:
            if i % align == 0:
                yield i
            i = self.b.find(needle, i + 1, self.size if end is None else end)
    def close(self): pass


def dynamic_vhd(pad: int, dtype: int = 3, bitmap: bytes = b"\xff" * 512) -> bytes:
    """A 4 MiB dynamic VHD laid out as Windows (vhdmp) writes it: footer copy, dynamic header,
    BAT at 0x600, two 2 MiB blocks, then `pad` zero bytes before the footer."""
    bs, vsize = 2 << 20, 4 << 20
    ft = bytearray(512)
    ft[:8] = b"conectix"; struct.pack_into(">IIQ", ft, 8, 2, 0x10000, 512)
    ft[28:32] = b"win "; struct.pack_into(">QQ", ft, 40, vsize, vsize); struct.pack_into(">I", ft, 60, dtype)
    ft[68:84] = bytes(range(1, 17)); struct.pack_into(">I", ft, 64, vhdfmt.checksum(bytes(ft), 64))
    dh = bytearray(1024)
    dh[:8] = b"cxsparse"; struct.pack_into(">QQIII", dh, 8, 0xFFFFFFFFFFFFFFFF, 0x600, 0x10000, 2, bs)
    struct.pack_into(">I", dh, 36, vhdfmt.checksum(bytes(dh), 36))
    blocks = [0xF, 0xF + 1 + bs // 512]          # sector offsets, as Windows puts them
    out = bytearray(blocks[1] * 512 + 512 + bs)
    out[:512] = ft; out[512:1536] = dh
    struct.pack_into(">II", out, 0x600, *blocks)
    for k, s in enumerate(blocks):
        out[s * 512:s * 512 + 512] = bitmap
        out[s * 512 + 512:s * 512 + 512 + bs] = bytes([0x41 + k]) * bs
    return bytes(out) + bytes(pad) + bytes(ft)


class TestVhdTrailingFooter(unittest.TestCase):
    """Windows pads a dynamic VHD with zeros between the last block and the footer. The rebuilt
    file runs through the padding to the footer: the original bytes, and a valid VHD."""

    def rebuild(self, pad):
        v = dynamic_vhd(pad)
        host = bytes(8192) + v + bytes(8192)
        res = vhdplugin.reconstruct(Mem(host), 8192, None, 4096, log=lambda *a: None)
        return v, res

    def test_footer_after_padding_is_mapped(self):
        v, res = self.rebuild(0xA00)
        self.assertEqual(res.file_size, len(v))
        self.assertEqual(res.fmap.read(0, res.file_size), v)

    def test_no_padding(self):
        v, res = self.rebuild(0)
        self.assertEqual(res.fmap.read(0, res.file_size), v)


class TestVhdDamagedLeadingFooter(unittest.TestCase):
    """A dynamic VHD whose footer copy at offset 0 is damaged is found by its dynamic header, and
    the end-of-file footer stands in for the copy."""

    def test_found_and_rebuilt_from_end_footer(self):
        v = bytearray(dynamic_vhd(0xA00))
        v[:512] = bytes(512)
        host = bytes(8192) + bytes(v) + bytes(8192)
        hits = [h for h, _ in vhdplugin.find(Mem(host))]
        self.assertEqual(hits, [8192])
        res = vhdplugin.reconstruct(Mem(host), 8192, None, 4096, log=lambda *a: None)
        self.assertEqual(res.file_size, len(v))
        self.assertEqual(res.fmap.read(512, res.file_size - 512), bytes(v[512:]))
        self.assertTrue(any("end of the file" in n for n in res.notes))


class TestDifferencingInputDisk(unittest.TestCase):
    """A differencing VHD used as an input image is read sector by sector through each block's
    bitmap: the sectors the child holds give its bytes, and the parent's sectors read as zeros,
    whichever of the two the block's first sector is."""

    def test_only_held_sectors_are_read(self):
        import tempfile
        from amanecer.core.imageformats.vdisk import VDiskImage
        bitmap = bytes([0b01000000]) + bytes(511)           # only sector 1 of each block is held
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "child.vhd")
            open(path, "wb").write(dynamic_vhd(0xA00, dtype=4, bitmap=bitmap))
            img = VDiskImage(path)
            data = img.read(0, 4 << 20)
            self.assertTrue(any("differencing" in n for n in img.notes))
            img.close()
        bs = 2 << 20
        for k in range(2):
            blk = data[k * bs:(k + 1) * bs]
            self.assertEqual(blk[512:1024], bytes([0x41 + k]) * 512)
            self.assertEqual(blk[:512].count(0) + blk[1024:].count(0), bs - 512)


class TestSignatures(unittest.TestCase):
    """Files of an intact Ubuntu cloud image that are not damaged: XML starting with <!DOCTYPE,
    HTML after a CGI header, non-SQLite .db files, Tcl .msg catalogues and a plain-text .doc have
    no signature to fail; a UTF-16 CSV is text."""

    def test_rules(self):
        from amanecer.core.signatures import is_text, signature_check
        self.assertIsNone(signature_check("xml", b'<!DOCTYPE node PUBLIC "-//freedesktop//DTD"'))
        self.assertIsNone(signature_check("db", b"\0\x06\x15\x61 berkeley"))
        self.assertIsNone(signature_check("msg", b"namespace eval ::tcl::clock {\n ::msgcat::mcset af_za"))
        self.assertIs(signature_check("msg", b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + bytes(100)), True)
        self.assertIs(signature_check("msg", bytes(range(256)) * 2), False)        # binary, not OLE: damaged
        self.assertIs(signature_check("pdf", b"just some text instead of a PDF"), False)
        self.assertTrue(is_text("shimx64.efi,ubuntu,,This is the boot entry\r\n".encode("utf-16-le")))
        self.assertTrue(is_text(("\ufeff" + "key=value\r\n" * 4).encode("utf-16-le")))
        self.assertFalse(is_text(bytes(64)))
        self.assertFalse(is_text(b"\x01\x00" * 64))


class TestGptPartitionTypes(unittest.TestCase):
    """Ubuntu cloud images put /boot (ext4) in an XBOOTLDR partition and have an EFI system
    partition (FAT32): both are candidates for a volume, beside the root volume."""

    def test_every_partition_is_a_candidate(self):
        import uuid
        from amanecer.fs import partitions
        disk = bytearray(64 << 10)
        disk[510:512] = b"\x55\xaa"
        hdr = bytearray(92); hdr[:8] = b"EFI PART"; struct.pack_into("<QII", hdr, 72, 2, 128, 128)
        disk[512:512 + 92] = hdr
        types = ["C12A7328-F81F-11D2-BA4B-00A0C93EC93B",      # EFI system
                 "BC13C2FF-59E6-4262-A352-B275FD6F7172",      # XBOOTLDR (/boot)
                 "EBD0A0A2-B9E5-4433-87C0-68B6B72699C7"]      # basic data
        for i, t in enumerate(types):
            e = 1024 + 128 * i
            disk[e:e + 16] = uuid.UUID(t).bytes_le
            struct.pack_into("<QQ", disk, e + 32, 40 + 8 * i, 47 + 8 * i)
        vread = lambda o, n: bytes(disk[o:o + n]).ljust(n, b"\0")
        self.assertEqual(partitions._candidates(vread, len(disk), True), [40 * 512, 48 * 512, 56 * 512])
        self.assertEqual(partitions._candidates(vread, len(disk), False), [56 * 512])
        # seeding is decided by the data partitions only: an EFI system partition readable from
        # fragment 0 must not stop the search for a data volume whose blocks lie elsewhere
        self.assertEqual(partitions.data_partition_starts(vread, len(disk)), [56 * 512])

    def test_seed_combination_scored_by_what_it_adds(self):
        """Evidence that is the same in every seed combination (the EFI partition's FAT copies
        disagreeing on a wrapping medium) makes all of them negative. A combination is scored by
        what its seeds add, so the data volume is still seeded."""
        from amanecer.containers.common.assemble import Assembler
        from amanecer.core.mapping import FileMap
        a = Assembler.__new__(Assembler)
        a.img, a.h0 = Mem(bytes(1 << 20)), 0
        a.layout = type("L", (), {"file_size": 1 << 20})()
        a._partitions = lambda out: []
        seed = (4096, 4096, 65536, "seed-ntfs-boot")
        a._seed_ntfs = lambda parts: [(0, [seed])]
        a._seed_ext = a._seed_xfs = a._seed_fat = lambda parts: []
        a._host_overlaps = lambda fm, h, n: False
        a._gather = lambda fm, res: []
        a._seed_score = lambda fm, evid: -100.0 + (10.0 if any(x.source == "seed-ntfs-boot" for x in fm.extents) else 0)
        self.assertEqual(a._seeds(FileMap(a.img)), [seed])


class TestGuestNames(unittest.TestCase):
    """Names of an ext4 guest: '.bashrc' keeps its leading dot, and the backslash in systemd's
    'system-systemd\\x2dcryptsetup.slice' is part of the name, not a path separator."""

    def test_component_keeps_leading_dot(self):
        from amanecer.core.safepath import safe_component
        self.assertEqual(safe_component(".bashrc"), ".bashrc")
        for bad in (".", "..", "...", " .. "):
            self.assertNotIn(safe_component(bad), ("", ".", ".."))

    def test_guest_paths_split_on_slash_only(self):
        from amanecer.core.safepath import safe_parts
        self.assertEqual(safe_parts("/usr/lib/systemd/system/system-systemd\\x2dcryptsetup.slice", seps="/"),
                         ["usr", "lib", "systemd", "system", "system-systemd_x2dcryptsetup.slice"])
        self.assertEqual(safe_parts("/../../etc/x", seps="/"), ["etc", "x"])
        self.assertEqual(safe_parts("a\\b"), ["a", "b"])            # default: both separators (salvage, PST)


class TestHardLinks(unittest.TestCase):
    """A hard-linked file on ext4 (/usr/bin/perl and /usr/bin/perl5.38.2 on Ubuntu) is listed
    and extracted under every one of its names."""

    def test_ext4_every_name_listed(self):
        from amanecer.fs import ext4

        def raw(mode):
            x = bytearray(256); struct.pack_into("<H", x, 0, mode); return bytes(x)
        inodes = {2: raw(0o40755), 12: raw(0o40755), 13: raw(0o100755)}
        dirs = {2: [(12, "bin", 2), (13, "perl-link", 1)], 12: [(13, "perl", 1), (13, "perl5.38", 1)]}
        v = ext4.Volume.__new__(ext4.Volume)
        v.inodes_count, v.bs, v.csum = 100, 4096, False
        v.inode = inodes.get
        v.size_of = lambda x: 5 if x[1] & 0o100 == 0 else 4096
        v.block_map = lambda n, x: n
        v.extents = lambda n, size: [(0, 4096, n * 4096)]
        v.read = lambda o, n: o // 4096
        v.dir_entries = lambda n: iter(dirs.get(n, []))
        self.assertEqual(sorted(f.path for f in v.files()), ["/bin/perl", "/bin/perl5.38", "/perl-link"])


def compressed_qcow2() -> bytes:
    """qcow2 v3, 64 KiB clusters, one guest cluster stored compressed after its L2 table; the file
    ends with the sector that holds the end of the compressed data, not on a cluster boundary
    (as the Ubuntu cloud image does)."""
    import zlib
    cs = 1 << 16
    h = struct.pack(">IIQIIQIIQQIIQQQQII", 0x514649FB, 3, 0, 0, 16, cs, 0, 1, 3 * cs, cs, 1, 0, 0, 0, 0, 0, 4, 104)
    co = zlib.compressobj(9, zlib.DEFLATED, -12)
    data = co.compress(b"guest cluster " * 4681 + b"\0" * 2) + co.flush()
    f = bytearray(6 * cs)
    f[:len(h)] = h
    struct.pack_into(">Q", f, cs, 2 * cs)                            # refcount table -> block
    for k in range(7):
        struct.pack_into(">H", f, 2 * cs + 2 * k, 1)                 # clusters 0..6 in use
    struct.pack_into(">Q", f, 3 * cs, (1 << 63) | 5 * cs)            # L1 -> L2 at cluster 5
    nsec = (6 * cs % 512 + len(data) - 1) // 512
    struct.pack_into(">Q", f, 5 * cs, (1 << 62) | (nsec << 54) | 6 * cs)
    return bytes(f) + data + bytes(-len(data) % 512)


class TestFinalReparseSize(unittest.TestCase):
    """When the L2 tables lie outside fragment 0 and every other extent comes from the host MFT
    runlist, the tables are read only by the final re-parse. The file size follows that parse,
    so the rebuilt file (the Ubuntu cloud qcow2) reaches its last compressed clusters."""

    def test_rebuilt_file_reaches_last_compressed_cluster(self):
        import random
        from amanecer.containers.qcow2 import plugin as qplugin
        v = compressed_qcow2()
        cut = 4 << 16                                                # fragment 0: header .. L1
        host = bytearray(random.Random(1).randbytes(2 << 20))
        host[0x100000:0x100000 + cut] = v[:cut]
        host[0x180000:0x180000 + len(v) - cut] = v[cut:]
        hint = [(0, cut, 0x100000), (cut, len(v) - cut, 0x180000)]
        res = qplugin.reconstruct(Mem(host), 0x100000, [(0x100000, cut)], 4096, log=lambda *a: None, hint=hint)
        self.assertEqual(res.file_size, len(v))
        self.assertEqual(res.fmap.read(0, res.file_size), v)
        self.assertFalse(any("L2 table" in n for n in res.notes), res.notes)


class TestMetadataBeyondHeaderFragment(unittest.TestCase):
    """The header's own fragment (here: the free extent it lies in, 2 clusters) is shorter than the
    container's metadata (qcow2 L1 table at cluster 3). The host record's runlist is exact, so the
    metadata is read through it."""

    def test_metadata_read_through_hint(self):
        import random
        from amanecer.containers.qcow2 import plugin as qplugin
        v = compressed_qcow2()
        cs = 1 << 16
        host = bytearray(random.Random(2).randbytes(2 << 20))
        host[0x100000:0x100000 + 2 * cs] = v[:2 * cs]
        host[0x180000:0x180000 + len(v) - 2 * cs] = v[2 * cs:]
        hint = [(0, 2 * cs, 0x100000), (2 * cs, len(v) - 2 * cs, 0x180000)]
        res = qplugin.reconstruct(Mem(host), 0x100000, [(0x100000, 2 * cs), (0x180000, len(v))], 4096,
                                  log=lambda *a: None, hint=hint)
        self.assertEqual(res.file_size, len(v))
        self.assertEqual(res.fmap.read(0, res.file_size), v)
        self.assertTrue(any("host file-system record" in n for n in res.notes), res.notes)


def two_table_qcow2() -> bytes:
    """qcow2 v3, 64 KiB clusters, two L2 tables: L2a (cluster 4) maps guest cluster 0, stored
    compressed in cluster 5; L2b (cluster 6) maps guest cluster 8192, compressed in cluster 7, and
    guest clusters 8193-8195 as zero clusters."""
    import zlib
    cs, n_l2 = 1 << 16, 8192
    h = struct.pack(">IIQIIQIIQQIIQQQQII", 0x514649FB, 3, 0, 0, 16, (n_l2 + 4) * cs, 0, 2, 3 * cs, cs, 1, 0,
                    0, 0, 0, 0, 4, 104)
    f = bytearray(8 * cs)
    f[:len(h)] = h
    struct.pack_into(">Q", f, cs, 2 * cs)
    for k in range(8):
        struct.pack_into(">H", f, 2 * cs + 2 * k, 1)
    struct.pack_into(">QQ", f, 3 * cs, (1 << 63) | 4 * cs, (1 << 63) | 6 * cs)
    struct.pack_into(">QQQ", f, 6 * cs + 8, 1, 1, 1)                 # zero clusters (v3 zero flag)
    tail = b""
    for l2, data_cl, text in ((4, 5, b"first guest cluster "), (6, 7, b"last guest cluster  ")):
        co = zlib.compressobj(9, zlib.DEFLATED, -12)
        d = co.compress((text * 3277)[:cs]) + co.flush()
        nsec = (len(d) - 1) // 512
        struct.pack_into(">Q", f, l2 * cs, (1 << 62) | (nsec << 54) | data_cl * cs)
        if data_cl == 5:
            f[5 * cs:5 * cs + len(d)] = d
        else:
            tail = d + bytes(-len(d) % 512)
    return bytes(f[:7 * cs]) + tail


class TestQcow2FragmentWithoutSignature(unittest.TestCase):
    """The Ubuntu cloud qcow2 with its host MFT record wiped: the last fragment (holding the last L2
    table and the compressed clusters only it maps) starts inside a merged free extent, where no
    extent edge proposes a position. The L2 table the L1 names is searched for in free space, and
    a placement cut at the file size then known is continued when the re-read tables make the
    file longer."""

    def test_reassembled_byte_exact(self):
        import random
        from amanecer.containers.qcow2 import plugin as qplugin
        v = two_table_qcow2()
        cut = 5 << 16
        host = bytearray(random.Random(2).randbytes(4 << 20))
        h0, h1 = 0x100000, 0x200000 + 0x7000                       # fragment 1 starts inside a free extent
        host[h0:h0 + cut] = v[:cut]
        host[h1:h1 + len(v) - cut] = v[cut:]
        free = [(h0, cut), (0x200000, 0x100000)]
        res = qplugin.reconstruct(Mem(host), h0, free, 4096, log=lambda *a: None)
        self.assertEqual(res.file_size, len(v))
        self.assertEqual(res.fmap.read(0, res.file_size), v)
        self.assertFalse(any("L2 table" in n for n in res.notes), res.notes)


class TestSparseRawOutput(unittest.TestCase):
    """The OSBoxes FreeDOS VDI is a 100 GiB virtual disk holding 230 MiB: guest.raw is written
    sparse, its hash is of every byte, and writing stops before the output disk fills."""

    def test_zero_chunks_are_holes_and_hash_is_of_all_bytes(self):
        import hashlib
        import tempfile
        from amanecer.core import rawout
        size = 40 << 20
        data = {16 << 20: b"guest data" * 100}
        def read(o, n):
            b = bytearray(n)
            for k, v in data.items():
                if o <= k < o + n:
                    b[k - o:k - o + len(v)] = v
            return bytes(b)
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "guest.raw")
            with open(p, "wb") as f:
                h = rawout.write_raw(f, read, size)
            got = open(p, "rb").read()
            self.assertEqual(got, read(0, size))
            self.assertEqual(h, hashlib.sha256(got).hexdigest())
            st = os.stat(p)
            if hasattr(st, "st_blocks"):
                self.assertLess(st.st_blocks * 512, size // 2)     # holes where the file system has them

    def test_stops_before_the_output_fills(self):
        import tempfile
        from unittest import mock
        from amanecer.core import rawout
        Usage = type("U", (), {})
        u = Usage(); u.free = 100 << 20
        with tempfile.TemporaryDirectory() as d, open(os.path.join(d, "g.raw"), "wb") as f, \
                mock.patch.object(rawout.shutil, "disk_usage", return_value=u):
            with self.assertRaises(OSError):
                rawout.write_raw(f, lambda o, n: b"\x01" * n, 64 << 20)


def file_record(n: int, attrs: list, base: int = 0, is_dir: bool = False) -> bytes:
    """A 1 KiB FILE record (with update sequence fixups) holding the given raw attributes."""
    r = bytearray(1024)
    r[:4] = b"FILE"
    struct.pack_into("<HH", r, 4, 48, 3)                             # USA at 48, 1 + 2 sectors
    struct.pack_into("<HHHII", r, 16, 1, 1, 56, 0, 1024)             # seq, links, first attribute, used, alloc
    struct.pack_into("<HH", r, 22, 1 | (2 if is_dir else 0), 0)
    struct.pack_into("<Q", r, 32, base)
    struct.pack_into("<I", r, 44, n)
    pos = 56
    for a in attrs:
        r[pos:pos + len(a)] = a
        pos += len(a)
    struct.pack_into("<I", r, pos, 0xFFFFFFFF)
    struct.pack_into("<I", r, 24, pos + 8)
    r[48:50] = b"\x01\x00"
    for k in (1, 2):                                                   # fixups: sector ends carry the USN
        r[50 + 2 * (k - 1):52 + 2 * (k - 1)] = r[k * 512 - 2:k * 512]
        r[k * 512 - 2:k * 512] = b"\x01\x00"
    return bytes(r)


def resident_attr(atype: int, value: bytes) -> bytes:
    a = bytearray(24 + -(-len(value) // 8) * 8)
    struct.pack_into("<IIBBHHH", a, 0, atype, len(a), 0, 0, 0, 0, 0)
    struct.pack_into("<IH", a, 16, len(value), 24)
    a[24:24 + len(value)] = value
    return bytes(a)


def data_segment(svcn: int, runs: list, size: int, flags: int = 0, unit: int = 0) -> bytes:
    rl = b""
    prev = 0
    for ln, lcn in runs:
        d = lcn - prev
        prev = lcn
        rl += bytes([0x11 if -128 <= d < 128 and ln < 128 else 0x22]) + (
            ln.to_bytes(1, "little") + d.to_bytes(1, "little", signed=True) if -128 <= d < 128 and ln < 128
            else ln.to_bytes(2, "little") + d.to_bytes(2, "little", signed=True))
    rl += b"\0"
    a = bytearray(64 + -(-len(rl) // 8) * 8)
    nclus = sum(ln for ln, _ in runs)
    struct.pack_into("<IIBBHHH", a, 0, 0x80, len(a), 1, 0, 0, flags, 0)
    struct.pack_into("<QQHB", a, 16, svcn, svcn + nclus - 1, 64, unit)
    struct.pack_into("<QQQ", a, 40, size if svcn == 0 else 0, size if svcn == 0 else 0, size if svcn == 0 else 0)
    a[64:64 + len(rl)] = rl
    return bytes(a)


class RecordVolume(ntfs.GuestVolume):
    """GuestVolume over raw FILE records laid out from MFT_AT, 4 KiB clusters."""
    MFT_AT = 4 * CL

    def __init__(self, disk):
        self.read_src, self.base, self.disk = (lambda o, n: bytes(disk[o:o + n]).ljust(n, b"\0")), 0, disk
        self.boot = ntfs.Boot(0, 512, 8, len(disk) // 512, 4, 2, 1024, 4096, 0)
        self.mft_runs = [(16, 4)]

    def mft_in_use(self):
        return None


class TestAttributeList(unittest.TestCase):
    """nps-2009-ntfs1 (a Windows-written NTFS volume): three heavily fragmented 21 MB logfiles keep
    their $DATA runlist in six extension records named by $ATTRIBUTE_LIST. The extension records
    are merged into the file's base record, and none is listed as a file of its own."""

    def test_extension_records_are_merged(self):
        disk = bytearray(256 * CL)
        content = bytes(random_bytes(3 * CL - 100))
        for k, lcn in enumerate((100, 101, 200)):
            disk[lcn * CL:(lcn + 1) * CL] = content[k * CL:(k + 1) * CL].ljust(CL, b"\0")
        al = b""
        for svcn, ref in ((0, 41), (2, 42)):
            e = bytearray(32)
            struct.pack_into("<IHBBQQH", e, 0, 0x80, 32, 0, 26, svcn, ref | (1 << 48), 0)
            al += bytes(e)
        fn = fname(5, "frag.txt").value
        recs = {40: file_record(40, [resident_attr(0x30, fn), resident_attr(0x20, al)]),
                41: file_record(41, [data_segment(0, [(2, 100)], len(content))], base=40),
                42: file_record(42, [data_segment(2, [(1, 200)], 0)], base=40)}
        for n, r in recs.items():
            disk[RecordVolume.MFT_AT + n * 1024:RecordVolume.MFT_AT + (n + 1) * 1024] = r
        vol = RecordVolume(disk)
        files = [f for f in vol.files() if not f.path.startswith("/$")]
        self.assertEqual([f.path for f in files], ["/frag.txt"])
        f = files[0]
        got = b"".join(bytes(disk[h:h + ln]) for fo, ln, h in f.extents)[:f.size]
        self.assertEqual(got, content)


def random_bytes(n):
    import random
    return random.Random(5).randbytes(n)


class TestNtfsCompression(unittest.TestCase):
    """nps-2009-ntfs1: files in an NTFS-compressed folder are decoded from their LZNT1 compression
    units, and their stored clusters give no content anchors (they hold compressed bytes)."""

    def test_lznt1_chunk(self):
        body = b"\x00abcdefgh" + b"\x01" + ((7 << 12) | (16 - 3)).to_bytes(2, "little")   # copy 16 from 8 back
        chunk = (0xB000 | (len(body) - 1)).to_bytes(2, "little") + body
        self.assertEqual(ntfs.lznt1_decompress(chunk, 1 << 16), b"abcdefgh" * 3)
        raw = b"plain chunk " * 10
        stored = (0x3000 | (len(raw) - 1)).to_bytes(2, "little") + raw          # an uncompressed chunk
        self.assertEqual(ntfs.lznt1_decompress(stored, 1 << 16), raw)

    def test_compression_units(self):
        unit = 16 * CL
        body = b"\x00abcdefgh" + b"\x01" + ((7 << 12) | (16 - 3)).to_bytes(2, "little")
        chunk = (0xB000 | (len(body) - 1)).to_bytes(2, "little") + body
        disk = bytearray(64 * CL)
        disk[8 * CL:8 * CL + len(chunk)] = chunk                         # unit 0: 1 cluster + 15 sparse
        disk[24 * CL:40 * CL] = b"S" * unit                              # unit 1: stored whole
        exts = [(0, CL, 8 * CL), (CL, 15 * CL, None), (unit, unit, 24 * CL), (2 * unit, unit, None)]
        size = 2 * unit + 1000
        got = ntfs.decode_compressed(lambda o, n: bytes(disk[o:o + n]), exts, size, unit)
        self.assertEqual(got[:24], b"abcdefgh" * 3)
        self.assertEqual(got[24:unit], bytes(unit - 24))
        self.assertEqual(got[unit:2 * unit], b"S" * unit)
        self.assertEqual(got[2 * unit:], bytes(1000))

    def test_no_content_anchors_on_compressed_data(self):
        from amanecer.fs import anchors as anc
        data = ntfs.Attr(ntfs.AT_DATA, "", False, runs=[(1, 8), (15, None)], data_size=5000, flags=1, unit=4)
        vol = FakeVolume({5: rec(5, [fname(5, ".")], True), 40: rec(40, [fname(5, "a.pdf"), data])})
        kinds = {a.kind for a in anc.build_anchors(lambda o, n: bytes(n), vol, vmapped=lambda v, n: True)}
        self.assertFalse(any(k.startswith(("magic", "tail", "text")) for k in kinds), kinds)


class TestImplausibleBlockTables(unittest.TestCase):
    """The Ubuntu cloud qcow2 on a wrapping host: L2 tables read through wrong placements name
    clusters at arbitrary offsets. The file size does not follow tables that name offsets past
    the host."""

    def test_tables_naming_offsets_past_the_host_are_not_adopted(self):
        import random
        from amanecer.containers.qcow2 import plugin as qplugin
        v = bytearray(two_table_qcow2())
        struct.pack_into(">Q", v, 6 * (1 << 16) + 8, (1 << 62) | (1 << 40))    # L2b: compressed data at 1 TiB
        v = bytes(v)
        cut = 5 << 16
        host = bytearray(random.Random(2).randbytes(4 << 20))
        h0, h1 = 0x100000, 0x207000
        host[h0:h0 + cut] = v[:cut]
        host[h1:h1 + len(v) - cut] = v[cut:]
        res = qplugin.reconstruct(Mem(host), h0, [(h0, cut), (0x200000, 0x100000)], 4096, log=lambda *a: None)
        self.assertLessEqual(res.file_size, len(host))


if __name__ == "__main__":
    unittest.main()
