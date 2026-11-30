"""Layouts of hosts written by real Windows (tests/realwin, research/validation.md).
Small synthetic cases; no Docker. Run: python -m unittest tests.test_realwin_regressions"""
import os
import struct
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from amanecer.containers.common.assemble import Assembler   # noqa: E402
from amanecer.containers.common.layout import Layout        # noqa: E402
from amanecer.core.mapping import Extent, FileMap           # noqa: E402
from amanecer.fs.anchors import index_buffer_in_use         # noqa: E402

MiB = 1 << 20


class Mem:
    def __init__(self, b): self.b, self.size, self.path = bytes(b), len(b), "<mem>"
    def read(self, o, n):
        d = self.b[max(0, o):max(0, o) + n]
        return d + bytes(n - len(d))
    def find_all(self, needle, align=1, start=0, end=None):
        end = self.size if end is None else end
        i = self.b.find(needle, start, end)
        while i >= 0:
            if i % align == 0:
                yield i
            i = self.b.find(needle, i + 1, end)


def gpt_at(buf, h, disk_bytes, first_lba, last_lba):
    """A primary GPT header (LBA 1) at host h with one basic-data entry right after it."""
    hdr = bytearray(512)
    hdr[:8] = b"EFI PART"
    struct.pack_into("<Q", hdr, 32, disk_bytes // 512 - 1)       # backup header: the disk's last sector
    struct.pack_into("<QII", hdr, 72, 2, 128, 128)
    buf[h:h + 512] = hdr
    ent = bytearray(128)
    ent[:16] = bytes.fromhex("a2a0d0ebe5b9334487c068b6b72699c7")
    struct.pack_into("<QQ", ent, 32, first_lba, last_lba)
    buf[h + 512:h + 640] = ent


class RealWindowsRegressions(unittest.TestCase):
    def test_gpt_seed_must_describe_this_disk(self):
        # Two deleted guests on one host, same Windows layout, different disk sizes: the GPT of the
        # 1 GiB guest comes first in free space but must not seed the 512 MiB one.
        buf = bytearray(4 * MiB)
        gpt_at(buf, 1 * MiB + 512, 1024 * MiB, 32768, 2097118)
        gpt_at(buf, 2 * MiB + 512, 512 * MiB, 32768, 1048542)
        L = Layout("vhd", 512 * MiB, MiB, {}, 512 * MiB, identity=True)
        a = Assembler(Mem(buf), 0, lambda r: L, [(0, 4 * MiB)], 4096, log=lambda *x: None)
        a.layout = L
        out = []
        parts = a._partitions(out)
        self.assertEqual(parts, [(32768 * 512, (1048542 - 32768 + 1) * 512)])
        self.assertEqual(out[0][2], 2 * MiB)              # block holding virtual sector 1, at the right GPT

    def test_fixed_vhd_start_through_the_host_record(self):
        # A fixed VHD in pieces on a ReFS host: the cluster with the partition table and the one
        # with the first partition's boot sector are not neighbours, so no host offset passes as
        # LBA 0. The host record that puts the footer where it was found gives the start.
        from types import SimpleNamespace
        from amanecer.containers.vhd.plugin import _fixed_start
        disk, head, rest, foot = 65536, 0x20000, 0x4000, 0x30000
        buf = bytearray(256 * 1024)
        buf[head + 510:head + 512] = b"\x55\xaa"
        gpt_at(buf, head + 512, disk, 16, 100)
        buf[rest + 4096 + 3:rest + 4096 + 11] = b"NTFS    "       # LBA 16, in the file's third cluster
        ft = SimpleNamespace(current_size=disk)
        img = Mem(buf)
        ext = [(0, 4096, head), (4096, disk - 4096, rest), (disk, 512, foot)]
        free = [(0, len(buf))]
        self.assertIsNone(_fixed_start(img, foot, ft, 4096, free))
        self.assertEqual(_fixed_start(img, foot, ft, 4096, free, [("fixed.vhd", disk + 512, ext)]), head)
        # a record of another size, or one whose footer lies elsewhere, is not this file's
        self.assertIsNone(_fixed_start(img, foot, ft, 4096, free, [("fixed.vhd", disk + 1024, ext)]))
        self.assertIsNone(_fixed_start(img, foot + 512, ft, 4096, free, [("fixed.vhd", disk + 512, ext)]))
        # and one through which no boot sector reads is not trusted for the start
        bad = [(0, 4096, head), (4096, disk - 4096, rest + 4096), (disk, 512, foot)]
        self.assertIsNone(_fixed_start(img, foot, ft, 4096, free, [("fixed.vhd", disk + 512, bad)]))

    def test_seed_is_continued_through_its_free_extent(self):
        # A seed block ends inside a free extent; the gap after it holds random data (no anchors):
        # continuing the seed must be a candidate even though the host has a free-space map.
        img = Mem(bytes(64 * MiB))
        L = Layout("vhd", 64 * MiB, 2 * MiB, {}, 64 * MiB)
        a = Assembler(img, 0, lambda r: L, [(8 * MiB, 40 * MiB)], 4096, log=lambda *x: None)
        a.layout = L
        fm = FileMap(img, [Extent(0, 8192, 0, "header-fragment"), Extent(4 * MiB, 2 * MiB, 20 * MiB, "seed-ntfs-boot")])
        cands = dict(a._candidates(6 * MiB, 10 * MiB, [], fm))
        self.assertEqual(cands.get(20 * MiB - 4 * MiB), "continuation")
        # a seed's continuation backwards: the block before it in its free extent
        fm2 = FileMap(img, [Extent(0, 8192, 0, "header-fragment"), Extent(6 * MiB, 2 * MiB, 20 * MiB, "seed-ntfs-boot")])
        self.assertEqual(dict(a._candidates(4 * MiB, 6 * MiB, [], fm2)).get(20 * MiB - 6 * MiB), "continuation")
        # (a non-seed placement that ends inside a free extent is offered too, by the rule for files
        # that grew after re-read block tables: both rules give one candidate)

    def test_unused_index_buffers_are_not_anchors(self):
        # Windows preallocates $I30 index buffers and leaves unused ones unwritten (zeros)
        bm = bytes([0b00000101])
        self.assertEqual([index_buffer_in_use(bm, i) for i in range(10)],
                         [True, False, True, False, False, False, False, False, False, False])
        self.assertTrue(index_buffer_in_use(None, 7))


if __name__ == "__main__":
    unittest.main()
