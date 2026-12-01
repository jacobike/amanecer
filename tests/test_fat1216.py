"""FAT12 and FAT16: detection, live listing, deleted-file recovery and partition finding, on volumes
built in memory by tests/gen/fatgen.py."""
import os
import random
import struct
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.dirname(HERE), HERE, os.path.join(HERE, "gen")]
import carve_samples as cs  # noqa: E402
import fatgen  # noqa: E402
from amanecer.fs import fat, guest, partitions  # noqa: E402
from amanecer.fs.deleted import scan, verdict  # noqa: E402

PNG = cs.samples(1)["chart.png"]
TEXT = fatgen.sample_payloads()


def reader(b):
    return lambda o, n: bytes(b[o:o + n]) + bytes(max(0, n - len(b[o:o + n])))


def content(raw, extents, base=0):
    return b"".join(raw[base + v:base + v + n] if v is not None else bytes(n) for _o, n, v in extents)


def spread(n, start):
    """n clusters from start, every other one: a fragmented placement."""
    return [start + 2 * i for i in range(n)]


def volume(kind):
    """A volume with a subdirectory, live and deleted files (long and short names, contiguous and
    fragmented), a deleted subdirectory and a deleted file whose next cluster is reused."""
    v = fatgen.FatVolume(kind)
    alpha = v.mkdir("ALPHA")
    v.add("LEDGER.TXT", TEXT["ledger"], parent=alpha)
    n = -(-len(TEXT["ledger"]) // v.cluster)
    v.add("Quarterly ledger.txt", TEXT["ledger"], clusters=spread(n, 301))
    v.add("Chart of accounts.png", PNG, deleted=True)
    v.add("notes.txt", TEXT["notes"], parent=alpha, deleted=True)
    gone = v.mkdir("Old ledgers", deleted=True)
    v.add("alpha.txt", TEXT["alpha"], parent=gone, deleted=True)
    # a deleted PNG whose second fragment lies elsewhere; its next cluster belongs to a live file
    m = -(-len(PNG) // v.cluster)
    first = 900
    v.add("Bravo chart.png", PNG, clusters=[first] + list(range(first + 40, first + 40 + m - 1)), deleted=True)
    v.add("BRAVO.TXT", TEXT["bravo"], clusters=list(range(first + 1, first + 1 + -(-len(TEXT["bravo"]) // v.cluster))))
    return v, v.build()


class TestProbe(unittest.TestCase):
    def test_kind_follows_the_cluster_count(self):
        for kind in ("fat12", "fat16"):
            raw = fatgen.FatVolume(kind).build()
            self.assertEqual(guest.probe(raw[:4096]), kind)
            self.assertEqual(fat.Volume(reader(raw), 0).kind, kind)
        # the label says FAT12, the cluster count FAT16
        raw = fatgen.FatVolume("fat16", label=b"FAT12   ").build()
        self.assertEqual(guest.probe(raw[:4096]), "fat16")
        # no label at all
        raw = fatgen.FatVolume("fat12", label=b"        ").build()
        self.assertEqual(guest.probe(raw[:4096]), "fat12")

    def test_implausible_fields_are_refused(self):
        boot = bytearray(fatgen.FatVolume("fat16").boot_sector())
        self.assertEqual(fat.probe_fat1216(bytes(boot)), "fat16")
        for off, value, fmt in ((0, 0x00, "<B"), (11, 500, "<H"), (13, 3, "<B"), (14, 0, "<H"), (16, 3, "<B"),
                                (17, 0, "<H"), (21, 0x12, "<B"), (22, 0, "<H"), (22, 8, "<H"), (19, 100, "<H"),
                                (510, 0, "<H")):
            b = bytearray(boot)
            struct.pack_into(fmt, b, off, value)
            self.assertIsNone(fat.probe_fat1216(bytes(b)), (off, value))
            self.assertIsNone(guest.probe(bytes(b) + bytes(3584)), (off, value))

    def test_random_sectors_are_not_fat(self):
        rnd = random.Random(1216)
        for _ in range(20000):
            b = bytearray(rnd.randbytes(512))
            b[0], b[2], b[510:512] = 0xEB, 0x90, b"\x55\xaa"
            self.assertIsNone(fat.probe_fat1216(bytes(b)))

    def test_a_fat32_bpb_is_not_fat16(self):
        b = bytearray(fatgen.FatVolume("fat16").boot_sector())
        struct.pack_into("<H", b, 17, 0)                # FAT32: no fixed root directory
        self.assertIsNone(fat.probe_fat1216(bytes(b)))
        b = bytearray(fatgen.FatVolume("fat16").boot_sector())
        struct.pack_into("<H", b, 22, 0)                # FAT32: FAT size in the 32-bit field
        self.assertIsNone(fat.probe_fat1216(bytes(b)))


class TestListing(unittest.TestCase):
    def test_live_files_and_fragmented_chain(self):
        for kind in ("fat12", "fat16"):
            v, raw = volume(kind)
            vol = fat.Volume(reader(raw), 0)
            got = {f.path: f for f in vol.files()}
            self.assertEqual(sorted(got), ["/ALPHA/LEDGER.TXT", "/BRAVO.TXT", "/Quarterly ledger.txt"], kind)
            for path, want in (("/ALPHA/LEDGER.TXT", TEXT["ledger"]), ("/Quarterly ledger.txt", TEXT["ledger"]),
                               ("/BRAVO.TXT", TEXT["bravo"])):
                self.assertEqual(content(raw, got[path].extents), want, (kind, path))
            self.assertGreater(len(got["/Quarterly ledger.txt"].extents), 1)

    def test_twelve_bit_entries_on_both_halves_of_a_byte(self):
        v = fatgen.FatVolume("fat12")
        cl = [7, 8, 11, 2000, 13, 2040, 3]           # odd and even cluster numbers, the last cluster
        data = bytes(range(256)) * (len(cl) * v.cluster // 256)
        v.add("CHAIN.BIN", data, clusters=cl)
        raw = v.build()
        vol = fat.Volume(reader(raw), 0)
        self.assertEqual(vol.chain(7), cl)
        [f] = vol.files()
        self.assertEqual(content(raw, f.extents), data)

    def test_partitioned_and_whole_disk(self):
        _v, raw = volume("fat16")
        self.assertEqual(partitions.find_volumes(reader(raw), len(raw)), [0])
        for ptype in (0x01, 0x04, 0x06, 0x0E):
            disk = fatgen.mbr(raw, ptype=ptype)
            self.assertEqual(partitions.find_volumes(reader(disk), len(disk)), [2048 * 512], hex(ptype))
            self.assertEqual(partitions.data_partition_starts(reader(disk), len(disk)), [2048 * 512], hex(ptype))


class TestDeleted(unittest.TestCase):
    def test_deleted_files(self):
        for kind in ("fat12", "fat16"):
            v, raw = volume(kind)
            vol, files, alloc = scan(reader(raw), 0)
            self.assertEqual(vol.kind, kind)
            by = {f.path: f for f in files}
            self.assertEqual(sorted(by), ["/ALPHA/notes.txt", "/Bravo chart.png", "/Chart of accounts.png",
                                          "/Old ledgers/alpha.txt"], kind)
            for f in files:
                self.assertNotIn("first character of the name lost (0xE5)", f.notes)   # long names verified
            png = by["/Chart of accounts.png"]
            self.assertTrue(png.assumed)
            self.assertIn("clusters assumed contiguous (FAT chain freed)", png.notes)
            self.assertEqual(content(raw, png.extents), PNG)
            self.assertEqual(verdict(reader(raw), png, alloc).status, "intact (checksums)", kind)
            self.assertEqual(content(raw, by["/Old ledgers/alpha.txt"].extents), TEXT["alpha"])
            self.assertEqual(content(raw, by["/ALPHA/notes.txt"].extents), TEXT["notes"])
            # fragmented: the contiguous assumption reads another file's clusters, never intact
            frag = verdict(reader(raw), by["/Bravo chart.png"], alloc)
            self.assertFalse(frag.status.startswith("intact"), (kind, frag.status))
            self.assertGreater(frag.overwritten, 0)

    def test_short_name_and_high_word(self):
        v = fatgen.FatVolume("fat16")
        v.add("LEDGER.TXT", TEXT["ledger"], deleted=True, high=0x1234)
        raw = v.build()
        _vol, [f], _alloc = scan(reader(raw), 0)
        self.assertEqual(f.path, "/_EDGER.TXT")
        self.assertEqual(f.ident, "cluster:2")
        self.assertIn("first character of the name lost (0xE5)", f.notes)
        self.assertEqual(content(raw, f.extents), TEXT["ledger"])

    def test_allocation_follows_the_fat(self):
        v, raw = volume("fat12")
        _vol, _files, alloc = scan(reader(raw), 0)
        used = {c for c in range(2, v.clusters + 2) if v.fat[c]}
        marked = {i + 2 for i in range(alloc.n) if alloc.bm[i >> 3] >> (i & 7) & 1}
        self.assertEqual(marked, used)


if __name__ == "__main__":
    unittest.main()
