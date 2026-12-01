"""The report fields of `amanecer undelete` per file system: names (several scripts, characters
outside the Basic Multilingual Plane, names whose inode number is cleared), placement (byte
offsets and block numbers) and timestamps, on small synthetic volumes (tests/gen/deleted_report.py).
Python reference only; oracle/undelete.py checks that the Rust build gives the same report.
Run: python -m unittest tests.test_undelete_report"""
import os
import struct
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.dirname(HERE), os.path.join(HERE, "gen")]
import deleted_report as G  # noqa: E402
from amanecer.fs.deleted import csv_placement, layout, scan, times as T, verdicts  # noqa: E402


def report(volume: bytes):
    read = lambda offset, n: volume[offset:offset + n].ljust(n, b"\0")
    vol, files, alloc = scan(read, 0)
    return {v.path: v for v in verdicts(read, files, alloc, layout(vol))}


class ReportTest(unittest.TestCase):
    def setUp(self):
        self.env = os.environ.get("AMANECER_IMPL")
        os.environ["AMANECER_IMPL"] = "python"

    def tearDown(self):
        if self.env is None:
            os.environ.pop("AMANECER_IMPL", None)
        else:
            os.environ["AMANECER_IMPL"] = self.env

    def check(self, build, unit):
        volume, expected = build()
        got = report(volume)
        self.assertEqual(sorted(got), sorted(expected))
        for path, (ident, size, first, count, stamps, *status) in expected.items():
            v = got[path]
            self.assertEqual((v.ident, v.size, v.block_size), (ident, size, unit), path)
            located = [e for e in v.extents if e["first_block"] is not None]
            if first is None:
                self.assertEqual(located, [], path)
            else:
                self.assertEqual([(e["first_block"], e["block_count"]) for e in located], [(first, count)], path)
                self.assertEqual(located[0]["volume_offset"], first * unit, path)
            for field, value in stamps.items():
                t = next(t for t in v.times if t["field"] == field)
                self.assertEqual(t["value"], value, (path, field))
            if status:
                self.assertEqual(v.status, status[0], path)
        return got

    def test_ext2_names_from_removed_entries(self):
        got = self.check(G.ext2_removed_names, 4096)
        self.assertEqual(got["/alpha"].extents[0]["volume_offset"], 40 * 4096)
        self.assertEqual(got["/北京.txt"].status, "lost")
        self.assertEqual(got["/ledger"].times[0]["note"], "not recorded: the inode has no creation-time field")

    def test_fat32_long_names_and_local_times(self):
        got = self.check(G.fat32_names, 512)
        created = got["/чай.txt"].times[0]
        self.assertEqual((created["zone"], created["resolution"], created["raw"]),
                         (T.LOCAL, "10 ms", "b2" + struct.pack("<HH", G.FAT_TIME, G.FAT_DATE).hex()))

    def test_exfat_name_length_counts_utf16_units(self):
        self.check(G.exfat_names, 512)

    def test_ntfs_resident_records_and_times(self):
        got = self.check(G.ntfs_resident, 4096)
        self.assertEqual(got["/ledger.txt"].checks_failed, ["record-check"])
        self.assertEqual(got["/𠮟🧩.txt"].overwritten, 1.0)
        sources = [t["source"] for t in got["/北京.txt"].times]
        self.assertEqual(sources, ["$STANDARD_INFORMATION"] * 4 + ["$FILE_NAME"] * 4)

    def test_csv_placement(self):
        extents = [dict(file_offset=0, length=712, volume_offset=87040, first_block=170, block_count=2),
                   dict(file_offset=712, length=10, volume_offset=None, first_block=None, block_count=None)]
        self.assertEqual(csv_placement(extents), ("170-171", "87040:712 -:10"))


class TimesTest(unittest.TestCase):
    def test_xfs_times_with_and_without_bigtime(self):
        x = bytearray(256)
        struct.pack_into(">iI", x, 40, 951_847_980, 5)
        self.assertEqual(T.xfs(bytes(x), False)[1]["value"], "2000-02-29T18:13:00.000000005Z")
        self.assertIsNone(T.xfs(bytes(x), False)[0]["value"])
        struct.pack_into(">Q", x, 120, 8)
        struct.pack_into(">Q", x, 40, ((1 << 31) + 951_847_980) * 10**9 + 7)
        self.assertEqual(T.xfs(bytes(x), True)[1]["value"], "2000-02-29T18:13:00.000000007Z")

    def test_values_outside_iso_years_are_left_out(self):
        t = T.ntfs("$FILE_NAME", bytes(8) + b"\xff" * 32, 8)[0]
        self.assertEqual((t["value"], t["note"]), (None, "outside the years 1 to 9999"))
        e = bytearray(32)
        struct.pack_into("<HH", e, 24, 0, 0)
        struct.pack_into("<HH", e, 22, 0, 13 << 5 | 1)          # month 13
        self.assertEqual(T.fat32(bytes(e))[1]["note"], "not a valid date or time")


if __name__ == "__main__":
    unittest.main()
