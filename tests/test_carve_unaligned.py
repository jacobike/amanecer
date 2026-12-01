"""Carving of files whose first byte is off a sector boundary, and a fragment search bounded by work
rather than time. Synthetic data built here."""
import os
import random
import sys
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.dirname(HERE), HERE]
from amanecer.carve import carver  # noqa: E402
from amanecer.carve import validators as VAL  # noqa: E402
from test_carve_fragments import flv, place, png  # noqa: E402


def carve(img, **kw):
    kw.setdefault("cluster", 512)
    return carver.carve(lambda o, n: img[o:o + n], len(img), **kw)


def content(img, c):
    return b"".join(img[o:o + n] for o, n in c.extents)


class TestUnaligned(unittest.TestCase):
    def test_whole_files_at_odd_offsets(self):
        R = random.Random(21)
        alpha, ledger = png(R, 30), flv(R, 80)
        a, b = 8192 + 77, 65536 + 4321
        img = place(R, [(a, alpha), (b, ledger)])
        got = {c.offset: c for c in carve(img)}
        self.assertEqual(content(img, got[a]), alpha)
        self.assertEqual(got[a].status, "intact")
        self.assertEqual(content(img, got[b]), ledger)
        self.assertNotIn(a, {c.offset for c in carve(img, unaligned=False)})

    def test_file_inside_a_carved_file_is_not_separate(self):
        R = random.Random(22)
        inner = png(R, 2)
        # a PNG inside the first tag body of an FLV: the FLV claims its range
        ledger = self.chain(R.randbytes(37) + inner + R.randbytes(50))
        img = place(R, [(4096, ledger)])
        got = {c.offset: c for c in carve(img)}
        self.assertEqual(content(img, got[4096]), ledger)
        self.assertEqual(set(got) & set(range(4097, 4096 + len(ledger))), set())
        # the same PNG on its own at that offset is found
        alone = place(random.Random(3), [(4096 + 9 + 4 + 11 + 37, inner)])
        self.assertIn(4096 + 9 + 4 + 11 + 37, {c.offset for c in carve(alone)})

    @staticmethod
    def chain(body, tags=30):
        """An FLV whose first tag holds `body`, followed by plain tags."""
        R = random.Random(5)
        out = bytearray(b"FLV\x01\x05\x00\x00\x00\x09")
        prev = 0
        for i, b in enumerate([body] + [R.randbytes(R.randrange(40, 400)) for _ in range(tags)]):
            out += prev.to_bytes(4, "big")
            out += bytes([9 if i % 2 else 8]) + len(b).to_bytes(3, "big") + (i * 40).to_bytes(3, "big") + b"\0\0\0\0"
            out += b
            prev = 11 + len(b)
        return bytes(out + prev.to_bytes(4, "big"))

    def test_header_inside_a_partial_file_is_not_separate(self):
        R = random.Random(23)
        inner = png(R, 2)
        ledger = self.chain(R.randbytes(37) + inner + R.randbytes(50), 60)
        cut = len(ledger) - 3000                        # the tag chain breaks: a partial file
        img = place(R, [(4096, ledger[:cut]), (65536 + 5, inner)])
        got = {c.offset: c for c in carve(img, fragments=False)}
        self.assertEqual(got[4096].status, "partial")
        self.assertNotIn(4096 + 9 + 4 + 11 + 37, got)
        self.assertIn(65536 + 5, got)

    def test_header_inside_a_broken_file_off_a_sector_is_not_separate(self):
        R = random.Random(27)
        inner = png(R, 2)
        ledger = self.chain(R.randbytes(37) + inner + R.randbytes(50), 60)
        start = 8192 + 61
        img = place(R, [(start, ledger[:len(ledger) - 3000])])
        offsets = {c.offset for c in carve(img, fragments=False)}
        self.assertNotIn(start, offsets)
        self.assertNotIn(start + 9 + 4 + 11 + 37, offsets)

    def test_only_whole_files_are_kept_off_a_sector(self):
        R = random.Random(24)
        alpha = png(R, 80)
        img = place(R, [(4096, alpha[:9000]), (40960 + 9, alpha[:9000])])
        got = {c.offset: c for c in carve(img, fragments=False)}
        self.assertEqual(got[4096].status, "partial")
        self.assertNotIn(40960 + 9, got)

    def test_two_fragments_from_an_odd_offset(self):
        # the first piece starts off a sector; the break and the second piece are on sector
        # boundaries of the image
        R = random.Random(25)
        ledger = flv(R, 120)
        start = 8192 + 141
        split = 512 * 20 - 141                          # the first piece ends on a sector boundary
        gap = 512 * 6
        img = place(R, [(start, ledger[:split]), (start + split + gap, ledger[split:])])
        c = [c for c in carve(img) if c.offset == start][0]
        self.assertEqual(content(img, c), ledger)
        self.assertEqual(c.fragments, 2)

    def test_three_fragments_from_an_odd_offset(self):
        R = random.Random(26)
        alpha = png(R, 60)
        start = 8192 + 203
        a, b = 512 * 10 - 203, 512 * 26 - 203
        img = place(R, [(start, alpha[:a]), (start + a + 1024, alpha[a:b]), (start + b + 1024 + 2560, alpha[b:])])
        c = [c for c in carve(img) if c.offset == start][0]
        self.assertEqual(content(img, c), alpha)
        self.assertEqual((c.fragments, c.status), (3, "intact"))


class TestWorkBudget(unittest.TestCase):
    def image(self):
        R = random.Random(31)
        ledger = flv(R, 200)
        split, gap = 512 * 30, 512 * 40
        return ledger, place(R, [(4096, ledger[:split]), (4096 + split + gap, ledger[split:])])

    def rows(self, got):
        return [(c.offset, c.length, c.status, c.fragments, tuple(c.extents)) for c in got]

    def test_same_output_at_any_speed(self):
        ledger, img = self.image()
        reference = self.rows(carve(img))
        real = VAL.flv
        for seed in (1, 2):
            R = random.Random(seed)

            def slow(r, *a, **kw):
                time.sleep(R.choice((0, 0, 0.002)))       # a loaded machine, unevenly
                return real(r, *a, **kw)
            VAL.flv = slow
            try:
                self.assertEqual(self.rows(carve(img)), reference)
            finally:
                VAL.flv = real
        c = [c for c in carve(img) if c.offset == 4096][0]
        self.assertEqual(content(img, c), ledger)

    def test_budget_bounds_the_search(self):
        _ledger, img = self.image()
        whole = [c for c in carve(img) if c.offset == 4096][0]
        self.assertEqual(whole.fragments, 2)
        small = [c for c in carve(img, search_budget=carver.JOIN_COST) if c.offset == 4096]
        self.assertTrue(all(c.fragments == 1 for c in small))

    def test_budget_charge(self):
        b = carver.Budget(10 * carver.JOIN_COST)
        b.spend(None, 4096)
        self.assertEqual(b.left, 9 * carver.JOIN_COST - 4096)
        b.spend(VAL.V(None, "partial", "x", {}, 100, 9000), 4096)
        self.assertEqual(b.left, 8 * carver.JOIN_COST - 4096 - 9000)
        self.assertFalse(b.spent)
        b.spend(VAL.V(None, "partial", "x", {}, 0, 9 * carver.JOIN_COST), 0)
        self.assertTrue(b.spent)


if __name__ == "__main__":
    unittest.main()
