"""Reassembly of carved files whose fragments are out of order, nested inside or braided with
other files, or missing: ZIP placed from its central directory, PNG chunk by chunk, a BMP claim
cut by a file inside it, and a movie whose chunk offsets do not hold their samples. Synthetic
data built here."""
import io
import os
import random
import struct
import sys
import unittest
import zipfile
import zlib

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.dirname(HERE)]
from amanecer.carve import carver  # noqa: E402

from test_carve_fragments import png, qt  # noqa: E402

S = 512


def archive(R, members, method=zipfile.ZIP_DEFLATED):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", method) as z:
        for name, size in members:
            words = [bytes(R.choice(b"abcdefghij") for _ in range(R.randrange(3, 9))) for _ in range(64)]
            body = b" ".join(R.choice(words) for _ in range(size // 6))[:size]
            z.writestr(name, body + R.randbytes(size // 4))
    return buf.getvalue()


def cuts(data, *points):
    """Fragments of data at the given sector multiples."""
    edges = [0, *(p * S for p in points), len(data)]
    return [data[a:b] for a, b in zip(edges, edges[1:])]


def lay(R, parts, size=1 << 21, start=8):
    """Write parts one after another from sector `start`, each part (bytes or a gap length in
    sectors) padded to whole sectors with random filler. Returns (image, {id(part): offset})."""
    img = bytearray(R.randbytes(size))
    pos, at = start * S, {}
    for p in parts:
        if isinstance(p, int):
            pos += p * S
            continue
        img[pos:pos + len(p)] = p
        at[id(p)] = pos
        pos += -(-len(p) // S) * S
    return bytes(img), at


def carve(img):
    return carver.carve(lambda o, n: img[o:o + n], len(img), cluster=512)


def joined(img, c):
    return b"".join(img[o:o + n] for o, n in c.extents)


class TestZip(unittest.TestCase):
    def test_three_fragments_in_any_order(self):
        R = random.Random(1)
        z = archive(R, [("alpha.txt", 3000), ("ledger.csv", 5000), ("notes/a.xml", 2500), ("b.bin", 4000)])
        a, b, c = cuts(z, 5, 14)
        for order in ((a, c, b), (b, a, c), (c, b, a), (b, c, a), (c, a, b)):
            img, at = lay(R, [order[0], 3, order[1], 40, order[2]])
            got = [x for x in carve(img) if x.offset == at[id(a)]]
            self.assertTrue(got, order)
            self.assertEqual(joined(img, got[0]), z)
            self.assertEqual((got[0].status, got[0].fragments), ("intact", 3))

    def test_fragment_without_a_local_header(self):
        # one large member spans three fragments; the middle one holds no header
        R = random.Random(2)
        z = archive(R, [("alpha.dat", 60000)], zipfile.ZIP_STORED)
        a, b, c = cuts(z, 30, 80)
        img, at = lay(R, [a, c, b])
        got = [x for x in carve(img) if x.offset == at[id(a)]]
        self.assertEqual(joined(img, got[0]), z)
        self.assertEqual((got[0].status, got[0].fragments), ("intact", 3))

    def test_braided_archives(self):
        R = random.Random(3)
        y = archive(R, [("alpha.txt", 6000), ("ledger.csv", 7000), ("c.txt", 3000)])
        w = archive(R, [("ledger.xml", 8000), ("b.txt", 6000)])
        y1, y2 = cuts(y, 12)
        w1, w2 = cuts(w, 9)
        img, at = lay(R, [y1, w1, y2, w2])
        out = {x.offset: x for x in carve(img)}
        for data, first in ((y, y1), (w, w1)):
            c = out[at[id(first)]]
            self.assertEqual(joined(img, c), data)
            self.assertEqual(c.status, "intact")

    def test_missing_fragment_is_never_intact(self):
        R = random.Random(4)
        z = archive(R, [("alpha.txt", 3000), ("ledger.csv", 5000), ("c.xml", 2500)])
        a, _b, c = cuts(z, 5, 12)
        img, at = lay(R, [a, 20, c])
        for x in carve(img):
            if x.offset == at[id(a)]:
                self.assertNotIn(x.status, ("intact", "complete (unchecked)"))


class TestPng(unittest.TestCase):
    def test_reversed_and_far_apart(self):
        R = random.Random(5)
        p = png(R, 120)
        a, b = cuts(p, 70)
        img, at = lay(R, [b, 900, a])              # the second part well beyond --max-gap, before the first
        c = [x for x in carve(img) if x.offset == at[id(a)]][0]
        self.assertEqual(joined(img, c), p)
        self.assertEqual((c.status, c.fragments), ("intact", 2))

    def test_braided_with_other_data(self):
        R = random.Random(6)
        p = png(R, 150)
        a, b, c = cuts(p, 40, 90)
        img, at = lay(R, [a, R.randbytes(300 * S), b, R.randbytes(77 * S), c])
        got = [x for x in carve(img) if x.offset == at[id(a)]][0]
        self.assertEqual(joined(img, got), p)
        self.assertEqual((got.status, got.fragments), ("intact", 3))

    def test_chunk_over_three_fragments(self):
        # one 40 KiB IDAT holds both breaks: its middle fragment is found by CRC algebra
        R = random.Random(11)

        def chunk(t, b):
            return struct.pack(">I", len(b)) + t + b + struct.pack(">I", zlib.crc32(t + b))
        p = (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", 64, 64, 8, 2, 0, 0, 0))
             + chunk(b"IDAT", R.randbytes(40000)) + chunk(b"IDAT", R.randbytes(900)) + chunk(b"IEND", b""))
        a, b, c = cuts(p, 20, 61)
        for order in ([a, 30, c, 200, b], [b, 7, a, 3, c], [c, 5, a, 9, b]):
            img, at = lay(R, order)
            got = [x for x in carve(img) if x.offset == at[id(a)]][0]
            self.assertEqual(joined(img, got), p)
            self.assertEqual((got.status, got.fragments), ("intact", 3))

    def test_missing_fragment_is_partial(self):
        R = random.Random(7)
        p = png(R, 120)
        a, _b, c = cuts(p, 30, 60)
        img, at = lay(R, [a, 50, c])
        got = [x for x in carve(img) if x.offset == at[id(a)]]
        self.assertTrue(got)
        self.assertEqual(got[0].status, "partial")


def bmp(R, w=200, h=200):
    row = -(-w * 3 // 4) * 4
    pixels = R.randbytes(row * h)
    head = b"BM" + struct.pack("<IHHI", 54 + len(pixels), 0, 0, 54)
    return head + struct.pack("<IiiHHIIiiII", 40, w, h, 1, 24, 0, len(pixels), 2835, 2835, 0, 0) + pixels


class TestNested(unittest.TestCase):
    def test_file_inside_a_bitmap_cuts_its_claim(self):
        R = random.Random(8)
        b = bmp(R)
        inner = png(R, 40)
        first, rest = cuts(b, 20)
        img, at = lay(R, [first, inner, rest])
        out = {x.offset: x for x in carve(img)}
        self.assertEqual((joined(img, out[at[id(inner)]]), out[at[id(inner)]].status), (inner, "intact"))
        outer = out[at[id(first)]]
        self.assertEqual((outer.status, outer.length), ("partial", len(first)))


class TestTextRuns(unittest.TestCase):
    def test_binary_without_control_bytes_is_not_text(self):
        R = random.Random(10)
        samples = bytes(R.randrange(0x20, 0x100) for _ in range(8192)).replace(b"\x7f", b"~")
        words = ("alpha ledger caf\u00e9 \u6570\u636e\n" * 300).encode()[:6144]
        tones = bytes(R.randrange(0x21, 0x7f) for _ in range(4096))      # printable, never a space
        hanzi = ("\u6570\u636e\u8d26\u672c\u5217\u8868" * 400).encode()[:6144]
        img, at = lay(R, [samples, 4, words, 4, tones, 4, hanzi], size=1 << 16)
        got = {x.offset for x in carver.carve(lambda o, n: img[o:o + n], len(img), cluster=512, text=True)
               if x.type == "txt"}
        self.assertNotIn(at[id(samples)], got)
        self.assertNotIn(at[id(tones)], got)
        self.assertIn(at[id(words)], got)
        self.assertIn(at[id(hanzi)], got)


class TestMovie(unittest.TestCase):
    def test_chunks_out_of_place_make_a_partial_movie(self):
        R = random.Random(9)
        m = qt(R, 60)
        moov = m.index(b"moov") - 4
        movie = m[moov:] + m[:moov]                 # movie box first, chunk offsets shifted with it
        shift = len(m) - moov
        body = bytearray(movie)
        stco = body.index(b"stco")
        n = struct.unpack_from(">I", body, stco + 8)[0]
        for i in range(n):
            o = struct.unpack_from(">I", body, stco + 12 + 4 * i)[0]
            struct.pack_into(">I", body, stco + 12 + 4 * i, o + shift)
        movie = bytes(body)
        whole, at = lay(R, [movie])
        c = [x for x in carve(whole) if x.offset == at[id(movie)]][0]
        self.assertEqual(c.status, "complete (unchecked)")
        a, b = cuts(movie, 30)
        img, at = lay(R, [a, R.randbytes(13 * S), b])
        c = [x for x in carve(img) if x.offset == at[id(a)]][0]
        self.assertEqual(c.status, "partial")
        self.assertLessEqual(c.length, len(a))


if __name__ == "__main__":
    unittest.main()
