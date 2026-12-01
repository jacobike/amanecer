"""Carving of files split into sector-aligned fragments with text between them: the foreign
sectors are removed only on the evidence of the file's own check (carve.gapfill). Synthetic data
built here: the same layouts as gapfill_cases in rust/crates/amanecer-fs/src/carve.rs."""
import os
import random
import struct
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.dirname(HERE), HERE]
from amanecer.carve import carver, gapfill, jpegdec  # noqa: E402
from test_carve_fragments import png  # noqa: E402

FILL = b"=== filler line of plain text, not part of any file ===\n"


class Bits:
    def __init__(self):
        self.bits = []

    def put(self, value, n):
        self.bits += [(value >> (n - 1 - i)) & 1 for i in range(n)]

    def bytes(self, msb=True):
        b = self.bits + [1] * (-len(self.bits) % 8)
        out = bytearray()
        for i in range(0, len(b), 8):
            byte = 0
            for k in range(8):
                byte |= b[i + k] << (7 - k if msb else k)
            out.append(byte)
        return bytes(out)


def jpeg(R, w=768, h=768):
    """A grayscale baseline JPEG whose two one-bit Huffman tables code DC sizes 0 and 1 and the AC
    symbols EOB and (run 0, size 1): every block is random coefficients that decode."""
    sof = b"\xff\xc0" + struct.pack(">HBHHB", 11, 8, h, w, 1) + b"\x01\x11\x00"
    dht = b"\xff\xc4" + struct.pack(">H", 2 + 2 * 19)
    for tc, vals in ((0x00, b"\x00\x01"), (0x10, b"\x00\x01")):
        dht += bytes([tc, 2] + [0] * 15) + vals
    sos = b"\xff\xda" + struct.pack(">HB", 8, 1) + b"\x01\x00\x00\x3f\x00"
    bits = Bits()
    for _ in range(-(-w // 8) * -(-h // 8)):
        s = R.randrange(2)
        bits.put(s, 1)
        bits.put(R.randrange(2), s)
        k = R.randrange(64)
        for _ in range(k):
            bits.put(1, 1)
            bits.put(R.randrange(2), 1)
        if k < 63:
            bits.put(0, 1)
    data = bits.bytes().replace(b"\xff", b"\xff\x00")
    return b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00" + sof + dht + sos + data + b"\xff\xd9"


def gif(R, w=300, h=200):
    """An 8-bit GIF of random pixels coded with 9-bit LZW codes: a clear code every 254 pixels
    keeps the table below 512 entries."""
    bits, left = Bits(), w * h
    codes = []
    while left:
        n = min(254, left)
        codes += [256] + [R.randrange(256) for _ in range(n)]
        left -= n
    codes.append(257)
    for c in codes:
        bits.bits += [(c >> i) & 1 for i in range(9)]
    lzw = Bits.bytes(bits, msb=False)
    sub = b"".join(bytes([len(lzw[i:i + 255])]) + lzw[i:i + 255] for i in range(0, len(lzw), 255)) + b"\0"
    pal = bytes(R.randrange(256) for _ in range(768))
    return (b"GIF89a" + struct.pack("<HHBBB", w, h, 0xF7, 0, 0) + pal + b","
            + struct.pack("<HHHHB", 0, 0, w, h, 0) + b"\x08" + sub + b";")


def bmp(R, w=300, h=200, uniform=None):
    """A 24-bit BMP of a noisy diagonal gradient (or one byte everywhere)."""
    stride = (w * 3 + 3) & ~3
    px = bytearray(stride * h)
    for y in range(h):
        for x in range(w * 3):
            px[y * stride + x] = uniform if uniform is not None else (x + 2 * y + R.randrange(4)) & 0xFF
    return (b"BM" + struct.pack("<IHHI", 54 + len(px), 0, 0, 54)
            + struct.pack("<IiiHHIIiiII", 40, w, h, 1, 24, 0, len(px), 2835, 2835, 0, 0) + bytes(px))


def fragmented(R, data, splits, gaps, at):
    """An image with data at `at`, cut at the sector offsets `splits`, with `gaps` sectors of text
    after each piece but the last; random bytes elsewhere."""
    img = bytearray(R.randbytes(at + len(data) + sum(gaps) * 512 + 8192))
    pos, prev = at, 0
    for cut, gap in zip(list(splits) + [len(data)], list(gaps) + [0]):
        img[pos:pos + cut - prev] = data[prev:cut]
        pos += cut - prev
        img[pos:pos + gap * 512] = (FILL * (gap * 512 // len(FILL) + 1))[:gap * 512]
        pos += gap * 512
        prev = cut
    return bytes(img)


def carve(img):
    return carver.carve(lambda o, n: img[o:o + n], len(img), cluster=512)


def content(img, c):
    return b"".join(img[o:o + n] for o, n in c.extents)


class TestGapFill(unittest.TestCase):
    def recovered(self, data, splits, gaps):
        R = random.Random(len(data))
        img = fragmented(R, data, splits, gaps, 64 * 512)
        got = [c for c in carve(img) if c.offset == 64 * 512]
        self.assertEqual(len(got), 1)
        self.assertEqual(content(img, got[0]), data)
        self.assertEqual(got[0].fragments, len(splits) + 1)
        return got[0]

    def test_decoders_accept_the_samples(self):
        j = jpeg(random.Random(1))
        c = jpegdec.header(j)
        self.assertTrue(jpegdec.scan_ok(c, j[c.start:]))
        cut = j[:20480] + FILL * 20 + j[20480:]
        self.assertFalse(jpegdec.scan_ok(c, cut[c.start:]))
        self.assertTrue(gapfill.gif_ok(gif(random.Random(2))))

    def test_two_and_four_fragments(self):
        R = random.Random(3)
        # jpeg(Random(95)) cut into four has a stuffed 0xFF 0x00 split by a join: its walk
        # breaks on the last byte before the text
        for data in (jpeg(R), jpeg(random.Random(95)), gif(R), bmp(R), bmp(R, w=301), png(R, 200)):
            n = len(data) // 512
            with self.subTest(head=data[:4]):
                self.recovered(data, [n // 2 * 512], [7])
                c = self.recovered(data, [n // 5 * 512, n // 2 * 512, n * 4 // 5 * 512], [12, 3, 2])
                self.assertIn("fragments", c.meta)

    def test_uniform_printable_bitmap_is_not_cut(self):
        data = bmp(None, w=400, h=100, uniform=0x2A)
        img = fragmented(random.Random(5), data, [], [], 64 * 512)
        got = [c for c in carve(img) if c.offset == 64 * 512]
        self.assertEqual([(c.fragments, c.length) for c in got], [(1, len(data))])

    def test_whole_file_with_text_after_it_is_kept(self):
        data = jpeg(random.Random(6), 256, 256)
        img = fragmented(random.Random(7), data + bytes(-len(data) % 512) + FILL * 40, [], [], 64 * 512)
        got = [c for c in carve(img) if c.offset == 64 * 512]
        self.assertEqual([(c.fragments, content(img, c) == data) for c in got], [(1, True)])


if __name__ == "__main__":
    unittest.main()
