"""Carving of files split into sector-aligned fragments with binary data between them (random bytes,
part of another file): the gaps are located by the file's own format (carve.gapsearch). Synthetic
data built here; rust/crates/amanecer-fs/src/carve.rs (gapsearch_cases) builds the same kinds."""
import math
import os
import random
import struct
import sys
import unittest
import zlib

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.dirname(HERE), HERE]
from amanecer.carve import carver  # noqa: E402
from test_carve_fragments import png  # noqa: E402
from test_carve_gapfill import gif  # noqa: E402

DC_BITS = [0, 1, 5, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0]
AC_BITS = [0, 2, 1, 3, 3, 2, 4, 3, 5, 5, 4, 4, 0, 0, 1, 125]
AC_VALS = [0x01, 0x02, 0x03, 0x00] + [r << 4 | s for r in range(16) for s in range(1, 11)
                                      if (r, s) not in ((0, 1), (0, 2), (0, 3))] + [0xF0]


def codes(bits, vals):
    """Canonical Huffman codes (T.81 C.2): {value: (length, code)}."""
    out, code, k = {}, 0, 0
    for n in range(1, 17):
        for _ in range(bits[n - 1]):
            out[vals[k]] = (n, code)
            code += 1
            k += 1
        code <<= 1
    return out


def jpeg(R, side=512):
    """A grayscale baseline JPEG whose Huffman tables have the code lengths of T.81 Annex K: smooth
    DC and a few low-frequency AC coefficients per block."""
    dc, ac = codes(DC_BITS, list(range(12))), codes(AC_BITS, AC_VALS)
    bits = []

    def put(value, n):
        bits.extend((value >> (n - 1 - i)) & 1 for i in range(n))

    def coef(v):
        size = abs(v).bit_length()
        return size, (v if v > 0 else v + (1 << size) - 1)
    for _ in range((side // 8) ** 2):
        size, extra = coef(R.randrange(-12, 13))
        put(dc[size][1], dc[size][0])
        put(extra, size)
        k = 0
        for _n in range(R.randrange(1, 7)):
            run = R.randrange(0, 4)
            if k + run + 1 > 63:
                break
            k += run + 1
            size, extra = coef(R.choice([-1, 1]) * R.randrange(1, 40))
            sym = run << 4 | size
            put(ac[sym][1], ac[sym][0])
            put(extra, size)
        if k < 63:
            put(ac[0][1], ac[0][0])
    bits += [1] * (-len(bits) % 8)
    data = bytes(int("".join(map(str, bits[i:i + 8])), 2) for i in range(0, len(bits), 8))
    dht = b""
    for tc, b, v in ((0x00, DC_BITS, list(range(12))), (0x10, AC_BITS, AC_VALS)):
        dht += bytes([tc] + b + v)
    return (b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00"
            + b"\xff\xc0" + struct.pack(">HBHHB", 11, 8, side, side, 1) + b"\x01\x11\x00"
            + b"\xff\xc4" + struct.pack(">H", 2 + len(dht)) + dht
            + b"\xff\xda" + struct.pack(">HB", 8, 1) + b"\x01\x00\x00\x3f\x00"
            + data.replace(b"\xff", b"\xff\x00") + b"\xff\xd9")


def pixels(R, w, h, scene=0):
    """Smooth RGB samples with a little noise, row after row; `scene` picks the picture."""
    fx, fy = 23 + 9 * scene, 17 + 5 * scene
    out = bytearray()
    for y in range(h):
        for x in range(w):
            for c in range(3):
                v = 128 + 60 * math.sin(x / fx + c + scene) + 50 * math.cos(y / fy - c) + R.randrange(-3, 4)
                out.append(max(0, min(255, int(v))))
    return bytes(out)


def bmp(R, w=320, h=240, scene=0):
    """A 24-bit bottom-up BMP, its rows padded to 4 bytes."""
    rows, pad = pixels(R, w, h, scene), bytes(-w * 3 % 4)
    px = b"".join(rows[y * w * 3:(y + 1) * w * 3] + pad for y in range(h))
    return (b"BM" + struct.pack("<IHHI", 54 + len(px), 0, 0, 54)
            + struct.pack("<IiiHHIIiiII", 40, w, h, 1, 24, 0, len(px), 2835, 2835, 0, 0) + px)


def tiff(R, w=200, h=200, compressed=True, scene=0):
    """An RGB TIFF: Deflate strips of 16 rows with IFD0 after the image data (as Pillow writes
    one), or one uncompressed strip after IFD0."""
    px, stride = pixels(R, w, h, scene), w * 3
    rows = 16 if compressed else h
    strips = [px[i:i + rows * stride] for i in range(0, len(px), rows * stride)]
    if compressed:
        strips = [zlib.compress(s, 6) for s in strips]
    n = len(strips)
    entries = 10
    ifd_size = 2 + 12 * entries + 4
    if compressed:
        data_at = 8
        ifd_at = 8 + sum(map(len, strips))
        ifd_at += ifd_at & 1
        extra_at = ifd_at + ifd_size
    else:
        ifd_at = 8
        extra_at = 8 + ifd_size
    offs_at, counts_at, bps_at = extra_at, extra_at + 4 * n, extra_at + 8 * n
    if not compressed:
        data_at = bps_at + 6
    offsets, pos = [], data_at
    for s in strips:
        offsets.append(pos)
        pos += len(s)

    def entry(tag, typ, count, value):
        return struct.pack("<HHI", tag, typ, count) + value

    def long_or_at(values, at):
        return struct.pack("<I", values[0]) if len(values) == 1 else struct.pack("<I", at)
    ifd = struct.pack("<H", entries) + b"".join([
        entry(256, 4, 1, struct.pack("<I", w)), entry(257, 4, 1, struct.pack("<I", h)),
        entry(258, 3, 3, struct.pack("<I", bps_at)), entry(259, 3, 1, struct.pack("<HH", 8 if compressed else 1, 0)),
        entry(262, 3, 1, struct.pack("<HH", 2, 0)), entry(273, 4, n, long_or_at(offsets, offs_at)),
        entry(277, 3, 1, struct.pack("<HH", 3, 0)), entry(278, 4, 1, struct.pack("<I", rows)),
        entry(279, 4, n, long_or_at([len(s) for s in strips], counts_at)),
        entry(284, 3, 1, struct.pack("<HH", 1, 0))]) + b"\0\0\0\0"
    extra = (struct.pack(f"<{n}I", *offsets) + struct.pack(f"<{n}I", *map(len, strips))
             + struct.pack("<HHH", 8, 8, 8)) if n > 1 else b"\0" * 8 * n + struct.pack("<HHH", 8, 8, 8)
    head = b"II*\0" + struct.pack("<I", ifd_at)
    if compressed:
        body = b"".join(strips)
        return head + body + b"\0" * (ifd_at - 8 - len(body)) + ifd + extra
    return head + ifd + extra + b"".join(strips)


def fragmented(R, data, splits, gaps, at, fill):
    """An image with data at `at`, cut at the sector offsets `splits`, with gaps[i] sectors from
    fill(n) after each piece but the last; random bytes elsewhere."""
    img = bytearray(R.randbytes(at + len(data) + sum(gaps) * 512 + 8192))
    pos, prev = at, 0
    for cut, gap in zip(list(splits) + [len(data)], list(gaps) + [0]):
        img[pos:pos + cut - prev] = data[prev:cut]
        pos += cut - prev
        img[pos:pos + gap * 512] = fill(gap * 512) if gap else b""
        pos += gap * 512
        prev = cut
    return bytes(img)


def carve(img):
    return carver.carve(lambda o, n: img[o:o + n], len(img), cluster=512)


def content(img, c):
    return b"".join(img[o:o + n] for o, n in c.extents)


def fills(R, other):
    """Gap contents: random bytes, and the middle of another file of the same kind."""
    def rand(n):
        return R.randbytes(n)

    def middle(n):
        a = len(other) // 4
        return (other[a:] * (n // max(1, len(other) - a) + 1))[:n]
    return {"random": rand, "other file": middle}


class TestGapSearch(unittest.TestCase):
    def recovered(self, data, splits, gaps, fill):
        R = random.Random(len(data) + len(splits))
        img = fragmented(R, data, splits, gaps, 64 * 512, fill)
        got = [c for c in carve(img) if c.offset == 64 * 512]
        self.assertEqual(len(got), 1)
        self.assertTrue(content(img, got[0]) == data)
        self.assertEqual(got[0].fragments, len(splits) + 1)

    def test_two_and_four_fragments(self):
        R = random.Random(11)
        kinds = {
            # JPEG scan data of the same encoder with the same tables decodes as the file's own:
            # the other file is a GIF
            "jpeg": (jpeg(R), gif(R, 400, 300)),
            "gif": (gif(R, 400, 300), gif(R, 400, 300)),
            "bmp": (bmp(R), bmp(R, scene=1)),
            "png": (png(R, 120), png(R, 120)),
            "tiff deflate": (tiff(R), tiff(R, scene=1)),
            "tiff": (tiff(R, compressed=False), tiff(R, compressed=False, scene=1)),
        }
        for name, (data, other) in kinds.items():
            n = len(data) // 512
            for fill_name, fill in fills(random.Random(5), other).items():
                with self.subTest(kind=name, gap=fill_name):
                    self.recovered(data, [n // 2 * 512], [9], fill)
                    self.recovered(data, [n // 5 * 512, n // 2 * 512, n * 4 // 5 * 512], [21, 3, 40], fill)

    def test_whole_files_are_not_cut(self):
        R = random.Random(12)
        for data in (jpeg(R), gif(R), bmp(R), bmp(R, w=301), tiff(R), tiff(R, compressed=False)):
            with self.subTest(head=data[:4]):
                img = fragmented(random.Random(13), data, [], [], 64 * 512, None)
                got = [c for c in carve(img) if c.offset == 64 * 512]
                self.assertEqual([(c.fragments, content(img, c) == data) for c in got], [(1, True)])


if __name__ == "__main__":
    unittest.main()
