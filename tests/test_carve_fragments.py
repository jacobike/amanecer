"""Carving of FLV, QuickTime without ftyp, linearized and fragmented PDF, JPEG restart-interval
decoding, and joins at sector granularity. Synthetic data built here."""
import os
import random
import struct
import sys
import unittest
import zlib

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.dirname(HERE)]
from amanecer.carve import carver, jpegdec  # noqa: E402
from amanecer.carve import validators as V  # noqa: E402


def flv(R, tags=60):
    out = bytearray(b"FLV\x01\x05\x00\x00\x00\x09")
    prev = 0
    for i in range(tags):
        body = bytes(R.randrange(256) for _ in range(R.randrange(40, 400)))
        out += struct.pack(">I", prev)
        out += bytes([9 if i % 2 else 8]) + len(body).to_bytes(3, "big") + (i * 40).to_bytes(3, "big") + b"\0\0\0\0"
        out += body
        prev = 11 + len(body)
    out += struct.pack(">I", prev)
    return bytes(out)


def box(t, body):
    return struct.pack(">I", 8 + len(body)) + t + body


def qt(R, chunks=40):
    """A QuickTime movie: mdat first (MPEG-4 Part 2 VOPs), moov after it with one video track."""
    data, offs = bytearray(), []
    for _ in range(chunks):
        offs.append(8 + len(data))
        data += b"\0\0\x01\xb6" + bytes(R.randrange(1, 256) for _ in range(R.randrange(300, 1500)))
    mdat = box(b"mdat", bytes(data))
    stsd = box(b"stsd", b"\0" * 4 + struct.pack(">I", 1) + box(b"mp4v", b"\0" * 78))
    stco = box(b"stco", b"\0" * 4 + struct.pack(">I", len(offs)) + b"".join(struct.pack(">I", o) for o in offs))
    trak = box(b"trak", box(b"mdia", box(b"minf", box(b"stbl", stsd + stco))))
    return mdat + box(b"moov", box(b"mvhd", b"\0" * 100) + trak)


def pdf(R, objects=30, linearized=False):
    objs, out = [], bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    if linearized:
        out += b"1 0 obj<</Linearized 1/L 0000000000>>endobj\n"
        objs.append(len(out) - len(b"1 0 obj<</Linearized 1/L 0000000000>>endobj\n"))
    for i in range(len(objs) + 1, objects + 1):
        objs.append(len(out))
        out += b"%d 0 obj\n<< /Type /Thing /N %d /Text (%s) >>\nendobj\n" % (
            i, i, bytes(R.choice(b"abcdefghij ") for _ in range(R.randrange(50, 400))))
    x = len(out)
    out += b"xref\n0 %d\n0000000000 65535 f \n" % (objects + 1)
    out += b"".join(b"%010d 00000 n \n" % o for o in objs)
    out += b"trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n" % (objects + 1, x)
    if linearized:
        out[out.find(b"/L ") + 3:out.find(b"/L ") + 13] = b"%010d" % len(out)
    return bytes(out)


def png(R, chunks=40):
    def chunk(t, b):
        return struct.pack(">I", len(b)) + t + b + struct.pack(">I", zlib.crc32(t + b))
    out = b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", 64, 64, 8, 2, 0, 0, 0))
    for _ in range(chunks):
        out += chunk(b"IDAT", R.randbytes(R.randrange(200, 700)))
    return out + chunk(b"IEND", b"")


def place(R, pieces, size=1 << 20):
    img = bytearray(R.randbytes(size))
    for off, b in pieces:
        img[off:off + len(b)] = b
    return bytes(img)


def carve(img, **kw):
    return carver.carve(lambda o, n: img[o:o + n], len(img), cluster=512, **kw)


class TestLengths(unittest.TestCase):
    def test_flv_length(self):
        f = flv(random.Random(1))
        v = V.flv(V.BytesReader(f + b"\x01junk" * 50))
        self.assertEqual((v.level, v.length), ("structure", len(f)))

    def test_qt_mdat_first(self):
        m = qt(random.Random(2))
        v = V.qt(V.BytesReader(m + b"\xffjunk" * 50))
        self.assertEqual((v.level, v.length, v.kind), ("structure", len(m), "mov"))

    def test_pdf_linearized_length(self):
        p = pdf(random.Random(3), linearized=True)
        self.assertEqual(V.linearized_length(p[:1024]), len(p))
        v = V.pdf(V.BytesReader(p + b"\n1 0 obj junk" * 20))
        self.assertEqual((v.level, v.length), ("structure", len(p)))


def flv_sample(sizes):
    out, prev = bytearray(b"FLV\x01\x05\0\0\0\x09"), 0
    for i, n in enumerate(sizes):
        out += struct.pack(">I", prev) + bytes([9 if i % 2 else 8]) + n.to_bytes(3, "big") + bytes(7)
        out += bytes((k * 7 + i) & 0xFF | 0x80 for k in range(n))
        prev = 11 + n
    return bytes(out + struct.pack(">I", prev))


def verdict(v):
    return None if v is None else (v.level, v.length, v.good, v.fail, v.meta)


class TestFlvWalk(unittest.TestCase):
    """The same cases and values as flv_cases in rust/crates/amanecer-fs/src/carve/validate/extra.rs."""

    def walk(self, data):
        return verdict(V.flv(V.BytesReader(data)))

    def test_whole_and_followed(self):
        f = flv_sample([100, 0, 300])
        whole = ("structure", 458, 0, 0, {"tags": 3, "_joincheck": True})
        self.assertEqual(len(f), 458)
        self.assertEqual(self.walk(f), whole)
        self.assertEqual(self.walk(f + b"\x01junk" * 50), whole)
        one = flv_sample([5])
        self.assertEqual(self.walk(one), ("structure", 33, 0, 0, {"tags": 1}))

    def test_truncated(self):
        f = flv_sample([100, 0, 300])
        for cut in (150, 300, 456):                 # inside the third tag, inside its PreviousTagSize
            self.assertEqual(self.walk(f[:cut]), ("partial", None, 143, cut, {"tags": 2}))
        # on a tag boundary nothing says more should follow
        self.assertEqual(self.walk(f[:143]), ("structure", 143, 0, 0, {"tags": 2, "_joincheck": True}))
        self.assertEqual(self.walk(f[:13]), ("partial", None, 13, 13, {"tags": 0}))

    def test_hostile(self):
        f = flv_sample([100, 0, 300])
        wrong = bytearray(f)
        wrong[127] ^= 1                             # PreviousTagSize of the first tag
        self.assertEqual(self.walk(bytes(wrong)), ("partial", None, 13, 124, {"tags": 0}))
        stream = bytearray(f)
        stream[138] = 1                             # StreamID of the second tag
        self.assertEqual(self.walk(bytes(stream)), ("partial", None, 128, 128, {"tags": 1}))
        huge = bytearray(f)
        huge[14:17] = b"\xff\xff\xff"               # DataSize past the data
        self.assertEqual(self.walk(bytes(huge)), ("partial", None, 13, 458, {"tags": 0}))
        for at, value in ((4, 0x0D), (8, 10), (12, 1), (3, 2)):
            other = bytearray(f)
            other[at] = value                       # reserved flags, header size, PreviousTagSize0, version
            self.assertIsNone(self.walk(bytes(other)))
        self.assertIsNone(self.walk(f[:12]))


class TestQtWalk(unittest.TestCase):
    """The same cases and values as qt_cases in rust/crates/amanecer-fs/src/carve/validate/media.rs."""

    moov = box(b"moov", box(b"mvhd", bytes(100)) + box(b"trak", b"\x07" * 40))
    mdat = box(b"mdat", b"\x55" * 300)

    def walk(self, data):
        v = V.qt(V.BytesReader(data))
        return None if v is None else (v.level, v.length, v.good, v.fail, v.kind)

    def test_whole_and_followed(self):
        late = self.mdat + self.moov
        self.assertEqual((len(self.moov), len(self.mdat)), (164, 308))
        self.assertEqual(self.walk(late), ("structure", 472, 0, 0, "mov"))
        self.assertEqual(self.walk(late + b"\xffjunk" * 50), ("structure", 472, 0, 0, "mov"))
        self.assertEqual(self.walk(late + self.moov), ("structure", 472, 0, 0, "mov"))    # a second moov: another file
        early = (box(b"pnot", bytes(12)) + box(b"PICT", b"\x01" * 9) + self.moov + box(b"free", bytes(4))
                 + box(b"wide", b"") + self.mdat)
        self.assertEqual(self.walk(early), ("structure", 529, 0, 0, "mov"))
        self.assertEqual(self.walk(early[:400]), ("partial", None, 221, 400, "mov"))

    def test_truncated_or_incomplete(self):
        late = self.mdat + self.moov
        self.assertEqual(self.walk(late[:400]), ("partial", None, 0, 400, "mov"))
        self.assertEqual(self.walk(self.mdat[:200]), ("partial", None, 0, 200, "mov"))
        self.assertEqual(self.walk(self.mdat + b"\xee" * 64), ("partial", None, 0, 308, "mov"))
        self.assertEqual(self.walk(self.moov + b"\xee" * 64), ("partial", None, 164, 164, "mov"))
        self.assertEqual(self.walk(self.moov + b"\0\0\0\0mdat" + b"\x03" * 50), ("partial", None, 164, 222, "mov"))

    def test_64_bit_sizes(self):
        def wide(n):
            return b"\0\0\0\x01mdat" + struct.pack(">Q", n) + b"\x09" * 24 + self.moov
        self.assertEqual(self.walk(wide(40)), ("structure", 204, 0, 0, "mov"))
        self.assertEqual(self.walk(wide(2 ** 64 - 1)), ("partial", None, 0, 204, "mov"))
        self.assertIsNone(self.walk(wide(15)))

    def test_not_a_movie(self):
        for data in (b"\0\0\0\x07free\0\0\0\0", box(b"wide", bytes(4)), box(b"pnot", bytes(11)),
                     box(b"moov", bytes(100)), box(b"moov", box(b"trak", bytes(40))),
                     box(b"moov", box(b"mvhd", bytes(100)) + bytes([0, 0, 0, 9, 1, 2, 3, 4, 5, 6])),
                     box(b"moov", box(b"mvhd", bytes(60))), box(b"PICT", bytes(20)), box(b"ftyp", bytes(20)),
                     b"\0\0\0\x08mda"):
            self.assertIsNone(self.walk(data), data)


class TestPdfStatedLength(unittest.TestCase):
    """The same cases and values as the tests in rust/crates/amanecer-fs/src/recovered/length/document.rs."""

    def lin(self, dictionary):
        return V.linearized_length(b"%PDF-1.4\n%\xc3\xa2\xc3\xa3\n" + dictionary.encode())

    def test_linearized_length(self):
        self.assertEqual(self.lin("1 0 obj<</Linearized 1/L 0000012345>>endobj"), 12345)
        self.assertEqual(self.lin("43 0 obj\r<< /Linearized 1.0 /O 45 /H [ 1 2 ] /L 987 /E 5 /N 1 /T 6 >>\rendobj"), 987)
        self.assertEqual(self.lin("% note\n7 0 obj <</L 55 % length\n/Linearized 1>>"), 55)
        self.assertEqual(self.lin("1 0 obj<</Linearized 1/L 9999999999999999999>>"), 9999999999999999999)
        for d in ("1 0 obj<</Linearized 1/L %s>>" % ("1" * 40), "1 0 obj<</Linearized 1/L %s>>" % ("0" * 20),
                  "1 0 obj<</Linearized 1/N 3>>", "1 0 obj<</L 500/N 3>>", "1 0 obj<</Linearized 1/H [/L 500]>>",
                  "1 0 obj<</Linearized 1/Length 500>>", "1 0 obj<</Linearized 1/L -500>>",
                  "1 0 obj<</Linearized 1/L 500.0>>",
                  "1 0 obj<</Type/Catalog>>endobj 2 0 obj<</Linearized 1/L 500>>", "1 0 obj<</Linearized 1/L 500",
                  "1 0 obj<</Linearized 1/L 500/S (text)>>", "1 0 obj<</Linearized 1/L 500/D <</A 1>> >>",
                  "1 0 obj<</Linearized 1/L 500 ] >>", "1 0 obj[/Linearized 1/L 500]",
                  "1 0obj<</Linearized 1/L 500>>", "x 0 obj<</Linearized 1/L 500>>",
                  "1 0 obj<</Linearized 1/L 500" + " " * 1024 + ">>"):
            self.assertEqual(self.lin(d), 0, d)
        self.assertEqual(V.linearized_length(b"1 0 obj<</Linearized 1/L 500>>"), 0)
        self.assertEqual(V.linearized_length(b""), 0)

    def test_trailer_closes(self):
        for tail in (b"startxref\n116\n%%EOF\n", b">>\r\nstartxref\r\n0\r\n%%EOF\r\n", b"startxref 499 %%EOF"):
            self.assertTrue(V.trailer_closes(tail, 500), tail)
        for tail in (b"startxref\n500\n%%EOF\n", b"startxref\n116\n%%EOF\n\n", b"startxref\n116\n%%EOF \n",
                     b"startxref\n116%%EOF\n", b"startxref116\n%%EOF\n", b"startxref\n\n%%EOF\n",
                     b"xref\n116\n%%EOF\n", b"116\n%%EOF\n", b"%%EOF\n", b"EOF", b""):
            self.assertFalse(V.trailer_closes(tail, 500), tail)
        self.assertFalse(V.trailer_closes(b"startxref\n" + b"1" * 40 + b"\n%%EOF\n", 2 ** 64 - 1))

    def test_pdf_uses_the_stated_length(self):
        p = pdf(random.Random(3), linearized=True)
        junk = b"\n1 0 obj junk" * 20
        v = V.pdf(V.BytesReader(p + junk))
        self.assertEqual((v.level, v.length), ("structure", len(p)))
        # a stated length that no trailer ends at is not used: the xref walk decides
        at = p.find(b"/L ") + 3
        for stated in (len(p) - 7, len(p) + 5):
            q = p[:at] + b"%010d" % stated + p[at + 10:]
            v = V.pdf(V.BytesReader(q + junk))
            self.assertEqual((v.level, v.length), ("structure", len(p)), stated)
        # truncated before the stated length
        v = V.pdf(V.BytesReader(p[:len(p) - 40]))
        self.assertEqual((v.level, v.good, v.fail), ("partial", 0, len(p) - 40))


class TestJoins(unittest.TestCase):
    def check_two(self, data, kind, seed, split, gap, gap_head=b""):
        R = random.Random(seed)
        img = place(R, [(4096 + split, gap_head), (4096, data[:split]), (4096 + split + gap, data[split:])])
        got = [c for c in carve(img) if c.offset == 4096]
        self.assertTrue(got, kind)
        c = got[0]
        out = b"".join(img[o:o + n] for o, n in c.extents)
        self.assertEqual(out, data, kind)
        self.assertEqual(c.fragments, 2)
        self.assertNotEqual(c.status, "intact")

    def test_flv_two_fragments(self):
        f = flv(random.Random(4), 120)
        self.check_two(f, "flv", 5, 512 * 37, 512 * 5)

    def test_pdf_two_fragments(self):
        p = pdf(random.Random(6), 60)
        self.check_two(p, "pdf", 7, 512 * 11, 512 * 3)

    def test_qt_two_fragments(self):
        # the gap starts with another file's header: that sector is the split
        m = qt(random.Random(8), 60)
        self.check_two(m, "qt", 9, 512 * 40, 512 * 9, gap_head=b"\xff\xd8\xff\xe0\x00\x10JFIF\x00")

    def test_qt_uncertain_split_is_said(self):
        m = qt(random.Random(8), 60)
        R = random.Random(9)
        img = place(R, [(4096, m[:512 * 40]), (4096 + 512 * 49, m[512 * 40:])])
        c = [c for c in carve(img) if c.offset == 4096][0]
        self.assertEqual(c.length, len(m))
        self.assertIn("uncertain", c.meta.get("split", ""))


class TestThreeFragments(unittest.TestCase):
    def test_png_three_pieces(self):
        R = random.Random(11)
        p = png(R, 50)
        a, b = 512 * 9, 512 * 25
        img = place(R, [(4096, p[:a]), (4096 + a + 1024, p[a:b]), (4096 + b + 1024 + 2560, p[b:])])
        c = [c for c in carve(img) if c.offset == 4096][0]
        self.assertEqual(b"".join(img[o:o + n] for o, n in c.extents), p)
        self.assertEqual((c.fragments, c.status), (3, "intact"))


class TestJpegInterval(unittest.TestCase):
    def setUp(self):
        dht = b"\xff\xc4" + struct.pack(">H", 2 + 2 * 18)
        for tc in (0x00, 0x10):                         # one 1-bit code '0': DC size 0 / AC EOB
            dht += bytes([tc]) + bytes([1] + [0] * 15) + b"\x00"
        sof = b"\xff\xc0" + struct.pack(">HBHHB", 11, 8, 8, 8, 1) + b"\x01\x11\x00"
        dri = b"\xff\xdd\x00\x04\x00\x03"
        sos = b"\xff\xda" + struct.pack(">HB", 8, 1) + b"\x01\x00" + b"\x00\x3f\x00"
        self.ctx = jpegdec.header(b"\xff\xd8" + dht + sof + dri + sos)

    def test_exact_interval(self):
        self.assertEqual(self.ctx.dri, 3)
        self.assertTrue(jpegdec.interval_ok(self.ctx, b"\x03"))      # 3 MCUs = 6 bits, then 1-padding

    def test_wrong_interval(self):
        for d in (b"\x00", b"\x03\x00", b"\xff\x00", b"\x80"):
            self.assertFalse(jpegdec.interval_ok(self.ctx, d), d)


class TestTextRuns(unittest.TestCase):
    """Plain-text runs: adjacent runs merge, tiny ones are dropped unless asked for."""

    def image(self):
        R = random.Random(7)
        line = b"the quick brown fox jumps over the lazy dog\n"
        text = (line * 200)[:1536]                 # three sectors of text, a NUL in the middle of the second
        text = text[:700] + b"\x00" * 10 + text[710:]
        tiny = (line * 12)[:512]
        img = bytearray(R.randbytes(1 << 16))
        img[8192:8192 + len(text)] = text
        img[30720:30720 + len(tiny)] = tiny
        return bytes(img)

    def test_merge_and_drop(self):
        got = [c for c in carve(self.image(), text=True) if c.type == "txt"]
        self.assertEqual([(c.offset, len(c.extents)) for c in got if c.offset < 16384], [(8192, 2)])
        self.assertFalse([c for c in got if c.offset == 30720])

    def test_keep_small(self):
        got = [c for c in carve(self.image(), text=True, min_text=0) if c.type == "txt"]
        self.assertTrue([c for c in got if c.offset == 30720])


if __name__ == "__main__":
    unittest.main()
