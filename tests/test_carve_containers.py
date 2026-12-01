"""Carving of Sun AU, ASF (WMA, WMV), MPEG program streams, WIM, PCX, V7 tar, RIFF files whose
size field counts the whole file, and MP3 files whose last frame is cut by an ID3v1 tag.
Synthetic data built here, each file to its format's description."""
import os
import random
import struct
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.dirname(HERE)]
from amanecer.carve import validators as V  # noqa: E402
from amanecer.carve import carver, container_walks as C  # noqa: E402


def walk(fn, data):
    v = fn(V.Reader(lambda o, n: data[o:o + n], 0, len(data)))
    return v and (v.level, v.kind, v.length, v.good, v.fail)


def whole(kind, data):
    return ("structure", kind, len(data), 0, 0)


def au(R, size=None, body=3000):
    """Sun audio: header, an annotation, 8-bit linear samples."""
    head = b".snd" + struct.pack(">5I", 32, body if size is None else size, 2, 8000, 1) + b"ledger\0\0"
    return head + R.randbytes(body)


def _object(guid, body):
    return guid + struct.pack("<Q", 24 + len(body)) + body


def asf(R, video=False, packets=12, packet=600, flags=2, index=True):
    """An ASF file: Header Object with File Properties and Stream Properties, a Data Object of
    fixed-size packets, and a Simple Index Object."""
    props = R.randbytes(16) + bytes(48) + struct.pack("<4I", flags, packet, packet, 64000)
    streams = [C.ASF_AUDIO] + ([C.ASF_VIDEO] if video else [])
    children = [_object(C.ASF_FILE_PROPERTIES, props)]
    children += [_object(C.ASF_STREAM_PROPERTIES, s + bytes(16) + bytes(8) + struct.pack("<IIH", 0, 0, 1) + bytes(4))
                 for s in streams]
    out = _object(C.ASF_HEADER, struct.pack("<I", len(children)) + b"\x01\x02" + b"".join(children))
    out += _object(C.ASF_DATA, R.randbytes(16) + struct.pack("<Q", packets) + b"\x01\x01"
                   + b"".join(b"\x82\0\0\x08\x5d" + R.randbytes(packet - 5) for _ in range(packets)))
    if index:
        out += _object(C.ASF_INDEXES[0], R.randbytes(16) + struct.pack("<QII", 10000000, 1, 4) + R.randbytes(24))
    return out


PACK = b"\0\0\x01\xba\x44\x00\x04\x00\x04\x01\x01\x89\xc3\xf8"      # MPEG-2 pack header, no stuffing


def _unit(sid, body):
    return b"\0\0\x01" + bytes([sid]) + struct.pack(">H", len(body)) + body


def mpeg(R, packs=20, end=True):
    """An MPEG-2 program stream: packs of a video and an audio PES packet, padding, end code."""
    out = PACK + _unit(0xBB, bytes.fromhex("80c4e104e17fe0e0e8c0c020"))
    for i in range(packs):
        if i:
            out += PACK
        out += _unit(0xE0, R.randbytes(R.randrange(400, 1800))) + _unit(0xC0, R.randbytes(300))
    out += PACK + _unit(0xBE, b"\xff" * 700)
    return out + (b"\0\0\x01\xb9" if end else b"")


def _resource(size, flags, off):
    return struct.pack("<QQQ", size | flags << 56, off, size)


def wim(R, sizes=(3000, 1200, 700), integrity=True):
    """A WIM archive: stored resources, a lookup table naming them, UTF-16 XML data and an
    integrity table, with the resource headers of the 208-byte header pointing at them."""
    body, table = b"", b""
    for size in sizes:
        table += _resource(size, 0, 208 + len(body)) + struct.pack("<HI", 1, 1) + R.randbytes(20)
        body += R.randbytes(size)
    table_at = 208 + len(body)
    xml = "﻿<WIM><TOTALBYTES>0</TOTALBYTES></WIM>".encode("utf-16-le")
    xml_at = table_at + len(table)
    check = R.randbytes(92)
    h = b"MSWIM\0\0\0" + struct.pack("<III", 208, 0x10D00, 0) + struct.pack("<I", 0) + R.randbytes(16)
    h += struct.pack("<HHI", 1, 1, 1) + _resource(len(table), 2, table_at) + _resource(len(xml), 2, xml_at)
    h += _resource(0, 0, 0) + struct.pack("<I", 0)
    h += _resource(len(check), 0, xml_at + len(xml)) if integrity else _resource(0, 0, 0)
    h = h.ljust(208, b"\0")
    return h + body + table + xml + (check if integrity else b"")


def pcx(R, width=150, height=90, planes=1, palette=True):
    """A version 5 PCX image, 8 bits per plane, every scan line encoded on its own."""
    line = width + (width & 1)
    h = bytes((10, 5, 1, 8)) + struct.pack("<6H", 0, 0, width - 1, height - 1, 72, 72) + bytes(48)
    h += bytes((0, planes)) + struct.pack("<HH", line, 1)
    h = h.ljust(128, b"\0")
    out = bytearray(h)
    for _ in range(height):
        row = bytes(R.choice((0x10, 0x20, 0xC8, 0x30)) for _ in range(line * planes))
        i = 0
        while i < len(row):
            n = 1
            while i + n < len(row) and row[i + n] == row[i] and n < 63:
                n += 1
            if n > 1 or row[i] >= 0xC0:
                out += bytes((0xC0 | n, row[i]))
            else:
                out.append(row[i])
            i += n
    if palette:
        out += b"\x0c" + R.randbytes(768)
    return bytes(out)


def _v7_header(name, size):
    h = bytearray(512)
    h[:len(name)] = name
    for at, width, value in ((100, 8, 0o644), (108, 8, 0o1750), (116, 8, 0o1750), (124, 12, size),
                             (136, 12, 0o14000000000)):
        h[at:at + width] = b"%0*o\0" % (width - 1, value)
    h[156] = ord("0")
    h[148:156] = b" " * 8
    h[148:156] = b"%06o\0 " % sum(h)
    return bytes(h)


def tar_v7(R, sizes=(1500, 512, 20)):
    """A V7 tar archive (no 'ustar' magic): members padded to 512 bytes, two zero blocks."""
    out = b""
    for i, size in enumerate(sizes):
        data = R.randbytes(size)
        out += _v7_header(b"alpha/ledger%d.dat" % i, size) + data + bytes(-size % 512)
    return out + bytes(1024)


def wav_whole_size(R, n=6000):
    """A WAV file whose RIFF size field holds the length of the whole file."""
    fmt = b"fmt " + struct.pack("<IHHIIHH", 16, 1, 1, 8000, 8000, 1, 8)
    data = b"data" + struct.pack("<I", n) + R.randbytes(n)
    body = b"WAVE" + fmt + data
    return b"RIFF" + struct.pack("<I", 8 + len(body)) + body


FRAME = b"\xff\xfb\x90\x00"         # MPEG-1 Layer III, 128 kbit/s, 44.1 kHz: 417 bytes


def id3v1(title=b"alpha", year=b"2001"):
    return b"TAG" + title.ljust(30, b"\0") + b"ledger".ljust(30, b"\0") + bytes(30) + year + bytes(29) + b"\x03\x0c"


def mp3_cut(R, frames=30, cut=200):
    """An MP3 file: ID3v2 tag, whole frames, a last frame cut after `cut` bytes, an ID3v1 tag."""
    tit2 = b"TIT2" + struct.pack(">I", 6) + b"\0\0\0alpha"
    tag = b"ID3\x03\0\0" + bytes((0, 0, 0, len(tit2))) + tit2
    audio = b"".join(FRAME + R.randbytes(413) for _ in range(frames))
    return tag + audio + (FRAME + R.randbytes(413))[:cut] + id3v1()


class AuTest(unittest.TestCase):
    def test_walk(self):
        R = random.Random(1)
        f = au(R)
        self.assertEqual(walk(V.au, f), whole("au", f))
        self.assertEqual(walk(V.au, f + R.randbytes(900)), whole("au", f))
        self.assertEqual(walk(V.au, f[:2000]), ("partial", "au", None, 32, 2000))
        self.assertEqual(walk(V.au, au(R, 0xFFFFFFFF)), ("partial", "au", None, 32, 3032))
        for at, value in ((15, 9), (23, 0), (7, 8)):       # encoding, channels, offset inside the header
            bad = bytearray(f)
            bad[at] = value
            self.assertIsNone(walk(V.au, bytes(bad)), at)


class AsfTest(unittest.TestCase):
    def test_walk(self):
        R = random.Random(2)
        a = asf(R, index=False)
        self.assertEqual(walk(V.asf, a + R.randbytes(500)), whole("wma", a))
        v = asf(R, video=True)
        self.assertEqual(walk(V.asf, v + bytes(500)), whole("wmv", v))
        hsize = struct.unpack_from("<Q", a, 16)[0]
        # cut inside the data, a broadcast file, a data object that is not whole packets
        self.assertEqual(walk(V.asf, a[:-1]), ("partial", "wma", None, len(a) - 600, len(a) - 1))
        q = hsize + 50 + 1200
        for at, value in ((0, 0x81), (4, 0x9D), (0, 0x08)):     # a packet that does not start like one
            bad = bytearray(a)
            bad[q + at] = value
            self.assertEqual(walk(V.asf, bytes(bad)), ("partial", "wma", None, q, q), at)
        plain = a[:q] + b"\x08\x5d" + a[q + 2:]                # no error correction data
        self.assertEqual(walk(V.asf, plain), whole("wma", plain))
        self.assertEqual(walk(V.asf, asf(R, flags=3, index=False))[:2], ("partial", "wma"))
        bad = bytearray(a)
        bad[hsize + 16] ^= 1
        self.assertEqual(walk(V.asf, bytes(bad)), ("partial", "wma", None, 0, hsize + 50))
        # an index object cut short keeps the end of the data as the last good offset
        self.assertEqual(walk(V.asf, v[:-5])[:4], ("partial", "wmv", None, len(v) - 80))
        # reserved bytes, a header object that overruns the header
        for at, value in ((29, 3), (46, 0xF0)):
            bad = bytearray(a)
            bad[at] = value
            self.assertIsNone(walk(V.asf, bytes(bad)), at)


class MpegTest(unittest.TestCase):
    def test_walk(self):
        R = random.Random(3)
        f = mpeg(R)
        self.assertEqual(walk(V.mpeg_ps, f + R.randbytes(800)), whole("mpg", f))
        g = mpeg(R, end=False)
        self.assertEqual(walk(V.mpeg_ps, g + bytes(800)), whole("mpg", g))
        # cut inside a packet, an unbounded packet, a first pack with no system header
        self.assertEqual(walk(V.mpeg_ps, g[:-10]), ("partial", "mpg", None, len(g) - 706, len(g) - 10))
        self.assertEqual(walk(V.mpeg_ps, g + _unit(0xE0, b"") + bytes(40)), ("partial", "mpg", None, len(g), len(g)))
        self.assertIsNone(walk(V.mpeg_ps, PACK + _unit(0xE0, R.randbytes(80))))
        bad = bytearray(f)
        bad[6] = 0
        self.assertIsNone(walk(V.mpeg_ps, bytes(bad)))


class WimTest(unittest.TestCase):
    def test_walk(self):
        R = random.Random(4)
        f = wim(R)
        self.assertEqual(walk(V.wim, f + R.randbytes(700)), whole("wim", f))
        g = wim(R, integrity=False)
        self.assertEqual(walk(V.wim, g + bytes(700)), whole("wim", g))
        self.assertEqual(walk(V.wim, f[:-3]), ("partial", "wim", None, 208, len(f) - 3))
        # header size, part number, a resource inside the header, XML that is not UTF-16
        xml_at = struct.unpack_from("<Q", f, 80)[0]
        for at, value in ((8, 0xD1), (40, 2), (xml_at, ord("<"))):
            bad = bytearray(f)
            bad[at] = value
            self.assertIsNone(walk(V.wim, bytes(bad)), at)
        self.assertIsNone(walk(V.wim, f[:56] + struct.pack("<Q", 100) + f[64:]))


class PcxTest(unittest.TestCase):
    def test_walk(self):
        R = random.Random(5)
        f = pcx(R)
        self.assertEqual(walk(V.pcx, f + R.randbytes(900)), whole("pcx", f))
        g = pcx(R, planes=3, palette=False)
        self.assertEqual(walk(V.pcx, g + b"\x0c" + bytes(900)), whole("pcx", g))
        cut = walk(V.pcx, g[:-30])
        self.assertEqual((cut[0], cut[4]), ("partial", len(g) - 30))
        # a run that crosses the end of its scan line
        bad = bytearray(g[:128]) + bytes((0xC0 | 63, 1)) * 8
        self.assertEqual(walk(V.pcx, bytes(bad))[:4], ("partial", "pcx", None, 128))
        for at, value in ((2, 0), (3, 3), (64, 1), (65, 5), (66, 151), (100, 1)):
            bad = bytearray(f)
            bad[at] = value
            self.assertIsNone(walk(V.pcx, bytes(bad)), at)


class TarTest(unittest.TestCase):
    def test_walk(self):
        R = random.Random(6)
        f = tar_v7(R)
        self.assertEqual(walk(V.tar, f + R.randbytes(600))[:3], ("structure", "tar", len(f)))
        self.assertTrue(V.tar_v7(f[:512]))
        self.assertEqual(list(V.tar_probe(R.randbytes(1024) + f)), [1024, 3072, 4096])
        bad = bytearray(f[:512])
        bad[0] = 0x07                       # a name that starts with a control character
        self.assertFalse(V.tar_v7(bytes(bad)))
        bad = bytearray(f[:512])
        bad[110] = ord("9")                 # not octal
        self.assertFalse(V.tar_v7(bytes(bad)))
        bad = bytearray(f[:512])
        bad[1] ^= 1                         # checksum
        self.assertFalse(V.tar_v7(bytes(bad)))


class RiffTest(unittest.TestCase):
    def test_size_counts_the_whole_file(self):
        R = random.Random(7)
        f = wav_whole_size(R)
        self.assertEqual(walk(V.riff, f + R.randbytes(600)), whole("wav", f))
        self.assertEqual(walk(V.riff, f + b"LIST" + struct.pack("<I", 40) + bytes(40))[:3], ("structure", "wav", len(f)))
        # an empty chunk in the last 8 bytes is part of the file
        n = len(f) - 8
        ok = f[:4] + struct.pack("<I", n) + f[8:n] + b"junk" + bytes(4)
        self.assertEqual(walk(V.riff, ok), whole("wav", ok))


class Mp3Test(unittest.TestCase):
    def test_id3v1_in_the_last_frame(self):
        R = random.Random(8)
        f = mp3_cut(R)
        self.assertEqual(walk(V.mp3, f + bytes(900)), whole("mp3", f))
        self.assertEqual(walk(V.mp3, f + R.randbytes(900)), whole("mp3", f))
        # a tag whose text holds control characters is not a tag
        bad = f[:-120] + b"\x01" + f[-119:]
        self.assertEqual(walk(V.mp3, bad + bytes(900))[:3], ("structure", "mp3", len(f) - 128 - 200 + 417))
        # a whole last frame followed by a tag, and a tag cut short
        g = f[:-128 - 200] + id3v1()
        self.assertEqual(walk(V.mp3, g + bytes(900)), whole("mp3", g))
        self.assertEqual(walk(V.mp3, g[:-20])[:3], ("partial", "mp3", None))


class CarveTest(unittest.TestCase):
    def test_contiguous_files_are_carved_whole(self):
        R = random.Random(9)
        files = [au(R), asf(R), asf(R, video=True), mpeg(R), wim(R), pcx(R), tar_v7(R), wav_whole_size(R),
                 mp3_cut(R)]
        img, at = bytearray(), {}
        for f in files:
            img += R.randbytes(4096)
            at[len(img)] = f
            img += f + bytes(-len(f) % 512)
        img += bytes(4096)
        img = bytes(img)
        out = carver.carve(lambda o, n: img[o:o + n], len(img), text=False)
        got = {c.offset: c for c in out}
        for off, f in at.items():
            c = got[off]
            data = b"".join(img[o:o + n] for o, n in c.extents)
            self.assertEqual((data, c.status), (f, "complete (unchecked)"), c.type)
        self.assertEqual(sorted(c.type for c in out if c.offset in at),
                         ["au", "mp3", "mpg", "pcx", "tar", "wav", "wim", "wma", "wmv"])


if __name__ == "__main__":
    unittest.main()
