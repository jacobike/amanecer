"""Input image formats (core/imageformats) and Volume Shadow Copies (fs/vss.py), without Docker.

tests/fixtures/ holds small images of one generated 199,680-byte source (src() below), written by
open-source tools in throwaway containers: fx.E01 by ewfacquire 20140814 (EnCase 6, best
compression, MD5+SHA-1), fx2.Ex01 by ewfacquire 20240506 (EWF2), py_*.aff4 by pyaff4 (snappy,
lz4, and an aff4:Map showing the first half twice). tests/forensic/run_forensic.py does the full
cross-checks (multi-segment sets, ewfverify, libvshadow)."""
import hashlib
import os
import random
import shutil
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, os.path.join(HERE, "forensic"))
from amanecer.core.image import Image, detect             # noqa: E402
from amanecer.core.imageformats import compress           # noqa: E402
from amanecer.fs import vss                               # noqa: E402

FX = os.path.join(HERE, "fixtures")


def src():
    R = random.Random(42)
    return b"".join((bytes(32768) if i % 3 == 0 else R.randbytes(32768) if i % 3 == 1 else
                     (b"synthetic fixture line %d\n" % i * 2000)[:32768]) for i in range(6)) + R.randbytes(3072)


class TestImages(unittest.TestCase):
    def test_fixtures_read_and_verify(self):
        s = src()
        self.assertEqual(hashlib.md5(s).hexdigest(), "f8d309dbe337460385163ce048b712f8")
        for name, kind, want in (("fx.E01", "ewf", s), ("fx2.Ex01", "ewf", s), ("py_snappy.aff4", "aff4", s),
                                 ("py_lz4.aff4", "aff4", s), ("py_map.aff4", "aff4", s[:len(s) // 2] * 2)):
            p = os.path.join(FX, name)
            self.assertEqual(detect(p), kind)
            with Image(p) as im:
                self.assertEqual(im.size, len(want), name)
                self.assertEqual(im.read(0, im.size), want, name)
                self.assertEqual(im.read(100_000, 50), want[100_000:100_050])
                self.assertEqual(im.read(im.size - 10, 100), want[-10:] + bytes(90))
                needle = b"synthetic fixture line 5\n"
                self.assertEqual(list(im.find_all(needle))[:5],
                                 [i for i in range(len(want)) if want.startswith(needle, i)][:5])
                if kind == "ewf":
                    v = im.verify()
                    self.assertTrue(v["verified"], v)
                    self.assertEqual(v["checks"], {"md5": True, "sha1": True})

    def test_damaged_ewf_chunk_is_reported(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "x.E01")
            shutil.copy(os.path.join(FX, "fx.E01"), p)
            with Image(p) as im:
                seg, off, z, fl = im.chunks[4]
            with open(p, "r+b") as f:
                f.seek(off + 20)
                f.write(b"\x00\x11\x22\x33")
            with Image(p) as im:
                v = im.verify()
                self.assertFalse(v["verified"])
                self.assertTrue(v["bad_chunks"] or not v["checks"]["md5"])

    def test_split_raw(self):
        s = src()
        with tempfile.TemporaryDirectory() as d:
            for k, i in enumerate(range(0, len(s), 70_000)):
                with open(os.path.join(d, f"disk.{k + 1:03d}"), "wb") as f:
                    f.write(s[i:i + 70_000])
            p = os.path.join(d, "disk.001")
            self.assertEqual(detect(p), "split")
            with Image(p) as im:
                self.assertEqual(im.read(0, im.size), s)
                self.assertEqual(im.read(69_990, 20), s[69_990:70_010])

    def test_lz4_and_snappy_reference_vectors(self):
        # hand-assembled blocks: literal "abcd" then a match copying it 3 more times (overlapping)
        self.assertEqual(compress.lz4_block_decompress(bytes([0x48]) + b"abcd" + bytes([4, 0]) + bytes([0x00]) , 64)
                         , b"abcd" * 4)
        self.assertEqual(compress.snappy_decompress(bytes([12, 0x0C]) + b"abcd" + bytes([0x11, 4])), b"abcd" * 3)


class TestVss(unittest.TestCase):
    def test_writer_reader_roundtrip(self):
        from vsswriter import BLOCK, write_vss
        R = random.Random(3)
        n = 8 << 20
        nb = n // BLOCK
        s0 = bytearray(R.randbytes(n))
        excl = {0} | set(range((4 << 20) // BLOCK, nb))
        for b in excl:
            s0[b * BLOCK:(b + 1) * BLOCK] = bytes(BLOCK)
        s1 = bytearray(s0)
        for b in R.sample(range(1, 250), 40):
            s1[b * BLOCK:(b + 1) * BLOCK] = R.randbytes(BLOCK)
        cur = bytearray(s1)
        for b in R.sample(range(1, 250), 40):
            cur[b * BLOCK:(b + 1) * BLOCK] = R.randbytes(BLOCK)
        use = set(range(nb))
        write_vss(cur, [bytes(s0), bytes(s1)], [use, use], [(4 << 20, 1 << 20)], [(5 << 20, 3 << 20)],
                  [133000000000000000, 133000000600000000], exclude=excl)
        v = vss.VSSVolume(lambda o, k: bytes(cur[o:o + k]), 0)
        self.assertEqual(len(v.stores), 2)
        for i, st in enumerate((s0, s1)):
            snap = v.snapshot(i).read(BLOCK, (4 << 20) - BLOCK)
            self.assertEqual(snap, bytes(st[BLOCK:4 << 20]))
        img = vss.ShadowImage(type("M", (), {"read": lambda self, o, k: bytes(cur[o:o + k]), "size": n,
                                             "path": ""})(), v, 0)
        self.assertEqual(img.read(BLOCK * 3, 100), bytes(s0[BLOCK * 3:BLOCK * 3 + 100]))


if __name__ == "__main__":
    unittest.main()
