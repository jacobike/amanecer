"""Differential tests: every amanecer_native kernel against its pure-Python version, on random and
adversarial inputs. Skipped where the extension is not built (the pure-Python path is then the
only one, and the other tests cover it).

  python -m unittest tests.test_native
"""
import mmap
import os
import random
import sys
import tempfile
import unittest
import zlib

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from amanecer.core import crc, entropy, native                # noqa: E402
from amanecer.core.imageformats import compress               # noqa: E402
from amanecer.mail.pst import rebuild                          # noqa: E402
from amanecer.mail.pst.layout import UNICODE, UNICODE_4K      # noqa: E402
from amanecer.salvage import regions                           # noqa: E402

R = random.Random(20261127)


def both(fn, *a):
    """(python result, native result), each either ('ok', value) or ('err', exception type)."""
    out = []
    for on in (False, True):
        native.force(on)
        try:
            out.append(("ok", fn(*a)))
        except ValueError:
            out.append(("err", ValueError))
        finally:
            native.force(None)
    return out


def adversarial(n):
    """Inputs that sit on the kernels' decision edges: text with stripes, UTF-8 cut at window
    edges, continuation-byte runs, zero runs, low-entropy noise, repeated short patterns."""
    kinds = [
        lambda: R.randbytes(n),
        lambda: bytes(R.choice(b"abc \n\t\r\x00\x7f\x80\xbf\xc3\xe2\xf0\xff") for _ in range(n)),
        lambda: ("naïve café ☃ \U0001F600 " * (n // 20 + 1)).encode()[:n],
        lambda: (b"plain text line\n" * (n // 16 + 1))[:n // 2] + R.randbytes(n - n // 2),
        lambda: bytes(n // 3) + R.randbytes(n // 3) + b"x" * (n - 2 * (n // 3)),
        lambda: bytes(R.randrange(0, R.randrange(2, 256)) for _ in range(n)),
        lambda: bytes([0x80 + R.randrange(64)]) * n,
        lambda: (bytes(range(256)) * (n // 256 + 1))[:n],
        lambda: "퟿￿".encode("utf-8", "surrogatepass") * (n // 9 + 1),
        lambda: bytes([0xed, 0xa0, 0x80, 0xf4, 0x90, 0x80, 0x80, 0xc0, 0xaf]) * (n // 9 + 1),
    ]
    return [k()[:n] for k in kinds]


class PurePath(unittest.TestCase):
    def test_find_all_at_end_of_page_aligned_file(self):
        """mmap.find reads past `end`; at the end of a page-aligned file that crashed CPython 3.11."""
        from amanecer.core.image import RawImage
        body = bytearray(1 << 16)
        body[-4:] = b"INDX"
        body[512:516] = b"INDX"
        with tempfile.NamedTemporaryFile() as f:
            f.write(body)
            f.flush()
            img = RawImage(f.name)
            native.force(False)
            try:
                self.assertEqual(list(img.find_all(b"INDX")), [512, len(body) - 4])
                self.assertEqual(list(img.find_all(b"INDX", 512)), [512])
                self.assertEqual(list(img.find_all(b"NOPE")), [])
                self.assertEqual(list(img.find_all(b"INDX", 1, 513)), [len(body) - 4])
            finally:
                native.force(None)
                img.close()


class Presence(unittest.TestCase):
    @unittest.skipUnless(os.environ.get("AMANECER_REQUIRE_NATIVE") == "1", "AMANECER_REQUIRE_NATIVE not set")
    def test_native_importable(self):
        """CI jobs that install amanecer-native set AMANECER_REQUIRE_NATIVE=1, so a broken build
        fails instead of silently skipping the differential tests."""
        self.assertTrue(native.HAVE_NATIVE, "amanecer_native did not import")


@unittest.skipUnless(native.HAVE_NATIVE, "amanecer_native not built")
class Differential(unittest.TestCase):
    def test_switch(self):
        native.force(False)
        self.assertIsNone(native.get())
        native.force(None)
        old = os.environ.get("AMANECER_NATIVE")
        os.environ["AMANECER_NATIVE"] = "0"
        try:
            self.assertIsNone(native.get())
            os.environ["AMANECER_NATIVE"] = "1"
            self.assertIsNotNone(native.get())
        finally:
            if old is None:
                del os.environ["AMANECER_NATIVE"]
            else:
                os.environ["AMANECER_NATIVE"] = old

    def test_crc32c(self):
        self.assertEqual(both(crc.crc32c, b"123456789"), [("ok", 0xE3069283)] * 2)
        for n in (0, 1, 7, 8, 63, 64, 4095, 100003):
            for d in adversarial(n):
                for seed in (0, 0xFFFFFFFF, R.getrandbits(32)):
                    a, b = both(crc.crc32c, d, seed)
                    self.assertEqual(a, b)
                    a, b = both(crc.crc32c_raw, seed, d)
                    self.assertEqual(a, b)

    def test_text_damage(self):
        for n in (0, 1, 5, 8, 9, 63, 4096, 70001):
            for d in adversarial(n):
                for gran in (1, 3, 8, 64):
                    a, b = both(regions.text_damage, d, gran)
                    self.assertEqual(a, b, (n, gran, d[:32]))

    def test_random_runs(self):
        for n in (0, 15, 16, 17, 64, 65, 1000, 65536 + 7):
            for d in adversarial(n):
                for gran in (16, 64, 100):
                    a, b = both(regions.random_runs, d, gran)
                    self.assertEqual(a, b, (n, gran))

    def test_ciphertext_like(self):
        for n in (0, 63, 64, 300, 4096):
            for d in adversarial(n):
                a, b = both(entropy.ciphertext_like, d)
                self.assertEqual(a, b)
                a, b = both(entropy.ciphertext_like, d[: n // 2])
                self.assertEqual(a, b)
        text = bytearray(b"some readable words here. " * 200)
        for _ in range(200):
            t = bytearray(text)
            s = R.randrange(len(t))
            t[s:s + R.randrange(1, 600)] = R.randbytes(R.randrange(1, 600))
            a, b = both(entropy.flagged, lambda o, n, t=bytes(t): t[o:o + n], 0, len(t))
            self.assertEqual(a, b)

    def test_find_all(self):
        from amanecer.core.image import RawImage
        body = bytearray(R.randbytes(1 << 18))
        for o in list(range(0, len(body), 4096)) + [R.randrange(len(body)) for _ in range(200)]:
            body[o:o + 4] = b"conx"[:4]
        body[-3:] = b"con"                                 # cut needle at the very end
        with tempfile.NamedTemporaryFile() as f:
            f.write(body)
            f.flush()
            img = RawImage(f.name)
            try:
                for needle in (b"conx", b"c", b"\x00\x00", b"con", bytes(body[100:400])):
                    for align in (1, 2, 512, 4096):
                        for start, end in ((0, None), (1, len(body) - 1), (4096, 9000), (5, 5), (9000, 10)):
                            a, b = both(lambda: list(img.find_all(needle, align, start, end)))
                            self.assertEqual(a, b, (needle[:8], align, start, end))
            finally:
                img.close()

    def test_vhdx_bat_score(self):
        from amanecer.containers import repair
        MiB = 1 << 20
        import struct as st
        for _ in range(40):
            fsize = R.randrange(2, 64) * MiB
            ents = []
            for _ in range(R.randrange(1, 3000)):
                r = R.random()
                if r < 0.4:
                    ents.append((R.randrange(0, 70) << 20) | R.choice((0, 1, 2, 3, 4, 5, 6, 7)))
                elif r < 0.6:
                    ents.append(R.getrandbits(64))
                else:
                    ents.append(R.choice((0, 3, 6, 7)) | (R.randrange(1, fsize >> 20) << 20))
            raw = b"".join(st.pack("<Q", v) for v in ents) + R.randbytes(R.randrange(8))
            o = R.randrange(1, 64) * MiB
            self.assertEqual(repair._bat_score(raw, fsize, o), native._mod.vhdx_bat_score(raw, fsize, o))

    def _compressible(self):
        out = [b"", b"a", b"abcd" * 1000, R.randbytes(5000)]
        for d in adversarial(3000):
            out.append(d)
        return out

    def test_snappy(self):
        nat = native._mod
        for d in self._compressible():
            c = nat.snappy_compress(d)
            self.assertEqual(both(compress.snappy_decompress, c), [("ok", d)] * 2)
            for _ in range(30):                          # corrupted streams: same verdict
                m = bytearray(c)
                if m:
                    for _ in range(R.randrange(1, 4)):
                        m[R.randrange(len(m))] = R.randrange(256)
                    if R.random() < 0.3:
                        m = m[:R.randrange(len(m))]
                a, b = both(compress.snappy_decompress, bytes(m))
                self.assertEqual(a, b, bytes(m)[:40])

    def test_lz4(self):
        nat = native._mod
        for d in self._compressible():
            c = nat.lz4_compress(d)
            self.assertEqual(both(compress.lz4_block_decompress, c, len(d)), [("ok", d)] * 2)
            for _ in range(30):
                m = bytearray(c)
                if m:
                    for _ in range(R.randrange(1, 4)):
                        m[R.randrange(len(m))] = R.randrange(256)
                    if R.random() < 0.3:
                        m = m[:R.randrange(len(m))]
                cap = len(d) if R.random() < 0.7 else R.randrange(len(d) + 1)
                a, b = both(compress.lz4_block_decompress, bytes(m), cap)
                self.assertEqual(a, b, (bytes(m)[:40], cap))

    def _pst_body(self, L, n_blocks):
        out, bid = bytearray(), 0x1000
        for _ in range(n_blocks):
            r = R.random()
            if r < 0.15:
                out += R.randbytes(R.randrange(1, 4) * L.align)
                continue
            cb = R.randrange(1, 3000)
            blk = bytearray(L.pack_block(R.randbytes(cb), len(out), bid))
            if r < 0.25:                                   # payload damaged: bad CRC
                blk[0] ^= 0xFF
            out += blk
            bid += 4
        out += R.randbytes(R.randrange(0, L.align))       # ragged tail
        return bytes(out)

    def test_pst_scan(self):
        for L in (UNICODE, UNICODE_4K):
            for body in (self._pst_body(L, 400), R.randbytes(1 << 16), bytes(1 << 16)):
                with tempfile.TemporaryFile() as f:
                    f.write(body)
                    f.flush()
                    mm = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
                    try:
                        res = []
                        for on in (False, True):
                            native.force(on)
                            r = rebuild.scan(mm, len(body), log=lambda *a: None, layout=L)
                            res.append((sorted(r.blocks.items()), r.nbt, r.pages_ok, r.bad_crc_blocks, r.max_bid))
                        native.force(None)
                        self.assertEqual(res[0], res[1])
                    finally:
                        mm.close()

    def test_pst_rebuild_fixture(self):
        """A generated PST, then its header wiped: both paths rebuild the same file."""
        sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "gen"))
        import pstgen
        with tempfile.TemporaryDirectory() as d:
            outs = []
            for on in (False, True):
                p = os.path.join(d, f"{on}.pst")
                pstgen.sample(p, "4k", 1, "all", 30, 5)
                with open(p, "r+b") as f:
                    f.write(bytes(4096))
                native.force(on)
                try:
                    rebuild.rebuild(p, log=lambda *a: None)
                finally:
                    native.force(None)
                with open(p, "rb") as f:
                    outs.append(zlib.crc32(f.read()))
            self.assertEqual(outs[0], outs[1])


if __name__ == "__main__":
    unittest.main()
