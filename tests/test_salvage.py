"""`amanecer salvage` on generated files, for every pattern class of
research/intermittent-encryption.md (scaled to test sizes), plus appended footers, a prepended
header and keystream reuse. Every check compares against the generated original: nothing the
salvage keeps may differ from it (no false 'intact')."""
import io
import json
import os
import random
import sqlite3
import struct
import sys
import tempfile
import unittest
import zipfile
import zlib

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)
import salvage_gen as G                                   # noqa: E402
from amanecer.salvage import core, regions                # noqa: E402

PATTERNS = G.PATTERNS + ["full"]


def run(data, name, **kw):
    with tempfile.TemporaryDirectory() as d:
        src = os.path.join(d, name)
        with open(src, "wb") as f:
            f.write(data)
        out = os.path.join(d, "out")
        os.makedirs(out)
        rep = core.salvage_file(src, out, log=lambda *a: None, **kw)
        body = None
        if rep.get("output"):
            with open(rep["output"], "rb") as f:
                body = f.read()
        with open(src, "rb") as f:
            assert f.read() == data                           # input untouched
        return rep, body


class TestZip(unittest.TestCase):
    def check(self, odf, pattern, seed):
        R = random.Random(seed)
        data, members = G.make_zip(R, odf=odf)
        regs = G.regions(pattern, len(data), R)
        enc = G.encrypt(data, regs, R)
        rep, out = run(enc, "doc.odt" if odf else "doc.docx")
        zi = zipfile.ZipFile(io.BytesIO(data)).infolist()
        untouched = set()
        for i in zi:
            end = i.header_offset + 30 + len(i.filename.encode()) + len(i.extra) + i.compress_size
            if not G.damaged(regs, i.header_offset, end):
                untouched.add(i.filename)
        got = {}
        if out is not None:
            with zipfile.ZipFile(io.BytesIO(out)) as z:
                self.assertIsNone(z.testzip())
                got = {n: z.read(n) for n in z.namelist()}
                if odf and "mimetype" in got:
                    self.assertEqual(z.infolist()[0].filename, "mimetype")
                    self.assertEqual(z.infolist()[0].compress_type, zipfile.ZIP_STORED)
        for n, b in got.items():
            self.assertEqual(b, members[n], f"{pattern}: member {n} differs from the original")
        self.assertTrue(untouched <= set(got), f"{pattern}: untouched members missing: {untouched - set(got)}")
        self.assertEqual(rep["members_intact"], len(got))

    def test_patterns(self):
        for k, p in enumerate(PATTERNS):
            for odf in (False, True):
                with self.subTest(pattern=p, odf=odf):
                    self.check(odf, p, 10 + k)

    def test_appended_footer_and_markers(self):
        R = random.Random(3)
        data, members = G.make_zip(R)
        for tail, expect in ((R.randbytes(0x40C), 0x40C), (R.randbytes(58), 58),
                             (R.randbytes(200) + b"\x64~~!!~~!", None)):
            enc = G.encrypt(data, G.regions("head-only", len(data)), R) + tail
            rep, out = run(enc, "a.xlsx")
            self.assertEqual(rep["appended_trailer"]["length"], len(tail))
            if expect is None:
                self.assertTrue(any("~~!!~~!" in m["meaning"] for m in rep["trailer_markers"]))
            with zipfile.ZipFile(io.BytesIO(out)) as z:
                self.assertIsNone(z.testzip())

    def test_prepended_header(self):
        R = random.Random(4)
        data, members = G.make_zip(R)
        enc = b"FIDEL.CA" + R.randbytes(1016) + G.encrypt(data, G.regions("fixed-count", len(data)), R)
        rep, out = run(enc, "a.docx")
        self.assertEqual(rep["prepended_header"]["length"], 1024)
        self.assertGreater(rep["members_intact"], 0)

    def test_keystream_reuse_verified_by_crc(self):
        R = random.Random(5)
        data, members = G.make_zip(R, n=30)
        key = R.randbytes(64)
        regs = G.regions("fixed-stripe", len(data))
        enc = G.encrypt(data, regs, R, reuse_key=key)
        plain_rep, _ = run(enc, "k.zip", try_keystream=False)
        rep, out = run(enc, "k.zip")
        self.assertGreater(rep["members_intact"], plain_rep["members_intact"])
        self.assertTrue(rep["recovered_by_keystream_reuse"])
        with zipfile.ZipFile(io.BytesIO(out)) as z:
            for n in z.namelist():
                self.assertEqual(z.read(n), members[n])


class TestZipNames(unittest.TestCase):
    """A member name is not covered by the CRC.
    A central directory name damaged by encryption must never replace the local header's name, and
    a member whose every copy of the name is damaged is kept only under an 'unverified' path."""

    def _zip(self):
        R = random.Random(7)
        return G.make_zip(R, n=6)

    def test_cd_name_damaged_local_header_intact(self):
        data, members = self._zip()
        b = bytearray(data)
        cd = data.find(b"PK\x01\x02")
        nl, = struct.unpack_from("<H", data, cd + 28)
        b[cd + 46:cd + 46 + nl] = bytes(random.Random(1).randrange(128, 256) for _ in range(nl))
        rep, out = run(bytes(b), "x.docx", try_keystream=False)
        z = zipfile.ZipFile(io.BytesIO(out))
        self.assertEqual(sorted(z.namelist()), sorted(members))
        for n in z.namelist():
            self.assertEqual(z.read(n), members[n])

    def test_both_names_damaged(self):
        data, members = self._zip()
        b = bytearray(data)
        first = list(members)[0]
        cd = data.find(b"PK\x01\x02")
        nl, = struct.unpack_from("<H", data, cd + 28)
        junk = bytes(random.Random(2).randrange(128, 256) for _ in range(nl))
        b[cd + 46:cd + 46 + nl] = junk
        b[30:30 + nl] = junk
        rep, out = run(bytes(b), "x.docx", try_keystream=False)
        z = zipfile.ZipFile(io.BytesIO(out))
        self.assertNotIn(first, z.namelist())
        odd = [n for n in z.namelist() if n not in members]
        self.assertEqual(len(odd), 1)
        self.assertTrue(odd[0].startswith("amanecer-unverified-name/"))
        self.assertEqual(z.read(odd[0]), members[first])          # data still CRC-verified
        self.assertEqual(rep["members_intact"], len(members) - 1)
        self.assertEqual(len(rep["data_verified_name_unverified"]), 1)
        for n in z.namelist():
            if n in members:
                self.assertEqual(z.read(n), members[n])


class TestPng(unittest.TestCase):
    def test_patterns(self):
        kept_rows = 0
        for k, p in enumerate(PATTERNS):
          for phase in (0, 3):
            with self.subTest(pattern=p, phase=phase):
                R = random.Random(50 + k)
                data, raw, rowbytes = G.make_png(R)
                regs = G.regions(p, len(data), R, start=len(data) // phase if phase else 0)
                rep, out = run(G.encrypt(data, regs, R), "x.png")
                if out is None:
                    continue
                chunks, _end = __import__("amanecer.salvage.images", fromlist=["x"]).png_chunks(out)
                self.assertTrue(all(c[3] for c in chunks))
                self.assertEqual(chunks[-1][1], b"IEND")
                h = struct.unpack(">I", chunks[0][2][4:8])[0]
                dec = zlib.decompress(b"".join(c[2] for c in chunks if c[1] == b"IDAT"))
                self.assertEqual(dec, raw[:h * rowbytes], p)
                first = min(s for s, _n in regs)
                if first > len(data) // 4:
                    self.assertGreater(h, 0)
                kept_rows += h
        self.assertGreater(kept_rows, 256)

    def test_keystream_reuse(self):
        R = random.Random(7)
        data, raw, rowbytes = G.make_png(R, idat=1024)
        enc = G.encrypt(data, [(p, 64) for p in range(2048, len(data), 192)], R, reuse_key=R.randbytes(64))
        rep, out = run(enc, "k.png")
        self.assertIsNotNone(out)          # whatever comes back still passes every CRC (checked above)


class TestJpeg(unittest.TestCase):
    def test_patterns(self):
        for k, p in enumerate(PATTERNS):
            for rst, phase in ((True, 0), (False, 0), (True, 3), (False, 3)):
                with self.subTest(pattern=p, restart=rst, phase=phase):
                    R = random.Random(70 + k)
                    data = G.make_jpeg(R, restart=rst)
                    regs = G.regions(p, len(data), R, start=len(data) // phase if phase else 0)
                    rep, out = run(G.encrypt(data, regs, R), "x.jpg")
                    if out is None:
                        continue
                    first = min(s for s, _n in regs)
                    self.assertTrue(out.endswith(b"\xff\xd9"))
                    self.assertLessEqual(len(out) - 2, first, p)
                    self.assertEqual(out[:-2], data[:len(out) - 2])
                    if phase:
                        self.assertGreater(len(out), first - 8192 - 1000, "verified prefix kept")


class TestPdf(unittest.TestCase):
    def test_patterns(self):
        from amanecer.salvage import pdf
        for k, p in enumerate(PATTERNS):
          for phase in (0, 3):
            with self.subTest(pattern=p, phase=phase):
                R = random.Random(90 + k)
                data, objs = G.make_pdf(R)
                regs = G.regions(p, len(data), R, start=len(data) // phase if phase else 0)
                enc = G.encrypt(data, regs, R)
                rep, out = run(enc, "x.pdf")
                if out is None:
                    continue
                # xref offsets point at their objects
                x = int(out.rsplit(b"startxref\n", 1)[1].split(b"\n")[0])
                lines = out[x:].split(b"\n")
                for n, line in enumerate(lines[3:], 1):
                    if line.endswith(b" n "):
                        off = int(line[:10])
                        self.assertTrue(out[off:].startswith(b"%d 0 obj" % n))
                # every kept original stream equals the original
                for m in pdf.OBJ.finditer(out):
                    n = int(m.group(1))
                    if n in objs and b"stream" in objs[n]:
                        body = out[m.end():out.find(b"endobj", m.end())]
                        z = body.split(b"stream\n", 1)[1].rsplit(b"\nendstream", 1)[0]
                        orig = objs[n].split(b"stream\n", 1)[1].rsplit(b"\nendstream", 1)[0]
                        self.assertEqual(z, orig)
                # untouched objects are kept
                kept = {int(m.group(1)) for m in pdf.OBJ.finditer(out)}
                pos = 0
                for n in sorted(objs):
                    i = data.find(b"%d 0 obj" % n)
                    j = data.find(b"endobj", i)
                    if not G.damaged(regs, i, j + 6):
                        self.assertIn(n, kept, f"{p}: object {n} untouched but not kept")


    def test_placeholder_pages_marked(self):
        """Pages whose content stream is lost are kept as visible placeholders, listed in the
        report and never counted as pages with content."""
        R = random.Random(5)
        data, objs = G.make_pdf(R, pages=6)
        b = bytearray(data)
        lost = [n for n, v in sorted(objs.items()) if b"stream\n" in v][:2]
        for n in lost:
            i = data.find(b"%d 0 obj" % n)
            j = data.find(b"endstream", i)
            b[i + 20:j - 4] = bytes(random.Random(n).randrange(256) for _ in range(j - 4 - i - 20))
        rep, out = run(bytes(b), "x.pdf")
        self.assertEqual(rep["pages_placeholder"], 2)
        self.assertEqual(rep["pages_with_content"], rep["pages_kept"] - 2)
        self.assertEqual(out.count(b"/AmanecerPlaceholder true"), 2)
        self.assertEqual(out.count(b"PLACEHOLDER - the content of this page"), 2)
        for n in lost:
            self.assertNotIn(b"\n%d 0 obj" % n, out)


class TestSqlite(unittest.TestCase):
    def test_patterns(self):
        for k, p in enumerate(PATTERNS):
          for phase in (0, 3):
            with self.subTest(pattern=p, phase=phase):
                R = random.Random(110 + k)
                data, rows = G.make_sqlite(R)
                regs = G.regions(p, len(data), R, start=len(data) // phase if phase else 0)
                rep, out = run(G.encrypt(data, regs, R), "x.sqlite")
                if out is None:
                    continue
                with tempfile.TemporaryDirectory() as d:
                    f = os.path.join(d, "o.db")
                    with open(f, "wb") as fh:
                        fh.write(out)
                    con = sqlite3.connect(f)
                    self.assertEqual(con.execute("PRAGMA integrity_check").fetchone()[0], "ok")
                    names = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}
                    if "notes" in names:
                        for r in con.execute("SELECT id, title, body, n FROM notes"):
                            self.assertEqual(r, rows[r[0]], p)
                        n_ok = con.execute("SELECT count(*) FROM notes").fetchone()[0]
                        if not G.damaged(regs, 0, 4096) and p != "threshold":
                            self.assertGreater(n_ok, 0)
                    if phase:
                        self.assertIn("notes", names, "schema page intact, so the table is rebuilt")
                    if "amanecer_lost_and_found" in names:
                        for (js,) in con.execute("SELECT data_json FROM amanecer_lost_and_found"):
                            v = json.loads(js)
                            if len(v) == 4 and v[1] is None:
                                pass
                    con.close()


class TestText(unittest.TestCase):
    def test_patterns_and_classification(self):
        expect = {"head-only": {"head-only"}, "head-percent": {"head-percent"},
                  "fixed-stripe": {"fixed-stripe"}, "fixed-stripe-16": {"fixed-stripe"},
                  "head+stripe": {"head+stripe"}, "grouped": {"head+stripe", "fixed-stripe"},
                  "percent-spread": {"percent-spread"}, "fixed-count": {"fixed-count"},
                  "size-tiered-skip": {"fixed-stripe", "size-tiered-skip"}, "growing-gap": {"growing-gap"},
                  "random": {"irregular"}, "threshold": {"full"}, "adaptive": {"fixed-stripe"}, "full": {"full"}}
        for k, p in enumerate(PATTERNS):
            with self.subTest(pattern=p):
                R = random.Random(130 + k)
                data = G.text(R, 150_000)
                regs = G.regions(p, len(data), R)
                rep, out = run(G.encrypt(data, regs, R), "notes.txt", fill="drop")
                self.assertIn(rep["pattern"]["pattern"], expect[p], rep["pattern"])
                truth = 1 - regions.covered([(s, min(n, len(data) - s)) for s, n in regs]) / len(data)
                self.assertAlmostEqual(rep["survived_fraction"], truth, delta=0.03)
                rep2, out2 = run(G.encrypt(data, regs, R), "notes.txt", fill="marker")
                for piece in out2.split(b"\n[amanecer: "):
                    tail = piece.split(b"]\n", 1)[-1]
                    self.assertIn(tail[8:-8][:200], data)      # run edges are known to +-8 bytes


class TestPst(unittest.TestCase):
    def test_rebuild_with_footer(self):
        from test_unit import _block
        R = random.Random(9)
        buf = bytearray(R.randbytes(64 * 1024 * 8))
        ib = 0x8000
        for i in range(40):
            raw = _block(0x100 + 4 * i, ib, R.randbytes(100 + 37 * i))
            buf[ib:ib + len(raw)] = raw
            ib += len(raw)
        rep, _ = run(bytes(buf) + R.randbytes(0x40C), "mail.pst")
        self.assertEqual(rep["trailer_stripped"], 0x40C % 512)
        self.assertEqual(rep["rebuild"]["blocks"], 40)


class TestMedusaAndIdentify(unittest.TestCase):
    def test_medusa_footer_text(self):
        for n, size, at in ((4, 150_000, 24), (10, 300_001, 100), (3, 5000, 8)):
            R = random.Random(n)
            data = G.text(R, size)
            enc, regs = G.medusa_like(data, n, R, field_at=at)
            rep, out = run(enc, "t.txt", fill="zero")
            self.assertEqual(rep["footer"]["original_size"], size)
            self.assertEqual(rep["footer"]["interval"], n)
            self.assertTrue(any(i["family_row"] == "Medusa" and i["confidence"] == "high" for i in rep["identified"]))
            self.assertEqual(len(out), size)
            for s0, ln in G.regions("full", size):
                pass
            # every byte outside the predicted blocks is the original
            mask = bytearray(size)
            for s0, ln in regs:
                mask[s0:s0 + ln] = b"\x01" * len(mask[s0:s0 + ln])
            self.assertTrue(all(out[i] == data[i] for i in range(size) if not mask[i]))

    def test_medusa_zip_and_sqlite(self):
        R = random.Random(21)
        data, members = G.make_zip(R, n=60)
        enc, regs = G.medusa_like(data, 5, R)
        rep, out = run(enc, "m.docx")
        self.assertEqual(rep["footer"]["interval"], 5)
        self.assertEqual(rep.get("appended_trailer"), None)      # footer stripped before parsing
        with zipfile.ZipFile(io.BytesIO(out)) as z:
            self.assertIsNone(z.testzip())
            for nm in z.namelist():
                self.assertEqual(z.read(nm), members[nm])
        data, rows = G.make_sqlite(R)
        enc, regs = G.medusa_like(data, 6, R)
        rep, out = run(enc, "m.sqlite")
        self.assertEqual(rep["footer"]["original_size"], len(data))

    def test_identify_shapes_and_markers(self):
        R = random.Random(22)
        data = G.text(R, 200_000)
        cases = [("fixed-stripe", "Black Basta"), ("growing-gap", "Interlock"), ("fixed-count", "Rhysida"),
                 ("percent-spread", "BlackCat/ALPHV, Mallox v1, Royal")]
        for pat, row in cases:
            enc = G.encrypt(data, G.regions(pat, len(data)), R)
            rep, out = run(enc, "x.txt", identify_only=True)
            self.assertIsNone(out)
            self.assertIn(row, [i["family_row"] for i in rep["identified"]], (pat, rep["pattern"]))
        big = G.text(R, 3_200_000)
        regs = [(p0, 750_016) for p0 in range(0, len(big), 750_016 + 250_048)]
        rep, _ = run(G.encrypt(big, regs, R), "big.txt", identify_only=True)
        rows = [i["family_row"] for i in rep["identified"]]
        self.assertIn("MedusaLocker v3 (default config)", rows, rep["pattern"])
        self.assertNotIn("Medusa", rows)
        rep, _ = run(b"FIDEL.CA" + R.randbytes(1016) + data, "y.txt", identify_only=True)
        self.assertEqual(rep["identified"][0]["family_row"], "Cuba")
        rep, _ = run(data + R.randbytes(300) + b"~~!!~~!", "z.txt", identify_only=True)
        self.assertIn("Cactus", [i["family_row"] for i in rep["identified"]])
        rep, _ = run(data, "clean.txt", identify_only=True)
        self.assertEqual(rep["identified"], [])


class TestClassify(unittest.TestCase):
    def test_exact_runs(self):
        size = 1 << 20
        cases = {"head-only": [(0, 4096)], "fixed-stripe": [(p, 64) for p in range(0, size, 192)],
                 "growing-gap": G.regions("growing-gap", size), "fixed-count": G.regions("fixed-count", size),
                 "percent-spread": G.regions("percent-spread", size), "full": [(0, size)]}
        for want, regs in cases.items():
            self.assertEqual(regions.classify(regs, size)["pattern"], want)


if __name__ == "__main__":
    unittest.main()
