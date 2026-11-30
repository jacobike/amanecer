"""Tests for output safety, hostile names, decompression bombs, verdict semantics,
devices and CLI errors. Synthetic data only. Run: python -m unittest tests.test_hardening"""
import bz2
import contextlib
import io
import os
import struct
import sys
import tempfile
import tracemalloc
import unittest
import zlib
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from amanecer import cli                                     # noqa: E402
from amanecer.fs import files                                # noqa: E402
from amanecer.fs.guest import GuestFile                      # noqa: E402

MiB = 1 << 20


def run_cli(*argv):
    """(exit code, stdout, stderr) of `amanecer argv...`."""
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            rc = cli.main(list(argv))
        except SystemExit as e:
            rc = e.code
    return rc, out.getvalue(), err.getvalue()


def png(payload=b"x" * 100, corrupt=False):
    def chunk(t, d):
        c = zlib.crc32(t + d) & 0xFFFFFFFF
        return struct.pack(">I", len(d)) + t + d + struct.pack(">I", c ^ (1 if corrupt and t == b"IDAT" else 0))
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", bytes(13)) + chunk(b"IDAT", payload) + chunk(b"IEND", b"")


class Tmp(unittest.TestCase):
    def setUp(self):
        self._td = tempfile.TemporaryDirectory()
        self.d = os.path.realpath(self._td.name)

    def tearDown(self):
        self._td.cleanup()

    def p(self, *parts):
        return os.path.join(self.d, *parts)

    def put(self, rel, data):
        path = self.p(*rel.split("/"))
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as f:
            f.write(data)
        return path


# -- 3c: the shared sanitiser -------------------------------------------------------------------
class TestSanitiser(unittest.TestCase):
    def test_component(self):
        from amanecer.core import safepath
        c = safepath.safe_component
        for bad in ("..", ".", "", "  ", "...", None):
            self.assertNotIn(c(bad), ("", ".", ".."))
        self.assertNotIn("/", c("a/b"))
        self.assertNotIn("\\", c("a\\b"))
        self.assertEqual(c("C:"), "C_")
        self.assertNotIn("\x00", c("a\x00b"))
        self.assertNotIn("\x07", c("a\x07b"))
        for r in ("CON", "nul", "Com1", "LPT9.txt", "aux.tar.gz"):
            self.assertNotEqual(c(r).split(".")[0].upper(), r.split(".")[0].upper(), r)
        self.assertEqual(c("name. . "), "name")
        long = "é" * 300 + ".txt"
        s = c(long)
        self.assertLessEqual(len(s.encode()), safepath.MAX_COMPONENT_BYTES)
        self.assertTrue(s.endswith(".txt"))
        self.assertNotEqual(c("é" * 300 + "a.txt"), s)          # hash suffix keeps them apart

    def test_parts_never_climb(self):
        from amanecer.core import safepath
        base = "/out"
        for evil in ("../../x", "/etc/passwd", "C:\\Windows\\x", "a/../../b", "\\\\srv\\share\\f", "..\\..\\x"):
            p = os.path.normpath(safepath.safe_join(base, evil))
            self.assertTrue(p.startswith(base + os.sep), (evil, p))


# -- 1: salvage -----------------------------------------------------------------------------------
class TestSalvageOutputs(Tmp):
    def kw(self):
        return dict(log=lambda *a: None)

    def test_output_equal_to_input_refused_and_nothing_overwritten(self):
        from amanecer.salvage import core
        self.put("ev/note.txt", b"hello world\n" * 20)
        prev = self.put("ev/note.salvaged.txt", b"earlier result")
        with self.assertRaises(ValueError):
            core.salvage_paths([self.p("ev")], self.p("ev"), **self.kw())
        with self.assertRaises(ValueError):
            core.salvage_paths([self.p("ev")], self.p("ev", "out"), **self.kw())   # inside the input
        with self.assertRaises(ValueError):
            core.salvage_paths([self.p("ev", "note.txt")], self.p("ev"), **self.kw())
        self.assertEqual(open(prev, "rb").read(), b"earlier result")
        self.assertEqual(sorted(os.listdir(self.p("ev"))), ["note.salvaged.txt", "note.txt"])

    def test_same_basename_in_subdirs_and_existing_output(self):
        from amanecer.salvage import core
        self.put("ev/a/note.txt", b"first file\n" * 20)
        self.put("ev/b/note.txt", b"second file\n" * 20)
        out = self.p("out")
        reps = core.salvage_paths([self.p("ev")], out, **self.kw())
        outs = [r["output"] for r in reps]
        self.assertEqual(len(set(outs)), 2)
        self.assertEqual(open(outs[0], "rb").read(), b"first file\n" * 20)
        self.assertEqual(open(outs[1], "rb").read(), b"second file\n" * 20)
        # a second run never replaces the first run's outputs
        reps2 = core.salvage_paths([self.p("ev")], out, **self.kw())
        self.assertTrue(all(r["output"] not in outs for r in reps2))
        self.assertEqual(open(outs[0], "rb").read(), b"first file\n" * 20)

    def test_cli_salvage_into_input_exit_2(self):
        self.put("ev/note.txt", b"hello\n" * 10)
        rc, _o, err = run_cli("salvage", self.p("ev"), "-o", self.p("ev"))
        self.assertEqual(rc, 2)
        self.assertNotIn("Traceback", err)
        self.assertEqual(os.listdir(self.p("ev")), ["note.txt"])


# -- 2: decompression bombs ---------------------------------------------------------------------
class TestBombs(unittest.TestCase):
    def test_ewf_bz2_chunk_bounded(self):
        from amanecer.core.imageformats import ewf
        cs = 32768
        raw = bz2.compress(bytes(64 * MiB))
        img = ewf.EWFImage.__new__(ewf.EWFImage)
        img.chunks, img.chunk_size, img.size = [(0, 0, len(raw), 1)], cs, cs
        img._pread = lambda seg, off, n: raw[off:off + n]
        img._init_cache()
        tracemalloc.start()
        data = img.chunk(0)                       # bad chunk: zeros, recorded, no crash
        peak = tracemalloc.get_traced_memory()[1]
        tracemalloc.stop()
        self.assertEqual(data, bytes(cs))
        self.assertIn(0, img.bad_chunks)
        self.assertLess(peak, 16 * MiB)
        ok = bz2.compress(b"a" * cs)
        img.chunks, img._pread = [(0, 0, len(ok), 1)], lambda seg, off, n: ok[off:off + n]
        img._init_cache()
        self.assertEqual(img.chunk(0), b"a" * cs)

    def test_ewf_text_table_bounded(self):
        from amanecer.core.imageformats import ewf
        raw = zlib.compress(b"\x00" * (200 * MiB), 9)
        tracemalloc.start()
        self.assertEqual(ewf._text_table(raw), {})
        peak = tracemalloc.get_traced_memory()[1]
        tracemalloc.stop()
        self.assertLess(peak, 64 * MiB)
        good = zlib.compress(b"1\nmain\nc\tn\ta\te\tt\nCASE\t1\tme\tx\ty\n")
        self.assertEqual(ewf._text_table(good).get("c"), "CASE")

    def test_aff4_zlib_chunk_bounded(self):
        from amanecer.core.imageformats import aff4
        cs = 32768
        for method, comp in (("https://tools.ietf.org/html/rfc1950", zlib.compress),
                             ("https://tools.ietf.org/html/rfc1951",
                              lambda b: zlib.compressobj(9, zlib.DEFLATED, -15).compress(b) +
                              zlib.compressobj(9, zlib.DEFLATED, -15).flush())):
            raw = zlib.compress(bytes(64 * MiB), 9) if "1950" in method else None
            if raw is None:
                c = zlib.compressobj(9, zlib.DEFLATED, -15)
                raw = c.compress(bytes(64 * MiB)) + c.flush()
            s = aff4._Stream.__new__(aff4._Stream)
            s.chunk_size, s.size, s.per_bevy, s.method, s.urn = cs, cs, 1, method, "u"
            s._index = lambda b, raw=raw: [(0, len(raw))]
            s.vol = mock.Mock(member_range=lambda name, off, ln, raw=raw: raw[off:off + ln])
            s._init_cache()
            tracemalloc.start()
            data = s.chunk(0)
            peak = tracemalloc.get_traced_memory()[1]
            tracemalloc.stop()
            self.assertEqual(data, bytes(cs))
            self.assertIn(0, s.bad_chunks)
            self.assertLess(peak, 16 * MiB)


# -- 3, 7: verdicts and extraction over a synthetic guest ----------------------------------------
class FakeRes:
    """A reconstruction whose virtual disk is `disk` (bytes, or a callable read(off, n)), all mapped."""

    def __init__(self, disk, size=None):
        self.disk = disk
        self.size = size if size is not None else len(disk)

    def virtual_reader(self):
        if callable(self.disk):
            return self.disk
        return lambda o, n: self.disk[o:o + n] + bytes(max(0, n - len(self.disk[o:o + n])))

    def unconfirmed_bytes(self, v, n):
        return 0

    def host_ranges(self, v, n):
        return [(v, n, v)]


class FakeVol:
    def __init__(self, fl):
        self.fl = fl

    def files(self):
        return list(self.fl)


def guest(fl):
    return mock.patch.object(files, "open_volume", lambda vread, off: FakeVol(fl))


class Layout:
    """Pack files into one virtual disk: returns (disk bytes, [GuestFile])."""

    def __init__(self):
        self.buf = bytearray()
        self.fl = []

    def add(self, path, data, size=None):
        off = len(self.buf)
        self.buf += data + bytes(-len(data) % 4096)
        self.fl.append(GuestFile(path, len(data) if size is None else size, [(0, len(data), off)]))
        return self


class TestVerdicts(unittest.TestCase):
    def status(self, lay, capacity=None):
        with guest(lay.fl):
            return {v.path: v.status for v in files.verdicts(FakeRes(bytes(lay.buf)), 0, capacity)}

    def test_intact_needs_a_content_check(self):
        pdf = b"%PDF-1.4\n" + b"x" * 5000 + b"\n%%EOF\n"
        lay = (Layout().add("/a.bin", os.urandom(9000)).add("/b.pdf", pdf).add("/c.png", png())
               .add("/d.txt", b"plain text\n" * 100).add("/e.png", png(corrupt=True)).add("/empty.dat", b""))
        st = self.status(lay)
        self.assertEqual(st["/a.bin"], "complete (unchecked)")      # no check exists
        self.assertEqual(st["/d.txt"], "complete (unchecked)")      # start-only text check
        self.assertEqual(st["/b.pdf"], "intact")                    # signature + end marker
        self.assertEqual(st["/c.png"], "intact")                    # chunk CRCs
        self.assertEqual(st["/e.png"], "damaged")
        self.assertEqual(st["/empty.dat"], "intact")

    def test_whole_content_check_has_no_size_limit(self):
        """A 300 MiB PNG with one bad CRC in the middle is damaged (the 256 MiB cut skipped it)."""
        n = 300 * MiB
        crc_good = 0
        z = bytes(4 * MiB)
        crc_good = zlib.crc32(b"IDAT")
        for _ in range(n // len(z)):
            crc_good = zlib.crc32(z, crc_good)
        hdr = b"\x89PNG\r\n\x1a\n" + struct.pack(">I", 13) + b"IHDR" + bytes(13) + \
            struct.pack(">I", zlib.crc32(b"IHDR" + bytes(13)) & 0xFFFFFFFF) + struct.pack(">I", n) + b"IDAT"
        iend = struct.pack(">I", 0) + b"IEND" + struct.pack(">I", zlib.crc32(b"IEND") & 0xFFFFFFFF)
        size = len(hdr) + n + 4 + len(iend)
        for bad, want in ((False, "intact"), (True, "damaged")):
            crc = struct.pack(">I", (crc_good & 0xFFFFFFFF) ^ (1 if bad else 0))
            tail = crc + iend

            def read(o, k, hdr=hdr, tail=tail):
                out = bytearray(k)
                for base, blob in ((0, hdr), (len(hdr) + n, tail)):
                    lo, hi = max(o, base), min(o + k, base + len(blob))
                    if lo < hi:
                        out[lo - o:hi - o] = blob[lo - base:hi - base]
                return bytes(out)
            fl = [GuestFile("/big.png", size, [(0, size, 0)])]
            with guest(fl):
                v = files.verdicts(FakeRes(read, size), 0)[0]
            self.assertEqual(v.status, want)


class TestExtract(Tmp):
    def extract(self, lay, out=None, disk=None):
        out = out or self.p("out")
        with guest(lay.fl):
            return files.extract(FakeRes(disk if disk is not None else bytes(lay.buf)), 0, out)

    def test_overclaimed_size_is_partial_and_truncated(self):
        lay = Layout().add("/huge.bin", b"A" * 4096, size=256 * MiB)   # claims 256 MiB, 4 KiB located
        with guest(lay.fl):
            v = files.verdicts(FakeRes(bytes(lay.buf)), 0)[0]
        self.assertEqual(v.status, "partial")
        got = self.extract(lay)
        self.assertEqual(len(got), 1)
        self.assertTrue(got[0]["truncated"])
        self.assertEqual(os.path.getsize(got[0]["file"]), 4096)

    def test_free_space_checked(self):
        lay = Layout().add("/a.bin", b"A" * 8192)
        with mock.patch("shutil.disk_usage", return_value=mock.Mock(free=1000)):
            got = self.extract(lay)
        self.assertIn("free space", got[0]["error"])
        self.assertIsNone(got[0]["file"])

    def test_collisions_and_hostile_names(self):
        lay = (Layout().add("/x", b"file x").add("/x/y", b"file x/y").add("/dup.txt", b"one\n")
               .add("/dup.txt", b"two\n").add("/Case.txt", b"upper\n").add("/case.txt", b"lower\n")
               .add("/a:b.txt", b"colon\n").add("/a_b.txt", b"underscore\n").add("/../../evil.txt", b"evil\n")
               .add("/CON", b"con\n").add("/dir./f.txt", b"dot\n").add("/" + "n" * 400 + ".txt", b"long\n"))
        out = self.p("out")
        got = self.extract(lay, out)
        self.assertEqual(len(got), len(lay.fl))
        self.assertFalse([g for g in got if g.get("error")], got)
        written = [g["file"] for g in got]
        self.assertEqual(len(set(written)), len(written))
        import hashlib
        for g in got:
            self.assertTrue(os.path.realpath(g["file"]).startswith(out + os.sep), g)
            with open(g["file"], "rb") as f:
                self.assertEqual(g["sha256"], hashlib.sha256(f.read()).hexdigest())
            self.assertIn("extents", g)
        contents = sorted(open(f, "rb").read() for f in written)
        self.assertEqual(contents, sorted(bytes(lay.buf[e[2]:e[2] + e[1]]) for gf in lay.fl for e in gf.extents))
        self.assertFalse(os.path.exists(self.p("evil.txt")))
        # deterministic
        got2 = self.extract(lay, self.p("out2"))
        self.assertEqual([os.path.relpath(g["file"], self.p("out2")) for g in got2],
                         [os.path.relpath(g["file"], out) for g in got])


# -- 4: match-attachments with hostile attachment names -----------------------------------------
class TestMatchNames(Tmp):
    def test_attachment_name_cannot_escape(self):
        from amanecer.mail import match
        import hashlib
        data = b"Z" * 5000
        enc = self.put("enc/report.locked", data + b"T" * 16)
        out = self.p("out")
        for evil in ("../../x", "/abs/x", "C:\\x", "..\\..\\x"):
            a = match.Attachment(evil, len(data), hashlib.sha256(data).hexdigest(), "src", lambda: data)
            o = out + str(len(os.listdir(self.d)))
            with mock.patch.object(match, "load_sources", lambda s, a=a: [a]):
                match.match(self.p("enc"), [self.p("src-none")], o, trailer=16, log=lambda *x: None)
            for root, _d, fs in os.walk(self.d):
                for f in fs:
                    p = os.path.join(root, f)
                    self.assertTrue(p == enc or p.startswith(o + os.sep) or p.startswith(out), p)
            self.assertFalse(os.path.exists(self.p("x")))
            self.assertFalse(os.path.exists("/abs/x"))


# -- 5, 6: refusing outputs that clash with inputs -----------------------------------------------
class TestOutputRefusals(Tmp):
    def test_pst_rebuild(self):
        src = self.put("in.pst", b"!BDN" + bytes(4092))
        existing = self.put("old.pst", b"keep me")
        rc, _o, err = run_cli("pst", "rebuild", src, existing)
        self.assertEqual(rc, 2)
        self.assertEqual(open(existing, "rb").read(), b"keep me")
        rc, _o, _e = run_cli("pst", "rebuild", src, src)
        self.assertEqual(rc, 2)
        for bad in ("-1", "4096", "99999"):
            rc, _o, err = run_cli("pst", "rebuild", src, self.p("new.pst"), "--strip-tail", bad)
            self.assertEqual(rc, 2, bad)
            self.assertIn("strip-tail", err)
            self.assertFalse(os.path.exists(self.p("new.pst")))
        self.assertEqual(open(src, "rb").read(), b"!BDN" + bytes(4092))

    def test_image_convert(self):
        s1 = self.put("disk.001", b"\x11" * 4096)
        s2 = self.put("disk.002", b"\x22" * 4096)
        existing = self.put("out.raw", b"keep")
        for target in (s2, s1, existing):
            rc, _o, err = run_cli("image", "convert", s1, target)
            self.assertEqual(rc, 2, (target, err))
        self.assertEqual(open(s2, "rb").read(), b"\x22" * 4096)
        self.assertEqual(open(existing, "rb").read(), b"keep")
        rc, _o, _e = run_cli("image", "convert", s1, self.p("new.raw"))
        self.assertIn(rc, (0, None))
        self.assertEqual(open(self.p("new.raw"), "rb").read(), b"\x11" * 4096 + b"\x22" * 4096)

    def test_dir_outputs_overlapping_inputs(self):
        img = self.put("case/disk.raw", bytes(1 * MiB))
        for argv in (("recover", img, "-o", self.p("case")), ("recover", img, "-o", self.d),
                     ("repair", img, "-o", self.p("case")), ("shadows", "extract", img, "-o", self.p("case")),
                     ("pst", "export", img, self.p("case"))):
            rc, _o, err = run_cli(*argv)
            self.assertEqual(rc, 2, (argv, err))
            self.assertNotIn("Traceback", err)
            self.assertEqual(os.listdir(self.p("case")), ["disk.raw"], argv)

    def test_recover_needs_new_or_empty_dir(self):
        img = self.put("disk.raw", bytes(1 * MiB))
        self.put("full/summary.json", b"keep")
        rc, _o, err = run_cli("recover", img, "-o", self.p("full"))
        self.assertEqual(rc, 2, err)
        self.assertEqual(open(self.p("full", "summary.json"), "rb").read(), b"keep")


# -- 8: devices ---------------------------------------------------------------------------------
class TestDevices(unittest.TestCase):
    def test_device_without_size_refused(self):
        from amanecer.core.image import RawImage
        with self.assertRaises(ValueError) as cm:
            RawImage(os.devnull)
        self.assertIn("size", str(cm.exception))

    def test_device_read(self):
        from amanecer.core import image
        with mock.patch.object(image, "_device_size", lambda fd: 3 * 4096):
            with image.RawImage("/dev/zero") as img:
                self.assertEqual(img.size, 3 * 4096)
                self.assertEqual(img.read(4000, 200), bytes(200))
                self.assertEqual(list(img.find_all(b"\x01")), [])


# -- 9: CLI errors ----------------------------------------------------------------------------
class TestCliErrors(Tmp):
    def test_missing_input(self):
        for argv in (("scan", self.p("nope.raw")), ("capacity", self.p("nope.raw")),
                     ("image", "info", self.p("nope.raw")), ("pst", "rebuild", self.p("nope.pst"), self.p("o.pst")),
                     ("salvage", self.p("nope.txt"), "-o", self.p("o"))):
            rc, _o, err = run_cli(*argv)
            self.assertEqual(rc, 2, argv)
            self.assertNotIn("Traceback", err)
            self.assertEqual(len(err.strip().splitlines()), 1, err)

    def test_empty_and_nothing_found(self):
        empty = self.put("empty.raw", b"")
        zeros = self.put("zeros.raw", bytes(1 * MiB))
        rc, _o, err = run_cli("scan", empty)
        self.assertEqual(rc, 3, err)
        rc, _o, err = run_cli("scan", zeros)
        self.assertEqual(rc, 3, err)
        rc, _o, err = run_cli("shadows", "list", zeros)
        self.assertEqual(rc, 3, err)

    def test_debug_shows_traceback(self):
        with self.assertRaises(FileNotFoundError):
            cli.main(["--debug", "scan", self.p("nope.raw")])


if __name__ == "__main__":
    unittest.main()
