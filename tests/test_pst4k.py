"""Unit tests for the 4 KiB-page PST/OST layout and `match-attachments` (no Docker).
Run: python -m unittest discover -s tests"""
import csv
import hashlib
import io
import os
import random
import shutil
import struct
import sys
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, os.path.join(HERE, "gen"))
import pstgen                                                       # noqa: E402
try:  # import numpy (optional) up front: on CPython 3.11 a first import of it that coincides with a
    import numpy.dtypes  # noqa: F401,E402   finalizer of a leaked file can fail inside importlib
except ImportError:
    pass
from amanecer.mail import match                                     # noqa: E402
from amanecer.mail.pst import reader, rebuild                       # noqa: E402
from amanecer.mail.pst.layout import UNICODE, UNICODE_4K, from_wver  # noqa: E402

quiet = lambda *a: None


def exported(top):
    """{(attachment name, sha256)} from a `pst export` tree."""
    out = []
    for d, _, fs in os.walk(top):
        for f in fs:
            if f.startswith("att") and f[5:6] == " ":
                with open(os.path.join(d, f), "rb") as fh:
                    out.append((f[6:], hashlib.sha256(fh.read()).hexdigest()))
    return sorted(out)


def manifest(info):
    return sorted((a["name"], a["sha256"]) for m in info["messages"] for a in m["attachments"])


class TestLayout(unittest.TestCase):
    def test_versions(self):
        self.assertIs(from_wver(23), UNICODE)
        self.assertIs(from_wver(36), UNICODE_4K)
        self.assertIs(from_wver(37), UNICODE_4K)
        self.assertIsNone(from_wver(14))

    def test_4k_block_trailer_matches_libpff_struct(self):
        # pff_block_footer_64bit_4k_page: data_size[2] signature[2] checksum[4] back_pointer[8]
        # unknown1[2] uncompressed_data_size[2] unknown2[4]; blocks in 512-byte increments
        stored = b"x" * 1000
        raw = UNICODE_4K.pack_block(stored, 0x24000, 0x104, inflated=3000)
        self.assertEqual(len(raw), 1024)
        cb, wsig, dcrc, bid, _u, inflated, _u2 = struct.unpack("<HHIQHHI", raw[-24:])
        self.assertEqual((cb, wsig, dcrc, bid, inflated),
                         (1000, rebuild.sig(0x24000, 0x104), rebuild.crc(stored), 0x104, 3000))
        self.assertEqual(UNICODE_4K.block_size(488), 512)
        self.assertEqual(UNICODE_4K.block_size(489), 1024)
        self.assertEqual(UNICODE.block_size(48), 64)

    def test_4k_page_metadata(self):
        # pff_index_node_64bit_4k_page_footer at 4056: cEnt[2] cEntMax[2] cbEnt level padding[10], trailer at 4072
        meta = UNICODE_4K.pack_meta(300, 507, 24, 1)
        pg = bytes(4056) + meta + UNICODE_4K.page_tail(0x80, 0x1234, 0xDEADBEEF, 0x99)
        self.assertEqual(len(pg), 4096)
        self.assertEqual(UNICODE_4K.meta(pg), (300, 507, 24, 1))
        self.assertEqual(struct.unpack_from("<BBHIQ", pg, 4072), (0x80, 0x80, 0x1234, 0xDEADBEEF, 0x99))


class TestPst4k(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.d)

    def _roundtrip(self, layout, crypt, compress, heap_block=pstgen.MAX_DATA):
        p = os.path.join(self.d, f"{layout}.pst")
        info = pstgen.sample(p, layout, crypt, compress, messages=10, seed=5, heap_block=heap_block)
        st = reader.export(p, os.path.join(self.d, "clean"), log=quiet)
        self.assertEqual(st["unreadable"] + st["attachment_errors"], 0)
        self.assertEqual(st["messages"], 10)
        self.assertEqual(exported(os.path.join(self.d, "clean")), manifest(info))
        return p, info

    def test_4k_plain_and_compressed(self):
        for crypt, comp in ((1, False), (1, "all"), (0, "single"), (2, "all")):
            with self.subTest(crypt=crypt, compress=comp):
                self._roundtrip("4k", crypt, comp)
                shutil.rmtree(os.path.join(self.d, "clean"))

    def test_512_still_reads(self):
        self._roundtrip("512", 1, False)

    def test_multiblock_heap_hids(self):
        # Small heap blocks force HIDs with a non-zero block index: bits 16+ in the 512 layout, 19+ in 4 KiB
        for layout in ("512", "4k"):
            with self.subTest(layout=layout):
                p, _ = self._roundtrip(layout, 1, False, heap_block=400)
                r = reader.Pst(p)
                nid = r.message_nids()[0]
                blocks = r.blocks(r.nbt[nid][0])
                r.close()
                self.assertGreater(len(blocks), 1)
                shutil.rmtree(os.path.join(self.d, "clean"))

    def test_rebuild_destroyed_header_detects_4k(self):
        p, info = self._roundtrip("4k", 1, "all")
        with open(p, "r+b") as f:
            f.write(random.Random(1).randbytes(UNICODE_4K.amap))       # header and everything before the AMap
        with self.assertRaises(reader.PstError):
            reader.Pst(p)
        st = rebuild.rebuild(p, crypt=1, log=quiet)
        self.assertEqual(st["layout"], "unicode-4k")
        with open(p, "rb") as f:
            h = f.read(rebuild.HEADER_SIZE)
        self.assertEqual(struct.unpack_from("<H", h, 10)[0], 36)
        self.assertEqual(struct.unpack_from("<I", h, 524)[0], rebuild.crc(h[8:8 + 516]))
        self.assertEqual(st["size"] % 4096, 0)
        reader.export(p, os.path.join(self.d, "rebuilt"), log=quiet)
        self.assertEqual(exported(os.path.join(self.d, "rebuilt")), manifest(info))

    def test_lost_block_is_missing_not_wrong(self):
        p, info = self._roundtrip("4k", 1, "all")
        with open(p, "r+b") as f:
            f.write(bytes(4096))
            size = os.fstat(f.fileno()).st_size
            f.seek(size // 2 // 4096 * 4096)
            f.write(bytes(8192))
        rebuild.rebuild(p, crypt=1, log=quiet)
        reader.export(p, os.path.join(self.d, "rebuilt"), log=quiet)
        got = exported(os.path.join(self.d, "rebuilt"))
        self.assertTrue(set(got) <= set(manifest(info)))
        self.assertLess(len(got), len(manifest(info)) + 1)

    def test_scan_numpy_and_pure_python_agree(self):
        try:
            import numpy  # noqa: F401
            import numpy.dtypes  # noqa: F401  (numpy imports it lazily, which the patch below would break)
        except ImportError:
            self.skipTest("numpy not installed")
        p, _ = self._roundtrip("4k", 1, "all")
        import mmap
        from amanecer.core import native
        native.force(False)                       # compare the two Python paths, not the extension
        self.addCleanup(native.force, None)
        with open(p, "rb") as f:
            mm = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
            fast = rebuild.scan(mm, len(mm), log=quiet, layout=UNICODE_4K)
            real_import = __import__
            with mock.patch("builtins.__import__", lambda n, *a, **k: (_ for _ in ()).throw(ImportError)
                            if n == "numpy" else real_import(n, *a, **k)):
                slow = rebuild.scan(mm, len(mm), log=quiet, layout=UNICODE_4K)
            mm.close()
        self.assertEqual(fast.blocks, slow.blocks)
        self.assertEqual(fast.nbt, slow.nbt)


class TestMatchAttachments(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.R = random.Random(9)

    def tearDown(self):
        shutil.rmtree(self.d)

    def _mailbox(self):
        p = os.path.join(self.d, "mail.ost")
        info = pstgen.sample(p, "4k", 1, "all", messages=16, seed=11)
        atts = {}
        r = reader.Pst(p)
        for nid in r.message_nids():
            for a in r.message(nid)["attachments"]:
                if a["data"] is not None:
                    atts[a["name"]] = a["data"]
        r.close()
        return p, info, atts

    def _encrypt(self, atts, trailer, ext=".locked"):
        enc = os.path.join(self.d, "enc", "share")
        os.makedirs(enc)
        for name, data in atts.items():
            body = bytes(b ^ 0x5A for b in data[:256]) + data[256:]          # "encrypt" the first 256 bytes
            with open(os.path.join(enc, name + ext), "wb") as f:
                f.write(body + self.R.randbytes(trailer))
        return os.path.dirname(enc)

    def test_name_size_match_with_inferred_trailer(self):
        p, _, atts = self._mailbox()
        enc = self._encrypt(atts, 534)
        with open(os.path.join(enc, "share", "unrelated.bin.locked"), "wb") as f:
            f.write(os.urandom(777))
        before = {f: os.path.getmtime(os.path.join(enc, "share", f)) for f in os.listdir(os.path.join(enc, "share"))}
        out = os.path.join(self.d, "out")
        st = match.match(enc, [p], out, log=quiet)
        self.assertEqual(st["trailer"], 534)
        self.assertEqual(st["results"].get("name+size"), len(atts))
        self.assertEqual(st["results"].get("no match"), 1)
        for name, data in atts.items():
            with open(os.path.join(out, "restored", "share", name), "rb") as f:
                self.assertEqual(f.read(), data)
        after = {f: os.path.getmtime(os.path.join(enc, "share", f)) for f in os.listdir(os.path.join(enc, "share"))}
        self.assertEqual(before, after)
        with open(st["report"], newline="") as f:
            rows = list(csv.DictReader(f))
        big = [r for r in rows if r["confidence"] == "name+size" and int(r["original_size"]) >= 8192]
        self.assertTrue(big and all(r["same_4k_chunks"].split("/")[0] != "0" for r in big))

    def test_from_export_folder_and_ambiguity(self):
        p, _, atts = self._mailbox()
        exp = os.path.join(self.d, "export")
        reader.export(p, exp, log=quiet)
        name, data = sorted(atts.items())[0]
        enc = self._encrypt({name: data}, 16, ext=".id-42.crypt")
        # a renamed encrypted file: only its size can match
        name2, data2 = sorted(atts.items())[1]
        with open(os.path.join(enc, "share", "XK3J9Q.crypt"), "wb") as f:
            f.write(data2 + bytes(16))
        # a second, different attachment with the same name and size as `name`: ambiguous
        dup = os.path.join(exp, "Extra", "000001 x")
        os.makedirs(dup)
        with open(os.path.join(dup, "att00 " + name), "wb") as f:
            f.write(bytes(len(data)))
        st = match.match(enc, [exp], os.path.join(self.d, "out"), trailer=16, log=quiet)
        res = st["results"]
        self.assertEqual(res.get("multiple candidates (name+size)"), 1)
        self.assertEqual(res.get("size-only", 0) + res.get("multiple candidates (size-only)", 0), 1)
        amb = os.path.join(self.d, "out", "ambiguous", "share", name + ".id-42.crypt")
        self.assertEqual(len(os.listdir(amb)), 2)

    def test_refuses_overlapping_or_nonempty_output(self):
        p, _, atts = self._mailbox()
        enc = self._encrypt(dict(list(atts.items())[:1]), 8)
        with self.assertRaises(ValueError):
            match.match(enc, [p], os.path.join(enc, "out"), trailer=8, log=quiet)
        busy = os.path.join(self.d, "busy")
        os.makedirs(busy)
        open(os.path.join(busy, "keep"), "w").close()
        with self.assertRaises(ValueError):
            match.match(enc, [p], busy, trailer=8, log=quiet)

    def test_pffexport_layout_and_cli(self):
        src = os.path.join(self.d, "x.export", "Inbox", "Message00001", "Attachments")
        os.makedirs(src)
        data = self.R.randbytes(5000)
        with open(os.path.join(src, "1_notes.txt"), "wb") as f:
            f.write(data)
        with open(os.path.join(src, "..", "Message.txt"), "wb") as f:
            f.write(b"not an attachment")
        enc = os.path.join(self.d, "enc")
        os.makedirs(enc)
        with open(os.path.join(enc, "notes.txt.locked"), "wb") as f:
            f.write(data + bytes(40))
        from amanecer import cli
        with mock.patch("sys.stdout", io.StringIO()), mock.patch("sys.stderr", io.StringIO()):
            cli.main(["match-attachments", enc, os.path.join(self.d, "x.export"), "-o", os.path.join(self.d, "o")])
        with open(os.path.join(self.d, "o", "restored", "notes.txt"), "rb") as f:
            self.assertEqual(f.read(), data)

    def test_name_guesses(self):
        self.assertEqual(match.name_guesses("a.b.docx.id-7.[x@example.org].lock"),
                         ["a.b.docx.id-7.[x@example.org].lock", "a.b.docx.id-7.[x@example.org]", "a.b.docx.id-7.[x@example",
                          "a.b.docx.id-7",
                          "a.b.docx", "a.b", "a"])
        self.assertEqual(match.name_guesses("plan.xlsx.LOCKED", [".locked"])[:2], ["plan.xlsx.LOCKED", "plan.xlsx"])

    def test_trailer_inference_by_size_only(self):
        A = lambda n, s: match.Attachment(n, s, str(s), "", lambda: b"")
        atts = [A("a", 1000), A("b", 2000), A("c", 3500)]
        t, info = match.infer_trailer([("x1", 1100), ("x2", 2100), ("x3", 3600)], atts)
        self.assertEqual((t, info["method"]), (100, "size"))
        t, _ = match.infer_trailer([("x1", 1100)], atts)
        self.assertIsNone(t)


if __name__ == "__main__":
    unittest.main()
