"""ReFS 3.x parser on minimised synthetic volumes (tests/gen/refs_gen.py): every path the recovery
uses, and the ways a damaged or hostile volume must be refused. The layouts were taken from
Windows-made volumes (research/validation.md); no Windows image is needed here.
Run: python -m unittest tests.test_refs"""
import os
import struct
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, os.path.join(HERE, "gen"))
from refs_gen import CL, CONT, PAGE_BLOCKS, build  # noqa: E402

from amanecer.core import host  # noqa: E402
from amanecer.fs import refs  # noqa: E402


class _Img:
    def __init__(self, b):
        self.b, self.size = b, len(b)

    def read(self, o, n):
        return self.b[o:o + n]


def vol(img=None):
    img = img if img is not None else build()[0]
    return refs.RefsVolume(lambda o, n: img[o:o + n], 0)


class Structures(unittest.TestCase):
    def setUp(self):
        self.img, self.T = build()
        self.v = vol(self.img)

    def test_boot_and_checkpoint(self):
        b = refs.parse_boot(self.img[:512])
        self.assertEqual((b.version, b.cluster, b.container_size), ("3.14", CL, CONT * CL))
        self.assertEqual(self.v.checkpoint["clock"], 20)          # the newer of the two
        self.assertEqual(len(self.v.refs), 13)

    def test_virtual_translation(self):
        self.assertEqual(self.v.shift, 9)
        self.assertEqual(self.v.phys(600), 600)                    # slots 0, 1: identity
        self.assertEqual(self.v.phys((5 << 9) + 7), 3 * CONT + 7)  # slot 5 -> container row 5
        with self.assertRaises(ValueError):
            self.v.phys((5 << 9) + CONT)                           # second half of a slot: unmapped
        self.assertEqual(self.v.phys_extent((5 << 9) + CONT - 4, 4), [(3 * CONT + CONT - 4, 4)])
        with self.assertRaises(ValueError):                         # runs never leave their container
            self.v.phys_extent((5 << 9) + CONT - 2, 4)

    def test_allocation_matches(self):
        bm, nb = self.v.allocation()
        used = self.T["used"]
        self.assertEqual([b for b in range(nb) if (bm[b >> 3] >> (b & 7) & 1) != used[b]], [])
        self.assertTrue(self.v.bitmap_consistent())
        free = sum(n for _o, n in self.v.free_extents())
        self.assertEqual(free, (nb - sum(used)) * CL)

    def test_live_files(self):
        got = {f.name: f for f in self.v.files()}
        for t in self.T["files"]:
            f = got[t["path"].rsplit("/", 1)[-1]]
            self.assertEqual(f.size, t["size"])
            self.assertEqual([(a, c) for a, _b, c in f.extents], [(a, c) for a, _b, c in t["extents"]])
            self.assertTrue(self.v.is_live(t["extents"][0][2]))
        self.assertFalse(self.v.is_live(self.T["deleted"][0]["extents"][0][2]))
        self.assertEqual(self.v.path_of(0x701, "x"), "vm/x")

    def test_older_page_hint(self):
        d = self.T["deleted"][0]
        h = self.v.runlist_hint(d["extents"][0][2])
        self.assertEqual(len(h), 1)
        name, size, ext = h[0]
        self.assertEqual((name, size), ("gone.vhd", d["size"]))
        self.assertEqual([(a, c) for a, _b, c in ext], [(a, c) for a, _b, c in d["extents"]])

    def test_footer_hint(self):
        """A fixed VHD is found by its footer: the hint matches the file whose last 512 bytes lie there."""
        t = next(t for t in self.T["files"] if t["path"] == "note.txt")
        fo = t["size"] - 512
        a, _n, h = t["extents"][0]
        self.assertEqual([x[0] for x in self.v.runlist_hint(h + fo - a)], ["note.txt"])
        self.assertEqual(self.v.runlist_hint(h + fo - a + 512), [])

    def test_undelete(self):
        from amanecer.fs.deleted import refs as dr, verdicts
        a = dr.allocation(self.v)
        fs = dr.deleted(self.v, a)
        self.assertEqual([f.path for f in fs], ["vm/gone.vhd"])
        vd = verdicts(lambda o, n: self.img[o:o + n], fs, a)[0]
        self.assertEqual(vd.overwritten, 0.0)

    def test_host_hooks(self):
        img = _Img(self.img)
        v = host.host_volume(img)
        self.assertEqual(v.kind, "refs")
        self.assertTrue(host.free_map(v))
        d = self.T["deleted"][0]
        self.assertFalse(host.is_live(v, d["extents"][0][2]))
        self.assertTrue(host.is_live(v, self.T["files"][0]["extents"][0][2]))
        self.assertEqual(len(host.runlist_hint(v, d["extents"][0][2])), 1)


class Refusals(unittest.TestCase):
    """A wrong free-space map is worse than none: damage must raise, not guess."""

    def corrupt(self, fn):
        img, T = build()
        b = bytearray(img)
        fn(b, T)
        return bytes(b)

    def test_no_checkpoint(self):
        img = self.corrupt(lambda b, T: [b.__setitem__(slice(40 * CL, 40 * CL + 4), b"XXXX"),
                                         b.__setitem__(slice((8192 - 40) * CL, (8192 - 40) * CL + 4), b"XXXX")])
        with self.assertRaises(ValueError):
            vol(img)

    def test_older_checkpoint_used_when_newest_broken(self):
        img = self.corrupt(lambda b, T: b.__setitem__(slice(40 * CL, 40 * CL + 4), b"XXXX"))
        self.assertEqual(vol(img).checkpoint["clock"], 19)

    def test_superblock_copy(self):
        img = self.corrupt(lambda b, T: b.__setitem__(slice(30 * CL, 30 * CL + 4), b"XXXX"))
        self.assertEqual(vol(img).checkpoint["clock"], 20)

    def test_page_naming_another_address(self):
        v = vol()
        ref = v.refs[1]
        p = v.phys(ref[0])
        img = self.corrupt(lambda b, T: struct.pack_into("<Q", b, p * CL + 32, ref[0] + 64))
        v2 = vol(img)
        with self.assertRaises(ValueError):
            v2.allocation()
        self.assertFalse(v2.bitmap_consistent())
        self.assertEqual(host.free_map(v2), [])

    def test_allocator_count_mismatch(self):
        v = vol()
        p = v.phys(v.refs[1][0])          # medium allocator page: flip a bitmap bit
        buf = bytearray(v.page(v.refs[1]))
        nd = refs.parse_node(bytes(buf))
        k, val, _f = nd.records[0]
        i = bytes(buf).index(val)
        img = self.corrupt(lambda b, T: b.__setitem__(p * CL + i + 30, b[p * CL + i + 30] ^ 0x10))
        with self.assertRaises(ValueError):
            vol(img).allocation()

    def test_metadata_marked_free(self):
        v = vol()
        p = v.phys(v.refs[0][0])          # the object table's container: mark it all free
        img, T = build()
        b = bytearray(img)
        pa = v.phys(v.refs[1][0])
        buf = v.page(v.refs[1])
        nd = refs.parse_node(buf)
        val = next(val for k, val, _f in nd.records if struct.unpack_from("<Q", k)[0] == p // CONT * CONT)
        i = buf.index(val)
        start, n = struct.unpack_from("<QQ", val)
        newv = struct.pack("<QQHHHH", start, n, n, 2, 0x200, 0)
        b[pa * CL + i:pa * CL + i + len(newv)] = newv
        v2 = vol(bytes(b))
        self.assertFalse(v2.bitmap_consistent())
        self.assertEqual(host.free_map(v2), [])
        self.assertLess(p, 8192)

    def test_cycle(self):
        v = vol()
        # make the object table page a branch whose only child is itself
        ref = v.refs[0]
        p = v.phys(ref[0])
        page = bytearray(v.page(ref))
        nh = 0x50 + struct.unpack_from("<I", page, 0x50)[0]
        page[nh + 13] |= 1
        rec = nh + (struct.unpack_from("<I", page, nh + struct.unpack_from("<I", page, nh + 16)[0])[0] & 0xFFFF)
        vo = struct.unpack_from("<H", page, rec + 10)[0]
        page[rec + vo:rec + vo + 32] = struct.pack("<4Q", *ref[:4])
        img = self.corrupt(lambda b, T: [b.__setitem__(slice((v.phys(ref[j])) * CL, (v.phys(ref[j]) + 1) * CL),
                                                       page[j * CL:(j + 1) * CL]) for j in range(PAGE_BLOCKS)])
        with self.assertRaises(ValueError):
            list(vol(img).walk(ref))
        self.assertEqual(p, v.phys(ref[0]))

    def test_truncated_and_random(self):
        import random
        img, _T = build()
        R = random.Random(3)
        for n in (0, 100, 30 * CL + 10, len(img) // 2):
            try:
                v = vol(img[:n] + bytes(len(img) - n) if n else bytes(len(img)))
                v.free_extents(), v.files(), v.older_files()
            except ValueError:
                pass
        for _ in range(40):
            b = bytearray(img)
            for _k in range(20):
                o = R.randrange(1024 * CL, 1100 * CL)
                b[o] = R.randrange(256)
            try:
                v = vol(bytes(b))
                v.free_extents(), v.files(), v.older_files()
            except ValueError:
                pass


class Cli(unittest.TestCase):
    def test_undelete_command(self):
        import json
        import subprocess
        img, T = build()
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "refs.img")
            with open(p, "wb") as fh:
                fh.write(img)
            out = os.path.join(d, "out")
            r = subprocess.run([sys.executable, "-m", "amanecer", "undelete", p, "-o", out],
                               cwd=os.path.dirname(HERE), capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stderr)
            with open(os.path.join(out, "deleted.json")) as fh:
                got = json.load(fh)
            paths = [x["path"] for vs in got.values() for x in vs]
            self.assertEqual(paths, ["vm/gone.vhd"])
            with open(os.path.join(out, "deleted-0", "vm", "gone.vhd"), "rb") as fh:
                data = fh.read()
            self.assertEqual(len(data), T["deleted"][0]["size"])
            self.assertTrue(data.startswith(b"deleted-4100|"))


if __name__ == "__main__":
    unittest.main()
