"""Unit tests for deleted-file recovery (fs/deleted) and carving (carve/). No Docker.
Run: python -m unittest tests.test_undelete_carve"""
import hashlib
import os
import random
import struct
import sys
import unittest
import zlib

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [os.path.dirname(HERE), HERE, os.path.join(HERE, "gen"), os.path.join(HERE, "fuzz")]
import carve_samples as cs  # noqa: E402
import sparse  # noqa: E402
from amanecer.carve import carver  # noqa: E402
from amanecer.carve import validators as V  # noqa: E402
from amanecer.carve.signatures import TABLE  # noqa: E402
from amanecer.fs.deleted import Allocation, DeletedFile, scan, verdict  # noqa: E402

SAMPLES = cs.samples(1)


def seed_image(name):
    with open(os.path.join(HERE, "fuzz", "corpus", name + ".seed"), "rb") as f:
        size, segs = sparse.unpack(f.read())
    b = bytearray(size)
    for o, d in segs:
        b[o:o + len(d)] = d
    return b


def reader(b):
    return lambda o, n: bytes(b[o:o + n]) + bytes(max(0, n - len(b[o:o + n])))


def family_of(data):
    for s in TABLE:
        for po, pat in s.heads:
            if data[po:po + len(pat)] == pat:
                v = getattr(V, s.validator)(V.BytesReader(data + bytes(4096)))
                if v is not None and v.level != "partial":
                    return s, v
    return None, None


class TestValidators(unittest.TestCase):
    def test_every_sample_has_its_true_length(self):
        for name, data in SAMPLES.items():
            with self.subTest(name):
                s, v = family_of(data)
                self.assertIsNotNone(v, name)
                self.assertEqual(v.length, len(data), name)

    def test_checked_means_whole_content(self):
        # a byte changed in the middle: a CRC-checked family must no longer report "checked"
        for name in ("chart.png", "report.docx", "notes.txt.gz", "notes.txt.bz2", "notes.txt.xz", "tool.exe"):
            with self.subTest(name):
                d = bytearray(SAMPLES[name])
                _s, v = family_of(bytes(d))
                self.assertEqual(v.level, "checked")
                d[len(d) // 2] ^= 0x55
                s, _ = family_of(SAMPLES[name])
                w = getattr(V, s.validator)(V.BytesReader(bytes(d) + bytes(4096)))
                self.assertTrue(w is None or w.level != "checked", name)

    def test_truncated_is_partial(self):
        for name in ("chart.png", "photo.jpg", "summary.pdf", "report.docx"):
            d = SAMPLES[name][:len(SAMPLES[name]) // 2]
            s, _ = family_of(SAMPLES[name])
            v = getattr(V, s.validator)(V.BytesReader(d))
            self.assertTrue(v is None or v.level == "partial", name)

    def test_refined_types_and_metadata(self):
        self.assertEqual(family_of(SAMPLES["raw.cr2"])[1].kind, "cr2")
        self.assertEqual(family_of(SAMPLES["raw.dng"])[1].kind, "dng")
        self.assertEqual(family_of(SAMPLES["legacy.xls"])[1].kind, "xls")
        v = family_of(SAMPLES["report.docx"])[1]
        self.assertEqual((v.kind, v.meta["title"]), ("docx", "Quarterly synthetic report"))
        self.assertEqual(family_of(SAMPLES["summary.pdf"])[1].meta["title"], "Synthetic annual summary")
        self.assertEqual(family_of(SAMPLES["photo.jpg"])[1].meta["make"], "SYNTHCAM")

    def test_hostile_lengths_do_not_explode(self):
        R = random.Random(4)
        for _ in range(300):
            d = bytearray(R.choice(list(SAMPLES.values()))[:2048])
            for _k in range(6):
                d[R.randrange(len(d))] = R.randrange(256)
            for fn in set(V.BY_EXT.values()):
                fn(V.BytesReader(bytes(d)))


class TestCarver(unittest.TestCase):
    def build(self, frag=True):
        R = random.Random(9)
        img, man, pos = bytearray(4096), [], 4096
        for name in ("chart.png", "photo.jpg", "report.docx", "summary.pdf", "data.sqlite"):
            d = SAMPLES[name]
            if frag and name in ("chart.png", "photo.jpg", "report.docx") and len(d) > 8192:
                sp = (len(d) // 2) // 4096 * 4096
                img += d[:sp] + R.randbytes(3 * 4096) + d[sp:]
            else:
                img += d
            img += bytes((-len(img)) % 4096) + bytes(4096)
            man.append((name, hashlib.sha256(d).hexdigest()))
        return bytes(img), man

    def carve(self, img, **kw):
        return carver.carve(reader(img), len(img), cluster=4096, **kw)

    def content(self, img, c):
        return b"".join(img[o:o + n] for o, n in c.extents)

    def test_contiguous_byte_exact(self):
        img, man = self.build(frag=False)
        got = {hashlib.sha256(self.content(img, c)).hexdigest() for c in self.carve(img)}
        for name, h in man:
            self.assertIn(h, got, name)

    def test_bifragment(self):
        img, man = self.build(frag=True)
        out = self.carve(img)
        got = {hashlib.sha256(self.content(img, c)).hexdigest(): c for c in out}
        for name, h in man:
            self.assertIn(h, got, name)
        self.assertEqual(got[man[0][1]].fragments, 2)
        self.assertEqual(got[man[0][1]].status, "intact")                # PNG: CRCs over every byte
        self.assertEqual(got[man[1][1]].status, "complete (unchecked)")  # JPEG: never intact

    def test_no_fragments_option(self):
        img, man = self.build(frag=True)
        got = {hashlib.sha256(self.content(img, c)).hexdigest() for c in self.carve(img, fragments=False)}
        self.assertNotIn(man[0][1], got)

    def test_intact_only_when_checked(self):
        img, _ = self.build(frag=True)
        for c in self.carve(img):
            if c.status == "intact":
                self.assertEqual(c.level, "checked")

    def test_runs_exclude_allocated(self):
        img, man = self.build(frag=False)
        out = carver.carve(reader(img), len(img), runs=[(0, 4096)], cluster=4096)
        self.assertEqual(out, [])

    def test_free_space_stream_joins_fragments(self):
        # a PNG split around an allocated (excluded) range is contiguous in the free-space stream
        d = SAMPLES["chart.png"]
        sp = 8192
        img = bytes(4096) + d[:sp] + b"\xaa" * 8192 + d[sp:] + bytes(8192)
        runs = [(0, 4096 + sp), (4096 + sp + 8192, len(img) - 4096 - sp - 8192)]
        out = carver.carve(reader(img), len(img), runs=runs, cluster=4096, fragments=False)
        self.assertEqual(hashlib.sha256(self.content(img, out[0])).hexdigest(), hashlib.sha256(d).hexdigest())
        self.assertEqual(out[0].status, "intact")


class TestAllocation(unittest.TestCase):
    def test_free_ranges_match_bits(self):
        R = random.Random(2)
        for n in (1, 7, 8, 9, 63, 200, 1000):
            bm = bytes(R.choice((0, 255, R.randrange(256))) for _ in range((n + 7) // 8))
            a = Allocation(100, 10, bm, n)
            want = [c for c in range(n) if not a.used(c)]
            got = [((o - 100) // 10) + k for o, ln in a.free_ranges() for k in range(ln // 10)]
            self.assertEqual(got, want)

    def test_range_far_past_the_map_looks_only_at_its_clusters(self):
        # A stale record can name a run of any length; the map has eight clusters.
        a = Allocation(4096, 4096, b"\x02", 8)
        self.assertEqual(a.allocated_bytes(6001, 1 << 62), 4096)
        self.assertEqual(a.allocated_bytes((1 << 64) - 11, 1000), 0)
        f = DeletedFile("/x.bin", 1 << 62, [(0, 1 << 62, 6001)])
        v = verdict(reader(bytes(8192)), f, a)
        self.assertEqual((v.status, v.located), ("partial", 1.0))

    def test_overwritten_is_never_intact(self):
        png = SAMPLES["chart.png"]
        vol = bytes(4096) + png + bytes(4096)
        f = DeletedFile("/x.png", len(png), [(0, len(png), 4096)])
        free = Allocation(0, 4096, bytes(8), 64)
        self.assertEqual(verdict(reader(vol), f, free).status, "intact")
        used = Allocation(0, 4096, b"\x06" + bytes(7), 64)              # clusters 1, 2 in use again
        v = verdict(reader(vol), f, used)
        self.assertEqual(v.status, "intact (checksums)")                # the CRCs still prove the bytes
        bad = bytearray(vol)
        bad[4096 + 5000] ^= 1
        self.assertEqual(verdict(reader(bad), f, used).status, "damaged")
        f2 = DeletedFile("/x.bin", 9000, [(0, 9000, 4096)])
        self.assertEqual(verdict(reader(vol), f2, used).status, "partial")

    def test_assumed_placement_needs_checksums(self):
        jpg = SAMPLES["photo.jpg"]
        vol = bytes(4096) + jpg + bytes(4096)
        f = DeletedFile("/p.jpg", len(jpg), [(0, len(jpg), 4096)], assumed=True)
        self.assertEqual(verdict(reader(vol), f, Allocation(0, 4096, bytes(8), 64)).status, "complete (unchecked)")


class TestDeleted(unittest.TestCase):
    def test_ntfs_record_marked_free(self):
        from amanecer.fs import ntfs
        b = seed_image("ntfs.raw")
        vol = ntfs.GuestVolume(reader(b), 0)
        # the seed holds only the system files: copy $LogFile's record (non-resident $DATA) into a
        # free slot and mark it not in use, as a deleted file's record looks
        src = vol.mft_offset(2)
        target = 20
        off = vol.mft_offset(target)
        rs = vol.boot.record_size
        b[off:off + rs] = b[src:src + rs]
        struct.pack_into("<I", b, off + 44, target)
        flags = struct.unpack_from("<H", b, off + 22)[0]
        struct.pack_into("<H", b, off + 22, flags & ~1)
        name = "$LogFile"
        _v, files, _a = scan(reader(b), 0)
        hit = [f for f in files if f.ident == f"mft:{target}"]
        self.assertEqual(len(hit), 1)
        self.assertTrue(hit[0].path.endswith("/" + name))

    def test_fat32_deleted_entry_with_long_name(self):
        from amanecer.fs import fat
        b = seed_image("fat32.raw")
        vol = fat.Volume(reader(b), 0)
        png = SAMPLES["chart.png"]
        first = 10
        o = vol.coff(first)
        b[o:o + len(png)] = png
        short = b"CHART~1 PNG"
        ck = fat.lfn_checksum(short)
        name = "Synthetic chart.png".encode("utf-16-le") + b"\0\0"
        name += b"\xff" * ((-len(name)) % 26)
        parts = [name[i:i + 26] for i in range(0, len(name), 26)]
        ents = b""
        for i in reversed(range(len(parts))):
            p = parts[i]
            seq = (i + 1) | (0x40 if i == len(parts) - 1 else 0)
            ents += bytes([0xE5]) + p[:10] + b"\x0f\x00" + bytes([ck]) + p[10:22] + b"\0\0" + p[22:26]
            _ = seq
        se = bytearray(b"\xe5" + short[1:] + b"\x20" + bytes(20))
        struct.pack_into("<HHI", se, 20, first >> 16, 0, 0)
        struct.pack_into("<H", se, 26, first & 0xFFFF)
        struct.pack_into("<I", se, 28, len(png))
        ents += bytes(se)
        r = vol.coff(vol.root)
        p = r
        while b[p] not in (0,):
            p += 32
        b[p:p + len(ents)] = ents
        _v, files, alloc = scan(reader(b), 0)
        f = next(f for f in files if f.ident == f"cluster:{first}")
        self.assertEqual(f.path, "/Synthetic chart.png")
        v = verdict(reader(b), f, alloc)
        self.assertEqual(v.status, "intact (checksums)")                 # contiguity assumed, CRCs pass


if __name__ == "__main__":
    unittest.main()
