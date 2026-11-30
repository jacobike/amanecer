"""qcow2 internal snapshots and encryption, VMDK descriptors with flat and split extents, VHDX
structure repair. In-memory structures built from the specifications; where qemu-img is installed,
images it writes are read back and compared with what qemu-img itself converts them to.
Synthetic data only."""
import hashlib
import os
import random
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

from amanecer.containers.common.assemble import make_vreader  # noqa: E402
from amanecer.core.mapping import Extent, FileMap              # noqa: E402
from amanecer.core.image import Image                          # noqa: E402
from amanecer.containers.qcow2 import crypto, format as q, plugin as qp  # noqa: E402

QEMU = shutil.which("qemu-img")
MiB = 1 << 20


def sh(*cmd):
    subprocess.run(cmd, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def file_guest(path, mod=qp, **kw):
    with Image(path, "raw") as img:
        fm = FileMap(img, [Extent(0, img.size, 0, "file")])
        L = mod.layout(fm.read, **kw)
        return L, (make_vreader(fm, L)(0, L.virtual_size) if L else None)


def guest_disk(path, size=8 * MiB, seed=1):
    """A disk with an MBR signature and some zero runs (so a legacy AES key can be checked)."""
    R = random.Random(seed)
    b = bytearray(R.randbytes(size))
    b[0:446] = bytes(446)
    b[510:512] = b"\x55\xaa"
    for k in range(0, size, 1 << 18):
        b[k + 4096:k + 8192] = bytes(4096)
    open(path, "wb").write(b)
    return bytes(b)


class TestQcow2Crypto(unittest.TestCase):
    def test_af_merge_roundtrip(self):
        # AF split per LUKS1 spec: random stripes s_0..s_{n-2}, d_n-1 = H(...), s_last = d xor key
        R = random.Random(3)
        key, n = R.randbytes(32), 7
        d, mat = bytes(32), b""
        for _ in range(n - 1):
            s = R.randbytes(32)
            mat += s
            d = crypto._diffuse(bytes(a ^ b for a, b in zip(d, s)), "sha256")
        mat += bytes(a ^ b for a, b in zip(d, key))
        self.assertEqual(crypto.af_merge(mat, 32, n, "sha256"), key)

    @unittest.skipUnless(crypto.available(), "cryptography not installed")
    def test_xts_sector_roundtrip(self):
        c = crypto.SectorCipher("aes", "xts-plain64", bytes(range(64)))
        data = os.urandom(4096)
        enc = c.encrypt(data, 77)
        self.assertNotEqual(enc, data)
        self.assertEqual(c.decrypt(enc, 77), data)
        self.assertNotEqual(c.decrypt(enc, 78), data)          # the IV is the sector number

    def test_secret_file_candidates(self):
        with tempfile.NamedTemporaryFile(delete=False) as f:
            f.write(b"pass\n")
        try:
            self.assertEqual(crypto.read_secret(f.name), [b"pass\n", b"pass"])
        finally:
            os.remove(f.name)

    @unittest.skipUnless(QEMU and crypto.available(), "qemu-img or cryptography missing")
    def test_qemu_encrypted_images(self):
        with tempfile.TemporaryDirectory() as d:
            disk = guest_disk(os.path.join(d, "d.raw"))
            for fmt, extra in (("aes", ""), ("luks", ",encrypt.iter-time=10")):
                p = os.path.join(d, f"{fmt}.qcow2")
                sh(QEMU, "convert", "-q", "-f", "raw", "-O", "qcow2", "--object", "secret,id=s,data=synthetic",
                   "-o", f"encrypt.format={fmt},encrypt.key-secret=s{extra}", os.path.join(d, "d.raw"), p)
                L, g = file_guest(p, secrets=(b"synthetic",))
                self.assertEqual(L.details["encryption"], fmt)
                self.assertTrue(L.details["decrypted"])
                self.assertEqual(g, disk, fmt)
                L, g = file_guest(p)                              # no key: located, honest
                self.assertFalse(L.details["decrypted"])
                self.assertNotEqual(g, disk)
                self.assertTrue(any("no key given" in w for w in L.warnings))
                L, g = file_guest(p, secrets=(b"wrong",))
                self.assertFalse(L.details["decrypted"], fmt)
                self.assertNotIn("synthetic", repr(L.details) + repr(L.warnings))


class TestQcow2Snapshots(unittest.TestCase):
    def _entry(self, l1o, l1n, ident, name, disk_size):
        ex = struct.pack(">QQQ", 0, disk_size, 0)
        e = struct.pack(">QIHHIIQII", l1o, l1n, len(ident), len(name), 1700000000, 0, 5 * 10 ** 9, 0, len(ex))
        e += ex + ident + name
        return e + bytes(-len(e) % 8)

    def test_table_parse(self):
        h = q.Header(True, 3, cluster_bits=16, size=8 * MiB, l1_size=1, l1_table_offset=0x30000,
                     nb_snapshots=2, snapshots_offset=0x50000)
        tab = self._entry(0x60000, 1, b"1", b"first", 8 * MiB) + self._entry(0x70000, 1, b"2", b"second", 8 * MiB)
        buf = bytearray(0x50000) + tab
        read = lambda o, n: bytes(buf[o:o + n]).ljust(n, b"\0")
        snaps, n = q.parse_snapshots(read, h)
        self.assertEqual([(s.id, s.name, s.l1_table_offset) for s in snaps],
                         [("1", "first", 0x60000), ("2", "second", 0x70000)])
        self.assertEqual(n, len(tab) - (-(40 + 24 + 1 + 6) % 8))   # the last entry's padding not counted
        self.assertEqual(q.select_snapshot(snaps, "second").id, "2")
        self.assertEqual(q.select_snapshot(snaps, "1").name, "first")
        self.assertTrue(q.snapshot_table_check(h)(bytes(tab)))
        self.assertIsNone(q.snapshot_table_check(h)(bytes(64)))
        self.assertFalse(q.snapshot_table_check(h)(b"\x01" * 64))

    @unittest.skipUnless(QEMU, "qemu-img missing")
    def test_qemu_snapshots(self):
        with tempfile.TemporaryDirectory() as d:
            disk = guest_disk(os.path.join(d, "d.raw"))
            p = os.path.join(d, "s.qcow2")
            sh(QEMU, "convert", "-q", "-f", "raw", "-O", "qcow2", os.path.join(d, "d.raw"), p)
            sh(QEMU, "snapshot", "-c", "first", p)
            sh("qemu-io", "-f", "qcow2", "-c", "write -P 0xab 1M 2M", p)
            sh(QEMU, "snapshot", "-c", "second", p)
            sh("qemu-io", "-f", "qcow2", "-c", "write -P 0xcd 0 64k", p)
            for name in ("first", "second"):
                sh(QEMU, "convert", "-O", "raw", "-l", f"snapshot.name={name}", p, os.path.join(d, name))
            sh(QEMU, "convert", "-O", "raw", p, os.path.join(d, "active"))
            L, g = file_guest(p)
            self.assertEqual(g, open(os.path.join(d, "active"), "rb").read())
            self.assertEqual([s["name"] for s in L.details["snapshots"]], ["first", "second"])
            for key, name in (("first", "first"), ("2", "second")):
                L, g = file_guest(p, snapshot=key)
                self.assertEqual(L.details["snapshot"]["name"], name)
                self.assertEqual(g, open(os.path.join(d, name), "rb").read(), name)
            self.assertEqual(file_guest(os.path.join(d, "first"), snapshot="x")[0], None)
            self.assertIsNone(file_guest(p, snapshot="nope")[0])
            self.assertEqual(hashlib.sha256(file_guest(p, snapshot="1")[1]).digest(), hashlib.sha256(disk).digest())


sys.path.insert(0, os.path.join(HERE, "gen"))
from amanecer.containers.vmdk import descriptor as vdesc, extentset  # noqa: E402


class TestVmdkDescriptor(unittest.TestCase):
    TEXT = """# Disk DescriptorFile
version=1
CID=a5c6048f
parentCID=ffffffff
createType="twoGbMaxExtentSparse"

# Extent description
RW 4192256 SPARSE "disk-s001.vmdk"
RW 8192 FLAT "disk-f002.vmdk" 2048
RDONLY 2048 ZERO
RW 2048 VMFS "disk-flat.vmdk"

# The Disk Data Base
#DDB
ddb.thinProvisioned = "1"
"""

    def test_parse(self):
        d = vdesc.parse(self.TEXT)
        self.assertEqual(d.create_type, "twoGbMaxExtentSparse")
        self.assertEqual(d.cid, "a5c6048f")
        self.assertEqual(d.parent_cid, "")
        self.assertTrue(d.thin)
        self.assertEqual([(e.type, e.filename, e.offset, e.start) for e in d.extents],
                         [("SPARSE", "disk-s001.vmdk", 0, 0), ("FLAT", "disk-f002.vmdk", 2048, 4192256 * 512),
                          ("ZERO", "", 0, 4200448 * 512), ("VMFS", "disk-flat.vmdk", 0, 4202496 * 512)])
        self.assertEqual(d.capacity, 4204544 * 512)

    def test_text_end_and_resident(self):
        self.assertEqual(vdesc.text_of(b"abc\ndef\0junk"), "abc\ndef")
        self.assertEqual(vdesc.text_of(b"abc\xff\xffjunk"), "abc")


@unittest.skipUnless(QEMU, "qemu-img missing")
class TestVmdkSets(unittest.TestCase):
    def test_sets_read_like_qemu(self):
        import vmdkset
        for kind in ("monolithicFlat", "twoGbMaxExtentFlat", "twoGbMaxExtentSparse", "vmfs", "vmfsThin"):
            with tempfile.TemporaryDirectory() as d:
                disk = guest_disk(os.path.join(d, "disk.raw"), 6 * MiB)
                r = vmdkset.build(kind, os.path.join(d, "disk.raw"), d, "g")
                self.assertTrue(r["qemu_reads_back"], kind)
                res, img = extentset.open_set(os.path.join(d, r["files"][0]))
                try:
                    g = res.virtual_reader()(0, res.virtual_size)
                    self.assertEqual(g, disk, kind)
                    self.assertEqual(res.layout.details["create_type"], kind)
                    out = os.path.join(d, "out")
                    os.makedirs(out)
                    res.write(out, guest_raw=False)
                    if kind != "vmfsThin":       # (qemu knows ESX thin disks only as createType "vmfs")
                        sh(QEMU, "convert", "-O", "raw", os.path.join(out, "recovered.vmdk"), os.path.join(d, "b.raw"))
                        with open(os.path.join(d, "b.raw"), "rb") as f:
                            self.assertEqual(f.read(), disk, kind)
                finally:
                    img.close()


from amanecer.containers import repair as repairmod   # noqa: E402
from amanecer.containers.vhdx import format as vfmt, rebuild  # noqa: E402

KiB = 1024


def gpt_disk(path, size=24 * MiB, seed=5):
    """A disk with a protective MBR and a GPT header whose backup LBA gives the disk size."""
    R = random.Random(seed)
    b = bytearray(R.randbytes(size))
    b[0:512] = bytes(512)
    b[446 + 4] = 0xEE
    struct.pack_into("<II", b, 446 + 8, 1, size // 512 - 1)
    b[510:512] = b"\x55\xaa"
    b[512:1024] = bytes(512)
    b[512:520] = b"EFI PART"
    struct.pack_into("<IIIIQQ", b, 520, 0x10000, 92, 0, 0, 1, size // 512 - 1)
    open(path, "wb").write(b)
    return bytes(b)


def bat_vread(img, ex):
    bs = ex["block_size"]

    def vread(v, n):
        out = bytearray()
        while n > 0:
            b, w = divmod(v, bs)
            take = min(n, bs - w)
            f = ex["known"].get(b)
            out += img.read(f + w, take) if f is not None else bytes(take)
            v, n = v + take, n - take
        return bytes(out)
    return vread


@unittest.skipUnless(QEMU, "qemu-img missing")
class TestVhdxRebuild(unittest.TestCase):
    DAMAGE = {
        "file-identifier": [(0, 8)],
        "header-1": [(64 * KiB, 4 * KiB)],
        "both-headers": [(64 * KiB, 4 * KiB), (128 * KiB, 4 * KiB)],
        "region-table-1": [(192 * KiB, 64 * KiB)],
        "both-region-tables": [(192 * KiB, 128 * KiB)],
        "metadata-table": [("meta", 64 * KiB)],
        "metadata-region": [("meta", MiB)],
        "regions+metadata": [(192 * KiB, 128 * KiB), ("meta", MiB)],
        "everything-but-bat": [(0, 320 * KiB), ("meta", MiB)],
    }

    def test_damage_each_structure(self):
        with tempfile.TemporaryDirectory() as d:
            disk = gpt_disk(os.path.join(d, "d.raw"))
            clean = os.path.join(d, "c.vhdx")
            sh(QEMU, "convert", "-q", "-f", "raw", "-O", "vhdx", "-o", "subformat=dynamic,block_size=1M",
               os.path.join(d, "d.raw"), clean)
            with Image(clean, "raw") as img:
                info = vfmt.parse(img.read)
                meta = [r.file_offset for r in info.regions if r.guid == vfmt.METADATA_GUID][0]
            for name, ranges in self.DAMAGE.items():
                bad, fixed = os.path.join(d, "bad.vhdx"), os.path.join(d, "fixed.vhdx")
                shutil.copyfile(clean, bad)
                R = random.Random(name)
                with open(bad, "r+b") as f:
                    for o, n in ranges:
                        f.seek(meta if o == "meta" else o)
                        f.write(R.randbytes(n))
                with Image(bad, "raw") as img:
                    ex = repairmod.examine_vhdx(img, log=lambda *a: None)
                    patches, rep = rebuild.plan(img, ex, bat_vread(img, ex))
                self.assertTrue(patches, name)
                shutil.copyfile(bad, fixed)
                with open(fixed, "r+b") as f:
                    for o, b in patches:
                        f.seek(o)
                        f.write(b)
                r = subprocess.run([QEMU, "check", "-f", "vhdx", fixed], capture_output=True, text=True)
                self.assertEqual(r.returncode, 0, f"{name}: {r.stdout} {r.stderr}")
                sh(QEMU, "convert", "-f", "vhdx", "-O", "raw", fixed, os.path.join(d, "g.raw"))
                with open(os.path.join(d, "g.raw"), "rb") as f:
                    self.assertEqual(f.read(), disk, name)
                self.assertEqual(rep["virtual_size"], len(disk), name)


if __name__ == "__main__":
    unittest.main()
