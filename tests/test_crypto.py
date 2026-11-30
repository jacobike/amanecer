"""Encrypted volumes (BitLocker, LUKS1/2), key handling, and output safety (permissions, danger flags,
ClamAV hook, quarantine archive, same-device check). Synthetic data only.

  python -m unittest tests.test_crypto

The BitLocker and LUKS volumes here come from the writers in tests/crypto/ so the suite runs without
Docker. Their independent cross-checks (dislocker, libbde, cryptsetup) are tests/crypto/*.sh; set
AMANECER_LUKS_DIR to a directory made by tests/crypto/make_luks.sh to also test cryptsetup's volumes.
"""
import contextlib
import io
import json
import os
import stat
import sys
import tempfile
import unittest
import zipfile
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, os.path.join(HERE, "crypto"))
sys.path.insert(0, os.path.join(HERE, "fuzz"))

try:
    import cryptography  # noqa: F401
    HAVE_CRYPTO = True
except ImportError:
    HAVE_CRYPTO = False

from amanecer import cli                                  # noqa: E402
from amanecer.core import quarantine, safepath            # noqa: E402
from amanecer.crypto import keys                          # noqa: E402

MiB = 1 << 20


def run_cli(*argv, stdin=None):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        old = sys.stdin
        if stdin is not None:
            sys.stdin = stdin
        try:
            rc = cli.main(list(argv))
        except SystemExit as e:
            rc = e.code
        finally:
            sys.stdin = old
    return rc, out.getvalue(), err.getvalue()


def load_json(p):
    with open(p, encoding="utf-8") as f:
        return json.load(f)


def ext4_plain() -> bytes:
    """The fuzz corpus's 4 MiB synthetic ext4 (files /sub/note0..9.txt)."""
    import sparse
    with open(os.path.join(HERE, "fuzz", "corpus", "ext4.raw.seed"), "rb") as f:
        size, segs = sparse.unpack(f.read())
    d = bytearray(size)
    for o, b in segs:
        d[o:o + len(b)] = b
    return bytes(d)


class Tmp(unittest.TestCase):
    def setUp(self):
        self._td = tempfile.TemporaryDirectory()
        self.d = self._td.name

    def tearDown(self):
        for root, dirs, files in os.walk(self.d):
            for n in dirs + files:
                with contextlib.suppress(OSError):
                    os.chmod(os.path.join(root, n), 0o755 if n in dirs else 0o644)
        self._td.cleanup()

    def p(self, *parts):
        return os.path.join(self.d, *parts)

    def write(self, name, data, mode="wb"):
        with open(self.p(name), mode) as f:
            f.write(data)
        return self.p(name)


class TestKeys(Tmp):
    def test_secret_never_prints(self):
        s = keys.Secret("passphrase", b"hunter2-synthetic")
        self.assertNotIn("hunter2", repr(s) + str(s) + f"{s}" + repr([s]))
        with self.assertRaises(TypeError):
            import pickle
            pickle.dumps(s)

    def test_read_file_and_stdin(self):
        p = self.write("k", b"synthetic pass\n")
        self.assertEqual(keys.read_secret("passphrase", p).reveal(), b"synthetic pass")
        self.assertEqual(keys.read_secret("keyfile", p).reveal(), b"synthetic pass\n")   # byte for byte
        fake = io.TextIOWrapper(io.BytesIO(b"from-stdin\r\n"))
        self.assertEqual(keys.read_secret("password", "-", stdin=fake).reveal(), b"from-stdin")
        with self.assertRaises(ValueError):
            keys.read_secret("passphrase", self.write("e", b"\n"))

    def test_hex_key(self):
        s = keys.Secret("fvek", b"00 11:22-33" + b"44" * 12 + b"\n")
        self.assertEqual(keys.key_bytes(s, (16,)), bytes.fromhex("00112233" + "44" * 12))
        with self.assertRaises(ValueError):
            keys.key_bytes(keys.Secret("fvek", b"abc"), (16,))

    def test_no_key_on_command_line(self):
        rc, _o, err = run_cli("image", "info", "--unlock", "auto", "--key-type", "passphrase",
                              "--key", "secret", self.write("x.img", bytes(4096)))
        self.assertEqual(rc, 2)                      # argparse: there is no option that takes the key itself

    def test_recovery_password_validation(self):
        from amanecer.crypto import bitlocker as B
        good = "-".join(f"{11 * i:06d}" for i in range(8))
        self.assertEqual(len(B.recovery_password_key(good)), 16)
        with self.assertRaises(B.BitLockerError):
            B.recovery_password_key(good[:-1] + "1")              # not divisible by 11
        with self.assertRaises(B.BitLockerError):
            B.recovery_password_key("12345")


@unittest.skipUnless(HAVE_CRYPTO, "needs the optional 'cryptography' package")
class TestBitLocker(Tmp):
    @classmethod
    def setUpClass(cls):
        import bitlocker_gen as G
        cls.G = G
        cls.plain = ext4_plain()
        cls.rp = G.recovery_password(__import__("random").Random(5))
        cls.vol, cls.extra = G.build(cls.plain, 0x8004, recovery=cls.rp, password=b"synthetic-pw", bek=True)

    def open(self, vol, kind, data):
        from amanecer.crypto.bitlocker import BitLockerVolume
        secret = keys.Secret(kind, data) if kind else None
        return BitLockerVolume(lambda o, n: vol[o:o + n].ljust(n, b"\0"), len(vol), secret)

    def check_plain(self, v):
        dec = v.read(0, len(self.plain))
        for s in range(0, len(self.plain), 512):
            if dec[s:s + 512] != self.plain[s:s + 512]:
                self.assertTrue(any(o <= s < o + n for o, n in v.reserved), hex(s))
                self.assertEqual(dec[s:s + 512], bytes(512))

    def test_every_key_kind(self):
        for kind, data in (("recovery-password", self.rp.encode()), ("password", b"synthetic-pw"),
                           ("bek", self.extra["bek"]), ("fvek", self.extra["fvek"].hex().encode()),
                           ("vmk", self.extra["vmk"])):
            with self.subTest(kind=kind):
                v = self.open(self.vol, kind, data)
                self.assertEqual(v.info()["method"], "aes-xts")
                self.check_plain(v)

    def test_wrong_key_message_has_no_key(self):
        from amanecer.crypto.bitlocker import BitLockerError
        with self.assertRaises(BitLockerError) as cm:
            self.open(self.vol, "password", b"not-the-synthetic-pw")
        self.assertNotIn("not-the-synthetic-pw", str(cm.exception))
        self.assertIn("recovery password", str(cm.exception))      # lists the protectors instead

    def test_methods_and_clear_key(self):
        for m in (0x8000, 0x8001, 0x8002, 0x8003, 0x8005):
            with self.subTest(method=hex(m)):
                plain = self.plain[:2 * MiB] if m in (0x8000, 0x8001) else self.plain
                vol, _x = self.G.build(plain, m, clear=True, seed=m)
                v = self.open(vol, None, b"")
                self.assertIn("clear key", v.unlocked_with)
                dec = v.read(0, 64 * 1024)
                self.assertEqual(dec[1024:2048], plain[1024:2048])       # the ext4 superblock

    def test_damaged_copies(self):
        vol, x = self.G.build(self.plain, 0x8004, bek=True, damage={1, 2}, seed=3)
        v = self.open(vol, "bek", x["bek"])
        self.assertEqual(len(v.metadata), 2)                     # copy 1 unreadable, copy 2 parsed
        self.assertTrue(any("did not unlock" in n or "unreadable" in n for n in v.notes))
        self.check_plain(v)
        # the volume header itself destroyed: the metadata is found by scanning
        vol2 = bytearray(vol)
        vol2[0:512] = bytes(512)
        v2 = self.open(bytes(vol2), "bek", x["bek"])
        self.assertTrue(any("scanning" in n for n in v2.notes))
        self.assertEqual(v2.read(1024, 1024), self.plain[1024:2048])
        # all three copies damaged: a clear error
        vol3, x3 = self.G.build(self.plain, 0x8004, bek=True, damage={1, 3}, seed=4)
        vol3 = bytearray(vol3)
        for m in self.open(bytes(vol3), "bek", x3["bek"]).metadata:
            vol3[m.offset + 200:m.offset + 260] = bytes(60)
        from amanecer.crypto.bitlocker import BitLockerError
        with self.assertRaises(BitLockerError):
            self.open(bytes(vol3), "bek", x3["bek"])

    def test_guest_file_listing_and_cli(self):
        """The unlocked volume, inside an MBR disk, through every guest path: Image(), open_volume().files()."""
        disk = bytearray(MiB) + self.vol
        disk[446 + 4] = 0x07
        disk[446 + 8:446 + 16] = (2048).to_bytes(4, "little") + (len(self.vol) // 512).to_bytes(4, "little")
        disk[510:512] = b"\x55\xaa"
        img_p = self.write("disk.img", bytes(disk))
        bek = self.write("k.bek", self.extra["bek"])
        from amanecer.core.image import Image, set_unlock
        from amanecer.crypto.unlock import UnlockSpec
        from amanecer.fs import guest
        set_unlock(img_p, UnlockSpec("auto", keys.read_secret("bek", bek)))
        try:
            with Image(img_p) as img:
                self.assertEqual(img.volume_offset, MiB)
                names = sorted(f.path for f in guest.open_volume(img.read, 0).files())
            self.assertIn("/sub/note3.txt", names)
        finally:
            set_unlock(img_p, None)
        rc, out, err = run_cli("image", "info", "--unlock", "bitlocker", "--key-type", "bek", "--key-file", bek, img_p)
        self.assertIn(rc, (0, None), err)
        info = json.loads(out)
        self.assertEqual(info["encryption"]["method"], "aes-xts")
        self.assertNotIn(self.extra["bek"].hex()[:16], out + err)
        # decrypt to a raw image; the output gets no execute bits
        rc, out, err = run_cli("image", "convert", "--unlock", "auto", "--key-type", "recovery-password",
                               "--key-stdin", img_p, self.p("plain.raw"),
                               stdin=io.TextIOWrapper(io.BytesIO(self.rp.encode() + b"\n")))
        self.assertIn(rc, (0, None), err)
        self.assertEqual(stat.S_IMODE(os.stat(self.p("plain.raw")).st_mode), 0o644)
        with open(self.p("plain.raw"), "rb") as f:
            self.assertEqual(f.read(4096)[1024:2048], self.plain[1024:2048])
        # the registration does not outlive the command
        with Image(img_p) as img:
            self.assertEqual(img.kind, "raw")
        # the run manifest records the unlock, never the key, and hashes the final output
        from amanecer.core import provenance
        mp = self.p("plain.raw." + provenance.MANIFEST)
        with open(mp, encoding="utf-8") as f:
            text = f.read()
        det = json.loads(text)["deterministic"]
        u = det["facts"]["unlock"]
        self.assertEqual((u["scheme"], u["key_type"], u["key_source"]), ("auto", "recovery-password", "stdin"))
        self.assertNotIn(self.rp, text)
        self.assertNotIn(self.rp.replace("-", ""), text)
        self.assertEqual(det["outputs"][0]["sha256"], provenance.hash_file(self.p("plain.raw"))["sha256"])

    def test_key_without_unlock_refused(self):
        rc, _o, err = run_cli("image", "info", "--key-type", "bek", "--key-file", self.write("k", b"x"),
                              self.write("y.img", bytes(4096)))
        self.assertEqual(rc, 2)
        self.assertIn("without --unlock", err)


@unittest.skipUnless(HAVE_CRYPTO, "needs the optional 'cryptography' package")
class TestLuks(Tmp):
    @classmethod
    def setUpClass(cls):
        cls.plain = ext4_plain()[:2 * MiB]

    def open(self, vol, kind, data):
        from amanecer.crypto.luks import LuksVolume
        return LuksVolume(lambda o, n: vol[o:o + n].ljust(n, b"\0"), len(vol),
                          keys.Secret(kind, data))

    def test_luks1_and_luks2(self):
        import luks_gen
        for ver, mode, kb, ss in ((1, "xts-plain64", 64, 512), (1, "cbc-essiv:sha256", 32, 512),
                                  (2, "xts-plain64", 64, 512), (2, "xts-plain64", 32, 4096),
                                  (2, "cbc-plain64", 32, 512)):
            with self.subTest(ver=ver, mode=mode, ss=ss):
                mk_fn = luks_gen.luks1 if ver == 1 else luks_gen.luks2
                kw = {} if ver == 1 else {"sector_size": ss}
                vol, mk = mk_fn(self.plain, b"synthetic-pass", mode=mode, key_bytes=kb, **kw)
                v = self.open(vol, "passphrase", b"synthetic-pass")
                self.assertEqual(v.read(0, len(self.plain)), self.plain)
                self.assertEqual(self.open(vol, "master-key", mk.hex().encode()).read(1024, 1024),
                                 self.plain[1024:2048])
                with self.assertRaises(ValueError):
                    self.open(vol, "passphrase", b"wrong")

    def test_luks2_damaged_primary_header(self):
        import luks_gen
        vol, _mk = luks_gen.luks2(self.plain, b"synthetic-pass")
        bad = bytearray(vol)
        bad[4200:4300] = b"x" * 100                   # JSON area of the primary copy: checksum fails
        v = self.open(bytes(bad), "passphrase", b"synthetic-pass")
        self.assertTrue(any("0x4000" in n for n in v.notes))
        self.assertEqual(v.read(0, 4096), self.plain[:4096])

    @unittest.skipUnless(os.environ.get("AMANECER_LUKS_DIR"), "set AMANECER_LUKS_DIR (tests/crypto/make_luks.sh)")
    def test_cryptsetup_volumes(self):
        D = os.environ["AMANECER_LUKS_DIR"]
        with open(os.path.join(D, "plain.img"), "rb") as f:
            plain = f.read()
        from amanecer.core.image import RawImage
        from amanecer.crypto.luks import LuksVolume
        for n in ("l2-xts", "l2-xts4k", "l2-essiv", "l2-plain64", "l1-xts", "l1-essiv"):
            for kind, kf in (("keyfile" if n == "l2-xts4k" else "passphrase", f"{n}.key"), ("master-key", f"{n}.vk")):
                with self.subTest(volume=n, key=kind), RawImage(os.path.join(D, n + ".img")) as img:
                    v = LuksVolume(img.read, img.size, keys.read_secret(kind, os.path.join(D, kf)))
                    self.assertEqual(v.read(0, len(plain)), plain)


class TestOutputSafety(Tmp):
    def test_open_new_mode_ignores_umask(self):
        old = os.umask(0)
        try:
            f, p = safepath.open_new(self.p("o", "x.bin"))
            f.close()
        finally:
            os.umask(old)
        self.assertEqual(stat.S_IMODE(os.stat(p).st_mode), 0o644)

    def test_classify(self):
        import struct
        pe = bytearray(512)
        pe[0:2] = b"MZ"
        struct.pack_into("<I", pe, 60, 128)
        pe[128:132] = b"PE\0\0"
        lnk = b"\x4c\x00\x00\x00\x01\x14\x02\x00\x00\x00\x00\x00\xc0\x00\x00\x00\x00\x00\x00\x46" + bytes(60)
        cases = {"a.bin": bytes(pe), "b": b"\x7fELF" + bytes(60), "c": b"\xcf\xfa\xed\xfe" + bytes(60),
                 "d.txt": b"#!/bin/sh\necho synthetic\n", "e.lnk": lnk, "f.ps1": b"Write-Host synthetic",
                 "g.pdf": b"%PDF-1.7\n1 0 obj << /OpenAction 2 0 R >> endobj 2 0 obj << /S /JavaScript /JS (x) >>",
                 "h.pdf": b"%PDF-1.7\n1 0 obj << /Type /Catalog >> endobj", "i.txt": b"plain synthetic text"}
        for n, data in cases.items():
            self.write(n, data)
        bio = io.BytesIO()
        with zipfile.ZipFile(bio, "w") as z:
            z.writestr("[Content_Types].xml", "<Types/>")
            z.writestr("word/vbaProject.bin", b"synthetic")
        self.write("m.docx", bio.getvalue())
        self.write("o.doc", b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + bytes(100) + "_VBA_PROJECT".encode("utf-16-le"))
        got = {n: quarantine.classify(self.p(n)) for n in sorted(os.listdir(self.d))}
        self.assertIn("Windows executable (PE)", got["a.bin"])
        self.assertIn("ELF executable", got["b"])
        self.assertIn("Mach-O executable", got["c"])
        self.assertTrue(got["d.txt"])
        self.assertIn("Windows shortcut (LNK)", got["e.lnk"])
        self.assertTrue(got["f.ps1"])
        self.assertIn("PDF with JavaScript", got["g.pdf"])
        self.assertEqual(got["h.pdf"], [])
        self.assertEqual(got["i.txt"], [])
        self.assertIn("Office document with macros (vbaProject.bin)", got["m.docx"])
        self.assertIn("legacy Office document with macros (VBA project)", got["o.doc"])

    def _salvage(self, *extra):
        ev = self.p("ev")
        os.makedirs(ev)
        with open(os.path.join(ev, "tool.sh"), "wb") as f:
            f.write(b"#!/bin/sh\necho synthetic\n")
        os.chmod(os.path.join(ev, "tool.sh"), 0o755)
        out = self.p("out")
        return run_cli("salvage", os.path.join(ev, "tool.sh"), "-o", out, *extra), out

    def test_after_pass_report_and_modes(self):
        (rc, _o, err), out = self._salvage()
        rep = load_json(os.path.join(out, quarantine.REPORT_NAME))
        for root, _d, files in os.walk(out):
            for n in files:
                self.assertEqual(stat.S_IMODE(os.stat(os.path.join(root, n)).st_mode) & 0o111, 0, n)
        self.assertIn("same_device_warnings", rep)
        self.assertTrue(rep["same_device_warnings"])                 # temp dir: same file system
        self.assertIn("same file system", err)

    def test_strict_refuses_same_device(self):
        (rc, _o, err), out = self._salvage("--strict")
        self.assertEqual(rc, 2)
        self.assertIn("--strict", err)
        self.assertFalse(os.path.exists(out))

    def test_scan_without_clamav(self):
        with mock.patch("shutil.which", return_value=None):
            (rc, _o, err), out = self._salvage("--scan")
        self.assertIn("not installed", err)
        rep = load_json(os.path.join(out, quarantine.REPORT_NAME))
        self.assertEqual(rep["clamav"]["status"], "not available")

    def test_scan_with_fake_clamav(self):
        bindir = self.p("bin")
        os.makedirs(bindir)
        fake = os.path.join(bindir, "clamscan")
        with open(fake, "w") as f:
            f.write("#!/bin/sh\nif [ \"$1\" = --version ]; then echo 'ClamAV 0.0-synthetic'; exit 0; fi\n"
                    "for a in \"$@\"; do case $a in *.sh*) echo \"$a: Synthetic.Test.Signature FOUND\";; esac; done\n"
                    "exit 1\n")
        os.chmod(fake, 0o755)
        with mock.patch.dict(os.environ, {"PATH": bindir + os.pathsep + os.environ.get("PATH", "")}):
            (rc, _o, err), out = self._salvage("--scan")
        rep = load_json(os.path.join(out, quarantine.REPORT_NAME))
        self.assertEqual(rep["clamav"]["status"], "infected", rep["clamav"])
        self.assertIn("Synthetic.Test.Signature", json.dumps(rep["clamav"]["infected"]))

    def test_quarantine_archive(self):
        (rc, _o, err), out = self._salvage("--quarantine-archive", "--read-only-outputs")
        names = sorted(os.listdir(out))
        self.assertIn(quarantine.ARCHIVE_NAME, names)
        rep = load_json(os.path.join(out, quarantine.REPORT_NAME))
        self.assertIsNone(rep["archive"]["password"])
        with zipfile.ZipFile(os.path.join(out, quarantine.ARCHIVE_NAME)) as z:
            for zi in z.infolist():
                self.assertEqual((zi.external_attr >> 16) & 0o111, 0)
        for n in names:
            if not os.path.isdir(os.path.join(out, n)):
                self.assertEqual(stat.S_IMODE(os.stat(os.path.join(out, n)).st_mode), 0o444)

    def test_refused_output_is_never_touched(self):
        ev = self.p("ev")
        os.makedirs(ev)
        p = os.path.join(ev, "tool.sh")
        with open(p, "wb") as f:
            f.write(b"#!/bin/sh\n")
        os.chmod(p, 0o755)
        rc, _o, _e = run_cli("salvage", p, "-o", ev)                  # output = the evidence folder
        self.assertEqual(rc, 2)
        self.assertEqual(os.listdir(ev), ["tool.sh"])
        self.assertEqual(stat.S_IMODE(os.stat(p).st_mode), 0o755)     # evidence modes left alone

    def test_same_device_block_family(self):
        if sys.platform.startswith("linux"):
            fam = safepath.device_family(os.stat("/").st_dev)
            self.assertIn(("dev", os.stat("/").st_dev), fam)
        hits = safepath.same_device(self.p("new", "out"), [self.write("f", b"x")])
        self.assertEqual(len(hits), 1)
        with mock.patch("os.stat") as st:
            st.side_effect = OSError
            self.assertEqual(safepath.same_device(self.p("o"), ["/nonexistent"]), [])


if __name__ == "__main__":
    unittest.main()
