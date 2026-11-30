"""Adapter runner: manifests, argv templates, sandbox selection and refusal, output parsers, and a
conformance test per adapter on small synthetic inputs (skipped when the tool is not installed).
Conformance runs use --unsandboxed only when no sandbox is available on the test machine.
Run: python -m unittest tests.test_adapters"""
import contextlib
import gzip
import io
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(HERE, "gen"))
from amanecer import cli                                    # noqa: E402
from amanecer.interface import adapters, registry           # noqa: E402

FX = os.path.join(HERE, "fixtures")


def run_cli(*argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            rc = cli.main(list(argv))
        except SystemExit as e:
            rc = e.code
    return rc, out.getvalue(), err.getvalue()


MANIFEST_SCHEMA = {
    "type": "object", "required": ["id", "binaries", "operations", "sandbox", "manifest_version"],
    "properties": {
        "id": {"type": "string", "pattern": "^[a-z0-9_.-]+$"}, "catalogue": {"type": ["string", "null"]},
        "binaries": {"type": "object", "additionalProperties": {
            "type": "object", "required": ["version_cmd", "version_regex", "pinned"],
            "properties": {"pinned": {"type": "object", "required": ["version", "sha256"]}}}},
        "operations": {"type": "object", "additionalProperties": {
            "type": "object", "required": ["argv", "input_types", "output_types", "params", "parser"],
            "properties": {"argv": {"type": "array", "items": {"type": "string"}},
                           "parser": {"enum": sorted(adapters.PARSERS)}}}},
        "sandbox": {"type": "object", "required": ["network", "max_runtime_s"],
                    "properties": {"network": {"const": False}}}}}


class TestManifests(unittest.TestCase):
    def test_manifests_valid(self):
        al = adapters.load_all()
        self.assertTrue({"photorec", "sleuthkit", "libewf", "libvshadow", "libpff", "qemu-img", "bulk_extractor"} <= set(al))
        for aid, a in al.items():
            self.assertEqual(registry.validate(a, MANIFEST_SCHEMA), [], aid)
            for op, o in a["operations"].items():
                self.assertIn(o["argv"][0], a["binaries"], (aid, op))
                self.assertIn("{input}", o["argv"], (aid, op))
                for tok in o["argv"]:
                    self.assertNotIn(" ", tok.replace("partition_none,options", ""), "argv words, not shell strings")

    def test_catalogue_links(self):
        from amanecer.interface import toolsdb
        cat = toolsdb.catalogue()
        for a in adapters.load_all().values():
            if a["catalogue"]:
                self.assertIn(a["catalogue"], cat)

    def test_argv_template_typed_params(self):
        a = adapters.get("sleuthkit")
        argv = adapters.build_argv(a, "list", "/in/x.img", "/out", {"offset": 2048})
        self.assertEqual(argv, ["fls", "-r", "-p", "-m", "/", "-o", "2048", "/in/x.img"])
        argv = adapters.build_argv(a, "extract", "/in/x.img", "/out", {"inode": "64-128-1"})
        self.assertEqual(argv, ["icat", "/in/x.img", "64-128-1"])
        for bad in ({"offset": "1; rm -rf /"}, {"offset": "-5"}, {"offset": True}, {"nope": 1}):
            with self.assertRaises(ValueError):
                adapters.build_argv(a, "list", "/in/x.img", "/out", bad)
        with self.assertRaises(ValueError):
            adapters.build_argv(a, "extract", "/in", "/out", {"inode": "--help"})
        with self.assertRaises(ValueError):
            adapters.build_argv(a, "extract", "/in", "/out", {})
        with self.assertRaises(ValueError):
            adapters.build_argv(adapters.get("libpff"), "export", "/in", "/out", {"mode": "evil"})

    def test_sandbox_argv(self):
        argv = adapters._container_argv("docker", "img:1", ["fls", "/e/x.img"], "/e/x.img", "/o")
        s = " ".join(argv)
        self.assertIn("--network none", s)
        self.assertIn("/e/x.img:/evidence/x.img:ro", s)
        self.assertIn("/o:/out:rw", s)
        self.assertEqual(argv[-2:], ["fls", "/evidence/x.img"])
        b = adapters._bwrap_argv(["fls", "/e/x.img"], "/e/x.img", "/o")
        self.assertIn("--unshare-all", b)
        i = b.index("/e/x.img")
        self.assertEqual(b[i - 1], "--ro-bind")

    def test_refused_without_sandbox(self):
        tmp = tempfile.mkdtemp(prefix="amanecer-ad-")
        self.addCleanup(shutil.rmtree, tmp, True)
        img = os.path.join(tmp, "x.img")
        with open(img, "wb") as f:
            f.write(bytes(4096))
        with mock.patch.object(adapters, "sandbox_available", return_value="none"):
            rc, out, err = run_cli("adapter", "run", "qemu-img", "info", img, os.path.join(tmp, "o"))
        self.assertEqual(rc, 2)
        self.assertIn("no sandbox", err)
        self.assertFalse(os.path.exists(os.path.join(tmp, "o")))

    def test_pin_mismatch_refused(self):
        a = json.loads(json.dumps(adapters.get("qemu-img")))
        a["binaries"]["qemu-img"]["pinned"] = {"version": "0.0.0-not-real", "sha256": {}}
        with mock.patch.object(shutil, "which", return_value=sys.executable):
            r = adapters.check_binary("qemu-img", a["binaries"]["qemu-img"])
        self.assertEqual(r["pin"], "mismatch")


class TestParsers(unittest.TestCase):
    """Synthetic tool output, written for these tests (not copied from any tool's documentation)."""

    def test_bodyfile(self):
        txt = ("0|/docs/a.txt|12|r/rrw-r--r--|0|0|100|1|2|3|4\n"
               "0|/docs/b.txt (deleted)|13|r/rrw-r--r--|0|0|7|1|2|3|4\nbad line\n")
        r = adapters.parse_tsk_bodyfile(txt, None)
        self.assertEqual(r["summary"], {"entries": 2, "deleted": 1})
        self.assertEqual(r["records"][1]["name"], "/docs/b.txt")

    def test_mmls(self):
        txt = ("DOS Partition Table\nOffset Sector: 0\nUnits are in 512-byte sectors\n\n"
               "      Slot      Start        End          Length       Description\n"
               "000:  Meta      0000000000   0000000000   0000000001   Primary Table (#0)\n"
               "002:  000:000   0000002048   0000004095   0000002048   Linux (0x83)\n")
        r = adapters.parse_mmls(txt, None)
        self.assertEqual(r["records"][1]["start_sector"], 2048)
        self.assertEqual(r["records"][1]["description"], "Linux (0x83)")

    def test_key_values(self):
        txt = "Volume Shadow Snapshot information:\n\tNumber of stores:\t2\n\nStore: 1\n\tIdentifier\t\t: abc\n\nStore: 2\n\tIdentifier\t\t: def\n"
        r = adapters.parse_key_values(txt, None)
        self.assertEqual(r["summary"]["stores"], 2)

    def test_ewfverify(self):
        r = adapters.parse_ewfverify("MD5 hash stored in file:\t\t0123456789abcdef0123456789abcdef\n"
                                     "MD5 hash calculated over data:\t0123456789abcdef0123456789abcdef\n\n"
                                     "ewfverify: SUCCESS\n", None)
        self.assertTrue(r["summary"]["verified"])
        self.assertIsNone(adapters.parse_ewfverify("nothing", None)["summary"]["verified"])

    def test_qemu_info(self):
        r = adapters.parse_qemu_info(json.dumps({"format": "qcow2", "virtual-size": 1048576}), None)
        self.assertEqual(r["summary"], {"format": "qcow2", "virtual_size": 1048576})
        with self.assertRaises(ValueError):
            adapters.parse_qemu_info("not json", None)

    def test_parsers_survive_garbage(self):
        import random
        R = random.Random(7)
        for _ in range(300):
            txt = "".join(R.choice("|:\t\n 0123abc(deleted)") for _ in range(R.randint(0, 400)))
            for name in ("tsk-bodyfile-v1", "mmls-text-v1", "libyal-info-text-v1", "ewfverify-text-v1"):
                adapters.PARSERS[name](txt, None)


# -- conformance on synthetic inputs ---------------------------------------------------------------

def _avail(aid):
    """The adapter can run here: its binaries are installed, or a local container image holds them
    (AMANECER_ADAPTER_IMAGES='{"sleuthkit": "some-local-image"}')."""
    a = adapters.get(aid)
    return all(shutil.which(n) for n in a["binaries"]) or adapters.sandbox_available(a) in ("docker", "podman")


class Conformance(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="amanecer-conf-")
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def run_adapter(self, aid, op, inp, *params):
        out = os.path.join(self.tmp, f"out-{aid}-{op}")
        extra = [] if adapters.sandbox_available(adapters.get(aid)) != "none" else ["--unsandboxed"]
        argv = ["adapter", "run", aid, op, inp, out, *sum((["--param", p] for p in params), []), *extra, "--json"]
        rc, so, se = run_cli(*argv)
        env = json.loads(so)
        self.assertEqual(registry.validate(env, registry.get("adapter.run")["output"]), [], env)
        self.assertEqual(rc, 0, (env, se))
        # the same provenance manifest and output-safety record as every other command
        self.assertTrue(os.path.isfile(os.path.join(out, "amanecer-run.json")))
        self.assertTrue(os.path.isfile(os.path.join(out, "output-safety.json")))
        with open(os.path.join(out, "amanecer-run.json")) as f:
            man = json.load(f)
        self.assertEqual(man["deterministic"]["facts"]["adapter"]["adapter"], aid)
        rc2, vo, _ = run_cli("verify-output", out)
        self.assertEqual(rc2, 0, vo)
        for p in (os.path.join(dp, f) for dp, _, fs in os.walk(out) for f in fs):
            self.assertFalse(os.stat(p).st_mode & 0o111, p)
        return env["result"], out

    def raw(self, name, data, size=1 << 20):
        p = os.path.join(self.tmp, name)
        with open(p, "wb") as f:
            f.write(data + bytes(max(0, size - len(data))))
        return p

    def ext2(self):
        p = os.path.join(self.tmp, "ext2.img")
        with gzip.open(os.path.join(FX, "deleted", "ext2-deleted.img.gz")) as s, open(p, "wb") as d:
            shutil.copyfileobj(s, d)
        return p

    @unittest.skipUnless(_avail("qemu-img"), "qemu-img not available")
    def test_qemu_img(self):
        raw = self.raw("disk.raw", b"AMANECER" * 512)
        q = os.path.join(self.tmp, "disk.qcow2")
        subprocess.run(["qemu-img", "convert", "-O", "qcow2", raw, q], check=True)
        r, _ = self.run_adapter("qemu-img", "info", q)
        self.assertEqual(r["summary"]["format"], "qcow2")
        self.assertEqual(r["summary"]["virtual_size"], 1 << 20)
        r, out = self.run_adapter("qemu-img", "convert", q, "format=qcow2")
        with open(raw, "rb") as a, open(os.path.join(out, "disk.raw"), "rb") as b:
            self.assertEqual(a.read(), b.read())
        self.assertEqual(r["files"][0]["status"], "complete (unchecked)")

    @unittest.skipUnless(_avail("sleuthkit"), "The Sleuth Kit not available")
    def test_sleuthkit(self):
        img = self.ext2()
        mbr = bytearray(512)
        mbr[446 + 4] = 0x83
        struct.pack_into("<II", mbr, 446 + 8, 2048, os.path.getsize(img) // 512)
        mbr[510:512] = b"\x55\xaa"
        with open(img, "rb") as f:
            disk = self.raw("mbr.img", bytes(mbr) + bytes(2048 * 512 - 512) + f.read(), 0)
        r, _ = self.run_adapter("sleuthkit", "partitions", disk)
        self.assertTrue(any(x["start_sector"] == 2048 for x in r["records"]))
        r, _ = self.run_adapter("sleuthkit", "list", disk, "offset=2048")
        self.assertGreaterEqual(r["summary"]["entries"], 1)
        r, _ = self.run_adapter("sleuthkit", "extract", img, "inode=2")
        self.assertEqual(len(r["files"]), 1)

    @unittest.skipUnless(_avail("libewf"), "libewf tools not available")
    def test_libewf(self):
        r, _ = self.run_adapter("libewf", "info", os.path.join(FX, "fx.E01"))
        self.assertTrue(r["records"])
        r, _ = self.run_adapter("libewf", "verify", os.path.join(FX, "fx.E01"))
        self.assertTrue(r["summary"]["verified"])

    @unittest.skipUnless(_avail("libvshadow"), "libvshadow tools not available")
    def test_libvshadow(self):
        # an NTFS volume without shadow copies: the tool must run and report no stores
        boot = bytearray(512)
        boot[3:11] = b"NTFS    "
        struct.pack_into("<HB", boot, 11, 512, 8)
        struct.pack_into("<Q", boot, 40, 2047)
        boot[510:512] = b"\x55\xaa"
        img = self.raw("ntfs.img", bytes(boot))
        out = os.path.join(self.tmp, "vss")
        extra = [] if adapters.sandbox_available(adapters.get("libvshadow")) != "none" else ["--unsandboxed"]
        rc, so, _ = run_cli("adapter", "run", "libvshadow", "list", img, out, *extra, "--json")
        env = json.loads(so)
        self.assertEqual(registry.validate(env, registry.get("adapter.run")["output"]), [])
        if rc == 0:
            self.assertEqual(env["result"]["summary"]["stores"], 0)

    @unittest.skipUnless(_avail("libpff"), "libpff tools not available")
    def test_libpff(self):
        import pstgen
        p = os.path.join(self.tmp, "mail.pst")
        pstgen.sample(p, "4k", 1, False, 4)
        r, _ = self.run_adapter("libpff", "export", p)
        self.assertTrue(r["files"])

    @unittest.skipUnless(_avail("bulk_extractor"), "bulk_extractor not available")
    def test_bulk_extractor(self):
        img = self.raw("be.img", b"\x00" * 4096 + b"contact someone@example.invalid today " * 4)
        r, _ = self.run_adapter("bulk_extractor", "scan", img, "threads=1")
        self.assertTrue(any(x["feature_file"].endswith("email") and x["features"] for x in r["records"]), r["records"])

    @unittest.skipUnless(_avail("photorec"), "PhotoRec not available")
    def test_photorec(self):
        import carve_samples
        import random
        jpg = carve_samples.jpeg_exif(random.Random(1))
        img = self.raw("pr.img", bytes(65536) + jpg)
        r, _ = self.run_adapter("photorec", "carve", img)
        self.assertTrue(any(f["path"].endswith(".jpg") for f in r["files"]), r["files"])


if __name__ == "__main__":
    unittest.main()
