"""Run manifests (amanecer-run.json), recovered-file hashes and `verify-output`. Synthetic data only.
Run: python -m unittest tests.test_provenance"""
import contextlib
import csv
import hashlib
import io
import json
import os
import random
import shutil
import struct
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, os.path.join(HERE, "gen"))
sys.path.insert(0, os.path.join(HERE, "forensic"))
from amanecer import cli                                          # noqa: E402
from amanecer.core import provenance                              # noqa: E402

MiB = 1 << 20
FX = os.path.join(HERE, "fixtures")


def run_cli(*argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            rc = cli.main(list(argv))
        except SystemExit as e:
            rc = e.code
    return rc, out.getvalue(), err.getvalue()


def sha(p):
    with open(p, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def vhd_file():
    """A small dynamic VHD (format spec) with blocks 0 and 2 present."""
    from amanecer.containers.vhd import format as vf
    bs, n = 2 * MiB, 4
    ft = bytearray(512)
    ft[:8] = b"conectix"
    struct.pack_into(">IIQI4s", ft, 8, 2, 0x10000, 512, 0, b"qemu")
    struct.pack_into(">QQ", ft, 40, n * bs, n * bs)
    struct.pack_into(">I", ft, 60, vf.TYPE_DYNAMIC)
    struct.pack_into(">I", ft, 64, vf.checksum(ft, 64))
    dh = bytearray(1024)
    dh[:8] = b"cxsparse"
    struct.pack_into(">QQIII", dh, 8, 0xFFFFFFFFFFFFFFFF, 1536, 0x10000, n, bs)
    struct.pack_into(">I", dh, 36, vf.checksum(dh, 36))
    bat = struct.pack(">4I", 4, vf.UNUSED, 4 + 1 + bs // 512, vf.UNUSED)
    R = random.Random(1)
    body = bytes(ft) + bytes(dh) + bat.ljust(512, b"\xff")
    blk = lambda: b"\xff" * 512 + R.randbytes(bs)          # noqa: E731  sector bitmap + data
    return body + blk() + blk() + bytes(ft)


def ntfs_vss_volume():
    """8 MiB 'NTFS' volume (boot sector only) carrying two shadow copies (tests/forensic/vsswriter)."""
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
    use = set(range(nb))
    boot = bytearray(512)
    boot[3:11] = b"NTFS    "
    struct.pack_into("<HB", boot, 11, 512, 8)
    struct.pack_into("<QQQ", boot, 40, n // 512 - 1, 4, 8)
    boot[64], boot[68] = 0xF6, 1
    boot[510:512] = b"\x55\xaa"
    for st in (s0, s1, cur):
        st[:512] = boot
    write_vss(cur, [bytes(s0), bytes(s1)], [use, use], [(4 << 20, 1 << 20)], [(5 << 20, 3 << 20)],
              [133000000000000000, 133000000600000000], exclude=excl)
    return bytes(cur)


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

    def manifest(self, path):
        with open(path, "rb") as f:
            doc = json.loads(f.read())
        det = doc["deterministic"]
        self.assertEqual(doc["amanecer_run_manifest"], 1)
        self.assertEqual(doc["deterministic_sha256"], hashlib.sha256(provenance.canonical(det)).hexdigest())
        for k in ("started_utc", "ended_utc", "duration_seconds"):
            self.assertIn(k, doc["timing"])
        s = det["software"]
        self.assertTrue(s["amanecer_version"] and s["python"] and s["platform"] and s["native_extension"])
        self.assertTrue(det["argv"])
        for i in det["inputs"]:
            self.assertIn("type", i)
            if i["type"] != "directory":
                self.assertIn("sha256", i, i)
        for o in det["outputs"]:
            self.assertEqual(sha(os.path.join(det["output_root"], *o["path"].split("/"))), o["sha256"])
        return det


class TestHashingAndManifest(Tmp):
    def test_hash_file_streaming_matches_hashlib(self):
        data = random.Random(5).randbytes(3 * provenance.CHUNK // 2 + 17)
        p = self.put("x.bin", data)
        h = provenance.hash_file(p, ("sha256", "md5", "sha1"))
        self.assertEqual(h["sha256"], hashlib.sha256(data).hexdigest())
        self.assertEqual(h["md5"], hashlib.md5(data).hexdigest())
        self.assertEqual(h["sha1"], hashlib.sha1(data).hexdigest())
        self.assertEqual(h["bytes_hashed"], len(data))

    def test_inputs_are_not_modified(self):
        p = self.put("ev/a.txt", b"synthetic evidence " * 1000)
        before = (os.stat(p).st_mtime_ns, sha(p))
        run_cli("salvage", p, "-o", self.p("o"))
        self.assertEqual(before, (os.stat(p).st_mtime_ns, sha(p)))

    def test_deterministic_part_is_byte_identical(self):
        p = self.put("ev/a.txt", b"synthetic evidence line\n" * 500)
        docs = []
        for _ in range(2):
            shutil.rmtree(self.p("o"), ignore_errors=True)
            rc, _o, err = run_cli("salvage", p, "-o", self.p("o"), "--format", "text")
            self.assertEqual(rc, 0, err)
            with open(self.p("o", provenance.MANIFEST), "rb") as f:
                docs.append(json.loads(f.read()))
        self.assertEqual(provenance.canonical(docs[0]["deterministic"]),
                         provenance.canonical(docs[1]["deterministic"]))
        self.assertEqual(docs[0]["deterministic_sha256"], docs[1]["deterministic_sha256"])

    def test_extra_hashes_and_skip(self):
        p = self.put("ev/a.txt", b"synthetic text\n" * 100)
        rc, _o, err = run_cli("salvage", p, "-o", self.p("o"), "--extra-hashes")
        det = self.manifest(self.p("o", provenance.MANIFEST))
        self.assertEqual(det["inputs"][0]["md5"], hashlib.md5(open(p, "rb").read()).hexdigest())
        self.assertIn("sha1", det["outputs"][0])
        rc, _o, err = run_cli("--no-hash-inputs", "salvage", p, "-o", self.p("o2"))
        with open(self.p("o2", provenance.MANIFEST)) as f:
            det = json.load(f)["deterministic"]
        self.assertEqual(det["inputs"][0]["hash"], "skipped (--no-hash-inputs)")
        self.assertNotIn("sha256", det["inputs"][0])
        self.assertTrue(det["options"]["no_hash_inputs"])

    def test_exclusive_creation(self):
        img = self.put("disk.raw", bytes(MiB))
        log = self.put("run.json", b"keep")
        rc, _o, err = run_cli("scan", img, "--log", log)
        self.assertEqual(rc, 2, err)
        self.assertEqual(open(log, "rb").read(), b"keep")
        rc, _o, err = run_cli("scan", img, "--log", img)          # never onto an input
        self.assertEqual(rc, 2)
        self.assertEqual(open(img, "rb").read(), bytes(MiB))
        self.put("busy/keep", b"x")                               # refused folder: no manifest in it
        rc, _o, err = run_cli("recover", img, "-o", self.p("busy"))
        self.assertEqual(rc, 2)
        self.assertEqual(os.listdir(self.p("busy")), ["keep"])

    def test_manifest_records_outcome(self):
        img = self.put("zeros.raw", bytes(MiB))
        rc, _o, _e = run_cli("scan", img, "--log", self.p("scan.json"))
        det = self.manifest(self.p("scan.json"))
        self.assertEqual(det["exit_code"], rc)
        self.assertIsNone(det["output_root"])
        self.assertEqual(det["inputs"][0]["sha256"], hashlib.sha256(bytes(MiB)).hexdigest())
        self.assertTrue(os.path.exists(self.p("scan.txt")))


class TestVerifyOutput(Tmp):
    def _run(self):
        p = self.put("ev/a.txt", b"synthetic evidence line\n" * 500)
        rc, _o, err = run_cli("salvage", p, "-o", self.p("o"), "--format", "text")
        self.assertEqual(rc, 0, err)
        rc, out, _e = run_cli("verify-output", self.p("o"))
        self.assertEqual(rc, 0, out)
        return self.manifest(self.p("o", provenance.MANIFEST))

    def _out(self, det):
        return self.p("o", *det["outputs"][0]["path"].split("/"))

    def test_modified(self):
        det = self._run()
        with open(self._out(det), "ab") as f:
            f.write(b"!")
        rc, out, _e = run_cli("verify-output", self.p("o"))
        self.assertEqual(rc, 1)
        self.assertEqual(json.loads(out)["modified"][0]["path"], det["outputs"][0]["path"])

    def test_missing(self):
        det = self._run()
        os.remove(self._out(det))
        rc, out, _e = run_cli("verify-output", self.p("o", provenance.MANIFEST))
        self.assertEqual(rc, 1)
        self.assertEqual(json.loads(out)["missing"], [det["outputs"][0]["path"]])

    def test_extra(self):
        self._run()
        self.put("o/sub/planted.txt", b"x")
        rc, out, _e = run_cli("verify-output", self.p("o"))
        self.assertEqual(rc, 1)
        self.assertEqual(json.loads(out)["extra"], ["sub/planted.txt"])

    def test_tampered_manifest(self):
        self._run()
        mp = self.p("o", provenance.MANIFEST)
        with open(mp) as f:
            doc = json.load(f)
        doc["deterministic"]["exit_code"] = 9
        with open(mp, "w") as f:
            json.dump(doc, f)
        rc, out, _e = run_cli("verify-output", self.p("o"))
        self.assertEqual(rc, 1)
        self.assertFalse(json.loads(out)["manifest_self_consistent"])


class TestEveryCommand(Tmp):
    """Each evidence-reading command on small synthetic input writes a valid manifest."""

    def test_image_commands(self):
        e01 = os.path.join(FX, "fx.E01")
        for argv, name in ((("image", "info", e01), "info.json"), (("image", "verify", e01), "verify.json")):
            rc, _o, err = run_cli(*argv, "--log", self.p(name))
            self.assertEqual(rc, 0, err)
            det = self.manifest(self.p(name))
            self.assertIn("md5", det["inputs"][0]["stored_hashes"])
        det = self.manifest(self.p("verify.json"))
        self.assertTrue(det["facts"]["stored_hash_verification"]["verified"])
        rc, _o, err = run_cli("image", "info", e01, "--verify-stored-hash", "--log", self.p("i2.json"))
        self.assertIs(self.manifest(self.p("i2.json"))["inputs"][0]["stored_hashes_verified"], True)
        rc, _o, err = run_cli("image", "convert", e01, self.p("fx.raw"))
        self.assertEqual(rc, 0, err)
        det = self.manifest(self.p("fx.raw." + provenance.MANIFEST))
        self.assertEqual([o["path"] for o in det["outputs"]], ["fx.raw"])
        rc, out, _e = run_cli("verify-output", self.p("fx.raw." + provenance.MANIFEST))
        self.assertEqual(rc, 0, out)

    def test_scan_capacity_recover(self):
        img = self.put("disk.raw", bytes(MiB) + vhd_file() + bytes(MiB))
        for cmd in ("scan", "capacity"):
            rc, _o, err = run_cli(cmd, img, "--log", self.p(cmd + ".json"))
            self.assertEqual(rc, 0, err)
            self.manifest(self.p(cmd + ".json"))
        rc, out, err = run_cli("recover", img, "-o", self.p("rec"), "--no-host-fs", "--no-headerless",
                               "--shadows", "none")
        self.assertEqual(rc, 0, out + err)
        det = self.manifest(self.p("rec", provenance.MANIFEST))
        names = {o["path"] for o in det["outputs"]}
        self.assertIn("summary.json", names)
        self.assertTrue(any(n.endswith("report.json") for n in names), names)

    def test_repair(self):
        c = self.put("c.vhd", vhd_file())
        rc, out, err = run_cli("repair", c, "-o", self.p("rep"), "--format", "other")
        self.assertIn(rc, (0, 3), err)
        det = self.manifest(self.p("rep", provenance.MANIFEST))
        self.assertEqual(det["exit_code"], rc)

    def test_shadows(self):
        img = self.put("vol.raw", ntfs_vss_volume())
        rc, _o, err = run_cli("shadows", "list", img, "--log", self.p("l.json"))
        self.assertEqual(rc, 0, err)
        self.manifest(self.p("l.json"))
        rc, _o, err = run_cli("shadows", "extract", img, "-o", self.p("sh"))
        self.assertEqual(rc, 0, err)
        det = self.manifest(self.p("sh", provenance.MANIFEST))
        self.assertEqual(len([o for o in det["outputs"] if o["path"].endswith(".raw")]), 2)

    def test_pst_rebuild_export_and_match(self):
        import pstgen
        from amanecer.mail.pst import reader
        p = self.p("mail.ost")
        pstgen.sample(p, "4k", 1, "all", messages=6, seed=11)
        rc, _o, err = run_cli("pst", "rebuild", p, self.p("rebuilt.ost"))
        self.assertEqual(rc, 0, err)
        self.manifest(self.p("rebuilt.ost." + provenance.MANIFEST))
        rc, _o, err = run_cli("pst", "export", p, self.p("exp"))
        self.assertEqual(rc, 0, err)
        det = self.manifest(self.p("exp", provenance.MANIFEST))
        with open(self.p("exp", "export-index.csv"), newline="", encoding="utf-8") as f:
            rows = list(csv.DictReader(f))
        self.assertTrue(rows)
        for r in rows:
            self.assertEqual(sha(self.p("exp", *r["file"].split("/"))), r["sha256"])
        self.assertEqual(len(det["outputs"]), len(rows) + 2)    # + export-index.csv, output-safety.json
        r = reader.Pst(p)
        att = next(a for nid in r.message_nids() for a in r.message(nid)["attachments"] if a["data"])
        r.close()
        enc = self.put("enc/" + att["name"] + ".locked", att["data"] + bytes(32))
        rc, _o, err = run_cli("match-attachments", os.path.dirname(enc), p, "-o", self.p("m"), "--trailer", "32")
        self.assertEqual(rc, 0, err)
        det = self.manifest(self.p("m", provenance.MANIFEST))
        self.assertEqual(det["inputs"][0]["type"], "directory")
        with open(self.p("m", "match-report.csv"), newline="", encoding="utf-8") as f:
            row = next(csv.DictReader(f))
        self.assertEqual(row["restored_sha256"], hashlib.sha256(att["data"]).hexdigest())

    def test_match_attachments_non_pst_source(self):
        enc = self.put("enc2/a.bin.locked", b"x" * 64)
        junk = self.put("junk.bin", os.urandom(5000))
        rc, _o, err = run_cli("match-attachments", os.path.dirname(enc), junk, "-o", self.p("m2"))
        self.assertNotEqual(rc, 0)
        msgs = [ln for ln in err.splitlines() if ln.startswith("amanecer: error")]
        self.assertEqual(len(msgs), 1, err)
        self.assertNotIn("Traceback", err)

    def test_carve_and_undelete_recorded(self):
        import gzip
        d = bytearray(4 << 20)
        g = gzip.compress(b"synthetic carve payload\n" * 4000)
        d[65536:65536 + len(g)] = g
        img = self.put("c.img", bytes(d))
        rc, _o, err = run_cli("carve", img, "-o", self.p("co"))
        self.assertEqual(rc, 0, err)
        det = self.manifest(self.p("co", provenance.MANIFEST))
        self.assertEqual(det["command"], "carve")
        names = {o["path"] for o in det["outputs"]}
        self.assertIn("carved.csv", names)
        self.assertIn("output-safety.json", names)
        self.assertTrue(any(n.startswith("carved/") for n in names), names)
        self.assertEqual(provenance.verify_output(self.p("co"))["verified"], True)
        self.assertIn("undelete", provenance.COMMANDS)

    def test_salvage_refuses_non_empty_output(self):
        p = self.put("t.txt", b"hello\n" * 100)
        os.makedirs(self.p("busy"))
        with open(self.p("busy", "old.txt"), "w") as f:
            f.write("x")
        rc, _o, err = run_cli("salvage", p, "-o", self.p("busy"))
        self.assertEqual(rc, 2, err)
        self.assertIn("not empty", err)
        self.assertEqual(os.listdir(self.p("busy")), ["old.txt"])

    def test_salvage_report_hashes(self):
        p = self.put("ev/a.txt", b"synthetic evidence line\n" * 500)
        rc, _o, err = run_cli("salvage", self.p("ev"), "-o", self.p("o"))
        self.assertEqual(rc, 0, err)
        det = self.manifest(self.p("o", provenance.MANIFEST))
        self.assertEqual(det["inputs"][0]["files"][0]["sha256"], sha(p))
        with open(self.p("o", "salvage-report.json")) as f:
            rep = json.load(f)
        self.assertEqual(rep[0]["output_sha256"], sha(rep[0]["output"]))


if __name__ == "__main__":
    unittest.main()
