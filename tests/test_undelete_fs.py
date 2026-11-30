"""`amanecer undelete` on real ext2/3/4 and exFAT images (tests/fixtures/deleted, built by
tests/fixtures/deleted/build.sh with mke2fs/mkfs.exfat and a kernel mount: two files written,
synced, deleted). No Docker at test time. Run: python -m unittest tests.test_undelete_fs"""
import gzip
import hashlib
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
FIX = os.path.join(HERE, "fixtures", "deleted")
PAYLOAD = b"".join(hashlib.sha256(b"amanecer-fixture-%d" % i).digest() for i in range(1280))
NOTE = b"deleted fixture note\n" * 200
WANT = {"payload.bin": hashlib.sha256(PAYLOAD).hexdigest(), "note.txt": hashlib.sha256(NOTE).hexdigest()}


def undelete(fs):
    tmp = tempfile.mkdtemp(prefix="amanecer-undelete-")
    try:
        img = os.path.join(tmp, fs + ".img")
        with gzip.open(os.path.join(FIX, fs + "-deleted.img.gz"), "rb") as src, open(img, "wb") as dst:
            shutil.copyfileobj(src, dst)
        out = os.path.join(tmp, "out")
        r = subprocess.run([sys.executable, "-m", "amanecer", "undelete", img, "-o", out],
                           capture_output=True, text=True, cwd=os.path.dirname(HERE))
        got = {}
        for dp, _, fns in os.walk(os.path.join(out, "deleted-0")):
            for fn in fns:
                with open(os.path.join(dp, fn), "rb") as f:
                    got[fn] = hashlib.sha256(f.read()).hexdigest()
        return r, got
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


@unittest.skipUnless(os.path.isdir(FIX), "fixtures not present")
class TestUndeleteFilesystems(unittest.TestCase):
    def check(self, fs):
        r, got = undelete(fs)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(got, WANT, r.stdout + r.stderr)

    def test_ext3(self):
        self.check("ext3")

    def test_ext4(self):
        self.check("ext4")

    def test_exfat(self):
        self.check("exfat")

    @unittest.expectedFailure
    def test_ext2(self):
        # Not recoverable as named files: the kernel's ext4 driver (which mounts ext2) zeroes the
        # inodes' size and block pointers on unlink, the directory slack after lost+found is zeroed,
        # and ext2 has no journal holding older copies. Neither name is anywhere on the image.
        self.check("ext2")

    def test_ext2_orphan_indirect(self):
        # The freed single indirect block of payload.bin keeps its pointers; with the 12 free blocks
        # before them as direct blocks the whole content comes back, nameless and assumed.
        r, got = undelete("ext2")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(got, {"indirect-290": WANT["payload.bin"]}, r.stdout + r.stderr)
        self.assertIn("'complete': 1", r.stdout)       # complete (unchecked), never intact

    def test_ext2_kept_block_maps(self):
        # ext2kept: block maps and slack names survive the delete (tests/fixtures/deleted/make_ext2_kept.py)
        self.check("ext2kept")


if __name__ == "__main__":
    unittest.main()
