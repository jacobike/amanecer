"""`pst rebuild` with every node and block B-tree page destroyed: nodes are inferred from the data
blocks themselves (amanecer/mail/pst/infer.py). Synthetic mailboxes from tests/gen/pstgen.py."""
import hashlib
import os
import shutil
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, os.path.join(HERE, "gen"))
import pstgen                                             # noqa: E402
from amanecer.mail.pst import reader, rebuild             # noqa: E402
from amanecer.mail.pst.layout import LAYOUTS              # noqa: E402


def zero_btree_pages(data: bytes, layout: str) -> bytes:
    L = LAYOUTS[layout]
    b = bytearray(data)
    for ib in range(0, len(b) - L.page + 1, L.page):
        t = ib + L.trailer
        if b[t] in (0x80, 0x81) and b[t + 1] == b[t]:
            b[ib:ib + L.page] = bytes(L.page)
    return bytes(b)


class TestInferNodes(unittest.TestCase):
    def _run(self, layout, comp, damage):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        src = os.path.join(d, "a.pst")
        info = pstgen.sample(src, layout, 1, comp, messages=12, seed=5)
        with open(src, "rb") as f:
            data = damage(f.read(), layout)
        rb = os.path.join(d, "rb.pst")
        with open(rb, "wb") as f:
            f.write(data)
        rep = rebuild.rebuild(rb, crypt=1, log=lambda *a: None)
        out = os.path.join(d, "out")
        st = reader.export(rb, out, log=lambda *a: None)
        want = {a["sha256"]: (m["subject"], a["name"]) for m in info["messages"] for a in m["attachments"]}
        got, wrong_place = set(), 0
        for root, _dirs, fs in os.walk(out):
            for f in fs:
                if not f.startswith("att"):
                    continue
                with open(os.path.join(root, f), "rb") as fh:
                    h = hashlib.sha256(fh.read()).hexdigest()
                if h in want:
                    got.add(h)
                    if not os.path.basename(root).endswith(want[h][0]):
                        wrong_place += 1
                else:
                    self.fail(f"attachment {f} does not match any original")
        return info, rep, st, out, got, want, wrong_place

    def test_all_btree_pages_zeroed(self):
        for layout, comp in (("512", False), ("4k", False), ("4k", "single")):
            with self.subTest(layout=layout, comp=comp):
                info, rep, st, out, got, want, wrong = self._run(layout, comp, zero_btree_pages)
                inf = rep["inferred_nodes"]
                self.assertTrue(inf["inferred"])
                self.assertEqual(inf["messages"], len(info["messages"]))
                self.assertEqual(st["messages"], len(info["messages"]))
                self.assertEqual(st["inferred_messages"], st["messages"])         # every one labelled
                self.assertEqual(got, set(want))
                self.assertEqual(wrong, 0)                                          # attachments in their own message
                self.assertEqual(inf["messages_with_real_nid"], len(info["messages"]))
                self.assertEqual(sorted(os.listdir(out)), ["Inbox", "Sent Items"])
                for root, _d, fs in os.walk(out):
                    if "headers.txt" in fs and not root.endswith(".msg"):     # embedded: inside one
                        self.assertIn("RECOVERY-NOTE.txt", fs)

    def test_tail_with_trees_zeroed(self):
        """The last 64 KiB zeroed (trees and the last data blocks): what survives is exported, and
        nothing is attributed to the wrong message."""
        tail = lambda b, _l: b[:-65536] + bytes(65536)
        info, rep, st, out, got, want, wrong = self._run("4k", False, tail)
        self.assertGreater(len(got), 0)
        self.assertEqual(wrong, 0)
        self.assertEqual(st["inferred_messages"], st["messages"])

    def test_intact_file_not_inferred(self):
        info, rep, st, out, got, want, wrong = self._run("512", False, lambda b, _l: b)
        self.assertNotIn("inferred_nodes", rep)
        self.assertNotIn("inferred_messages", st)
        self.assertEqual(got, set(want))


if __name__ == "__main__":
    unittest.main()
