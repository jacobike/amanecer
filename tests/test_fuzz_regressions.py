"""Inputs the fuzzers found (tests/fuzz/regressions) are handled: no exception outside the
parser's declared errors, no hang, no runaway allocation. See tests/fuzz/README.md."""
import glob
import gzip
import os
import pickle
import signal
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "fuzz"))
import fuzz_parsers  # noqa: E402


class FuzzRegressions(unittest.TestCase):
    def test_replay(self):
        files = sorted(glob.glob(os.path.join(HERE, "fuzz", "regressions", "*.pkl.gz")))
        self.assertTrue(files)
        T = fuzz_parsers.targets()
        old = signal.signal(signal.SIGALRM, fuzz_parsers._alarm)
        try:
            for p in files:
                with gzip.open(p, "rb") as f:
                    name, inp = pickle.load(f)
                _seed, run, _mut, allowed = T[name]
                with self.subTest(os.path.basename(p)):
                    self.assertIsNone(fuzz_parsers.run_one(run, inp, allowed, 30))
        finally:
            signal.signal(signal.SIGALRM, old)


if __name__ == "__main__":
    unittest.main()
