#!/usr/bin/env python3
"""A large synthetic PST/OST body for benchmarking `pst rebuild`'s scan: valid data blocks with
random payloads (every trailer verifies), interleaved with random garbage, no header.

  python3 tests/bench/bigpst.py OUT --mb 1024 --layout 4k
"""
import argparse
import os
import random
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
from amanecer.mail.pst.layout import LAYOUTS  # noqa: E402


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("out")
    ap.add_argument("--mb", type=int, default=1024)
    ap.add_argument("--layout", default="4k", choices=sorted(LAYOUTS))
    ap.add_argument("--seed", type=int, default=1)
    a = ap.parse_args()
    L, R = LAYOUTS[a.layout], random.Random(a.seed)
    total, bid, pos = a.mb << 20, 0x1000, 0
    with open(a.out, "wb") as f:
        while pos < total:
            if R.random() < 0.1:                        # garbage, kept aligned
                n = R.randrange(1, 16) * L.align
                f.write(R.randbytes(n))
                pos += n
                continue
            cb = R.randrange(1, min(L.max_cb, 8192))
            blk = L.pack_block(R.randbytes(cb), pos, bid)
            f.write(blk)
            pos += len(blk)
            bid += 4
    print(f"{a.out}: {pos >> 20} MiB, {(bid - 0x1000) // 4} blocks")


if __name__ == "__main__":
    main()
