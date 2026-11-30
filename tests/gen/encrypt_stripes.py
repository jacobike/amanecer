#!/usr/bin/env python3
"""Partial ("intermittent") encryption of a file in place, for repair tests. Synthetic only: the
"ciphertext" is seeded pseudo-random bytes, which is what any strong cipher's output looks like.

  python3 encrypt_stripes.py FILE PATTERN [--seed N]      # prints the encrypted ranges as JSON

The pattern classes follow the layouts catalogued in research/intermittent-encryption.md, described
generically (sizes in bytes; K/M/G suffixes allowed):

  head:N                 the first N bytes
  head-percent:P:C       the first P% of the file, in C-byte chunks
  dot:N:Y                N bytes at the start of every Y-byte step (fixed stripes of any size)
  hybrid:H:N:Y           head H, then dot:N:Y over the rest
  smart:H:P              head H, then the rest in 10 blocks with the first P% of each encrypted
  blocks:H:B:P           head H, then the rest in B equal blocks with the first P% of each encrypted
  spread:K:C             K chunks of C bytes at floor(size / K) * i (evenly spaced, fixed count)
  grid:G:C               the file in G equal pieces, a C-byte chunk at the start of each
  growing:C              C-byte chunks separated by gaps of C, 2C, 3C, ...
  tiered:C:S             C bytes, skip S, repeat (size-tiered skips use different S per file)
  random:C:F             C-byte chunks at random offsets until a fraction F of the file is covered
  head-half              the first 50%
  +footer:N              (suffix to any pattern) N bytes appended, as many lockers store their key there

Patterns that prepend a header (and so shift the original content) are not generated: the file is
then no longer in place.
"""
from __future__ import annotations

import json
import random
import sys


def size(x: str) -> int:
    x = x.strip().upper()
    m = {"K": 1 << 10, "M": 1 << 20, "G": 1 << 30}
    return int(float(x[:-1]) * m[x[-1]]) if x[-1] in m else int(x)


def ranges(pattern: str, n: int, seed: int = 0):
    """[(offset, length)] to encrypt in a file of n bytes."""
    R = random.Random(seed)
    kind, *a = pattern.split(":")
    out = []
    if kind == "head":
        out = [(0, min(n, size(a[0])))]
    elif kind == "head-half":
        out = [(0, n // 2)]
    elif kind == "head-percent":
        end, c = n * float(a[0]) / 100, size(a[1])
        out = [(o, min(c, int(end) - o)) for o in range(0, int(end), c)]
    elif kind in ("dot", "hybrid", "tiered"):
        h = size(a[0]) if kind == "hybrid" else 0
        N, Y = (size(a[1]), size(a[2])) if kind == "hybrid" else (size(a[0]), size(a[1]))
        if kind == "tiered":
            Y = N + Y                                  # C bytes, then skip S
        out = [(0, h)] if h else []
        out += [(o, min(N, n - o)) for o in range(h, n, Y)]
    elif kind in ("smart", "blocks"):
        h = size(a[0])
        B, P = (10, float(a[1])) if kind == "smart" else (int(a[1]), float(a[2]))
        out = [(0, min(h, n))]
        rest = n - h
        for i in range(B):
            s = h + rest * i // B
            out.append((s, int(rest // B * P / 100)))
    elif kind == "spread":
        K, c = int(a[0]), size(a[1])
        out = [(n // K * i, c) for i in range(K)]
    elif kind == "grid":
        G, c = int(a[0]), size(a[1])
        out = [(n * i // G, c) for i in range(G)]
    elif kind == "growing":
        c, o, gap = size(a[0]), 0, size(a[0])
        while o < n:
            out.append((o, c))
            o += c + gap
            gap += c
    elif kind == "random":
        c, f = size(a[0]), float(a[1])
        while sum(x[1] for x in out) < f * n:
            out.append((R.randrange(0, max(1, n - c)), c))
    else:
        raise ValueError(f"unknown pattern {pattern!r}")
    return sorted((o, max(0, min(ln, n - o))) for o, ln in out if o < n and ln > 0)


def apply(path: str, pattern: str, seed: int = 0):
    """Encrypt `path` in place with `pattern`; returns the ranges."""
    footer = 0
    if "+footer:" in pattern:
        pattern, f = pattern.split("+footer:")
        footer = size(f)
    R = random.Random(seed ^ 0x5EED)
    with open(path, "r+b") as f:
        f.seek(0, 2)
        n = f.tell()
        rs = ranges(pattern, n, seed)
        for o, ln in rs:
            f.seek(o)
            pos = 0
            while pos < ln:
                k = min(8 << 20, ln - pos)
                f.write(R.randbytes(k))
                pos += k
        if footer:
            f.seek(0, 2)
            f.write(R.randbytes(footer))
    return rs


if __name__ == "__main__":
    seed = int(sys.argv[sys.argv.index("--seed") + 1]) if "--seed" in sys.argv else 0
    print(json.dumps(apply(sys.argv[1], sys.argv[2], seed)))
