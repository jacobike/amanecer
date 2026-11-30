#!/usr/bin/env python3
"""Throughput of the scan kernels, pure Python against amanecer._native.

  python3 tests/bench/bench.py [--pst FILE] [--mb 64]

Each kernel runs once with AMANECER_NATIVE forced off and once on (when the extension is
installed); MB/s is input bytes over wall time. Inputs are synthetic (random bytes, text with
encrypted stripes, the PST from tests/bench/bigpst.py)."""
import argparse
import mmap
import os
import random
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
from amanecer.core import native  # noqa: E402


def timed(fn, nbytes):
    t = time.perf_counter()
    out = fn()
    dt = time.perf_counter() - t
    return out, nbytes / dt / 1e6


def kernels(mb, pst, image=None):
    from amanecer.core import crc, entropy
    from amanecer.core.imageformats import compress
    from amanecer.mail.pst import rebuild
    from amanecer.salvage import regions
    R = random.Random(1)
    rnd = R.randbytes(mb << 20)
    small = rnd[:4 << 20]
    words = b"the quick brown fox jumps over a lazy dog and then some more text\n"
    text = bytearray((words * ((mb << 20) // len(words) + 1))[:mb << 20])
    for s in range(0, len(text), 1 << 16):                 # 4 KiB ciphertext stripe every 64 KiB
        text[s:s + 4096] = R.randbytes(4096)
    text = bytes(text)
    out = {
        "crc32c": (lambda: crc.crc32c(small), len(small)),
        "entropy.flagged": (lambda: entropy.flagged(lambda o, n: text[o:o + n], 0, len(text)), len(text)),
        "salvage.text_damage": (lambda: regions.text_damage(text), len(text)),
        "salvage.random_runs/64": (lambda: regions.random_runs(small, 64), len(small)),
    }
    # compressible payload for the block decompressors (built by the native side if present,
    # since the pure-Python side has no compressor)
    if native.HAVE_NATIVE:
        payload = (words * 20000)[:1 << 20] + small[:256 << 10]
        snap = native._mod.snappy_compress(payload)
        lz4 = native._mod.lz4_compress(payload)
        out["snappy_decompress"] = (lambda: compress.snappy_decompress(snap), len(payload))
        out["lz4_block_decompress"] = (lambda: compress.lz4_block_decompress(lz4, len(payload)), len(payload))
    if pst:
        f = open(pst, "rb")
        mm = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
        for name, L in (("512", rebuild.UNICODE), ("4k", rebuild.UNICODE_4K)):
            out[f"pst.scan[{name}]"] = (lambda L=L: rebuild.scan(mm, len(mm), log=lambda *a: None, layout=L).score,
                                       len(mm))
    if image:
        from amanecer.containers import repair
        from amanecer.core.image import RawImage
        img = RawImage(image)
        n = img.size
        sigs = [(b"vhdxfile", 1), (b"FILE0", 1024), (b"\x55\xaa", 512), (b"conectix", 512), (b"KDMV", 512),
                (b"QFI\xfb", 512), (b"<<< Oracle", 1)]
        out["image.find_all x7 sigs"] = (lambda: [len(list(img.find_all(s, a))) for s, a in sigs], 7 * n)
        out["image.entropy.flagged"] = (lambda: entropy.flagged(img.read, 0, n), n)
        lim = min(n, 64 << 20)
        out["repair._find_bat (64 MiB)"] = (lambda: repair._find_bat(img, n), lim)
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--pst")
    ap.add_argument("--mb", type=int, default=64)
    ap.add_argument("--image", help="a raw host image (e.g. a tests/run_cases.py host.raw)")
    ap.add_argument("--only", help="comma-separated kernel name prefixes")
    a = ap.parse_args()
    ks = kernels(a.mb, a.pst, a.image)
    if a.only:
        ks = {k: v for k, v in ks.items() if any(k.startswith(p) for p in a.only.split(","))}
    print(f"{'kernel':28} {'python MB/s':>12} {'native MB/s':>12} {'speedup':>8}  same")
    for name, (fn, n) in ks.items():
        native.force(False)
        r0, py = timed(fn, n)
        nat, same = None, ""
        if native.HAVE_NATIVE:
            native.force(True)
            r1, nat = timed(fn, n)
            same = "yes" if r0 == r1 else "NO"
        print(f"{name:28} {py:12.1f} {nat or 0:12.1f} {(nat or 0) / py:8.1f}  {same}")
    native.force(None)


if __name__ == "__main__":
    main()
