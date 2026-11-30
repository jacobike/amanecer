"""Build a synthetic raw image for carving benchmarks: every sample of carve_samples at a cluster
boundary, separated by zero or random filler; some files split in two with a gap of other data
(bifragment). Writes IMAGE and IMAGE.json (name, sha256, size, fragments [(offset, length)]).

  python3 tests/gen/carve_image.py OUT.raw [--copies N] [--seed S] [--frag-every K]
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import random
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from carve_samples import samples  # noqa: E402

CL = 4096


def build(path, copies=1, seed=1, frag_every=4, frag_types=("chart.png", "photo.jpg", "report.docx", "bundle.zip",
                                                             "text.odt", "notes.txt.gz")):
    R = random.Random(seed)
    files = []
    for c in range(copies):
        for k, v in samples(seed + c).items():
            files.append((f"{c:02d}-{k}", v))
    R.shuffle(files)
    man, pos = [], CL
    with open(path, "xb") as f:
        def pad_to_cluster():
            nonlocal pos
            n = (-pos) % CL
            f.write(bytes(n))
            pos += n

        def filler(clusters):
            nonlocal pos
            kind = R.random()
            for _ in range(clusters):
                f.write(bytes(CL) if kind < 0.5 else R.randbytes(CL))
            pos += clusters * CL
        f.write(bytes(CL))
        for i, (name, data) in enumerate(files):
            filler(R.randint(0, 3))
            base = name.split("-", 1)[1]
            frag = base in frag_types and len(data) > 3 * CL and (i % frag_every == 0 or base.endswith(frag_types[:3]))
            if frag:
                split = R.randint(1, len(data) // CL - 1) * CL
                gap = R.randint(1, 12)
                a = pos
                f.write(data[:split])
                pos += split
                filler(gap)
                b = pos
                f.write(data[split:])
                pos += len(data) - split
                parts = [(a, split), (b, len(data) - split)]
            else:
                parts = [(pos, len(data))]
                f.write(data)
                pos += len(data)
            pad_to_cluster()
            man.append(dict(name=name, size=len(data), sha256=hashlib.sha256(data).hexdigest(), fragments=parts))
        filler(4)
    with open(path + ".json", "x") as f:
        json.dump(man, f, indent=1)
    return man


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("out")
    ap.add_argument("--copies", type=int, default=1)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--frag-every", type=int, default=3)
    a = ap.parse_args()
    m = build(a.out, a.copies, a.seed, a.frag_every)
    print(f"{len(m)} files, {sum(len(x['fragments']) > 1 for x in m)} fragmented, {os.path.getsize(a.out)} bytes")
