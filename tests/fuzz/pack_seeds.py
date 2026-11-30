#!/usr/bin/env python3
"""Pack every raw image in SRC into a sparse seed DST/<name>.seed (see sparse.py)."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import sparse  # noqa: E402

src, dst = sys.argv[1], sys.argv[2]
os.makedirs(dst, exist_ok=True)
for name in sorted(os.listdir(src)):
    with open(os.path.join(src, name), "rb") as f:
        blob = sparse.pack(f.read())
    with open(os.path.join(dst, name + ".seed"), "wb") as f:
        f.write(blob)
    print(f"{name}: {len(blob)} bytes")
