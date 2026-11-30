"""`amanecer pst rebuild` and `amanecer pst export`"""
from __future__ import annotations

import json
import os
import shutil
import sys


def cmd_rebuild(a):
    from ...core.safepath import refuse_output_file
    from . import rebuild
    size = os.path.getsize(a.input)
    refuse_output_file(a.output, [a.input])
    if not 0 <= a.strip_tail < size:
        raise ValueError(f"--strip-tail must be at least 0 and less than the input size ({size} bytes)")
    with open(a.input, "rb") as src, open(a.output, "xb") as dst:
        left = size - a.strip_tail
        while left:
            b = src.read(min(left, 8 << 20))
            if not b:
                break
            dst.write(b)
            left -= len(b)
    print(json.dumps(rebuild.rebuild(a.output, crypt=a.crypt, layout=a.layout), indent=2))


def cmd_export(a):
    from . import reader
    from ...core.errors import NothingFound
    st = reader.export(a.input, a.output)
    _write_index(a.output)
    print(json.dumps(st, indent=2))
    if not st["messages"]:
        raise NothingFound("no readable message in the PST/OST")


INDEX = "export-index.csv"


def _write_index(out):
    """export-index.csv: every exported file (message folder, file, size, SHA-256)."""
    import csv
    from ...core.provenance import hash_file, walk_outputs
    rows = []
    for p in walk_outputs(out):
        rel = os.path.relpath(p, out).replace(os.sep, "/")
        h = hash_file(p)
        rows.append([rel.rsplit("/", 1)[0] if "/" in rel else "", rel, h["bytes_hashed"], h["sha256"]])
    with open(os.path.join(out, INDEX), "x", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["message_folder", "file", "size", "sha256"])
        w.writerows(rows)


def register(sp):
    p = sp.add_parser("pst", help="Outlook PST/OST: rebuild a destroyed header/index, export messages")
    q = p.add_subparsers(dest="pst_cmd", required=True)
    r = q.add_parser("rebuild", help="rebuild header and B-trees from surviving blocks (numpy optional, faster)")
    r.add_argument("input")
    r.add_argument("output")
    r.add_argument("--crypt", type=int, default=1, choices=(0, 1, 2),
                   help="data encoding: 0 none, 1 permute (Outlook default), 2 cyclic")
    r.add_argument("--layout", default="auto", choices=("auto", "512", "4k"),
                   help="page layout: 512-byte pages (PST, older OST), 4 KiB pages (Outlook 2013+ OST), "
                        "or auto: scan for both and keep the one with more verified structures")
    r.add_argument("--strip-tail", type=int, default=0,
                   help="bytes to cut from the end first (e.g. a trailer appended by other software)")
    r.set_defaults(fn=cmd_rebuild)
    e = q.add_parser("export", help="export every readable message from the node table")
    e.add_argument("input")
    e.add_argument("output")
    e.set_defaults(fn=cmd_export)
