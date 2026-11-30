#!/usr/bin/env python3
"""Score carving or undelete output against a manifest (IMAGE.json: name, sha256 per original file).

  python3 tests/compare/score_carve.py MANIFEST.json TOOL=DIR [TOOL=DIR ...] [--report=amanecer=CSV]

Per tool: files written, originals recovered byte-exact (sha-256 equal), outputs that match no
original. With --report for amanecer (carved.csv or deleted-*.csv), also "false_success": a file it
labelled intact whose bytes match no original (must be 0)."""
import csv
import hashlib
import json
import os
import sys

SKIP = {"audit.txt", "report.xml", "carved.csv", "deleted.json", "photorec.log", "manifest.json",
        "amanecer-run.json", "amanecer-run.txt", "output-safety.json"}   # reports, not recovered files


def sha(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def score(man, tools, reports=None):
    want = {m["sha256"]: m["name"] for m in man if m.get("size", 1)}
    reports = reports or {}
    rows = {}
    for name, d in tools:
        got, other, n, hashes = set(), 0, 0, {}
        if d.endswith(".sha256"):                     # a hash list (sha256sum output) of deleted output
            for ln in open(d):
                h = ln.split()[0] if ln.strip() else None
                if h:
                    n += 1
                    got.add(h) if h in want else None
                    other += h not in want
            r = dict(files=n, exact=len(got), of=len(want), non_matching=other,
                     missed=sorted(v for k, v in want.items() if k not in got))
            rows[name] = r
            continue
        for root, _ds, fs in os.walk(d):
            for f in fs:
                if f in SKIP or f.startswith("deleted-") and f.endswith(".csv") or f.endswith(".log"):
                    continue
                p = os.path.join(root, f)
                n += 1
                h = sha(p)
                hashes[os.path.abspath(p)] = h
                if h in want:
                    got.add(h)
                else:
                    other += 1
        r = dict(files=n, exact=len(got), of=len(want), non_matching=other)
        if name in reports:
            fs = intact = 0
            for rp in reports[name]:
                for row in csv.DictReader(open(rp, encoding="utf-8")):
                    f = row.get("file")
                    if row.get("status", "").startswith("intact") and f:
                        intact += 1
                        p = f if os.path.isabs(f) else os.path.join(os.path.dirname(rp), f)
                        if hashes.get(os.path.abspath(p)) not in want:
                            fs += 1
            r["labelled_intact"], r["false_success"] = intact, fs
        r["missed"] = sorted(v for k, v in want.items() if k not in got)
        rows[name] = r
    return rows


def main(argv):
    man = json.load(open(argv[0]))
    reports, tools = {}, []
    for a in argv[1:]:
        if a.startswith("--report="):
            k, v = a[len("--report="):].split("=", 1)
            reports.setdefault(k, []).append(v)
        else:
            tools.append(a.split("=", 1))
    print(json.dumps(score(man, tools, reports), indent=1))


if __name__ == "__main__":
    main(sys.argv[1:])
