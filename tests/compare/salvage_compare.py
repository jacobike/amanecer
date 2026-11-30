#!/usr/bin/env python3
"""Open-source repair tools against `amanecer salvage` on partly encrypted files.

  python3 tests/compare/salvage_compare.py WORKDIR      # WORKDIR is deleted and recreated

Files and pattern classes come from tests/salvage_gen.py (research/intermittent-encryption.md,
scaled to test sizes; "encryption" is XOR with a random keystream). Per format, the other tool is
the usual open-source repair for it, run offline in Docker (--network none):
  ZIP/OOXML  zip -FF (Info-ZIP 3.0, prompts answered "y") -> members read back with Python's zipfile (CRC-checked)
  PDF        qpdf (repairs the xref on read)     -> pages whose content stream equals the original
  SQLite     sqlite3 .recover                    -> rows of table `notes` equal to the original
  PNG        pngfix --out (libpng-tools)          -> leading image rows equal to the original
Each pattern is laid over the whole file, and again over its last two thirds only (an intact head,
as test_salvage.py does). Score: units byte-exact vs the original, and "false ok": units the output presents (a member that
reads, a page, a row with its key, a decoded image row) whose content differs from the original.
Writes WORKDIR/salvage_compare.json.
"""
from __future__ import annotations

import io
import json
import os
import random
import re
import shutil
import sqlite3
import struct
import subprocess
import sys
import zipfile
import zlib

HERE = os.path.dirname(os.path.abspath(__file__))
TESTS = os.path.dirname(HERE)
sys.path.insert(0, os.path.dirname(TESTS))
sys.path.insert(0, TESTS)
import salvage_gen as G                     # noqa: E402
from amanecer.salvage import core           # noqa: E402

IMG = "amanecer-compare"


def docker(cmd: str, w: str):
    return subprocess.run(["docker", "run", "--rm", "--network", "none", "-v", f"{w}/in:/i:ro", "-v", f"{w}/out:/o",
                           IMG, "sh", "-c", cmd], capture_output=True, text=True, errors="replace")


# ---- scorers: (exact, false_ok) of an output file against the original units ---------------------
def score_zip(path, members):
    ok = bad = 0
    try:
        z = zipfile.ZipFile(path)
    except Exception:
        return 0, 0
    for n in z.namelist():
        try:
            b = z.read(n)
        except Exception:
            continue                         # CRC or inflate error: the reader would refuse it
        if members.get(n) == b:
            ok += 1
        elif n.startswith("amanecer-unverified-name/"):
            continue                         # labelled: data CRC-checked, name damaged; not claimed
        else:
            bad += 1
    return ok, bad


def pdf_streams(data):
    out = []
    for m in re.finditer(rb"stream\r?\n", data):
        e = data.find(b"endstream", m.end())
        if e < 0:
            continue
        s = data[m.end():e].rstrip(b"\r\n")
        try:
            out.append(zlib.decompressobj().decompress(s))
        except Exception:
            out.append(s)
    return out


def score_pdf(path, objs, w):
    if not os.path.exists(path):
        return 0, 0
    want = set()
    for k, v in objs.items():
        if b"stream\n" in v:
            z = v.split(b"stream\n", 1)[1].rsplit(b"\nendstream", 1)[0]
            want.add(zlib.decompress(z))
    # normalise any output through qpdf --qdf (uncompressed streams), so both tools are read alike
    rel = os.path.relpath(path, os.path.join(w, "out"))
    docker(f"qpdf --qdf --object-streams=disable '/o/{rel}' '/o/{rel}.qdf' >/dev/null 2>&1; "
           f"qpdf --show-npages '/o/{rel}' > '/o/{rel}.np' 2>/dev/null", w)
    q = path + ".qdf"
    got = pdf_streams(open(q, "rb").read()) if os.path.exists(q) else []
    try:
        pages = int(open(path + ".np").read().strip())
    except Exception:
        pages = 0
    ok = len(want & set(got))
    # pages amanecer marks as placeholders (content lost, visible notice, /AmanecerPlaceholder)
    # are labelled, not claimed: they are counted apart, not as false ok
    ph = open(q, "rb").read().count(b"/AmanecerPlaceholder true") if os.path.exists(q) else 0
    score_pdf.placeholders = ph
    return ok, max(0, pages - ok - ph)


def score_sqlite(path, rows):
    """Rows of `notes` equal to the original. Rows a tool could not attribute to a table (sqlite3
    .recover and amanecer both use a lost-and-found table) count when they carry the row's id (as
    rowid or a value) and all of its other values."""
    if not path or not os.path.exists(path):
        return 0, 0
    try:
        con = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
        tables = [t for t, in con.execute("SELECT name FROM sqlite_master WHERE type='table'")]
    except Exception:
        return 0, 0
    ok, bad = set(), set()
    for t in tables:
        try:
            cur = con.execute(f'SELECT rowid, * FROM "{t}"')
        except Exception:
            continue
        for r in cur:
            vals = list(r)
            hit = None
            for v in vals:
                if isinstance(v, int) and v in rows:
                    tr = rows[v]
                    if all(x in vals for x in tr[1:]):
                        hit = v
                        break
            if hit is not None:
                ok.add(hit)
            elif t == "notes" and isinstance(vals[0], int) and vals[0] in rows:
                bad.add(vals[0])
    return len(ok), len(bad - ok)


def score_png(path, raw, rowbytes):
    if not os.path.exists(path):
        return 0, 0
    data = open(path, "rb").read()
    p, idat = 8, b""
    while p + 8 <= len(data):
        n, t = struct.unpack(">I4s", data[p:p + 8])
        if t == b"IDAT":
            idat += data[p + 8:p + 8 + n]
        if t == b"IEND":
            break
        p += 12 + n
    d = zlib.decompressobj()
    try:
        dec = d.decompress(idat)
    except Exception:
        dec = b""
    ok = bad = 0
    for i in range(len(dec) // rowbytes):
        if dec[i * rowbytes:(i + 1) * rowbytes] == raw[i * rowbytes:(i + 1) * rowbytes]:
            ok += 1
        else:
            bad += 1
    return ok, bad


def main(work):
    subprocess.run(["docker", "build", "-q", "-t", IMG, HERE], check=True, capture_output=True)
    work = os.path.abspath(work)
    if os.path.isdir(work):
        shutil.rmtree(work)
    rows = []
    for k, (pat, phase) in enumerate((p, ph) for p in G.PATTERNS for ph in (0, 3)):
        R = random.Random(100 + k)
        zdata, members = G.make_zip(R)
        pdata, objs = G.make_pdf(R)
        sdata, srows = G.make_sqlite(R)
        gdata, graw, growb = G.make_png(R)
        cases = [("zip", "doc.docx", zdata, members), ("pdf", "doc.pdf", pdata, objs),
                 ("sqlite", "notes.db", sdata, srows), ("png", "img.png", gdata, (graw, growb))]
        for fmt, name, data, truth in cases:
            ph = 0
            w = os.path.join(work, f"{pat}-{phase}-{fmt}")
            os.makedirs(os.path.join(w, "in"))
            os.makedirs(os.path.join(w, "out", "am"))
            enc = G.encrypt(data, G.regions(pat, len(data), R, start=len(data) // phase if phase else 0), R)
            src = os.path.join(w, "in", name)
            open(src, "wb").write(enc)
            rep = core.salvage_file(src, os.path.join(w, "out", "am"), log=lambda *a: None)
            am = rep.get("output")
            if fmt == "zip":
                docker(f"cd /o && yes y | timeout 120 zip -FF /i/{name} -b /o --out /o/oss.zip >/o/oss.log 2>&1", w)  # answer its prompts
                o, a = score_zip(os.path.join(w, "out", "oss.zip"), truth), score_zip(am, truth) if am else (0, 0)
                total = len(truth)
            elif fmt == "pdf":
                docker(f"timeout 120 qpdf /i/{name} /o/oss.pdf >/o/oss.log 2>&1", w)
                o = score_pdf(os.path.join(w, "out", "oss.pdf"), truth, w)
                score_pdf.placeholders = 0
                a = score_pdf(am, truth, w) if am else (0, 0)
                ph = score_pdf.placeholders
                total = sum(1 for v in truth.values() if b"stream\n" in v)
            elif fmt == "sqlite":
                docker(f"timeout 120 sqlite3 /i/{name} .recover 2>/o/oss.log | sqlite3 /o/oss.db >>/o/oss.log 2>&1", w)
                o, a = score_sqlite(os.path.join(w, "out", "oss.db"), truth), score_sqlite(am, truth) if am else (0, 0)
                total = len(truth)
            else:
                docker(f"timeout 120 pngfix --quiet --out=/o/oss.png /i/{name} >/o/oss.log 2>&1", w)
                o = score_png(os.path.join(w, "out", "oss.png"), *truth)
                a = score_png(am, *truth) if am else (0, 0)
                total = len(truth[0]) // truth[1]
            row = dict(pattern=pat, intact_head=bool(phase), format=fmt, total=total, oss=o[0], oss_false_ok=o[1],
                       amanecer=a[0], amanecer_false_ok=a[1], amanecer_placeholder_pages=ph)
            rows.append(row)
            print(f"{pat:17s} {'head kept' if phase else 'from 0':9s} {fmt:7s} of {total:5d}: other tool {o[0]:5d} (false ok {o[1]:4d})   "
                  f"amanecer {a[0]:5d} (false ok {a[1]:4d})", flush=True)
            shutil.rmtree(w, ignore_errors=True)
    json.dump(rows, open(os.path.join(work, "salvage_compare.json"), "w"), indent=1)


if __name__ == "__main__":
    main(sys.argv[1])
