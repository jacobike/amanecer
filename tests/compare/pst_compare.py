#!/usr/bin/env python3
"""readpst (libpst) and pffexport (libpff) against `amanecer pst export` / `pst rebuild` on damaged PSTs.

  python3 tests/compare/pst_compare.py WORKDIR      # WORKDIR is deleted and recreated

Mailboxes come from tests/gen/pstgen.py (synthetic, 24 messages, attachments of known SHA-256).
Damage kinds, each on its own copy:
  head    first 16 KiB (the header) overwritten with random bytes;
  heavy   first 160 KiB (header, allocation maps, first data blocks incl. the message store) and a
          4 KiB range mid-file overwritten;
  trees   the last 64 KiB zeroed (pstgen writes the node and block B-trees at the end);
  btpages every node and block B-tree page zeroed, wherever it is (data blocks intact);
  middle  a 64 KiB range in the middle zeroed (data blocks only; header and trees intact).
Each tool runs offline (--network none, input read-only). Score: attachments byte-exact vs the
manifest; "false ok" = files written under an attachment's true name with wrong content.
Writes WORKDIR/pst_compare.json.
"""
from __future__ import annotations

import hashlib
import json
import os
import random
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "tests", "gen"))
import pstgen                                     # noqa: E402
from amanecer.mail.pst import reader, rebuild     # noqa: E402

IMG = "amanecer-compare"
VARIANTS = [("512", 1, False), ("4k", 1, False), ("4k", 1, "single")]
DAMAGE = ["none", "head", "heavy", "trees", "btpages", "middle"]


def damage(clean: bytes, kind: str, R: random.Random, layout: str = "512") -> bytes:
    if kind == "btpages":
        from amanecer.mail.pst.layout import LAYOUTS
        L = LAYOUTS[layout]
        b = bytearray(clean)
        for ib in range(0, len(b) - L.page + 1, L.page):
            t = ib + L.trailer
            if b[t] in (0x80, 0x81) and b[t + 1] == b[t]:
                b[ib:ib + L.page] = bytes(L.page)
        return bytes(b)
    b = bytearray(clean)
    if kind in ("head", "heavy"):
        n = (16 if kind == "head" else 160) << 10
        b[:n] = R.randbytes(n)
        if kind == "heavy":
            mid = len(b) // 2 // 4096 * 4096
            b[mid:mid + 4096] = R.randbytes(4096)
    elif kind == "trees":
        b[-65536:] = bytes(65536)
    elif kind == "middle":
        mid = len(b) // 2 // 4096 * 4096
        b[mid:mid + 65536] = bytes(65536)
    return bytes(b)


def score(top: str, want: dict) -> dict:
    """want: name -> set of sha256. Correct = distinct (name, sha) pairs found by content."""
    shas = {s: n for n, ss in want.items() for s in ss}
    got, bad = set(), set()
    for d, _, fs in os.walk(top):
        for f in fs:
            p = os.path.join(d, f)
            with open(p, "rb") as fh:
                h = hashlib.sha256(fh.read()).hexdigest()
            if h in shas:
                got.add(h)
            else:
                for n in want:
                    if f.endswith(n):
                        bad.add(n)
    good_names = {shas[h] for h in got}
    return dict(exact=len(got), false_ok=len(bad - good_names))


def docker(cmd: str, w: str):
    return subprocess.run(["docker", "run", "--rm", "--network", "none", "-v", f"{w}:/d:ro", "-v", f"{w}/out:/o",
                           IMG, "sh", "-c", cmd], capture_output=True, text=True, errors="replace")


def main(work: str) -> int:
    subprocess.run(["docker", "build", "-q", "-t", IMG, HERE], check=True, capture_output=True)
    work = os.path.abspath(work)
    if os.path.isdir(work):
        shutil.rmtree(work)
    rows = []
    for layout, crypt, comp in VARIANTS:
        tag = f"{layout}-c{crypt}" + (f"-z{comp}" if comp else "")
        w = os.path.join(work, tag)
        os.makedirs(os.path.join(w, "out"))
        info = pstgen.sample(os.path.join(w, "pristine.pst"), layout, crypt, comp, messages=24, seed=7)
        want: dict = {}
        for m in info["messages"]:
            for a in m["attachments"]:
                want.setdefault(a["name"], set()).add(a["sha256"])
        total = sum(len(v) for v in want.values())
        clean = open(os.path.join(w, "pristine.pst"), "rb").read()
        R = random.Random(3)
        for dmg in DAMAGE:
            name = f"d-{dmg}.pst"
            with open(os.path.join(w, name), "wb") as f:
                f.write(damage(clean, dmg, R, layout))
            row = dict(variant=tag, damage=dmg, attachments=total)
            # readpst: separate files per item, attachments saved, deleted items included
            docker(f"mkdir -p /o/readpst-{dmg} && readpst -q -S -D -b -o /o/readpst-{dmg} /d/{name} "
                   f">/o/readpst-{dmg}.log 2>&1", w)
            row["readpst"] = score(os.path.join(w, "out", f"readpst-{dmg}"), want)
            # pffexport: allocated items (-m items), and separately with recovery of deleted/orphan
            # items (-m all; libpff 20180714 aborts that mode on files without allocation maps)
            docker(f"pffexport -q -m items -t /o/pff-{dmg} /d/{name} >/o/pff-{dmg}.log 2>&1; "
                   f"pffexport -q -m all -t /o/pffall-{dmg} /d/{name} >/o/pffall-{dmg}.log 2>&1", w)
            a, b = score_prefix(w, f"pff-{dmg}", want), score_prefix(w, f"pffall-{dmg}", want)
            row["pffexport"] = a if a["exact"] >= b["exact"] else b
            # amanecer: export as is, and rebuild then export
            ad = os.path.join(w, f"am-{dmg}")
            try:
                reader.export(os.path.join(w, name), ad + "-direct", log=lambda *a: None)
            except Exception as e:                     # noqa: BLE001
                row["amanecer_direct_error"] = str(e)[:120]
            row["amanecer_export"] = score(ad + "-direct", want) if os.path.isdir(ad + "-direct") else dict(exact=0, false_ok=0)
            rb = os.path.join(w, f"rb-{dmg}.pst")
            try:
                shutil.copyfile(os.path.join(w, name), rb)          # `amanecer pst rebuild` works on a copy
                rebuild.rebuild(rb, crypt=crypt, log=lambda *a: None)
                reader.export(rb, ad + "-rebuilt", log=lambda *a: None)
                row["amanecer_rebuild"] = score(ad + "-rebuilt", want)
            except Exception as e:                     # noqa: BLE001
                row["amanecer_rebuild"] = dict(exact=0, false_ok=0, error=str(e)[:120])
            rows.append(row)
            print(f"{tag:14s} {dmg:7s} of {total:2d}: readpst {row['readpst']}  pffexport {row['pffexport']}  "
                  f"amanecer export {row['amanecer_export']}  rebuild+export {row['amanecer_rebuild']}", flush=True)
    json.dump(rows, open(os.path.join(work, "pst_compare.json"), "w"), indent=1)
    return 0


def score_prefix(w: str, prefix: str, want: dict) -> dict:
    """pffexport writes PREFIX.export (items) and PREFIX.recovered (recovered items)."""
    tot = dict(exact=0, false_ok=0)
    seen = set()
    shas = {s for ss in want.values() for s in ss}
    for suffix in (".export", ".recovered", ".orphans"):
        top = os.path.join(w, "out", prefix + suffix)
        if not os.path.isdir(top):
            continue
        for d, _, fs in os.walk(top):
            for f in fs:
                h = hashlib.sha256(open(os.path.join(d, f), "rb").read()).hexdigest()
                if h in shas:
                    seen.add(h)
        tot["false_ok"] += score(top, want)["false_ok"]
    tot["exact"] = len(seen)
    return tot


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
