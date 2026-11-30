#!/usr/bin/env python3
"""Deleted-file recovery: amanecer `undelete` against The Sleuth Kit (fls -rd + icat), ntfsundelete,
extundelete and ext4magic, on synthetic file systems whose deletions the Linux kernel (ntfs-3g for
NTFS) made. Byte-exact scoring by SHA-256 against the deleted originals.

  python3 tests/compare/undelete_compare.py WORKDIR [--fs ntfs,ext4,xfs,fat32,exfat] [--keep]

Needs Docker images amanecer-test (tests/gen/Dockerfile) and amanecer-carvecmp
(tests/compare/Dockerfile.carve). Images are deleted after scoring unless --keep.
"""
import argparse
import csv
import glob
import hashlib
import json
import os
import random
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path[:0] = [ROOT, os.path.join(ROOT, "tests", "gen"), os.path.join(ROOT, "tests")]
import carve_samples as cs  # noqa: E402
import salvage_gen as g  # noqa: E402
from score_carve import score  # noqa: E402

COMPARE = r'''
set -u
fs=$1; img=/w/$1.raw; out=/w/cmp-$1
rm -rf "${out:?}"; mkdir -p "${out:?}/tsk" "${out:?}/ntfsundelete" "${out:?}/extundelete" "${out:?}/ext4magic"
t=""; [ "$fs" = fat32 ] && t="-f fat32"
fls $t -r -d -p "$img" 2>/dev/null | grep -E '^(r/r|-/r)' > "$out/fls.txt"
n=0
while IFS= read -r line; do
  ino=$(echo "$line" | sed -E 's/^[^0-9]*([0-9]+)[^:]*:.*/\1/'); n=$((n+1))
  icat $t "$img" "$ino" > "$out/tsk/$n" 2>/dev/null || rm -f "$out/tsk/$n"
done < "$out/fls.txt"
if [ "$fs" = ntfs ]; then ntfsundelete "$img" -u -m '*' -d "$out/ntfsundelete" -f >/dev/null 2>&1; fi
if [ "$fs" = ext4 ]; then
  (cd "$out/extundelete" && extundelete "$img" --restore-all >/dev/null 2>&1)
  ext4magic "$img" -r -d "$out/ext4magic/r" >/dev/null 2>&1
  ext4magic "$img" -m -d "$out/ext4magic/m" >/dev/null 2>&1
fi
echo ok
'''


def make_sources(w, seed=5):
    R = random.Random(seed)
    s = cs.samples(seed)
    src = os.path.join(w, "src")
    for d in ("del", "keep", "frag", "sub"):
        os.makedirs(os.path.join(src, d), exist_ok=True)
    big_png = cs.png(R, 420, 300, "Large synthetic chart")
    files = {
        "frag/large.png": big_png, "frag/long.jpg": cs.jpeg_exif(R, scan=150000),
        "frag/archive.docx": cs.docx(R),
        "del/photo.jpg": s["photo.jpg"], "del/chart.png": s["chart.png"], "del/report.docx": s["report.docx"],
        "del/summary.pdf": s["summary.pdf"], "del/data.sqlite": s["data.sqlite"],
        "del/notes.txt": g.text(R, 30000), "del/tiny.txt": b"a short synthetic note\n",
        "del/random.bin": R.randbytes(300000), "del/sheet.xlsx": s["sheet.xlsx"],
        "sub/inner.txt": g.text(R, 9000),
        "keep/live.txt": g.text(R, 20000), "keep/live.png": cs.png(R, 100, 80),
    }
    man = []
    for k, v in files.items():
        with open(os.path.join(src, k), "wb") as f:
            f.write(v)
        if not k.startswith("keep/"):
            man.append(dict(name="docs/" + k.split("/", 1)[1] if not k.startswith("sub/") else "docs/sub/" + k.split("/")[1],
                            size=len(v), sha256=hashlib.sha256(v).hexdigest()))
    return man


def run(cmd, **kw):
    return subprocess.run(cmd, capture_output=True, text=True, **kw)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("work")
    ap.add_argument("--fs", default="ntfs,ext4,xfs,fat32,exfat")
    ap.add_argument("--keep", action="store_true")
    a = ap.parse_args()
    w = os.path.abspath(a.work)
    os.makedirs(w, exist_ok=True)
    man = make_sources(w)
    json.dump(man, open(os.path.join(w, "manifest.json"), "w"), indent=1)
    results = {}
    for fs in a.fs.split(","):
        r = run(["docker", "run", "--rm", "--privileged", "-v", f"{w}:/w", "-v", f"{ROOT}/tests/gen:/g:ro",
                 "amanecer-test", "sh", "/g/undelete_case.sh", fs, "/w"])
        if r.returncode:
            print(fs, "generation failed:", r.stderr[-500:])
            continue
        img = os.path.join(w, f"{fs}.raw")
        out = os.path.join(w, f"am-{fs}")
        shutil.rmtree(out, ignore_errors=True)
        r = run([sys.executable, "-m", "amanecer", "undelete", img, "-o", out], cwd=ROOT)
        print(r.stdout.strip())
        if r.returncode:
            print(r.stderr[-800:])
        with open(os.path.join(w, "cmp.sh"), "w") as f:
            f.write(COMPARE)
        run(["docker", "run", "--rm", "--network", "none", "-v", f"{w}:/w", "amanecer-carvecmp", "sh", "/w/cmp.sh", fs])
        cmp = os.path.join(w, f"cmp-{fs}")
        tools = [("amanecer", out), ("tsk", os.path.join(cmp, "tsk"))]
        if fs == "ntfs":
            tools.append(("ntfsundelete", os.path.join(cmp, "ntfsundelete")))
        if fs == "ext4":
            tools += [("extundelete", os.path.join(cmp, "extundelete")), ("ext4magic", os.path.join(cmp, "ext4magic"))]
        reps = {"amanecer": glob.glob(os.path.join(out, "deleted-*.csv"))}
        sc = score(man, tools)
        # names: does amanecer give the original path of what it recovers byte-exact?
        names = intact = false = 0
        want = {m["sha256"]: m["name"] for m in man}
        allfiles = {}                       # bytes of every deleted file the case made, for false-success
        for rp in reps["amanecer"]:
            base = os.path.join(out, "deleted-" + os.path.basename(rp)[8:-4])
            for row in csv.DictReader(open(rp, encoding="utf-8")):
                p = os.path.join(base, row["path"].lstrip("/"))
                if os.path.isfile(p):
                    h = hashlib.sha256(open(p, "rb").read()).hexdigest()
                    if h in want and row["path"].lstrip("/") == want[h]:
                        names += 1
                    if row["status"].startswith("intact"):
                        intact += 1
                        # an intact file must be byte-exact: one of the originals, or a filler
                        # (fill/f*: 16 KiB written then deleted, content unknown here)
                        if h not in want and not row["path"].startswith("/fill/"):
                            false += 1
        sc["amanecer"].update(exact_with_original_path=names, labelled_intact=intact, false_success=false)
        results[fs] = sc
        for t, v in sc.items():
            print(f"  {fs:6s} {t:13s} exact {v['exact']}/{v['of']}  files {v['files']}  non-matching {v['non_matching']}"
                  + (f"  intact-labelled {v['labelled_intact']} false-success {v['false_success']}"
                     f"  original path {v['exact_with_original_path']}" if t == "amanecer" else ""))
        if not a.keep:
            os.remove(img)
            shutil.rmtree(cmp, ignore_errors=True)
    json.dump(results, open(os.path.join(w, "results.json"), "w"), indent=1)


if __name__ == "__main__":
    main()
