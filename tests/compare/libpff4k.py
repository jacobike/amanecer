#!/usr/bin/env python3
"""Cross-check the PST writer, `pst rebuild` and `pst export` against libpff (pffinfo / pffexport).

Runs on the host and needs Docker. libpff runs in a throwaway container built from
tests/compare/Dockerfile.libpff (Ubuntu's pff-tools), with --network none and the
work directory mounted read-only.

For each variant (512-byte pages; 4 KiB pages plain, zlib-compressed, cyclic):
  1. tests/gen/pstgen.py writes pristine.pst and a manifest of every attachment's hash;
  2. two damaged copies: "head" has its first 16 KiB (the header) overwritten with random
     bytes; "heavy" loses its first 160 KiB (header, allocation maps, the first data blocks,
     among them the message store) and a 4 KiB range mid-file;
  3. amanecer rebuilds damaged.pst and exports pristine.pst and rebuilt.pst;
  4. libpff opens pristine.pst (checks pstgen.py), damaged.pst (expected to fail) and rebuilt.pst;
  5. every exported attachment is hashed and compared with the manifest.

  python tests/compare/libpff4k.py WORKDIR      # WORKDIR is deleted and recreated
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

IMAGE = "amanecer-libpff"
# (layout, crypt, compress, heap block size). libpff 20180714 does not read data trees whose leaf blocks are compressed
# (it exports them empty), so "all" is checked against the manifest through amanecer only.
# A 400-byte heap block size splits every property context over several heap blocks, so that
# HIDs carry a block index (bits 16+ in the 512-byte layout, 19+ in the 4 KiB one).
VARIANTS = [("512", 1, False, 8176), ("4k", 1, False, 8176), ("4k", 1, "single", 8176), ("4k", 0, "single", 8176),
            ("4k", 2, False, 8176), ("4k", 1, "all", 8176), ("512", 1, False, 400), ("4k", 1, "single", 400)]


def hashes(top: str, strip) -> list[tuple[str, str]]:
    out = []
    for d, _dirs, files in os.walk(top):
        if os.path.basename(d) != "Attachments" and not strip(d, None):
            continue
        for f in files:
            name = strip(d, f)
            if name:
                with open(os.path.join(d, f), "rb") as fh:
                    out.append((name, hashlib.sha256(fh.read()).hexdigest()))
    return sorted(out)


def libpff_name(d, f):            # pffexport: .../Attachments/1_name
    if f is None:
        return os.path.basename(d) == "Attachments"
    return f.split("_", 1)[1] if "_" in f and f.split("_", 1)[0].isdigit() else None


def amanecer_name(d, f):          # amanecer: .../att00 name
    if f is None:
        return True
    return f[6:] if f.startswith("att") and f[3:5].isdigit() and f[5] == " " else None


def docker(cmd: str, work: str) -> subprocess.CompletedProcess:
    return subprocess.run(["docker", "run", "--rm", "--network", "none", "-v", f"{work}:/d:ro", "-v",
                           f"{work}/libpff-out:/o", IMAGE, "sh", "-c", cmd], capture_output=True, text=True)


def main(work: str) -> int:
    subprocess.run(["docker", "build", "-q", "-t", IMAGE, "-f", os.path.join(HERE, "Dockerfile.libpff"), HERE],
                   check=True, capture_output=True)
    if os.path.isdir(work):
        shutil.rmtree(work)
    rows, ok = [], True
    for layout, crypt, comp, hb in VARIANTS:
        tag = f"{layout}-c{crypt}" + (f"-z{comp}" if comp else "") + (f"-heap{hb}" if hb != 8176 else "")
        w = os.path.join(os.path.abspath(work), tag)
        os.makedirs(os.path.join(w, "libpff-out"))
        info = pstgen.sample(os.path.join(w, "pristine.pst"), layout, crypt, comp, messages=24, seed=7, heap_block=hb)
        want = sorted((a["name"], a["sha256"]) for m in info["messages"] for a in m["attachments"])
        with open(os.path.join(w, "pristine.pst"), "rb") as f:
            clean = f.read()
        R = random.Random(3)
        for dmg in ("head", "heavy"):
            buf = bytearray(clean)
            n = (16 if dmg == "head" else 160) << 10
            buf[:n] = R.randbytes(n)
            if dmg == "heavy":
                mid = len(buf) // 2 // 4096 * 4096
                buf[mid:mid + 4096] = R.randbytes(4096)
            with open(os.path.join(w, f"damaged-{dmg}.pst"), "wb") as f:
                f.write(buf)
            shutil.copyfile(os.path.join(w, f"damaged-{dmg}.pst"), os.path.join(w, f"rebuilt-{dmg}.pst"))
        names = ["pristine", "damaged-head", "rebuilt-head", "damaged-heavy", "rebuilt-heavy"]
        st = {d: rebuild.rebuild(os.path.join(w, f"rebuilt-{d}.pst"), crypt=crypt, log=lambda *a: None)
              for d in ("head", "heavy")}
        for f in ("pristine", "rebuilt-head", "rebuilt-heavy"):
            reader.export(os.path.join(w, f + ".pst"), os.path.join(w, "am-" + f), log=lambda *a: None)
        opened = {}
        for f in names:
            r = docker(f"pffinfo /d/{f}.pst >/o/{f}.info 2>&1; echo $?; "
                       f"pffexport -q -m items -t /o/{f} /d/{f}.pst >/o/{f}.log 2>&1", w)
            opened[f] = r.stdout.split()[:1] == ["0"]
        row = dict(variant=tag, attachments=len(want), layout_detected=st["head"]["layout"],
                   libpff_opens=opened)
        wanted = set(want)
        for who, top, strip in (("libpff", "libpff-out/{}.export", libpff_name), ("amanecer", "am-{}", amanecer_name)):
            for f in ("pristine", "rebuilt-head", "rebuilt-heavy"):
                v = hashes(os.path.join(w, top.format(f)), strip)
                exact = sum(1 for x in v if x in wanted)
                row[f"{who} {f}"] = f"{exact}/{len(want)}" + (f" (+{len(v) - exact} wrong)" if len(v) > exact else "")
                if f != "rebuilt-heavy" and not (who == "libpff" and comp == "all"):
                    ok &= v == want
        rows.append(row)
        ok &= opened["pristine"] and opened["rebuilt-head"] and not opened["damaged-head"]
    print(json.dumps(rows, indent=1))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
