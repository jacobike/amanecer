#!/usr/bin/env python3
"""Run other open-source tools on the end-to-end cases and score them like amanecer.

  python3 tests/compare/run_compare.py WORKDIR [case ...]
  COMPARE_TOOLS=ntfsundelete,photorec ...   (subset of tools; default: all)
  COMPARE_VARIANTS=host.raw,...             (subset of host variants; default: all five)

WORKDIR is the run_cases.py work directory (cases must already be built; run run_cases.py first so
amanecer's own scores for the same images sit in WORKDIR/results.json). Every tool runs offline in
Docker (--network none) with the image mounted read-only, one tool at a time; its output is scored
and deleted before the next tool runs.

Tools (tests/compare/inside.sh, testdisk_undelete.sh):
  undelete via the host's MFT record: ntfsundelete, The Sleuth Kit (fls + icat), TestDisk (undelete);
  NTFS reconstruction from raw space: RecuperaBit (restores every partition it rebuilds, the host
  and any guest NTFS it finds);
  carvers: PhotoRec, foremost, scalpel.

Scores per tool and variant (all against the guest truth, SHA-256):
  files      guest files byte-exact among the tool's direct outputs;
  container  whether the tool output a container that qemu-img converts to a guest disk
             (dfVFS/libvhdi/libvmdk/libqcow open the same files; qemu-img is the converter) and how
             many guest files that disk yields mounted read-only (ntfs-3g / kernel mount), and by
             amanecer's own direct extraction from the container file;
  best       max of the above: what a user ends up with;
  false_ok   "false success": guest files returned under their true name but with wrong content.
Writes WORKDIR/compare.json.
"""
import hashlib
import json
import os
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
TESTS = os.path.dirname(HERE)
sys.path.insert(0, TESTS)
import run_cases as rc  # noqa: E402
from amanecer.containers.common.assemble import Result  # noqa: E402
from amanecer.core.image import Image  # noqa: E402
from amanecer.core.mapping import Extent, FileMap  # noqa: E402

QFMT = {"vhdx": "vhdx", "vhd": "vpc", "vhd-fixed": "vpc", "vmdk": "vmdk", "qcow2": "qcow2", "vdi": "vdi"}
EXT = {"vhdx": "vhdx", "vhd": "vhd", "vhd-fixed": "vhd", "vmdk": "vmdk", "qcow2": "qcow2", "vdi": "vdi"}
MAGIC = [(b"vhdxfile", "vhdx"), (b"conectix", "vpc"), (b"KDMV", "vmdk"), (b"QFI\xfb", "qcow2")]
IMG = "amanecer-compare"
TOOLS = ["ntfsundelete", "tsk", "testdisk", "recuperabit", "photorec", "foremost", "scalpel"]
VARIANTS = ["host.raw", "host-nomft.raw", "host-discard.raw", "host-wrap.raw", "host-headerless.raw"]
MiB = 1 << 20


def sha(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def mounted_score(cdir, raw, work):
    """Mount a guest raw disk read-only (in the test container) and count byte-exact files."""
    rel = os.path.relpath(raw, work)
    r = subprocess.run(["docker", "run", "--rm", "--privileged", "--device", "/dev/fuse", "--network", "none",
                        "-v", f"{work}:/w", "-v", f"{TESTS}/gen:/gen:ro", rc.IMG, "python3", "/gen/verify.py",
                        f"/w/{rel}", f"/w/{os.path.basename(cdir)}/truth.json"], capture_output=True, text=True)
    try:
        return json.loads(r.stdout.strip().splitlines()[-1]).get("correct", 0)
    except Exception:
        return 0


def extracted_from_container(path, T):
    """amanecer's direct extraction applied to a container file another tool produced."""
    try:
        with Image(path, "raw") as img:
            size = img.size
            fm = FileMap(img, [Extent(0, size, 0, "file")])
            L = rc.plugin(T).file_layout(fm.read, size)
            if L is None:
                return 0
            return rc.extracted_score(Result(0, L, fm, size), T, None, os.path.dirname(path) + "/.x")
    except Exception:
        return 0


def container_kind(p):
    """A VM disk among a tool's outputs: by signature (VHDX also by its headers at 64/128 KiB, in case
    the file identifier was overwritten), or by the extension of the true container's name."""
    try:
        size = os.path.getsize(p)
        with open(p, "rb") as f:
            head = f.read(256 << 10)
            if size >= 512:
                f.seek(-512, 2)
                tail = f.read(8)
            else:
                tail = b""
    except OSError:
        return None
    for m, k in MAGIC:
        if head.startswith(m) or (k == "vpc" and tail == m):
            return k
    if head[0x10000:0x10004] == b"head" or head[0x20000:0x20004] == b"head":
        return "vhdx"
    ext = p.rsplit(".", 1)[-1].lower()
    return {"vhdx": "vhdx", "vhd": "vpc", "vmdk": "vmdk", "qcow2": "qcow2", "vdi": "vdi"}.get(ext)


def score_output(out, cdir, T, work):
    want = T["files"]
    shas = set(want.values())
    by_name = {}
    for path, s in want.items():
        by_name.setdefault(os.path.basename(path), set()).add(s)
    got, wrong_named = set(), set()
    files = conts = 0
    best_c = best_cx = 0
    usable = False
    for a, _, fs in os.walk(out):
        for f in fs:
            p = os.path.join(a, f)
            if os.path.islink(p) or not os.path.isfile(p) or f.endswith(".guest.raw"):
                continue
            files += 1
            h = sha(p)
            if h in shas:
                got.add(h)
            elif f in by_name:
                wrong_named.add(f)
            k = container_kind(p)
            if k and os.path.getsize(p) > MiB:
                conts += 1
                g = p + ".guest.raw"
                r = subprocess.run(["docker", "run", "--rm", "--network", "none", "-v", f"{out}:/o", IMG, "qemu-img",
                                    "convert", "-f", k, "-O", "raw", "/o/" + os.path.relpath(p, out),
                                    "/o/" + os.path.relpath(g, out)], capture_output=True)
                if r.returncode == 0 and os.path.exists(g):
                    n = mounted_score(cdir, g, work)
                    best_c = max(best_c, n)
                    usable = usable or n > 0
                if os.path.exists(g):
                    os.remove(g)
                best_cx = max(best_cx, extracted_from_container(p, T))
    good_names = {os.path.basename(pth) for pth, s in want.items() if s in got}
    false_ok = len(wrong_named - good_names)
    return dict(files=len(got), container_mounted=best_c, container_extracted=best_cx, usable_container=usable,
                containers_seen=conts, outputs=files, false_ok=false_ok,
                best=max(len(got), best_c, best_cx))


def materialize(cdir, variant, T):
    """Write a derived host variant (run_cases.py keeps them in memory) to disk for the tools in
    Docker. Returns True if the file was written here and must be removed after use."""
    path = os.path.join(cdir, variant)
    if os.path.exists(path):
        return False
    if variant == "host-headerless.raw":
        L = rc.true_layout(cdir, T)
        if L is None or "chain" in T:
            return None
        base = rc.open_variant(cdir, "host-nomft.raw")
        img, _ = rc.headerless_view(base, cdir, T, L)
    else:
        if not rc.variant_exists(cdir, variant):
            return None
        img = rc.open_variant(cdir, variant)
    with img, open(path + ".part", "wb") as f:
        for o in range(0, img.size, 64 << 20):
            f.write(img.read(o, min(64 << 20, img.size - o)))
    os.replace(path + ".part", path)
    return True


def run_tool(tool, cdir, variant, out, fmt, T=None):
    T = T or {}
    # an externally built case (tests/realwin) links host.raw to a shared host disk: mount that too
    src = os.path.realpath(os.path.join(cdir, variant))
    linked = src != os.path.join(cdir, variant)
    extra = ["-v", f"{src}:/h/{variant}:ro"] if linked else []
    img = f"/h/{variant}" if linked else f"/c/{variant}"
    # Windows-built cases: a GPT host disk (volume offset given) and the container's real name
    name = T.get("container_name", f"guest.{EXT[fmt]}")
    voff = str(T.get("host_volume_offset", 0))
    if tool == "testdisk":
        cmd = ["sh", "/s/testdisk_undelete.sh", img, "/o", name]
    else:
        cmd = ["sh", "/s/inside.sh", tool, img, "/o", name, QFMT[fmt], voff]
    subprocess.run(["docker", "run", "--rm", "--privileged", "--network", "none", "-v", f"{cdir}:/c:ro",
                    "-v", f"{out}:/o", *extra, "-v", f"{HERE}:/s:ro", IMG] + cmd, capture_output=True, text=True)


def main():
    work = os.path.abspath(sys.argv[1])
    names = sys.argv[2:] or list(rc.CASES)
    tools = os.environ.get("COMPARE_TOOLS", ",".join(TOOLS)).split(",")
    variants = os.environ.get("COMPARE_VARIANTS", ",".join(VARIANTS)).split(",")
    subprocess.run(["docker", "build", "-q", "-t", IMG, HERE], check=True, capture_output=True)
    rpath = os.path.join(work, "compare.json")
    res = json.load(open(rpath)) if os.path.exists(rpath) else {}
    for name in names:
        cdir = os.path.join(work, name)
        T = json.load(open(os.path.join(cdir, "truth.json")))
        fmt = T.get("format", "vhdx")
        for variant in variants:
            made = materialize(cdir, variant, T)
            if made is None:
                continue
            for tool in tools:
                out = os.path.join(cdir, f"cmp-{variant.split('.')[0]}-{tool}")
                shutil.rmtree(out, ignore_errors=True)
                os.makedirs(out)
                run_tool(tool, cdir, variant, out, fmt, T)
                row = score_output(out, cdir, T, work)
                res[f"{name}/{variant}/{tool}"] = row
                print(f"{name:20s} {variant:20s} {tool:13s} best {row['best']:4d}  files {row['files']:4d}  "
                      f"container {row['container_mounted']:4d} mounted / {row['container_extracted']:4d} extracted "
                      f"(usable {row['usable_container']})  false-ok {row['false_ok']:3d}  outputs {row['outputs']}",
                      flush=True)
                shutil.rmtree(out, ignore_errors=True)
                json.dump(res, open(rpath, "w"), indent=1)
            if made and os.path.exists(os.path.join(cdir, variant)):
                os.remove(os.path.join(cdir, variant))
        rc._WRAP.clear()


if __name__ == "__main__":
    main()
