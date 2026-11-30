#!/usr/bin/env python3
"""Runs INSIDE the test container. Mounts a recovered guest disk read-only with
ntfs-3g (or the kernel's ext2/3/4, XFS or vfat, exfat-fuse, all read-only; XFS v4 through xfs_db) and compares every file with truth.json. Prints a JSON score."""
import hashlib, json, os, subprocess, sys

guest, truth_path = sys.argv[1], sys.argv[2]
T = json.load(open(truth_path))
off = T["partition_offset"]
src = guest
if off:
    src = "/tmp/part.raw"
    with open(guest, "rb") as g, open(src, "wb") as o:
        g.seek(off)
        while True:
            b = g.read(8 << 20)
            if not b:
                break
            o.write(b)
os.makedirs("/mnt/g", exist_ok=True)
fs = T.get("guest_fs", "ntfs")


def xfs_db_verify(img):
    """XFS v4: this kernel cannot mount it, so read every file through xfs_db (xfsprogs), which shares no
    code with amanecer: `path`, `print core.size` and `bmap` per file, then hash the listed extents."""
    def db(cmds):
        return subprocess.run(["xfs_db", "-r", img], input="\n".join(cmds) + "\n", capture_output=True,
                              text=True).stdout
    g = db(["sb 0", "print blocksize agblocks"])
    if "blocksize" not in g:
        return None
    kv = dict(l.split(" = ") for l in g.splitlines() if " = " in l)
    bs, agb = int(kv["blocksize"]), int(kv["agblocks"])
    names = list(T["files"])
    cmds = []
    for n in names:
        # `path /` first: when the file is missing, the root directory stays current and is rejected below
        cmds += [f"echo @@{n}", "path /", f"path /{n}", "print core.mode core.size", "bmap"]
    out, cur, info, isreg = db(cmds), None, {}, False
    for l in out.splitlines():
        if l.startswith("@@"):
            cur = l[2:].rstrip(); info[cur] = [None, []]
        elif cur and l.startswith("core.mode = "):
            isreg = (int(l.split(" = ")[1], 8) & 0o170000) == 0o100000
        elif cur and l.startswith("core.size = ") and isreg:
            info[cur][0] = int(l.split(" = ")[1])
        elif cur and l.startswith("data offset ") and info[cur][0] is not None:
            w = l.split()
            ag, agbno = map(int, w[5].strip("()").split("/"))
            info[cur][1].append((int(w[2]), ag * agb + agbno, int(w[7])))
    correct, wrong, missing = 0, [], []
    with open(img, "rb") as f:
        for n, h in T["files"].items():
            size, ex = info.get(n, [None, []])
            if size is None:
                missing.append(n); continue
            data = bytearray(size)
            for lo, pb, cnt in ex:
                f.seek(pb * bs)
                b = f.read(cnt * bs)[:max(0, size - lo * bs)]
                data[lo * bs:lo * bs + len(b)] = b
            if hashlib.sha256(bytes(data[:size])).hexdigest() == h:
                correct += 1
            else:
                wrong.append(n)
    return correct, wrong, missing


if fs == "xfs4":
    r = xfs_db_verify(src)
    if r is None:
        print(json.dumps(dict(mounted=False, error="xfs_db cannot read the volume", total=len(T["files"]), correct=0)))
        sys.exit(0)
    correct, wrong, missing = r
    print(json.dumps(dict(mounted=True, via="xfs_db", total=len(T["files"]), correct=correct, wrong=len(wrong),
                          missing=len(missing), wrong_examples=wrong[:5], missing_examples=missing[:5])))
    sys.exit(0)
if fs == "ntfs":
    r = subprocess.run(["ntfs-3g", "-o", "ro", src, "/mnt/g"], capture_output=True, text=True)
else:   # kernel ext2/3/4, XFS, vfat or exfat-fuse, read-only, no journal/log replay (the image must not change)
    dev = subprocess.run(["losetup", "-f", "--show", "-r", src], capture_output=True, text=True).stdout.strip()
    if fs == "exfat":
        r = subprocess.run(["mount.exfat-fuse", "-o", "ro", dev, "/mnt/g"], capture_output=True, text=True)
    else:
        kind = {"ext4-nocsum": "ext4", "fat32": "vfat"}.get(fs, fs)
        opt = {"xfs": "ro,norecovery,nouuid", "fat32": "ro", "ext2": "ro"}.get(fs, "ro,noload")
        r = subprocess.run(["mount", "-t", kind, "-o", opt, dev, "/mnt/g"], capture_output=True, text=True)
    if r.returncode:
        subprocess.run(["losetup", "-d", dev])
if r.returncode:
    print(json.dumps(dict(mounted=False, error=r.stderr.strip()[:300], total=len(T["files"]), correct=0)))
    sys.exit(0)
correct, wrong, missing = 0, [], []
for name, h in T["files"].items():
    p = os.path.join("/mnt/g", name)
    if not os.path.exists(p):
        missing.append(name)
        continue
    with open(p, "rb") as f:
        if hashlib.sha256(f.read()).hexdigest() == h:
            correct += 1
        else:
            wrong.append(name)
subprocess.run(["umount", "/mnt/g"])
if fs != "ntfs":
    subprocess.run(["losetup", "-d", dev])
print(json.dumps(dict(mounted=True, total=len(T["files"]), correct=correct,
                      wrong=len(wrong), missing=len(missing), wrong_examples=wrong[:5], missing_examples=missing[:5])))
