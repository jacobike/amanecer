#!/usr/bin/env python3
"""Write a VMDK descriptor set for a raw guest disk with qemu-img, and split it into several extents
so that small test disks still have more than one (real twoGbMaxExtent* sets split at 2 GiB).

  python3 vmdkset.py KIND DISK OUTDIR NAME [--extents N] [--parent DESCRIPTOR]

KIND: monolithicFlat, twoGbMaxExtentSparse, twoGbMaxExtentFlat, vmfs, vmfsThin.
Every set is read back with `qemu-img convert` and must give DISK again (printed as JSON, with the
file names in descriptor order, the descriptor first). With --parent, the set is a delta link whose
unchanged sectors read from that parent (qemu-img convert -B), compared the same way.
Synthetic data only.
"""
import json
import os
import subprocess
import sys
import zlib

MiB = 1 << 20


def sh(*cmd):
    subprocess.run(cmd, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def descriptor(cid, parent_cid, create, extents, parent_hint=None, ddb=()):
    lines = ["# Disk DescriptorFile", "version=1", f"CID={cid:08x}", f"parentCID={parent_cid}",
             f'createType="{create}"']
    if parent_hint:
        lines.append(f'parentFileNameHint="{parent_hint}"')
    lines += ["", "# Extent description"]
    lines += [f'RW {n} {t} "{f}"' + (f" {o}" if o is not None else "") for n, t, f, o in extents]
    lines += ["", "# The Disk Data Base", "#DDB", "", 'ddb.virtualHWVersion = "4"', 'ddb.adapterType = "lsilogic"']
    lines += [f'ddb.{k} = "{v}"' for k, v in ddb]
    return "\n".join(lines) + "\n"


def blank_embedded_descriptor(path):
    """A split sparse extent carries no descriptor of its own: zero the text qemu-img embeds."""
    with open(path, "r+b") as f:
        h = f.read(512)
        d_off = int.from_bytes(h[28:36], "little")
        d_size = int.from_bytes(h[36:44], "little")
        if d_off and d_size:
            f.seek(d_off * 512)
            f.write(bytes(d_size * 512))


def build(kind, disk, out, name, n_ext=3, parent=None, seed=1):
    size = os.path.getsize(disk)
    part = size // n_ext // MiB * MiB             # the last extent takes the rest
    cuts = [k * part for k in range(n_ext)] + [size]
    cid = zlib.crc32(f"{name}{seed}".encode())
    pcid, hint = "ffffffff", None
    if parent:
        pd = open(parent).read()
        pcid = [ln.split("=", 1)[1].strip() for ln in pd.splitlines() if ln.startswith("CID=")][0]
        hint = os.path.basename(parent)
    D = open(disk, "rb").read()
    files, ext = [f"{name}.vmdk"], []
    if kind in ("monolithicFlat", "vmfs", "vmfsThin"):
        fn = f"{name}-flat.vmdk"
        open(os.path.join(out, fn), "wb").write(D)
        files.append(fn)
        typ = "FLAT" if kind == "monolithicFlat" else "VMFS"
        ext.append((size // 512, typ, fn, 0 if typ == "FLAT" else None))
    elif kind == "twoGbMaxExtentFlat":
        for k in range(n_ext):
            fn = f"{name}-f{k + 1:03d}.vmdk"
            open(os.path.join(out, fn), "wb").write(D[cuts[k]:cuts[k + 1]])
            files.append(fn)
            ext.append(((cuts[k + 1] - cuts[k]) // 512, "FLAT", fn, 0))
    elif kind == "twoGbMaxExtentSparse":
        for k in range(n_ext):
            fn = f"{name}-s{k + 1:03d}.vmdk"
            sl = os.path.join(out, f"slice{k}.raw")
            S = D[cuts[k]:cuts[k + 1]]
            if parent:
                # a delta extent stores only the grains that differ from the parent: the others are
                # zeroed here, so qemu-img leaves them unallocated (they read through to the parent)
                with open(os.path.join(out, "parent.raw"), "rb") as f:
                    f.seek(cuts[k])
                    P = f.read(len(S))
                G = 65536
                S = b"".join(S[i:i + G] if S[i:i + G] != P[i:i + G] else bytes(len(S[i:i + G]))
                             for i in range(0, len(S), G))
            open(sl, "wb").write(S)
            sh("qemu-img", "convert", "-q", "-f", "raw", "-O", "vmdk", "-o", "subformat=monolithicSparse",
               sl, os.path.join(out, fn))
            os.remove(sl)
            blank_embedded_descriptor(os.path.join(out, fn))
            files.append(fn)
            ext.append(((cuts[k + 1] - cuts[k]) // 512, "SPARSE", fn, None))
    else:
        raise SystemExit(f"unknown kind {kind}")
    create = {"vmfsThin": "vmfsThin"}.get(kind, kind)
    ddb = [("thinProvisioned", "1")] if kind == "vmfsThin" else []
    open(os.path.join(out, files[0]), "w").write(descriptor(cid, pcid, create, ext, hint, ddb))
    # independent check: qemu reads the set back
    chk = os.path.join(out, "check.raw")
    top = os.path.join(out, files[0])
    if create == "vmfsThin":           # qemu knows ESX thin disks as createType "vmfs" only
        top = os.path.join(out, "check-desc.vmdk")
        open(top, "w").write(open(os.path.join(out, files[0])).read().replace('"vmfsThin"', '"vmfs"'))
    sh("qemu-img", "convert", "-q", "-O", "raw", top, chk)
    if top.endswith("check-desc.vmdk"):
        os.remove(top)
    ok = open(chk, "rb").read() == D
    os.remove(chk)
    return dict(files=files, qemu_reads_back=ok, cid=f"{cid:08x}")


if __name__ == "__main__":
    a = sys.argv[1:]
    n = int(a[a.index("--extents") + 1]) if "--extents" in a else 3
    par = a[a.index("--parent") + 1] if "--parent" in a else None
    print(json.dumps(build(a[0], a[1], a[2], a[3], n, par)))
