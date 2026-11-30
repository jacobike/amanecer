#!/usr/bin/env python3
"""Turn what the Windows VM recorded (tests/realwin/media/run.ps1) into run_cases.py case directories.

  python3 tests/realwin/import_case.py OUT_DIR HOSTS_DIR WORKDIR [--manifests DIR]

OUT_DIR is the content of the VM's OUT disk (case-*.json, host-*.json, windows.json, shadow.json); HOSTS_DIR holds the exported host disks
(hostntfs.raw, hostrefs.raw, devdrive.raw; refs4k.raw, refs64k.raw, devdrv.raw for refs.ps1). For every case it writes WORKDIR/<case>/truth.json,
truth-runlist.json (from `fsutil file queryextents`, recorded by Windows before the deletion),
nomft-records.json (the container's MFT record, from `fsutil file queryfileid`) and a host.raw symlink
to the shared host disk. Nothing is regenerated: the bytes are Windows'. With --manifests the small
JSON files (no disk images) are also copied there for the repository.
"""
import json
import os
import re
import shutil
import struct
import sys

HOSTFILE = {"HOSTNTFS": "hostntfs.raw", "HOSTREFS": "hostrefs.raw", "DEVDRIVE": "devdrive.raw", "HOSTCHAIN": "chain.raw",
            # refs.ps1 hosts
            "REFS4K": "refs4k.raw", "REFS64K": "refs64k.raw", "DEVDRV": "devdrv.raw"}


def extents(text, cluster, part):
    """[(file_offset, length, host_offset)] from fsutil queryextents ("VCN: 0x0 Clusters: 0x10 LCN: 0x20")."""
    out = []
    for m in re.finditer(r"VCN:\s*0x([0-9a-f]+)\s+Clusters:\s*0x([0-9a-f]+)\s+LCN:\s*(-?0x[0-9a-f]+|-1)", text, re.I):
        vcn, n, lcn = int(m.group(1), 16), int(m.group(2), 16), m.group(3)
        if lcn.startswith("-") or int(lcn, 16) == (1 << 64) - 1:
            continue                                   # sparse run (not stored)
        out.append(dict(file_offset=vcn * cluster, length=n * cluster, host_offset=part + int(lcn, 16) * cluster))
    return out


def clip(rl, size):
    """The last cluster run covers slack past the file's end: cut runs at the file size."""
    res = []
    for e in rl:
        n = min(e["length"], size - e["file_offset"])
        if n > 0:
            res.append(dict(e, length=n))
    return res


def mft_record_offset(host, part, frn_text):
    """Absolute offset of the file's MFT record, via the host's $MFT runlist (amanecer-independent:
    read straight from record 0's $DATA attribute)."""
    m = re.search(r"0x([0-9a-f]{16,32})", frn_text, re.I)
    if not m:
        return None
    rec = int(m.group(1), 16) & ((1 << 48) - 1)
    with open(host, "rb") as f:
        f.seek(part)
        bs = f.read(512)
        bps, spc = struct.unpack_from("<HB", bs, 11)
        cl = bps * spc
        mft = part + struct.unpack_from("<q", bs, 48)[0] * cl
        f.seek(mft)
        r0 = bytearray(f.read(1024))
        usa, cnt = struct.unpack_from("<HH", r0, 4)       # undo the update sequence fix-ups
        for i in range(1, cnt):
            r0[i * 512 - 2:i * 512] = r0[usa + 2 * i:usa + 2 * i + 2]
        a = struct.unpack_from("<H", r0, 20)[0]
        while a < 1024:
            t, ln = struct.unpack_from("<II", r0, a)
            if t == 0xFFFFFFFF:
                return None
            if t == 0x80 and r0[a + 8]:
                runs, p, lcn, vcn = [], a + struct.unpack_from("<H", r0, a + 32)[0], 0, 0
                while r0[p]:
                    h = r0[p]; nl, ol = h & 15, h >> 4
                    n = int.from_bytes(r0[p + 1:p + 1 + nl], "little")
                    d = int.from_bytes(r0[p + 1 + nl:p + 1 + nl + ol], "little", signed=True)
                    lcn += d
                    runs.append((vcn, n, lcn)); vcn += n; p += 1 + nl + ol
                off = rec * 1024
                for v, n, l in runs:
                    if v * cl <= off < (v + n) * cl:
                        return part + l * cl + off - v * cl
                return None
            a += ln
    return None


def load_out(d):
    """Merge the per-phase JSON files the VM wrote to its OUT disk."""
    rd = lambda f: json.load(open(os.path.join(d, f), encoding="utf-8-sig"))
    R = {"cases": {}, "host": {}}
    for f in sorted(os.listdir(d)):
        if f.endswith(".json") and not os.path.getsize(os.path.join(d, f)):
            continue                     # a phase that failed before writing its record
        if f.startswith("case-") and f.endswith(".json"):
            R["cases"][f[5:-5]] = rd(f)
        elif f.startswith("host-") and f.endswith(".json"):
            R["host"][f[5:-5]] = rd(f)
        elif f in ("windows.json", "shadow.json", "bitlocker.json"):
            R[f[:-5]] = rd(f)
    return R


def main():
    raw, hosts, work = sys.argv[1:4]
    man = sys.argv[sys.argv.index("--manifests") + 1] if "--manifests" in sys.argv else None
    R = load_out(raw)
    for name, c in R["cases"].items():
        H = R["host"][c["host"]]
        cl, part = H["cluster"], H["partition_offset"]
        d = os.path.join(work, name)
        os.makedirs(d, exist_ok=True)
        rl = clip(extents(c["extents"], cl, part), c["size"])
        hostpath = os.path.abspath(os.path.join(hosts, HOSTFILE[c["host"]]))
        T = dict(source="Windows (real software): " + json.dumps(R.get("windows")),
                 host_fs=H["fs"], host_dev_drive=H.get("dev_drive", False), host_cluster=cl,
                 container_name=c["path"].replace("\\", "/").rsplit("/", 1)[-1], host_volume_offset=part,
                 format=c["format"], container_size=c["size"], container_sha256=c["sha256"],
                 partition_offset=c["partition_offset"], files=c["files"],
                 fragments=[[e["host_offset"], e["length"]] for e in rl])
        if name.endswith("-live"):
            T["live_container"] = True          # never deleted: recover must skip it as a live file
        if c.get("chain"):
            T["chain"] = True
            T["files_before"] = c["files_before"]
            prl = extents(c["parent"]["extents"], cl, part)
            json.dump(prl, open(os.path.join(d, "truth-runlist-parent.json"), "w"), indent=1)
        json.dump(rl, open(os.path.join(d, "truth-runlist.json"), "w"), indent=1)
        if H["fs"] == "NTFS":
            o = mft_record_offset(hostpath, part, c["file_id"])
            if o is not None:
                json.dump([o], open(os.path.join(d, "nomft-records.json"), "w"))
                T["mft_record_offset"] = o
                # aging files written after the deletion may have reused the record (Windows reuses
                # freed MFT records first): say whether it still names the container
                with open(hostpath, "rb") as f:
                    f.seek(o)
                    r = f.read(1024)
                T["mft_record_state"] = ("present" if T["container_name"].encode("utf-16le") in r
                                         else "reused by a later file")
        json.dump(T, open(os.path.join(d, "truth.json"), "w"), indent=1)
        link = os.path.join(d, "host.raw")
        if os.path.lexists(link):
            os.remove(link)
        os.symlink(hostpath, link)
        print(name, f"{len(rl)} fragments, {len(c['files'])} files, host {c['host']} ({H['fs']}, cluster {cl})")
        if man:
            md = os.path.join(man, name)
            os.makedirs(md, exist_ok=True)
            for f in os.listdir(d):
                if f.endswith(".json") and f != "results.json":
                    shutil.copy(os.path.join(d, f), md)
    if man:
        json.dump(R, open(os.path.join(man, "truth-raw.json"), "w"), indent=1)


if __name__ == "__main__":
    main()
