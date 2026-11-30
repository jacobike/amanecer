#!/usr/bin/env python3
"""Check amanecer/fs/refs.py against what Windows itself recorded on the ReFS hosts (refs.ps1).

  python3 tests/realwin/validate_refs.py OUT_DIR HOSTS_DIR [--json RESULT] [--require-all]

OUT_DIR: the VM's OUT disk content, or tests/realwin/refs (host-*.json, bitmap-*.bin from
FSCTL_GET_VOLUME_BITMAP or bitmap-*.json with its used runs,
live-*.json and plain-*.json with `fsutil file queryextents`, case-*.json recorded before the
deletions). HOSTS_DIR: refs4k.raw, refs64k.raw, devdrv.raw. For each host:
  * free-space map: every cluster amanecer's allocator reading calls free/used vs Windows' bitmap
  * live files: amanecer's runlist of every live file vs `fsutil file queryextents` (physical LCNs)
  * deleted containers and deleted plain files: whether an older directory-table copy still gives
    their exact runlist (the recover hint / undelete evidence), and the undelete verdicts
"""
import argparse
import hashlib
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(os.path.dirname(HERE)))
from amanecer.fs import refs  # noqa: E402
from amanecer.fs.deleted import refs as drefs, verdicts  # noqa: E402

HOSTFILE = {"REFS4K": "refs4k.raw", "REFS64K": "refs64k.raw", "DEVDRV": "devdrv.raw"}


def rd_json(p):
    with open(p, encoding="utf-8-sig") as f:
        return json.load(f)


def qextents(text, cluster, part):
    """[(file offset, length, host offset)] from fsutil queryextents, merged where contiguous."""
    out = []
    for m in re.finditer(r"VCN:\s*0x([0-9a-f]+)\s+Clusters:\s*0x([0-9a-f]+)\s+LCN:\s*(-?0x[0-9a-f]+|-1)", text, re.I):
        vcn, n, lcn = int(m.group(1), 16), int(m.group(2), 16), m.group(3)
        if lcn.startswith("-") or int(lcn, 16) == (1 << 64) - 1:
            continue
        out.append((vcn * cluster, n * cluster, part + int(lcn, 16) * cluster))
    return merge(out)


def merge(ext):
    out = []
    for fo, ln, h in sorted(ext):
        if out and out[-1][0] + out[-1][1] == fo and out[-1][2] + out[-1][1] == h:
            out[-1] = (out[-1][0], out[-1][1] + ln, out[-1][2])
        else:
            out.append((fo, ln, h))
    return out


def clip(ext, size, cluster):
    """Both sides to whole clusters up to the file size (fsutil gives whole clusters)."""
    lim = -(-size // cluster) * cluster
    return merge([(fo, min(ln, lim - fo), h) for fo, ln, h in ext if fo < lim])


def round_up(ext, cluster):
    return merge([(fo, -(-ln // cluster) * cluster, h) for fo, ln, h in ext])


def host_report(out, hosts, label, H):
    cl, part = H["cluster"], H["partition_offset"]
    path = os.path.join(hosts, HOSTFILE[label])
    f = open(path, "rb")
    read = lambda o, n: (f.seek(o), f.read(n))[1]
    v = refs.RefsVolume(read, part)
    rep = dict(label=label, version=v.boot.version, cluster=cl, dev_drive=H.get("dev_drive", False),
               volume_bytes=v.boot.volume_size, containers=len(v.containers), checkpoint_clock=v.checkpoint["clock"])
    # free map vs FSCTL_GET_VOLUME_BITMAP
    bmp = os.path.join(out, f"bitmap-{label}.bin")
    bmj = os.path.join(out, f"bitmap-{label}.json")      # the same, as used runs (tests/realwin/refs)
    if os.path.exists(bmp) or os.path.exists(bmj):
        if os.path.exists(bmp):
            raw = open(bmp, "rb").read()
            total = int.from_bytes(raw[:8], "little")
            wbm = raw[8:]
        else:
            j = rd_json(bmj)
            total = j["clusters"]
            wb = bytearray((total + 7) // 8)
            for a, n in j["used_runs"]:
                for c in range(a, a + n):
                    wb[c >> 3] |= 1 << (c & 7)
            wbm = bytes(wb)
        abm, nb = v.allocation()
        n = min(total, nb)
        diff_free_but_used = diff_used_but_free = 0
        first = []
        for i in range(0, n // 8):
            a, w = abm[i], wbm[i] if i < len(wbm) else 0
            if a != w:
                x = a ^ w
                for k in range(8):
                    if x >> k & 1:
                        if w >> k & 1:
                            diff_free_but_used += 1          # Windows: used, amanecer: free (dangerous)
                        else:
                            diff_used_but_free += 1          # Windows: free, amanecer: used (conservative)
                        if len(first) < 10:
                            first.append(i * 8 + k)
        rep["free_map"] = dict(clusters_windows=total, clusters_amanecer=nb,
                               used_windows=sum(bin(x).count("1") for x in wbm[:n // 8]),
                               used_amanecer=sum(bin(x).count("1") for x in abm[:n // 8]),
                               amanecer_free_windows_used=diff_free_but_used,
                               amanecer_used_windows_free=diff_used_but_free, first_differences=first,
                               consistency_check=v.bitmap_consistent())
    # live files vs queryextents
    lp = os.path.join(out, f"live-{label}.json")
    if os.path.exists(lp):
        live = rd_json(lp)
        live = live if isinstance(live, list) else [live]
        mine = {}
        for x in v.files():
            mine.setdefault(x.name, []).append(x)
        ok = bad = missing = resident = 0
        bad_list = []
        for e in live:
            nm = e["path"].replace("\\", "/").rsplit("/", 1)[-1]
            want = qextents(e.get("extents") or "", cl, part)
            if not want:
                resident += 1
                continue
            cands = mine.get(nm, [])
            got = [clip(round_up(c.extents, cl), e["size"], cl) for c in cands if c.size == e["size"]]
            if clip(want, e["size"], cl) in got:
                ok += 1
            elif not cands:
                missing += 1
                bad_list.append(("missing", e["path"]))
            else:
                bad += 1
                bad_list.append(("different", e["path"]))
        rep["live_files"] = dict(windows=len(live), runlist_equal=ok, different=bad, not_found=missing,
                                 no_extents_in_windows=resident, examples=bad_list[:10])
    # deleted containers and plain files: exact runlist from an older table copy?
    older = v.older_files()
    rep["older_copies"] = len(older)
    dels = []
    for fn in sorted(os.listdir(out)):
        if fn.startswith("case-") and fn.endswith(".json"):
            c = rd_json(os.path.join(out, fn))
            if c["host"] != label:
                continue
            dels.append((fn[5:-5], c["path"], c["size"], c["extents"], c["sha256"], "live" in fn))
    pp = os.path.join(out, f"plain-{label}.json")
    if os.path.exists(pp):
        for e in rd_json(pp):
            dels.append((e["path"].replace("\\", "/"), e["path"], e["size"], e["extents"], e["sha256"],
                         "\\keep\\" in e["path"]))
    res = []
    alloc = drefs.allocation(v)
    und = {d.path.rsplit("/", 1)[-1]: d for d in drefs.deleted(v, alloc)}
    vds = {d.path.rsplit("/", 1)[-1]: vd for d, vd in zip(und.values(), verdicts(read, list(und.values()), alloc))}
    for name, wpath, size, etext, sha, is_live in dels:
        nm = wpath.replace("\\", "/").rsplit("/", 1)[-1]
        want = clip(qextents(etext, cl, part), size, cl)
        hint = [o for o in older + (v.files() if is_live else []) if o.name == nm and o.size == size]
        exact = any(clip(round_up(o.extents, cl), size, cl) == want for o in hint)
        r = dict(name=name, live=is_live, size=size, fragments=len(want), older_copy_exact=exact,
                 versions_seen=len([o for o in older if o.name == nm]))
        if not is_live and want:
            r["is_live_says"] = v.is_live(want[0][2])
            d = und.get(nm)
            if d is not None:
                h, pos = hashlib.sha256(), 0
                for fo, ln, ho in sorted(d.extents):          # sparse ranges read as zeros
                    h.update(bytes(max(0, fo - pos)) + read(ho, ln))
                    pos = fo + ln
                h.update(bytes(max(0, size - pos)))
                r["undelete_status"] = vds[nm].status
                r["undelete_sha256_ok"] = h.hexdigest() == sha and d.size == size
        res.append(r)
    rep["files_with_truth"] = res
    f.close()
    return rep


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[1])
    parser.add_argument("out", help="directory of Windows truth records")
    parser.add_argument("hosts", help="directory of exported Windows disk images")
    parser.add_argument("--json", metavar="RESULT")
    parser.add_argument("--require-all", action="store_true", help="fail if any expected host or truth record is missing")
    args = parser.parse_args()
    out, hosts = args.out, args.hosts
    headers = {}
    for fn in sorted(os.listdir(out)):
        if fn.startswith("host-") and fn.endswith(".json"):
            header = rd_json(os.path.join(out, fn))
            if header["label"] in HOSTFILE:
                headers[header["label"]] = header
    if args.require_all:
        missing = []
        for label, image in HOSTFILE.items():
            if label not in headers:
                missing.append(f"host-{label}.json")
            if not os.path.isfile(os.path.join(hosts, image)):
                missing.append(image)
            if not any(os.path.isfile(os.path.join(out, f"bitmap-{label}.{ext}")) for ext in ("bin", "json")):
                missing.append(f"bitmap-{label}.bin or bitmap-{label}.json")
            for record in (f"live-{label}.json", f"plain-{label}.json"):
                if not os.path.isfile(os.path.join(out, record)):
                    missing.append(record)
        if missing:
            parser.error("missing Windows evidence: " + ", ".join(missing))
    R = []
    for label, header in headers.items():
        if os.path.isfile(os.path.join(hosts, HOSTFILE[label])):
            R.append(host_report(out, hosts, label, header))
            print(json.dumps(R[-1], indent=1))
    if args.json:
        with open(args.json, "w", encoding="utf-8") as f:
            json.dump(R, f, indent=1)


if __name__ == "__main__":
    main()
