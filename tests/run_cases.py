#!/usr/bin/env python3
"""End-to-end test matrix. Builds synthetic cases in Docker, runs amanecer on the
host side, verifies recovered files in Docker with ntfs-3g (NTFS guests), a read-only
kernel mount (ext2/3/4, XFS, FAT32), exfat-fuse (exFAT) or xfs_db (XFS v4, which the kernel here cannot mount).

  python3 tests/run_cases.py WORKDIR [case-name ...]

For every case it reports the oracle (a perfect mapping from the true host
runlist) next to what amanecer achieved, for the plain host image, the same with
the container's MFT record wiped, and counterfeit-capacity variants (discard and
wrap). Large outputs are deleted after scoring; set AMANECER_KEEP=1 to keep them.
"""
import hashlib
import importlib
import inspect
import json
import os
import shutil
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
from amanecer.containers import cli as ccli            # noqa: E402
from amanecer.containers.common import chain, export   # noqa: E402
from amanecer.containers.common.assemble import Result  # noqa: E402
from amanecer.core import capacity                     # noqa: E402
from amanecer.core.host import allocated, free_map, host_volume, is_live, runlist_hints_at, usable_end  # noqa: E402
from amanecer.core.image import CappedImage, Image     # noqa: E402
from amanecer.core.mapping import Extent, FileMap      # noqa: E402
from amanecer.fs import files as guestfiles            # noqa: E402
from amanecer.containers import repair as repairmod    # noqa: E402
from amanecer.containers.common import guest as guestmod  # noqa: E402
from amanecer.containers.common.layout import Layout   # noqa: E402
sys.path.insert(0, os.path.join(HERE, "gen"))
import encrypt_stripes                                 # noqa: E402

MiB = 1 << 20

CASES = {
    "basic-2frag": "--frags 2 --seed 1",
    "gpt-4frag": "--frags 4 --gpt --seed 2",
    "8frag-32M-blocks": "--frags 8 --block-mb 32 --guest-mb 512 --seed 3",
    "6frag-overwritten": "--frags 6 --overwrite-mb 24 --seed 4",
    "hyperv-10frag": "--hyperv --block-mb 32 --guest-mb 384 --frags 10 --uneven --seed 8",
    "hyperv-overwritten": "--hyperv --block-mb 32 --guest-mb 384 --frags 7 --uneven --overwrite-mb 40 --seed 11",
    "vhd-dynamic-4frag": "--format vhd --frags 4 --seed 5",
    "vhd-fixed-3frag": "--format vhd-fixed --frags 3 --gpt --seed 6",
    "vmdk-5frag": "--format vmdk --frags 5 --uneven --seed 7",
    "vmdk-contiguous": "--format vmdk --frags 1 --seed 12",
    "vhdx-contiguous": "--frags 1 --seed 13",
    # realistic cases (tests/gen/make_real_case.py): aged host, interleaved growth, decoys
    "real-1": "real: --seed 101 --overwrite-mb 60",
    "real-2-heavy-aging": "real: --seed 102 --age-files 1500 --age-max-kb 512 --overwrite-mb 40",
    "real-3-no-decoys": "real: --seed 103 --no-decoys --overwrite-mb 30",
    # Linux guests (ext4, XFS) inside deleted containers on an NTFS host
    "ext4-gpt-4frag": "--guest-fs ext4 --gpt --frags 4 --seed 21",
    "ext4-vmdk-overwritten": "--guest-fs ext4 --format vmdk --frags 6 --uneven --overwrite-mb 24 --seed 23",
    "xfs-5frag": "--guest-fs xfs --guest-mb 320 --frags 5 --uneven --seed 22",
    "xfs-vhd-gpt-6frag": "--guest-fs xfs --guest-mb 320 --format vhd --gpt --frags 6 --seed 24",
    # fragment 0 holds no readable guest metadata (blocks in random order, file-system start last):
    # the guest is found by host-wide seeds
    "ext4-shuffled-gpt": "--guest-fs ext4 --gpt --shuffle --frags 4 --seed 31",
    "xfs-shuffled-gpt": "--guest-fs xfs --guest-mb 320 --gpt --shuffle --frags 4 --seed 32",
    # FAT32 and exFAT guests
    "fat32-gpt-4frag": "--guest-fs fat32 --guest-mb 320 --gpt --frags 4 --seed 33",
    "fat32-shuffled": "--guest-fs fat32 --guest-mb 320 --gpt --shuffle --frags 4 --seed 34",
    "exfat-vmdk-5frag": "--guest-fs exfat --guest-mb 320 --format vmdk --frags 5 --uneven --seed 35",
    "exfat-shuffled-gpt": "--guest-fs exfat --guest-mb 320 --gpt --shuffle --frags 4 --seed 36",
    # older variants without metadata checksums
    "xfs4-5frag": "--guest-fs xfs4 --guest-mb 320 --frags 5 --uneven --seed 37",
    "ext3-vmdk-5frag": "--guest-fs ext3 --format vmdk --frags 5 --uneven --seed 38",
    "ext2-gpt-4frag": "--guest-fs ext2 --gpt --frags 4 --seed 39",
    "ext4-nocsum-shuffled": "--guest-fs ext4-nocsum --gpt --shuffle --frags 4 --seed 40",
}
CASES.update({
    # qcow2, VDI, stream-optimized VMDK and OVA
    "qcow2-v3-4frag": "--format qcow2 --frags 4 --uneven --seed 21",
    "qcow2-v2-compressed": "--format qcow2-v2c --frags 4 --seed 22",
    "qcow2-extl2-3frag": "--format qcow2-extl2 --frags 3 --uneven --seed 23",
    "qcow2-zstd-3frag": "--format qcow2-zstd --frags 3 --seed 24",
    "vdi-4frag": "--format vdi --frags 4 --uneven --seed 25",
    "vmdk-stream-4frag": "--format vmdk-stream --frags 4 --uneven --seed 26",
    "vmdk-stream-vmware": "--format vmdk-stream-vmware --frags 5 --seed 27",
    "ova-3frag-overwritten": "--format ova --frags 3 --overwrite-mb 16 --seed 28",
    # differencing chains: parent and child both deleted; truth is the child's guest
    "avhdx-chain": "--chain --frags 5 --uneven --guest-mb 192 --seed 31",
    "vhd-diff-chain": "--chain --format vhd --frags 4 --guest-mb 192 --seed 32",
    "vmdk-delta-chain": "--chain --format vmdk --frags 4 --uneven --guest-mb 192 --seed 33",
    "qcow2-backing-chain": "--chain --format qcow2 --frags 4 --guest-mb 192 --seed 34",
    # VHDX whose last changes are only in its log
    "vhdx-log-replay": "--vhdx-log --frags 3 --guest-mb 192 --seed 35",
    # qcow2 internal snapshot (qemu-img snapshot -c) and encryption (qemu-img, synthetic key)
    "qcow2-snapshot-4frag": "--format qcow2-snap --frags 4 --uneven --guest-mb 192 --seed 41",
    "qcow2-aes-3frag": "--format qcow2-aes --frags 3 --uneven --guest-mb 192 --seed 42",
    "qcow2-luks-4frag": "--format qcow2-luks --frags 4 --uneven --guest-mb 192 --seed 43",
    # VMDK descriptor sets: descriptor (resident in the host MFT) plus extent files (tests/gen/vmdkset.py)
    "vmdk-flat-4frag": "--format vmdk-flat --frags 4 --uneven --guest-mb 192 --seed 44",
    "vmdk-split-flat": "--format vmdk-split-flat --frags 4 --gpt --guest-mb 192 --seed 45",
    "vmdk-split-sparse": "--format vmdk-split-sparse --frags 4 --uneven --gpt --guest-mb 192 --seed 46",
    "vmdk-vmfs": "--format vmdk-vmfs --frags 3 --guest-mb 192 --seed 47",
    "vmdk-vmfsthin": "--format vmdk-vmfsthin --frags 3 --gpt --guest-mb 192 --seed 48",
    "vmdk-split-delta": "--chain --format vmdk-split-delta --frags 4 --gpt --guest-mb 192 --seed 49",
})
# Cases whose bytes were written by real Windows (tests/realwin): never regenerated here. Build them
# as research/validation.md describes (tests/realwin/media + import_case.py into WORKDIR);
# run them by name.
REAL_WINDOWS = ["win-vhdx-dynamic-ntfs", "win-vhd-fixed-ntfs", "win-vhd-dynamic-ntfs", "win-vhdx-diff-chain-ntfs",
                "win-vhdx-dynamic-refs", "win-vhdx-dynamic-devdrive"]
# ReFS hosts made by tests/realwin/media/refs.ps1 (4 KiB and 64 KiB plain ReFS, Dev Drive). The "-live"
# containers were never deleted: recover must skip them as live files (scored as live_skipped).
REAL_WINDOWS_REFS = ["win-refs4k-vhdx-dynamic", "win-refs4k-vhd-fixed", "win-refs64k-vhdx-dynamic",
                     "win-refs64k-vhd-dynamic", "win-devdrv-vhdx-dynamic",
                     "win-refs4k-vhdx-live", "win-refs64k-vhdx-live", "win-devdrv-vhdx-live"]
# Repair of a container file present in place but partly encrypted: the container is cut out of the
# case's host image with its true runlist, encrypted with each pattern (tests/gen/encrypt_stripes.py)
# and repaired. Pattern classes follow research/intermittent-encryption.md.
REPAIR_PATTERNS = [
    "head:4K", "head:1M", "head:8M+footer:512", "head-half",
    "dot:64:256", "dot:4K:64K", "dot:1M:2M", "dot:1M:4M", "hybrid:5000:64:128",
    "smart:1M:20", "blocks:1M:8:10", "spread:4:1M", "grid:100:64K", "growing:1M",
    "tiered:1M:16M", "random:64K:0.1", "random:1M:0.25", "head-percent:60:8M",
]
REPAIR = {
    "hyperv-10frag": REPAIR_PATTERNS,
    "8frag-32M-blocks": REPAIR_PATTERNS,
    "real-1": REPAIR_PATTERNS,
}
# VHDX structure damage beyond the BAT (repair --write-container): ranges overwritten with random
# bytes; "meta" stands for the metadata region's offset. The repaired copy must pass `qemu-img check`
# and its guest must mount.
STRUCT_DAMAGE = {
    "file-identifier": [(0, 8)],
    "header-1": [(64 << 10, 4096)],
    "both-headers": [(64 << 10, 4096), (128 << 10, 4096)],
    "region-table-1": [(192 << 10, 64 << 10)],
    "both-region-tables": [(192 << 10, 128 << 10)],
    "metadata-table": [("meta", 64 << 10)],
    "metadata-region": [("meta", 1 << 20)],
    "everything-but-bat": [(0, 320 << 10), ("meta", 1 << 20)],
    "everything+bat-head": [(0, 320 << 10), ("meta", 1 << 20), ("bat", 64)],
}
STRUCT_REPAIR = ("hyperv-10frag", "vhdx-contiguous")
PLUGIN = {"vhdx": "vhdx", "vhd": "vhd", "vhd-fixed": "vhd", "vmdk": "vmdk", "qcow2": "qcow2", "vdi": "vdi"}
IMG = os.environ.get("AMANECER_TEST_IMAGE", "amanecer-test")
KEEP = os.environ.get("AMANECER_KEEP") == "1"


def pkw(T):
    """Extra reconstruct()/file_layout() arguments a case needs: the synthetic key of an encrypted qcow2."""
    return {"secrets": [T["passphrase"].encode()]} if T.get("passphrase") else {}


def plugin(T):
    return importlib.import_module(f"amanecer.containers.{PLUGIN[T.get('format', 'vhdx')]}.plugin")


def docker(args, work):
    return subprocess.run(["docker", "run", "--rm", "--privileged", "--device", "/dev/fuse", "--network", "none",
                           "-v", f"{work}:/w", "-v", f"{HERE}/gen:/gen:ro", "-v", f"{ROOT}:/src:ro", IMG] + args,
                          capture_output=True, text=True)


class MemImage:
    """An image held in memory (derived variants: no second multi-GB file on disk)."""

    def __init__(self, data, path):
        self.b, self.size, self.path = data, len(data), path

    def read(self, o, n):
        if n <= 0:
            return b""
        if o < 0:
            return bytes(n)
        d = self.b[o:o + n]
        return bytes(d) + bytes(n - len(d))

    def find_all(self, needle, align=1, start=0, end=None):
        end = self.size if end is None else min(end, self.size)
        i = self.b.find(needle, start, end)
        while i >= 0:
            if i % align == 0:
                yield i
            i = self.b.find(needle, i + 1, end)

    def close(self):
        pass

    def __enter__(self):
        return self

    def __exit__(self, *a):
        pass


def capacity_of(size):
    """R = largest power of two below 75% of the image (what a fake drive's real flash size would be)."""
    R = 64 * MiB
    while R * 2 <= size * 3 // 4:
        R *= 2
    return R


_WRAP = {}


def wrap_image(cdir):
    """The host as a wrapping counterfeit medium would hold it. Each physical slot keeps the last write
    to any address aliasing it. The container (after its parent, for a chain) was the last large write
    (generator order) and was written front to back, zero blocks included (cp --sparse=never): its
    blocks win, a later file offset over an earlier one. Elsewhere the higher non-zero alias stands in
    for "later"."""
    if cdir in _WRAP:
        return _WRAP[cdir]
    _WRAP.clear()
    H = open(os.path.join(cdir, "host.raw"), "rb").read()
    R = capacity_of(len(H))
    runs = []
    for nm in ("truth-runlist-parent.json", "truth-runlist.json"):
        pth = os.path.join(cdir, nm)
        if os.path.exists(pth):
            runs += sorted((e["file_offset"], e["host_offset"], e["length"]) for e in json.load(open(pth)))
    vhd = [(h, h + n) for _f, h, n in runs]
    in_vhd = lambda x: any(a <= x < b for a, b in vhd)
    phys = bytearray(H[:R])
    owner = [in_vhd(o) for o in range(0, R, 4096)]
    for k in range(R, len(H), R):
        seg = H[k:k + R]
        for o in range(0, len(seg), 4096):
            b = seg[o:o + 4096]
            if not owner[o // 4096] and not in_vhd(k + o) and b.count(0) != len(b):
                phys[o:o + len(b)] = b
    for _f, h, n in runs:                   # in the order the container was written
        for x in range(h, h + n, 4096):
            m = min(4096, h + n - x)
            phys[x % R:x % R + m] = H[x:x + m]
    n = len(H)
    del H
    out = bytearray()
    while len(out) < n:
        out += phys
    del out[n:]
    _WRAP[cdir] = MemImage(out, os.path.join(cdir, "host-wrap.raw"))
    return _WRAP[cdir]


class ZeroPast:
    """A discarding counterfeit medium: bytes past R read as zeros."""

    def __init__(self, inner, R):
        self.inner, self.R, self.size, self.path = inner, R, inner.size, inner.path.replace("host.raw", "host-discard.raw")

    def read(self, o, n):
        if o >= self.R:
            return bytes(n)
        b = self.inner.read(o, min(n, self.R - o))
        return b + bytes(n - len(b))

    def find_all(self, needle, align=1, start=0, end=None):
        yield from self.inner.find_all(needle, align, start, min(end or self.size, self.R))

    def close(self):
        self.inner.close()

    def __enter__(self):
        return self

    def __exit__(self, *a):
        self.close()


def open_variant(cdir, variant):
    """The image for a variant. Only host.raw (and host-nomft.raw if the generator kept it) exist on
    disk; the MFT-wiped, discarding and wrapping variants are derived views."""
    path = os.path.join(cdir, variant)
    if os.path.exists(path):
        return Image(path)
    base = Image(os.path.join(cdir, "host.raw"))
    if variant == "host-nomft.raw":
        recs = json.load(open(os.path.join(cdir, "nomft-records.json")))
        v = Overwritten(base, [(r, 1024) for r in recs], zeros=True)
        v.path = path
        return v
    if variant == "host-discard.raw":
        return ZeroPast(base, capacity_of(base.size))
    if variant == "host-wrap.raw":
        base.close()
        return wrap_image(cdir)
    raise FileNotFoundError(path)


def variant_exists(cdir, variant):
    if os.path.exists(os.path.join(cdir, variant)):
        return True
    if variant not in ("host-nomft.raw", "host-discard.raw", "host-wrap.raw") or \
            not os.path.exists(os.path.join(cdir, "host.raw")):
        return False
    return variant != "host-nomft.raw" or os.path.exists(os.path.join(cdir, "nomft-records.json"))


OLDER = []      # (path, status) extracted as their first-state version (see extracted_files), per run
CU_LAST = [0, 0]  # last extracted_files call: files labelled "complete (unchecked)", and how many were wrong


def extracted_files(res, T, det, out):
    """(set of truth paths recovered byte-exact by direct extraction, files labelled intact but wrong)."""
    d = os.path.join(out, "files")
    shutil.rmtree(d, ignore_errors=True)
    try:
        got = guestfiles.extract(res, T["partition_offset"], d, det)
    except Exception:
        return set(), 0
    names = {k.lower(): h for k, h in T["files"].items()}
    before = {k.lower(): h for k, h in T.get("files_before", {}).items()}
    good, false_intact = set(), 0
    CU_LAST[:] = [0, 0]
    for g in got:
        if not g.get("file"):
            continue                    # not written (error recorded in the list)
        k = g["path"].lower().lstrip("/")
        h = names.get(k)
        hx = hashlib.sha256(open(g["file"], "rb").read()).hexdigest()
        ok = bool(h) and hx == h
        if ok:
            good.add(k)
        # A byte-exact copy of the file's first state (a chain's parent, or before an unreplayed log)
        # is an older version, not damage: counted apart, never as recovered and never as false-intact.
        older = bool(h) and not ok and before.get(k) == hx
        if older:
            OLDER.append((k, g["status"]))
        # false-intact counts every "intact*" status (intact, intact (checksums), intact (resident))
        bad = bool(h) and not ok and not older and g["status"].split()[0] == "intact"
        false_intact += bad
        if g["status"].startswith("complete"):
            CU_LAST[0] += 1
            CU_LAST[1] += bool(h) and not ok and not older
        if bad and os.environ.get("AMANECER_SHOW_FI") == "1":
            print("   false-intact:", k, g["status"], flush=True)
    if not KEEP:
        shutil.rmtree(d, ignore_errors=True)
    return good, false_intact


def older_counts():
    """Older-version files, split by whether the tool said so: `older_version_labelled` carry the
    status 'intact (older version)'; `older_version_unlabelled` were called plain intact (the tool
    could not know, e.g. the header naming the log is gone too); others had a weaker status."""
    best = {}
    for k, st in OLDER:
        best[k] = st if st == "intact (older version)" else best.get(k, st)
    lab = sum(st == "intact (older version)" for st in best.values())
    unl = sum(st != "intact (older version)" and st.split()[0] == "intact" for st in best.values())
    return dict(older_version_intact=lab + unl, older_version_labelled=lab, older_version_unlabelled=unl,
                older_version_other=len(best) - lab - unl)


def extracted_score(res, T, det, out, detail=False):
    good, fi = extracted_files(res, T, det, out)
    return (len(good), fi) if detail else len(good)


def _truth_layer(img, cdir, T, runlist, inner=0):
    rl = json.load(open(os.path.join(cdir, runlist)))
    ext = []
    for e in rl:
        a, n, h = e["file_offset"] - inner, e["length"], e["host_offset"]
        if a < 0:                                  # the part of an archive before the container
            n, h, a = n + a, h - a, 0
        if n > 0:
            ext.append(Extent(a, n, h, "truth"))
    fm = FileMap(img, ext)
    size = max(e.file_end for e in fm.extents)
    L = plugin(T).file_layout(fm.read, size, **pkw(T))
    return None if L is None else Result(0, L, fm, size)


def truth_result(img, cdir, T):
    r = _truth_layer(img, cdir, T, "truth-runlist.json", T.get("inner_offset", 0))
    if r is None or "chain" not in T:
        return r
    p = _truth_layer(img, cdir, T, "truth-runlist-parent.json")
    return chain.ChainResult([(r, "child", "top")] + ([(p, "parent", "truth")] if p else []))


def true_header(cdir, T):
    """Host offset where the (top) container starts."""
    inner = T.get("inner_offset", 0)
    if T.get("format") == "vhd-fixed":
        inner = T["container_size"] - 512        # a fixed VHD is found by its footer
    for e in json.load(open(os.path.join(cdir, "truth-runlist.json"))):
        if e["file_offset"] <= inner < e["file_offset"] + e["length"]:
            return e["host_offset"] + inner - e["file_offset"]
    return None


def chain_of(res, pool, p, img, vol, h):
    """Like `amanecer recover`: merge a recovered child with its parent found among `pool`, after
    reassembling the child again with the guest read through the parent."""
    _res, layers = chain.reassemble_child(
        lambda **kw: p.reconstruct(img, h, free_map(vol), vol.boot.cluster if vol else 4096, log=lambda *x: None,
                                   host_limit=usable_end(vol), hint=runlist_hints_at(vol, img, h), **kw),
        res, pool)
    return chain.ChainResult(layers)


def capacity_oracle(cdir, T, R, mode="discard"):
    """Files a perfect mapping recovers byte-exact from the counterfeit medium (direct extraction)."""
    inner = Image(os.path.join(cdir, "host.raw")) if mode == "discard" else wrap_image(cdir)
    with CappedImage(inner, R, mode) as img:
        res = truth_result(img, cdir, T)
        if res is None:
            return 0
        cap = capacity.CapacityReport(img.size, R, mode)
        return extracted_score(res, T, cap, os.path.join(cdir, f"out-cap-oracle-{mode}"))


def verify(cdir, out, work):
    r = docker(["python3", "/gen/verify.py", f"/w/{os.path.basename(cdir)}/{os.path.basename(out)}/guest.raw",
                f"/w/{os.path.basename(cdir)}/truth.json"], work)
    return json.loads(r.stdout.strip().splitlines()[-1]) if r.stdout.strip() else {"error": r.stderr[-300:]}


def oracle(cdir, T, work):
    """Files recoverable with a perfect mapping (upper bound, given overwrites)."""
    with Image(os.path.join(cdir, "host.raw")) as img:
        res = truth_result(img, cdir, T)
        if res is None:
            return dict(correct=0, total=len(T["files"]), note="container metadata destroyed on the host")
        out = os.path.join(cdir, "out-oracle")
        os.makedirs(out, exist_ok=True)
        export.write_virtual_disk(res, os.path.join(out, "guest.raw"))
        ext = extracted_score(res, T, None, out)
    score = verify(cdir, out, work)
    score["extracted_correct"] = ext
    if not KEEP:
        shutil.rmtree(out, ignore_errors=True)
    return score


def run_variant(cdir, name, variant, T, R, work):
    p = plugin(T)
    t0 = time.time()
    with open_variant(cdir, variant) as raw:
        vol = host_volume(raw, None)
        img, det = raw, None
        if "discard" in variant or "wrap" in variant:
            det = capacity.detect(raw, allocated(vol, raw.size) if vol else None)
            if det.real_capacity:
                img = CappedImage(raw, det.real_capacity, det.mode if det.mode == "wrap" else "discard")
        # Like `amanecer recover`: every candidate that is not a live file. A guest file counts as
        # recovered if any reconstruction yields it byte-exact. False-intact is counted on the
        # reconstruction whose header lies where the true container started (other VMs on the host
        # legitimately hold other files with the same names).
        hits = [h for h, _ in p.find(img) if not is_live(vol, h)]
        if not hits:
            return dict(correct=0, total=len(T["files"]), note=f"no {p.NAME} header stored",
                        **({"capacity_mode": det.mode, "capacity_detected": det.real_capacity} if det else {}))
        true_h = true_header(cdir, T)
        cap = getattr(img, "capacity", None)
        out = os.path.join(cdir, "out-" + variant.split(".")[0])
        os.makedirs(out, exist_ok=True)
        good, false_intact, res, cu = set(), 0, None, [0, 0]
        OLDER.clear()
        is_true = lambda h: true_h is not None and (h == true_h or (cap and h % cap == true_h % cap))
        recs = {}
        for h in hits:
            hint = runlist_hints_at(vol, img, h)
            r = p.reconstruct(img, h, free_map(vol), vol.boot.cluster if vol else 4096,
                              log=lambda *x: None, host_limit=usable_end(vol), hint=hint, **pkw(T))
            ccli._name_from_hint(r, hint)
            recs[h] = r
            if "chain" in T:
                continue                    # scored below, merged with its parent
            g, fi = extracted_files(r, T, det, out)
            good |= g
            if is_true(h) or res is None:
                false_intact, res = (fi if is_true(h) else false_intact), r
                cu = list(CU_LAST) if is_true(h) else cu
        chain_layers = None
        if "chain" in T:
            # the guest of the true child, merged with whatever parent was found among the recovered
            th = next((h for h in recs if is_true(h)), None)
            if th is None:
                return dict(correct=0, total=len(T["files"]), note="child container header not found")
            cres = chain_of(recs[th], list(recs.values()), p, img, vol, th)
            good, false_intact = extracted_files(cres, T, det, out)
            cu = list(CU_LAST)
            chain_layers = [(lab, how) for _r, lab, how in cres.layers]
            res = cres.top
            top = cres
        else:
            top = res
        extra_scores = special_scores(img, vol, p, T, det, out, true_h, is_true, recs)
        # (disk budget: a container claimed larger than twice the host is not written; it cannot be identical)
        csha = export.write_container(res, os.path.join(out, "recovered.bin")) \
            if res.file_size <= 2 * img.size else f"not written: {res.file_size} bytes claimed"
        export.write_virtual_disk(top, os.path.join(out, "guest.raw"))
        export.write_report(res, os.path.join(out, "report.json"))
        ext = len(good)
    score = verify(cdir, out, work)
    score["extracted_correct"] = ext
    score["false_intact"] = false_intact
    score.update(older_counts())
    score["complete_unchecked"], score["complete_unchecked_wrong"] = cu
    if det is not None:
        score.update(capacity_detected=det.real_capacity, capacity_true=R, capacity_mode=det.mode)
    score.update(container_identical=(csha == T.get("container_sha256", T.get("vhdx_sha256"))),
                 fragments_true=len(T["fragments"]), fragments_found=len(res.fragments),
                 seconds=round(time.time() - t0, 1), notes=res.notes[:5])
    if chain_layers is not None:
        score["chain"] = chain_layers
    score.update(extra_scores)
    if res.layout.details.get("log_replay"):
        score["log_replay"] = {k: v for k, v in res.layout.details["log_replay"].items() if k != "file_offsets"}
    if not KEEP:
        for f in ("guest.raw", "recovered.bin"):
            try:
                os.remove(os.path.join(out, f))
            except FileNotFoundError:
                pass
    return score


def special_scores(img, vol, p, T, det, out, true_h, is_true, recs):
    """Scores beyond the active guest: an internal snapshot's guest (qcow2-snap), and an encrypted
    image reassembled without its key (must locate the container and call no file intact)."""
    sc = {}
    th = next((h for h in recs if is_true(h)), None)
    if th is None:
        return sc
    rec = lambda **kw: p.reconstruct(img, th, free_map(vol), vol.boot.cluster if vol else 4096, log=lambda *x: None,
                                     host_limit=usable_end(vol), hint=runlist_hints_at(vol, img, th), **kw)
    if T.get("snapshot"):
        r = rec(snapshot=T["snapshot"]["id"], **pkw(T))
        T2 = {k: v for k, v in T.items() if k != "files_before"}
        T2["files"] = T["files_before"]
        g, fi = extracted_files(r, T2, det, out)
        sha = export.write_virtual_disk(r, os.path.join(out, "snapshot-guest.raw"))
        os.remove(os.path.join(out, "snapshot-guest.raw"))
        sc.update(snapshot_extracted=len(g), snapshot_total=len(T2["files"]), snapshot_false_intact=fi,
                  snapshot_guest_identical=sha == T["snapshot"]["guest_disk_sha256"],
                  snapshots_reported=[s["name"] for s in r.layout.details.get("snapshots", [])])
    if T.get("passphrase"):
        r = rec()
        g, fi = extracted_files(r, T, det, out)
        sc.update(nokey_extracted=len(g), nokey_false_intact=fi, nokey_guest_volumes=len(r.guest_volumes),
                  nokey_container_located=r.header_host == th, nokey_encryption=r.layout.details.get("encryption"),
                  nokey_decrypted=r.layout.details.get("decrypted"))
    return sc


# -- VMDK descriptor sets (several files) ---------------------------------------------------------
def _set_desc_host(e):
    return e["resident_at"] if not e["runlist"] else e["runlist"][0]["host_offset"]


def set_truth(img, T, grp="child"):
    """The true set: its descriptor read where it lies on the host, each extent by its true runlist."""
    from amanecer.containers.vmdk import descriptor as vd, extentset
    ents = T["set"][grp]
    d = vd.read_at(img, _set_desc_host(ents[0]))
    if d is None:
        return None
    stride = extentset._stride(max([img.size] + [e["size"] + MiB for e in ents]))
    ext = [Extent(k * stride + r["file_offset"], r["length"], r["host_offset"], "truth")
           for k, e in enumerate(ents[1:]) for r in e["runlist"]]
    fm = FileMap(img, ext)
    L = extentset.make_layout(d, stride)(fm.read)
    res = Result(0, L, fm, L.file_size)
    res.__class__ = extentset.SetResult
    return res


def set_truth_top(img, T):
    r = set_truth(img, T)
    if r is None or "parent" not in T["set"]:
        return r
    return chain.ChainResult([(r, "child", "top"), (set_truth(img, T, "parent"), "parent", "truth")])


def run_set_variant(cdir, variant, T, work):
    """`amanecer recover` on a host holding a deleted descriptor set (and, for a delta link, its
    deleted parent set): every descriptor is reassembled, the true one scored, merged with its parent."""
    p = importlib.import_module("amanecer.containers.vmdk.plugin")
    t0 = time.time()
    with open_variant(cdir, variant) as img:
        vol = host_volume(img, None)
        true_h = _set_desc_host(T["set"]["child"][0])
        hits = [h for h, sm in p.find(img) if sm.startswith("descriptor")]
        if true_h not in hits:
            return dict(correct=0, total=len(T["files"]), note="descriptor not found")
        out = os.path.join(cdir, "out-" + variant.split(".")[0])
        os.makedirs(out, exist_ok=True)
        recs = {}
        for h in hits:
            recs[h] = p.reconstruct(img, h, free_map(vol), vol.boot.cluster if vol else 4096, log=lambda *x: None,
                                    host_limit=usable_end(vol), hint=runlist_hints_at(vol, img, h))
        res = recs[true_h]
        top = res
        if "parent" in T["set"]:
            top = chain_of(res, list(recs.values()), p, img, vol, true_h)
            res = top.top
        good, fi = extracted_files(top, T, None, out)
        cu = list(CU_LAST)
        want = {e["name"]: e["sha256"] for e in T["set"]["child"][1:]}
        same = 0
        for _k, orig, _name, base, size in res.extent_files():
            same += hashlib.sha256(res.fmap.read(base, size)).hexdigest() == want.get(os.path.basename(orig))
        export.write_virtual_disk(top, os.path.join(out, "guest.raw"))
        score = verify(cdir, out, work)
        os.remove(os.path.join(out, "guest.raw"))
        score.update(extracted_correct=len(good), false_intact=fi, complete_unchecked=cu[0],
                     complete_unchecked_wrong=cu[1], extents_identical=f"{same}/{len(want)}",
                     descriptors_found=len(hits), sparse_headers=res.layout.details.get("sparse_headers"),
                     chain=[(lab, how) for _r, lab, how in top.layers] if hasattr(top, "layers") else None,
                     seconds=round(time.time() - t0, 1), notes=res.notes[:5])
    return score


def run_set_case(name, cdir, T, work, results):
    n = len(T["files"])
    with Image(os.path.join(cdir, "host.raw")) as img:
        res = set_truth_top(img, T)
        out = os.path.join(cdir, "out-oracle")
        os.makedirs(out, exist_ok=True)
        export.write_virtual_disk(res, os.path.join(out, "guest.raw"))
        ext = extracted_score(res, T, None, out)
    orc = verify(cdir, out, work)
    orc["extracted_correct"] = ext
    shutil.rmtree(out, ignore_errors=True)
    results[f"{name}/oracle"] = orc
    print(f"{name:20s} {'ORACLE':16s} files {orc.get('correct')}/{n} mounted, {ext}/{n} extracted", flush=True)
    for variant in ("host-nomft.raw", "host.raw"):
        if not variant_exists(cdir, variant):
            continue
        sc = run_set_variant(cdir, variant, T, work)
        results[f"{name}/{variant}"] = sc
        print(f"{name:20s} {variant:16s} files {sc.get('correct')}/{n} mounted, {sc.get('extracted_correct')}/{n} "
              f"extracted  extents identical {sc.get('extents_identical')}  false-intact {sc.get('false_intact')}  "
              f"complete-unchecked {sc.get('complete_unchecked')} (wrong {sc.get('complete_unchecked_wrong')})  "
              f"{sc.get('seconds')}s  {sc.get('note', '')}", flush=True)


# -- headerless guest recovery -------------------------------------------------------------------
class Overwritten:
    """A read-only view of an image with some ranges replaced by seeded random bytes (as if written
    over after the deletion). Used to destroy a container's own metadata without a second image file."""

    def __init__(self, inner, ranges, seed=0, zeros=False):
        import random
        R = random.Random(seed)
        self.inner, self.size, self.path = inner, inner.size, inner.path
        self.patches = sorted((h, bytes(n) if zeros else R.randbytes(n)) for h, n in ranges if n > 0)

    def read(self, offset, length):
        b = bytearray(self.inner.read(offset, length))
        for h, data in self.patches:
            a, e = max(h, offset), min(h + len(data), offset + length)
            if a < e:
                b[a - offset:e - offset] = data[a - h:e - h]
        return bytes(b)

    def find_all(self, needle, align=1, start=0, end=None):
        for x in self.inner.find_all(needle, align, start, end):
            if not any(h - len(needle) < x < h + len(d) for h, d in self.patches):
                yield x

    def close(self):
        if hasattr(self.inner, "close"):
            self.inner.close()

    def __enter__(self):
        return self

    def __exit__(self, *a):
        self.close()


def true_layout(cdir, T):
    """The container's true block layout: saved by the generator, or parsed from the clean host image."""
    tb = os.path.join(cdir, "truth-blocks.json")
    if os.path.exists(tb):
        b = json.load(open(tb))
        blocks = {int(k): v for k, v in b["blocks"].items()}
        return Layout("vhdx", b["virtual_size"], b["block_size"], blocks, T["container_size"], metadata_end=4 * MiB)
    for v in ("host.raw", "host-nomft.raw"):
        if variant_exists(cdir, v):
            with open_variant(cdir, v) as img:
                r = truth_result(img, cdir, T)
                if r is not None:
                    return r.layout
    return None


def runlist_fmap(img, cdir):
    rl = json.load(open(os.path.join(cdir, "truth-runlist.json")))
    return FileMap(img, [Extent(e["file_offset"], e["length"], e["host_offset"], "truth") for e in rl if e["length"]])


def headerless_view(img, cdir, T, L):
    """The host with the container's own metadata destroyed (headers, region tables, block table; for
    VHD also the footer), unless the case already lost it on the host."""
    p = plugin(T)
    true_h = true_header(cdir, T)
    if not any(h == true_h for h, _ in p.find(img)):
        return img, "container metadata already destroyed on the host"
    fm = runlist_fmap(img, cdir)
    meta = L.metadata_end or MiB              # the format's own metadata only (VHD/VMDK data follows closely)
    rng = [(0, meta)]
    if T.get("format") in ("vhd", "vhd-fixed"):
        rng.append((T["container_size"] - 512, 512))
    patches = []
    for f0, n in rng:
        pos = f0
        while pos < f0 + n:
            x = fm.locate(pos)
            if x is None:
                pos += 4096
                continue
            k = min(x.file_end, f0 + n) - pos
            patches.append((x.host_offset + pos - x.file_offset, k))
            pos += k
    return Overwritten(img, patches, seed=7), f"container metadata [0, {meta / MiB:.2f} MiB) overwritten with random bytes"


def run_headerless(cdir, T, work):
    """Oracle (true block table through the true runlist) and amanecer's headerless recovery, on the
    host with the container's MFT record wiped and its metadata destroyed."""
    if "chain" in T:
        return None          # headerless recovery assembles one guest disk; a chain's merged guest has no single layout
    L = true_layout(cdir, T)
    if L is None:
        return None
    t0 = time.time()
    true_res = None
    out = os.path.join(cdir, "out-headerless")
    os.makedirs(out, exist_ok=True)
    with open_variant(cdir, "host-nomft.raw") as raw:
        img, how = headerless_view(raw, cdir, T, L)
        fm = runlist_fmap(img, cdir)
        orc = extracted_score(Result(0, L, fm, T["container_size"]), T, None, os.path.join(cdir, "out-hl-oracle"))
        vol = host_volume(img, None)
        rl = json.load(open(os.path.join(cdir, "truth-runlist.json")))
        kw = pkw(T) if "secrets" in inspect.signature(guestmod.recover_headerless).parameters else {}
        res_all = guestmod.recover_headerless(img, free_map(vol), vol.boot.cluster if vol else 4096,
                                              log=lambda *x: None, host_limit=usable_end(vol), **kw)
        good, fi, fi_any, cu = set(), 0, 0, [0, 0]
        OLDER.clear()
        for r in res_all:
            g, f = extracted_files(r, T, None, out)
            good |= g
            # the reconstruction seeded from the true container's data (NTFS: its MFT record 0; other
            # guests: the volume's primary superblock or boot sector)
            hm = r.layout.details.get("anchor_host", r.layout.details.get("mft0_host"))
            is_true = hm is not None and any(e["host_offset"] <= hm < e["host_offset"] + e["length"] for e in rl)
            fi_any += f
            if is_true:
                fi += f
                cu = [cu[0] + CU_LAST[0], cu[1] + CU_LAST[1]]
                true_res = true_res or r
        score = dict(oracle=orc, extracted_correct=len(good), false_intact=fi, false_intact_any_candidate=fi_any,
                     candidates=len(res_all), total=len(T["files"]), how=how,
                     block_size=[r.layout.details.get("block_size_used") for r in res_all],
                     true_block_size=L.block_size, seconds=round(time.time() - t0, 1),
                     complete_unchecked=cu[0], complete_unchecked_wrong=cu[1],
                     **older_counts())
        if true_res is not None:
            export.write_virtual_disk(true_res, os.path.join(out, "guest.raw"))
    if true_res is not None:
        score["mounted"] = verify(cdir, out, work).get("correct")
    shutil.rmtree(out, ignore_errors=True)
    return score


# -- repair of a partly encrypted container in place ---------------------------------------------
def container_file(cdir, T):
    """The clean container cut out of the host with its true runlist (written once per case)."""
    path = os.path.join(cdir, "container.bin")
    if not os.path.exists(path):
        with open_variant(cdir, "host.raw" if variant_exists(cdir, "host.raw") else "host-nomft.raw") as img:
            fm = runlist_fmap(img, cdir)
            with open(path, "wb") as f:
                for o in range(0, T["container_size"], 8 * MiB):
                    f.write(fm.read(o, min(8 * MiB, T["container_size"] - o)))
    return path


def run_repair(cdir, T, pattern, seed=1):
    """Oracle (the true block table over the encrypted file) and `amanecer repair` on it."""
    L = true_layout(cdir, T)
    clean = container_file(cdir, T)
    enc = os.path.join(cdir, "encrypted.bin")
    shutil.copyfile(clean, enc)
    rs = encrypt_stripes.apply(enc, pattern, seed)
    t0 = time.time()
    try:
        with Image(enc, "raw") as img:                 # the container file itself, not its guest
            fm = FileMap(img, [Extent(0, img.size, 0, "in place")])
            orc = extracted_score(Result(0, L, fm, T["container_size"]), T, None, os.path.join(cdir, "out-rp-oracle"))
            results, ex = repairmod.repair_vhdx(img, log=lambda *x: None)
            if not results:
                results = repairmod.repair_generic(img, log=lambda *x: None)
            good, fi, cu = set(), 0, [0, 0]
            rec_ok = rec_bad = 0
            for r in results:
                g, f = extracted_files(r, T, None, os.path.join(cdir, "out-repair"))
                good |= g
                fi += f
                cu = [cu[0] + CU_LAST[0], cu[1] + CU_LAST[1]]
                if ex and ex.get("block_size") == L.block_size:
                    for b, off in repairmod.recovered_bat(r, ex).items():
                        rec_ok += L.blocks.get(b) == off
                        rec_bad += L.blocks.get(b) != off
            return dict(pattern=pattern, oracle=orc, extracted_correct=len(good), false_intact=fi,
                        complete_unchecked=cu[0], complete_unchecked_wrong=cu[1],
                        total=len(T["files"]), encrypted_bytes=sum(n for _, n in rs),
                        bat_unknown=len(ex["unknown"]) if ex else None, bat_known=len(ex["known"]) if ex else None,
                        bat_recovered_right=rec_ok, bat_recovered_wrong=rec_bad,
                        seconds=round(time.time() - t0, 1))
    finally:
        os.remove(enc)


def run_struct_repair(cdir, T, damage, work):
    """Damage one or more VHDX structures, then `repair --write-container`: qemu-img check on the
    repaired copy, and the guest it holds mounted read-only (verify.py) and extracted."""
    import random
    from amanecer.containers.vhdx import format as vfmt
    clean = container_file(cdir, T)
    with Image(clean, "raw") as img:
        info = vfmt.parse(img.read)
        meta = [r.file_offset for r in info.regions if r.guid == vfmt.METADATA_GUID][0]
        bat = info.bat_offset
    enc = os.path.join(cdir, "damaged.vhdx")
    out = os.path.join(cdir, "out-struct")
    os.makedirs(out, exist_ok=True)
    fixed = os.path.join(out, "repaired.vhdx")
    shutil.copyfile(clean, enc)
    R = random.Random(damage)
    with open(enc, "r+b") as f:
        for o, n in STRUCT_DAMAGE[damage]:
            f.seek({"meta": meta, "bat": bat}.get(o, o))
            f.write(R.randbytes(n))
    t0 = time.time()
    try:
        with Image(enc, "raw") as img:
            results, ex = repairmod.repair_vhdx(img, log=lambda *x: None)
            if not results:
                return dict(damage=damage, note="no guest found")
            res = results[0]
            g, fi = extracted_files(res, T, None, os.path.join(cdir, "out-repair"))
            got = repairmod.write_container(enc, fixed, res, ex, img)
        if got is None:
            return dict(damage=damage, extracted_correct=len(g), false_intact=fi, note="repaired.vhdx not written")
        nrec, rep = got
        rel = f"/w/{os.path.basename(cdir)}/out-struct"
        r = docker(["sh", "-c", f"qemu-img check -f vhdx {rel}/repaired.vhdx > {rel}/check.txt 2>&1; "
                                f"echo $? >> {rel}/check.txt; qemu-img convert -f vhdx -O raw {rel}/repaired.vhdx "
                                f"{rel}/guest.raw"], work)
        chk = open(os.path.join(out, "check.txt")).read().strip().splitlines()
        score = verify(cdir, out, work) if os.path.exists(os.path.join(out, "guest.raw")) else {"error": r.stderr[-300:]}
        return dict(damage=damage, qemu_check_ok=chk[-1] == "0", qemu_check=chk[-2] if len(chk) > 1 else "",
                    mounted=score.get("correct"), extracted_correct=len(g), false_intact=fi,
                    rebuilt={k: rep.get(k) for k in ("file_identifier", "headers", "region_tables", "metadata")
                             if rep.get(k)}, sources=rep.get("metadata_sources"),
                    virtual_size_ok=rep.get("virtual_size") == info.virtual_size,
                    block_size_ok=rep.get("block_size") == info.block_size, total=len(T["files"]),
                    seconds=round(time.time() - t0, 1))
    finally:
        os.remove(enc)
        shutil.rmtree(out, ignore_errors=True)


def main():
    work = os.path.abspath(sys.argv[1])
    names = sys.argv[2:] or list(CASES)
    subprocess.run(["docker", "build", "-q", "-t", IMG, f"{HERE}/gen"], check=True, capture_output=True)
    rpath = os.path.join(work, "results.json")
    results = json.load(open(rpath)) if os.path.exists(rpath) else {}
    for name in names:
        cdir = os.path.join(work, name)
        if not os.path.exists(os.path.join(cdir, "truth.json")):
            if name not in CASES:
                print(name, "skipped: externally built case not present in WORKDIR (see tests/realwin)", flush=True)
                continue
            spec = CASES[name]
            script = "/gen/make_real_case.py" if spec.startswith("real:") else "/gen/make_case.py"
            r = docker(["python3", script, "--out", f"/w/{name}"] + spec.replace("real:", "").split(), work)
            print(name, "built:", r.stdout.strip() or r.stderr.strip()[-600:], flush=True)
            if not os.path.exists(os.path.join(cdir, "truth.json")):
                continue
            if os.path.exists(os.path.join(cdir, "nomft-records.json")):     # derived on the fly instead
                os.remove(os.path.join(cdir, "host-nomft.raw"))
        T = json.load(open(os.path.join(cdir, "truth.json")))
        n = len(T["files"])
        if T.get("cross_check"):
            print(f"{name:20s} generator cross-check: {T['cross_check']}", flush=True)
            results[f"{name}/cross_check"] = T["cross_check"]
        if T.get("set"):
            run_set_case(name, cdir, T, work, results)
            json.dump(results, open(rpath, "w"), indent=1)
            continue
        if T.get("live_container"):
            with Image(os.path.join(cdir, "host.raw")) as raw:
                vol = host_volume(raw, None)
                p = plugin(T)
                th = true_header(cdir, T)
                found = [h for h, _ in p.find(raw)]
                s = dict(header_found=th in found, live_skipped=bool(vol) and is_live(vol, th),
                         host_fs=getattr(vol, "kind", None) if vol else None)
            results[f"{name}/live"] = s
            print(f"{name:20s} {'LIVE':16s} header found {s['header_found']}  skipped as live {s['live_skipped']}",
                  flush=True)
            json.dump(results, open(rpath, "w"), indent=1)
            continue
        orc = oracle(cdir, T, work)
        print(f"{name:20s} {'ORACLE':16s} files {orc.get('correct')}/{orc.get('total')} mounted, "
              f"{orc.get('extracted_correct')}/{orc.get('total')} extracted  (perfect mapping)", flush=True)
        results[f"{name}/oracle"] = orc
        R = capacity_of(os.path.getsize(os.path.join(cdir, "host.raw")))
        for mode in ("discard", "wrap"):
            corc = capacity_oracle(cdir, T, R, mode)
            print(f"{name:20s} {'ORACLE-' + mode:16s} files {corc}/{n} extracted, {R // MiB} MiB {mode} medium",
                  flush=True)
            results[f"{name}/oracle-{mode}"] = dict(correct=corc, total=n, real_capacity=R)
        variants = os.environ.get("AMANECER_VARIANTS", "host-nomft.raw,host.raw,host-discard.raw,host-wrap.raw")
        for variant in variants.split(","):
            if not variant_exists(cdir, variant):
                continue
            s = run_variant(cdir, name, variant, T, R, work)
            results[f"{name}/{variant}"] = s
            line = f"{name:20s} {variant:16s} files {s.get('correct')}/{n} mounted"
            if "extracted_correct" in s:
                line += (f", {s['extracted_correct']}/{n} extracted  identical={s['container_identical']}  "
                         f"fragments {s['fragments_found']}/{s['fragments_true']}  false-intact {s['false_intact']}  "
                         f"complete-unchecked {s.get('complete_unchecked')} (wrong {s.get('complete_unchecked_wrong')})  {s['seconds']}s")
            else:
                line += "  " + s.get("note", "")
            if s.get("capacity_mode"):
                line += f"  capacity {s['capacity_mode']} {(s.get('capacity_detected') or 0) // MiB} MiB"
            print(line, flush=True)
        _WRAP.clear()
        if os.environ.get("AMANECER_HEADERLESS", "1") == "1" and variant_exists(cdir, "host-nomft.raw"):
            s = run_headerless(cdir, T, work)
            if s is not None:
                results[f"{name}/headerless"] = s
                print(f"{name:20s} {'HEADERLESS':16s} files {s['extracted_correct']}/{n} extracted (oracle "
                      f"{s['oracle']}), {s.get('mounted')}/{n} mounted, false-intact {s['false_intact']} "
                      f"complete-unchecked {s.get('complete_unchecked')} (wrong {s.get('complete_unchecked_wrong')}) "
                      f"(any candidate {s['false_intact_any_candidate']}), older version {s.get('older_version_labelled', 0)} labelled / "
                      f"{s.get('older_version_unlabelled', 0)} unlabelled, "
                      f"{s['candidates']} candidate(s), "
                      f"block {s['block_size']} (true {s['true_block_size']}), {s['seconds']}s  [{s['how']}]",
                      flush=True)
        if os.environ.get("AMANECER_REPAIR", "1") == "1" and name in REPAIR:
            for pat in REPAIR[name]:
                s = run_repair(cdir, T, pat)
                results[f"{name}/repair/{pat}"] = s
                print(f"{name:20s} REPAIR {pat:22s} files {s['extracted_correct']}/{n} (oracle {s['oracle']})  "
                      f"false-intact {s['false_intact']}  complete-unchecked {s.get('complete_unchecked')} "
                      f"(wrong {s.get('complete_unchecked_wrong')})  BAT known {s['bat_known']} unknown {s['bat_unknown']} "
                      f"recovered {s['bat_recovered_right']} right / {s['bat_recovered_wrong']} wrong  "
                      f"{s['seconds']}s", flush=True)
            try:
                os.remove(os.path.join(cdir, "container.bin"))
            except FileNotFoundError:
                pass
        if os.environ.get("AMANECER_STRUCT", "1") == "1" and name in STRUCT_REPAIR:
            for dmg in STRUCT_DAMAGE:
                s = run_struct_repair(cdir, T, dmg, work)
                results[f"{name}/struct-repair/{dmg}"] = s
                print(f"{name:20s} STRUCT {dmg:22s} qemu-img check {'ok' if s.get('qemu_check_ok') else 'FAILED'}  "
                      f"mounted {s.get('mounted')}/{n}  extracted {s.get('extracted_correct')}/{n}  "
                      f"false-intact {s.get('false_intact')}  vsize {'ok' if s.get('virtual_size_ok') else 'WRONG'}  "
                      f"rebuilt {s.get('rebuilt')}  {s.get('note', '')}", flush=True)
            try:
                os.remove(os.path.join(cdir, "container.bin"))
            except FileNotFoundError:
                pass
        json.dump(results, open(rpath, "w"), indent=1)
        if os.environ.get("AMANECER_DROP_HOSTS") == "1":   # disk budget: rebuildable from the generator
            for v in ("host.raw", "host-nomft.raw"):
                try:
                    os.remove(os.path.join(cdir, v))
                except FileNotFoundError:
                    pass


if __name__ == "__main__":
    main()
