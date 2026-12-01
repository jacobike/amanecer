"""Deleted-file recovery inside a guest or host file system (`amanecer undelete`, `recover --deleted`).

Each file system module (ntfs.py, ext4.py, xfs.py, fat.py, refs.py) offers
  allocation(vol)  -> Allocation      what the volume marks in use *now* (bitmap / FAT / free-space tree)
  deleted(vol)     -> [DeletedFile]   files whose metadata says they were deleted, with whatever
                                      placement and name survive
and this module turns them into verdicts with the same statuses as fs/files.py, plus extraction.

A deleted file's placement is evidence from stale metadata. Where the file system now marks any of
those clusters in use (reallocated to another file) those bytes are counted as `overwritten`: the
file is then `partial` (or `damaged` when a content check fails) and never `intact`, unless the
file's own checksums cover every byte and pass (`intact (checksums)`). Placement that is assumed
rather than recorded (FAT/exFAT contiguous-cluster assumption, a size rebuilt from extent lengths)
is never `intact` without a whole-content checksum: at best `complete (unchecked)`.
"""
from __future__ import annotations

import os
import re
from dataclasses import dataclass, field


@dataclass
class DeletedFile:
    path: str
    size: int
    extents: list                         # [(file offset, length, volume byte offset or None)]
    resident: bytes | None = None
    source: str = ""                      # where the evidence came from: "mft", "i30-slack", "inode", "journal", ...
    ident: str = ""                       # record / inode number
    notes: list = field(default_factory=list)
    assumed: bool = False                 # placement or size assumed, not recorded
    name_only: bool = False               # a name with no located content (index slack, reused record)


class Allocation:
    """Clusters marked in use now: bit c of `bitmap` covers [origin + c*unit, origin + (c+1)*unit)."""

    def __init__(self, origin: int, unit: int, bitmap: bytes, nunits: int):
        self.origin, self.unit, self.bm, self.n = origin, unit, bytes(bitmap), nunits

    def used(self, c: int) -> bool:
        return 0 <= c < self.n and (c >> 3) < len(self.bm) and bool(self.bm[c >> 3] >> (c & 7) & 1)

    def allocated_bytes(self, voff: int, n: int) -> int:
        """Bytes of [voff, voff+n) that lie in clusters marked in use."""
        if n <= 0:
            return 0
        u = self.unit
        c0, c1 = (voff - self.origin) // u, (voff + n - 1 - self.origin) // u
        tot = 0
        # A stale record can name a range of any length; no cluster past the map is in use.
        for c in range(max(c0, 0), min(c1, self.n - 1) + 1):
            if self.used(c):
                lo, hi = max(voff, self.origin + c * u), min(voff + n, self.origin + (c + 1) * u)
                tot += max(0, hi - lo)
        return tot

    def free_ranges(self):
        """[(volume byte offset, length)] of runs of clusters marked free, in order."""
        out = []
        nb = (self.n + 7) // 8
        bm = self.bm[:nb]
        tail = self.n > len(bm) * 8          # clusters past the end of the bitmap read as free
        # whole bytes of 0x00 (all free) and 0xFF (all used) are taken a run at a time
        for m in re.finditer(rb"\x00+|[^\x00\xff]", bm):
            if bm[m.start()] == 0:
                out.append((m.start() * 8, min(m.end() * 8, self.n)))
                continue
            x, base = bm[m.start()], m.start() * 8
            for k in range(8):
                if not x >> k & 1 and base + k < self.n:
                    out.append((base + k, base + k + 1))
        if tail:
            out.append((len(bm) * 8, self.n))
        merged = []
        for a, b in out:
            if merged and merged[-1][1] == a:
                merged[-1][1] = b
            else:
                merged.append([a, b])
        return [(self.origin + a * self.unit, (b - a) * self.unit) for a, b in merged]


def _module(kind: str):
    from . import ext4, fat, ntfs, refs, xfs
    return {"ntfs": ntfs, "ext4": ext4, "xfs": xfs, "fat12": fat, "fat16": fat, "fat32": fat, "exfat": fat,
            "refs": refs}[kind]


def scan(vread, offset: int):
    """(volume, [DeletedFile], Allocation) for the file system at `offset` of the byte source."""
    from .. import ntfs, refs
    from ..guest import open_volume
    if refs.parse_boot(vread(offset, 512), offset):
        vol = refs.RefsVolume(vread, offset)
    else:
        vol = open_volume(vread, offset)
    m = _module(vol.kind)
    if vol.kind == "ntfs" and ntfs.rust_selected():
        native = m.scan_native(vol)
        if native is not None:
            files, alloc = native
            return vol, files, alloc
    alloc = m.allocation(vol)
    return vol, m.deleted(vol, alloc), alloc


@dataclass
class DeletedVerdict:
    path: str
    size: int
    located: float          # share of the size with a recorded or assumed location
    overwritten: float      # share whose clusters are now allocated (to another file or metadata)
    checks_failed: list
    status: str
    source: str
    ident: str
    assumed: bool
    notes: list


def content_checks(vread, name: str, size: int, exts):
    """(fails, head_checked, tail_checked, whole_ok) for content at exts, by the file's extension;
    whole_ok is True when the file's own checksums or a structure walk over all of it pass."""
    from ...core.signatures import MAGIC, TAIL, TEXT, is_text
    from ..files import _tiles, extent_checksums
    fails, head_c, tail_c, whole = [], False, False, False
    base = name.rsplit("/", 1)[-1]
    ext = base.rsplit(".", 1)[-1].lower() if "." in base else ""
    first = next((h for v, ln, h in exts if v == 0 and h is not None), None)
    if first is not None and size:
        head = vread(first, min(512, size))
        if ext in MAGIC:
            head_c = True
            if not any(head.startswith(s) for s in MAGIC[ext]):
                fails.append("signature")
        if ext in TEXT and not is_text(head):
            fails.append("text")
    if ext in ("png", "zip", "docx", "xlsx", "pptx", "odt", "jar") and size and _tiles(exts, size) and not fails:
        valid, whole = extent_checksums(vread, exts, size, ext)
        if not valid:
            fails.append("checksum")
    if ext in TAIL and size > TAIL[ext][0]:
        win, marker = TAIL[ext]
        endv = size - win
        for vb, ln, vh in exts:
            if vh is not None and vb <= endv < vb + ln:
                tail_c = True
                if marker not in vread(vh + endv - vb, win):
                    fails.append("end-marker")
                break
    return fails, head_c, tail_c, whole


def verdict(vread, f: DeletedFile, alloc: Allocation | None) -> DeletedVerdict:
    from ..ntfs import rust_selected
    from ..files import ZERO_SLACK
    size = f.size
    if rust_selected():
        from amanecer_engine import choose_deleted_verdict
        bitmap = (alloc.origin, alloc.unit, alloc.bm, alloc.n) if alloc is not None else None
        resident_size = len(f.resident) if f.resident is not None else None
        try:
            result = choose_deleted_verdict(vread, f.path, size, f.extents,
                                            (resident_size, f.assumed, f.name_only), bitmap)
        except Exception:
            result = None
        if result is not None:
            loc, over, fails, status = result
            return DeletedVerdict(f.path, size, round(loc, 4), round(over, 4), fails, status,
                                  f.source, f.ident, f.assumed, f.notes)
    if f.resident is not None:
        st = "intact (resident)" if len(f.resident) == size else "partial"
        return DeletedVerdict(f.path, size, 1.0, 0.0, [], st, f.source, f.ident, f.assumed, f.notes)
    if f.name_only or not size and not f.extents:
        st = "intact" if size == 0 and not f.name_only else "lost"
        return DeletedVerdict(f.path, size, 0.0, 0.0, [], st, f.source, f.ident, f.assumed, f.notes)
    measured = None
    if rust_selected():
        from amanecer_engine import measure_deleted_file
        bitmap = (alloc.origin, alloc.unit, alloc.bm, alloc.n) if alloc is not None else None
        try:
            measured = measure_deleted_file(f.extents, size, bitmap)
        except OverflowError:
            pass
    if measured is None:
        loc = over = 0
        for vb, ln, vh in f.extents:
            ln = max(0, min(ln, size - vb))
            if vh is None or not ln:
                continue
            loc += ln
            if alloc is not None:
                over += alloc.allocated_bytes(vh, ln)
    else:
        loc, over = measured
    if size - loc > max(ZERO_SLACK, loc):
        return DeletedVerdict(f.path, size, round(loc / size, 4), round(over / size, 4), ["size-exceeds-data"],
                              "partial" if loc else "lost", f.source, f.ident, f.assumed, f.notes)
    fails, head_c, tail_c, whole = content_checks(vread, f.path, size, f.extents)
    frac_l = loc / size if size else 1.0
    if loc == 0 and size:
        st = "lost"
    elif whole and not fails:
        st = "intact (checksums)" if (over or frac_l < 1 or f.assumed) else "intact"
    elif fails:
        st = "damaged"
    elif over or frac_l < 1:
        st = "partial"
    elif f.assumed:
        st = "complete (unchecked)"           # assumed placement: a start and end marker is not enough
    elif head_c and tail_c or size == 0:
        st = "intact"
    else:
        st = "complete (unchecked)"
    return DeletedVerdict(f.path, size, round(frac_l, 4), round(over / size, 4) if size else 0.0, fails, st,
                          f.source, f.ident, f.assumed, f.notes)


def verdicts(vread, files, alloc):
    return [verdict(vread, f, alloc) for f in files]


def extract(vread, files, vds, outdir: str, include=("intact", "complete", "partial", "damaged")) -> list[dict]:
    """Write deleted files under outdir at their recovered paths (sanitised, never overwriting;
    clashes get " (2)"). Bytes whose clusters are now allocated are written as they read now (that
    content belongs to another file); the report's `overwritten` share says how much."""
    import shutil
    from ...core.safepath import open_new, safe_parts
    from ..files import FREE_MARGIN, _parent_dir, copy_mapped_runs
    os.makedirs(outdir, exist_ok=True)
    out, dirmap = [], {}
    for f, v in sorted(zip(files, vds), key=lambda t: t[0].path):
        if v.status.split()[0] not in include:
            continue
        rec = dict(path=f.path, file=None, size=f.size, status=v.status, source=f.source)
        try:
            parts = safe_parts(f.path.lstrip("/") or f"unnamed-{f.ident}")
            need = len(f.resident) if f.resident is not None else f.size
            if need + FREE_MARGIN > shutil.disk_usage(outdir).free:
                raise OSError("not enough free space on the output")
            fh, dst = open_new(os.path.join(_parent_dir(outdir, parts, dirmap), parts[-1]))
            rec["file"] = dst
            with fh:
                if f.resident is not None:
                    fh.write(f.resident)
                else:
                    copy_mapped_runs(fh, vread, f.extents, f.size)
        except (OSError, ValueError) as e:
            rec["error"] = f"{type(e).__name__}: {e}"
        out.append(rec)
    return out


def write_report(path_csv: str, vds) -> None:
    from ..files import write_csv_report
    write_csv_report(
        path_csv,
        ["path", "size", "status", "located", "overwritten", "checks_failed", "source", "id",
         "placement_assumed", "notes"],
        ([v.path, v.size, v.status, v.located, v.overwritten, ";".join(v.checks_failed), v.source,
          v.ident, int(v.assumed), "; ".join(v.notes)] for v in vds),
    )
