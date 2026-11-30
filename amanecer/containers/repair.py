"""`amanecer repair`: a container file that is present but partly encrypted (or overwritten).

Ransomware often encrypts only parts of a large file: its head, fixed stripes of any size, a
percentage spread over the file, or chunks at computed or random positions. A virtual disk hit this
way keeps most of its payload, but its block table may be partly ciphertext, and with it the map
from virtual blocks to file offsets.

Nothing here assumes a stripe size or pattern. Every structure is checked on its own terms:
* the file identifier, both headers and both region tables by signature and CRC-32C; a region
  table whose CRC fails is still read if its entries are sane;
* the metadata table by signature and item sanity;
* each 8-byte BAT entry by its reserved bits, its state and its offset (inside the file, unique).

A BAT entry that fails is *unknown*, not absent. Byte entropy is reported next to each failed check,
so a reader can tell ciphertext (about 8 bits per byte) from zeroing or overwriting. Entropy alone
proves nothing: compressed payload is just as random. Then:
* blocks with valid entries are fixed pieces;
* blocks whose entries say "not present" are not needed;
* the payload slots no valid entry claims stand in for host free space;
* the shared assembler (containers/common/guest.py) places the unknown blocks by the guest's own
  anchors, and proposes for each block the slot that continues its neighbour's (consecutive blocks
  in consecutive slots). Such continuations without anchors are unconfirmed; files in them are
  `intact (checksums)` only if their own CRCs cover every byte and pass, else `unconfirmed`
  (fs/files.py defines every status).

When the headers, region table and metadata survive, a copy of the container with the recovered
BAT entries written back can be produced (--write-container).
"""
from __future__ import annotations

import math
import os
import struct
from collections import Counter

from ..core.entropy import entropy
from functools import reduce

from ..core.image import Image
from .common import guest
from .vhdx import format as vhdx

MiB = 1 << 20
VALID_STATES = (0, 1, 2, 3, 6, 7)
MAX_VIRTUAL_SIZE = 64 << 40                      # MS-VHDX 2.6.2.2


def _parse_metadata(img, off):
    """Block size, virtual size and sector size stored at a metadata region. A virtual size past
    the format's 64 TiB did not survive, like a block size that is no power of two."""
    info = vhdx.VhdxInfo("", [], [], False)
    vhdx._parse_metadata(img.read, vhdx.Region(vhdx.METADATA_GUID, off, MiB, True), info)
    if info.virtual_size > MAX_VIRTUAL_SIZE:
        info.virtual_size = 0
    return info


def _bat_entry_ok(v: int, fsize: int, payload: bool = True) -> bool:
    state = v & 7
    if (v >> 3) & ((1 << 17) - 1):               # reserved bits 3..19 must be zero
        return False
    off = (v >> 20) << 20
    if payload:
        if state not in VALID_STATES:
            return False
        if state in vhdx.PRESENT_STATES:
            return MiB <= off < fsize
        return off == 0 or state == vhdx.PAYLOAD_UNMAPPED
    return state in (0, 6) and (state == 0 and off == 0 or MiB <= off < fsize)


def _find_bat(img, fsize, limit=64 * MiB):
    """Where a BAT lies when no region table says: the 1 MiB-aligned offset in the first `limit` bytes
    whose first MiB holds the most valid payload entries with distinct offsets, less the invalid
    entries in its first 4 KiB (the log, which may hold copies of BAT sectors, starts with headers)."""
    from ..fs.ntfs import rust_selected
    if limit == 64 * MiB and rust_selected():
        try:
            from amanecer_engine import find_vhdx_repair_bat
        except ImportError:
            pass
        else:
            result = find_vhdx_repair_bat(img.read, fsize)
            if result is not None:
                return result[0]
    from ..core import native
    nat = native.get()
    best = None
    for o in range(MiB, min(fsize, limit), MiB):
        raw = img.read(o, MiB)
        if any(raw[k:k + 4] in (b"loge", b"data") for k in range(0, len(raw), 4096)):
            continue                  # the log (MS-VHDX 2.3): entries and data sectors, which may copy BAT sectors
        if nat is not None:
            good, bad = nat.vhdx_bat_score(raw, fsize, o)
        else:
            good, bad = _bat_score(raw, fsize, o)
        score = good - bad            # (the log is recognised by its signatures above)
        if good >= 2 and score > 0 and (best is None or score > best[1]):
            best = (o, score)
    return best[0] if best else None


def _bat_score(raw, fsize, o):
    """(distinct present payload offsets other than o, invalid entries in the first 4 KiB)."""
    seen, good, bad = set(), 0, 0
    for k in range(0, len(raw) - 7, 8):
        v, = struct.unpack_from("<Q", raw, k)
        ok = _bat_entry_ok(v, fsize)
        if k < 4096 and not ok:
            bad += 1
        if ok and v & 7 in vhdx.PRESENT_STATES:
            off = (v >> 20) << 20
            if off not in seen and off != o:
                seen.add(off)
                good += 1
    return good, bad


def _find_metadata(img, fsize, limit=64 * MiB):
    for o in range(0, min(fsize, limit), 64 * 1024):
        if img.read(o, 8) == b"metadata":
            info = _parse_metadata(img, o)
            if info.block_size and info.block_size % MiB == 0 and info.virtual_size:
                return o, info
    return None


def examine_vhdx(img, log=print):
    """Structure checks on a VHDX file. Returns a dict with what survived, the BAT entries that are
    known (block -> file offset), blocks known absent, blocks unknown, and per-structure findings."""
    from ..fs.ntfs import rust_selected
    if rust_selected():
        try:
            from amanecer_engine import examine_vhdx_repair
        except ImportError:
            pass
        else:
            result = examine_vhdx_repair(img.read, img.size)
            if result is not None:
                return result
    fsize = img.size
    F = []

    def finding(name, off, n, ok, why=""):
        e = entropy(img.read(off, min(n, 65536)))
        F.append(dict(structure=name, offset=off, length=n, ok=ok, entropy=round(e, 3), problem=why))

    finding("file identifier", 0, 8, img.read(0, 8) == vhdx.FILE_ID_SIG)
    for o in vhdx.HEADER_OFFSETS:
        finding(f"header at {o >> 10} KiB", o, 4096, vhdx.parse_header(img.read(o, 4096), o).valid, "signature or CRC")
    regions = None
    for o in vhdx.REGION_OFFSETS:
        regs, ok = vhdx.parse_region_table(img.read(o, 65536))
        finding(f"region table at {o >> 10} KiB", o, 65536, ok, "signature or CRC")
        sane = [r for r in regs if r.guid in (vhdx.BAT_GUID, vhdx.METADATA_GUID)
                and r.file_offset % MiB == 0 and MiB <= r.file_offset < fsize and 0 < r.length <= 256 * MiB]
        if ok and regions is None:
            regions = sane
        elif regions is None and len(sane) == 2 and len({r.guid for r in sane}) == 2:
            regions = sane                       # CRC failed, but the needed entries read sanely
            F[-1]["problem"] = "CRC fails; BAT and metadata entries still sane and used"
    bat_off = bat_len = meta_off = None
    for r in regions or []:
        if r.guid == vhdx.BAT_GUID:
            bat_off, bat_len = r.file_offset, r.length
        else:
            meta_off = r.file_offset
    info = vhdx.VhdxInfo("", [], [], False)
    if meta_off is not None:
        info = _parse_metadata(img, meta_off)
    if not (info.block_size and info.virtual_size):
        m = _find_metadata(img, fsize)
        if m:
            meta_off, info = m
    finding("metadata", meta_off or 0, 65536, bool(info.block_size and info.virtual_size),
            "not found" if meta_off is None else "signature or items")
    if bat_off is None:
        bat_off = _find_bat(img, fsize)
        bat_len = MiB if bat_off is not None else None
        if bat_off is not None:
            F.append(dict(structure="BAT located by search", offset=bat_off, length=bat_len, ok=True,
                          entropy=None, problem="no usable region table"))
    out = dict(findings=F, block_size=info.block_size or None, virtual_size=info.virtual_size or None,
               logical_sector=info.logical_sector or 512, bat_offset=bat_off, bat_length=bat_len,
               metadata_offset=meta_off, region_table_ok=regions is not None, known={}, absent=set(),
               unknown=set(), entries=[])
    if bat_off is None:
        return out
    raw = img.read(bat_off, bat_len)
    vals = [struct.unpack_from("<Q", raw, k)[0] for k in range(0, len(raw) - 7, 8)]
    bs = info.block_size
    if not bs:                                   # metadata lost: the spacing of payload offsets
        offs = sorted({(v >> 20) << 20 for v in vals if v & 7 in vhdx.PRESENT_STATES and _bat_entry_ok(v, fsize)})
        d = [b - a for a, b in zip(offs, offs[1:])]
        g = reduce(math.gcd, d) if d else 0
        bs = g if g >= MiB and g & (g - 1) == 0 else None
        out["block_size"] = bs
        out["block_size_source"] = "BAT offset spacing" if bs else None
    if not bs:
        return out
    cr = (1 << 23) * out["logical_sector"] // bs
    nblocks = -(-out["virtual_size"] // bs) if out["virtual_size"] else None
    seen = {}
    blk, idx = 0, 0
    bad_runs, run = [], None
    while idx < len(vals) and (nblocks is None or blk < nblocks):
        v = vals[idx]
        is_bitmap = (idx + 1) % (cr + 1) == 0
        ok = _bat_entry_ok(v, fsize, payload=not is_bitmap)
        if not is_bitmap:
            off = (v >> 20) << 20
            if ok and v & 7 in vhdx.PRESENT_STATES:
                if off in seen:                      # two blocks cannot share a slot
                    ok = False
                    out["known"].pop(seen[off], None)
                    out["unknown"].add(seen[off])
                else:
                    seen[off] = blk
            if ok and v & 7 in vhdx.PRESENT_STATES:
                out["known"][blk] = off
            elif ok:
                out["absent"].add(blk)
            elif nblocks is not None or v:
                out["unknown"].add(blk)
            out["entries"].append((blk, v, ok))
            blk += 1
        if not ok:
            run = run or [idx * 8, idx * 8]
            run[1] = idx * 8 + 8
        elif run:
            bad_runs.append(run)
            run = None
        idx += 1
    if run:
        bad_runs.append(run)
    for a, b in bad_runs:
        finding(f"BAT entries {a // 8}-{b // 8 - 1}", bat_off + a, b - a, False, "reserved bits, state or offset")
    if nblocks is None:                          # virtual size lost: trailing all-zero entries are padding
        while out["entries"] and out["entries"][-1][1] == 0:
            b0 = out["entries"].pop()[0]
            out["absent"].discard(b0)
        out["virtual_size"] = len(out["entries"]) * bs
    return out


def _slots(ex, fsize, phase=None):
    """Payload slots no valid BAT entry claims, as (offset, length) 'free extents'. Payload blocks sit
    on a grid of the block size after the metadata; its phase comes from the valid entries, or
    (`phase`) from where a first pass placed blocks by anchors."""
    bs = ex["block_size"]
    known = set(ex["known"].values())
    lo = max([4 * MiB] + [ex["bat_offset"] + (ex["bat_length"] or MiB) if ex["bat_offset"] is not None else 0]
             + [ex["metadata_offset"] + MiB if ex["metadata_offset"] is not None else 0])
    if not known and phase is None:
        return [(lo, fsize - lo)], False
    o = min(known) % bs if known else phase
    while o < lo:
        o += bs
    out = [(lo, o - lo)] if o > lo else []
    while o < fsize:
        if o not in known:
            out.append((o, min(bs, fsize - o)))
        o += bs
    return out, True


def repair_vhdx(img, log=print, cluster=4096):
    """[Result] for a partly encrypted VHDX file (one per guest volume / MFT candidate), plus the
    examination dict."""
    ex = examine_vhdx(img, log)
    fsize = img.size
    bs = ex["block_size"]
    known = ex["known"]
    whole = [(0, fsize)]
    guests = guest.locate_guests(img, whole)
    results = []
    if bs:
        free, grid = _slots(ex, fsize)
    else:
        free, grid = [(MiB, fsize - MiB)], False
    ex["slot_grid"] = grid
    pieces = [(b * bs, min(bs, fsize - o), o) for b, o in sorted(known.items())] if bs else []
    for g in guests:
        vsize = ex["virtual_size"] or g["vsize"]
        cands = g["mft0"] or [None]
        for hm in cands:
            r = guest.assemble_guest(img, free, g, hm, cluster, log, known=pieces, absent=ex["absent"],
                                     block=bs, vsize=vsize, kind="vhdx-repair", infer=not bs)
            B = bs or r.layout.details.get("block_size_used")
            if not grid and B:
                # No valid entry fixes the slot grid: take its phase from where blocks were placed by
                # anchors, then assemble again with one free extent per slot.
                votes = Counter((x.host_offset - x.file_offset % B) % B for x in r.fmap.extents
                                if x.source in ("anchor-vote", "free-extent-start")
                                and (x.host_offset - x.file_offset % B) % MiB == 0)
                if votes and votes.most_common(1)[0][1] >= 2:
                    phase = votes.most_common(1)[0][0]
                    ex2 = dict(ex, block_size=B)
                    slots, _ = _slots(ex2, fsize, phase)
                    r2 = guest.assemble_guest(img, slots, g, hm, cluster, log, known=pieces, absent=ex["absent"],
                                              block=B, vsize=vsize, kind="vhdx-repair", infer=False)
                    r2.notes.append(f"payload slot grid inferred from anchor placements: offset {phase / MiB:.0f} MiB "
                                    f"modulo {B / MiB:.0f} MiB ({votes.most_common(1)[0][1]} placements agree)")
                    r = r2
            r.notes.insert(0, f"BAT: {len(known)} entries valid and present, {len(ex['absent'])} valid and "
                              f"absent, {len(ex['unknown'])} unknown (failed their structure checks)")
            r.layout.details["examination"] = {k: (sorted(v) if isinstance(v, set) else v)
                                               for k, v in ex.items() if k not in ("entries", "known")}
            results.append(r)
    mark_ciphertext(results, img, log)
    return results, ex


def mark_ciphertext(results, img, log=print, ranges=None):
    """Add every mapped range whose bytes look like ciphertext (core/entropy.py) to each result's
    unconfirmed ranges. Entropy cannot tell ciphertext from compressed data, so this only withholds
    `intact` from files that cannot verify themselves."""
    from ..core import entropy
    flags = []
    if ranges is None:
        flags = entropy.flagged(img.read, 0, img.size)
    else:                                         # only where the results map anything
        spans = sorted({(x.host_offset, x.host_offset + x.length) for r in results for x in r.fmap.extents
                        if x.host_offset >= 0})
        for a, b in spans:
            flags += entropy.flagged(img.read, a, b)
        flags.sort()
    total = sum(n for _o, n in flags)
    starts = [o for o, _n in flags]
    import bisect
    for res in results:
        add = []
        for x in res.fmap.extents:
            h0, h1 = x.host_offset, x.host_offset + x.length
            i = max(0, bisect.bisect_right(starts, h0) - 1)
            while i < len(flags) and flags[i][0] < h1:
                a, b = max(h0, flags[i][0]), min(h1, flags[i][0] + flags[i][1])
                if a < b:
                    add.append((x.file_offset + a - h0, x.file_offset + b - h0))
                i += 1
        merged = []
        for a, b in sorted(list(res.unconfirmed) + add):
            if merged and a <= merged[-1][1]:
                merged[-1] = (merged[-1][0], max(merged[-1][1], b))
            else:
                merged.append((a, b))
        res.unconfirmed = merged
        res.notes.append(f"{total / MiB:.1f} MiB of the mapped bytes look like ciphertext (incompressible, or non-text "
                         f"runs inside text); {sum(b - a for a, b in add) / MiB:.1f} MiB of them are mapped into "
                         f"this guest and marked unconfirmed (compressed data looks the same)")
    return total


def recovered_bat(res, ex):
    """{block: file offset} for unknown blocks that the assembly placed as one whole slot."""
    bs = ex["block_size"]
    out = {}
    for b in ex["unknown"]:
        x = res.fmap.locate(b * bs)
        if x is None:
            continue
        host = x.host_offset + b * bs - x.file_offset
        if host % MiB:
            continue
        # every extent that maps the block continues the first one on the host (a sample of
        # offsets would miss a last sector placed elsewhere, as a backup boot sector may be)
        pos, end = b * bs, (b + 1) * bs
        while pos < end:
            x = res.fmap.locate(pos)
            if x is None or x.host_offset - x.file_offset != host - b * bs:
                break
            pos = x.file_end
        else:
            out[b] = host
    return out


def write_container(src_path, dst_path, res, ex, img=None):
    """A copy of the container with the recovered BAT entries written back (only the unknown ones),
    and with its file identifier, headers, region tables and metadata rebuilt where they failed
    their checks (vhdx/rebuild.py). Returns (BAT entries recovered, rebuild report), or None when no
    BAT or block size was found. Raises rebuild.Unbuildable (before anything is written) when what
    survives gives no valid geometry."""
    if not (ex["bat_offset"] is not None and ex["block_size"]):
        return None
    import shutil
    from .vhdx import rebuild
    own = img is None
    img = img or Image(src_path, "raw")
    bs = ex["block_size"]
    rec = recovered_bat(res, ex) if res is not None else {}
    try:
        patches, rep = rebuild.plan(img, ex, guest_vread=res.virtual_reader() if res is not None else None,
                                    payload=[(o, bs) for o in list(ex["known"].values()) + list(rec.values())])
    finally:
        if own:
            img.close()
    shutil.copyfile(src_path, dst_path)
    cr = (1 << 23) * rep.get("logical_sector", ex["logical_sector"]) // bs
    with open(dst_path, "r+b") as f:
        for off, data in patches:
            f.seek(off)
            f.write(data)
        for b in ex["unknown"]:
            idx = b + b // cr
            v = (rec[b] | vhdx.PAYLOAD_FULLY_PRESENT) if b in rec else vhdx.PAYLOAD_NOT_PRESENT
            f.seek(ex["bat_offset"] + idx * 8)
            f.write(struct.pack("<Q", v))
    return len(rec), rep


def repair_generic(img, log=print, cluster=4096):
    """Any other container (or a VHDX whose BAT is lost entirely): the guest is assembled from the
    whole file, block size inferred."""
    results = []
    for g in guest.locate_guests(img, [(0, img.size)]):
        for hm in g["mft0"] or [None]:
            results.append(guest.assemble_guest(img, [(0, img.size)], g, hm, cluster, log, kind="repair"))
    mark_ciphertext(results, img, log)
    return results


def cmd_repair(a):
    from ..fs import files
    from .common import export
    from .cli import _file_outputs
    from ..core.errors import NothingFound, require_data
    from ..core.safepath import image_files, new_or_empty_dir, refuse_overlap
    with Image(a.container) as img:
        refuse_overlap(a.output, image_files(img) + [a.container])
        require_data(img)
        new_or_empty_dir(a.output)
        if img.read(0, 8) == vhdx.FILE_ID_SIG or a.format == "vhdx" or any(
                img.read(o, 4) == b"head" for o in vhdx.HEADER_OFFSETS) or _find_bat(img, img.size):
            results, ex = repair_vhdx(img, print)
            for fnd in ex["findings"]:
                if not fnd["ok"]:
                    print(f"   damaged: {fnd['structure']} at {fnd['offset']:#x} (+{fnd['length']}): "
                          f"{fnd['problem']}; entropy {fnd['entropy']} bits/byte")
        else:
            results, ex = repair_generic(img, print), None
        if not results:
            raise NothingFound("no guest NTFS volume found in the file")
        for i, res in enumerate(results):
            d = os.path.join(a.output, f"guest{i:02d}")
            os.makedirs(d, exist_ok=True)
            if not a.no_guest:
                export.write_virtual_disk(res, os.path.join(d, "guest.raw"))
            extra = dict(source=os.path.abspath(a.container))
            if ex is not None:
                rec = recovered_bat(res, ex)
                extra["bat_entries_recovered"] = {str(k): v for k, v in sorted(rec.items())}
                if a.write_container:
                    from .vhdx.rebuild import Unbuildable
                    try:
                        got = write_container(a.container, os.path.join(d, "repaired.vhdx"), res, ex, img)
                        why = "no BAT or block size found"
                    except Unbuildable as e:
                        got, why = None, str(e)
                    if got is None:
                        print(f"   repaired.vhdx not written: {why}")
                    else:
                        n, rrep = got
                        extra["container_rebuild"] = rrep
                        print(f"   repaired.vhdx: {n} BAT entries written back; " + "; ".join(
                            f"{k.replace('_', ' ')} {v}" for k, v in rrep.items()
                            if k in ("file_identifier", "headers", "region_tables", "metadata")) or "structures sound")
            export.write_report(res, os.path.join(d, "report.json"), extra)
            print(f"== guest {i}: volumes at {res.guest_volumes}; output {d}")
            for n in res.notes:
                print("   note:", n)
            _file_outputs(res, d, None, a.extract)


def register(sp):
    r = sp.add_parser("repair", help="recover the guest of a container file whose block table is partly "
                                     "encrypted or overwritten")
    r.add_argument("container")
    r.add_argument("-o", "--output", required=True)
    r.add_argument("--format", choices=("vhdx", "other"), help="skip format detection")
    r.add_argument("--extract", action="store_true", help="also write guest files")
    r.add_argument("--no-guest", action="store_true", help="do not write guest.raw")
    r.add_argument("--write-container", action="store_true",
                   help="also write repaired.vhdx: recovered BAT entries, and the file identifier, headers, "
                        "region tables and metadata rebuilt where damaged (from surviving copies, else inferred)")
    r.set_defaults(fn=cmd_repair)
