"""VHDX on top of the shared assembler: header search and the block layout from the BAT."""
from __future__ import annotations

from ...core.mapping import Extent, FileMap
from ..common.assemble import Assembler
from ..common.layout import Layout, overlay_read
from . import format as vhdx
from . import log as vlog

MiB = 1 << 20


def layout(read, replay: bool = True) -> Layout | None:
    """Parse a (possibly partly mapped) VHDX file into a Layout. A dirty log is replayed over the
    file first (as a patch overlay; the recovered file itself is not changed) unless replay=False."""
    info = vhdx.parse(read)
    if not info.block_size:
        return None
    overlay, rep = [], None
    if info.log_dirty:
        if replay:
            rep = vlog.replay(read, info)
            if rep.entries:
                overlay = rep.patches + getattr(rep, "header_patch", [])
                read = overlay_read(read, overlay)
                warnings_before = [w for w in info.warnings if not w.startswith("log is not empty")]
                info = vhdx.parse(read)
                info.warnings = warnings_before + [
                    f"log replayed: {len(rep.entries)} entries (sequence {rep.entries[0].sequence}.."
                    f"{rep.entries[-1].sequence}), {sum(len(e.writes) for e in rep.entries)} sectors written, "
                    f"{sum(n for e in rep.entries for _o, n in e.zeros)} bytes zeroed"] + \
                    [w for w in info.warnings if w not in warnings_before]
            else:
                info.warnings += rep.notes
        else:
            info.warnings.append("log replay disabled (--no-log-replay)")
    bat = vhdx.read_bat(read, info)
    blocks = {e.block: e.file_offset for e in bat if e.state in vhdx.PRESENT_STATES}
    zero = {e.block for e in bat if e.state == vhdx.PAYLOAD_ZERO}
    partial, unknown, sbs = {}, set(), {}
    if info.has_parent:
        partial, unknown, sbs = vhdx.read_sector_bitmaps(
            read, info, [e.block for e in bat if e.state == vhdx.PAYLOAD_PARTIALLY_PRESENT])
        if unknown:
            info.warnings.append(f"{len(unknown)} partially present block(s) whose sector bitmap is not readable: "
                                 f"taken whole, and reported unconfirmed")
    fsize = max([f + info.block_size for f in blocks.values()] + [o + MiB for o in sbs.values()] +
                [r.file_offset + r.length for r in info.regions] + [0])
    meta = max([r.file_offset + r.length for r in info.regions] + [1 << 20])
    h = info.current_header
    ids = {"vhdx_data_write_guid": vhdx.guid_text(h.data_write_guid)} if h and h.data_write_guid else {}
    parent = None
    if info.has_parent:
        pl = info.parent_locator
        # parent_linkage is the parent's DataWriteGuid; parent_linkage2 an alternative one (2.6.2.6.3)
        links = [pl[k].lower() for k in ("parent_linkage", "parent_linkage2") if pl.get(k)]
        parent = dict(match={"vhdx_data_write_guid": links},
                      name=pl.get("relative_path") or pl.get("absolute_win32_path") or pl.get("volume_path", ""),
                      locator=pl)
    details = dict(logical_sector=info.logical_sector, physical_sector=info.physical_sector,
                   has_parent=info.has_parent, log_dirty=info.log_dirty,
                   parent_locator=info.parent_locator or None)
    if rep is not None:
        details["log_replay"] = rep.summary()
    if info.log_dirty and not overlay:
        # The header says the log still holds updates, but none were applied (replay disabled, or
        # no complete active sequence could be read: the log region lost or overwritten). The
        # guest view may then be an older version of the disk; fs/files.py labels files accordingly.
        details["newer_version_may_exist"] = (
            "log replay disabled" if not replay else
            "VHDX log holds updates that could not be replayed")
    checks = []
    if unknown:
        details["bitmap_unknown"] = sorted(unknown)
        checks = _bitmap_checks(info, bat, sbs)
    table = None
    if sbs:
        cr, bits = info.chunk_ratio, info.block_size // info.logical_sector // 8

        def table(b, sbs=sbs, cr=cr, bits=bits):
            return (sbs[b // cr] + (b % cr) * bits, bits) if b // cr in sbs else None
    return Layout("vhdx", info.virtual_size, info.block_size, blocks, fsize, info.creator, list(info.warnings),
                  details, metadata_end=meta, zero=zero, partial=partial, parent=parent, ids=ids, overlay=overlay,
                  tables=[(o, MiB) for o in sbs.values()], reparse=bool(unknown), checks=checks,
                  partial_table=table)


def _bitmap_checks(info, bat, sbs):
    """Evidence for placing a differencing VHDX's sector bitmap blocks: in the bitmap of a chunk,
    every partially present block has at least one sector bit set, and blocks the BAT marks as
    not present have none."""
    cr, spb = info.chunk_ratio, info.block_size // info.logical_sector
    state = {e.block: e.state for e in bat}
    out = []
    for c, o in sorted(sbs.items()):
        blocks = [b for b in range(c * cr, (c + 1) * cr) if b in state]
        part = [b % cr for b in blocks if state[b] == vhdx.PAYLOAD_PARTIALLY_PRESENT]
        absent = [b % cr for b in blocks if state[b] in (vhdx.PAYLOAD_NOT_PRESENT, vhdx.PAYLOAD_ZERO)]
        if not part:
            continue

        def chk(x, part=part, absent=absent):
            sl = lambda j: x[j * spb // 8:(j + 1) * spb // 8]
            return any(x) and all(any(sl(j)) for j in part) and not any(any(sl(j)) for j in absent[:256])
        out.append((o, MiB, chk, 3.0, "vhdx-sector-bitmap"))
    return out


def find_vhdx_headers(image, align: int = 512):
    """Host offsets where a VHDX file starts, found by any surviving structure: the file identifier
    ("vhdxfile" at 0), either header ("head" at 64 / 128 KiB) or either region table ("regi" at 192 /
    256 KiB), each checked by its CRC-32C. Overwriting the first cluster does not hide the file."""
    starts: dict[int, None] = {}
    cap = getattr(image, "capacity", None) if getattr(image, "mode", "") == "wrap" else None
    for sig, offs in ((vhdx.FILE_ID_SIG, (0,)), (b"head", vhdx.HEADER_OFFSETS), (b"regi", vhdx.REGION_OFFSETS)):
        for h in image.find_all(sig, align=align):
            for o in offs:
                if h - o >= 0 and (h - o) % 4096 == 0:
                    if sig == b"head" and not vhdx.parse_header(image.read(h, 4096), o).valid:
                        continue
                    if sig == b"regi" and not vhdx.parse_region_table(image.read(h, 65536))[1]:
                        continue
                    starts.setdefault(h - o)
    out, seen = [], set()
    for h in sorted(starts):
        if cap and h % cap in seen:          # aliases of one physical header on a wrapping medium
            continue
        m = FileMap(image, [Extent(0, min(8 * MiB, image.size - h), h, "probe")])
        info = vhdx.parse(m.read)
        has_id = image.read(h, 8) == vhdx.FILE_ID_SIG
        if (has_id and any(x.valid for x in info.headers)) or (info.region_table_valid and info.block_size):
            out.append((h, info))
            if cap:
                seen.add(h % cap)
    return out


def reconstruct(image, offset, host_free=None, cluster=4096, log=print, host_limit=None, hint=(), base=None,
                log_replay=True, exclude=(), **_kw):
    return Assembler(image, offset, lambda read: layout(read, log_replay), host_free or [], cluster, log=log,
                     host_limit=host_limit, hint=hint, base=base, exclude=exclude).run()
