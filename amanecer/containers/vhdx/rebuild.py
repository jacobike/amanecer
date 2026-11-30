"""Rebuild a VHDX file's own structures (MS-VHDX v1.0) where they are lost or damaged: the file
type identifier (2.2.1), both headers (2.2.2), both region tables (2.2.3) and the metadata region
(2.6: file parameters, virtual disk size, logical and physical sector size, page 83 data, parent
locator). The BAT and payload are left as they are (repair.py recovers BAT entries).

Every value comes from the best source that survives, in this order:
1. a structure that passes its CRC-32C (a header, a region table), or a metadata item whose table
   entry is sane, read where the region table (or a search for the "metadata" signature) says;
2. the other copy (headers and region tables are kept twice);
3. inference:
   * BAT location: the region table, else the 1 MiB-aligned block holding the most well-formed
     payload entries (repair._find_bat);
   * block size: the spacing of the payload offsets the BAT names (a power of two, >= 1 MiB);
   * virtual disk size: the guest's own partition table or file system, read through the BAT
     (GPT: the backup header's LBA + 1; MBR: the last partition's end; a bare NTFS volume: its
     sector count + 1 for the backup boot sector; ext: block count x block size; XFS: data blocks
     x block size), else the BAT's last present entry;
   * logical sector size: 4096 if the guest's GPT header lies at byte 4096, else 512; physical
     sector size 4096 (what Hyper-V writes) unless a copy survives;
   * page 83 data: a new GUID; parent locator: only from a surviving item (it cannot be inferred);
   * log: the headers' log offset/length if a header survives, else a free 1 MiB slot; the
     rebuilt headers say the log is empty (LogGuid zero), so nothing is replayed.
What was taken from where is returned with the patches, for the report.
"""
from __future__ import annotations

import struct
import uuid

from . import format as vhdx
from ...fs.ntfs import rust_selected

KiB, MiB = 1024, 1 << 20
PAGE83 = uuid.UUID("BECA12AB-B2E6-4523-93EF-C309E000C746")
ITEM_GUIDS = (vhdx.MD_FILE_PARAMETERS, vhdx.MD_VIRTUAL_DISK_SIZE, PAGE83, vhdx.MD_LOGICAL_SECTOR,
              vhdx.MD_PHYSICAL_SECTOR, vhdx.MD_PARENT_LOCATOR)
# metadata table entry flags (2.6.1.2): IsUser bit 0, IsVirtualDisk bit 1, IsRequired bit 2
ITEM_FLAGS = {vhdx.MD_FILE_PARAMETERS: 4, vhdx.MD_VIRTUAL_DISK_SIZE: 6, PAGE83: 6, vhdx.MD_LOGICAL_SECTOR: 6,
              vhdx.MD_PHYSICAL_SECTOR: 6, vhdx.MD_PARENT_LOCATOR: 4}
SURVIVING = "surviving metadata item"


class Unbuildable(ValueError):
    """What survives gives no container that could be written (the guest is recovered all the same)."""

    def __init__(self):
        super().__init__("the surviving structures leave no valid block size, disk size or header sequence")


def _crc_fill(buf: bytearray, cks_off: int = 4) -> bytes:
    buf[cks_off:cks_off + 4] = bytes(4)
    struct.pack_into("<I", buf, cks_off, vhdx.crc32c(bytes(buf)))
    return bytes(buf)


def file_identifier(creator: str = "amanecer repair") -> bytes:
    if rust_selected():
        try:
            from amanecer_engine import vhdx_repair_identifier
        except ImportError:
            pass
        else:
            return vhdx_repair_identifier(creator)
    b = bytearray(64 * KiB)
    b[:8] = vhdx.FILE_ID_SIG
    c = creator.encode("utf-16-le")[:512]
    b[8:8 + len(c)] = c
    return bytes(b)


def header(seq: int, file_write: uuid.UUID, data_write: uuid.UUID, log_off: int, log_len: int) -> bytes:
    """2.2.2: signature, checksum, sequence number, FileWriteGuid, DataWriteGuid, LogGuid (zero:
    the log holds nothing to replay), LogVersion 0, Version 1, LogLength, LogOffset."""
    if rust_selected():
        try:
            from amanecer_engine import vhdx_repair_header
        except ImportError:
            pass
        else:
            raw = vhdx_repair_header(seq, file_write.bytes_le, data_write.bytes_le, log_off, log_len)
            if raw is not None:
                return raw
    b = bytearray(4 * KiB)
    b[:4] = b"head"
    struct.pack_into("<Q", b, 8, seq)
    b[16:32] = file_write.bytes_le
    b[32:48] = data_write.bytes_le
    struct.pack_into("<HHIQ", b, 64, 0, 1, log_len, log_off)
    return _crc_fill(b)


def region_table(bat_off: int, bat_len: int, meta_off: int, meta_len: int) -> bytes:
    """2.2.3: signature, checksum, entry count, then BAT and metadata entries (both required)."""
    if rust_selected():
        try:
            from amanecer_engine import vhdx_repair_regions
        except ImportError:
            pass
        else:
            return vhdx_repair_regions((bat_off, bat_len), (meta_off, meta_len))
    b = bytearray(64 * KiB)
    b[:4] = b"regi"
    struct.pack_into("<I", b, 8, 2)
    for i, (g, o, n) in enumerate(((vhdx.BAT_GUID, bat_off, bat_len), (vhdx.METADATA_GUID, meta_off, meta_len))):
        e = 16 + 32 * i
        b[e:e + 16] = g.bytes_le
        struct.pack_into("<QII", b, e + 16, o, n, 1)
    return _crc_fill(b)


def metadata_region(block_size: int, leave_alloc: bool, has_parent: bool, vsize: int, logical: int,
                    physical: int, page83: bytes, locator: bytes | None, length: int = MiB) -> bytes:
    """2.6.1: the metadata table ("metadata", entry count) and its items, from offset 64 KiB."""
    if length == MiB and rust_selected():
        try:
            from amanecer_engine import vhdx_repair_metadata
        except ImportError:
            pass
        else:
            raw = vhdx_repair_metadata((block_size, vsize, logical, physical), (leave_alloc, has_parent),
                                       page83, locator)
            if raw is not None:
                return raw
    items = [(vhdx.MD_FILE_PARAMETERS, struct.pack("<II", block_size, int(leave_alloc) | (int(has_parent) << 1))),
             (vhdx.MD_VIRTUAL_DISK_SIZE, struct.pack("<Q", vsize)),
             (PAGE83, page83[:16].ljust(16, b"\0")),
             (vhdx.MD_LOGICAL_SECTOR, struct.pack("<I", logical)),
             (vhdx.MD_PHYSICAL_SECTOR, struct.pack("<I", physical))]
    if locator:
        items.append((vhdx.MD_PARENT_LOCATOR, locator))
    b = bytearray(length)
    b[:8] = b"metadata"
    struct.pack_into("<H", b, 10, len(items))
    pos = 64 * KiB
    for i, (g, data) in enumerate(items):
        e = 32 + 32 * i
        b[e:e + 16] = g.bytes_le
        struct.pack_into("<III", b, e + 16, pos, len(data), ITEM_FLAGS[g])
        b[pos:pos + len(data)] = data
        pos += -(-len(data) // 8) * 8
    return bytes(b)


def read_items(read, off: int) -> dict:
    """Metadata items readable at a metadata region (table entries checked one by one, even when
    the table signature is gone): guid -> bytes."""
    buf = read(off, MiB)
    out = {}
    count = struct.unpack_from("<H", buf, 10)[0] if buf[:8] == b"metadata" else 2047
    for i in range(min(count, 2047)):
        e = 32 + 32 * i
        g = uuid.UUID(bytes_le=bytes(buf[e:e + 16]))
        if g not in ITEM_GUIDS:
            continue
        io, il = struct.unpack_from("<II", buf, e + 16)
        if 64 * KiB <= io < MiB and 0 < il <= 64 * KiB and io + il <= MiB:
            out[g] = bytes(buf[io:io + il])
    return out


def infer_virtual_size(vread, bat_size_bound: int) -> tuple:
    """(bytes, source) of the guest disk's size from its own structures, read through vread."""
    s0 = vread(0, 512)
    for ls in (512, 4096):
        g = vread(ls, 92)
        if g[:8] == b"EFI PART":
            alt, = struct.unpack_from("<Q", g, 32)
            if alt:
                return (alt + 1) * ls, f"GPT backup header LBA ({ls}-byte sectors)"
    if s0[3:11] == b"NTFS    ":
        n, = struct.unpack_from("<Q", s0, 40)
        return (n + 1) * 512, "NTFS volume size + backup boot sector"
    sb = vread(1024, 1024)
    if sb[56:58] == b"\x53\xef":
        lo, = struct.unpack_from("<I", sb, 4)
        hi = struct.unpack_from("<I", sb, 0x150)[0] if struct.unpack_from("<I", sb, 0x60)[0] & 0x80 else 0
        # (a damaged block size exponent: any size past 64 bits is refused by plan() alike)
        return ((hi << 32) | lo) * (1024 << min(struct.unpack_from("<I", sb, 24)[0], 64)), "ext superblock block count"
    if s0[:4] == b"XFSB":
        bsz, = struct.unpack_from(">I", s0, 4)
        n, = struct.unpack_from(">Q", s0, 8)
        return n * bsz, "XFS data blocks"
    if s0[510:512] == b"\x55\xaa":
        end = 0
        for i in range(4):
            e = s0[446 + 16 * i:462 + 16 * i]
            st, n = struct.unpack_from("<II", e, 8)
            if e[4] and n:
                end = max(end, (st + n) * 512)
        if end:
            # a partition ends before the disk does; the disk ends at the block holding that end
            return end, "MBR last partition end (a lower bound)"
    return bat_size_bound, "BAT: last present block"


def _slot(used, fsize: int, start: int = MiB) -> int:
    """The first 1 MiB-aligned 1 MiB slot from `start` on that nothing listed in `used` holds (the
    structures and every payload block a BAT entry names). It may lie past the end of the file,
    which then grows."""
    o = start
    for a, n in sorted(used):
        if a >= o + MiB:
            break
        if a + n > o:
            o = -(-(a + n) // MiB) * MiB
    return o


def plan(img, ex: dict, guest_vread=None, creator: str = "amanecer repair", payload=()) -> tuple:
    """([(file_offset, bytes)], report) that make the structures sound again. ex: repair.examine_vhdx().
    payload: [(file offset, length)] of the payload blocks BAT entries name; no new structure is put
    over them. Raises Unbuildable when what survives gives no valid geometry."""
    payload = list(payload)
    read, fsize = img.read, img.size
    rep, patches = {}, []
    hdrs = [vhdx.parse_header(read(o, 4 * KiB), o) for o in vhdx.HEADER_OFFSETS]
    good = [h for h in hdrs if h.valid]
    regions_ok = []
    for o in vhdx.REGION_OFFSETS:
        regs, ok = vhdx.parse_region_table(read(o, 64 * KiB))
        regions_ok.append(ok)
    bat_off, bat_len = ex.get("bat_offset"), ex.get("bat_length") or MiB
    meta_off = ex.get("metadata_offset")
    bs = ex.get("block_size")
    if bat_off is None or not bs:
        return [], dict(error="BAT or block size not found: nothing to rebuild the structures around")
    if bs >= 1 << 32:                   # the file parameters hold it in 32 bits
        raise Unbuildable()
    # --- metadata items: surviving or inferred -------------------------------------------------
    items = read_items(read, meta_off) if meta_off is not None else {}
    src = {}

    def item(g, fmt, default, why, sane=lambda v: True):
        b = items.get(g)
        if b is not None and len(b) >= struct.calcsize(fmt) and sane(struct.unpack_from(fmt, b)):
            src[g] = SURVIVING
            return struct.unpack_from(fmt, b)
        src[g] = why
        return default
    blk, flags = item(vhdx.MD_FILE_PARAMETERS, "<II", (bs, 0), "block size from BAT offset spacing")
    if blk != bs:
        rep["block_size_conflict"] = dict(metadata=blk, bat=bs)
        blk = bs
    entries = ex.get("entries") or []
    differencing = bool(flags & 2) or any(v & 7 == vhdx.PAYLOAD_PARTIALLY_PRESENT for _b, v, ok in entries if ok)
    # a sector size other than 512 or 4096 did not survive (examine_vhdx assumes 512 for it too)
    logical, = item(vhdx.MD_LOGICAL_SECTOR, "<I", (512,), "default 512", lambda v: v[0] in (512, 4096))
    if src[vhdx.MD_LOGICAL_SECTOR] != SURVIVING and guest_vread is not None and guest_vread(4096, 8) == b"EFI PART":
        logical, src[vhdx.MD_LOGICAL_SECTOR] = 4096, "guest GPT at byte 4096"
    physical, = item(vhdx.MD_PHYSICAL_SECTOR, "<I", (4096,), "default 4096")
    last = max([b for b, v, ok in entries if ok and v & 7 in vhdx.PRESENT_STATES] + [-1]) + 1
    vs = items.get(vhdx.MD_VIRTUAL_DISK_SIZE)
    if vs and len(vs) >= 8 and 0 < struct.unpack_from("<Q", vs)[0] <= 64 << 40:    # (2.6.2.2: at most 64 TiB)
        vsize, src[vhdx.MD_VIRTUAL_DISK_SIZE] = struct.unpack_from("<Q", vs)[0], SURVIVING
    elif guest_vread is not None:
        vsize, why = infer_virtual_size(guest_vread, last * bs)
        src[vhdx.MD_VIRTUAL_DISK_SIZE] = why
        vsize = max(vsize, (last - 1) * bs + 1) if last else vsize
    else:
        vsize, src[vhdx.MD_VIRTUAL_DISK_SIZE] = last * bs, "BAT: last present block"
    vsize = -(-vsize // logical) * logical
    if not 0 < vsize < 1 << 64:
        raise Unbuildable()
    page83 = items.get(PAGE83) or uuid.uuid4().bytes_le
    src[PAGE83] = SURVIVING if PAGE83 in items else "new GUID"
    locator = items.get(vhdx.MD_PARENT_LOCATOR)
    if differencing and not locator:
        rep["parent_locator"] = "differencing disk whose parent locator did not survive: written without one"
    src[vhdx.MD_PARENT_LOCATOR] = SURVIVING if locator else "none"
    # an item that is present but too short, zero or implausible did not survive either
    rebuild_meta = meta_off is None or read(meta_off, 8) != b"metadata" or PAGE83 not in items or any(
        src[g] != SURVIVING for g in (vhdx.MD_FILE_PARAMETERS, vhdx.MD_VIRTUAL_DISK_SIZE, vhdx.MD_LOGICAL_SECTOR,
                                      vhdx.MD_PHYSICAL_SECTOR))
    # the BAT region must hold an entry for every payload block and sector bitmap (2.5)
    nb = -(-vsize // blk)
    cr = (1 << 23) * logical // blk
    total = -(-nb // cr) * (cr + 1) if differencing else nb + (nb - 1) // cr
    bat_len = max(bat_len, -(-total * 8 // MiB) * MiB)
    if bat_len >= 1 << 32:              # a region table entry holds the length in 32 bits
        raise Unbuildable()
    # --- log location --------------------------------------------------------------------------
    if good:
        cur = max(good, key=lambda h: h.sequence)
        log_off, log_len = cur.log_offset, cur.log_length
        data_write = cur.data_write_guid
        rep["log"] = "from the surviving header"
    else:
        used = [(bat_off, bat_len)] + ([(meta_off, MiB)] if meta_off is not None else [])
        log_off, log_len = None, MiB
        for h in hdrs:                 # a damaged header may still name its log sanely
            if h.log_offset and h.log_offset % MiB == 0 and h.log_length % MiB == 0 and 0 < h.log_length <= 64 * MiB \
                    and h.log_offset + h.log_length <= fsize \
                    and not any(a < h.log_offset + h.log_length and h.log_offset < a + n for a, n in used + payload):
                log_off, log_len = h.log_offset, h.log_length
        if log_off is None:
            log_off = _slot(used + payload, fsize)
        rep["log"] = "free slot" if not any(h.log_offset == log_off for h in hdrs) else "damaged header's log fields"
        data_write = uuid.uuid4()
    if meta_off is None:
        meta_off = _slot([(bat_off, bat_len), (log_off, log_len)] + payload, fsize)
        rep["metadata_offset"] = "free slot"
    # --- patches -------------------------------------------------------------------------------
    if read(0, 8) != vhdx.FILE_ID_SIG:
        patches.append((0, file_identifier(creator)))
        rep["file_identifier"] = "rewritten"
    if len(good) < 2:
        seq = max([h.sequence for h in hdrs if h.valid] + [0]) + 1
        if seq + 1 >= 1 << 64:
            raise Unbuildable()
        fw = uuid.uuid4()
        for k, o in enumerate(vhdx.HEADER_OFFSETS):
            patches.append((o, header(seq + k, fw, data_write, log_off, log_len)))
        if not good:
            patches.append((log_off, bytes(log_len)))     # an empty log (LogGuid zero)
        rep["headers"] = "rebuilt from the surviving header" if good else "rebuilt (none survived)"
    if not all(regions_ok):
        patches += [(o, region_table(bat_off, bat_len, meta_off, MiB)) for o in vhdx.REGION_OFFSETS]
        rep["region_tables"] = "rebuilt from the other copy" if any(regions_ok) else "rebuilt from the located BAT and metadata"
    if rebuild_meta:
        patches.append((meta_off, metadata_region(blk, bool(flags & 1), differencing, vsize, logical, physical,
                                                  page83, locator)))
        rep["metadata"] = "rebuilt"
    rep["metadata_sources"] = {k: src[g] for k, g in (("file_parameters", vhdx.MD_FILE_PARAMETERS),
                                                      ("virtual_disk_size", vhdx.MD_VIRTUAL_DISK_SIZE),
                                                      ("logical_sector", vhdx.MD_LOGICAL_SECTOR),
                                                      ("physical_sector", vhdx.MD_PHYSICAL_SECTOR),
                                                      ("page83", PAGE83), ("parent_locator", vhdx.MD_PARENT_LOCATOR))}
    rep.update(block_size=blk, virtual_size=vsize, logical_sector=logical, physical_sector=physical,
               bat_offset=bat_off, bat_length=bat_len, metadata_offset=meta_off, log_offset=log_off,
               log_length=log_len, differencing=differencing)
    return patches, rep
