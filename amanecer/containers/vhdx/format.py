"""VHDX structures (MS-VHDX v1.0), parsed from any byte reader.

A reader is a callable read(file_offset, length) -> bytes that returns bytes of
the *VHDX file* (not of the host disk). amanecer supplies readers backed by a
reconstructed host-to-file mapping, so the same parser works on intact files,
carved files and reassembled fragments.
"""
from __future__ import annotations

import struct
import uuid
from dataclasses import dataclass, field

KiB, MiB = 1024, 1024 * 1024

FILE_ID_SIG = b"vhdxfile"
HEADER_OFFSETS = (64 * KiB, 128 * KiB)
REGION_OFFSETS = (192 * KiB, 256 * KiB)

BAT_GUID = uuid.UUID("2DC27766-F623-4200-9D64-115E9BFD4A08")
METADATA_GUID = uuid.UUID("8B7CA206-4790-4B9A-B8FE-575F050F886E")

MD_FILE_PARAMETERS = uuid.UUID("CAA16737-FA36-4D43-B3B6-33F0AA44E76B")
MD_VIRTUAL_DISK_SIZE = uuid.UUID("2FA54224-CD1B-4876-B211-5DBED83BF4B8")
MD_LOGICAL_SECTOR = uuid.UUID("8141BF1D-A96F-4709-BA47-F233A8FAAB5F")
MD_PHYSICAL_SECTOR = uuid.UUID("CDA348C7-445D-4471-9CC9-E9885251C556")
MD_PARENT_LOCATOR = uuid.UUID("A8D35F2D-B30B-454D-ABF7-D3D84834AB0C")

# Payload block states
PAYLOAD_NOT_PRESENT, PAYLOAD_UNDEFINED, PAYLOAD_ZERO, PAYLOAD_UNMAPPED = 0, 1, 2, 3
PAYLOAD_FULLY_PRESENT, PAYLOAD_PARTIALLY_PRESENT = 6, 7
PRESENT_STATES = (PAYLOAD_FULLY_PRESENT, PAYLOAD_PARTIALLY_PRESENT)


from ...core.crc import crc32c  # noqa: E402,F401  (re-exported)


def _checksum_ok(buf: bytes, cks_off: int = 4) -> bool:
    stored = struct.unpack_from("<I", buf, cks_off)[0]
    zeroed = buf[:cks_off] + b"\0\0\0\0" + buf[cks_off + 4:]
    return crc32c(zeroed) == stored


# --- Structures ---------------------------------------------------------------
@dataclass
class Header:
    offset: int
    valid: bool
    sequence: int = 0
    log_offset: int = 0
    log_length: int = 0
    log_guid: uuid.UUID | None = None
    version: int = 0
    file_write_guid: uuid.UUID | None = None
    data_write_guid: uuid.UUID | None = None


@dataclass
class Region:
    guid: uuid.UUID
    file_offset: int
    length: int
    required: bool


@dataclass
class VhdxInfo:
    creator: str
    headers: list[Header]
    regions: list[Region]
    region_table_valid: bool
    block_size: int = 0
    virtual_size: int = 0
    logical_sector: int = 512
    physical_sector: int = 4096
    has_parent: bool = False
    leave_allocated: bool = False
    bat_offset: int = 0
    bat_length: int = 0
    parent_locator: dict = field(default_factory=dict)   # key -> value (MS-VHDX 2.6.2.6)
    warnings: list[str] = field(default_factory=list)

    @property
    def chunk_ratio(self) -> int:
        return (2 ** 23 * self.logical_sector) // self.block_size

    @property
    def payload_blocks(self) -> int:
        return -(-self.virtual_size // self.block_size)

    @property
    def log_dirty(self) -> bool:
        h = self.current_header
        return bool(h and h.log_guid and h.log_guid.int != 0)

    @property
    def current_header(self) -> Header | None:
        valid = [h for h in self.headers if h.valid]
        return max(valid, key=lambda h: h.sequence) if valid else None


def parse_file_identifier(buf: bytes) -> str | None:
    if buf[:8] != FILE_ID_SIG:
        return None
    return buf[8:8 + 512].decode("utf-16-le", "replace").rstrip("\0")


def parse_header(buf: bytes, offset: int) -> Header:
    if buf[:4] != b"head":
        return Header(offset, False)
    valid = _checksum_ok(buf[:4 * KiB])
    seq, = struct.unpack_from("<Q", buf, 8)
    log_guid = uuid.UUID(bytes_le=bytes(buf[48:64]))
    _logver, version, log_len, log_off = struct.unpack_from("<HHIQ", buf, 64)
    return Header(offset, valid, seq, log_off, log_len, log_guid, version,
                  uuid.UUID(bytes_le=bytes(buf[16:32])), uuid.UUID(bytes_le=bytes(buf[32:48])))


def parse_region_table(buf: bytes) -> tuple[list[Region], bool]:
    if buf[:4] != b"regi":
        return [], False
    valid = _checksum_ok(buf[:64 * KiB])
    count, = struct.unpack_from("<I", buf, 8)
    regs = []
    for i in range(min(count, 2047)):
        o = 16 + 32 * i
        g = uuid.UUID(bytes_le=bytes(buf[o:o + 16]))
        foff, length, req = struct.unpack_from("<QII", buf, o + 16)
        regs.append(Region(g, foff, length, bool(req & 1)))
    return regs, valid


def parse(read) -> VhdxInfo:
    """Parse a VHDX through `read(file_offset, n)`. Never raises on bad data;
    problems are reported in `warnings` and the `valid` flags."""
    creator = parse_file_identifier(read(0, 64 * KiB)) or ""
    headers = [parse_header(read(o, 4 * KiB), o) for o in HEADER_OFFSETS]
    regions, rvalid = parse_region_table(read(REGION_OFFSETS[0], 64 * KiB))
    if not rvalid:
        r2, v2 = parse_region_table(read(REGION_OFFSETS[1], 64 * KiB))
        if v2 or not regions:
            regions, rvalid = r2, v2
    info = VhdxInfo(creator, headers, regions, rvalid)
    if not any(h.valid for h in headers):
        info.warnings.append("no header passed its CRC-32C check")
    if not rvalid:
        info.warnings.append("region table failed its CRC-32C check")
    for r in regions:
        if r.guid == BAT_GUID:
            info.bat_offset, info.bat_length = r.file_offset, r.length
        elif r.guid == METADATA_GUID:
            _parse_metadata(read, r, info)
    if info.log_dirty:
        info.warnings.append("log is not empty (unreplayed writes may be missing)")
    return info


def _parse_metadata(read, region: Region, info: VhdxInfo) -> None:
    buf = read(region.file_offset, min(region.length, 1 * MiB))
    if buf[:8] != b"metadata":
        info.warnings.append("metadata table signature missing")
        return
    count, = struct.unpack_from("<H", buf, 10)
    for i in range(min(count, 2047)):
        o = 32 + 32 * i
        g = uuid.UUID(bytes_le=bytes(buf[o:o + 16]))
        ioff, ilen = struct.unpack_from("<II", buf, o + 16)
        item = buf[ioff:ioff + ilen]
        if g == MD_FILE_PARAMETERS and len(item) >= 8:
            info.block_size, flags = struct.unpack_from("<II", item)
            info.leave_allocated = bool(flags & 1)
            info.has_parent = bool(flags & 2)
        elif g == MD_VIRTUAL_DISK_SIZE and len(item) >= 8:
            info.virtual_size, = struct.unpack_from("<Q", item)
        elif g == MD_LOGICAL_SECTOR and len(item) >= 4:
            info.logical_sector, = struct.unpack_from("<I", item)
        elif g == MD_PHYSICAL_SECTOR and len(item) >= 4:
            info.physical_sector, = struct.unpack_from("<I", item)
        elif g == MD_PARENT_LOCATOR and len(item) >= 20:
            info.parent_locator = parse_parent_locator(item)
    # MS-VHDX 2.6.2: block size a power of two from 1 MiB to 256 MiB, sectors 512 or 4096 bytes
    if info.block_size and not (1 << 20 <= info.block_size <= 256 << 20
                                and info.block_size & (info.block_size - 1) == 0):
        info.warnings.append(f"implausible block size {info.block_size} in metadata (ignored)")
        info.block_size = 0
    if info.logical_sector not in (512, 4096):
        info.warnings.append(f"implausible logical sector size {info.logical_sector} (512 assumed)")
        info.logical_sector = 512
    if not info.block_size or not info.virtual_size:
        info.warnings.append("block size or virtual size missing from metadata")


def parse_parent_locator(item: bytes) -> dict:
    """Parent locator (MS-VHDX 2.6.2.6): LocatorType GUID, Reserved, KeyValueCount, then entries
    of KeyOffset, ValueOffset (from the item start), KeyLength, ValueLength; UTF-16LE strings.
    Keys: parent_linkage (the parent's DataWriteGuid), parent_linkage2, relative_path,
    volume_path, absolute_win32_path."""
    out = {}
    _res, n = struct.unpack_from("<HH", item, 16)
    for i in range(min(n, 64)):
        o = 20 + 12 * i
        if o + 12 > len(item):
            break
        ko, vo, kl, vl = struct.unpack_from("<IIHH", item, o)
        k = item[ko:ko + kl].decode("utf-16-le", "replace")
        out[k] = item[vo:vo + vl].decode("utf-16-le", "replace")
    return out


def guid_text(g) -> str:
    return "{" + str(g).lower() + "}" if g else ""


@dataclass
class BatEntry:
    block: int          # payload block number (virtual offset = block * block_size)
    state: int
    file_offset: int    # offset of the payload block inside the VHDX file


def read_bat(read, info: VhdxInfo) -> list[BatEntry]:
    """Payload-block entries only (sector-bitmap entries are skipped)."""
    if not info.block_size:
        return []
    raw = read(info.bat_offset, info.bat_length)
    cr = info.chunk_ratio
    out = []
    for blk in range(info.payload_blocks):
        idx = blk + blk // cr
        if (idx + 1) * 8 > len(raw):
            break
        v, = struct.unpack_from("<Q", raw, idx * 8)
        out.append(BatEntry(blk, v & 7, (v >> 20) << 20))
    return out


SB_BLOCK_PRESENT = 6


def read_sector_bitmaps(read, info: VhdxInfo, blocks):
    """(ranges, unknown, bitmap_blocks) for partially present payload blocks:
    ranges: block -> [(a, b)] byte ranges held in this file; unknown: blocks whose bitmap is not
    readable (yet); bitmap_blocks: chunk -> file offset of its sector bitmap block (1 MiB).
    Each chunk (chunk_ratio payload blocks) has a 1 MiB sector bitmap block whose BAT entry
    follows the chunk's payload entries; one bit per logical sector, LSB first (MS-VHDX 2.5).
    A partially present block always has at least one sector present, so an all-zero bitmap
    means the bitmap was not read (not mapped), not an empty block."""
    out, unknown, sbs = {}, set(), {}
    if not blocks:
        return out, unknown, sbs
    raw = read(info.bat_offset, info.bat_length)
    cr, ls = info.chunk_ratio, info.logical_sector
    spb = info.block_size // ls
    cache = {}
    for blk in sorted(blocks):
        chunk = blk // cr
        if chunk not in cache:
            idx = (chunk + 1) * (cr + 1) - 1
            v = struct.unpack_from("<Q", raw, idx * 8)[0] if (idx + 1) * 8 <= len(raw) else 0
            if v & 7 == SB_BLOCK_PRESENT:
                sbs[chunk] = (v >> 20) << 20
            cache[chunk] = read((v >> 20) << 20, MiB) if v & 7 == SB_BLOCK_PRESENT else None
        bm = cache[chunk]
        first = (blk % cr) * spb
        part = bm[first // 8:(first + spb) // 8] if bm is not None else b""
        if not part or part.count(0) == len(part):
            unknown.add(blk)
            continue
        out[blk] = bit_ranges(int.from_bytes(part, "little"), spb, ls)
    return out, unknown, sbs


def bit_ranges(bits: int, n: int, unit: int) -> list:
    """Runs of set bits (bit k = unit k) as byte ranges [(a, b)]."""
    ranges, s = [], None
    for k in range(n + 1):
        on = k < n and (bits >> k) & 1
        if on and s is None:
            s = k
        elif not on and s is not None:
            ranges.append((s * unit, k * unit))
            s = None
    return ranges


def plausible_bat(entries: list[BatEntry], file_size_hint: int | None = None) -> float:
    """Fraction of entries that look structurally sane (used to judge a BAT read
    through an uncertain mapping)."""
    if not entries:
        return 0.0
    good = 0
    seen = set()
    for e in entries:
        if e.state in (PAYLOAD_NOT_PRESENT, PAYLOAD_ZERO, PAYLOAD_UNMAPPED, PAYLOAD_UNDEFINED):
            good += e.file_offset == 0 or e.state == PAYLOAD_UNMAPPED
        elif e.state in PRESENT_STATES:
            ok = e.file_offset >= 1 * MiB and e.file_offset not in seen
            if file_size_hint:
                ok = ok and e.file_offset < file_size_hint
            good += ok
            seen.add(e.file_offset)
    return good / len(entries)
