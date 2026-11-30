"""VHD structures, from Microsoft's "Virtual Hard Disk Image Format Specification" (v1.0, 2006).

All integers are big-endian. A VHD ends with a 512-byte footer ("conectix"). Dynamic and
differencing disks also keep a copy of the footer at offset 0, followed by a dynamic disk
header ("cxsparse") that points to the Block Allocation Table. Each BAT entry is the sector
offset of a block; a block is a sector bitmap followed by `block_size` bytes of data.
Fixed disks are the raw virtual disk followed by the footer.
"""
from __future__ import annotations

import struct
from dataclasses import dataclass, field

FOOTER_COOKIE = b"conectix"
DYN_COOKIE = b"cxsparse"
TYPE_FIXED, TYPE_DYNAMIC, TYPE_DIFFERENCING = 2, 3, 4
UNUSED = 0xFFFFFFFF


def checksum(buf: bytes, field_off: int) -> int:
    """One's complement of the byte sum, excluding the 4-byte checksum field."""
    return ~(sum(buf) - sum(buf[field_off:field_off + 4])) & 0xFFFFFFFF


@dataclass
class Footer:
    valid: bool
    disk_type: int = 0
    data_offset: int = 0
    current_size: int = 0
    creator_app: str = ""
    uuid: bytes = b""


def parse_footer(buf: bytes) -> Footer:
    if len(buf) < 512 or buf[:8] != FOOTER_COOKIE:
        return Footer(False)
    data_offset, = struct.unpack_from(">Q", buf, 16)
    app = buf[28:32].decode("latin-1", "replace")
    current_size, = struct.unpack_from(">Q", buf, 48)
    dtype, cks = struct.unpack_from(">II", buf, 60)
    return Footer(cks == checksum(buf[:512], 64), dtype, data_offset, current_size, app, bytes(buf[68:84]))


@dataclass
class DynamicHeader:
    valid: bool
    table_offset: int = 0
    max_entries: int = 0
    block_size: int = 0
    parent_name: str = ""
    parent_uuid: bytes = b""
    parent_locators: list = field(default_factory=list)   # (platform code, data space, length, offset)


def parse_dynamic_header(buf: bytes) -> DynamicHeader:
    """Dynamic disk header (spec "Dynamic Disk Header Specification"): Cookie, Data Offset,
    Table Offset (8 @16), Header Version, Max Table Entries, Block Size, Checksum (@28..40),
    Parent Unique ID (16 @40), Parent Time Stamp (@56), Parent Unicode Name (512 @64,
    UTF-16 big-endian), eight Parent Locator Entries (24 bytes each @576)."""
    if len(buf) < 1024 or buf[:8] != DYN_COOKIE:
        return DynamicHeader(False)
    table_offset, = struct.unpack_from(">Q", buf, 16)
    max_entries, block_size, cks = struct.unpack_from(">III", buf, 28, )
    parent = buf[64:576].decode("utf-16-be", "replace").rstrip("\0")
    locs = []
    for i in range(8):
        code, space, length, _r, off = struct.unpack_from(">4sIIIQ", buf, 576 + 24 * i)
        if code != bytes(4):
            locs.append((code.decode("latin-1"), space, length, off))
    return DynamicHeader(cks == checksum(buf[:1024], 36), table_offset, max_entries, block_size, parent,
                         bytes(buf[40:56]), locs)


@dataclass
class VhdInfo:
    footer: Footer
    dynamic: DynamicHeader | None
    bat: list = field(default_factory=list)       # sector offsets (UNUSED where absent)
    warnings: list = field(default_factory=list)

    @property
    def bitmap_bytes(self) -> int:
        bs = self.dynamic.block_size if self.dynamic else 0
        return -(-(bs // 512) // 8 // 512) * 512 if bs else 0


def parse(read, footer: "Footer | None" = None) -> VhdInfo:
    """Parse a dynamic/differencing VHD through read(file_offset, n) (header copy at offset 0).
    footer: the end-of-file footer, used when the copy at offset 0 is damaged."""
    ft = parse_footer(read(0, 512))
    if not ft.valid and footer is not None and footer.valid:
        info = VhdInfo(footer, None)
        info.warnings.append("footer copy at offset 0 damaged; the footer at the end of the file was used")
        ft = footer
    else:
        info = VhdInfo(ft, None)
    if not ft.valid:
        info.warnings.append("footer copy at offset 0 missing or its checksum is wrong")
        if ft.disk_type == 0:
            return info
    if ft.disk_type not in (TYPE_DYNAMIC, TYPE_DIFFERENCING):
        return info
    dh = parse_dynamic_header(read(ft.data_offset, 1024))
    info.dynamic = dh
    if not dh.valid:
        info.warnings.append("dynamic disk header checksum is wrong")
    if not dh.block_size or dh.block_size % 512:
        info.warnings.append("dynamic header has no usable block size")
        return info
    if ft.disk_type == TYPE_DIFFERENCING:
        info.warnings.append(f"differencing disk; parent {dh.parent_name!r} is needed for unchanged blocks")
    n = min(dh.max_entries, 1 << 22)
    raw = read(dh.table_offset, 4 * n)
    info.bat = list(struct.unpack(f">{n}I", raw[:4 * n]))
    return info


def sector_ranges(bitmap: bytes, block_size: int) -> list:
    """Byte ranges of a block whose sectors the bitmap marks as present in this file. The bitmap
    holds one bit per 512-byte sector, most significant bit of byte 0 first."""
    n = block_size // 512
    bits = int.from_bytes(bitmap[:-(-n // 8)], "big")
    tot = -(-n // 8) * 8
    ranges, s = [], None
    for k in range(n + 1):
        on = k < n and (bits >> (tot - 1 - k)) & 1
        if on and s is None:
            s = k
        elif not on and s is not None:
            ranges.append((s * 512, k * 512))
            s = None
    return ranges
