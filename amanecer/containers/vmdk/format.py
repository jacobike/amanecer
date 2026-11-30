"""Hosted sparse VMDK extents, from VMware's "Virtual Disk Format 1.1" technical note.

A monolithic sparse VMDK starts with a 512-byte SparseExtentHeader (magic "KDMV",
little-endian), followed by an embedded text descriptor, a redundant and a primary grain
directory (GD). Each GD entry is the sector offset of a grain table (GT); each GT entry is the
sector offset of a grain (default 64 KiB) or 0 if the grain is not allocated.

Stream-optimized extents (createType "streamOptimized", also the disks inside an OVA) store
each grain deflate-compressed (RFC 1950 zlib stream) behind a grain marker: Val (the grain's
LBA in sectors, u64), Size (compressed bytes, u32), then the data, padded to a sector. Metadata
blocks are preceded by a marker sector with Size 0, Val = their length in sectors and a Type:
0 end of stream, 1 grain table, 2 grain directory, 3 footer. qemu-img writes the GD and GTs in the
header area; VMware tools write them at the end (header gdOffset = GD_AT_END) and repeat the
header as a footer just before the end-of-stream marker.

Delta links (child disks) name their parent in the descriptor: parentCID equals the parent's CID,
parentFileNameHint its file name. A GTE of 1 is a zeroed grain when the header has the
zeroed-grain flag (bit 2).
"""
from __future__ import annotations

import struct
from dataclasses import dataclass, field

MAGIC = b"KDMV"
FLAG_REDUNDANT_GT = 1 << 1
FLAG_ZERO_GRAIN = 1 << 2
FLAG_COMPRESSED = 1 << 16
FLAG_MARKERS = 1 << 17
GD_AT_END = 0xFFFFFFFFFFFFFFFF


@dataclass
class VmdkInfo:
    valid: bool
    version: int = 0
    flags: int = 0
    capacity: int = 0            # sectors
    grain_size: int = 0          # sectors
    descriptor_offset: int = 0
    descriptor_size: int = 0
    gtes_per_gt: int = 512
    rgd_offset: int = 0
    gd_offset: int = 0
    overhead: int = 0
    compress: int = 0
    descriptor: str = ""
    grains: dict = field(default_factory=dict)     # grain number -> file offset
    zero_grains: set = field(default_factory=set)
    gd_used: int = 0                                # sector of the grain directory used
    warnings: list = field(default_factory=list)

    def desc(self, key: str) -> str:
        """A value from the embedded descriptor (key=value lines)."""
        for line in self.descriptor.splitlines():
            k, _, v = line.partition("=")
            if k.strip() == key:
                return v.strip().strip('"')
        return ""

    @property
    def stream_optimized(self) -> bool:
        return bool(self.flags & FLAG_COMPRESSED) or self.gd_offset == GD_AT_END


MAX_GRAIN = 1 << 16                 # sectors (32 MiB)
MAX_GTES = 4096
MAX_CAPACITY = 1 << 42              # sectors
MAX_GD_ENTRIES = 1 << 22            # a 16 MiB grain directory


def parse_header(buf: bytes) -> VmdkInfo:
    if len(buf) < 512 or buf[:4] != MAGIC:
        return VmdkInfo(False)
    (version, flags, capacity, grain, d_off, d_size, gtes, rgd, gd, overhead) = struct.unpack_from(
        "<IIQQQQIQQQ", buf, 4)
    newline_ok = buf[73:77] == b"\n \r\n"
    compress, = struct.unpack_from("<H", buf, 77)
    # bounds a hostile header cannot exceed (spec: grains are a power of two of at least 8 sectors,
    # 512 entries per grain table; capacity at most 2^42 sectors, 2 PiB)
    sane = 0 < grain <= MAX_GRAIN and 0 < gtes <= MAX_GTES and 0 < capacity <= MAX_CAPACITY and \
        -(-capacity // (grain * gtes)) <= MAX_GD_ENTRIES
    info = VmdkInfo(sane, version, flags, capacity, grain, d_off, d_size, gtes, rgd, gd, overhead, compress)
    if not newline_ok:
        info.warnings.append("newline-detection bytes damaged (file was transferred in text mode?)")
    return info


def _read_gd(read, info: VmdkInfo, gd_sector: int):
    n_gt = -(-info.capacity // (info.grain_size * info.gtes_per_gt))
    raw = read(gd_sector * 512, 4 * n_gt)
    return list(struct.unpack(f"<{n_gt}I", raw[:4 * n_gt]))


def parse(read) -> VmdkInfo:
    info = parse_header(read(0, 512))
    if not info.valid:
        return info
    if info.descriptor_offset and 0 < info.descriptor_size < 2048:
        info.descriptor = read(info.descriptor_offset * 512, info.descriptor_size * 512).split(b"\0")[0] \
            .decode("utf-8", "replace")
    if info.stream_optimized and info.gd_offset == GD_AT_END:
        return info                                  # tables at the end: see vmdk/stream.py
    return read_tables(read, info)


def read_tables(read, info: VmdkInfo) -> VmdkInfo:
    """Fill info.grains / zero_grains from the grain directory the header names."""
    best = None
    for name, gd in (("primary", info.gd_offset), ("redundant", info.rgd_offset)):
        if not gd or (name == "redundant" and not info.flags & FLAG_REDUNDANT_GT):
            continue
        gts = _read_gd(read, info, gd)
        grains, zero = {}, set()
        ok = 0
        seen_gt = set()
        for i, gt in enumerate(gts):
            if not gt:
                continue
            if gt in seen_gt:                          # tables are never shared; a hostile GD repeats one
                info.warnings.append(f"{name} grain directory names grain table {gt} twice")
                continue
            seen_gt.add(gt)
            raw = read(gt * 512, 4 * info.gtes_per_gt)
            ents = struct.unpack(f"<{info.gtes_per_gt}I", raw)
            ok += any(ents)
            for j, g in enumerate(ents):
                if g > 1:                              # 0: unallocated, 1: zero grain (VMDK 2+)
                    grains[i * info.gtes_per_gt + j] = g * 512
                elif g == 1 and info.flags & FLAG_ZERO_GRAIN:
                    zero.add(i * info.gtes_per_gt + j)
        if best is None or len(grains) > len(best[1]):
            best = (name, grains, zero, gd)
        if name == "primary" and grains:
            break
    if best is None:
        info.warnings.append("no readable grain directory")
        return info
    if best[0] == "redundant":
        info.warnings.append("primary grain directory unusable; redundant copy used")
    info.grains, info.zero_grains, info.gd_used = best[1], best[2], best[3]
    return info


def parse_marker(buf: bytes):
    """("grain", lba, size) / ("meta", type, sectors) / None for the marker at the start of buf."""
    if len(buf) < 16:
        return None
    val, size = struct.unpack_from("<QI", buf, 0)
    if size:
        return "grain", val, size
    t, = struct.unpack_from("<I", buf, 12)
    if t in (0, 1, 2, 3) and buf[16:512].count(0) == len(buf[16:512]):
        return "meta", t, val
    return None
