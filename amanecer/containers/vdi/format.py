"""VDI (VirtualBox Disk Image) structures, from VirtualBox's VDICore.h (header version 1.1).

All integers are little-endian.
  0x000  pre-header: 64 bytes of text ("<<< Oracle VM VirtualBox Disk Image >>>\\n" or another
         creator's banner), u32 signature 0xBEDA107F (@0x40), u32 version (@0x44, 0x00010001)
  0x048  header 1.1: cbHeader, u32 type (1 normal/dynamic, 2 fixed, 3 undo, 4 differencing),
         fFlags, szComment[256], offBlocks (@0x154), offData (@0x158), legacy geometry (16 bytes),
         dummy, cbDisk (u64 @0x170), cbBlock (@0x178), cbBlockExtra (@0x17C), cBlocks (@0x180),
         cBlocksAllocated (@0x184), uuidCreate (@0x188), uuidModify (@0x198), uuidLinkage
         (@0x1A8, the parent's uuidCreate), uuidParentModify (@0x1B8), LCHS geometry
Block map at offBlocks: one u32 per virtual block, the index of the stored block, or
0xFFFFFFFF (not allocated: zeros, or the parent's data in a differencing image) or 0xFFFFFFFE
(zero block). Block k is stored at offData + k * (cbBlockExtra + cbBlock) + cbBlockExtra.
"""
from __future__ import annotations

import struct
import uuid
from dataclasses import dataclass, field

SIGNATURE = 0xBEDA107F
SIG_BYTES = struct.pack("<I", SIGNATURE)
BLOCK_FREE, BLOCK_ZERO = 0xFFFFFFFF, 0xFFFFFFFE
TYPE_NORMAL, TYPE_FIXED, TYPE_UNDO, TYPE_DIFF = 1, 2, 3, 4


@dataclass
class VdiInfo:
    valid: bool
    banner: str = ""
    version: int = 0
    image_type: int = 0
    off_blocks: int = 0
    off_data: int = 0
    disk_size: int = 0
    block_size: int = 0
    block_extra: int = 0
    n_blocks: int = 0
    n_allocated: int = 0
    uuid_create: str = ""
    uuid_modify: str = ""
    uuid_linkage: str = ""
    uuid_parent_modify: str = ""
    blocks: dict = field(default_factory=dict)    # virtual block -> file offset
    zero: set = field(default_factory=set)
    warnings: list = field(default_factory=list)


MAX_ENTRY_WARNINGS = 1000      # implausible block map entries named one by one


def _u(b: bytes) -> str:
    return "" if b == bytes(16) else str(uuid.UUID(bytes_le=bytes(b)))


def parse_header(buf: bytes) -> VdiInfo:
    if len(buf) < 0x1C8 or buf[0x40:0x44] != SIG_BYTES:
        return VdiInfo(False)
    ver, = struct.unpack_from("<I", buf, 0x44)
    _cb, typ, _fl = struct.unpack_from("<III", buf, 0x48)
    ob, od = struct.unpack_from("<II", buf, 0x154)
    disk, bs, extra, nb, na = struct.unpack_from("<QIIII", buf, 0x170)
    ok = ver >> 16 == 1 and typ in (1, 2, 3, 4) and bs and bs % 512 == 0 and nb * bs >= disk and ob and od
    return VdiInfo(bool(ok), buf[:64].split(b"\0")[0].decode("latin-1").strip(), ver, typ, ob, od, disk, bs, extra,
                   nb, na, _u(buf[0x188:0x198]), _u(buf[0x198:0x1A8]), _u(buf[0x1A8:0x1B8]), _u(buf[0x1B8:0x1C8]))


def parse(read) -> VdiInfo:
    info = parse_header(read(0, 512))
    if not info.valid:
        return info
    n = min(info.n_blocks, 1 << 24)
    raw = read(info.off_blocks, 4 * n)
    stride = info.block_size + info.block_extra
    seen = set()
    skipped = 0
    limit = max(info.n_allocated, 1) * 2
    # A damaged block count can name millions of entries, nearly all of them free or repeated.
    # Whole chunks of one such value are settled without visiting each entry.
    step = 4 * 4096
    free, same = b"\xff" * step, None
    for at in range(0, len(raw) - len(raw) % 4, step):
        chunk = raw[at:at + step]
        if chunk == free:
            continue
        if chunk == same:
            skipped += len(chunk) // 4
            continue
        first = at // 4
        for i, e in enumerate(struct.unpack(f"<{len(chunk) // 4}I", chunk), first):
            if e == BLOCK_ZERO:
                info.zero.add(i)
            elif e != BLOCK_FREE:
                if e >= limit or e in seen:
                    skipped += 1
                    if skipped <= MAX_ENTRY_WARNINGS:
                        info.warnings.append(
                            f"block map entry {i} points to stored block {e}, implausible; skipped")
                    continue
                seen.add(e)
                info.blocks[i] = info.off_data + e * stride + info.block_extra
        # every entry of this chunk is now either seen or out of range, so an equal chunk adds nothing
        same = chunk if len(chunk) == step and chunk == chunk[:4] * 4096 and chunk[:4] not in (
            b"\xff\xff\xff\xff", BLOCK_ZERO.to_bytes(4, "little")) else None
    if skipped > MAX_ENTRY_WARNINGS:
        # a damaged block count can name millions of entries: the rest are counted, not listed
        info.warnings.append(f"{skipped - MAX_ENTRY_WARNINGS} more block map entries point to implausible "
                             f"stored blocks; skipped")
    if info.image_type == TYPE_DIFF:
        info.warnings.append("differencing image; the parent (uuidLinkage) is needed for unallocated blocks")
    return info
