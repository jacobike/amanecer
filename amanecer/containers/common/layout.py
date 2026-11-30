"""What a container plugin tells the shared assembler about its format.

Every supported container (VHDX, VHD, sparse VMDK, qcow2, VDI, raw/fixed disks) maps the
guest's virtual disk onto its own file in fixed-size blocks. A `Layout` is that
map, parsed from whatever part of the container file is readable.

A virtual block is in one of these states:
  stored      `blocks[b]` is the file offset of its bytes
  compressed  `compressed[b] = (file_offset, length, codec)`: a compressed stream that
              inflates to the block (qcow2 compressed clusters, stream-optimized VMDK grains)
  zero        `b in zero`: reads as zeros and hides any parent (VHDX PAYLOAD_ZERO,
              qcow2 zero flag, VMDK zero grain, VDI zero block)
  absent      anything else: zeros for a standalone disk, the parent's bytes in a chain
A stored or compressed block may be only partly present (VHD/VHDX sector bitmaps of a
differencing disk, qcow2 subclusters): `partial[b]` then lists the byte ranges within the
block that this file holds; the rest is absent.
"""
from __future__ import annotations

from dataclasses import dataclass, field

STORED, COMPRESSED, ZERO, ABSENT = "stored", "compressed", "zero", "absent"


@dataclass
class Layout:
    kind: str                       # "vhdx", "vhd", "vmdk", ...
    virtual_size: int               # bytes of guest virtual disk
    block_size: int                 # bytes per block (VHDX payload block, VHD block, VMDK grain)
    blocks: dict                    # virtual block number -> file offset of that block's data
    file_size: int                  # size of the container file
    creator: str = ""
    warnings: list = field(default_factory=list)
    details: dict = field(default_factory=dict)      # format-specific facts for the report
    identity: bool = False          # raw/fixed layouts: file offset == virtual offset
    metadata_end: int = 0           # file offset up to which the format's own metadata (headers, tables) lies
    compressed: dict = field(default_factory=dict)   # block -> (file_offset, length, codec[, prefix])
    #   prefix: bytes the format stores right before the stream (a VMDK grain marker), checked and
    #   searched for as evidence
    zero: set = field(default_factory=set)           # blocks that read as zeros and hide a parent
    partial: dict = field(default_factory=dict)      # block -> [(a, b)] byte ranges within the block held here
    parent: dict | None = None      # differencing disk: how to recognise the parent (see common/chain.py)
    ids: dict = field(default_factory=dict)          # identifiers a child may use to name this file as parent
    reparse: bool = False           # block tables lie outside the mapped part: parse again as fragments are placed
    overlay: list = field(default_factory=list)      # (file_offset, bytes) applied over the file (VHDX log replay)
    checks: list = field(default_factory=list)       # (file_offset, length, check(bytes) -> bool|None, weight, kind)
    #   structural evidence from the format itself, used like guest anchors
    tables: list = field(default_factory=list)       # (file_offset, length) of metadata that must be mapped too
    #   (e.g. VHDX sector bitmap blocks); details["bitmap_unknown"] lists blocks whose bitmap is unread
    decrypt: object = None          # decrypt(file_offset, virtual_offset, bytes) -> bytes for stored blocks,
    #   512-byte aligned (encrypted qcow2 with a user-supplied key); None: stored bytes are the guest's
    decrypt_file: object = None     # decrypt_file(file_offset, bytes) -> bytes: the same, by file offset alone
    #   (used to check guest anchors at candidate host placements)
    zero_partial: dict = field(default_factory=dict)  # block -> subcluster ranges that hide a parent
    partial_table: object = None    # partial_table(block) -> (file_offset, length) of the sector bitmap
    #   that says which part of a partial block the file holds, or None

    def file_offset(self, v: int):
        """File offset of virtual-disk byte v, or None if that block is not stored (uncompressed) in the file."""
        if self.identity:
            return v if 0 <= v < self.virtual_size else None
        blk, within = divmod(v, self.block_size)
        f = self.blocks.get(blk)
        if f is None:
            return None
        if self.partial and blk in self.partial and not any(a <= within < b for a, b in self.partial[blk]):
            return None
        return f + within

    def segment(self, v: int, end: int):
        """(state, info, n): the state of virtual bytes [v, v+n), n > 0, all alike, v+n <= end.
        info is the file offset of byte v (stored), (file_offset, length, codec, within) (compressed)
        or None."""
        if self.identity:
            if v >= self.virtual_size:
                return ABSENT, None, end - v
            return STORED, v, min(end, self.virtual_size) - v
        bs = self.block_size
        blk, within = divmod(v, bs)
        n = min(bs - within, end - v)
        for a, b in self.zero_partial.get(blk, ()):
            if a <= within < b:
                return ZERO, None, min(n, b - within)
            if a > within:
                n = min(n, a - within)
                break
        if blk in self.partial and (blk in self.blocks or blk in self.compressed):
            inside = False
            for a, b in self.partial[blk]:
                if a <= within < b:
                    n, inside = min(n, b - within), True
                    break
                if a > within:
                    n = min(n, a - within)
            if not inside:
                return ABSENT, None, n
        f = self.blocks.get(blk)
        if f is not None:
            return STORED, f + within, n
        c = self.compressed.get(blk)
        if c is not None:
            return COMPRESSED, (c[0], c[1], c[2], within), n
        if blk in self.zero:
            return ZERO, None, n
        return ABSENT, None, n

    def needed(self, a: int, b: int) -> bool:
        """Does any stored block, compressed stream, table or structure the format checks for (an L2
        table named but not read yet) fall into file range [a, b)?"""
        if self.identity:
            return a < min(b, self.virtual_size)
        bs = self.block_size
        return (any(f < b and f + bs > a for f in self.blocks.values())
                or any(c[0] < b and c[0] + c[1] > a for c in self.compressed.values())
                or any(f < b and f + n > a for f, n in self.tables)
                or any(c[0] < b and c[0] + c[1] > a for c in self.checks))

    def present_blocks(self):
        if self.identity:
            return {i: i * self.block_size for i in range(-(-self.virtual_size // self.block_size))}
        return self.blocks

    def stored_ranges(self):
        """(block, file_offset, length) of every byte range this file holds for the guest."""
        for b, f in self.present_blocks().items():
            yield b, f, self.block_size
        for b, c in self.compressed.items():
            yield b, c[0], c[1]


def overlay_read(read, overlay):
    """read(offset, n) with (file_offset, bytes) patches laid over it (later patches win)."""
    if not overlay:
        return read

    def r(o, n):
        b = None
        for po, pb in overlay:
            if po < o + n and o < po + len(pb):
                if b is None:
                    b = bytearray(read(o, n))
                a, e = max(o, po), min(o + n, po + len(pb))
                b[a - o:e - o] = pb[a - po:e - po]
        return read(o, n) if b is None else bytes(b)
    return r
