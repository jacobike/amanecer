"""The two on-disk layouts of a Unicode PST/OST: 512-byte pages and 4 KiB pages.

The 512-byte-page Unicode format (wVer 21 or 23) is specified in [MS-PST]
2.2.2.7 (pages) and 2.2.2.8 (blocks).

The 4 KiB-page format (wVer 36, written by Outlook 2013 and later, mostly in
OST files) is NOT in [MS-PST]. Everything here about it follows libpff's
documentation, "Personal Folder File (PFF) format" (J.B. Metz, sections "The
64-bit 4k page", "The 64-bit 4k page index B-tree node", "The 64-bit 4k page
block" and "64-bit 4k page table value reference"), and the structure
definitions in libpff's pff_index_node.h and pff_block.h:

  * pages are 4096 bytes; the page trailer sits at 4072 (ptype, ptype copy,
    wSig, CRC-32 of bytes 0..4071, BID) and is followed by 8 unknown bytes;
  * a B-tree page holds 4056 bytes of entries; cEnt and cEntMax are 16-bit
    (at 4056 and 4058), cbEnt at 4060 and the level at 4061; the entry
    formats are the same as in the 512-byte format;
  * data blocks are 512-byte aligned and end in a 24-byte trailer: cb, wSig,
    CRC-32 (of the cb stored bytes), BID, 2 unknown bytes, cbInflated, and 4
    unknown bytes;
  * where cb != cbInflated the stored bytes are a zlib stream (libpff calls
    zlib's uncompress()); the BBT records the stored size cb;
  * libpff decompresses first and then removes the permute/cyclic encoding;
  * an HID's block index is 13 bits (hid >> 19) and its heap index 14 bits.

libpff treats every wVer >= 36 as the 4 KiB format; amanecer accepts 36 and 37.
"""
from __future__ import annotations

import struct
import zlib
from dataclasses import dataclass


@dataclass(frozen=True)
class Layout:
    name: str
    page: int               # B-tree / AMap page size
    trailer: int            # offset of the page trailer (ptype, ptype, wSig, CRC, BID)
    entries: int            # bytes of B-tree entries per page
    align: int              # data block alignment
    block_trailer: int      # data block trailer size
    wver: int               # wVer written into a rebuilt header
    amap: int               # offset of the first allocation map page
    hid_shift: int          # HID block index = hid >> hid_shift

    def block_size(self, cb: int) -> int:
        """Bytes a block with cb stored bytes occupies on disk (data, padding, trailer)."""
        return (cb + self.block_trailer + self.align - 1) // self.align * self.align

    @property
    def max_cb(self) -> int:
        return 8176 if self.page == 512 else 65536 - self.block_trailer

    # -- B-tree page metadata ----------------------------------------------------
    def meta(self, pg) -> tuple[int, int, int, int]:
        """(cEnt, cEntMax, cbEnt, cLevel) of a B-tree page; zeros for a page cut short."""
        if len(pg) < self.page:
            return 0, 0, 0, 0
        if self.page == 512:
            return pg[488], pg[489], pg[490], pg[491]
        c, m = struct.unpack_from("<HH", pg, 4056)
        return c, m, pg[4060], pg[4061]

    def pack_meta(self, cent: int, cmax: int, cbent: int, level: int) -> bytes:
        if self.page == 512:
            return bytes([cent, cmax, cbent, level]) + bytes(4)
        return struct.pack("<HHBB", cent, cmax, cbent, level) + bytes(10)

    def page_tail(self, ptype: int, wsig: int, dcrc: int, bid: int) -> bytes:
        return bytes([ptype, ptype]) + struct.pack("<HIQ", wsig, dcrc, bid) + bytes(self.page - self.trailer - 16)

    # -- data blocks ---------------------------------------------------------------
    def pack_block(self, stored: bytes, ib: int, bid: int, inflated: int | None = None) -> bytes:
        """A whole on-disk block: stored bytes, zero padding, trailer."""
        from .rebuild import crc, sig
        cb = len(stored)
        tot = self.block_size(cb)
        t = struct.pack("<HHIQ", cb, sig(ib, bid), crc(stored), bid)
        if self.page == 4096:
            t += struct.pack("<HHI", 2, cb if inflated is None else inflated, 0)
        return stored + bytes(tot - cb - len(t)) + t

    def inflate(self, stored: bytes, inflated: int) -> bytes:
        """Undo the 4 KiB format's block compression (zlib; raw deflate accepted too)."""
        if self.page == 512 or not inflated or inflated == len(stored):
            return stored
        try:
            return zlib.decompress(stored)
        except zlib.error:
            return zlib.decompressobj(-15).decompress(stored)


UNICODE = Layout("unicode", 512, 496, 488, 64, 16, 23, 0x4400, 16)
UNICODE_4K = Layout("unicode-4k", 4096, 4072, 4056, 512, 24, 36, 0x22000, 19)
LAYOUTS = {"512": UNICODE, "4k": UNICODE_4K}


def from_wver(wver: int) -> Layout | None:
    if wver in (21, 23):
        return UNICODE
    if wver in (36, 37):
        return UNICODE_4K
    return None
