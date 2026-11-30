"""Sparse seeds: an image stored as its non-zero sectors, gzip-compressed.

Format (before gzip): b"AMSP", u64 image size, then records of u64 offset, u32 length, bytes.
Sectors not listed read as zeros. A 300 MiB XFS image packs to a few KiB this way.
"""
import gzip
import struct

SECTOR = 512


def pack(data: bytes) -> bytes:
    out = bytearray(b"AMSP" + struct.pack("<Q", len(data)))
    pos, n = 0, len(data)
    while pos < n:
        s = data[pos:pos + SECTOR]
        if s.count(0) == len(s):
            pos += SECTOR
            continue
        start = pos
        while pos < n and data[pos:pos + SECTOR].count(0) != len(data[pos:pos + SECTOR]):
            pos += SECTOR
        chunk = data[start:min(pos, n)]
        out += struct.pack("<QI", start, len(chunk)) + chunk
    return gzip.compress(bytes(out), 9, mtime=0)


def unpack(blob: bytes):
    """(size, [(offset, bytes)])"""
    raw = gzip.decompress(blob)
    assert raw[:4] == b"AMSP"
    size, = struct.unpack_from("<Q", raw, 4)
    segs, pos = [], 12
    while pos < len(raw):
        o, ln = struct.unpack_from("<QI", raw, pos)
        pos += 12
        segs.append((o, raw[pos:pos + ln]))
        pos += ln
    return size, segs


class SparseImage:
    """A read-only image over (size, segments); mutated segments are just new byte strings."""

    def __init__(self, size, segs, path="<fuzz>"):
        self.size, self.path = size, path
        self.segs = sorted(segs)

    def read(self, offset: int, length: int) -> bytes:
        if length <= 0:
            return b""
        out = bytearray(length)
        end = offset + length
        for o, b in self.segs:
            if o >= end:
                break
            if o + len(b) <= offset:
                continue
            a, z = max(o, offset), min(o + len(b), end)
            out[a - offset:z - offset] = b[a - o:z - o]
        if offset + length > self.size:
            keep = max(0, self.size - offset)
            out[keep:] = bytes(length - keep)
        return bytes(out)

    def find_all(self, needle: bytes, align: int = 1, start: int = 0, end=None):
        end = self.size if end is None else min(end, self.size)
        for o, b in self.segs:
            i = b.find(needle)
            while i >= 0:
                h = o + i
                if start <= h and h + len(needle) <= end and h % align == 0:
                    yield h
                i = b.find(needle, i + 1)

    def close(self):
        pass

    def __enter__(self):
        return self

    def __exit__(self, *a):
        pass
