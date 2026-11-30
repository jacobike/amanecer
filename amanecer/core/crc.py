"""CRC-32C (Castagnoli), table driven, pure Python (or the native kernel). Shared by VHDX, ext4 and XFS."""
from __future__ import annotations

from . import native


def _table():
    poly, t = 0x82F63B78, []
    for i in range(256):
        c = i
        for _ in range(8):
            c = (c >> 1) ^ poly if c & 1 else c >> 1
        t.append(c)
    return t


_T = _table()


def crc32c(data: bytes, crc: int = 0) -> int:
    """Standard CRC-32C (initial and final inversion), chainable."""
    nat = native.get()
    if nat is not None:
        return nat.crc32c(data, crc & 0xFFFFFFFF)
    return crc32c_py(data, crc)


def crc32c_py(data: bytes, crc: int = 0) -> int:
    crc ^= 0xFFFFFFFF
    t = _T
    for b in data:
        crc = t[(crc ^ b) & 0xFF] ^ (crc >> 8)
    return crc ^ 0xFFFFFFFF


def crc32c_raw(crc: int, data: bytes) -> int:
    """Linux's crc32c_le(crc, data): no inversion; the caller supplies the seed (ext4, XFS)."""
    return crc32c(data, crc ^ 0xFFFFFFFF) ^ 0xFFFFFFFF
