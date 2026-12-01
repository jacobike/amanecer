"""The guest file-system interface the assembler and per-file verdicts use.

A guest volume (NTFS, ext2/3/4, XFS, FAT12, FAT16, FAT32, exFAT) is opened from a virtual-disk reader
and offers:
  kind              "ntfs" | "ext4" | "xfs" | "fat12" | "fat16" | "fat32" | "exfat"
  cluster           allocation unit in bytes
  volume_size       bytes
  files()           [GuestFile] for every regular file it can reach
  anchors(vread, max_records, vmapped)   [fs.anchors.Anchor]
"""
from __future__ import annotations

from dataclasses import dataclass


@dataclass
class GuestFile:
    path: str
    size: int
    extents: list                 # [(file offset, length, virtual-disk offset or None)], in order
    resident: bytes | None = None  # content stored inside the metadata itself (NTFS resident, ext4 inline)
    # The extents do not hold the content as such: ("lznt1", compression unit bytes) for NTFS
    # compression (decoded on extraction and for checks); ("efs", 0) for EFS ciphertext (no content check).
    codec: tuple | None = None


def probe(buf: bytes) -> str | None:
    """Kind of file system whose first 4 KiB are buf, or None."""
    from . import ext4, fat, ntfs, xfs
    if ntfs.parse_boot(buf[:512]):
        return "ntfs"
    if fat.probe_exfat(buf):
        return "exfat"
    if fat.probe_fat32(buf):
        return "fat32"
    kind = fat.probe_fat1216(buf)
    if kind:
        return kind
    if xfs.probe(buf):
        return "xfs"
    if ext4.probe(buf):
        return "ext4"
    return None


def open_volume(vread, offset: int):
    """Open the guest volume at offset; raises ValueError if none is readable there."""
    from . import ext4, fat, ntfs, xfs
    kind = probe(vread(offset, 4096))
    if kind in ("fat12", "fat16", "fat32", "exfat"):
        return fat.Volume(vread, offset)
    if kind == "ntfs":
        return ntfs.GuestVolume(vread, offset)
    if kind == "xfs":
        return xfs.Volume(vread, offset)
    if kind == "ext4":
        return ext4.Volume(vread, offset)
    raise ValueError("no supported file system")
