"""Locate file-system volumes on a (virtual) disk: whole-disk, MBR or GPT."""
from __future__ import annotations

import struct
import uuid

from . import ntfs

GPT_BASIC_DATA = uuid.UUID("EBD0A0A2-B9E5-4433-87C0-68B6B72699C7")
GPT_LINUX_TYPES = {uuid.UUID("0FC63DAF-8483-4772-8E79-3D69D8477DE4"),      # Linux file system
                   uuid.UUID("4F68BCE3-E8CD-4DB1-96E7-FBCAF984B709"),      # Linux x86-64 root
                   uuid.UUID("933AC7E1-2EB4-4F13-B844-0E14E2AEF915")}      # Linux /home
MBR_NTFS_TYPES = {0x07, 0x27}
# Linux; FAT32 (CHS, LBA); FAT12; FAT16 (under 32 MiB, CHS, LBA); exFAT shares 0x07 with NTFS
MBR_LINUX_TYPES = {0x83, 0x0B, 0x0C, 0x01, 0x04, 0x06, 0x0E}


def find_ntfs_volumes(vread, vsize: int) -> list[int]:
    """Byte offsets of NTFS volumes on a virtual disk (whole-disk, MBR or GPT)."""
    return [o for o in _candidates(vread, vsize, False) if ntfs.parse_boot(vread(o, 512))]


def find_volumes(vread, vsize: int) -> list[int]:
    """Byte offsets of supported guest volumes (NTFS, ext2/3/4, XFS, FAT12/16/32, exFAT): whole-disk, MBR or GPT."""
    from .guest import probe
    return [o for o in _candidates(vread, vsize, True) if probe(vread(o, 4096))]


def data_partition_starts(vread, vsize: int) -> list[int]:
    """Starts of the partitions whose type says they hold data (GPT basic data and Linux types, MBR
    NTFS/Linux/FAT): the volumes a guest's files live in, as opposed to an EFI system, recovery or
    boot partition. The assembler seeds a guest from host-wide searches when none of these is readable,
    even if another (an EFI system partition) is."""
    return _candidates(vread, vsize, True, data_only=True)


def _candidates(vread, vsize: int, linux: bool, data_only: bool = False) -> list[int]:
    s0 = vread(0, 512)
    if ntfs.parse_boot(s0):
        return [0]
    if linux:
        from .guest import probe
        if probe(vread(0, 4096)):
            return [0]
    out = []
    if s0[510:512] == b"\x55\xaa":
        hdr = vread(512, 512)
        if hdr[:8] == b"EFI PART":
            ent_lba, n, esz = struct.unpack_from("<QII", hdr, 72)
            ents = vread(ent_lba * 512, min(n * esz, 128 * 1024))
            for i in range(min(n, len(ents) // max(esz, 1))):
                e = ents[i * esz:(i + 1) * esz]
                t = uuid.UUID(bytes_le=bytes(e[:16]))
                # With every guest kind wanted, any partition may hold one: an EFI system partition
                # (FAT32), an XBOOTLDR /boot (ext4 on Ubuntu cloud images), a Linux type this list
                # does not name. The caller probes each start for a file system it reads.
                if t == GPT_BASIC_DATA or (linux and (t in GPT_LINUX_TYPES if data_only else e[:16] != bytes(16))):
                    first, = struct.unpack_from("<Q", e, 32)
                    out.append(first * 512)
        else:
            for i in range(4):
                e = s0[446 + 16 * i:462 + 16 * i]
                if e[4] in MBR_NTFS_TYPES or (linux and (e[4] in MBR_LINUX_TYPES if data_only
                                                         else e[4] and e[4] not in (0x05, 0x0F, 0x85, 0xEE))):
                    out.append(struct.unpack_from("<I", e, 8)[0] * 512)
    return [o for o in out if o < vsize]


find_guest_volumes = find_ntfs_volumes   # older name
