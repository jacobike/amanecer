"""A VMDK, VHD, VHDX, qcow2 or VDI file used as the *input* image (for instance a VM's disk that holds the deleted
container). The guest disk is read through the container's own block table, parsed by the same
code `recover` uses (containers/<format>/format.py). Blocks the table does not list read as zeros;
for a differencing VHD/VHDX or an AVHDX those are the parent's, which is not merged (a note says so)."""
from __future__ import annotations

import os
import struct

from ..image import BaseImage, RawImage


def _kind(head: bytes, tail: bytes, size: int) -> str | None:
    if head.startswith(b"# Disk DescriptorFile"):
        return "vmdk-set"
    if head[:8] == b"vhdxfile":
        return "vhdx"
    if head[:4] == b"KDMV":
        return "vmdk"
    if head[:8] == b"conectix":
        return "vhd"
    if head[:4] == b"QFI\xfb":
        return "qcow2"
    if head[0x40:0x44] == b"\x7f\x10\xda\xbe":     # VDI signature 0xBEDA107F
        return "vdi"
    if tail[:8] == b"conectix" and len(tail) >= 512:
        cur = struct.unpack_from(">Q", tail, 48)[0]
        dtype = struct.unpack_from(">I", tail, 60)[0]
        if dtype == 2 and cur + 512 == size:            # fixed VHD: the file is the disk plus a footer
            return "vhd"
    return None


def _tables_inside_file(kind: str, head: bytes, size: int) -> bool:
    """False when a qcow2 L1 table or a VMDK grain directory runs past the end of the file."""
    if len(head) < 512:
        return kind not in ("qcow2", "vmdk")
    if kind == "qcow2":
        entries, = struct.unpack_from(">I", head, 36)
        offset, = struct.unpack_from(">Q", head, 40)
        return offset + entries * 8 <= size
    if kind == "vmdk":
        capacity, grain = struct.unpack_from("<QQ", head, 12)
        per_table, = struct.unpack_from("<I", head, 44)
        directory, = struct.unpack_from("<Q", head, 56)
        if directory == 2**64 - 1 or not grain or not per_table:   # tables at the end / header the parser rejects
            return True
        tables = -(-(-(-capacity // grain)) // per_table)
        return directory * 512 + tables * 4 <= size
    return True


def is_vdisk(path: str, head: bytes) -> bool:
    size = os.path.getsize(path)
    with open(path, "rb") as f:
        f.seek(max(0, size - 512))
        tail = f.read(512)
    return _kind(head, tail, size) is not None


class VDiskImage(BaseImage):
    def __init__(self, path: str):
        import importlib
        self.path, self.notes = path, []
        self._raw = RawImage(path)
        k = _kind(self._raw.read(0, 4096), self._raw.read(self._raw.size - 512, 512), self._raw.size)
        if k is None:
            raise ValueError("not a VMDK, VHD, VHDX, qcow2 or VDI file")
        if k == "vmdk-set":
            # a VMDK descriptor and the extent files it names, next to it
            from ...containers.vmdk import extentset
            got = extentset.open_set(path)
            if got is None:
                raise ValueError("VMDK descriptor without extents")
            self._set, self._setimg = got
            self.layout, self.size = self._set.layout, self._set.virtual_size
            self._vread = self._set.virtual_reader()
            self.kind = f"vmdk {self.layout.details.get('create_type') or 'set'} (as input disk)"
            self.notes += list(self.layout.warnings)
            return
        self._set = None
        if not _tables_inside_file(k, self._raw.read(0, 512), self._raw.size):
            # A missing table would read as zeros and pass for an empty disk.
            self._raw.close()
            raise ValueError(f"{k}: block table unreadable or unsupported variant (it lies past the end of the file)")
        plugin = importlib.import_module(f"amanecer.containers.{k}.plugin")
        L = plugin.file_layout(self._raw.read, self._raw.size)
        if L is None:
            raise ValueError(f"{k}: block table unreadable or unsupported variant (e.g. stream-optimized VMDK)")
        self.layout, self.size = L, L.virtual_size
        from ...containers.common.layout import overlay_read
        self._physical_read = overlay_read(self._raw.read, L.overlay)
        self._vread = None
        if L.compressed or L.decrypt is not None:
            # qcow2 compressed clusters (or a decrypted image): read through the shared virtual reader
            from ...containers.common.assemble import make_vreader
            from ..mapping import Extent, FileMap
            self._vread = make_vreader(FileMap(self._raw, [Extent(0, self._raw.size, 0, "file")]), L)
        if L.details.get("encryption") and not L.details.get("decrypted"):
            self.notes.append(f"{L.details['encryption']}-encrypted {k}: its guest reads as ciphertext")
        self.kind = f"{k} (as input disk)"
        self.notes += list(L.warnings)
        if L.parent or (L.details or {}).get("parent") or (L.details or {}).get("disk_type") == 4:
            self.notes.append("differencing disk: blocks not stored here belong to the parent and read as zeros")

    def _read(self, offset: int, length: int) -> bytes:
        if self._set is not None or self._vread is not None:
            return self._vread(offset, length)
        # Layout.segment honours partly present blocks (a differencing disk's sector bitmaps):
        # reading whole blocks returned the parent's sectors as whatever the child file held there.
        from ...containers.common.layout import STORED
        L, out, pos, end = self.layout, [], offset, min(offset + length, self.size)
        while pos < end:
            state, f, k = L.segment(pos, end)
            out.append(self._physical_read(f, k) if state == STORED else bytes(k))
            pos += k
        return b"".join(out) + bytes(offset + length - max(end, offset))

    def info(self):
        return dict(kind=self.kind, path=self.path, size=self.size, block_size=self.layout.block_size,
                    stored_blocks=len(self.layout.blocks) if not self.layout.identity else None, notes=self.notes)

    def close(self):
        if self._set is not None:
            self._setimg.close()
        self._raw.close()
