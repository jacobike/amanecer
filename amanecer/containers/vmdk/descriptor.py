"""VMDK text descriptors, from VMware's "Virtual Disk Format 1.1" technical note (section "The
Descriptor File").

A descriptor is ASCII text: `key=value` lines (version, CID, parentCID, createType,
parentFileNameHint), an extent description, and the disk database (`ddb.* = "value"`). Each
extent line is

    ACCESS SECTORS TYPE "FILENAME" [OFFSET]

ACCESS is RW, RDONLY or NOACCESS; SECTORS the extent's size in 512-byte sectors; TYPE one of FLAT,
SPARSE, ZERO, VMFS, VMFSSPARSE, VMFSRDM, VMFSRAW; OFFSET (FLAT and VMFS only) the sector in the
file where the extent's data starts. The extents, in the order listed, make up the virtual disk.

createType names the layout: monolithicSparse and streamOptimized embed the descriptor in a sparse
extent (sector 1 of a "KDMV" file); monolithicFlat, twoGbMaxExtentSparse, twoGbMaxExtentFlat, vmfs
(ESX flat, also with ddb.thinProvisioned = "1"), vmfsThin and vmfsSparse keep it in its own small
file next to the extents. On NTFS such a file is usually *resident*: its text lies inside the MFT
record, behind the record's update-sequence fixups.

Supported here: FLAT / VMFS extents (raw data at OFFSET), SPARSE extents (hosted sparse "KDMV"
files, format.py) and ZERO extents. VMFSSPARSE (the ESX "COWD" redo log) and SEsparse extents, and
raw device mappings, are recognised but not read.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

MAGIC = b"# Disk DescriptorFile"
FLAT_TYPES = ("FLAT", "VMFS")
SPARSE_TYPES = ("SPARSE",)
KNOWN_TYPES = ("FLAT", "SPARSE", "ZERO", "VMFS", "VMFSSPARSE", "VMFSRDM", "VMFSRAW")
MAX_TEXT = 64 * 1024
MAX_EXTENTS = 4096
_EXTENT = re.compile(r'^\s*(RW|RDONLY|NOACCESS)\s+(\d+)\s+([A-Z]+)(?:\s+"([^"]*)"(?:\s+(\d+))?)?\s*$')


@dataclass
class ExtentDesc:
    access: str
    sectors: int
    type: str
    filename: str = ""
    offset: int = 0                      # sectors (FLAT / VMFS)
    start: int = 0                       # virtual byte offset where this extent begins

    @property
    def size(self) -> int:
        return self.sectors * 512


@dataclass
class Descriptor:
    text: str
    fields: dict = field(default_factory=dict)
    ddb: dict = field(default_factory=dict)
    extents: list = field(default_factory=list)
    warnings: list = field(default_factory=list)

    def get(self, key: str) -> str:
        return self.fields.get(key, "")

    @property
    def create_type(self) -> str:
        return self.get("createType")

    @property
    def capacity(self) -> int:
        return sum(e.size for e in self.extents)

    @property
    def cid(self) -> str:
        return self.get("CID").lower()

    @property
    def parent_cid(self) -> str:
        p = self.get("parentCID").lower()
        return "" if p in ("", "ffffffff") else p

    @property
    def thin(self) -> bool:
        return self.ddb.get("ddb.thinProvisioned") == "1" or self.create_type == "vmfsThin"

    def summary(self) -> dict:
        return dict(create_type=self.create_type, cid=self.cid or None, parent_cid=self.parent_cid or None,
                    parent_hint=self.get("parentFileNameHint") or None, thin=self.thin,
                    extents=[dict(access=e.access, sectors=e.sectors, type=e.type, file=e.filename,
                                  offset=e.offset, virtual_start=e.start) for e in self.extents])


def text_of(buf: bytes) -> str:
    """The descriptor text at the start of buf: up to a NUL, 0xFF or another byte no text holds."""
    end = len(buf)
    for i, c in enumerate(buf[:MAX_TEXT]):
        if c == 0 or c == 0xFF or (c < 9) or (13 < c < 32 and c != 27):
            end = i
            break
    else:
        end = min(end, MAX_TEXT)
    return buf[:end].decode("utf-8", "replace")


def parse(text: str) -> Descriptor:
    d = Descriptor(text)
    pos = 0
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        m = _EXTENT.match(line)
        if m:
            if len(d.extents) >= MAX_EXTENTS:
                d.warnings.append(f"more than {MAX_EXTENTS} extents; the rest ignored")
                continue
            acc, n, typ, fn, off = m.groups()
            e = ExtentDesc(acc, int(n), typ, fn or "", int(off or 0), pos)
            if typ not in KNOWN_TYPES:
                d.warnings.append(f"extent type {typ} unknown")
            d.extents.append(e)
            pos += e.size
            continue
        k, sep, v = line.partition("=")
        if not sep:
            continue
        k, v = k.strip(), v.strip().strip('"')
        (d.ddb if k.startswith("ddb.") else d.fields)[k] = v
    return d


def looks_like(buf: bytes) -> bool:
    return buf.startswith(MAGIC)


def read_at(image, h: int) -> Descriptor | None:
    """The descriptor whose text starts at host offset h, also when it is resident in an NTFS MFT
    record (the record's fixups are applied first). None if it holds no extent line."""
    from ...fs import ntfs
    raw = image.read(h, MAX_TEXT)
    for rs in (1024, 4096):
        r0 = h - h % rs
        if r0 != h and image.read(r0, 4) == b"FILE":
            rec = bytearray(image.read(r0, rs))
            if ntfs.apply_fixups(rec):
                raw = bytes(rec[h - r0:])
            break
    d = parse(text_of(raw))
    return d if d.extents else None


def find(image):
    """[(host offset, Descriptor)] of stand-alone descriptors (not those embedded in a sparse
    extent), one per distinct text."""
    out, seen = [], set()
    for h in image.find_all(MAGIC):
        if h % 512 == 0 and h >= 512 and image.read(h - 512, 4) == b"KDMV":
            continue                     # embedded in a monolithic sparse / stream-optimized extent
        d = read_at(image, h)
        if d is None or d.text in seen:
            continue
        if d.create_type in ("monolithicSparse", "streamOptimized"):
            continue                     # a copy of an embedded descriptor: the KDMV header is the container
        seen.add(d.text)
        out.append((h, d))
    return out
