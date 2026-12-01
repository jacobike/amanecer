"""Build small FAT12 and FAT16 volumes in memory, per Microsoft's FAT specification (2000).

A volume has one reserved (boot) sector, two FAT copies, the fixed root directory region and the
cluster heap. Files are live or deleted, with or without long names, in the root directory or in
subdirectories, stored contiguously or in the clusters given (fragmented). Deleting a file sets the
first byte of its short entry and of each long-name entry to 0xE5 and frees its FAT chain, as DOS,
Windows and Linux do. Synthetic content only; nothing is read from outside.

    v = FatVolume("fat12")
    d = v.mkdir("ALPHA")
    v.add("ledger.txt", b"...", parent=d)
    v.add("Quarterly report.png", png, clusters=[40, 41, 60], deleted=True)
    raw = v.build()
"""
from __future__ import annotations

import struct

# kind: (total sectors, sectors per cluster, root entries, sectors per FAT)
GEOMETRY = {"fat12": (8192, 4, 224, 6), "fat16": (16384, 1, 512, 64)}


def lfn_checksum(short: bytes) -> int:
    c = 0
    for x in short[:11]:
        c = (((c & 1) << 7) | (c >> 1)) + x & 0xFF
    return c


class Directory:
    def __init__(self, cluster: int, parent: int):
        self.cluster, self.parent, self.entries = cluster, parent, []


class FatVolume:
    def __init__(self, kind: str = "fat16", hidden: int = 0, label: bytes | None = None, oem: bytes = b"MSDOS5.0"):
        self.kind = kind
        self.total, self.spc, self.root_entries, self.fatsz = GEOMETRY[kind]
        self.bps, self.reserved, self.nfats, self.hidden = 512, 1, 2, hidden
        self.label = label if label is not None else (b"FAT12   " if kind == "fat12" else b"FAT16   ")
        self.oem = oem
        self.root_secs = self.root_entries * 32 // self.bps
        self.data = self.reserved + self.nfats * self.fatsz + self.root_secs
        self.clusters = (self.total - self.data) // self.spc
        self.cluster = self.bps * self.spc
        self.fat = [0] * (self.clusters + 2)
        self.fat[0], self.fat[1] = (0xFF8, 0xFFF) if kind == "fat12" else (0xFFF8, 0xFFFF)
        self.eoc = 0xFFF if kind == "fat12" else 0xFFFF
        self.heap = bytearray(self.clusters * self.cluster)
        self.used = set()
        self.next_free = 2
        self.root = Directory(0, 0)
        self.dirs = []
        self.shorts = {}

    # -- clusters -------------------------------------------------------------------
    def offset(self, cluster: int) -> int:
        """Volume byte offset of a cluster."""
        return self.data * self.bps + (cluster - 2) * self.cluster

    def _take(self, n: int) -> list[int]:
        out = []
        c = self.next_free
        while len(out) < n:
            if c not in self.used:
                out.append(c)
            c += 1
        self.next_free = c
        return out

    def _place(self, clusters: list[int], data: bytes, chain: bool):
        for i, c in enumerate(clusters):
            if c in self.used or not 2 <= c < self.clusters + 2:
                raise ValueError(f"cluster {c} taken or out of range")
            self.used.add(c)
            piece = data[i * self.cluster:(i + 1) * self.cluster]
            o = (c - 2) * self.cluster
            self.heap[o:o + len(piece)] = piece
            if chain:
                self.fat[c] = clusters[i + 1] if i + 1 < len(clusters) else self.eoc

    # -- names ----------------------------------------------------------------------
    def _short(self, name: str, parent: Directory) -> tuple[bytes, bool]:
        """(11-byte short name, a long name is needed)."""
        base, _, ext = name.rpartition(".") if "." in name else (name, "", "")
        plain = (name.upper() == name and 1 <= len(base) <= 8 and len(ext) <= 3 and " " not in name
                 and all(ch.isascii() for ch in name))
        if plain:
            return base.encode().ljust(8) + ext.encode().ljust(3), False
        stem = "".join(ch for ch in base.upper() if ch.isascii() and ch.isalnum())[:6] or "FILE"
        n = self.shorts.setdefault((parent.cluster, stem, ext[:3].upper()), 0) + 1
        self.shorts[(parent.cluster, stem, ext[:3].upper())] = n
        return f"{stem}~{n}".encode().ljust(8) + ext[:3].upper().encode().ljust(3), True

    @staticmethod
    def _lfn_entries(name: str, short: bytes) -> list[bytes]:
        raw = name.encode("utf-16-le")
        if len(raw) % 26:
            raw += b"\0\0"
            raw += b"\xff" * ((-len(raw)) % 26)
        parts = [raw[i:i + 26] for i in range(0, len(raw), 26)]
        ck = lfn_checksum(short)
        out = []
        for i in reversed(range(len(parts))):
            p = parts[i]
            seq = (i + 1) | (0x40 if i == len(parts) - 1 else 0)
            out.append(bytes([seq]) + p[:10] + bytes((0x0F, 0, ck)) + p[10:22] + b"\0\0" + p[22:26])
        return out

    @staticmethod
    def _dirent(short: bytes, attr: int, first: int, size: int, high: int = 0) -> bytes:
        e = bytearray(32)
        e[:11] = short
        e[11] = attr
        struct.pack_into("<H", e, 20, high)
        struct.pack_into("<HI", e, 26, first, size)
        return bytes(e)

    def _entry(self, parent: Directory, name: str, attr: int, first: int, size: int, deleted: bool,
               long_name: bool | None, high: int = 0):
        short, needs = self._short(name, parent)
        ents = self._lfn_entries(name, short) if (needs if long_name is None else long_name) else []
        ents.append(self._dirent(short, attr, first, size, high))
        if deleted:
            ents = [b"\xe5" + e[1:] for e in ents]
        parent.entries += ents

    # -- content --------------------------------------------------------------------
    def mkdir(self, name: str, parent: Directory | None = None, deleted: bool = False) -> Directory:
        """A subdirectory of one cluster."""
        parent = parent or self.root
        [c] = self._take(1)
        d = Directory(c, parent.cluster)
        d.entries += [self._dirent(b".          ", 0x10, c, 0), self._dirent(b"..         ", 0x10, parent.cluster, 0)]
        self.used.add(c)
        if not deleted:
            self.fat[c] = self.eoc
        self.dirs.append(d)
        self._entry(parent, name, 0x10, c, 0, deleted, None)
        return d

    def add(self, name: str, data: bytes, parent: Directory | None = None, clusters: list[int] | None = None,
            deleted: bool = False, long_name: bool | None = None, high: int = 0) -> list[int]:
        """Store a file; returns its clusters. `clusters` places it (fragmented when not consecutive);
        `high` is written to the high-word field at offset 20 (FAT12/16 ignore it)."""
        parent = parent or self.root
        n = -(-len(data) // self.cluster)
        cl = list(clusters) if clusters is not None else self._take(n)
        if len(cl) != n:
            raise ValueError("cluster count does not fit the size")
        self._place(cl, data, chain=not deleted)
        self._entry(parent, name, 0x20, cl[0] if cl else 0, len(data), deleted, long_name, high)
        return cl

    # -- image ----------------------------------------------------------------------
    def boot_sector(self) -> bytes:
        b = bytearray(512)
        b[:3] = b"\xeb\x3c\x90"
        b[3:11] = self.oem.ljust(8)[:8]
        total16 = self.total if self.total < 65536 else 0
        struct.pack_into("<HBHBHHBHHHII", b, 11, self.bps, self.spc, self.reserved, self.nfats, self.root_entries,
                         total16, 0xF8, self.fatsz, 32, 64, self.hidden, 0 if total16 else self.total)
        b[36], b[38] = 0x80, 0x29
        struct.pack_into("<I", b, 39, 0x1234ABCD)
        b[43:54] = b"NO NAME    "
        b[54:62] = self.label.ljust(8)[:8]
        b[510:512] = b"\x55\xaa"
        return bytes(b)

    def fat_bytes(self) -> bytes:
        out = bytearray(self.fatsz * self.bps)
        if self.kind == "fat16":
            for c, v in enumerate(self.fat):
                struct.pack_into("<H", out, 2 * c, v)
        else:
            for c, v in enumerate(self.fat):
                o = c + c // 2
                if c & 1:
                    out[o] = out[o] & 0x0F | (v & 0x0F) << 4
                    out[o + 1] = v >> 4 & 0xFF
                else:
                    out[o] = v & 0xFF
                    out[o + 1] = out[o + 1] & 0xF0 | v >> 8 & 0x0F
        return bytes(out)

    def build(self) -> bytes:
        img = bytearray(self.total * self.bps)
        img[:512] = self.boot_sector()
        fat = self.fat_bytes()
        for k in range(self.nfats):
            o = (self.reserved + k * self.fatsz) * self.bps
            img[o:o + len(fat)] = fat
        root = b"".join(self.root.entries)
        if len(root) > self.root_entries * 32:
            raise ValueError("root directory full")
        o = (self.reserved + self.nfats * self.fatsz) * self.bps
        img[o:o + len(root)] = root
        heap = bytearray(self.heap)
        for d in self.dirs:
            raw = b"".join(d.entries)
            if len(raw) > self.cluster:
                raise ValueError("directory larger than one cluster")
            p = (d.cluster - 2) * self.cluster
            heap[p:p + len(raw)] = raw
        img[self.data * self.bps:self.data * self.bps + len(heap)] = heap
        return bytes(img)


def mbr(volume: bytes, start: int = 2048, ptype: int = 0x06) -> bytes:
    """A disk of one MBR partition of type ptype at sector start holding volume."""
    head = bytearray(start * 512)
    head[510:512] = b"\x55\xaa"
    head[446] = 0x80
    head[450] = ptype
    struct.pack_into("<II", head, 454, start, len(volume) // 512)
    return bytes(head) + volume


def sample_payloads():
    """Text payloads that fill several clusters, distinct per name."""
    def text(tag: str, n: int) -> bytes:
        return b"".join(b"%s line %05d of a synthetic ledger\n" % (tag.encode(), i) for i in range(n))
    return {"alpha": text("alpha", 40), "ledger": text("ledger", 300), "notes": text("notes", 9),
            "bravo": text("bravo", 150)}
