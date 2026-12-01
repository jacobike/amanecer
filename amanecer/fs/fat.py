"""Minimal, defensive FAT12, FAT16, FAT32 and exFAT parsing for guest anchoring and file mapping.

FAT12/16/32 layout from Microsoft's "FAT: General Overview of On-Disk Format" (the FAT file system
specification, 2000); exFAT from Microsoft's "exFAT file system specification" (2019). Used:
  FAT12/16/32: the FAT type follows from the cluster count alone (under 4085 clusters FAT12, under
      65525 FAT16, else FAT32), never from the label at offset 54 or 82 or the partition type;
  FAT12/16: the boot sector (no backup, no FSInfo), FAT entries of 12 bits (two entries in three
      bytes) or 16 bits, and a root directory in a fixed region between the FATs and cluster 2
      (BPB_RootEntCnt entries; it has no cluster number, and ".." entries name it as cluster 0);
  FAT32: the boot sector and its backup (sector 6), the FSInfo sector ("RRaA" ... "rrAa", backup at
      sector 7), every FAT copy (copies must agree), directory clusters ("." naming its own first
      cluster, ".." its parent's; long-name entries carry a checksum of their short name);
  exFAT: the 12-sector boot region (its checksum sector) and the backup region that follows it, the
      FAT, the allocation bitmap (a bit per cluster: every cluster a file uses must be set), the
      up-case table (its checksum is in the root directory), directory entry sets (each set's
      checksum covers all of its entries).
Every value read from the image is bounds-checked; anything odd is skipped, never guessed.
"""
from __future__ import annotations

import struct

from .guest import GuestFile

EOC = 0x0FFFFFF8
FAT12_MAX, FAT16_MAX = 4085, 65525        # cluster counts at which FAT16 and FAT32 begin
MEDIA = (0xF0, 0xF8, 0xF9, 0xFA, 0xFB, 0xFC, 0xFD, 0xFE, 0xFF)


def _u(f, b, o):
    return struct.unpack_from(f, b, o)[0]


def fat1216_geometry(b: bytes):
    """(kind, bytes per sector, sectors per cluster, reserved sectors, FAT copies, root entries,
    sectors per FAT, total sectors, clusters) of a FAT12 or FAT16 boot sector, or None.

    Every BPB field must hold a value the specification allows (jump instruction, sector size,
    power-of-two cluster size, media descriptor, a non-empty root directory and FAT), the regions
    must fit in the volume, and each FAT must be large enough for the cluster count."""
    if len(b) < 512 or b[510:512] != b"\x55\xaa" or b[0] not in (0xEB, 0xE9):
        return None
    bps, spc, reserved, nfats, rootents, tot16, media, fatsz = struct.unpack_from("<HBHBHHBH", b, 11)
    total = tot16 or _u("<I", b, 32)
    if (bps not in (512, 1024, 2048, 4096) or not spc or spc & (spc - 1) or bps * spc > 65536
            or not reserved or nfats not in (1, 2) or not rootents or not fatsz or not total
            or media not in MEDIA):
        return None
    data = reserved + nfats * fatsz + -(-rootents * 32 // bps)
    if data >= total:
        return None
    clusters = (total - data) // spc
    kind = "fat12" if clusters < FAT12_MAX else "fat16" if clusters < FAT16_MAX else None
    if not kind or not clusters or fatsz * bps * 8 < (clusters + 2) * (12 if kind == "fat12" else 16):
        return None
    return kind, bps, spc, reserved, nfats, rootents, fatsz, total, clusters


def probe_fat1216(b: bytes) -> str | None:
    """"fat12" or "fat16" for a FAT12/16 boot sector, else None."""
    g = fat1216_geometry(b)
    return g[0] if g else None


def probe_fat32(b: bytes) -> bool:
    if len(b) < 512 or b[510:512] != b"\x55\xaa" or b[82:90] != b"FAT32   ":
        return False
    bps, spc = _u("<H", b, 11), b[13]
    return bps in (512, 1024, 2048, 4096) and spc and spc & (spc - 1) == 0 and b[16] in (1, 2) and _u("<H", b, 14) > 0


def probe_exfat(b: bytes) -> bool:
    return len(b) >= 512 and b[3:11] == b"EXFAT   " and b[510:512] == b"\x55\xaa" and 9 <= b[108] <= 12 \
        and b[109] <= 25 - b[108] and b[110] in (1, 2)


def boot_checksum(region: bytes, bps: int) -> int:
    """exFAT boot checksum over sectors 0-10, skipping VolumeFlags and PercentInUse."""
    c = 0
    for i, x in enumerate(region[:11 * bps]):
        if i in (106, 107, 112):
            continue
        c = ((c >> 1) | ((c & 1) << 31)) + x & 0xFFFFFFFF
    return c


def entry_set_checksum(ents: bytes) -> int:
    c = 0
    for i, x in enumerate(ents):
        if i in (2, 3):
            continue
        c = ((c >> 1) | ((c & 1) << 15)) + x & 0xFFFF
    return c


def upcase_checksum(data: bytes) -> int:
    c = 0
    for x in data:
        c = ((c >> 1) | ((c & 1) << 31)) + x & 0xFFFFFFFF
    return c


def lfn_checksum(short: bytes) -> int:
    c = 0
    for x in short[:11]:
        c = (((c & 1) << 7) | (c >> 1)) + x & 0xFF
    return c


class Volume:
    """A FAT12, FAT16, FAT32 or exFAT volume (kind "fat12", "fat16", "fat32" or "exfat")."""

    def __init__(self, read, base: int = 0):
        self.read, self.base = read, base
        b = read(base, 512)
        self.bits = 32                            # width of a FAT entry
        self.root_region = None                   # FAT12/16: (volume offset, length) of the root directory
        self.fsinfo = self.backup_boot = 0
        g = None if probe_exfat(b) or probe_fat32(b) else fat1216_geometry(b)
        if g:
            self.kind, self.bps, self.spc, reserved, self.nfats, rootents, fatsz, total, self.nclusters = g
            self.bits = 12 if self.kind == "fat12" else 16
            self.fat_off = reserved * self.bps
            self.fat_len = fatsz * self.bps
            root_off = (reserved + self.nfats * fatsz) * self.bps
            self.root_region = (root_off, rootents * 32)
            self.heap = root_off + -(-rootents * 32 // self.bps) * self.bps
            self.root = 0
            self.serial = _u("<I", b, 39)
            self.size = total * self.bps
        elif probe_exfat(b):
            self.kind = "exfat"
            self.bps = 1 << b[108]
            self.spc = 1 << b[109]
            self.fat_off = _u("<I", b, 80) * self.bps
            self.fat_len = _u("<I", b, 84) * self.bps
            self.heap = _u("<I", b, 88) * self.bps
            self.nclusters = _u("<I", b, 92)
            self.root = _u("<I", b, 96)
            self.serial = _u("<I", b, 100)
            self.nfats = b[110]
            self.size = _u("<Q", b, 72) * self.bps
        elif probe_fat32(b):
            self.kind = "fat32"
            self.bps, self.spc = _u("<H", b, 11), b[13]
            reserved, self.nfats = _u("<H", b, 14), b[16]
            total = _u("<H", b, 19) or _u("<I", b, 32)
            fatsz = _u("<I", b, 36)
            self.fat_off = reserved * self.bps
            self.fat_len = fatsz * self.bps
            self.heap = (reserved + self.nfats * fatsz) * self.bps
            self.root = _u("<I", b, 44)
            self.fsinfo, self.backup_boot = _u("<H", b, 48), _u("<H", b, 50)
            self.serial = _u("<I", b, 67)
            self.size = total * self.bps
            self.nclusters = (self.size - self.heap) // (self.bps * self.spc)
        else:
            raise ValueError("no FAT32/exFAT boot sector")
        self.boot = b
        self.cluster = self.bps * self.spc
        # bytes of FAT that describe clusters 0 .. nclusters + 1
        self.fat_bytes = ((self.nclusters + 2) * self.bits + 7) // 8
        if not (self.fat_len and self.heap < self.size and 0 < self.nclusters < 1 << 28
                and (self.root_region or 2 <= self.root < self.nclusters + 2)
                and self.fat_off + self.fat_len * self.nfats <= self.heap):
            raise ValueError("implausible FAT geometry")
        self._fat = None
        self.bitmap = self.upcase = None          # exFAT: (first cluster, length, checksum)

    @property
    def volume_size(self) -> int:
        return self.size

    # -- clusters ---------------------------------------------------------------
    def coff(self, c: int) -> int:
        return self.base + self.heap + (c - 2) * self.cluster

    def fat(self) -> bytes:
        """The first FAT; where a 4 KiB piece of it reads as zeros (not readable yet) and the second
        copy's does not, that piece of the second copy."""
        if self._fat is None:
            n = min(self.fat_len, self.fat_bytes)
            f = bytearray(self.read(self.base + self.fat_off, n))
            if self.nfats == 2:
                for k in range(0, n, 4096):
                    if not any(f[k:k + 4096]):
                        f[k:k + 4096] = self.read(self.base + self.fat_off + self.fat_len + k, min(4096, n - k))
            self._fat = bytes(f)
        return self._fat

    def entry(self, c: int) -> int | None:
        """FAT entry of cluster c (end-of-chain and bad-cluster marks keep their width), or None
        past the end of the FAT read."""
        f = self.fat()
        if self.bits == 12:
            o = c + (c >> 1)
            if o + 2 > len(f):
                return None
            v = f[o] | f[o + 1] << 8
            return v >> 4 if c & 1 else v & 0xFFF
        if self.bits == 16:
            return _u("<H", f, 2 * c) if 2 * c + 2 <= len(f) else None
        return _u("<I", f, 4 * c) & 0x0FFFFFFF if 4 * c + 4 <= len(f) else None

    def chain(self, first: int, limit: int | None = None) -> list[int]:
        out, seen = [], set()
        c = first
        while 2 <= c < self.nclusters + 2 and c not in seen:
            nxt = self.entry(c)
            if nxt is None:
                break
            out.append(c)
            seen.add(c)
            if limit is not None and len(out) >= limit:
                break
            c = nxt
        return out

    def root_data(self) -> bytes:
        """FAT12/16: the bytes of the fixed root directory region."""
        off, ln = self.root_region
        return self.read(self.base + off, ln)

    def first_cluster(self, e: bytes) -> int:
        """First cluster of a short directory entry. FAT12/16 have no high word: offset 20 holds 0,
        or an OS/2 extended-attribute handle."""
        lo = _u("<H", e, 26)
        return lo if self.root_region else (_u("<H", e, 20) << 16) | lo

    def runs(self, clusters):
        """[(first cluster, count)] of consecutive clusters."""
        out = []
        for c in clusters:
            if out and out[-1][0] + out[-1][1] == c:
                out[-1][1] += 1
            else:
                out.append([c, 1])
        return out

    def extents_of(self, clusters, size: int):
        out, pos, cs = [], 0, self.cluster
        for c, n in self.runs(clusters):
            if pos >= size:
                break
            ln = min(n * cs, size - pos)
            out.append((pos, ln, self.coff(c)))
            pos += ln
        if pos < size:
            out.append((pos, size - pos, None))
        return out

    def data_clusters(self, first: int, size: int, contiguous: bool):
        n = -(-size // self.cluster)
        if not first or not n:
            return []
        if contiguous:
            return list(range(first, min(first + n, self.nclusters + 2)))
        return self.chain(first, n)

    # -- directories --------------------------------------------------------------
    def _fat32_entries(self, data: bytes):
        """(name, attr, first cluster, size) per short entry, with its long name when the long-name
        entries before it carry the right checksum."""
        lfn, chk = [], None
        for p in range(0, len(data) - 31, 32):
            e = data[p:p + 32]
            if e[0] == 0:
                return
            if e[0] == 0xE5:
                lfn = []
                continue
            if e[11] == 0x0F:
                if e[0] & 0x40:
                    lfn, chk = [], e[13]
                if e[13] != chk:
                    lfn = []
                    continue
                lfn.append(e[1:11] + e[14:26] + e[28:32])
                continue
            if e[11] & 0x08:                      # volume label
                lfn = []
                continue
            name = None
            if lfn and chk == lfn_checksum(e[:11]):
                raw = b"".join(reversed(lfn))
                name = raw.decode("utf-16-le", "replace").split("\0")[0]
            if not name:
                base, ext = e[:8].rstrip(b" "), e[8:11].rstrip(b" ")
                if e[12] & 0x08:
                    base = base.lower()
                if e[12] & 0x10:
                    ext = ext.lower()
                name = (base + (b"." + ext if ext else b"")).decode("latin-1")
            lfn = []
            yield name, e[11], self.first_cluster(e), _u("<I", e, 28)

    def _exfat_sets(self, data: bytes):
        """(entry offset, primary entry, [secondary entries], checksum ok) per in-use entry set."""
        p = 0
        while p + 32 <= len(data):
            t = data[p]
            if t == 0:
                return
            if t == 0x85:
                n = data[p + 1]
                if not 2 <= n <= 18 or p + 32 * (n + 1) > len(data):
                    p += 32
                    continue
                raw = data[p:p + 32 * (n + 1)]
                ok = entry_set_checksum(raw) == _u("<H", raw, 2)
                yield p, raw[:32], [raw[32 * k:32 * k + 32] for k in range(1, n + 1)], ok
                p += 32 * (n + 1)
                continue
            if t in (0x81, 0x82):
                yield p, data[p:p + 32], [], True
            p += 32

    def dir_entries(self, first: int, size: int | None = None, contiguous: bool = False):
        """(name, is_dir, first cluster, size, contiguous) for every entry of a directory."""
        if self.root_region and first == 0:
            data = self.root_data()
        else:
            cl = self.data_clusters(first, size, contiguous) if size is not None else self.chain(first, 1 << 16)
            # the whole directory at once: a long name or an entry set may continue into the next cluster
            data = b"".join(self.read(self.coff(c), n * self.cluster) for c, n in self.runs(cl))
        if True:
            if self.kind != "exfat":
                for name, attr, fc, sz in self._fat32_entries(data):
                    if name in (".", ".."):
                        continue
                    yield name, bool(attr & 0x10), fc, sz, False
            else:
                for _p, prim, sec, ok in self._exfat_sets(data):
                    t = prim[0]
                    if t == 0x81:
                        self.bitmap = (_u("<I", prim, 20), _u("<Q", prim, 24), None)
                        continue
                    if t == 0x82:
                        self.upcase = (_u("<I", prim, 20), _u("<Q", prim, 24), _u("<I", prim, 4))
                        continue
                    if not ok or sec[0][0] != 0xC0:
                        continue
                    st = sec[0]
                    nl = st[3]
                    # NameLength counts UTF-16 code units, not characters
                    name = b"".join(s[2:32] for s in sec[1:] if s[0] == 0xC1)[:2 * nl].decode("utf-16-le", "replace")
                    yield (name, bool(_u("<H", prim, 4) & 0x10), _u("<I", st, 20), _u("<Q", st, 24),
                           bool(st[1] & 0x02))

    def walk(self, max_files: int = 2_000_000):
        """(path, is_dir, first cluster, size, contiguous) for everything reachable from the root."""
        root_size = None
        stack, seen, n = [("", self.root, root_size, False)], {self.root}, 0
        while stack and n < max_files:
            path, c, sz, contig = stack.pop()
            yield path, True, c, sz, contig
            for name, is_dir, fc, size, cg in self.dir_entries(c, sz, contig):
                n += 1
                p = f"{path}/{name}"
                if is_dir:
                    if fc and fc not in seen and 2 <= fc < self.nclusters + 2:
                        seen.add(fc)
                        stack.append((p, fc, size if self.kind == "exfat" else None, cg))
                else:
                    yield p, False, fc, size, cg

    def files(self) -> list[GuestFile]:
        out = []
        for path, is_dir, fc, size, cg in self.walk():
            if is_dir or not path:
                continue
            out.append(GuestFile(path, size, self.extents_of(self.data_clusters(fc, size, cg), size)))
        return out

    # -- anchors ------------------------------------------------------------------
    def anchors(self, vread, max_records: int = 200000, vmapped=None):
        from .anchors import Anchor, file_content_anchors
        A, base, bps = [], self.base, self.bps
        mapped = vmapped or (lambda v, n: True)
        boot = vread(base, 512)
        sig = boot[:62] if self.root_region else boot[:90] if self.kind == "fat32" else boot[:106]
        if self.root_region:
            # byte 37 is the FAT12/16 state byte (Linux sets it while mounted); no backup, no FSInfo
            same = (lambda x, s=sig: x[:37] == s[:37] and x[38:62] == s[38:62])
            A.append(Anchor(base, 62, same, 5, "boot", search=sig[:36]))
        elif self.kind == "fat32":
            # byte 65 is a state byte Linux sets in the primary boot sector only while mounted
            same = (lambda x, s=sig: x[:65] == s[:65] and x[66:90] == s[66:90])
            A.append(Anchor(base, 90, same, 5, "boot", search=sig[:64]))
            if self.backup_boot:
                A.append(Anchor(base + self.backup_boot * bps, 90, same, 5, "boot-backup", search=sig[:64]))
            for s in (self.fsinfo, self.fsinfo + self.backup_boot if self.backup_boot else 0):
                if s:
                    A.append(Anchor(base + s * bps, 512, lambda x: x[:4] == b"RRaA" and x[484:488] == b"rrAa"
                                    and x[510:512] == b"\x55\xaa", 2, "fat-fsinfo"))
        else:
            # main and backup boot regions: same boot sector, checksum sector repeating the checksum
            region = vread(base, 12 * bps)
            want = boot_checksum(region, bps)
            ck = struct.pack("<I", want) * (bps // 4)

            def boot_ok(x, s=sig, ck=ck):
                return x[:106] == s[:106] and x[11 * bps:12 * bps] == ck
            A.append(Anchor(base, 12 * bps, boot_ok, 5, "boot", search=sig[:80]))
            A.append(Anchor(base + 12 * bps, 12 * bps, boot_ok, 5, "boot-backup", search=sig[:80]))
        # FAT copies agree; where one copy is readable, it says what the other must hold
        chunk = 4096
        if self.nfats == 2:
            f0, f1 = base + self.fat_off, base + self.fat_off + self.fat_len
            used = min(self.fat_len, self.fat_bytes)
            for k in range(0, used, chunk):
                n = min(chunk, used - k)
                for src, dst in ((f0, f1), (f1, f0)):
                    if not mapped(src + k, n):
                        continue
                    want = vread(src + k, n)
                    if want.count(0) > n - 16:
                        continue                      # (nearly) empty FAT sector: no evidence
                    A.append(Anchor(dst + k, n, lambda x, w=want: x[:len(w)] == w, 1.5, "fat-copy"))
                    break
        # walk the tree: directory clusters and file content
        nrec = 0
        for path, is_dir, fc, size, cg in self.walk(max_records):
            if is_dir:
                if self.root_region and not path:
                    # the fixed root directory region: well-formed entries, weak like other clusters
                    off, ln = self.root_region
                    A.append(Anchor(base + off, ln, lambda x, k=self.kind: self._dir_cluster_ok(x, k), 0.5,
                                    "fat-dir-weak", weak=True))
                    continue
                cl = self.data_clusters(fc, size, cg) if size is not None else self.chain(fc, 1 << 16)
                for i, c in enumerate(cl[:256]):
                    A.append(self._dir_anchor(c, fc, i == 0 and bool(path)))
                continue
            nrec += 1
            if size:
                ex = self.extents_of(self.data_clusters(fc, size, cg), size)
                A += file_content_anchors(vread, path.rsplit("/", 1)[-1], size, ex, self.cluster, vmapped)
        if self.kind == "exfat":
            A += self._exfat_anchors(vread)
        return A

    def _dir_anchor(self, c, first, is_first):
        from .anchors import Anchor
        off = self.coff(c)
        if self.kind != "exfat" and is_first:
            def chk(x, first=first):
                return (x[:11] == b".          " and x[11] & 0x10 and ((_u("<H", x, 20) << 16) | _u("<H", x, 26)) == first
                        and x[32:43] == b"..         ")
            return Anchor(off, 64, chk, 2.0, "fat-dir")
        # other clusters: well-formed entries with at least one checksummed long name / entry set;
        # not unique to this directory, so weak
        kind = self.kind

        def chk(x, kind=kind):
            return self._dir_cluster_ok(x, kind)
        return Anchor(off, self.cluster, chk, 0.5, "fat-dir-weak", weak=True)

    def _dir_cluster_ok(self, x: bytes, kind: str):
        good = 0
        if kind != "exfat":
            if x[0] == 0:
                return None                            # an empty trailing cluster: no evidence either way
            lfn_ok = 0
            for p in range(0, len(x) - 31, 32):
                e = x[p:p + 32]
                if e[0] == 0:
                    break
                if e[0] == 0xE5:
                    continue
                if e[11] == 0x0F:
                    if e[26:28] != b"\0\0":
                        return False
                    continue
                if e[11] & 0xC0 or any(ch < 0x20 for ch in e[:11] if ch != 0x05):
                    return False
                good += 1
                # the long-name entry right before it must carry this short name's checksum
                if p >= 32 and x[p - 32 + 11] == 0x0F:
                    if x[p - 32 + 13] != lfn_checksum(e[:11]):
                        return False
                    lfn_ok += 1
            return good > 0 and (lfn_ok > 0 or good >= 4)
        if x[0] == 0:
            return None
        for _p, prim, sec, ok in self._exfat_sets(x):
            if prim[0] == 0x85:
                if not ok:
                    return False
                good += 1
        return good > 0

    def _exfat_anchors(self, vread):
        from .anchors import Anchor
        A = []
        cs = self.cluster
        if self.upcase:
            c, ln, ck = self.upcase
            if 2 <= c < self.nclusters + 2 and 0 < ln <= 1 << 17:
                o = self.coff(c)
                A.append(Anchor(o, ln, lambda x, ck=ck, ln=ln: upcase_checksum(x[:ln]) == ck, 2.0, "exfat-upcase"))
        if self.bitmap:
            c, ln, _ = self.bitmap
            if 2 <= c < self.nclusters + 2 and 0 < ln <= (self.nclusters + 7) // 8 + cs:
                # every cluster known to be in use must be marked in the bitmap
                used = set()
                for _path, is_dir, fc, size, cg in self.walk():
                    if size is None:
                        used.update(self.chain(fc, 1 << 16))
                    elif fc:
                        used.update(self.data_clusters(fc, size, cg))
                if self.bitmap:
                    used.update(self.data_clusters(c, ln, True))
                if self.upcase:
                    used.update(self.data_clusters(self.upcase[0], self.upcase[1], True))
                o0 = self.coff(c)
                for k in range(0, ln, 512):
                    bits = [u - 2 - 8 * k for u in used if 0 <= u - 2 - 8 * k < 4096]
                    if len(bits) < 64:
                        continue
                    A.append(Anchor(o0 + k, 512, lambda x, bits=bits: all(x[b >> 3] >> (b & 7) & 1 for b in bits),
                                    1.5, "exfat-bitmap"))
        return A
