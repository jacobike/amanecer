"""Minimal, defensive NTFS parsing: boot sector, FILE records (with update
sequence fixups), attributes, $FILE_NAME and data runlists.

Only what amanecer needs for anchoring and mapping. For extracting files from
a recovered guest volume, use existing open-source tools (The Sleuth Kit,
ntfs-3g); amanecer writes the reconstructed volume as a raw image for them.
"""
from __future__ import annotations

import os
import struct
from dataclasses import dataclass, field

AT_STANDARD_INFORMATION, AT_FILE_NAME, AT_DATA, AT_INDEX_ALLOCATION, AT_BITMAP = 0x10, 0x30, 0x80, 0xA0, 0xB0
AT_ATTRIBUTE_LIST = 0x20
ATTR_COMPRESSED, ATTR_ENCRYPTED = 0x0001, 0x4000
AT_END = 0xFFFFFFFF


@dataclass
class Boot:
    offset: int            # byte offset of the boot sector in its container
    bytes_per_sector: int
    sectors_per_cluster: int
    total_sectors: int
    mft_lcn: int
    mftmirr_lcn: int
    record_size: int
    index_size: int
    serial: int

    @property
    def cluster(self) -> int:
        return self.bytes_per_sector * self.sectors_per_cluster

    @property
    def volume_size(self) -> int:
        return self.total_sectors * self.bytes_per_sector


def _size_field(v: int, cluster: int) -> int:
    v = v - 256 if v > 127 else v
    return cluster * v if v > 0 else 1 << (-v)


def parse_boot(buf: bytes, offset: int = 0) -> Boot | None:
    if len(buf) < 512 or buf[3:11] != b"NTFS    " or buf[510:512] != b"\x55\xaa":
        return None
    bps, = struct.unpack_from("<H", buf, 11)
    spc = buf[13]
    if bps not in (512, 1024, 2048, 4096) or spc == 0:
        return None
    if spc > 128:                      # 2^(256-spc) encoding for large clusters
        spc = 1 << (256 - spc)
    total, mft, mirr = struct.unpack_from("<QQQ", buf, 40)
    cl = bps * spc
    rec = _size_field(buf[64], cl)
    idx = _size_field(buf[68], cl)
    serial, = struct.unpack_from("<Q", buf, 72)
    if not (256 <= rec <= 65536 and rec & (rec - 1) == 0 and 256 <= idx <= 1 << 20 and cl <= 1 << 24):
        return None
    return Boot(offset, bps, spc, total, mft, mirr, rec, idx, serial)


def apply_fixups(rec: bytearray, sector: int = 512) -> bool:
    """Apply the update sequence array in place. Returns False if torn."""
    if len(rec) < 48:
        return False
    usa_off, usa_cnt = struct.unpack_from("<HH", rec, 4)
    if usa_off + 2 * usa_cnt > len(rec) or usa_cnt < 2:
        return False
    usn = rec[usa_off:usa_off + 2]
    ok = True
    for i in range(1, usa_cnt):
        end = i * sector
        if end > len(rec):
            break
        if rec[end - 2:end] != usn:
            ok = False
        rec[end - 2:end] = rec[usa_off + 2 * i:usa_off + 2 * i + 2]
    return ok


def decode_runlist(data: bytes, pos: int = 0) -> list[tuple[int, int | None]]:
    """Return [(length_in_clusters, lcn_or_None_for_sparse), ...]."""
    runs, lcn = [], 0
    while pos < len(data):
        h = data[pos]
        if h == 0:
            break
        ls, os_ = h & 0xF, h >> 4
        pos += 1
        if ls == 0 or pos + ls + os_ > len(data):
            break
        length = int.from_bytes(data[pos:pos + ls], "little")
        pos += ls
        if os_:
            delta = int.from_bytes(data[pos:pos + os_], "little", signed=True)
            lcn += delta
            runs.append((length, lcn))
        else:
            runs.append((length, None))
        pos += os_
    return runs


@dataclass
class Attr:
    type: int
    name: str
    resident: bool
    value: bytes = b""
    runs: list = field(default_factory=list)
    data_size: int = 0
    start_vcn: int = 0
    flags: int = 0              # attribute flags: 0x0001 compressed, 0x4000 encrypted (EFS), 0x8000 sparse
    unit: int = 0               # compression unit, log2 of clusters (non-resident compressed attributes)

    @property
    def compressed(self) -> bool:
        return bool(self.flags & ATTR_COMPRESSED) and not self.resident

    @property
    def encrypted(self) -> bool:
        return bool(self.flags & ATTR_ENCRYPTED)


@dataclass
class FileRecord:
    offset: int            # where the record was read from (host or virtual offset)
    number: int | None
    flags: int
    in_use: bool
    is_dir: bool
    base_ref: int
    attrs: list[Attr]
    torn: bool

    def names(self) -> list[tuple[int, str]]:
        """[(parent_record_number, name), ...] from $FILE_NAME attributes."""
        out = []
        for a in self.attrs:
            if a.type == AT_FILE_NAME and a.resident and len(a.value) >= 66:
                parent = int.from_bytes(a.value[0:6], "little")
                nlen = a.value[64]
                name = a.value[66:66 + 2 * nlen].decode("utf-16-le", "replace")
                out.append((parent, name))
        return out

    def best_name(self) -> str:
        ns = self.names()
        if not ns:
            return ""
        return max(ns, key=lambda x: (not ("~" in x[1] and len(x[1]) <= 12), len(x[1])))[1]

    def data_attr(self, name: str = "") -> Attr | None:
        for a in self.attrs:
            if a.type == AT_DATA and a.name == name:
                return a
        return None


def parse_record(raw: bytes, offset: int = 0, sector: int = 512) -> FileRecord | None:
    if raw[:4] != b"FILE":
        return None
    rec = bytearray(raw)
    good = apply_fixups(rec, sector)
    first_attr, flags, used, alloc = struct.unpack_from("<HHII", rec, 20)
    base_ref, = struct.unpack_from("<Q", rec, 32)
    number = struct.unpack_from("<I", rec, 44)[0] if first_attr >= 48 else None
    attrs, pos = [], first_attr
    lim = min(used or len(rec), len(rec))
    while 0 < pos <= lim - 16:
        atype, alen = struct.unpack_from("<II", rec, pos)
        if atype == AT_END or alen < 16 or pos + alen > len(rec):
            break
        nonres, nlen, noff = rec[pos + 8], rec[pos + 9], struct.unpack_from("<H", rec, pos + 10)[0]
        if pos + (56 if nonres else 22) > len(rec):
            break                           # a header that runs past the record ends the attributes
        aflags, = struct.unpack_from("<H", rec, pos + 12)
        name = rec[pos + noff:pos + noff + 2 * nlen].decode("utf-16-le", "replace") if nlen else ""
        if not nonres:
            vlen, voff = struct.unpack_from("<IH", rec, pos + 16)
            attrs.append(Attr(atype, name, True, bytes(rec[pos + voff:pos + voff + vlen]), data_size=vlen,
                              flags=aflags))
        else:
            svcn, = struct.unpack_from("<Q", rec, pos + 16)
            roff, unit = struct.unpack_from("<HB", rec, pos + 32)
            dsize, = struct.unpack_from("<Q", rec, pos + 48)
            runs = decode_runlist(bytes(rec[pos:pos + alen]), roff)
            attrs.append(Attr(atype, name, False, runs=runs, data_size=dsize, start_vcn=svcn, flags=aflags,
                              unit=unit))
        pos += alen
    return FileRecord(offset, number, flags, bool(flags & 1), bool(flags & 2),
                      base_ref & 0xFFFFFFFFFFFF, attrs, not good)


def rust_selected():
    return os.environ.get("AMANECER_IMPL") == "rust" and os.environ.get("AMANECER_NATIVE", "1") != "0"


def parse_record_batch(data: bytes, offset: int, record_size: int, sector: int):
    """Yield (slot, record, sequence) for the FILE records in one MFT read."""
    if rust_selected() and len(data) <= 4 << 20 and len(data) % record_size == 0:
        from amanecer_engine import parse_ntfs_records
        records = parse_ntfs_records(data, record_size, sector)
        if records is not None:
            for i, seq, number, flags, base_ref, attrs, torn in records:
                record = FileRecord(offset + i * record_size, number, flags, bool(flags & 1), bool(flags & 2),
                                    base_ref, [Attr(*a) for a in attrs], torn)
                yield i, record, seq
            return
    for i, start in enumerate(range(0, len(data), record_size)):
        raw = data[start:start + record_size]
        if raw[:4] == b"FILE":
            record = parse_record(raw, offset + start, sector)
            if record is not None:
                yield i, record, struct.unpack_from("<H", raw, 16)[0]


def runs_to_extents(runs, cluster: int, volume_offset: int = 0):
    """[(vcn_byte_offset, length_bytes, host_byte_offset_or_None)]. A run that a stale or damaged
    record starts before the source or past what a 64-bit offset reaches locates nothing: a hole."""
    out, vcn = [], 0
    for length, lcn in runs:
        host = None if lcn is None else volume_offset + lcn * cluster
        if host is not None and not 0 <= host < 1 << 64:
            host = None
        out.append((vcn * cluster, length * cluster, host))
        vcn += length
    return out


class Volume:
    """An NTFS volume inside a byte source (`read(offset, n)`), located at `base`."""

    def __init__(self, read, base: int = 0, boot: Boot | None = None):
        self.read_src, self.base = read, base
        self.boot = boot or parse_boot(read(base, 512), base)
        if self.boot is None:
            raise ValueError("no NTFS boot sector")
        mft0 = self.read_record_at(base + self.boot.mft_lcn * self.boot.cluster)
        d = mft0.data_attr() if mft0 else None
        self.mft_runs = d.runs if d else [(16, self.boot.mft_lcn)]

    def read_record_at(self, off: int) -> FileRecord | None:
        return parse_record(self.read_src(off, self.boot.record_size), off, self.boot.bytes_per_sector)

    def mft_offset(self, number: int) -> int | None:
        byte = number * self.boot.record_size
        for vbyte, length, host in runs_to_extents(self.mft_runs, self.boot.cluster, self.base):
            if vbyte <= byte < vbyte + length and host is not None:
                return host + byte - vbyte
        return None

    def record(self, number: int) -> FileRecord | None:
        off = self.mft_offset(number)
        rec = None if off is None else self.read_record_at(off)
        if rec is not None and not rec.base_ref and any(a.type == AT_ATTRIBUTE_LIST for a in rec.attrs):
            rec = self._with_attribute_list(rec, number)
        return rec

    def _attribute_list(self, rec) -> list[tuple[int, str, int, int]]:
        """Entries of rec's $ATTRIBUTE_LIST: (type, name, starting VCN, record number)."""
        a = next(x for x in rec.attrs if x.type == AT_ATTRIBUTE_LIST)
        if a.resident:
            raw = a.value
        else:
            parts = [self.read_src(h, ln) if h is not None else bytes(ln)
                     for _v, ln, h in runs_to_extents(a.runs, self.boot.cluster, self.base)]
            raw = b"".join(parts)[:min(a.data_size, 1 << 20)]
        out, p = [], 0
        while p + 26 <= len(raw):
            atype, ln, nlen, noff = struct.unpack_from("<IHBB", raw, p)
            if ln < 26 or p + ln > len(raw):
                break
            svcn, ref = struct.unpack_from("<QQ", raw, p + 8)
            name = raw[p + noff:p + noff + 2 * nlen].decode("utf-16-le", "replace") if nlen else ""
            out.append((atype, name, svcn, ref & 0xFFFFFFFFFFFF))
            p += ln
        return out

    def _with_attribute_list(self, rec, number: int) -> FileRecord:
        """A file whose attributes do not fit one record (a heavily fragmented file, a large $MFT)
        keeps them in extension records that its $ATTRIBUTE_LIST names. Their attributes are merged
        into the base record: the segments of a non-resident attribute, ordered by starting VCN, make
        one runlist (sizes come from the first segment); a segment that cannot be read is a hole."""
        segs: dict = {}
        loaded = {number: rec}
        for atype, name, svcn, ref in self._attribute_list(rec):
            if ref not in loaded:
                off = self.mft_offset(ref)
                x = self.read_record_at(off) if off is not None and ref != number else None
                # an extension record names its base; one that does not is not this file's
                loaded[ref] = x if x is not None and x.base_ref == number and not x.torn else None
            src = loaded[ref]
            if src is None:
                segs.setdefault((atype, name), {})[svcn] = None
                continue
            for a in src.attrs:
                if a.type == atype and a.name == name and (a.resident or a.start_vcn == svcn):
                    segs.setdefault((atype, name), {})[svcn] = a
                    break
        attrs = [a for a in rec.attrs if a.type == AT_ATTRIBUTE_LIST]
        for (atype, name), by_vcn in segs.items():
            first = by_vcn.get(0)
            if first is not None and first.resident:
                attrs.append(first)
                continue
            if first is None:
                continue                         # no first segment: sizes unknown
            runs, vcn = [], 0
            for svcn in sorted(by_vcn):
                a = by_vcn[svcn]
                if a is None or a.resident:
                    continue
                if svcn > vcn:
                    runs.append((svcn - vcn, None))   # a segment that is missing reads as a hole
                    vcn = svcn
                runs += a.runs
                vcn += sum(n for n, _ in a.runs)
            attrs.append(Attr(atype, name, False, runs=runs, data_size=first.data_size, flags=first.flags,
                              unit=first.unit))
        names = {(a.type, a.name) for a in attrs}
        attrs += [a for a in rec.attrs if (a.type, a.name) not in names]
        return FileRecord(rec.offset, rec.number, rec.flags, rec.in_use, rec.is_dir, rec.base_ref, attrs, rec.torn)

    def mft_in_use(self) -> set[int] | None:
        """Record numbers marked in use by $MFT's $BITMAP attribute (None if unreadable)."""
        rec = self.record(0)
        a = next((x for x in rec.attrs if x.type == AT_BITMAP), None) if rec else None
        if a is None:
            return None
        if a.resident:
            bm = a.value
        else:
            cap = min(a.data_size, self._max_records() // 8 + 1)
            parts, got = [], 0
            for _v, ln, h in runs_to_extents(a.runs, self.boot.cluster, self.base):
                if got >= cap:
                    break
                ln = min(ln, cap - got)
                parts.append(self.read_src(h, ln) if h is not None else bytes(ln))
                got += ln
            bm = b"".join(parts)[:cap]
        return {i for i in range(len(bm) * 8) if (bm[i >> 3] >> (i & 7)) & 1}

    def _max_records(self) -> int:
        """No more records than the volume could hold (a hostile runlist or bitmap claims more)."""
        return max(16, self.boot.volume_size // self.boot.record_size)

    def mft_record_count(self) -> int:
        n = sum(l for l, _ in self.mft_runs) * self.boot.cluster // self.boot.record_size
        return min(n, self._max_records())

    def bitmap_consistent(self) -> bool:
        """Does $Bitmap mark NTFS's own system files ($MFT, $MFTMirr, $LogFile, $Bitmap, ...) as in use?
        A bitmap that calls them free is damaged or not this volume's (e.g. overwritten on a wrapping
        counterfeit drive), and its free-space map must not be trusted."""
        bm = self._bitmap()
        if bm is None:
            return False
        checked = 0
        for n in range(0, 12):
            rec = self.record(n)
            if rec is None:
                continue
            for a in rec.attrs:
                if a.resident or not a.runs:
                    continue
                for ln, lcn in a.runs:
                    if lcn is None:
                        continue
                    if lcn < 0:
                        return False        # a system file placed before the volume: not marked by this bitmap
                    for c in range(lcn, lcn + ln, max(1, ln // 16)):
                        checked += 1
                        if (c >> 3) >= len(bm) or not (bm[c >> 3] >> (c & 7)) & 1:
                            return False
        return checked > 0

    def _bitmap(self):
        rec = self.record(6)
        a = rec.data_attr() if rec else None
        if a is None:
            return None
        cl = self.boot.cluster
        if a.resident:
            return a.value
        return b"".join(self.read_src(h, ln) if h is not None else bytes(ln)
                        for _v, ln, h in runs_to_extents(a.runs, cl, self.base))

    def free_extents(self) -> list[tuple[int, int]]:
        """[(byte_offset_in_source, length)] of clusters marked free in $Bitmap."""
        rec = self.record(6)
        a = rec.data_attr() if rec else None
        if a is None:
            return []
        cl = self.boot.cluster
        if a.resident:
            bm = a.value
        else:
            bm = b"".join(self.read_src(h, ln) if h is not None else bytes(ln)
                          for _v, ln, h in runs_to_extents(a.runs, cl, self.base))
        nclus = self.boot.total_sectors // self.boot.sectors_per_cluster
        out, start = [], None
        for c in range(nclus):
            free = not (bm[c >> 3] >> (c & 7)) & 1 if (c >> 3) < len(bm) else True
            if free and start is None:
                start = c
            elif not free and start is not None:
                out.append((self.base + start * cl, (c - start) * cl))
                start = None
        if start is not None:
            out.append((self.base + start * cl, (nclus - start) * cl))
        return out


def record_paths(recs):
    """path(n) -> full path of MFT record n, from the $FILE_NAME parents of the records given."""
    names = {}
    for n, r in recs.items():
        ns = [x for x in r.names() if not ("~" in x[1] and len(x[1]) <= 12)] or r.names()
        if ns:
            names[n] = ns[0]
    cache = {}

    def path(n, depth=0):
        if n in cache:
            return cache[n]
        if n == 5 or n not in names or depth > 64:
            return ""
        parent, name = names[n]
        p = (path(parent, depth + 1) + "/" + name) if parent != n else name
        cache[n] = p
        return p
    return path


class GuestVolume(Volume):
    """An NTFS volume seen through the generic guest interface (fs/guest.py)."""
    kind = "ntfs"

    @property
    def cluster(self) -> int:
        return self.boot.cluster

    @property
    def volume_size(self) -> int:
        return self.boot.volume_size

    def files(self):
        from .guest import GuestFile
        if rust_selected():
            from amanecer_engine import list_ntfs_files
            files = list_ntfs_files(self.read_src, self.base)
            if files is not None:
                return [GuestFile(*file) for file in files]
        in_use = self.mft_in_use() or set(range(self.mft_record_count()))
        recs = {}
        for n in sorted(in_use):
            if n < 16:
                continue
            r = self.record(n)
            if r and r.in_use and not r.torn and not r.base_ref:     # (extension records belong to their base)
                recs[n] = r
        # system directories below record 16 ($Extend is 11) hold files of their own
        # ($Extend/$RmMetadata/...): their names are needed for those paths
        dirs = {n: r for n in range(16) if n != 5 and (r := self.record(n)) and r.in_use and r.is_dir}
        path = record_paths({**dirs, **recs})
        out = []
        for n, r in recs.items():
            if r.is_dir:
                continue
            d = r.data_attr()
            if d is None:
                continue
            name = path(n) or r.best_name()
            if d.resident:
                out.append(GuestFile(name, d.data_size, [], d.value[:d.data_size]))
            elif d.compressed and d.unit:
                # NTFS compression (LZNT1, per compression unit): the extents hold the compressed form
                out.append(GuestFile(name, d.data_size, runs_to_extents(d.runs, self.boot.cluster, self.base),
                                     codec=("lznt1", self.boot.cluster << d.unit)))
            else:
                out.append(GuestFile(name, d.data_size, runs_to_extents(d.runs, self.boot.cluster, self.base),
                                     codec=("efs", 0) if d.encrypted else None))
        return out

    def anchors(self, vread, max_records: int = 200000, vmapped=None):
        from .anchors import build_anchors
        return build_anchors(vread, self, max_records, vmapped)


def lznt1_decompress(data: bytes, limit: int) -> bytes:
    """LZNT1 ([MS-XCA] 2.5): 4 KiB chunks, each with a 2-byte header (bits 0-11 size - 3, bit 15
    compressed); a compressed chunk is groups of a flag byte and 8 tokens, a literal byte or a 2-byte
    back reference whose split between length and displacement depends on the position in the chunk.
    Output stops at `limit` bytes. ValueError on a malformed stream."""
    out, i = bytearray(), 0
    while i + 2 <= len(data) and len(out) < limit:
        hdr = data[i] | data[i + 1] << 8
        i += 2
        if hdr == 0:
            break
        size = (hdr & 0x0FFF) + 1
        chunk = data[i:i + size]
        i += size
        if not hdr & 0x8000:
            out += chunk
            continue
        start, j = len(out), 0
        while j < len(chunk):
            flags = chunk[j]
            j += 1
            for b in range(8):
                if j >= len(chunk):
                    break
                if not flags >> b & 1:
                    out.append(chunk[j])
                    j += 1
                    continue
                if j + 2 > len(chunk):
                    raise ValueError("truncated LZNT1 token")
                tok = chunk[j] | chunk[j + 1] << 8
                j += 2
                pos, shift = len(out) - start - 1, 12
                while pos >= 0x10:
                    shift -= 1
                    pos >>= 1
                length, disp = (tok & ((1 << shift) - 1)) + 3, (tok >> shift) + 1
                if disp > len(out) - start:
                    raise ValueError("LZNT1 back reference before the chunk")
                for _ in range(length):
                    out.append(out[-disp])
    return bytes(out[:limit])


def decode_compressed(read, extents, size: int, unit: int) -> bytes:
    """Content of an NTFS-compressed file from its extents [(file offset, length, address or None)].
    Per compression unit: fully allocated, it is stored as is; partly allocated, its allocated clusters
    hold an LZNT1 stream; not allocated, zeros."""
    if rust_selected():
        from amanecer_engine import decode_ntfs_compressed
        try:
            decoded = decode_ntfs_compressed(read, extents, size, unit)
        except OverflowError:
            decoded = None
        if decoded is not None:
            return decoded
    out = bytearray()
    for u in range(0, size, unit):
        n = min(unit, size - u)
        held = []                                   # (address, length) of the unit's allocated clusters
        for fo, ln, h in sorted(extents):
            a, b = max(fo, u), min(fo + ln, u + unit)
            if a < b and h is not None:
                held.append((h + a - fo, b - a))
        stored = sum(ln for _h, ln in held)
        if not held:
            out += bytes(n)
            continue
        raw = b"".join(read(h, ln) for h, ln in held)
        out += raw[:n] if stored >= unit else lznt1_decompress(raw, n).ljust(n, b"\0")
    return bytes(out[:size])
