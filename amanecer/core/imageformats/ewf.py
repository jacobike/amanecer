"""Expert Witness Compression Format (EWF) images: .E01/.E02/... (EWF v1, also .s01 SMART and
.L-less EnCase 1-6 variants) and .Ex01/.Ex02/... (EWF v2, EnCase 7+). Pure Python, read-only.

Structures follow Joachim Metz, "Expert Witness Compression Format (EWF)" and "Expert Witness
Compression Format 2 (EWF2)", libewf documentation (github.com/libyal/libewf, documentation/),
checked against files written by libewf's ewfacquire (tests/forensic/).

EWF v1 segment file
  file header (13 bytes): "EVF\\x09\\x0d\\x0a\\xff\\x00", 0x01, segment number (u16), 0x0000
  then a chain of sections; each starts with a 76-byte descriptor:
      type (16, NUL-padded ASCII), next section offset (u64, absolute), section size (u64),
      padding (40), Adler-32 of the preceding 72 bytes (u32)
  volume/disk: chunk count (u32 @4), sectors per chunk (u32 @8), bytes per sector (u32 @12),
      sector count (@16; u64 in the 1052-byte EnCase form, u32 in the 94-byte SMART form)
  table: entry count (u32 @0), base offset (u64 @8, EnCase 6+), Adler-32 (@20); then one u32 per
      chunk: bit 31 = zlib-compressed, bits 0-30 = offset (+ base) of the chunk in this segment;
      an uncompressed chunk is followed by its Adler-32. table2 is a mirror copy.
  hash: MD5 of the media (16 @0). digest: MD5 (16 @0), SHA-1 (20 @16).
  error2: acquisition read errors, (first sector u32, sector count u32) after a 520-byte header.
  next / done: end of this segment / of the set.

EWF v2 segment file
  file header (32 bytes): "EVF2\\x0d\\x0a\\x81\\x00", major (1), minor (1), compression method
      (u16: 1 deflate, 2 bzip2), segment number (u16 @12), set identifier (16 @16)
  sections: data first, then a 64-byte descriptor after it: type (u32), data flags (u32),
      previous descriptor offset (u64), data size (u64, includes padding), descriptor size (u32),
      padding size (u32), MD5 of the data (16), padding (12), Adler-32 (u32). The chain is walked
      backwards from the descriptor in the file's last 64 bytes.
  0x01 device information, 0x02 case data: zlib-compressed UTF-16LE tab-separated tables
      ("ts" total sectors, "bp" bytes per sector, "sb" sectors per chunk);
  0x03 sector data; 0x04 sector table: first chunk (u64), entry count (u32 @8), header Adler-32,
      then 16-byte entries: offset (u64, absolute), size (u32), flags (u32: 0x1 compressed,
      0x2 has Adler-32 checksum, 0x4 pattern fill: the 8 bytes at offset repeat over the chunk);
  0x08 MD5 hash (16), 0x09 SHA-1 hash (20); 0x0d next; 0x0f done.
"""
from __future__ import annotations

import bz2
import glob
import hashlib
import os
import re
import struct
import zlib
from bisect import bisect_right

from . import MAX_CHUNK, ChunkedImage

SIG1 = b"EVF\x09\x0d\x0a\xff\x00"
SIG1_L = b"LVF\x09\x0d\x0a\xff\x00"     # logical evidence (L01): files, not a disk image
SIG2 = b"EVF2\x0d\x0a\x81\x00"
SIG2_L = b"LEF2\x0d\x0a\x81\x00"


MAX_CHUNK_GAP = 1 << 24             # chunks a sector table may skip ahead (512 GiB of 32 KiB chunks)


def is_ewf(head: bytes) -> bool:
    return head[:8] in (SIG1, SIG2, SIG1_L, SIG2_L)


def _seg_number(path: str) -> tuple[int, int, bytes]:
    with open(path, "rb") as f:
        h = f.read(32)
    if h[:8] == SIG1:
        return 1, struct.unpack_from("<H", h, 9)[0], b""
    if h[:8] == SIG2:
        return 2, struct.unpack_from("<H", h, 12)[0], h[16:32]
    return 0, 0, b""


def segment_files(path: str) -> list[str]:
    """All segments of the set `path` belongs to, in segment order (E01, E02, ..., E99, EAA, ...;
    Ex01, Ex02, ...; s01, ...). Files are grouped by name stem and checked by their own header."""
    base, ext = os.path.splitext(path)
    ver, _n, setid = _seg_number(path)
    if not ext or ver == 0:
        return [path]
    pat = re.compile(r"^\.[A-Za-z]x?[0-9A-Za-z]{2}$" if len(ext) <= 4 else r"^\.[A-Za-z]x[0-9A-Za-z]{2}$")
    segs = {}
    for p in glob.glob(glob.escape(base) + ".*"):
        e = os.path.splitext(p)[1]
        if not pat.match(e) or len(e) != len(ext):
            continue
        v, n, sid = _seg_number(p)
        if v == ver and (ver == 1 or sid == setid) and n not in segs:
            segs[n] = p
    return [segs[n] for n in sorted(segs)] or [path]


TEXT_TABLE_MAX = 16 << 20


def _bz2_chunk(raw: bytes, cs: int) -> bytes:
    """A bzip2 chunk, decoded to at most cs bytes; more is a corrupt (or hostile) chunk."""
    d = bz2.BZ2Decompressor()
    out = d.decompress(raw, max_length=cs)
    if not d.eof and len(out) >= cs and d.decompress(b"", max_length=1):
        raise ValueError(f"compressed chunk expands past the chunk size ({cs} bytes)")
    return out


def _text_table(raw: bytes) -> dict:
    """header / header2 / device information / case data: zlib-compressed, tab-separated
    key line and value line (UTF-16LE with BOM in header2 and in EWF2, ASCII in header)."""
    try:
        d = zlib.decompressobj()
        t = d.decompress(raw, TEXT_TABLE_MAX)
        if not d.eof and len(t) >= TEXT_TABLE_MAX:   # larger than any real header: a bomb or garbage, not a table
            return {}
    except zlib.error:
        return {}
    if t[:2] in (b"\xff\xfe", b"\xfe\xff") or (len(t) > 1 and t[1] == 0):
        t = t.decode("utf-16", "replace")
    else:
        t = t.decode("latin-1")
    lines = [ln.rstrip("\r") for ln in t.lstrip("﻿").split("\n")]
    for i in range(len(lines) - 1):
        keys = lines[i].split("\t")
        if len(keys) > 3 and all(len(k) <= 4 for k in keys):
            vals = lines[i + 1].split("\t")
            return {k: v for k, v in zip(keys, vals) if k}
    return {}


class EWFImage(ChunkedImage):
    def __init__(self, path: str):
        self._init_cache()
        self.path = path
        self.segments = segment_files(path)
        self.kind = "ewf"
        self._files = [open(p, "rb") for p in self.segments]
        self._sizes = [os.fstat(f.fileno()).st_size for f in self._files]
        self.chunks = []            # (segment index, offset, stored size, flags) ; flags bit0 compressed, bit1 adler, bit2 pattern
        self.notes, self.header, self.errors = [], {}, []
        self.md5 = self.sha1 = None
        self.sectors = self.bytes_per_sector = self.sectors_per_chunk = None
        ver = _seg_number(path)[0]
        if ver == 1:
            self.version = 1
            for i in range(len(self._files)):
                self._parse_v1(i)
        elif ver == 2:
            self.version = 2
            for i in range(len(self._files)):
                self._parse_v2(i)
        else:
            raise ValueError("not an EWF disk image (logical evidence files are not disk images)")
        if not self.bytes_per_sector or not self.sectors_per_chunk:
            raise ValueError("EWF: no volume/device information section found")
        self.chunk_size = self.sectors_per_chunk * self.bytes_per_sector
        if not 0 < self.chunk_size <= MAX_CHUNK:
            raise ValueError(f"EWF: implausible chunk size {self.chunk_size}")
        if self.sectors is None:
            self.sectors = len(self.chunks) * self.sectors_per_chunk
        self.size = self.sectors * self.bytes_per_sector
        need = -(-self.size // self.chunk_size)
        if len(self.chunks) < need:
            self.notes.append(f"chunk tables list {len(self.chunks)} of {need} chunks; the rest read as zeros")
        self.kind = f"ewf{self.version} ({os.path.splitext(path)[1]}, {len(self.segments)} segment(s))"

    # ---- EWF v1 ---------------------------------------------------------------------------
    def _pread(self, seg: int, off: int, n: int) -> bytes:
        f = self._files[seg]
        f.seek(off)
        return f.read(n)

    def _parse_v1(self, seg: int):
        size = self._sizes[seg]
        off, seen, sections = 13, set(), []
        while off + 76 <= size and off not in seen:
            seen.add(off)
            d = self._pread(seg, off, 76)
            typ = d[:16].rstrip(b"\0").decode("ascii", "replace")
            nxt, ssize = struct.unpack_from("<QQ", d, 16)
            if struct.unpack_from("<I", d, 72)[0] != zlib.adler32(d[:72]) & 0xFFFFFFFF:
                self.notes.append(f"segment {seg + 1}: section descriptor at {off} fails its checksum")
            sections.append((off, typ, ssize))
            if typ in ("next", "done") or nxt <= off:
                break
            off = nxt
        starts = sorted(s for s, _t, _z in sections) + [size]
        for k, (o, typ, z) in enumerate(sections):
            body = o + 76
            if typ in ("volume", "disk", "data") and self.sectors_per_chunk is None:
                v = self._pread(seg, body, min(z - 76, 1052))
                if len(v) >= 20:
                    _cc, spc, bps = struct.unpack_from("<III", v, 4)
                    nsec = struct.unpack_from("<Q", v, 16)[0] if len(v) >= 1052 else struct.unpack_from("<I", v, 16)[0]
                    if spc and bps:
                        self.sectors_per_chunk, self.bytes_per_sector, self.sectors = spc, bps, nsec
            elif typ in ("header2", "header") and not self.header:
                self.header = _text_table(self._pread(seg, body, z - 76))
            elif typ == "hash":
                self.md5 = self._pread(seg, body, 16).hex()
            elif typ == "digest":
                h = self._pread(seg, body, 36)
                self.md5 = h[:16].hex() if any(h[:16]) else self.md5
                self.sha1 = h[16:36].hex() if any(h[16:36]) else None
            elif typ == "error2":
                h = self._pread(seg, body, 520)
                n = struct.unpack_from("<I", h, 0)[0]
                e = self._pread(seg, body + 520, 8 * n)
                self.errors += [struct.unpack_from("<II", e, 8 * i) for i in range(len(e) // 8)]
            elif typ == "table":
                ent = self._v1_table(seg, o, z)
                if ent is None and k + 1 < len(sections) and sections[k + 1][1] == "table2":
                    self.notes.append(f"segment {seg + 1}: table at {o} damaged; using its table2 mirror")
                    ent = self._v1_table(seg, sections[k + 1][0], sections[k + 1][2], force=True)
                elif ent is None:
                    ent = self._v1_table(seg, o, z, force=True)
                offs = sorted(e for e, _c in ent)
                for e, comp in ent:
                    j = bisect_right(offs, e)
                    end = min(offs[j] if j < len(offs) else size, starts[bisect_right(starts, e)])
                    self.chunks.append((seg, e, end - e, 1 if comp else 2))

    def _v1_table(self, seg, o, z, force=False):
        h = self._pread(seg, o + 76, 24)
        n, = struct.unpack_from("<I", h, 0)
        base, = struct.unpack_from("<Q", h, 8)
        raw = self._pread(seg, o + 100, 4 * n + 4)
        ok = struct.unpack_from("<I", h, 20)[0] == zlib.adler32(h[:20]) & 0xFFFFFFFF
        if len(raw) >= 4 * n + 4:
            ok = ok and struct.unpack_from("<I", raw, 4 * n)[0] == zlib.adler32(raw[:4 * n]) & 0xFFFFFFFF
        if not ok and not force:
            return None
        out = []
        for i in range(min(n, len(raw) // 4)):
            v, = struct.unpack_from("<I", raw, 4 * i)
            out.append((base + (v & 0x7FFFFFFF), bool(v >> 31)))
        return out

    # ---- EWF v2 ---------------------------------------------------------------------------
    def _parse_v2(self, seg: int):
        size = self._sizes[seg]
        off, seen, secs = size - 64, set(), []
        while off >= 32 and off not in seen:
            seen.add(off)
            d = self._pread(seg, off, 64)
            typ, _fl, prev, dsize = struct.unpack_from("<IIQQ", d, 0)
            if struct.unpack_from("<I", d, 60)[0] != zlib.adler32(d[:60]) & 0xFFFFFFFF:
                self.notes.append(f"segment {seg + 1}: section descriptor at {off} fails its checksum")
            secs.append((typ, off - dsize, dsize))
            if prev == 0 or prev >= off:
                break
            off = prev
        for typ, start, dsize in reversed(secs):
            if typ == 1 and self.sectors is None:
                t = _text_table(self._pread(seg, start, dsize))
                self.header.update({"device:" + k: v for k, v in t.items()})
                if t.get("ts", "").isdigit():
                    self.sectors = int(t["ts"])
                if t.get("bp", "").isdigit():
                    self.bytes_per_sector = int(t["bp"])
            elif typ == 2:
                t = _text_table(self._pread(seg, start, dsize))
                self.header.update(t)
                if t.get("sb", "").isdigit():
                    self.sectors_per_chunk = int(t["sb"])
            elif typ == 4:
                h = self._pread(seg, start, dsize)
                first, n = struct.unpack_from("<QI", h, 0)
                if struct.unpack_from("<I", h, 16)[0] != zlib.adler32(h[:16]) & 0xFFFFFFFF:
                    self.notes.append(f"segment {seg + 1}: sector table at {start} fails its header checksum")
                if first > len(self.chunks) + MAX_CHUNK_GAP:
                    self.notes.append(f"segment {seg + 1}: sector table at {start} starts at implausible chunk {first}")
                    continue
                while len(self.chunks) < first:
                    self.chunks.append(None)
                for i in range(n):
                    if 32 + 16 * i + 16 > len(h):
                        break
                    o, z, fl = struct.unpack_from("<QII", h, 32 + 16 * i)
                    c = (seg, o, z, (1 if fl & 1 else 0) | (2 if fl & 2 else 0) | (4 if fl & 4 else 0))
                    if first + i < len(self.chunks):
                        self.chunks[first + i] = c
                    else:
                        self.chunks.append(c)
            elif typ == 8:
                self.md5 = self._pread(seg, start, 16).hex()
            elif typ == 9:
                self.sha1 = self._pread(seg, start, 20).hex()
        if self.sectors_per_chunk is None and self.bytes_per_sector:
            self.sectors_per_chunk = 64

    # ---- chunks -----------------------------------------------------------------------------
    def _chunk(self, i: int) -> bytes:
        if i >= len(self.chunks) or self.chunks[i] is None:
            raise ValueError("chunk not listed in any table")
        seg, off, z, fl = self.chunks[i]
        cs = self.chunk_size
        if fl & 4:
            pat = self._pread(seg, off, 8)
            return (pat * (cs // 8 + 1))[:cs]
        if fl & 1:
            raw = self._pread(seg, off, min(max(z, 0), cs + 4096) if z > 0 else cs + 4096)
            if raw[:3] == b"BZh":
                return _bz2_chunk(raw, cs)
            d = zlib.decompressobj()
            out = d.decompress(raw, cs)
            if not d.eof and len(out) < cs:
                raise ValueError("truncated compressed chunk")
            return out
        want = min(cs, self.size - i * cs)
        raw = self._pread(seg, off, want + 4)
        data = raw[:want]
        if fl & 2 or self.version == 1:
            if len(raw) >= want + 4 and struct.unpack_from("<I", raw, want)[0] != zlib.adler32(data) & 0xFFFFFFFF:
                self.bad_chunks[i] = "Adler-32 mismatch (data kept)"
        return data

    def info(self) -> dict:
        return dict(kind=self.kind, path=self.path, segments=self.segments, size=self.size,
                    bytes_per_sector=self.bytes_per_sector, sectors_per_chunk=self.sectors_per_chunk,
                    chunks=len(self.chunks), stored_md5=self.md5, stored_sha1=self.sha1,
                    acquisition_errors=self.errors, header=self.header, notes=self.notes)

    def verify(self, log=print) -> dict:
        """Recompute MD5 (and SHA-1 if stored) over the media and compare with the hash sections."""
        need = -(-self.size // self.chunk_size)
        if len(self.chunks) < need and (self.md5 or self.sha1 or need - len(self.chunks) > 1 << 16):
            # chunks with no table entry read as zeros, so the hash cannot match; and a damaged
            # header can claim a size far beyond the data (hashing petabytes of zeros)
            return dict(kind=self.kind, stored=dict(md5=self.md5, sha1=self.sha1), computed=None,
                        verified=False, checks={},
                        reason=f"chunk tables list {len(self.chunks)} of {need} chunks",
                        bad_chunks={str(k): v for k, v in sorted(self.bad_chunks.items())})
        md5, sha1 = hashlib.md5(), hashlib.sha1()
        for _i, c in self.iter_chunks():
            md5.update(c)
            if self.sha1:
                sha1.update(c)
        got = dict(md5=md5.hexdigest(), sha1=sha1.hexdigest() if self.sha1 else None)
        checks = {}
        if self.md5:
            checks["md5"] = got["md5"] == self.md5
        if self.sha1:
            checks["sha1"] = got["sha1"] == self.sha1
        return dict(kind=self.kind, stored=dict(md5=self.md5, sha1=self.sha1), computed=got,
                    verified=(all(checks.values()) if checks else None), checks=checks,
                    bad_chunks={str(k): v for k, v in sorted(self.bad_chunks.items())})

    def close(self):
        for f in self._files:
            f.close()


class PyEWFImage(ChunkedImage):
    """Fallback through libewf's Python binding (pyewf), when it is installed."""

    def __init__(self, path: str):
        import pyewf
        self._init_cache()
        self.path, self.kind, self.notes = path, "ewf (pyewf)", ["read through libewf (pyewf)"]
        self.segments = pyewf.glob(path)
        self._h = pyewf.handle()
        self._h.open(self.segments)
        self.size = self._h.get_media_size()
        self.chunk_size = 1 << 20
        self.md5 = self._h.get_hash_value("MD5")
        self.sha1 = self._h.get_hash_value("SHA1")

    def _chunk(self, i):
        self._h.seek(i * self.chunk_size)
        return self._h.read(min(self.chunk_size, self.size - i * self.chunk_size))

    verify = EWFImage.verify

    def info(self):
        return dict(kind=self.kind, path=self.path, size=self.size, segments=self.segments,
                    stored_md5=self.md5, stored_sha1=self.sha1, notes=self.notes)

    def close(self):
        self._h.close()


def open_ewf(path: str):
    try:
        return EWFImage(path)
    except Exception as e:
        try:
            img = PyEWFImage(path)
            img.notes.append(f"native reader failed: {e}")
            return img
        except ImportError:
            raise ValueError(f"cannot read EWF image {path}: {e}") from e
