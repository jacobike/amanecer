"""AFF4 disk images (Advanced Forensic Format 4): a ZIP volume whose information.turtle describes
the streams (AFF4 Standard Specification v1.0, aff4.org; Cohen, Garfinkel, Schatz, "Extending the
advanced forensic format to accommodate multiple data sources, logical evidence, arbitrary
information and forensic workflow", DFRWS 2009). Pure Python, read-only.

Supported:
  aff4:ImageStream  data in bevies: member "<stream>/NNNNNNNN" holds up to aff4:chunksInSegment
                    chunks of aff4:chunkSize bytes; "<stream>/NNNNNNNN.index" lists each chunk's
                    (offset u64, length u32) in the bevy (the pre-standard 4-byte offset form is
                    also read). A chunk whose stored length equals the chunk size is uncompressed.
                    aff4:compressionMethod: deflate, zlib, snappy, lz4, or stored.
  aff4:Map          "<map>/map" entries (mapped offset u64, length u64, target offset u64,
                    target index u32) into the targets listed in "<map>/idx"; aff4:Zero,
                    aff4:UnknownData and aff4:SymbolicStreamXX targets read as zeros / byte XX.
The image read is the aff4:dataStream of the first aff4:Image (or the first Map, or the largest
ImageStream). Hashes recorded in the turtle (aff4:hash / aff4:MD5 / aff4:SHA1 on the image or its
streams) are checked by `amanecer image verify`.
"""
from __future__ import annotations

import bisect
import hashlib
import re
import struct
import zipfile
import zlib
from urllib.parse import unquote

from ..image import BaseImage
from . import MAX_CHUNK, ChunkedImage
from .compress import lz4_block_decompress, snappy_decompress

AFF4 = "http://aff4.org/Schema#"
RDF_TYPE = "http://www.w3.org/1999/02/22-rdf-syntax-ns#type"


def is_aff4(path: str, head: bytes) -> bool:
    if head[:4] != b"PK\x03\x04":
        return False
    try:
        with zipfile.ZipFile(path) as z:
            return "information.turtle" in z.namelist()
    except (zipfile.BadZipFile, OSError, NotImplementedError, ValueError, EOFError):
        return False


# ---- a small Turtle reader (the subset AFF4 writers emit) --------------------------------------
_TOK = re.compile(r"""\s*(?:
    (?P<comment>\#[^\n]*)
  | (?P<iri><[^>]*>)
  | (?P<str>"(?:[^"\\]|\\.)*"(?:\^\^(?:<[^>]*>|[A-Za-z_][\w.-]*:[\w.-]*)|@[A-Za-z-]+)?)
  | (?P<prefix>@prefix|@base|PREFIX|BASE)
  | (?P<punct>[;,.\[\]()])
  | (?P<name>[A-Za-z_][\w.-]*:[\w.%/#-]*|[A-Za-z_][\w-]*:|:[\w.-]*|a\b|true|false)
  | (?P<num>[+-]?\d+(?:\.\d+)?)
)""", re.X)


def parse_turtle(text: str) -> dict:
    """{subject: {predicate: [object, ...]}} with IRIs expanded; literals as str."""
    prefixes, toks, pos = {}, [], 0
    while pos < len(text):
        m = _TOK.match(text, pos)
        if not m or m.end() == pos:
            if text[pos:].strip() == "":
                break
            pos += 1
            continue
        pos = m.end()
        if m.lastgroup != "comment":
            toks.append((m.lastgroup, m.group(m.lastgroup)))

    def expand(kind, v):
        if kind == "iri":
            return v[1:-1]
        if kind == "name":
            if v == "a":
                return RDF_TYPE
            if v in ("true", "false"):
                return v
            p, _, local = v.partition(":")
            return prefixes.get(p, p + ":") + local
        if kind == "str":
            body = re.match(r'"((?:[^"\\]|\\.)*)"', v).group(1)
            return body.replace('\\"', '"').replace("\\\\", "\\")
        return v

    triples, i = {}, 0
    while i < len(toks):
        kind, v = toks[i]
        if kind == "prefix":
            if v.lower() in ("@prefix", "prefix"):
                prefixes[toks[i + 1][1].rstrip(":")] = toks[i + 2][1][1:-1]
                i += 3
            else:
                i += 2
            if i < len(toks) and toks[i] == ("punct", "."):
                i += 1
            continue
        subj = expand(kind, v)
        i += 1
        pred = None
        depth = 0
        while i < len(toks):
            kind, v = toks[i]
            i += 1
            if kind == "punct":
                if v == "[":
                    depth += 1
                elif v == "]":
                    depth -= 1
                elif v == "." and depth == 0:
                    break
                elif v == ";" and depth == 0:
                    pred = None
                continue
            if depth:
                continue
            if pred is None:
                pred = expand(kind, v)
            else:
                triples.setdefault(subj, {}).setdefault(pred, []).append(expand(kind, v))
    return triples


def _int(x) -> int:
    return int(str(x).split("^^")[0].strip('"'))


class _Stream(ChunkedImage):
    """One aff4:ImageStream."""

    def __init__(self, vol, urn: str, props: dict):
        self._init_cache()
        self.vol, self.urn = vol, urn
        self.chunk_size = _int(props.get(AFF4 + "chunkSize", ["32768"])[0])
        if not 0 < self.chunk_size <= MAX_CHUNK:
            raise ValueError(f"AFF4: implausible chunk size {self.chunk_size}")
        self.per_bevy = _int(props.get(AFF4 + "chunksInSegment", ["1024"])[0])
        self.size = _int(props.get(AFF4 + "size", ["0"])[0])
        self.method = str(props.get(AFF4 + "compressionMethod", [""])[0]).lower()
        self._idx = {}

    def _index(self, b: int):
        if b not in self._idx:
            raw = self.vol.member(f"{self.urn}/{b:08d}.index")
            nchunks = -(-self.size // self.chunk_size)
            expect = min(self.per_bevy, nchunks - b * self.per_bevy)
            if len(raw) >= 12 * expect and (len(raw) % 12 == 0 or len(raw) != 4 * expect):
                ent = [struct.unpack_from("<QI", raw, 12 * i) for i in range(len(raw) // 12)]
            else:                                     # pre-standard: u32 offsets, lengths implied
                offs = [struct.unpack_from("<I", raw, 4 * i)[0] for i in range(len(raw) // 4)]
                blen = self.vol.member_size(f"{self.urn}/{b:08d}")
                ent = [(o, (offs[i + 1] if i + 1 < len(offs) else blen) - o) for i, o in enumerate(offs)]
            self._idx[b] = ent
        return self._idx[b]

    def _chunk(self, i: int) -> bytes:
        b, k = divmod(i, self.per_bevy)
        off, ln = self._index(b)[k]
        raw = self.vol.member_range(f"{self.urn}/{b:08d}", off, ln)
        cs = self.chunk_size
        if ln == cs or "null" in self.method or "stored" in self.method or not self.method:
            return raw
        if "snappy" in self.method:
            return snappy_decompress(raw)
        if "lz4" in self.method:
            # pyaff4 writes lz4.block.compress()'s default 4-byte size prefix; the standard does not
            if int.from_bytes(raw[:4], "little") in (cs, min(cs, self.size - i * cs)):
                try:
                    return lz4_block_decompress(raw[4:], cs)
                except (ValueError, IndexError):
                    pass
            return lz4_block_decompress(raw, cs)
        if "1950" in self.method or "zlib" in self.method:
            return _inflate(raw, cs, 15)
        if "1951" in self.method or "deflate" in self.method:
            try:
                return _inflate(raw, cs, -15)
            except zlib.error:
                return _inflate(raw, cs, 15)
        raise ValueError(f"unsupported AFF4 compression {self.method}")


def _inflate(raw: bytes, cs: int, wbits: int) -> bytes:
    """Inflate one chunk to at most cs bytes (the chunk size the stream declares); a chunk that
    expands further is corrupt or hostile and is reported as a bad chunk, never fully expanded."""
    d = zlib.decompressobj(wbits)
    out = d.decompress(raw, cs)
    if len(out) >= cs and not d.eof and d.decompress(d.unconsumed_tail, 1):
        raise ValueError(f"compressed chunk expands past the chunk size ({cs} bytes)")
    return out


class _Map(BaseImage):
    def __init__(self, vol, urn: str, props: dict):
        self.vol, self.urn = vol, urn
        self.size = _int(props.get(AFF4 + "size", ["0"])[0])
        raw = vol.member(f"{urn}/map")
        self.entries = sorted(struct.unpack_from("<QQQI", raw, 28 * i) for i in range(len(raw) // 28))
        self.starts = [e[0] for e in self.entries]
        self.targets = [t.strip() for t in vol.member(f"{urn}/idx").decode("utf-8", "replace").splitlines() if t.strip()]
        if not self.size and self.entries:
            self.size = max(e[0] + e[1] for e in self.entries)

    def _target_read(self, t: str, off: int, n: int) -> bytes:
        if t.endswith("Zero") or t.endswith("UnknownData") or t.endswith("UnreadableData"):
            return bytes(n)
        m = re.search(r"SymbolicStream([0-9A-Fa-f]{2})$", t)
        if m:
            return bytes([int(m.group(1), 16)]) * n
        return self.vol.stream(t).read(off, n)

    def _read(self, offset: int, length: int) -> bytes:
        out, pos, end = [], offset, offset + length
        while pos < end:
            j = bisect.bisect_right(self.starts, pos) - 1
            if j >= 0 and pos < self.entries[j][0] + self.entries[j][1]:
                mo, ml, to, ti = self.entries[j]
                k = min(end, mo + ml) - pos
                if ti < len(self.targets):
                    out.append(self._target_read(self.targets[ti], to + pos - mo, k))
                else:                     # the map names a target its idx does not list
                    out.append(bytes(k))
            else:
                nxt = self.starts[j + 1] if j + 1 < len(self.starts) else end
                k = min(end, nxt) - pos
                out.append(bytes(k))
            pos += k
        return b"".join(out)


_MALFORMED = (KeyError, NotImplementedError, zipfile.BadZipFile, struct.error, IndexError, EOFError,
              zlib.error, OverflowError, UnicodeError)


class AFF4Image(BaseImage):
    def __init__(self, path: str):
        self.path, self.notes = path, []
        self._f = open(path, "rb")
        try:
            self._open()
        except ValueError:
            self._f.close()
            raise
        except _MALFORMED as e:           # a damaged container: report it as "not readable"
            self._f.close()
            raise ValueError(f"AFF4: {type(e).__name__}: {e}") from None

    def _open(self):
        self._z = zipfile.ZipFile(self._f)
        self._names = {}
        for zi in self._z.infolist():
            self._names[unquote(zi.filename)] = zi
        self.volume_urn = (self._z.comment or b"").decode("utf-8", "replace").strip()
        if "container.description" in self._names:
            self.volume_urn = self.member("container.description").decode("utf-8", "replace").strip() or self.volume_urn
        self.triples = parse_turtle(self.member("information.turtle").decode("utf-8", "replace"))
        self._streams = {}
        types = {s: set(p.get(RDF_TYPE, [])) for s, p in self.triples.items()}
        images = [s for s, t in types.items() if AFF4 + "Image" in t or AFF4 + "DiskImage" in t
                  or AFF4 + "ContiguousImage" in t]
        target = None
        for s in images:
            ds = self.triples[s].get(AFF4 + "dataStream")
            if ds:
                target = ds[0]
                self.image_urn = s
                break
        if target is None:
            maps = [s for s, t in types.items() if AFF4 + "Map" in t]
            streams = [s for s, t in types.items() if AFF4 + "ImageStream" in t]
            if maps:
                target = maps[0]
            elif streams:
                target = max(streams, key=lambda s: _int(self.triples[s].get(AFF4 + "size", ["0"])[0]))
            else:
                raise ValueError("AFF4: no aff4:Image, aff4:Map or aff4:ImageStream in information.turtle")
            self.image_urn = target
        self.target = target
        self._main = self.stream(target)
        self.size = self._main.size
        self.kind = "aff4 (" + ("map" if isinstance(self._main, _Map) else "image stream") + ")"

    # ZIP member access by URN
    def _zi(self, urn: str):
        for cand in (urn, urn[len(self.volume_urn):].lstrip("/") if self.volume_urn and urn.startswith(self.volume_urn) else None):
            if cand and cand in self._names:
                return self._names[cand]
        raise KeyError(f"AFF4: no ZIP member for {urn}")

    def member(self, urn: str) -> bytes:
        return self._z.read(self._zi(urn))

    def member_size(self, urn: str) -> int:
        return self._zi(urn).file_size

    def member_range(self, urn: str, off: int, n: int) -> bytes:
        zi = self._zi(urn)
        if zi.compress_type == zipfile.ZIP_STORED:
            self._f.seek(zi.header_offset)
            h = self._f.read(30)
            nl, xl = struct.unpack_from("<HH", h, 26)
            self._f.seek(zi.header_offset + 30 + nl + xl + off)
            return self._f.read(n)
        return self.member(urn)[off:off + n]

    def stream(self, urn: str):
        if urn not in self._streams:
            props = self.triples.get(urn, {})
            t = set(props.get(RDF_TYPE, []))
            if AFF4 + "Map" in t:
                self._streams[urn] = _Map(self, urn, props)
            elif AFF4 + "ImageStream" in t or AFF4 + "chunkSize" in props:
                self._streams[urn] = _Stream(self, urn, props)
            else:
                raise ValueError(f"AFF4: {urn} is neither an ImageStream nor a Map")
        return self._streams[urn]

    def _read(self, offset: int, length: int) -> bytes:
        return self._main.read(offset, length)

    def stored_hashes(self) -> dict:
        out = {}
        for s in (self.image_urn, self.target):
            p = self.triples.get(s, {})
            for k, v in p.items():
                name = k.rsplit("#", 1)[-1].lower()
                if name in ("md5", "sha1", "sha256", "hash", "blake2b"):
                    for x in v:
                        x = str(x)
                        alg = name if name != "hash" else {32: "md5", 40: "sha1", 64: "sha256", 128: "blake2b"}.get(len(x))
                        if alg and re.fullmatch(r"[0-9a-fA-F]+", x):
                            out[alg] = x.lower()
        return out

    def info(self):
        return dict(kind=self.kind, path=self.path, size=self.size, volume=self.volume_urn,
                    image=self.image_urn, data_stream=self.target, stored_hashes=self.stored_hashes(),
                    notes=self.notes)

    def verify(self, log=print) -> dict:
        want = self.stored_hashes()
        if not want:
            return dict(kind=self.kind, verified=None, reason="no hash recorded in information.turtle")
        hs = {a: hashlib.new(a) for a in want}
        pos, step = 0, 8 << 20
        while pos < self.size:
            b = self.read(pos, min(step, self.size - pos))
            for h in hs.values():
                h.update(b)
            pos += len(b)
        got = {a: h.hexdigest() for a, h in hs.items()}
        checks = {a: got[a] == want[a] for a in want}
        bad = getattr(self._main, "bad_chunks", {})
        return dict(kind=self.kind, stored=want, computed=got, checks=checks, verified=all(checks.values()),
                    bad_chunks={str(k): v for k, v in sorted(bad.items())})

    def close(self):
        self._z.close()
        self._f.close()
