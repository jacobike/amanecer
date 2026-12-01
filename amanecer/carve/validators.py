"""Structure-walking validators: from a candidate start, how long is the file, and what checks it.

Each validator takes a Reader `r` (r.read(off, n) relative to the candidate start; nothing past
r.limit) and returns a V or None (not this type). V.level:
  "checked"    a check covering every byte passed (PNG chunk CRCs, ZIP member CRC-32s over a
               central directory that ends the file, gzip CRC-32 + ISIZE, bzip2 block and stream
               CRCs, xz check field, PE checksum when the file sets one, FLAC frame CRC-16s)
  "structure"  the format's own framing leads to a consistent end (JPEG markers to EOI, PDF
               startxref and xref, MP4 boxes, TIFF IFDs, OLE FAT, ...): the length is known, the
               content is not verified
  "partial"    the start is valid but the walk fails or runs past the limit; V.good is the last
               offset known good and V.fail where the walk broke (used by fragment search)
Every validator is written from the format's published specification (cited per function); the
FLV and QuickTime walks are in carve/media_walks.py; the AU, ASF, MPEG program stream, WIM and PCX
walks are in carve/container_walks.py. Every length and count read from the data is bounds-checked.
"""
from __future__ import annotations

import bz2
import json
import lzma
import re
import struct
import zlib
from dataclasses import dataclass, field

MAXDEPTH = 32


@dataclass
class V:
    length: int | None
    level: str
    kind: str
    meta: dict = field(default_factory=dict)
    good: int = 0
    fail: int = 0


class Reader:
    """Bytes relative to a candidate start, capped at `limit`."""

    def __init__(self, read, start: int, limit: int):
        self._read, self.start, self.limit = read, start, limit

    def read(self, off: int, n: int) -> bytes:
        if off < 0 or off >= self.limit or n <= 0:
            return b""
        n = min(n, self.limit - off)
        return self._read(self.start + off, n)


class BytesReader(Reader):
    def __init__(self, data: bytes):
        self.data, self.start, self.limit = data, 0, len(data)

    def read(self, off, n):
        if off < 0 or n <= 0:
            return b""
        return self.data[off:off + n]


def _partial(kind, good, fail, meta=None):
    return V(None, "partial", kind, meta or {}, good, fail)


def _u16(b, o, e="<"):
    return struct.unpack_from(e + "H", b, o)[0]


def _u32(b, o, e="<"):
    return struct.unpack_from(e + "I", b, o)[0]


# ---------------------------------------------------------------- images --------------------------
def jpeg(r, kind="jpg"):
    """ITU-T T.81 (JPEG) Annex B marker syntax, JFIF/Exif APPn segments. Entropy-coded data runs
    until a marker other than a stuffed 0xFF00 or RSTn; RST0..7 must appear in cyclic order (a
    break there is where a fragment ends). 4 KiB of zeros inside scan data is taken as a break."""
    if r.read(0, 3) != b"\xff\xd8\xff":
        return None
    p, meta, good = 2, {}, 2
    sos = False
    while p < r.limit:
        m = r.read(p, 4)
        if len(m) < 2 or m[0] != 0xFF:
            return _partial(kind, good, p, meta)
        t = m[1]
        if t == 0xFF:
            p += 1
            continue
        if t == 0xD9:
            if not sos:
                return _partial(kind, good, p, meta)
            return V(p + 2, "structure", kind, meta)
        if t == 0x01 or 0xD0 <= t <= 0xD7:
            p += 2
            continue
        if len(m) < 4 or t in (0x00, 0xD8):
            return _partial(kind, good, p, meta)
        L = _u16(m, 2, ">")
        if L < 2:
            return _partial(kind, good, p, meta)
        if t == 0xE1 and "exif" not in meta:
            seg = r.read(p + 4, L - 2)
            if seg[:6] == b"Exif\0\0":
                meta["exif"] = True
                meta.update(tiff_text_tags(seg[6:]))
        p += 2 + L
        if not sos:
            good = p                                 # after the first scan only RST positions count
        if t == 0xDA:
            sos = True
            p, ok, good = _scan(r, p)
            if not ok:
                return _partial(kind, good, p, meta)
    return _partial(kind, good, p, meta)


AFTER_SCAN = {0xD9, 0xC4, 0xDA, 0xDB, 0xDD, 0xFE, 0xDC, 0xCC} | set(range(0xE0, 0xF0))


def _scan(r, p):
    """Walk entropy-coded data from p. (marker offset, ok, last good offset)."""
    want, good = None, p
    Z = bytes(4096)
    while p < r.limit:
        b = r.read(p, 1 << 16)
        if not b:
            break
        zpos = (b + r.read(p + len(b), 4095)).find(Z)
        i = 0
        while True:
            j = b.find(b"\xff", i)
            if zpos >= 0 and (j < 0 or j > zpos):
                return p + zpos, False, good              # 4 KiB of zeros: not entropy-coded data
            if j < 0 or j + 1 >= len(b):
                break
            nx = b[j + 1]
            if nx == 0x00:
                i = j + 2
                continue
            if 0xD0 <= nx <= 0xD7:
                n = nx - 0xD0
                if want is not None and n != want:
                    return p + j, False, good
                want = (n + 1) & 7
                good = p + j
                i = j + 2
                continue
            if nx == 0xFF:
                i = j + 1
                continue
            if nx in AFTER_SCAN:
                return p + j, True, good
            return p + j, False, good                 # no such marker ends a scan: corrupt or a join
        # step so a FF at the very end of the window is seen with its next byte
        p += len(b) - 1 if b.endswith(b"\xff") and len(b) > 1 else len(b)
    return p, False, good


def png(r, kind="png"):
    """PNG (ISO/IEC 15948, W3C PNG 3rd ed.): chunks of length, type, data, CRC-32 up to IEND."""
    if r.read(0, 8) != b"\x89PNG\r\n\x1a\n":
        return None
    p, meta = 8, {}
    while True:
        h = r.read(p, 8)
        if len(h) < 8:
            return _partial(kind, p, p, meta)
        ln, typ = struct.unpack(">I4s", h)
        if ln > 1 << 31 or not typ.isalpha():
            return _partial(kind, p, p, meta)
        crc = zlib.crc32(typ)
        q, left = p + 8, ln
        while left:
            b = r.read(q, min(left, 1 << 20))
            if not b:
                return _partial(kind, p, q, meta)
            crc = zlib.crc32(b, crc)
            q += len(b)
            left -= len(b)
        s = r.read(q, 4)
        if len(s) < 4 or _u32(s, 0, ">") != crc & 0xFFFFFFFF:
            return _partial(kind, p, q + 4, meta)
        if typ in (b"tEXt", b"iTXt") and ln < 4096:
            k, _, v = r.read(p + 8, ln).partition(b"\0")
            if k in (b"Title", b"Author", b"Description"):
                meta[k.decode().lower()] = v.lstrip(b"\0").decode("latin-1", "replace")[:200]
        p = q + 4
        if typ == b"IEND":
            return V(p, "checked", kind, meta)


def gif(r, kind="gif"):
    """GIF87a/89a (CompuServe GIF89a specification): screen descriptor, colour tables, extension
    and image blocks of data sub-blocks, trailer 0x3B."""
    h = r.read(0, 13)
    if len(h) < 13 or h[:6] not in (b"GIF87a", b"GIF89a"):
        return None
    p = 13 + (3 << ((h[10] & 7) + 1) if h[10] & 0x80 else 0)
    frames = 0
    while p < r.limit:
        t = r.read(p, 1)
        if t == b";":
            return V(p + 1, "structure", kind, {"frames": frames}) if frames else _partial(kind, p, p)
        if t == b"!":
            p += 2
        elif t == b",":
            d = r.read(p, 10)
            if len(d) < 10:
                return _partial(kind, p, p)
            p += 10 + (3 << ((d[9] & 7) + 1) if d[9] & 0x80 else 0) + 1     # + LZW minimum code size
            frames += 1
        else:
            return _partial(kind, p, p)
        while True:                                  # data sub-blocks
            n = r.read(p, 1)
            if not n:
                return _partial(kind, p, p)
            p += 1 + n[0]
            if n[0] == 0:
                break
    return _partial(kind, p, p)


def bmp(r, kind="bmp"):
    """BMP (Microsoft BITMAPFILEHEADER + BITMAPINFOHEADER family): bfSize gives the length."""
    h = r.read(0, 54)
    if len(h) < 30 or h[:2] != b"BM":
        return None
    size, off, dib = _u32(h, 2), _u32(h, 10), _u32(h, 14)
    if dib not in (12, 40, 52, 56, 64, 108, 124) or not 26 <= off < size or size < 30:
        return None
    if dib == 12:
        planes, bpp = _u16(h, 22), _u16(h, 24)
    else:
        planes, bpp = _u16(h, 26), _u16(h, 28)
        w, hh = struct.unpack_from("<ii", h, 18)
        if w <= 0 or hh == 0 or w * abs(hh) * bpp // 8 > size * 64 + 1024:
            return None
    if planes != 1 or bpp not in (1, 4, 8, 16, 24, 32):
        return None
    if size > r.limit:
        return _partial(kind, r.limit, r.limit)
    return V(size, "structure", kind)


TIFF_TEXT = {0x10E: "description", 0x10F: "make", 0x110: "model", 0x131: "software", 0x132: "datetime",
             0x13B: "artist", 0x8298: "copyright"}
TSIZE = {1: 1, 2: 1, 3: 2, 4: 4, 5: 8, 6: 1, 7: 1, 8: 2, 9: 4, 10: 8, 11: 4, 12: 8, 13: 4}


def tiff_text_tags(b: bytes) -> dict:
    """ASCII tags of IFD0 of a TIFF structure held in bytes (Exif APP1 payload)."""
    out = {}
    if len(b) < 8 or b[:4] not in (b"II*\0", b"MM\0*"):
        return out
    e = "<" if b[:2] == b"II" else ">"
    p = _u32(b, 4, e)
    if p + 2 > len(b):
        return out
    n = _u16(b, p, e)
    for i in range(min(n, 256)):
        q = p + 2 + 12 * i
        if q + 12 > len(b):
            break
        tag, typ, cnt = struct.unpack_from(e + "HHI", b, q)
        if tag in TIFF_TEXT and typ == 2 and 0 < cnt < 512:
            off = q + 8 if cnt <= 4 else _u32(b, q + 8, e)
            v = b[off:off + cnt].split(b"\0")[0].decode("latin-1", "replace").strip()
            if v:
                out[TIFF_TEXT[tag]] = v
    return out


def tiff(r, kind="tif"):
    """TIFF 6.0 (Adobe), TIFF/EP and the raw formats built on it (CR2: Canon's 'CR' marker at byte 8,
    DNG: tag 50706 DNGVersion (Adobe DNG specification), NEF/ARW: Make). The length is the end of the
    furthest structure any IFD references: the IFDs, out-of-line tag values, strips, tiles, JPEG
    thumbnails, SubIFDs, Exif and GPS IFDs."""
    h = r.read(0, 16)
    if len(h) < 8 or h[:4] not in (b"II*\0", b"MM\0*"):
        return None
    e = "<" if h[:2] == b"II" else ">"
    end, meta = 8, {}
    first = _u32(h, 4, e)
    queue, seen, ifds = [first], set(), 0
    dng = False
    while queue and len(seen) < 64:
        p = queue.pop()
        if p in seen or p < 8 or p + 2 > r.limit:
            continue
        seen.add(p)
        nb = r.read(p, 2)
        if len(nb) < 2:
            return _partial(kind, 8, p)
        n = _u16(nb, 0, e)
        if not 0 < n < 1000:
            if ifds:
                continue
            return None
        raw = r.read(p, 2 + 12 * n + 4)
        if len(raw) < 2 + 12 * n + 4:
            return _partial(kind, 8, p)
        ifds += 1
        end = max(end, p + 2 + 12 * n + 4)
        arrays = {}
        for i in range(n):
            q = 2 + 12 * i
            tag, typ, cnt = struct.unpack_from(e + "HHI", raw, q)
            if typ not in TSIZE:
                continue
            sz = TSIZE[typ] * cnt
            if sz > 4:
                off = _u32(raw, q + 8, e)
                end = max(end, off + sz)
            if tag in TIFF_TEXT and typ == 2 and 0 < cnt < 512:
                b = raw[q + 8:q + 8 + cnt] if cnt <= 4 else r.read(_u32(raw, q + 8, e), cnt)
                v = b.split(b"\0")[0].decode("latin-1", "replace").strip()
                if v and p == first:
                    meta[TIFF_TEXT[tag]] = v
            if tag == 50706:
                dng = True
            if tag in (273, 279, 324, 325, 513, 514, 330, 34665, 34853) and typ in (3, 4, 13) and cnt < 1 << 16:
                if sz <= 4:
                    vals = struct.unpack_from(e + ("H" if typ == 3 else "I") * cnt, raw, q + 8)
                else:
                    b = r.read(_u32(raw, q + 8, e), sz)
                    if len(b) < sz:
                        return _partial(kind, 8, p)
                    vals = struct.unpack(e + ("H" if typ == 3 else "I") * cnt, b)
                arrays[tag] = vals
        for a, c in ((273, 279), (324, 325), (513, 514)):
            for o, ln in zip(arrays.get(a, ()), arrays.get(c, ())):
                end = max(end, o + ln)
        for t in (330, 34665, 34853):
            queue += list(arrays.get(t, ()))
        nxt = _u32(raw, 2 + 12 * n, e)
        if nxt:
            queue.append(nxt)
    if not ifds:
        return None
    make = meta.get("make", "").upper()
    if h[8:10] == b"CR":
        kind = "cr2"
    elif dng:
        kind = "dng"
    elif make.startswith("NIKON"):
        kind = "nef"
    elif make.startswith("SONY"):
        kind = "arw"
    if end > r.limit:
        return _partial(kind, 8, r.limit, meta)
    return V(end, "structure", kind, meta)


# ---------------------------------------------------------------- RIFF, ISO BMFF, EBML ----------
RIFF_KIND = {b"WAVE": "wav", b"AVI ": "avi", b"WEBP": "webp", b"RMID": "mid", b"ACON": "ani", b"CDXA": "dat"}


def riff(r, kind="riff"):
    """RIFF (Microsoft/IBM Multimedia Programming Interface 1.0): 'RIFF' size form, then chunks of
    id, size, data padded to even length, tiling exactly 8 + size bytes.

    Some writers store the length of the whole file in the size field, which then counts its own
    8-byte header. Such a file is recognised by its chunks: they tile exactly `size` bytes and no
    chunk follows them (the only chunk that fits in the 8 bytes left is an empty one). The chunks,
    not the field, give its end."""
    h = r.read(0, 12)
    if len(h) < 12 or h[:4] != b"RIFF" or h[8:12] not in RIFF_KIND:
        return None
    total = 8 + _u32(h, 4)
    kind = RIFF_KIND[h[8:12]]
    p = 12
    while p + 8 <= total:
        c = r.read(p, 8)
        named = len(c) == 8 and all(32 <= x < 127 for x in c[:4])
        if p == total - 8 and p > 12 and len(c) == 8 and not (named and c[4:] == bytes(4)):
            return V(p, "structure", kind)
        if len(c) < 8:
            return _partial(kind, p, p)
        if not named:
            return _partial(kind, p, p) if p < total - 8 else None
        p += 8 + _u32(c, 4) + (_u32(c, 4) & 1)
    if p != total and p != total + 1:
        return _partial(kind, 12, p)
    if total > r.limit:
        return _partial(kind, 12, r.limit)
    return V(total, "structure", kind)


BMFF_TOP = {b"ftyp", b"moov", b"mdat", b"free", b"skip", b"wide", b"uuid", b"meta", b"pnot", b"pdin",
            b"moof", b"mfra", b"sidx", b"styp", b"emsg", b"prft", b"PICT", b"junk", b"iinf", b"jp2h",
            b"idat", b"iloc", b"ssix", b"beam"}


def bmff(r, kind="mp4"):
    """ISO/IEC 14496-12 (ISO base media file format; MP4, MOV, 3GP, HEIF/HEIC per ISO/IEC 23008-12):
    top-level boxes of 32-bit size (1 = 64-bit largesize follows, 0 = to end of file) and type.
    The walk ends at the first box that is not a known top-level type; a movie needs 'moov', HEIF
    needs 'meta'."""
    h = r.read(0, 16)
    if len(h) < 16 or h[4:8] != b"ftyp":
        return None
    brand = h[8:12]
    kind = ("heic" if brand in (b"heic", b"heix", b"mif1", b"msf1", b"heim", b"heis", b"hevc", b"avif")
            else "mov" if brand == b"qt  " else "3gp" if brand.startswith(b"3g") else
            "m4a" if brand in (b"M4A ", b"M4B ") else "mp4")
    if kind == "heic" and brand == b"avif":
        kind = "avif"
    p, seen = 0, set()
    while p < r.limit:
        b = r.read(p, 16)
        if len(b) < 8:
            break
        sz, typ = struct.unpack_from(">I4s", b)
        if typ not in BMFF_TOP:
            break
        if sz == 1:
            if len(b) < 16:
                return _partial(kind, p, p)
            sz = struct.unpack_from(">Q", b, 8)[0]
        elif sz == 0:
            return _partial(kind, p, r.limit)
        if sz < 8:
            break
        seen.add(typ)
        p += sz
    need = b"meta" if kind in ("heic", "avif") else b"moov"
    if need not in seen:
        return _partial(kind, 0, p)
    if p > r.limit:
        return _partial(kind, 0, r.limit)
    return V(p, "structure", kind)


def _vint(b, p):
    """EBML variable-size integer at p: (value, length, all-ones = unknown size)."""
    if p >= len(b) or b[p] == 0:
        return None
    n = 8 - b[p].bit_length() + 1
    if p + n > len(b):
        return None
    v = b[p] & ((1 << (8 - n)) - 1)
    for k in range(1, n):
        v = (v << 8) | b[p + k]
    return v, n, v == (1 << (7 * n)) - 1


def ebml(r, kind="mkv"):
    """Matroska/WebM (RFC 8794 EBML, RFC 9559 Matroska): EBML header element, then the Segment
    (ID 0x18538067) whose size gives the end. DocType 'webm' -> webm."""
    h = r.read(0, 64)
    if h[:4] != b"\x1a\x45\xdf\xa3":
        return None
    v = _vint(h, 4)
    if v is None or v[0] > 4096:
        return None
    hdr_end = 4 + v[1] + v[0]
    head = r.read(0, hdr_end + 16)
    if b"webm" in head[:hdr_end]:
        kind = "webm"
    if head[hdr_end:hdr_end + 4] != b"\x18\x53\x80\x67":
        return _partial(kind, hdr_end, hdr_end)
    s = _vint(head, hdr_end + 4)
    if s is None:
        return _partial(kind, hdr_end, hdr_end)
    if s[2]:
        return _partial(kind, hdr_end, r.limit)            # unknown-size segment (live stream)
    end = hdr_end + 4 + s[1] + s[0]
    if end > r.limit:
        return _partial(kind, hdr_end, r.limit)
    return V(end, "structure", kind)


# ---------------------------------------------------------------- audio ------------------------
_BR = {(3, 3): [0, 32, 64, 96, 128, 160, 192, 224, 256, 288, 320, 352, 384, 416, 448],
       (3, 2): [0, 32, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320, 384],
       (3, 1): [0, 32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320],
       (2, 3): [0, 32, 48, 56, 64, 80, 96, 112, 128, 144, 160, 176, 192, 224, 256],
       (2, 2): [0, 8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160]}
_SR = {3: (44100, 48000, 32000), 2: (22050, 24000, 16000), 0: (11025, 12000, 8000)}


def mpa_frame_len(h: bytes):
    """Length of the MPEG-1/2/2.5 audio frame whose 4-byte header is h (ISO/IEC 11172-3, 13818-3)."""
    if len(h) < 4 or h[0] != 0xFF or h[1] & 0xE0 != 0xE0:
        return None
    ver, layer = (h[1] >> 3) & 3, (h[1] >> 1) & 3
    bri, sri, pad = h[2] >> 4, (h[2] >> 2) & 3, (h[2] >> 1) & 1
    if ver == 1 or layer == 0 or bri in (0, 15) or sri == 3:
        return None
    br = _BR[(3 if ver == 3 else 2, layer if ver == 3 or layer == 3 else 2)][bri] * 1000
    sr = _SR[ver][sri]
    if layer == 3:                                      # Layer I
        return (12 * br // sr + pad) * 4
    if layer == 1 and ver != 3:                         # Layer III, MPEG-2/2.5
        return 72 * br // sr + pad
    return 144 * br // sr + pad


ID3V1 = 128     # 'TAG', title 30, artist 30, album 30, year 4, comment 30, genre 1


def _id3v1_ok(t):
    """The fields of an ID3v1 tag (id3.org, ID3v1): text padded with NUL or spaces, so no control
    characters; a year of digits, spaces or NULs. ID3v1.1 keeps a track number in the last byte
    of the comment when the byte before it is NUL."""
    if len(t) < ID3V1 or t[:3] != b"TAG":
        return False
    if any(x and not (48 <= x <= 57 or x == 32) for x in t[93:97]):
        return False
    text = t[3:93] + t[97:126] + (t[126:127] if t[125] else b"")
    return all(x == 0 or x >= 32 for x in text)


def _id3v1_cut(r, a, b):
    """Offset of a whole ID3v1 tag that starts inside [a + 4, b), the body of the frame at a."""
    d = r.read(a, b - a + ID3V1)
    i = d.find(b"TAG", 4)
    while 0 <= i < b - a:
        if _id3v1_ok(d[i:i + ID3V1]):
            return a + i
        i = d.find(b"TAG", i + 1)
    return None


def mp3(r, kind="mp3"):
    """MP3: optional ID3v2 tag (id3.org ID3v2.4 structure: syncsafe size), then MPEG audio frames
    each giving its own length, then an optional 128-byte ID3v1 'TAG'. At least 8 frames.

    An ID3v1 tag is the last 128 bytes of a file, so one found inside the span of the last frame
    means the audio was cut inside that frame and the tag ends the file (_id3v1_cut)."""
    h = r.read(0, 10)
    p, meta = 0, {}
    if h[:3] == b"ID3":
        if len(h) < 10 or any(x & 0x80 for x in h[6:10]):
            return None
        sz = (h[6] << 21) | (h[7] << 14) | (h[8] << 7) | h[9]
        p = 10 + sz + (10 if h[5] & 0x10 else 0)
        tag = r.read(10, min(sz, 4096))
        i = tag.find(b"TIT2")
        if i >= 0 and i + 11 < len(tag):
            n = _u32(tag, i + 4, ">")
            meta["title"] = tag[i + 11:i + 10 + n].replace(b"\0", b"").decode("latin-1", "replace")[:200]
    elif mpa_frame_len(h) is None:
        return None
    frames, last = 0, p
    while p < r.limit:
        ln = mpa_frame_len(r.read(p, 4))
        if ln is None or ln < 21:
            break
        last = p
        p += ln
        frames += 1
    if frames < 8:
        return None if not h.startswith(b"ID3") else _partial(kind, p, p, meta)
    if p > r.limit or r.read(p, 3) != b"TAG":
        t = _id3v1_cut(r, last, min(p, r.limit))
        if t is not None:
            return V(t + ID3V1, "structure", kind, meta)
    if p > r.limit:
        return _partial(kind, p - ln, r.limit, meta)
    if r.read(p, 3) == b"TAG":
        if r.limit - p < ID3V1:
            return _partial(kind, p, r.limit, meta)
        p += ID3V1
    return V(p, "structure", kind, meta)


def _crc8(b, c=0):
    for x in b:
        c ^= x
        for _ in range(8):
            c = ((c << 1) ^ 0x07) & 0xFF if c & 0x80 else (c << 1) & 0xFF
    return c


_C16 = []
for _i in range(256):
    _c = _i << 8
    for _ in range(8):
        _c = ((_c << 1) ^ 0x8005) & 0xFFFF if _c & 0x8000 else (_c << 1) & 0xFFFF
    _C16.append(_c)


def crc16_flac(b, c=0):
    t = _C16
    for x in b:
        c = ((c << 8) & 0xFFFF) ^ t[(c >> 8) ^ x]
    return c


def _flac_header_ok(b):
    """b starts with a FLAC frame header: sync, reserved bits, CRC-8 (RFC 9639 section 9.1)."""
    if len(b) < 6 or b[0] != 0xFF or b[1] & 0xFE != 0xF8:
        return False
    if b[2] >> 4 == 0 or b[2] & 0xF == 0xF or b[3] & 1 or (b[3] >> 4) >= 11 or (b[3] >> 1) & 7 == 3:
        return False
    p = 4                                               # UTF-8-like coded frame/sample number
    n = 0
    while n < 7 and b[p] & (0x80 >> n):
        n += 1
    if n == 1 or n > 7:
        return False
    p += 1 + max(0, n - 1)
    bs, sr = b[2] >> 4, b[2] & 0xF
    p += 1 if bs == 6 else 2 if bs == 7 else 0
    p += 1 if sr == 12 else 2 if sr in (13, 14) else 0
    if p >= len(b):
        return False
    return _crc8(b[:p]) == b[p]


def flac(r, kind="flac"):
    """FLAC (RFC 9639): 'fLaC', metadata blocks (last-block flag, 24-bit length), then frames. Each
    frame header carries a CRC-8 and each frame ends in a CRC-16 over the whole frame; a frame ends
    where the next valid header begins and the CRC-16 of the bytes before it holds. Every frame is
    CRC-checked, but where the last one ends is found by its CRC alone, so: structure."""
    if r.read(0, 4) != b"fLaC":
        return None
    p, meta = 4, {}
    for _ in range(1024):
        b = r.read(p, 4)
        if len(b) < 4:
            return _partial(kind, p, p)
        ln = int.from_bytes(b[1:4], "big")
        if b[0] & 0x7F == 4 and ln < 65536:            # VORBIS_COMMENT: TITLE=
            vc = r.read(p + 4, ln)
            m = re.search(rb"(?i)TITLE=([^\x00-\x1f]{1,200})", vc)
            if m:
                meta["title"] = m.group(1).decode("utf-8", "replace")
        p += 4 + ln
        if b[0] & 0x80:
            break
    else:
        return None
    frames, start = 0, p
    si = r.read(8, 34)
    cap = 256 << 20
    if len(si) == 34:                                 # STREAMINFO: the verbatim size bounds the audio
        min_bs = _u16(si, 0, ">")
        x = int.from_bytes(si[10:18], "big")
        ch, bps, total = ((x >> 41) & 7) + 1, ((x >> 36) & 31) + 1, x & ((1 << 36) - 1)
        if total and min_bs:
            cap = min(cap, total * ch * (bps + 7) // 8 + (total // min_bs + 2) * (32 + ch * 4) + 4096)
    data = r.read(p, min(r.limit - p, cap))
    if not _flac_header_ok(data[:16]):
        return _partial(kind, p, p, meta)
    q, sizes = 0, []
    while True:
        k, crc, cpos = q + 2, 0, q          # CRC-16 of data[q:k-2], extended as k advances
        while True:
            k = data.find(b"\xff", k)
            if k < 0 or k + 1 >= len(data):
                k = len(data)
                break
            if data[k + 1] & 0xFE == 0xF8 and k - 2 >= cpos and _flac_header_ok(data[k:k + 16]):
                crc = crc16_flac(data[cpos:k - 2], crc)
                cpos = k - 2
                if crc == struct.unpack_from(">H", data, k - 2)[0]:
                    break
            k += 1
        if k >= len(data):
            # the last frame runs to where its CRC-16 holds: the CRC of a frame including its own
            # CRC-16 is zero
            # (the CRC of a frame followed by its own CRC-16 is zero). A 16-bit CRC matches by chance
            # once in 65536 positions, so the end is only taken past half the shortest earlier frame,
            # and the result is "structure": the last frame's extent is not proven.
            lo = q + max(8, (min(sizes) // 2) if sizes else 8)
            c, e = crc16_flac(data[q:lo]), lo
            while e < min(len(data), q + (2 * max(sizes) if sizes else 1 << 16)):
                c = crc16_flac(data[e:e + 1], c)
                e += 1
                if c == 0:
                    return V(start + e, "structure", kind, meta)
            return _partial(kind, start + q, start + len(data), meta)
        frames += 1
        sizes.append(k - q)
        q = k


# ---------------------------------------------------------------- archives ---------------------
def zip_(r, kind="zip"):
    """ZIP (PKWARE APPNOTE.TXT 6.3.10): the end-of-central-directory record whose central directory
    lies right before it and starts with a central header gives the end (+ comment). Members' CRC-32s
    then check every byte (checked); OOXML ([Content_Types].xml, ECMA-376 Part 2), ODF (mimetype
    first, OASIS ODF 1.3 Part 2), JAR, EPUB, APK are told apart by member names."""
    import io
    import zipfile
    h = r.read(0, 30)
    if h[:4] != b"PK\x03\x04":
        return None
    pos, eocd, shifted = 0, None, None
    while pos < r.limit:
        b = r.read(pos, 1 << 20)
        if not b:
            break
        i = b.find(b"PK\x05\x06")
        while i >= 0 and eocd is None:
            e = b[i:i + 22] if i + 22 <= len(b) else r.read(pos + i, 22)
            if len(e) == 22:
                cd_size, cd_off, clen = struct.unpack_from("<IIH", e, 12)
                if cd_off + cd_size == pos + i and r.read(cd_off, 4) == b"PK\x01\x02":
                    eocd = (pos + i, clen)
                elif shifted is None:
                    gap = pos + i - cd_size - cd_off
                    if 0 < gap <= 1 << 26 and gap % 512 == 0 and r.read(cd_off + gap, 4) == b"PK\x01\x02":
                        shifted = (pos + i, gap, cd_off, cd_size)
            i = b.find(b"PK\x05\x06", i + 1)
        if eocd or shifted:
            break
        pos += len(b) - 21 if len(b) > 21 else len(b)
    if eocd is None and shifted is not None:
        return _zip_shifted(r, kind, *shifted)
    if eocd is None:
        return _partial(kind, 0, r.limit)
    end = eocd[0] + 22 + eocd[1]
    data = r.read(0, end)
    meta = {}
    try:
        z = zipfile.ZipFile(io.BytesIO(data))
        names = z.namelist()
        kind = _zip_kind(z, names)
        meta = _zip_meta(z, names)
        bad = z.testzip()
    except Exception:
        return _partial(kind, 0, end)
    if bad is not None:
        off = z.getinfo(bad).header_offset
        return _partial(kind, off, end, meta)
    from ..fs.files import checksums_cover_file
    return V(end, "checked" if checksums_cover_file("zip", data) else "structure", kind, meta)


def _zip_shifted(r, kind, eocd_pos, gap, cd_off, cd_size):
    """The central directory sits `gap` bytes later than it says: the archive is in two fragments.
    The split lies between the last local header found where the directory says and the first one
    found `gap` bytes later. The carver tries cluster boundaries there with exactly this gap."""
    cd = r.read(cd_off + gap, cd_size)
    offs, p = [], 0
    while p + 46 <= len(cd) and cd[p:p + 4] == b"PK\x01\x02":
        nl, xl, cl = struct.unpack_from("<HHH", cd, p + 28)
        offs.append(_u32(cd, p + 42))
        p += 46 + nl + xl + cl
    offs.sort()
    good = 0
    for o in offs:
        if r.read(o, 4) == b"PK\x03\x04":
            good = o
        elif r.read(o + gap, 4) == b"PK\x03\x04":
            return V(None, "partial", kind, {"_gap": gap}, good, o)
    return V(None, "partial", kind, {"_gap": gap}, good, cd_off)


def _zip_kind(z, names):
    s = set(names)
    if "[Content_Types].xml" in s:
        if any(n.startswith("word/") for n in names):
            return "docx"
        if any(n.startswith("xl/") for n in names):
            return "xlsx"
        if any(n.startswith("ppt/") for n in names):
            return "pptx"
        if any(n.startswith("visio/") for n in names):
            return "vsdx"
    if names and names[0] == "mimetype":
        mt = z.read("mimetype")[:100]
        for k, e in ((b"opendocument.text", "odt"), (b"opendocument.spreadsheet", "ods"),
                     (b"opendocument.presentation", "odp"), (b"opendocument.graphics", "odg"),
                     (b"epub+zip", "epub")):
            if k in mt:
                return e
    if "AndroidManifest.xml" in s and "classes.dex" in s:
        return "apk"
    if "META-INF/MANIFEST.MF" in s:
        return "jar"
    return "zip"


def _zip_meta(z, names):
    meta = {}
    for n in ("docProps/core.xml", "meta.xml"):
        if n in names and z.getinfo(n).file_size < 1 << 20:
            x = z.read(n).decode("utf-8", "replace")
            for tag, key in (("dc:title", "title"), ("dc:creator", "creator"), ("cp:lastModifiedBy", "last_modified_by"),
                             ("meta:initial-creator", "creator")):
                m = re.search(rf"<{tag}>([^<]{{1,300}})</{tag}>", x)
                if m:
                    meta.setdefault(key, m.group(1))
    return meta


def sevenzip(r, kind="7z"):
    """7z (7-Zip 7zFormat.txt): signature header with StartHeaderCRC, NextHeaderOffset/Size/CRC; the
    end is 32 + NextHeaderOffset + NextHeaderSize. Both header CRCs hold: the framing is checked,
    the packed streams are not (structure)."""
    h = r.read(0, 32)
    if len(h) < 32 or h[:6] != b"7z\xbc\xaf\x27\x1c":
        return None
    if zlib.crc32(h[12:32]) != _u32(h, 8):
        return None
    off, size, crc = struct.unpack_from("<QQI", h, 12)
    end = 32 + off + size
    if end > r.limit:
        return _partial(kind, 32, r.limit)
    if zlib.crc32(r.read(32 + off, size)) != crc:
        return _partial(kind, 32, 32 + off)
    return V(end, "structure", kind)


def rar(r, kind="rar"):
    """RAR 4.x (RARLAB technote.txt: blocks of HEAD_CRC, HEAD_TYPE, HEAD_FLAGS, HEAD_SIZE, ADD_SIZE
    when flags & 0x8000; end block 0x7B) and RAR 5.0 (rarlab.com/technote.htm: CRC32, vint header
    size, type, flags, extra/data sizes; end-of-archive header type 5). Header CRCs hold: structure."""
    h = r.read(0, 8)
    if h[:7] == b"Rar!\x1a\x07\x00":
        p = 7
        while p < r.limit:
            b = r.read(p, 11)
            if len(b) < 7:
                return _partial(kind, p, p)
            crc, typ, flags, hs = struct.unpack_from("<HBHH", b)
            if hs < 7 or typ < 0x72 or typ > 0x7B:
                return _partial(kind, p, p)
            add = _u32(b, 7) if flags & 0x8000 and len(b) >= 11 else 0
            hdr = r.read(p, hs)
            if typ != 0x72 and zlib.crc32(hdr[2:]) & 0xFFFF != crc:
                return _partial(kind, p, p)
            p += hs + add
            if typ == 0x7B:
                return V(p, "structure", kind)
        return _partial(kind, p, r.limit)
    if h == b"Rar!\x1a\x07\x01\x00":
        p = 8
        while p < r.limit:
            b = r.read(p, 32)
            if len(b) < 6:
                return _partial(kind, p, p)
            v = _rvint(b, 4)
            if v is None:
                return _partial(kind, p, p)
            hsize, n = v
            hdr = r.read(p + 4, n + hsize)
            if len(hdr) < n + hsize or zlib.crc32(hdr) != _u32(b, 0):
                return _partial(kind, p, p)
            q = n
            t = _rvint(hdr, q)
            if t is None:
                return _partial(kind, p, p)
            typ, k = t
            q += k
            f = _rvint(hdr, q)
            if f is None:
                return _partial(kind, p, p)
            flags, k = f
            q += k
            data = 0
            if flags & 1:
                e = _rvint(hdr, q)
                q += e[1] if e else 0
            if flags & 2:
                d = _rvint(hdr, q)
                data = d[0] if d else 0
            p += 4 + n + hsize + data
            if typ == 5:
                return V(p, "structure", kind)
        return _partial(kind, p, r.limit)
    return None


def _rvint(b, p):
    v, s = 0, 0
    for k in range(10):
        if p + k >= len(b):
            return None
        v |= (b[p + k] & 0x7F) << s
        s += 7
        if not b[p + k] & 0x80:
            return v, k + 1
    return None


def _stream_decode(r, dec, start=0, maxin=1 << 31):
    """Feed r from start into decompressor dec until eof: (bytes consumed, output size) or None."""
    p, out = start, 0
    while p < min(r.limit, start + maxin):
        b = r.read(p, 1 << 20)
        if not b:
            return None
        try:
            o = dec.decompress(b)
        except (OSError, EOFError, ValueError, lzma.LZMAError, zlib.error):
            return None
        out += len(o)
        if dec.eof:
            return p + len(b) - len(dec.unused_data), out
        p += len(b)
    return None


def gzip_(r, kind="gz"):
    """gzip (RFC 1952): member header, raw deflate stream (RFC 1951), CRC-32 and ISIZE of the
    uncompressed data; consecutive members are one file. checked."""
    h = r.read(0, 10)
    if len(h) < 10 or h[:3] != b"\x1f\x8b\x08" or h[3] & 0xE0:
        return None
    p, meta = 0, {}
    members = 0
    while True:
        h = r.read(p, 10)
        if len(h) < 10 or h[:3] != b"\x1f\x8b\x08":
            break
        flg, q = h[3], p + 10
        if flg & 4:
            q += 2 + _u16(r.read(q, 2), 0)
        for bit in (8, 16):
            if flg & bit:
                s = r.read(q, 1024)
                z = s.find(b"\0")
                if z < 0:
                    return _partial(kind, p, q)
                if bit == 8 and not members:
                    meta["name"] = s[:z].decode("latin-1", "replace")
                q += z + 1
        if flg & 2:
            q += 2
        crc, size = [0], [0]

        class D:
            eof = False
            unused_data = b""

            def __init__(self):
                self.d = zlib.decompressobj(-15)

            def decompress(self, b):
                o = self.d.decompress(b)
                crc[0] = zlib.crc32(o, crc[0])
                size[0] += len(o)
                self.eof, self.unused_data = self.d.eof, self.d.unused_data
                return o
        got = _stream_decode(r, D(), q)
        if got is None:
            return _partial(kind, p, r.limit, meta) if not members else V(p, "checked", kind, meta)
        e = got[0]
        t = r.read(e, 8)
        if len(t) < 8 or _u32(t, 0) != crc[0] & 0xFFFFFFFF or _u32(t, 4) != size[0] & 0xFFFFFFFF:
            return _partial(kind, p, e, meta)
        p = e + 8
        members += 1
    return V(p, "checked", kind, meta)


def bzip2(r, kind="bz2"):
    """bzip2: 'BZh1'..'BZh9'; the decompressor checks every block CRC and the stream CRC. checked."""
    h = r.read(0, 10)
    if len(h) < 10 or h[:3] != b"BZh" or not 0x31 <= h[3] <= 0x39 or h[4:10] != b"1AY&SY":
        return None
    got = _stream_decode(r, bz2.BZ2Decompressor())
    return V(got[0], "checked", kind) if got else _partial(kind, 0, r.limit)


def xz(r, kind="xz"):
    """xz (tukaani.org xz-file-format 1.1.0): stream header, blocks, index, footer 'YZ'; liblzma
    verifies the index and each block's check (CRC-32/CRC-64/SHA-256). checked (unless check None)."""
    h = r.read(0, 12)
    if len(h) < 12 or h[:6] != b"\xfd7zXZ\0" or zlib.crc32(h[6:8]) != _u32(h, 8):
        return None
    got = _stream_decode(r, lzma.LZMADecompressor(format=lzma.FORMAT_XZ))
    if not got:
        return _partial(kind, 0, r.limit)
    end = got[0]                                       # stream padding after it is not counted
    return V(end, "checked" if h[7] & 0xF else "structure", kind)


_TAR_NUMERIC = b"01234567 \0"
_OCTAL = re.compile(rb"[0-7]")


def tar_v7(b):
    """A V7 tar header (tar(5), "Old-Style Archive Format"), which has no magic: a name that
    starts with a printing character, the mode, uid, gid, size, mtime and checksum fields holding
    nothing but octal digits, spaces and NULs, an octal digit in the sixth place of the checksum
    field (every layout in use writes at least six digits), and a checksum that matches."""
    if len(b) < 512 or b[0] < 32 or not 48 <= b[153] <= 55 or b[100:156].strip(_TAR_NUMERIC):
        return False
    try:
        want = int(b[148:156].replace(b"\0", b" ").strip() or b"-1", 8)
    except ValueError:
        return False
    return sum(b[:148]) + 256 + sum(b[156:512]) == want


def tar_probe(buf):
    """Offsets of the sectors of buf (a whole number of sectors) that hold a V7 tar header."""
    for m in _OCTAL.finditer(buf[153::512]):
        o = m.start() * 512
        if tar_v7(buf[o:o + 512]):
            yield o


def tar(r, kind="tar"):
    """POSIX ustar (IEEE 1003.1 pax/ustar) and the older V7 format it extends: 512-byte headers
    with an octal checksum, data padded to 512, two zero blocks at the end (often then padded to a
    10240-byte record). A first header without the 'ustar' magic is taken on the V7 field rules
    (tar_v7)."""
    h = r.read(0, 512)
    if len(h) < 512 or h[257:262] != b"ustar" and not tar_v7(h):
        return None

    def ok(b):
        try:
            want = int(b[148:156].replace(b"\0", b" ").strip() or b"-1", 8)
        except ValueError:
            return False
        return sum(b[:148]) + 256 + sum(b[156:512]) == want
    if not ok(h):
        return None
    p, names = 0, 0
    while p < r.limit:
        b = r.read(p, 512)
        if len(b) < 512:
            return _partial(kind, p, p)
        if not any(b):
            z = r.read(p + 512, 512)
            if len(z) == 512 and not any(z):
                end = p + 1024
                rec = -(-end // 10240) * 10240
                if rec <= r.limit and not any(r.read(end, rec - end)):
                    end = rec
                return V(end, "structure", kind, {"members": names})
            return _partial(kind, p, p)
        if not ok(b):
            return _partial(kind, p, p)
        try:
            sz = int(b[124:136].replace(b"\0", b" ").strip() or b"0", 8)
        except ValueError:
            return _partial(kind, p, p)
        names += 1
        p += 512 + -(-sz // 512) * 512
    return _partial(kind, p, r.limit)


# ---------------------------------------------------------------- documents --------------------
_EOF = re.compile(rb"%%EOF[ \t]*(\r\n|\r|\n)?")
_SX = re.compile(rb"startxref\s+(\d{1,12})\s+%%EOF")


_PDF_WS = b"\0\t\n\x0c\r "          # ISO 32000-1 7.2.2, table 1: white-space characters
_PDF_DELIM = b"()<>[]{}/%"            # 7.2.2, table 2: delimiter characters


def linearized_length(head):
    """The file length a linearized PDF states, or 0. ISO 32000-1 Annex F:

    F.3.2 (and F.2): the linearization parameter dictionary is the first object after the header,
    a direct dictionary inside an indirect object (7.3.10: 'N G obj'), and lies wholly within the
    first 1024 bytes; all its values are direct.
    F.3.2 table F.1: /Linearized is a version number, /L is the length of the whole file in bytes.

    The dictionary is read token by token (7.2: white space, comments, names, numbers, arrays). A
    string, a nested dictionary, a dictionary that does not close within the 1024 bytes, or an /L
    that is not 1 to 19 digits gives 0."""
    b = head[:1024]
    n = len(b)
    if not b.startswith(b"%PDF-"):
        return 0

    def skip(i):                                    # white space and comments (7.2.2, 7.2.3)
        while i < n:
            if b[i] in _PDF_WS:
                i += 1
            elif b[i] == 0x25:
                while i < n and b[i] not in b"\r\n":
                    i += 1
            else:
                break
        return i

    def word(i):                                    # end of a run of regular characters
        while i < n and b[i] not in _PDF_WS and b[i] not in _PDF_DELIM:
            i += 1
        return i

    i = skip(0)                                     # the header line is a comment
    for _ in range(2):                              # object number, generation number
        j = word(i)
        if not b[i:j].isdigit():
            return 0
        i = skip(j)
    j = word(i)
    if b[i:j] != b"obj":
        return 0
    i = skip(j)
    if b[i:i + 2] != b"<<":
        return 0
    i += 2
    key, depth, length, linear = b"", 0, 0, False
    while True:
        i = skip(i)
        if i >= n:
            return 0
        c = b[i]
        if b[i:i + 2] == b">>":
            return length if linear and depth == 0 else 0
        if c == 0x2F:                               # a name: a key when outside an array
            j = word(i + 1)
            key = b[i + 1:j] if depth == 0 else b""
            i = j
        elif c == 0x5B:
            depth, key, i = depth + 1, b"", i + 1
        elif c == 0x5D:
            if depth == 0:
                return 0
            depth, i = depth - 1, i + 1
        else:
            j = word(i)
            if j == i:
                return 0
            if key == b"Linearized":
                linear = True
            elif key == b"L" and not length:
                if not b[i:j].isdigit() or j - i > 19:
                    return 0
                length = int(b[i:j])
            key, i = b"", j


def trailer_closes(tail, length):
    """True when `tail`, the bytes that end at offset `length`, end a PDF file. ISO 32000-1 7.5.5:
    the last line holds only '%%EOF' (one end-of-line marker may follow it), and the two lines
    before it hold the keyword 'startxref' and the byte offset of a cross-reference section. That
    offset lies inside the file, so it is below `length`."""
    i = len(tail)
    if tail.endswith(b"\r\n"):
        i -= 2
    elif tail[-1:] in (b"\r", b"\n"):
        i -= 1
    if i < 5 or tail[i - 5:i] != b"%%EOF":
        return False
    i -= 5
    j = i
    while j and tail[j - 1] in _PDF_WS:
        j -= 1
    k = j
    while k and 0x30 <= tail[k - 1] <= 0x39:
        k -= 1
    m = k
    while m and tail[m - 1] in _PDF_WS:
        m -= 1
    if j == i or k == j or j - k > 19 or m == k or m < 9:
        return False
    return tail[m - 9:m] == b"startxref" and int(tail[k:j]) < length


def pdf(r, kind="pdf"):
    """PDF (ISO 32000-1/-2, sections 7.5.4-7.5.6): the end is the last '%%EOF' of the file's chain of
    incremental updates: each 'startxref N %%EOF' must name an offset holding 'xref' or an
    'N G obj' (cross-reference stream) inside the file. With a classic xref table, every in-use
    entry must point at its object: structure."""
    if r.read(0, 5) != b"%PDF-":
        return None
    meta = {}
    L = linearized_length(r.read(0, 1024))
    if 0 < L <= r.limit and not getattr(r, "_lin", False) and trailer_closes(r.read(max(0, L - 64), min(64, L)), L):
        # the file states its length and its trailer ends there; the xref walk over exactly that
        # length decides whether a join is checked
        w = pdf(_Capped(r, L), kind)
        if w is not None and w.level == "structure" and w.length == L:
            return w
        _pdf_title(r.read(0, min(L, 1 << 20)), meta)
        return V(L, "structure", kind, meta)
    pos, end, last_x, cut, shift = 0, None, None, False, None
    while pos < r.limit and not cut:
        b = r.read(pos, 4 << 20)
        if not b:
            break
        q = b.find(b"%PDF-", 1 if pos == 0 else 0)
        while q >= 0:                                # another PDF starts on a sector: this one ended
            if (getattr(r, "start", 0) + pos + q) % 512 == 0:
                b, cut = b[:q], True
                break
            q = b.find(b"%PDF-", q + 1)
        for m in _SX.finditer(b):
            x = int(m.group(1))
            if x >= pos + m.start():
                continue
            t = r.read(x, 32)
            if not (t.startswith(b"xref") or re.match(rb"\d+\s+\d+\s+obj", t)):
                if shift is None and end is None:
                    # the table sits a whole number of sectors later than stated: two fragments
                    a = b.rfind(b"xref", max(0, m.start() - (1 << 16)), m.start())
                    g = pos + a - x if a >= 0 else 0
                    if g > 0 and g % 512 == 0:
                        shift = (g, x)
                continue
            e = pos + m.end()
            tail = r.read(e, 2)
            e += 2 if tail == b"\r\n" else 1 if tail[:1] in (b"\r", b"\n") else 0
            nxt = r.read(e, 64).lstrip(b"\r\n\t \0")
            end, last_x = e, x
            if not re.match(rb"(\d+\s+\d+\s+obj|xref|%)", nxt):
                break                               # what follows is not an incremental update
        else:
            if end is not None and end < pos + len(b) - 64 or cut:
                break
            pos += len(b) - 64 if len(b) > 64 else len(b)
            continue
        break
    if L and end is not None and end > L and (end - L) % 512 == 0:
        # linearized: the trailer lies a whole number of sectors past the stated length: two fragments
        return V(None, "partial", kind, {"_gap": end - L}, 0, L)
    if end is None:
        if shift:
            return V(None, "partial", kind, {"_gap": shift[0]}, 0, shift[1])
        return _partial(kind, 0, r.limit)
    level = "structure"
    # every classic xref section of the file (the startxref one, /Prev and linearization tables):
    # each in-use entry must point at its object
    whole = r.read(0, end) if end <= 64 << 20 else r.read(last_x, 1 << 16)
    checked = 0
    for m in re.finditer(rb"(?:^|[\r\n])xref\s+(\d+)\s+(\d+)\s+", whole):
        first, n = int(m.group(1)), int(m.group(2))
        q = m.end()
        for i in range(min(n, 5000)):
            ent = whole[q + 20 * i:q + 20 * i + 18]
            if len(ent) < 18 or not ent[:10].isdigit():
                break
            if ent[17:18] == b"n":
                o = int(ent[:10])
                if not re.match(rb"%d\s+\d+\s+obj" % (first + i), r.read(o, 24)):
                    return _partial(kind, 0, o, meta)
                checked += 1
                if checked > 20000:
                    break
    del whole
    _pdf_title(r.read(0, min(end, 1 << 20)), meta)
    meta["_joincheck"] = True        # startxref names an xref at its offset; xref entries name their objects
    return V(end, level, kind, meta)


_STREAM = re.compile(rb"stream\r?\n")


def _binaryish(seg):
    """Any 256-byte window with over a quarter of its bytes >= 0x80: not PDF syntax or text (random
    or compressed data)."""
    for i in range(0, max(len(seg) - 64, 1), 128):
        w = seg[i:i + 256]
        if len(w) >= 64 and sum(c >= 0x80 for c in w) * 4 > len(w):
            return True
    return False


def pdf_join_ok(r, length, split):
    """A fragment join of a PDF whose xref already checked: the bytes outside stream bodies, and
    unfiltered text streams (XMP metadata), read as PDF syntax or text, and every FlateDecode
    stream inflates to its end (the zlib Adler-32 covers its content). Files over 64 MiB are not
    checked further."""
    if length > 64 << 20:
        return True
    d = r.read(0, length)
    pos = 32
    while True:
        m = _STREAM.search(d, pos)
        stop = m.start() if m else len(d)
        if _binaryish(d[pos:stop]):
            return False
        if not m:
            return True
        e = d.find(b"endstream", m.end())
        if e < 0:
            return False
        head = d[max(0, m.start() - 1024):m.start()]
        head = head[head.rfind(b"obj"):]
        body = d[m.end():e]
        if b"/FlateDecode" in head:
            z = zlib.decompressobj()
            try:
                z.decompress(body, 1 << 26)
            except zlib.error:
                return False
            if not z.eof and not z.unconsumed_tail:
                return False
        elif b"/Filter" not in head and not _binaryish(body[:256]) and _binaryish(body):
            return False
        pos = e + 9


class _Capped(Reader):
    def __init__(self, r, limit):
        self._r, self.start, self.limit, self._lin = r, getattr(r, "start", 0), limit, True

    def read(self, off, n):
        return self._r.read(off, min(n, self.limit - off)) if off < self.limit else b""


def _pdf_title(head, meta):
    m = re.search(rb"/Title\s*\(((?:[^()\\]|\\.){1,300})\)", head)
    if m:
        s = m.group(1)
        meta["title"] = (s[2:].decode("utf-16-be", "replace") if s.startswith(b"\xfe\xff")
                         else s.decode("latin-1", "replace"))


FREESECT, ENDOFCHAIN, FATSECT, DIFSECT = 0xFFFFFFFF, 0xFFFFFFFE, 0xFFFFFFFD, 0xFFFFFFFC


def ole(r, kind="ole"):
    """Compound File Binary ([MS-CFB] 2.2-2.6): header (sector shift, FAT sector count, DIFAT), the FAT
    sectors (each must be marked FATSECT in the FAT itself), the directory chain with 'Root Entry'.
    The end is just past the highest sector the FAT marks used. Stream names tell DOC (WordDocument),
    XLS (Workbook/Book), PPT (PowerPoint Document), MSG (__substg1.0_), MSI, Thumbs.db: structure."""
    h = r.read(0, 512)
    if len(h) < 512 or h[:8] != b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1":
        return None
    shift = _u16(h, 30)
    if shift not in (9, 12) or _u16(h, 28) != 0xFFFE:
        return None
    ss = 1 << shift
    nfat, dir1, ndif, dif1 = _u32(h, 44), _u32(h, 48), _u32(h, 72), _u32(h, 68)
    if nfat == 0 or nfat > 1 << 20:
        return None
    difat = list(struct.unpack_from("<109I", h, 76))
    sid, guard = dif1, 0
    while len(difat) < nfat and sid < 0xFFFFFFFA and guard < 1 << 16:
        b = r.read((sid + 1) * ss, ss)
        if len(b) < ss:
            return _partial(kind, 512, (sid + 1) * ss)
        difat += list(struct.unpack(f"<{ss // 4 - 1}I", b[:-4]))
        sid = _u32(b, ss - 4)
        guard += 1
    fat_sids = [s for s in difat[:nfat] if s < 0xFFFFFFFA]
    if len(fat_sids) < nfat:
        return _partial(kind, 512, 512)
    fat = []
    for s in fat_sids:
        b = r.read((s + 1) * ss, ss)
        if len(b) < ss:
            return _partial(kind, 512, (s + 1) * ss)
        fat += struct.unpack(f"<{ss // 4}I", b)
    if any(s >= len(fat) or fat[s] != FATSECT for s in fat_sids):
        return _partial(kind, 512, 512)
    last = max((i for i, v in enumerate(fat) if v != FREESECT), default=-1)
    end = (last + 2) * ss
    names, s, guard = [], dir1, 0
    while s < len(fat) and guard < 4096:
        b = r.read((s + 1) * ss, ss)
        for k in range(0, len(b), 128):
            nl = _u16(b, k + 64) if k + 66 <= len(b) else 0
            if 2 <= nl <= 64:
                names.append(b[k:k + nl - 2].decode("utf-16-le", "replace"))
        s = fat[s]
        guard += 1
    if not names or names[0] != "Root Entry":
        return _partial(kind, 512, 512)
    ns = set(names)
    kind = ("doc" if "WordDocument" in ns else "xls" if ns & {"Workbook", "Book"} else
            "ppt" if "PowerPoint Document" in ns else
            "msg" if any(n.startswith("__substg1.0_") for n in ns) else "ole")
    if end > r.limit:
        return _partial(kind, 512, r.limit)
    return V(end, "structure", kind, {"streams": len(names)})


def pst(r, kind="pst"):
    """PST/OST ([MS-PST] 2.2.2.6): header CRC (dwCRCPartial over 471 bytes from offset 8) and the root
    structure's ibFileEof (Unicode: 8 bytes at 184; ANSI: 4 bytes at 172) give the length. structure."""
    h = r.read(0, 564)
    if len(h) < 512 or h[:4] != b"!BDN" or h[8:10] not in (b"SM", b"SO"):
        return None
    ver = _u16(h, 10)
    if ver >= 23:
        end = struct.unpack_from("<Q", h, 184)[0]
    elif ver in (14, 15):
        end = _u32(h, 168 + 4)
    else:
        return None
    if end < 512:
        return None
    if end > r.limit:
        return _partial("ost" if h[8:10] == b"SO" else kind, 512, r.limit)
    return V(end, "structure", "ost" if h[8:10] == b"SO" else kind)


def sqlite(r, kind="sqlite"):
    """SQLite 3 database file format (sqlite.org/fileformat2.html 1.3): page size (offset 16, 1 means
    65536), in-header database size in pages (offset 28) valid when the change counter (24) equals
    version-valid-for (92); page 1's b-tree header type at offset 100. structure."""
    h = r.read(0, 108)
    if len(h) < 108 or h[:16] != b"SQLite format 3\0":
        return None
    ps = _u16(h, 16, ">")
    ps = 65536 if ps == 1 else ps
    if ps < 512 or ps & (ps - 1) or h[21:24] != b"\x40\x20\x20" or h[100] not in (0x0D, 0x05):
        return None
    n = _u32(h, 28, ">")
    if not n or _u32(h, 24, ">") != _u32(h, 92, ">"):
        return _partial(kind, 108, 108)
    end = n * ps
    if end > r.limit:
        return _partial(kind, 108, r.limit)
    return V(end, "structure", kind)


# ---------------------------------------------------------------- executables -----------------
def pe_checksum(data: bytes, ck_off: int) -> int:
    """The PE image checksum (PE/COFF specification: CheckSum, computed as by imagehlp
    CheckSumMappedFile: 16-bit one's-complement-style folding sum skipping the field, plus length)."""
    s = 0
    n = len(data)
    b = data + (b"\0" if n & 1 else b"")
    for i, (w,) in enumerate(struct.iter_unpack("<H", b)):
        if i * 2 in (ck_off, ck_off + 2):
            continue
        s += w
        s = (s & 0xFFFF) + (s >> 16)
    s = (s & 0xFFFF) + (s >> 16)
    return (s + n) & 0xFFFFFFFF


def pe(r, kind="exe"):
    """PE/COFF (Microsoft PE Format specification): MZ, e_lfanew, 'PE\\0\\0', COFF header, optional
    header (PE32/PE32+); the end is the furthest of SizeOfHeaders, every section's raw data, and the
    certificate table (data directory 4, a file offset). A non-zero CheckSum that matches: checked."""
    h = r.read(0, 64)
    if len(h) < 64 or h[:2] != b"MZ":
        return None
    lf = _u32(h, 60)
    if not 64 <= lf < 1 << 16:
        return None
    c = r.read(lf, 24 + 240)
    if len(c) < 24 or c[:4] != b"PE\0\0":
        return None
    nsec, opt_size, chars = _u16(c, 6), _u16(c, 20), _u16(c, 22)
    if not 0 < nsec <= 96 or opt_size < 96:
        return None
    o = c[24:24 + opt_size]
    if len(o) < opt_size or len(o) < 112:
        return None
    magic = _u16(o, 0)
    if magic not in (0x10B, 0x20B):
        return None
    dd = 96 if magic == 0x10B else 112
    end = _u32(o, 60)                                  # SizeOfHeaders
    ndd = _u32(o, dd - 4)
    cert = struct.unpack_from("<II", o, dd + 32) if ndd > 4 and len(o) >= dd + 40 else (0, 0)
    st = r.read(lf + 24 + opt_size, 40 * nsec)
    if len(st) < 40 * nsec:
        return _partial(kind, lf, lf)
    for i in range(nsec):
        rs, rp = struct.unpack_from("<II", st, 40 * i + 16)
        if rs:
            end = max(end, rp + rs)
    if cert[0] and cert[1]:
        end = max(end, cert[0] + cert[1])
    kind = "dll" if chars & 0x2000 else "exe"
    if end > r.limit or end > 1 << 32:
        return _partial(kind, lf, r.limit)
    ck = _u32(o, 64)
    if ck and end <= 64 << 20:
        if pe_checksum(r.read(0, end), lf + 24 + 64) == ck:
            return V(end, "checked", kind)
        return _partial(kind, lf, end)
    return V(end, "structure", kind)


def elf(r, kind="elf"):
    """ELF (System V ABI, gABI 4.1): the end is the furthest of the section header table, every
    section's file extent (not SHT_NOBITS) and every program header's file extent. structure."""
    h = r.read(0, 64)
    if len(h) < 52 or h[:4] != b"\x7fELF" or h[4] not in (1, 2) or h[5] not in (1, 2) or h[6] != 1:
        return None
    e = "<" if h[5] == 1 else ">"
    if h[4] == 1:
        phoff, shoff = _u32(h, 28, e), _u32(h, 32, e)
        phes, phn, shes, shn = struct.unpack_from(e + "HHHH", h, 42)
    else:
        if len(h) < 64:
            return None
        phoff, shoff = struct.unpack_from(e + "QQ", h, 32)
        phes, phn, shes, shn = struct.unpack_from(e + "HHHH", h, 54)
    if phn and phes not in (32, 56) or shn and shes not in (40, 64) or phn > 4096 or shn > 65000:
        return None
    end = max(64 if h[4] == 2 else 52, phoff + phn * phes, shoff + shn * shes)
    ph = r.read(phoff, phn * phes)
    for i in range(phn if len(ph) == phn * phes else 0):
        if h[4] == 1:
            off, fs = _u32(ph, i * phes + 4, e), _u32(ph, i * phes + 16, e)
        else:
            off, fs = struct.unpack_from(e + "QQ", ph, i * phes + 8)[0], struct.unpack_from(e + "Q", ph, i * phes + 32)[0]
        end = max(end, off + fs)
    sh = r.read(shoff, shn * shes)
    for i in range(shn if len(sh) == shn * shes else 0):
        typ = _u32(sh, i * shes + 4, e)
        if typ == 8:
            continue
        if h[4] == 1:
            off, sz = _u32(sh, i * shes + 16, e), _u32(sh, i * shes + 20, e)
        else:
            off, sz = struct.unpack_from(e + "QQ", sh, i * shes + 24)
        end = max(end, off + sz)
    if end > r.limit or end > 1 << 34:
        return _partial(kind, 64, r.limit)
    return V(end, "structure", kind)


def macho(r, kind="macho"):
    """Mach-O (Apple <mach-o/loader.h>): header, load commands; the end is the furthest of the
    segments' file extents (LC_SEGMENT/LC_SEGMENT_64), the symbol and string tables (LC_SYMTAB) and
    linkedit data (code signature etc.). Universal binaries (0xCAFEBABE, <mach-o/fat.h>): the
    furthest architecture slice. structure."""
    h = r.read(0, 32)
    if len(h) < 28:
        return None
    m = h[:4]
    if m == b"\xca\xfe\xba\xbe":
        n = _u32(h, 4, ">")
        if not 0 < n <= 16:
            return None                                # Java class files share the magic
        a = r.read(8, 20 * n)
        end = 8 + 20 * n
        for i in range(n):
            off, sz = struct.unpack_from(">II", a, 20 * i + 8)
            end = max(end, off + sz)
        return V(end, "structure", "macho") if end <= r.limit else _partial(kind, 8, r.limit)
    if m in (b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe"):
        e = "<"
    elif m in (b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf"):
        e = ">"
    else:
        return None
    is64 = m in (b"\xcf\xfa\xed\xfe", b"\xfe\xed\xfa\xcf")
    ncmds, sizeofcmds = _u32(h, 16, e), _u32(h, 20, e)
    hs = 32 if is64 else 28
    if not 0 < ncmds < 4096 or sizeofcmds > 1 << 20:
        return None
    lc = r.read(hs, sizeofcmds)
    end, p = hs + sizeofcmds, 0
    for _ in range(ncmds):
        if p + 8 > len(lc):
            return _partial(kind, hs, hs + p)
        cmd, cs = struct.unpack_from(e + "II", lc, p)
        if cs < 8:
            return _partial(kind, hs, hs + p)
        if cmd == 0x19 and p + 56 <= len(lc):
            fo, fs = struct.unpack_from(e + "QQ", lc, p + 40)
            end = max(end, fo + fs)
        elif cmd == 0x1 and p + 40 <= len(lc):
            fo, fs = struct.unpack_from(e + "II", lc, p + 32)
            end = max(end, fo + fs)
        elif cmd == 0x2 and p + 24 <= len(lc):
            so, ns, sto, sts = struct.unpack_from(e + "IIII", lc, p + 8)
            end = max(end, so + ns * (16 if is64 else 12), sto + sts)
        elif cmd in (0x1D, 0x1E, 0x26, 0x29, 0x2B, 0x80000033, 0x80000034) and p + 16 <= len(lc):
            do, ds = struct.unpack_from(e + "II", lc, p + 8)
            end = max(end, do + ds)
        p += cs
    if end > r.limit:
        return _partial(kind, hs, r.limit)
    return V(end, "structure", kind)


# ---------------------------------------------------------------- text, mail, keys -------------
def _text_run(r, start=0, maxlen=64 << 20):
    """Length of the run of plausible text from start (up to a NUL or a non-text 512-byte block)."""
    from ..core.signatures import is_text
    p = start
    while p < min(r.limit, start + maxlen):
        b = r.read(p, 4096)
        if not b:
            break
        z = b.find(b"\0")
        if z >= 0:
            if z and is_text(b[:z]) or not z:
                return p + z
        for k in range(0, len(b), 512):
            seg = b[k:k + 512]
            if not is_text(seg) and (len(seg) >= 64 or not is_text(seg + b" " * 64)):
                return p + k
        p += len(b)
    return p


def text(r, kind="txt"):
    """Plain text: a run of printable UTF-8/ASCII. The length is where the run ends: unchecked
    (structure is never claimed for text)."""
    n = _text_run(r)
    if n < 16:
        return None
    return V(n, "unchecked", kind)


def html(r, kind="html"):
    """HTML (WHATWG): a text run cut after its last '</html>'. structure when the closing tag exists."""
    head = r.read(0, 256).lstrip().lower()
    if not (head.startswith(b"<!doctype html") or head.startswith(b"<html")):
        return None
    n = _text_run(r)
    b = r.read(0, n)
    i = b.lower().rfind(b"</html>")
    if i < 0:
        return V(n, "unchecked", kind)
    e = i + 7
    while e < n and b[e:e + 1] in (b"\r", b"\n"):
        e += 1
    return V(e, "structure", kind, _title(b))


def _title(b):
    m = re.search(rb"(?is)<title>([^<]{1,300})</title>", b[:1 << 16])
    return {"title": m.group(1).decode("utf-8", "replace").strip()} if m else {}


def xml(r, kind="xml"):
    """XML 1.0 (W3C): '<?xml', then a text run; the document must be well-formed up to the end of its
    root element (expat). structure; SVG by root element name."""
    import xml.parsers.expat as ex
    if r.read(0, 5) != b"<?xml":
        return None
    n = _text_run(r)
    b = r.read(0, n)
    i = b.rfind(b">")
    while i > 0:
        p = ex.ParserCreate()
        root = []
        p.StartElementHandler = lambda name, attrs: root.append(name) if not root else None
        try:
            try:
                p.Parse(b[:i + 1], True)
            except (LookupError, ValueError) as e:          # an unknown encoding name, etc.
                raise ex.ExpatError(str(e))
            e = i + 1
            while e < n and b[e:e + 1] in (b"\r", b"\n"):
                e += 1
            return V(e, "structure", "svg" if root and root[0].endswith("svg") else kind, _title(b))
        except ex.ExpatError:
            i = b.rfind(b">", 0, i)
            if n - i > 1 << 16:
                break
    return V(n, "unchecked", kind)


def json_(r, kind="json"):
    """JSON (RFC 8259): an object or array that parses completely. structure."""
    h = r.read(0, 2)
    if h[:1] not in (b"{", b"[") or h[1:2] not in (b'"', b"\n", b"\r", b" ", b"\t", b"{", b"["):
        return None
    n = _text_run(r)
    b = r.read(0, n)
    try:
        dec = json.JSONDecoder()
        _obj, e = dec.raw_decode(b.decode("utf-8"))
        e = len(b.decode("utf-8")[:e].encode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return None
    while e < n and b[e:e + 1] in (b"\r", b"\n"):
        e += 1
    return V(e, "structure", kind) if e >= 16 else None


_HDR = re.compile(rb"^[A-Za-z][A-Za-z0-9-]{1,40}: ")


def eml(r, kind="eml"):
    """Internet message (RFC 5322 header fields, RFC 2045 MIME): at least three header fields among
    the usual ones before the first empty line; the length is the text run. unchecked."""
    b = r.read(0, 8192)
    lines = b.split(b"\n")
    if not _HDR.match(lines[0]):
        return None
    known = {b"from", b"to", b"subject", b"date", b"message-id", b"received", b"return-path", b"mime-version",
             b"delivered-to", b"content-type"}
    hits, meta = 0, {}
    for ln in lines[:200]:
        if ln in (b"", b"\r"):
            break
        k = ln.split(b":", 1)[0].lower()
        if k in known:
            hits += 1
            if k == b"subject" and b":" in ln:
                meta["subject"] = ln.split(b":", 1)[1].strip().decode("utf-8", "replace")[:200]
    if hits < 3:
        return None
    return V(_text_run(r), "unchecked", kind, meta)


def mbox(r, kind="mbox"):
    """mbox (RFC 4155): a 'From ' separator line, then a message; the length is the text run. unchecked."""
    b = r.read(0, 1024)
    if not b.startswith(b"From ") or b"\n" not in b:
        return None
    rest = Reader(r._read, r.start + b.index(b"\n") + 1, r.limit - b.index(b"\n") - 1) if not isinstance(r, BytesReader) \
        else BytesReader(r.data[b.index(b"\n") + 1:])
    if eml(rest) is None:
        return None
    return V(_text_run(r), "unchecked", kind)


_PEM = re.compile(rb"-----BEGIN ([A-Z0-9 ]{1,40})-----\r?\n([A-Za-z0-9+/=\r\n:,\- ]{16,1048576}?)-----END \1-----\r?\n?")


def pem(r, kind="pem"):
    """PEM (RFC 7468): BEGIN/END lines with the same label around base64 that decodes; consecutive
    blocks (a certificate chain, a key) are one file. structure."""
    import base64
    b = r.read(0, 1 << 20)
    p, labels = 0, []
    while True:
        m = _PEM.match(b, p)
        if not m:
            break
        body = b"".join(x for x in m.group(2).split(b"\n") if b":" not in x)
        try:
            base64.b64decode(body.replace(b"\r", b""), validate=False)
        except ValueError:
            break
        labels.append(m.group(1).decode())
        p = m.end()
    if not labels:
        return None
    kind = "key" if any("KEY" in x for x in labels) else "crt" if "CERTIFICATE" in labels else "pem"
    return V(p, "structure", kind, {"blocks": ", ".join(labels)})


def _der_len(b, p):
    if p >= len(b):
        return None
    x = b[p]
    if x < 0x80:
        return x, 1
    n = x & 0x7F
    if not 1 <= n <= 4 or p + 1 + n > len(b):
        return None
    return int.from_bytes(b[p + 1:p + 1 + n], "big"), 1 + n


def der(r, kind="der"):
    """X.509 certificate in DER (RFC 5280 4.1, X.690 DER): SEQUENCE { tbsCertificate SEQUENCE,
    signatureAlgorithm SEQUENCE, signature BIT STRING } whose three parts tile it exactly. structure."""
    b = r.read(0, 16)
    if len(b) < 8 or b[0] != 0x30:
        return None
    L = _der_len(b, 1)
    if L is None or L[0] < 128 or L[0] > 1 << 20:
        return None
    total = 1 + L[1] + L[0]
    d = r.read(0, total)
    if len(d) < total:
        return None
    p = 1 + L[1]
    for tag in (0x30, 0x30, 0x03):
        if p >= total or d[p] != tag:
            return None
        l2 = _der_len(d, p + 1)
        if l2 is None:
            return None
        p += 1 + l2[1] + l2[0]
    if p != total:
        return None
    return V(total, "structure", "cer")


# ---------------------------------------------------------------- VM containers ----------------
def vm(r, kind="vm"):
    """Virtual-disk containers (VHD 'conectix', VHDX 'vhdxfile', VMDK 'KDMV', qcow2 'QFI\\xfb', VDI):
    not carved here; listed so `amanecer recover`, which reassembles them through their own block
    tables, can be pointed at them (handoff)."""
    h = r.read(0, 80)
    if h[:8] == b"conectix":
        return V(None, "handoff", "vhd")
    if h[:8] == b"vhdxfile":
        return V(None, "handoff", "vhdx")
    if h[:4] == b"KDMV":
        return V(None, "handoff", "vmdk")
    if h[:4] == b"QFI\xfb" and _u32(h, 4, ">") in (2, 3):
        return V(None, "handoff", "qcow2")
    if len(h) >= 72 and _u32(h, 64) == 0xBEDA107F:
        return V(None, "handoff", "vdi")
    return None


# ---------------------------------------------------------------- dispatch ----------------------
from .media_walks import flv, qt  # noqa: E402  (media_walks imports V from this module)
from .container_walks import asf, au, mpeg_ps, pcx, wim  # noqa: E402

BY_EXT = {"flv": flv, "jpg": jpeg, "jpeg": jpeg, "png": png, "gif": gif, "bmp": bmp, "tif": tiff, "tiff": tiff, "cr2": tiff,
          "nef": tiff, "arw": tiff, "dng": tiff, "wav": riff, "avi": riff, "webp": riff, "mp4": bmff, "mov": bmff,
          "m4a": bmff, "3gp": bmff, "heic": bmff, "avif": bmff, "mkv": ebml, "webm": ebml, "mp3": mp3, "flac": flac,
          "zip": zip_, "docx": zip_, "xlsx": zip_, "pptx": zip_, "odt": zip_, "ods": zip_, "odp": zip_,
          "jar": zip_, "epub": zip_, "apk": zip_, "7z": sevenzip, "rar": rar, "gz": gzip_, "tgz": gzip_,
          "bz2": bzip2, "xz": xz, "tar": tar, "pdf": pdf, "doc": ole, "xls": ole, "ppt": ole, "msg": ole,
          "pst": pst, "ost": pst, "sqlite": sqlite, "db": sqlite, "exe": pe, "dll": pe, "elf": elf,
          "so": elf, "txt": text, "log": text, "csv": text, "html": html, "htm": html, "xml": xml,
          "json": json_, "eml": eml, "mbox": mbox, "pem": pem, "crt": pem, "key": pem, "cer": der, "der": der,
          "au": au, "snd": au, "asf": asf, "wma": asf, "wmv": asf, "mpg": mpeg_ps, "mpeg": mpeg_ps, "vob": mpeg_ps,
          "wim": wim, "pcx": pcx}


def length_of(ext: str, f, size: int):
    """True length of a file object's content by its type's validator, or None (used where a file
    system lost the size: XFS freed inodes)."""
    fn = BY_EXT.get(ext)
    if fn is None:
        return None

    def rd(off, n):
        f.seek(off)
        return f.read(n)
    v = fn(Reader(rd, 0, size))
    return v.length if v is not None and v.level in ("checked", "structure") and v.length else None
