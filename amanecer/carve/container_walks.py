"""Structure walks for Sun/NeXT audio, ASF, MPEG program streams, WIM archives and PCX images.

Each is written from the published format description:
  AU    the audio file header of Sun's audio(4)/au(4) manual page (NeXT/Sun ".snd")
  ASF   Microsoft Advanced Systems Format Specification, revision 01.20.03, sections 2, 3, 5 and 6
  MPEG  ISO/IEC 13818-1 clause 2.5 (program stream) and ISO/IEC 11172-1 clause 2.4 (system stream)
  WIM   Microsoft Windows Imaging File Format, "WIM header" and "Lookup table"
  PCX   ZSoft PCX File Format Technical Reference Manual, "ZSoft .PCX file header format" and
        "Decoding .PCX files"

None of them carries a checksum over its content that is verified here, so no verdict is above
"structure". Every size and count read from the data is bounded before it is used.
"""
from __future__ import annotations

import struct

from .validators import V, _partial

# ---------------------------------------------------------------- AU ----------------------------
AU_HEADER = 24                  # magic, data offset, data size, encoding, sample rate, channels
AU_MAX_OFFSET = 1 << 20         # bound on the annotation that follows the six header words
AU_UNKNOWN = 0xFFFFFFFF         # data size of a stream whose writer could not seek back
AU_ENCODINGS = (1, 2, 3, 4, 5, 6, 7, 23, 24, 25, 26, 27)    # mu-law, linear PCM, float, G.72x, A-law
AU_RATES = (1000, 768000)
AU_MAX_CHANNELS = 256


def au(r, kind="au"):
    """Sun/NeXT audio: six big-endian 32-bit words ('.snd', data offset, data size, encoding,
    sample rate, channels), an annotation up to the data offset, then data size bytes of samples.

    The file ends at data offset + data size. A data size of 0xFFFFFFFF states no length and is
    partial, like a file whose stated end lies past the readable bytes."""
    h = r.read(0, AU_HEADER)
    if len(h) < AU_HEADER or h[:4] != b".snd":
        return None
    off, size, enc, rate, channels = struct.unpack_from(">5I", h, 4)
    if not AU_HEADER <= off <= AU_MAX_OFFSET or enc not in AU_ENCODINGS:
        return None
    if not AU_RATES[0] <= rate <= AU_RATES[1] or not 1 <= channels <= AU_MAX_CHANNELS or not size:
        return None
    if size == AU_UNKNOWN or off + size > r.limit:
        return _partial(kind, off, r.limit)
    return V(off + size, "structure", kind)


# ---------------------------------------------------------------- ASF ---------------------------
def _guid(text):
    """The 16 stored bytes of a GUID written in registry form: the first three fields are
    little-endian (ASF 1.2)."""
    a, b, c, d, e = text.split("-")
    return bytes.fromhex(a)[::-1] + bytes.fromhex(b)[::-1] + bytes.fromhex(c)[::-1] + bytes.fromhex(d + e)


ASF_HEADER = _guid("75B22630-668E-11CF-A6D9-00AA0062CE6C")          # 3.1 Header Object
ASF_FILE_PROPERTIES = _guid("8CABDCA1-A947-11CF-8EE4-00C00C205365")  # 3.2
ASF_STREAM_PROPERTIES = _guid("B7DC0791-A9B7-11CF-8EE6-00C00C205365")  # 3.3
ASF_AUDIO = _guid("F8699E40-5B4D-11CF-A8FD-00805F5C442B")           # 10.4 stream types
ASF_VIDEO = _guid("BC19EFC0-5B4D-11CF-A8FD-00805F5C442B")
ASF_DATA = _guid("75B22636-668E-11CF-A6D9-00AA0062CE6C")            # 5.1 Data Object
ASF_INDEXES = (_guid("33000890-E5B1-11CF-89F4-00A0C90349CB"),       # 6.1 Simple Index Object
               _guid("D6E229D3-35DA-11D1-9034-00A0C90349BE"),       # 6.2 Index Object
               _guid("FEB103F8-12AD-4C64-840F-2A1D2F7AD48C"),       # 6.3 Media Object Index Object
               _guid("3CB73FD0-0C4A-4803-953D-EDF7B6228F0C"))       # 6.4 Timecode Index Object
ASF_OBJECT = 24                 # object header: GUID 16, size 8 (the size counts the header)
ASF_TOP = 30                    # Header Object: object header, count of header objects 4, reserved 2
ASF_DATA_HEAD = 50              # Data Object: object header, file ID 16, total data packets 8, reserved 2
ASF_FILE_PROPERTIES_SIZE = 104
ASF_MAX_HEADER = 16 << 20       # bound on the Header Object, which is read whole
ASF_MAX_INDEXES = 64            # bound on the index objects after the Data Object
ASF_ECC = 0x82                  # 5.2.1 Error Correction Flags: present, data length 2, type 00, no opaque data


def _asf_packet(b):
    """True when b starts like a data packet (5.2): Error Correction Flags of 0x82 followed by two
    bytes of error correction data, or no error correction data (top bit clear); then the Length
    Type Flags and the Property Flags, whose Stream Number Length Type is 01."""
    i = 3 if b[:1] == bytes((ASF_ECC,)) else 0 if b[:1] and not b[0] & 0x80 else None
    return i is not None and len(b) >= i + 2 and b[i + 1] & 0xC0 == 0x40


def asf(r, kind="asf"):
    """ASF (WMA, WMV): a Header Object, a Data Object, then index objects.

    3.1  Header Object: its two reserved bytes are 1 and 2; the header objects it counts fill it
         exactly. One of them is the File Properties Object (3.2), which gives the broadcast flag
         and the minimum and maximum data packet size, which the format requires to be equal.
    3.3  Stream Properties Objects name each stream's type: a file with a video stream is `wmv`,
         one with audio streams only is `wma`.
    5.1  Data Object: its 50-byte head plus a whole number of packets, and that number is the
         total data packets field when it is set.
    5.2  Each packet starts with its error correction and payload parsing fields (_asf_packet).
    6    Index objects follow the Data Object; the file ends after the last of them.

    A broadcast file states no sizes, and a file whose packets differ in size cannot be walked
    packet by packet; both are partial with `good` 0. Otherwise `good` is the end of the last
    packet that starts correctly, then of the last whole top-level object."""
    h = r.read(0, ASF_TOP)
    if len(h) < ASF_TOP or h[:16] != ASF_HEADER or h[28:30] != b"\x01\x02":
        return None
    hsize, count = struct.unpack_from("<QI", h, 16)
    if not ASF_TOP <= hsize <= ASF_MAX_HEADER:
        return None
    if hsize > r.limit:
        return _partial(kind, 0, r.limit)
    head = r.read(0, hsize)
    if len(head) < hsize:
        return _partial(kind, 0, len(head))
    p, props, audio, video = ASF_TOP, None, False, False
    for _ in range(count):
        if p + ASF_OBJECT > hsize:
            return None
        size = struct.unpack_from("<Q", head, p + 16)[0]
        if size < ASF_OBJECT or size > hsize - p:
            return None
        guid = head[p:p + 16]
        if guid == ASF_FILE_PROPERTIES and size >= ASF_FILE_PROPERTIES_SIZE:
            props = struct.unpack_from("<3I", head, p + 88)
        elif guid == ASF_STREAM_PROPERTIES and size >= ASF_OBJECT + 16:
            audio = audio or head[p + 24:p + 40] == ASF_AUDIO
            video = video or head[p + 24:p + 40] == ASF_VIDEO
        p += size
    if p != hsize or props is None:
        return None
    kind = "wmv" if video else "wma" if audio else kind
    flags, low, high = props
    d = r.read(hsize, ASF_DATA_HEAD)
    if len(d) < ASF_DATA_HEAD or d[:16] != ASF_DATA:
        return _partial(kind, 0, hsize)
    dsize, packets = struct.unpack_from("<Q", d, 16)[0], struct.unpack_from("<Q", d, 40)[0]
    if flags & 1 or dsize < ASF_DATA_HEAD or low != high or not low:
        return _partial(kind, 0, r.limit)
    body = dsize - ASF_DATA_HEAD
    if body % low or packets and body // low != packets:
        return _partial(kind, 0, hsize + ASF_DATA_HEAD)
    end = hsize + dsize
    q = hsize + ASF_DATA_HEAD
    while q < end and q + low <= r.limit:
        if not _asf_packet(r.read(q, 5)):
            return _partial(kind, q, q)
        q += low
    if end > r.limit:
        return _partial(kind, q, r.limit)
    for _ in range(ASF_MAX_INDEXES):
        o = r.read(end, ASF_OBJECT)
        if len(o) < ASF_OBJECT or o[:16] not in ASF_INDEXES:
            break
        size = struct.unpack_from("<Q", o, 16)[0]
        if size < ASF_OBJECT:
            break
        if size > r.limit - end:
            return _partial(kind, end, r.limit)
        end += size
    return V(end, "structure", kind)


# ---------------------------------------------------------------- MPEG program stream -----------
PS_PACK = 0xBA                  # pack_start_code
PS_SYSTEM = 0xBB                # system_header_start_code
PS_END = 0xB9                   # MPEG_program_end_code
PS_FIRST_STREAM = 0xBC          # stream_id of a PES packet: 0xBC..0xFF
PS_MAX_UNITS = 1 << 26          # bound on the walk: packs, system headers and PES packets
PS_BLOCK = 1 << 16


def _ps_pack(h, strict):
    """Length of the pack header at the start of h, or None. 13818-1 2.5.3.3: '01', then marker
    bits inside and after the system clock reference and the mux rate, then a stuffing length in
    the low three bits of byte 13. 11172-1 2.4.3.2: '0010' and a 12-byte header. The marker bits
    are tested for the pack that starts a file (`strict`)."""
    if len(h) >= 14 and h[4] & 0xC4 == 0x44:
        if strict and not (h[6] & 4 and h[8] & 4 and h[9] & 1 and h[12] & 3 == 3):
            return None
        return 14 + (h[13] & 7)
    if len(h) >= 12 and h[4] & 0xF1 == 0x21:
        if strict and not (h[6] & 1 and h[8] & 1 and h[9] & 0x80 and h[11] & 1):
            return None
        return 12
    return None


def mpeg_ps(r, kind="mpg"):
    """MPEG program stream (MPEG-2, ISO/IEC 13818-1 2.5.3) or MPEG-1 system stream (11172-1 2.4.3).

    The stream is a chain of units that each start with 00 00 01 and one identifying byte: pack
    headers (0xBA), system headers (0xBB) and PES packets (0xBC..0xFF); the last two carry a
    16-bit length. The first pack is followed by a system header, which is what tells the start
    of a file from a pack further into one.

    The file ends after the program end code (0xB9), or where the chain stops at something that is
    not such a unit: the end code is optional and the format has no other end marker. A unit that
    runs past the readable bytes, or a PES packet of length zero (an unbounded packet), is
    partial; `good` is the start of that unit."""
    h = r.read(0, 14)
    n = _ps_pack(h, True) if h[:4] == b"\0\0\1\xba" else None
    if n is None:
        return None
    if r.read(n, 4) != b"\0\0\1\xbb":
        return None
    p, packets, units, buf, base = n, 0, 1, b"", 0
    while units < PS_MAX_UNITS:
        if p - base + 14 > len(buf):
            base, buf = p, r.read(p, PS_BLOCK)
        h = buf[p - base:p - base + 14]
        if len(h) < 4 or h[:3] != b"\0\0\1":
            break
        sid = h[3]
        if sid == PS_END:
            p += 4
            break
        if sid == PS_PACK:
            n = _ps_pack(h, False)
            if n is None:
                if len(h) < 14:
                    return _partial(kind, p, r.limit)
                break
        elif sid >= PS_SYSTEM:
            if len(h) < 6:
                return _partial(kind, p, r.limit)
            n = 6 + struct.unpack_from(">H", h, 4)[0]
            if n == 6:
                return _partial(kind, p, p)
            packets += sid >= PS_FIRST_STREAM
        else:
            break
        if n > r.limit - p:
            return _partial(kind, p, r.limit)
        p += n
        units += 1
    if not packets:
        return None
    return V(p, "structure", kind)


# ---------------------------------------------------------------- WIM ---------------------------
WIM_HEADER = 208                # cbSize of the version 1 header
WIM_RESOURCE = 24               # RESHDR_DISK_SHORT: size 7 bytes, flags 1, offset 8, original size 8
WIM_ENTRY = 50                  # lookup table entry: resource 24, part 2, reference count 4, SHA-1 20
WIM_COMPRESSED = 0x04           # RESHDR_FLAG_COMPRESSED
WIM_MAX_ENTRIES = 1 << 24       # bound on the lookup table walk
WIM_MAX_END = 1 << 62


def _wim_resource(b, o):
    """(size in the file, flags, offset, original size) of the resource header at o."""
    packed, off, orig = struct.unpack_from("<3Q", b, o)
    return packed & ((1 << 56) - 1), packed >> 56, off, orig


def wim(r, kind="wim"):
    """Windows Imaging archive (WIM header, lookup table).

    The 208-byte header names four resources by size and offset: the lookup table, the XML data,
    the boot metadata and the integrity table. The lookup table has one 50-byte entry per stored
    resource, each with its own size, offset and part number. Nothing is stored outside these
    ranges, so the file ends at the largest end among the header's resources and the lookup
    entries of this part.

    Checked on the way: the header size, the part number, every range starting after the header,
    the lookup table being a whole number of entries, and the XML data starting with the UTF-16
    byte order mark when it is stored uncompressed. A compressed lookup table is not read; its
    range still counts. The SHA-1 digests of the entries are not verified."""
    h = r.read(0, WIM_HEADER)
    if len(h) < WIM_HEADER or h[:8] != b"MSWIM\0\0\0" or struct.unpack_from("<I", h, 8)[0] != WIM_HEADER:
        return None
    part, parts = struct.unpack_from("<HH", h, 40)
    if not 1 <= part <= parts:
        return None
    table, xml = _wim_resource(h, 48), _wim_resource(h, 72)
    end = WIM_HEADER
    for size, _flags, off, _orig in (table, xml, _wim_resource(h, 96), _wim_resource(h, 124)):
        if size:
            if off < WIM_HEADER or off > WIM_MAX_END:
                return None
            end = max(end, off + size)
    if not xml[0]:
        return None
    if not xml[1] & WIM_COMPRESSED:
        if xml[2] + 2 > r.limit:
            return _partial(kind, WIM_HEADER, r.limit)
        if r.read(xml[2], 2) != b"\xff\xfe":
            return None
    size, flags, off, _orig = table
    if size and not flags & WIM_COMPRESSED:
        if size % WIM_ENTRY or size // WIM_ENTRY > WIM_MAX_ENTRIES:
            return None
        if off + size > r.limit:
            return _partial(kind, WIM_HEADER, r.limit)
        p = off
        while p < off + size:
            want = min(off + size - p, WIM_ENTRY << 12)
            b = r.read(p, want)
            if len(b) < want:
                return _partial(kind, WIM_HEADER, p)
            for o in range(0, len(b), WIM_ENTRY):
                esize, _f, eoff, _o = _wim_resource(b, o)
                if struct.unpack_from("<H", b, o + WIM_RESOURCE)[0] != part or not esize:
                    continue
                if eoff < WIM_HEADER or eoff > WIM_MAX_END:
                    return None
                end = max(end, eoff + esize)
            p += len(b)
    if end > r.limit:
        return _partial(kind, WIM_HEADER, r.limit)
    return V(end, "structure", kind)


# ---------------------------------------------------------------- PCX ---------------------------
PCX_HEADER = 128
PCX_VERSIONS = (0, 2, 3, 4, 5)
PCX_DEPTHS = (1, 2, 4, 8)
PCX_PALETTE = 769               # a 0x0C byte and 256 RGB triples after the image of a 256-colour file
PCX_BLOCK = 1 << 16


def pcx(r, kind="pcx"):
    """ZSoft PCX with run-length encoding.

    Header: manufacturer 10, a known version, encoding 1, 1, 2, 4 or 8 bits per pixel per plane,
    a window whose maximum is not below its minimum, a zero reserved byte, 1 to 4 planes, an even
    count of bytes per line that holds the window's width, and a zero filler.

    The header gives no length. The image is planes * bytes-per-line bytes for each row, and
    "Decoding .PCX files" states that an encoding run never continues past the end of a scan
    line. Decoding every row therefore finds the end of the data, and each row is a test: a run
    that crosses the end of its row, or a run of length zero, is where the walk breaks (`good` is
    the start of that row). A version 5 file with one 8-bit plane ends with a 769-byte palette
    when the byte after the image is 0x0C."""
    h = r.read(0, PCX_HEADER)
    if len(h) < PCX_HEADER or h[0] != 10 or h[1] not in PCX_VERSIONS or h[2] != 1 or h[3] not in PCX_DEPTHS:
        return None
    x0, y0, x1, y1 = struct.unpack_from("<4H", h, 4)
    planes, line = h[65], struct.unpack_from("<H", h, 66)[0]
    if x1 < x0 or y1 < y0 or h[64] or not 1 <= planes <= 4 or line & 1 or any(h[74:]):
        return None
    if line * 8 < (x1 - x0 + 1) * h[3]:
        return None
    row = planes * line
    p, buf, base = PCX_HEADER, b"", PCX_HEADER
    for _ in range(y1 - y0 + 1):
        start, left = p, row
        while left:
            i = p - base
            if i + 2 > len(buf):
                base, buf, i = p, r.read(p, PCX_BLOCK), 0
                if not buf:
                    return _partial(kind, start, r.limit)
            c = buf[i]
            if c >= 0xC0:
                if i + 2 > len(buf):
                    return _partial(kind, start, r.limit)
                c &= 0x3F
                p += 2
            else:
                c = 1
                p += 1
            if not c or c > left:
                return _partial(kind, start, p)
            left -= c
    if h[1] == 5 and h[3] == 8 and planes == 1:
        t = r.read(p, PCX_PALETTE)
        if len(t) == PCX_PALETTE and t[0] == 0x0C:
            p += PCX_PALETTE
    return V(p, "structure", kind)
