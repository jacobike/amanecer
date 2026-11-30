"""Structure walks for two media containers: FLV and QuickTime movies that do not start with 'ftyp'.

Both are written from the published format specifications:
  FLV        Adobe Flash Video File Format Specification, version 10.1, Annex E
  QuickTime  Apple QuickTime File Format Specification, "Atoms" and "Movie atoms"; the atom header
             is the box header of ISO/IEC 14496-12 clause 4.2

Neither format has a checksum over its content, so no verdict here is above "structure".
Every size and count read from the data is bounded before it is used.
"""
from __future__ import annotations

import struct

from .validators import V, _partial

# ---------------------------------------------------------------- FLV ---------------------------
FLV_HEADER = 9                  # E.2: the header of a version 1 file is 9 bytes
FLV_TAG = 11                    # E.4.1: TagType 1, DataSize 3, Timestamp 3 + 1, StreamID 3
FLV_TYPES = (8, 9, 18)          # E.4.1: audio, video, script data
FLV_MAX_TAGS = 1 << 24          # bound on the walk: 16 million tags is 77 hours at 60 tags a second


def _flv_tag_start(first):
    """E.4.1: the first tag byte is Reserved (2 bits, zero), Filter (1 bit), TagType (5 bits)."""
    return not first & 0xC0 and first & 0x1F in FLV_TYPES


def flv(r, kind="flv"):
    """FLV, Annex E of the Adobe specification.

    E.2  header: 'FLV', Version 1, TypeFlags whose reserved bits (0xFA) are zero, DataOffset 9.
    E.3  body: PreviousTagSize0 (zero), then tags, each followed by a 32-bit PreviousTagSize equal
         to 11 + DataSize of the tag before it.
    E.4.1 tag: TagType 8, 9 or 18 with two zero reserved bits; DataSize of 24 bits; StreamID zero.

    The file ends after a PreviousTagSize when the next byte does not start a tag: the format has
    no end marker. A tag whose trailing PreviousTagSize differs is where the walk breaks; the
    comparison of that 32-bit value is also what tests a fragment join, so `_joincheck` is set
    when the chain has at least one link past the first tag. `good` is the start of the tag that
    broke, `fail` the offset of the value that differs."""
    h = r.read(0, FLV_HEADER + 4)
    if len(h) < FLV_HEADER + 4 or h[:4] != b"FLV\x01" or h[4] & 0xFA:
        return None
    if struct.unpack_from(">II", h, 5) != (FLV_HEADER, 0):
        return None
    p, tags = FLV_HEADER + 4, 0
    t = r.read(p, FLV_TAG)
    while True:
        meta = {"tags": tags}
        if not t or not _flv_tag_start(t[0]):
            if not tags:
                return _partial(kind, p, p, meta)
            if tags > 1:
                meta["_joincheck"] = True
            return V(p, "structure", kind, meta)
        if len(t) < FLV_TAG:
            return _partial(kind, p, r.limit, meta)
        if t[8:11] != b"\0\0\0" or tags >= FLV_MAX_TAGS:
            return _partial(kind, p, p, meta)
        size = int.from_bytes(t[1:4], "big")
        end = p + FLV_TAG + size
        b = r.read(end, 4 + FLV_TAG)
        if len(b) < 4:
            return _partial(kind, p, r.limit, meta)
        if struct.unpack_from(">I", b)[0] != FLV_TAG + size:
            return _partial(kind, p, end, meta)
        tags += 1
        p, t = end + 4, b[4:]


# ---------------------------------------------------------------- QuickTime ---------------------
# QTFF "Atoms": the atoms found at the top level of a movie file. 'ftyp' is left out: a file that
# has one starts with it and belongs to the bmff walk. 'PICT' is the preview data a 'pnot' atom
# names ("Preview atom").
QT_FIRST = (b"mdat", b"moov", b"wide", b"pnot", b"free", b"skip")
QT_TOP = QT_FIRST + (b"PICT",)
QT_MAX_ATOMS = 1024             # bound on the top-level walk
QT_MAX_CHILDREN = 1024          # bound on the walk of the movie atom's children


def _qt_movie(r, p, end):
    """QTFF "Movie atoms": the children of 'moov' fill it exactly, and one of them is the movie
    header 'mvhd' (108 bytes; 120 in version 1 of ISO/IEC 14496-12 8.2.2), a compressed movie
    'cmov' or a reference movie 'rmra'."""
    n, head = 0, False
    while p < end:
        if n >= QT_MAX_CHILDREN:
            return False
        h = r.read(p, 8)
        if len(h) < 8:
            return False
        sz, typ = struct.unpack_from(">I4s", h)
        if sz < 8 or sz > end - p:
            return False
        if typ == b"mvhd":
            if sz not in (108, 120):
                return False
            head = True
        elif typ in (b"cmov", b"rmra"):
            head = True
        p += sz
        n += 1
    return head


def qt(r, kind="mov"):
    """A QuickTime movie file without 'ftyp' (QTFF "Atoms"; ISO/IEC 14496-12 4.2 for the header).

    Atom header: 32-bit size, four-character type; size 1 means a 64-bit size follows the type,
    size 0 means the atom runs to the end of the file. A size smaller than its header is not an
    atom. 'wide' is the 8-byte placeholder for a 64-bit size and 'pnot' is 20 bytes ("Preview
    atom"). A file holds one 'moov'; its children are walked (_qt_movie).

    The walk stops at the first thing that is not such an atom. That offset is the end of the file
    when both 'moov' and 'mdat' were seen: without the movie atom the bytes are not playable and
    without media data there is nothing to play, and requiring both keeps a stray four-character
    code from being reported as a movie. Otherwise the verdict is partial: `fail` is where the walk
    stopped (where a missing 'moov' would start) and `good` is the end of the last whole atom once
    a 'moov' has been walked, 0 before that, because nothing but the size field vouches for an
    'mdat' on its own."""
    p, good, atoms = 0, 0, 0
    moov = mdat = False
    while atoms < QT_MAX_ATOMS:
        h = r.read(p, 16)
        if len(h) < 8:
            break
        sz, typ = struct.unpack_from(">I4s", h)
        if typ not in (QT_TOP if p else QT_FIRST) or typ == b"moov" and moov:
            break
        hdr = 8
        if sz == 1:
            if len(h) < 16:
                break
            sz, hdr = struct.unpack_from(">Q", h, 8)[0], 16
        elif sz == 0:
            return _partial(kind, good, r.limit)     # runs to the end of a file whose end is unknown
        if sz < hdr or typ == b"wide" and sz != 8 or typ == b"pnot" and sz != 20:
            break
        end = p + sz
        if end > r.limit:
            return _partial(kind, good, r.limit)
        if typ == b"moov":
            if not _qt_movie(r, p + hdr, end):
                break
            moov = True
        elif typ == b"mdat":
            mdat = True
        p = end
        atoms += 1
        if moov:
            good = p
    if not atoms:
        return None
    if moov and mdat:
        return V(p, "structure", kind)
    return _partial(kind, good, p)
