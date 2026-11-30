"""ZIP, OOXML (docx/xlsx/pptx) and ODF (odt/ods/odp): keep every member whose data still matches
its CRC-32, and write a new archive with a fresh central directory.

Members are found two ways:
  * local file headers ("PK\\x03\\x04") anywhere in the file, each giving the name, method, sizes
    and CRC (or, with a data descriptor, followed by "PK\\x07\\x08" + CRC + sizes);
  * the central directory, if it survives, which also gives every member's local header offset,
    so a member whose own local header was encrypted can still be read (data start = offset +
    30 + name + extra lengths, checked by the CRC).
A member counts as intact only if it decompresses and its CRC-32 matches. Archive order is kept,
including ODF's stored "mimetype" first, so the output opens as the same document type.
"""
from __future__ import annotations

import io
import struct
import zipfile
import zlib

from ..fs.ntfs import rust_selected

LFH, CDH, EOCD, DD = b"PK\x03\x04", b"PK\x01\x02", b"PK\x05\x06", b"PK\x07\x08"


def _inflate_raw(compressed, limit):
    codec = zlib.decompressobj(-15)
    try:
        if limit is not None:
            return codec.decompress(compressed, limit + 1), 0
        body = codec.decompress(compressed)
        if codec.eof:
            return body, len(compressed) - len(codec.unused_data)
    except zlib.error:
        pass
    return None


def _inflate(method: int, comp: bytes, usize: int):
    if method == 0:
        return comp[:usize]
    if method == 8:
        decoded = _inflate_raw(comp, usize)
        if decoded is not None:
            return decoded[0]
    raise ValueError(f"method {method}")


def _try(data, start, method, csize, usize, crc):
    comp = data[start:start + csize]
    if len(comp) < csize:
        return None
    try:
        out = _inflate(method, comp, usize)
    except (zlib.error, ValueError):
        return None
    if len(out) != usize or zlib.crc32(out) & 0xFFFFFFFF != crc:
        return None
    return out


def _scan_dd(data, start, method):
    """Member with a data descriptor: sizes follow the data. Find it by inflating (deflate) or by
    the next signature (stored)."""
    if method == 8:
        decoded = _inflate_raw(data[start:start + (256 << 20)], None)
        if decoded is None:
            return None
        out, end = decoded
        tail = data[start + end:start + end + 16]
        if tail[:4] == DD:
            crc, cs, us = struct.unpack_from("<III", tail, 4)
        else:
            crc, cs, us = struct.unpack_from("<III", tail, 0)
        if cs == end and us == len(out) and zlib.crc32(out) & 0xFFFFFFFF == crc:
            return out, end
    return None


def _cd_entries(data):
    out = []
    i = data.rfind(EOCD)
    while i >= 0:
        if i + 22 <= len(data):
            n, cdsize, cdoff = struct.unpack_from("<HII", data, i + 10)
            if cdoff + cdsize <= i and data[cdoff:cdoff + 4] == CDH:
                p = cdoff
                while p + 46 <= len(data) and data[p:p + 4] == CDH:
                    (method, _t, _d, crc, cs, us, nl, xl, cl) = struct.unpack_from("<HHHIIIHHH", data, p + 10)
                    lo, = struct.unpack_from("<I", data, p + 42)
                    name = data[p + 46:p + 46 + nl]
                    out.append(dict(name=name, method=method, crc=crc, csize=cs, usize=us, offset=lo,
                                    cd_extra=xl))
                    p += 46 + nl + xl + cl
                return out, i + 22
        i = data.rfind(EOCD, 0, i)
    # central directory damaged or partly encrypted: take whatever entries still parse
    p = data.find(CDH)
    while p >= 0:
        if p + 46 <= len(data):
            (method, _t, _d, crc, cs, us, nl, xl, cl) = struct.unpack_from("<HHHIIIHHH", data, p + 10)
            lo, = struct.unpack_from("<I", data, p + 42)
            if nl < 1024 and method in (0, 8) and lo < len(data):
                out.append(dict(name=data[p + 46:p + 46 + nl], method=method, crc=crc, csize=cs, usize=us,
                                offset=lo, cd_extra=xl))
        p = data.find(CDH, p + 4)
    return out, None


def _plausible(name: bytes) -> bool:
    """A member name is not covered by the CRC: accept it only if it reads as a path (UTF-8, or the
    ZIP default CP437 limited to ASCII), with no control characters."""
    if not name or len(name) > 1024:
        return False
    try:
        t = name.decode("utf-8")
    except UnicodeDecodeError:
        return False
    return t.isprintable() and "\ufffd" not in t


def _collect(data: bytes):
    members = {}             # local offset -> (name, method, bytes, how)
    seen_names = {}
    p, inside_until = data.find(LFH), 0
    while p >= 0:
        if p < inside_until:                  # a signature inside a kept member's data (nested ZIP)
            p = data.find(LFH, p + 4)
            continue
        if p + 30 <= len(data):
            (_v, flags, method, _t, _d, crc, cs, us, nl, xl) = struct.unpack_from("<HHHHHIIIHH", data, p + 4)
            name = data[p + 30:p + 30 + nl]
            start = p + 30 + nl + xl
            out = None
            if method in (0, 8) and nl < 1024:
                if flags & 8 and cs == 0:
                    r = _scan_dd(data, start, method)
                    if r:
                        out, cs = r
                else:
                    out = _try(data, start, method, cs, us, crc)
            if out is not None:
                if name not in seen_names:
                    members[p] = (name, method, out, "local header" if _plausible(name)
                                  else "local header; NAME UNVERIFIED")
                    seen_names[name] = p
                inside_until = start + cs
        p = data.find(LFH, p + 4)
    cd, logical_end = _cd_entries(data)
    for e in cd:
        if e["name"] in seen_names:
            continue
        o = e["offset"]
        if o in members:
            # the member at this offset was already kept from its local header; a central directory
            # name that differs is damaged (the name is not covered by the CRC): keep the local one
            e["name_damaged"] = True
            continue
        for xl in sorted({e["cd_extra"], 0, 28, 36, 20, 24}):
            out = _try(data, o + 30 + len(e["name"]) + xl, e["method"], e["csize"], e["usize"], e["crc"])
            if out is not None:
                how = "central directory (local header unreadable)"
                lname = data[o + 30:o + 30 + len(e["name"])]
                if data[o:o + 4] == LFH and lname != e["name"] and _plausible(lname) and not _plausible(e["name"]):
                    e = dict(e, name=lname)
                    how += "; name from the local header (central directory name damaged)"
                if not _plausible(e["name"]) or e["name"] in seen_names:
                    how += "; NAME UNVERIFIED"
                members[o] = (e["name"], e["method"], out, how)
                seen_names[e["name"]] = o
                break
    return members, seen_names, cd, logical_end


def _find_members(data: bytes):
    if rust_selected():
        try:
            from amanecer_engine import salvage_zip_members
        except ImportError:
            pass
        else:
            result = salvage_zip_members(data, _inflate_raw, _plausible)
            if result is not None:
                return result
    return _collect(data)


def salvage(data: bytes, extra=()):
    """-> (new archive bytes or None, report dict). `extra`: [(description, candidate bytes)], e.g.
    keystream-reuse decryptions; members that verify only there are added and listed."""
    members, seen_names, cd, logical_end = _find_members(data)
    from_extra = []
    for desc, buf in extra:
        m2, _s2, cd2, _l2 = _find_members(buf)
        if not cd:
            cd = cd2
        for off, (name, method, content, how) in m2.items():
            if name not in seen_names:
                members[off] = (name, method, content, f"{how}; decrypted by {desc}")
                seen_names[name] = off
                from_extra.append(name.decode("utf-8", "replace"))
    names_all = {e["name"] for e in cd} | set(seen_names)
    lost = sorted(n.decode("utf-8", "replace") for n in names_all - set(seen_names))
    if not members:
        return None, dict(format="zip", members_total=len(names_all) or None, members_intact=0,
                          lost=lost, logical_end=logical_end)
    unverified = {off for off, m in members.items() if "NAME UNVERIFIED" in m[3]}
    renamed = []
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for off in sorted(members):
            name, method, content, how = members[off]
            arc = name.decode("utf-8", "replace")
            if off in unverified:
                # data matches the CRC from the original header, but the name is damaged: never
                # present it under a guessed name
                arc = f"amanecer-unverified-name/member-at-{off}.bin"
                renamed.append(dict(written_as=arc, damaged_name=name.hex(), how=how))
            zi = zipfile.ZipInfo(arc, date_time=(1980, 1, 1, 0, 0, 0))
            zi.compress_type = zipfile.ZIP_STORED if method == 0 else zipfile.ZIP_DEFLATED
            z.writestr(zi, content)
    intact_bytes = sum(len(m[2]) for m in members.values())
    total_bytes = intact_bytes + sum(e["usize"] for e in cd if e["name"] not in seen_names)
    return buf.getvalue(), dict(
        format="zip", members_total=len(names_all), members_intact=len(members) - len(unverified),
        intact=[m[0].decode("utf-8", "replace") for o, m in sorted(members.items()) if o not in unverified],
        data_verified_name_unverified=renamed,
        via_central_directory=[m[0].decode("utf-8", "replace") for m in members.values() if m[3] != "local header"],
        lost=lost, recovered_by_keystream_reuse=from_extra, uncompressed_bytes_intact=intact_bytes,
        uncompressed_bytes_total=total_bytes if cd else None,
        survived_fraction=round((len(members) - len(unverified)) / len(names_all), 4) if names_all else None,
        logical_end=logical_end,
        verified_by="CRC-32 and sizes read from the original local header or central directory "
                    "(never recomputed); names are not covered by the CRC and are checked separately")


def member_crcs_ok(data: bytes) -> bool:
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            return z.testzip() is None
    except Exception:
        return False
