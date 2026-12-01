"""File-system timestamps of deleted files, as the report gives them.

Every timestamp is one entry: {source, field, value, zone, raw, resolution, note}.
  source      where the value is stored: "$STANDARD_INFORMATION", "$FILE_NAME", "inode",
              "directory entry"
  field       created, modified, changed (metadata change), accessed, deleted
  value       ISO 8601: "...Z" in UTC, or a local time without a zone where the file system
              records no offset (FAT); null when the field holds no usable value (see note)
  zone        "UTC" or "local, offset not recorded"
  raw         the field's bytes as stored on disk, hex (parts that are not adjacent separated
              by a space)
  resolution  the field's unit: "100 ns", "1 ns", "1 s", "10 ms", "2 s", "1 day"
  note        why value is null, else null
A field that the file system or this record does not have is an entry with value, raw, zone and
resolution null and the reason in note. Nothing is converted between zones that the file system
does not record.
"""
from __future__ import annotations

import struct

UTC = "UTC"
LOCAL = "local, offset not recorded"
NOT_SET = "not set (0)"
OUT_OF_RANGE = "outside the years 1 to 9999"
INVALID = "not a valid date or time"


def stamp(source, field, value, zone, raw, resolution, note=None):
    return {"source": source, "field": field, "value": value, "zone": zone, "raw": raw,
            "resolution": resolution, "note": note}


def absent(source, field, note):
    return stamp(source, field, None, None, None, None, note)


def _civil(days: int):
    """(year, month, day) of a day count from 1970-01-01 (proleptic Gregorian)."""
    z = days + 719468
    era = z // 146097
    doe = z - era * 146097
    yoe = (doe - doe // 1460 + doe // 36524 - doe // 146096) // 365
    doy = doe - (365 * yoe + yoe // 4 - yoe // 100)
    mp = (5 * doy + 2) // 153
    d = doy - (153 * mp + 2) // 5 + 1
    m = mp + 3 if mp < 10 else mp - 9
    return yoe + era * 400 + (m <= 2), m, d


def _days(y: int, m: int, d: int) -> int:
    """Day count from 1970-01-01 of a proleptic Gregorian date."""
    y -= m <= 2
    era = y // 400
    yoe = y - era * 400
    doy = (153 * (m + (-3 if m > 2 else 9)) + 2) // 5 + d - 1
    doe = yoe * 365 + yoe // 4 - yoe // 100 + doy
    return era * 146097 + doe - 719468


def _month_days(y: int, m: int) -> int:
    if m == 2:
        return 29 if y % 4 == 0 and (y % 100 != 0 or y % 400 == 0) else 28
    return 30 if m in (4, 6, 9, 11) else 31


def iso(seconds: int, fraction: int = 0, digits: int = 0, utc: bool = True) -> str | None:
    """ISO 8601 of a second count from 1970-01-01 plus `fraction` in units of 10^-digits s;
    None outside the years 1-9999."""
    days, rest = divmod(seconds, 86400)
    y, m, d = _civil(days)
    if not 1 <= y <= 9999:
        return None
    text = f"{y:04d}-{m:02d}-{d:02d}T{rest // 3600:02d}:{rest // 60 % 60:02d}:{rest % 60:02d}"
    if digits:
        text += f".{fraction:0{digits}d}"
    return text + ("Z" if utc else "")


def _utc(source, field, seconds, fraction, digits, raw, resolution):
    value = iso(seconds, fraction, digits)
    return stamp(source, field, value, UTC, raw, resolution, None if value else OUT_OF_RANGE)


# -- NTFS ---------------------------------------------------------------------------------------
NTFS_FIELDS = ("created", "modified", "changed", "accessed")


def ntfs(source: str, value: bytes, first: int) -> list:
    """The four FILETIMEs of a $STANDARD_INFORMATION (first = 0) or $FILE_NAME (first = 8) value:
    100 ns units from 1601-01-01 UTC."""
    out = []
    for k, field in enumerate(NTFS_FIELDS):
        raw = value[first + 8 * k:first + 8 * k + 8]
        if len(raw) < 8:
            out.append(absent(source, field, "not recorded: the attribute is too short"))
            continue
        ft = struct.unpack("<Q", raw)[0]
        if not ft:
            out.append(stamp(source, field, None, UTC, raw.hex(), "100 ns", NOT_SET))
            continue
        out.append(_utc(source, field, ft // 10**7 - 11644473600, ft % 10**7, 7, raw.hex(), "100 ns"))
    return out


# -- ext2/3/4 -----------------------------------------------------------------------------------
def ext(x: bytes) -> list:
    """Timestamps of an ext inode: seconds fields at 0x08-0x14, and with large inodes the
    *_extra fields (epoch bits and nanoseconds) and the creation time, present only as far as
    i_extra_isize reaches."""
    extra = struct.unpack_from("<H", x, 128)[0] if len(x) >= 130 else 0

    def has(off):
        return len(x) >= off + 4 and 128 + extra >= off + 4

    def one(field, off, xoff):
        lo = x[off:off + 4]
        if not has(xoff):
            return _utc("inode", field, struct.unpack("<i", lo)[0], 0, 0, lo.hex(), "1 s")
        hi = x[xoff:xoff + 4]
        e = struct.unpack("<I", hi)[0]
        ns = e >> 2
        raw = f"{lo.hex()} {hi.hex()}"
        if ns > 999_999_999:
            return stamp("inode", field, None, UTC, raw, "1 ns", INVALID)
        return _utc("inode", field, struct.unpack("<i", lo)[0] + ((e & 3) << 32), ns, 9, raw, "1 ns")
    out = []
    if has(0x90):
        out.append(one("created", 0x90, 0x94))
    else:
        out.append(absent("inode", "created", "not recorded: the inode has no creation-time field"))
    out += [one("modified", 0x10, 0x88), one("changed", 0x0C, 0x84), one("accessed", 0x08, 0x8C)]
    lo = x[0x14:0x18]
    d = struct.unpack("<I", lo)[0]
    out.append(_utc("inode", "deleted", d, 0, 0, lo.hex(), "1 s") if d
               else stamp("inode", "deleted", None, UTC, lo.hex(), "1 s", NOT_SET))
    return out


# -- XFS ----------------------------------------------------------------------------------------
def xfs(x: bytes, v5: bool) -> list:
    """Timestamps of an XFS inode core (big-endian): seconds and nanoseconds, or with the bigtime
    flag (di_flags2 bit 3) nanoseconds from 1901-12-13T20:45:52Z. di_crtime exists in v5 only."""
    big = v5 and len(x) >= 128 and struct.unpack_from(">Q", x, 120)[0] & 8

    def one(field, off):
        raw = x[off:off + 8]
        if big:
            ns = struct.unpack(">Q", raw)[0]
            return _utc("inode", field, ns // 10**9 - (1 << 31), ns % 10**9, 9, raw.hex(), "1 ns")
        sec, ns = struct.unpack(">iI", raw)
        if ns > 999_999_999:
            return stamp("inode", field, None, UTC, raw.hex(), "1 ns", INVALID)
        return _utc("inode", field, sec, ns, 9, raw.hex(), "1 ns")
    first = [one("created", 144)] if v5 else [absent("inode", "created",
                                                      "not recorded: version 4 inodes have no creation time")]
    return first + [one("modified", 40), one("changed", 48), one("accessed", 32)]


# -- FAT32 and exFAT ----------------------------------------------------------------------------
def _date(d: int):
    y, m, day = 1980 + (d >> 9), d >> 5 & 15, d & 31
    return (y, m, day) if 1 <= m <= 12 and 1 <= day <= _month_days(y, m) else None


def _time(t: int):
    h, mi, s = t >> 11, t >> 5 & 63, (t & 31) * 2
    return (h, mi, s) if h < 24 and mi < 60 and s < 60 else None


def _local(field, raw, resolution, d, t, cs):
    """A FAT local time: d, t are the packed date and time (t None: a date only), cs the 10 ms
    count past the two-second time (None: no such field)."""
    source = "directory entry"
    if not d and not t and not cs:
        return stamp(source, field, None, LOCAL, raw, resolution, NOT_SET)
    date = _date(d)
    clock = _time(t) if t is not None else (0, 0, 0)
    if date is None or clock is None or cs is not None and cs > 199:
        return stamp(source, field, None, LOCAL, raw, resolution, INVALID)
    y, m, day = date
    if t is None:
        return stamp(source, field, f"{y:04d}-{m:02d}-{day:02d}", LOCAL, raw, resolution)
    secs = _days(y, m, day) * 86400 + clock[0] * 3600 + clock[1] * 60 + clock[2] + (cs or 0) // 100
    return stamp(source, field, iso(secs, (cs or 0) % 100, 2 if cs is not None else 0, False), LOCAL, raw,
                 resolution)


def fat32(e: bytes) -> list:
    """Timestamps of a FAT32 short directory entry: local time, offset not recorded."""
    tenth, ct, cd, ad, wt, wd = struct.unpack_from("<BHHH", e, 13) + struct.unpack_from("<HH", e, 22)
    return [_local("created", e[13:18].hex(), "10 ms", cd, ct, tenth),
            _local("modified", e[22:26].hex(), "2 s", wd, wt, None),
            _local("accessed", e[18:20].hex(), "1 day", ad, None, None)]


def exfat(e: bytes) -> list:
    """Timestamps of an exFAT file directory entry: packed local times, a 10 ms increment for
    created and modified, and a UTC offset each (in 15-minute steps, valid when bit 7 is set)."""
    out = []
    for field, at, inc, off, resolution in (("created", 8, 20, 22, "10 ms"), ("modified", 12, 21, 23, "10 ms"),
                                            ("accessed", 16, None, 24, "2 s")):
        ts = struct.unpack_from("<I", e, at)[0]
        cs = e[inc] if inc is not None else None
        raw = " ".join(p.hex() for p in (e[at:at + 4], e[inc:inc + 1] if inc is not None else b"", e[off:off + 1]) if p)
        local = _local(field, raw, resolution, ts >> 16, ts & 0xFFFF, cs)
        if local["value"] is None or not e[off] & 0x80:
            out.append(local)
            continue
        q = e[off] & 0x7F
        q = q - 128 if q >= 64 else q
        y, m, day = _date(ts >> 16)
        h, mi, s = _time(ts & 0xFFFF)
        secs = _days(y, m, day) * 86400 + h * 3600 + mi * 60 + s + (cs or 0) // 100 - q * 900
        out.append(_utc("directory entry", field, secs, (cs or 0) % 100, 2 if cs is not None else 0, raw,
                        resolution))
    return out
