// SPDX-License-Identifier: GPL-3.0-or-later
//! File-system timestamps of deleted files, as the report gives them.
//!
//! Every timestamp is one entry: source (where the value is stored), field (created, modified,
//! changed, accessed, deleted), value (ISO 8601, "...Z" in UTC or a local time without a zone
//! where the file system records no offset), zone, raw (the field's on-disk bytes in hex),
//! resolution, and a note saying why value is absent. Nothing is converted between zones that
//! the file system does not record.

use serde::Serialize;

pub const UTC: &str = "UTC";
pub const LOCAL: &str = "local, offset not recorded";
const NOT_SET: &str = "not set (0)";
const OUT_OF_RANGE: &str = "outside the years 1 to 9999";
const INVALID: &str = "not a valid date or time";
pub const NTFS_FIELDS: [&str; 4] = ["created", "modified", "changed", "accessed"];

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Stamp {
    pub source: String,
    pub field: String,
    pub value: Option<String>,
    pub zone: Option<String>,
    pub raw: Option<String>,
    pub resolution: Option<String>,
    pub note: Option<String>,
}

fn stamp(
    source: &str,
    field: &str,
    value: Option<String>,
    zone: &str,
    raw: String,
    resolution: &str,
    note: Option<&str>,
) -> Stamp {
    Stamp {
        source: source.into(),
        field: field.into(),
        value,
        zone: Some(zone.into()),
        raw: Some(raw),
        resolution: Some(resolution.into()),
        note: note.map(Into::into),
    }
}

pub fn absent(source: &str, field: &str, note: &str) -> Stamp {
    Stamp {
        source: source.into(),
        field: field.into(),
        value: None,
        zone: None,
        raw: None,
        resolution: None,
        note: Some(note.into()),
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// (year, month, day) of a day count from 1970-01-01 (proleptic Gregorian).
fn civil(days: i128) -> (i128, i128, i128) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (yoe + era * 400 + i128::from(m <= 2), m, d)
}

/// Day count from 1970-01-01 of a proleptic Gregorian date.
fn days(y: i128, m: i128, d: i128) -> i128 {
    let y = y - i128::from(m <= 2);
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn month_days(y: i128, m: i128) -> i128 {
    match m {
        2 if y % 4 == 0 && (y % 100 != 0 || y % 400 == 0) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

/// ISO 8601 of a second count from 1970-01-01 plus `fraction` in units of 10^-digits s;
/// None outside the years 1-9999.
pub fn iso(seconds: i128, fraction: u64, digits: usize, utc: bool) -> Option<String> {
    let (day, rest) = (seconds.div_euclid(86400), seconds.rem_euclid(86400));
    let (y, m, d) = civil(day);
    if !(1..=9999).contains(&y) {
        return None;
    }
    let mut text = format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}",
        rest / 3600,
        rest / 60 % 60,
        rest % 60
    );
    if digits != 0 {
        text.push_str(&format!(".{fraction:0digits$}"));
    }
    if utc {
        text.push('Z');
    }
    Some(text)
}

fn in_utc(
    source: &str,
    field: &str,
    seconds: i128,
    fraction: u64,
    digits: usize,
    raw: String,
    resolution: &str,
) -> Stamp {
    let value = iso(seconds, fraction, digits, true);
    let note = value.is_none().then_some(OUT_OF_RANGE);
    stamp(source, field, value, UTC, raw, resolution, note)
}

fn le32(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(bytes[at..at + 4].try_into().expect("four bytes"))
}

fn le16(bytes: &[u8], at: usize) -> u16 {
    u16::from_le_bytes(bytes[at..at + 2].try_into().expect("two bytes"))
}

/// The four FILETIMEs of a $STANDARD_INFORMATION (first = 0) or $FILE_NAME (first = 8) value:
/// 100 ns units from 1601-01-01 UTC.
pub fn ntfs(source: &str, value: &[u8], first: usize) -> Vec<Stamp> {
    NTFS_FIELDS
        .iter()
        .enumerate()
        .map(|(k, field)| {
            let Some(raw) = value.get(first + 8 * k..first + 8 * k + 8) else {
                return absent(source, field, "not recorded: the attribute is too short");
            };
            let time = u64::from_le_bytes(raw.try_into().expect("eight bytes"));
            if time == 0 {
                return stamp(source, field, None, UTC, hex(raw), "100 ns", Some(NOT_SET));
            }
            in_utc(
                source,
                field,
                i128::from(time / 10_000_000) - 11_644_473_600,
                time % 10_000_000,
                7,
                hex(raw),
                "100 ns",
            )
        })
        .collect()
}

/// Timestamps of an ext inode: seconds fields at 0x08-0x14, and with large inodes the *_extra
/// fields (epoch bits and nanoseconds) and the creation time, present only as far as
/// i_extra_isize reaches.
pub fn ext(x: &[u8]) -> Vec<Stamp> {
    let extra = if x.len() >= 130 {
        usize::from(le16(x, 128))
    } else {
        0
    };
    let has = |at: usize| x.len() >= at + 4 && 128 + extra >= at + 4;
    let one = |field: &str, at: usize, extra_at: usize| {
        let lo = &x[at..at + 4];
        let seconds = i128::from(le32(x, at) as i32);
        if !has(extra_at) {
            return in_utc("inode", field, seconds, 0, 0, hex(lo), "1 s");
        }
        let hi = &x[extra_at..extra_at + 4];
        let e = le32(x, extra_at);
        let ns = u64::from(e >> 2);
        let raw = format!("{} {}", hex(lo), hex(hi));
        if ns > 999_999_999 {
            return stamp("inode", field, None, UTC, raw, "1 ns", Some(INVALID));
        }
        in_utc(
            "inode",
            field,
            seconds + (i128::from(e & 3) << 32),
            ns,
            9,
            raw,
            "1 ns",
        )
    };
    let mut out = vec![if has(0x90) {
        one("created", 0x90, 0x94)
    } else {
        absent(
            "inode",
            "created",
            "not recorded: the inode has no creation-time field",
        )
    }];
    out.push(one("modified", 0x10, 0x88));
    out.push(one("changed", 0x0c, 0x84));
    out.push(one("accessed", 0x08, 0x8c));
    let lo = &x[0x14..0x18];
    let deleted = le32(x, 0x14);
    out.push(if deleted != 0 {
        in_utc("inode", "deleted", deleted.into(), 0, 0, hex(lo), "1 s")
    } else {
        stamp("inode", "deleted", None, UTC, hex(lo), "1 s", Some(NOT_SET))
    });
    out
}

/// Timestamps of an XFS inode core (big-endian): seconds and nanoseconds, or with the bigtime
/// flag (di_flags2 bit 3) nanoseconds from 1901-12-13T20:45:52Z. di_crtime exists in v5 only.
pub fn xfs(x: &[u8], v5: bool) -> Vec<Stamp> {
    let big = v5
        && x.len() >= 128
        && u64::from_be_bytes(x[120..128].try_into().expect("eight bytes")) & 8 != 0;
    let one = |field: &str, at: usize| {
        let raw = &x[at..at + 8];
        if big {
            let ns = u64::from_be_bytes(raw.try_into().expect("eight bytes"));
            return in_utc(
                "inode",
                field,
                i128::from(ns / 1_000_000_000) - (1 << 31),
                ns % 1_000_000_000,
                9,
                hex(raw),
                "1 ns",
            );
        }
        let seconds = i32::from_be_bytes(raw[..4].try_into().expect("four bytes"));
        let ns = u32::from_be_bytes(raw[4..].try_into().expect("four bytes"));
        if ns > 999_999_999 {
            return stamp("inode", field, None, UTC, hex(raw), "1 ns", Some(INVALID));
        }
        in_utc(
            "inode",
            field,
            seconds.into(),
            ns.into(),
            9,
            hex(raw),
            "1 ns",
        )
    };
    let mut out = vec![if v5 {
        one("created", 144)
    } else {
        absent(
            "inode",
            "created",
            "not recorded: version 4 inodes have no creation time",
        )
    }];
    out.push(one("modified", 40));
    out.push(one("changed", 48));
    out.push(one("accessed", 32));
    out
}

fn fat_date(d: u16) -> Option<(i128, i128, i128)> {
    let (y, m, day) = (
        1980 + i128::from(d >> 9),
        i128::from(d >> 5 & 15),
        i128::from(d & 31),
    );
    ((1..=12).contains(&m) && day >= 1 && day <= month_days(y, m)).then_some((y, m, day))
}

fn fat_time(t: u16) -> Option<(i128, i128, i128)> {
    let (h, mi, s) = (
        i128::from(t >> 11),
        i128::from(t >> 5 & 63),
        i128::from(t & 31) * 2,
    );
    (h < 24 && mi < 60 && s < 60).then_some((h, mi, s))
}

/// A FAT local time: d, t the packed date and time (t None: a date only), cs the 10 ms count
/// past the two-second time (None: no such field).
fn local(
    field: &str,
    raw: String,
    resolution: &str,
    d: u16,
    t: Option<u16>,
    cs: Option<u8>,
) -> Stamp {
    let source = "directory entry";
    if d == 0 && t.unwrap_or(0) == 0 && cs.unwrap_or(0) == 0 {
        return stamp(source, field, None, LOCAL, raw, resolution, Some(NOT_SET));
    }
    let date = fat_date(d);
    let clock = t.map_or(Some((0, 0, 0)), fat_time);
    let (Some((y, m, day)), Some((h, mi, s))) = (date, clock) else {
        return stamp(source, field, None, LOCAL, raw, resolution, Some(INVALID));
    };
    if cs.is_some_and(|cs| cs > 199) {
        return stamp(source, field, None, LOCAL, raw, resolution, Some(INVALID));
    }
    if t.is_none() {
        let value = format!("{y:04}-{m:02}-{day:02}");
        return stamp(source, field, Some(value), LOCAL, raw, resolution, None);
    }
    let centi = u64::from(cs.unwrap_or(0));
    let seconds = days(y, m, day) * 86400 + h * 3600 + mi * 60 + s + i128::from(centi / 100);
    let digits = if cs.is_some() { 2 } else { 0 };
    let value = iso(seconds, centi % 100, digits, false);
    stamp(source, field, value, LOCAL, raw, resolution, None)
}

/// Timestamps of a FAT32 short directory entry: local time, offset not recorded.
pub fn fat32(e: &[u8]) -> Vec<Stamp> {
    vec![
        local(
            "created",
            hex(&e[13..18]),
            "10 ms",
            le16(e, 16),
            Some(le16(e, 14)),
            Some(e[13]),
        ),
        local(
            "modified",
            hex(&e[22..26]),
            "2 s",
            le16(e, 24),
            Some(le16(e, 22)),
            None,
        ),
        local(
            "accessed",
            hex(&e[18..20]),
            "1 day",
            le16(e, 18),
            None,
            None,
        ),
    ]
}

/// Timestamps of an exFAT file directory entry: packed local times, a 10 ms increment for
/// created and modified, and a UTC offset each (15-minute steps, valid when bit 7 is set).
pub fn exfat(e: &[u8]) -> Vec<Stamp> {
    [
        ("created", 8, Some(20), 22, "10 ms"),
        ("modified", 12, Some(21), 23, "10 ms"),
        ("accessed", 16, None, 24, "2 s"),
    ]
    .into_iter()
    .map(|(field, at, inc, off, resolution)| {
        let ts = le32(e, at);
        let cs = inc.map(|inc: usize| e[inc]);
        let mut raw = hex(&e[at..at + 4]);
        if let Some(inc) = inc {
            raw.push(' ');
            raw.push_str(&hex(&e[inc..inc + 1]));
        }
        raw.push(' ');
        raw.push_str(&hex(&e[off..off + 1]));
        let (date, time) = ((ts >> 16) as u16, ts as u16);
        let local = local(field, raw.clone(), resolution, date, Some(time), cs);
        if local.value.is_none() || e[off] & 0x80 == 0 {
            return local;
        }
        let q = i128::from(e[off] & 0x7f);
        let q = if q >= 64 { q - 128 } else { q };
        let (y, m, day) = fat_date(date).expect("checked date");
        let (h, mi, s) = fat_time(time).expect("checked time");
        let centi = u64::from(cs.unwrap_or(0));
        let seconds =
            days(y, m, day) * 86400 + h * 3600 + mi * 60 + s + i128::from(centi / 100) - q * 900;
        let digits = if cs.is_some() { 2 } else { 0 };
        in_utc(
            "directory entry",
            field,
            seconds,
            centi % 100,
            digits,
            raw,
            resolution,
        )
    })
    .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn days_and_dates_round_trip() {
        for day in [-719_162, -1, 0, 1, 11_016, 2_932_896] {
            let (y, m, d) = civil(day);
            assert_eq!(days(y, m, d), day);
        }
        assert_eq!(iso(0, 0, 0, true).unwrap(), "1970-01-01T00:00:00Z");
        assert_eq!(iso(-1, 5, 1, false).unwrap(), "1969-12-31T23:59:59.5");
        assert_eq!(iso(253_402_300_800, 0, 0, true), None);
    }

    #[test]
    fn ntfs_filetimes_keep_seven_digits() {
        // 2011-11-06T20:36:36.3898090Z
        let value = 129_650_853_963_898_090u64.to_le_bytes().repeat(4);
        let stamps = ntfs("$STANDARD_INFORMATION", &value, 0);
        assert_eq!(
            stamps[1].value.as_deref(),
            Some("2011-11-06T20:36:36.3898090Z")
        );
        assert_eq!(stamps[1].raw.as_deref(), Some("ea1c58c7c39ccc01"));
        let stamps = ntfs("$FILE_NAME", &[0; 16], 8);
        assert_eq!(stamps[0].note.as_deref(), Some(NOT_SET));
        assert_eq!(stamps[1].resolution, None);
    }

    #[test]
    fn ext_extra_fields_add_epoch_bits_and_nanoseconds() {
        let mut inode = vec![0; 256];
        inode[128..130].copy_from_slice(&32u16.to_le_bytes());
        inode[0x10..0x14].copy_from_slice(&(-1i32).to_le_bytes());
        inode[0x88..0x8c].copy_from_slice(&((1u32 << 2) | 1).to_le_bytes());
        let stamps = ext(&inode);
        assert_eq!(
            stamps[1].value.as_deref(),
            Some("2106-02-07T06:28:15.000000001Z")
        );
        assert_eq!(stamps[4].note.as_deref(), Some(NOT_SET));
        let stamps = ext(&inode[..128]);
        assert_eq!(stamps[0].value, None);
        assert_eq!(stamps[1].value.as_deref(), Some("1969-12-31T23:59:59Z"));
    }

    #[test]
    fn fat_and_exfat_times_keep_their_zones() {
        let mut entry = [0u8; 32];
        // created 2012-07-10 12:34:56.78 local, modified the same second, accessed that day
        let date = ((2012 - 1980) << 9 | 7 << 5 | 10) as u16;
        let time = (12 << 11 | 34 << 5 | 28) as u16;
        entry[13] = 178;
        entry[14..16].copy_from_slice(&time.to_le_bytes());
        entry[16..18].copy_from_slice(&date.to_le_bytes());
        entry[18..20].copy_from_slice(&date.to_le_bytes());
        entry[22..24].copy_from_slice(&time.to_le_bytes());
        entry[24..26].copy_from_slice(&date.to_le_bytes());
        let stamps = fat32(&entry);
        assert_eq!(stamps[0].value.as_deref(), Some("2012-07-10T12:34:57.78"));
        assert_eq!(stamps[1].value.as_deref(), Some("2012-07-10T12:34:56"));
        assert_eq!(stamps[2].value.as_deref(), Some("2012-07-10"));
        assert_eq!(stamps[0].zone.as_deref(), Some(LOCAL));
        let mut set = [0u8; 32];
        let packed = (u32::from(date) << 16 | u32::from(time)).to_le_bytes();
        set[8..12].copy_from_slice(&packed);
        set[20] = 150;
        set[22] = 0x80 | 0x7c; // UTC-1:00
        let stamps = exfat(&set);
        assert_eq!(stamps[0].value.as_deref(), Some("2012-07-10T13:34:57.50Z"));
        assert_eq!(stamps[1].note.as_deref(), Some(NOT_SET));
    }
}
