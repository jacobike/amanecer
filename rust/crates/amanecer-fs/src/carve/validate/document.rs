// SPDX-License-Identifier: GPL-3.0-or-later
use super::{latin1, le16, le32, Reader, Verdict, MIB};
use regex::bytes::Regex;
use std::{io, sync::LazyLock};

const OLE: &str = "ole";
const PDF: &str = "pdf";

pub(super) fn ole(r: &mut impl Reader) -> io::Result<Option<Verdict>> {
    let head = r.bytes(0, 512)?;
    if head.len() < 512 || !head.starts_with(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1") {
        return Ok(None);
    }
    let shift = le16(&head, 30);
    if !matches!(shift, 9 | 12) || le16(&head, 28) != 0xfffe {
        return Ok(None);
    }
    let sector = 1usize << shift;
    let fat_count = le32(&head, 44) as usize;
    let mut directory = le32(&head, 48) as usize;
    let mut next = le32(&head, 68);
    if !(1..=1 << 20).contains(&fat_count) {
        return Ok(None);
    }
    let mut difat: Vec<_> = head[76..]
        .as_chunks::<4>()
        .0
        .iter()
        .map(|&word| u32::from_le_bytes(word))
        .collect();
    let offset = |number| (u64::from(number) + 1) * sector as u64;
    let mut depth = 0;
    while difat.len() < fat_count && next < 0xfffffffa && depth < 1 << 16 {
        let at = offset(next);
        let data = r.bytes(at, sector)?;
        if data.len() != sector {
            return Ok(Some(Verdict::partial(512, at, OLE)));
        }
        difat.extend(
            data[..sector - 4]
                .as_chunks::<4>()
                .0
                .iter()
                .map(|&word| u32::from_le_bytes(word)),
        );
        next = le32(&data, sector - 4);
        depth += 1;
    }
    if difat.len() < fat_count || difat[..fat_count].iter().any(|&word| word >= 0xfffffffa) {
        return Ok(Some(Verdict::partial(512, 512, OLE)));
    }
    let mut fat = Vec::new();
    for &sid in &difat[..fat_count] {
        let at = offset(sid);
        let data = r.bytes(at, sector)?;
        if data.len() != sector {
            return Ok(Some(Verdict::partial(512, at, OLE)));
        }
        fat.extend(
            data.as_chunks::<4>()
                .0
                .iter()
                .map(|&word| u32::from_le_bytes(word)),
        );
    }
    if difat[..fat_count]
        .iter()
        .any(|&sid| fat.get(sid as usize) != Some(&0xfffffffd))
    {
        return Ok(Some(Verdict::partial(512, 512, OLE)));
    }
    let end = fat
        .iter()
        .rposition(|&word| word != 0xffffffff)
        .map_or(1, |index| index as u64 + 2)
        * sector as u64;
    let mut names = Vec::new();
    for _ in 0..4096 {
        let Some(&sid) = fat.get(directory) else {
            break;
        };
        let data = r.bytes(offset(directory as u32), sector)?;
        for row in data.chunks(128).filter(|row| row.len() >= 66) {
            let width = usize::from(le16(row, 64));
            if (2..=64).contains(&width) {
                let words = row[..width - 2]
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .copied()
                    .map(u16::from_le_bytes)
                    .collect::<Vec<_>>();
                names.push(String::from_utf16_lossy(&words));
            }
        }
        directory = sid as usize;
    }
    if names.first().is_none_or(|name| name != "Root Entry") {
        return Ok(Some(Verdict::partial(512, 512, OLE)));
    }
    let has = |want| names.iter().any(|name| name == want);
    let kind = if has("WordDocument") {
        "doc"
    } else if has("Workbook") || has("Book") {
        "xls"
    } else if has("PowerPoint Document") {
        "ppt"
    } else if names.iter().any(|name| name.starts_with("__substg1.0_")) {
        "msg"
    } else {
        OLE
    };
    Ok(Some(if end > r.limit() {
        Verdict::partial(512, r.limit(), kind)
    } else {
        Verdict::structure(end, kind).meta(vec![("streams", names.len().into())])
    }))
}

static START_XREF: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?-u:startxref\s+([0-9]{1,12})\s+%%EOF)").expect("startxref pattern")
});
static XREF: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?-u:(?:^|[\r\n])xref\s+([0-9]+)\s+([0-9]+)\s+)").expect("xref pattern")
});
static OBJECT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?-u:^([0-9]+)\s+[0-9]+\s+obj)").expect("object marker pattern"));
static TITLE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?-u:/Title\s*\(((?:[^()\\]|\\[^\n]){1,300})\))").expect("title pattern")
});

fn decimal(bytes: &[u8]) -> Option<u64> {
    if bytes.is_empty() || !bytes.iter().all(u8::is_ascii_digit) {
        return None;
    }
    std::str::from_utf8(bytes).ok()?.parse().ok()
}

fn pdf_title(
    r: &mut impl Reader,
    length: u64,
) -> io::Result<Vec<(&'static str, serde_json::Value)>> {
    let bytes = r.bytes(0, length.min(MIB) as usize)?;
    let mut output = Vec::new();
    if let Some(title) = TITLE.captures(&bytes) {
        let name = &title[1];
        let text = if let Some(body) = name.strip_prefix(b"\xfe\xff") {
            let words: Vec<_> = body
                .chunks(2)
                .map(|data| match data {
                    &[a, b] => u16::from_be_bytes([a, b]),
                    _ => 0xfffd,
                })
                .collect();
            String::from_utf16_lossy(&words)
        } else {
            latin1(name)
        };
        output.push(("title", text.into()));
    }
    Ok(output)
}

pub(super) fn pdf(r: &mut impl Reader) -> io::Result<Option<Verdict>> {
    if r.bytes(0, 5)? != b"%PDF-" {
        return Ok(None);
    }
    use crate::recovered::length::document::{linearized_length, trailer_closes};
    let linear = linearized_length(&r.bytes(0, 1024)?);
    if linear != 0 && linear <= r.limit() {
        let start = linear.saturating_sub(64);
        if trailer_closes(&r.bytes(start, (linear - start) as usize)?, linear) {
            // the file states its length and its trailer ends there; the xref walk over exactly
            // that length decides whether a join is checked
            let scanned = pdf_scan(r, linear, linear)?;
            if scanned.level == super::Level::Structure && scanned.length == linear {
                return Ok(Some(scanned));
            }
            return Ok(Some(
                Verdict::structure(linear, PDF).meta(pdf_title(r, linear)?),
            ));
        }
    }
    Ok(Some(pdf_scan(r, r.limit(), linear)?))
}

fn pdf_scan(r: &mut impl Reader, limit: u64, linear: u64) -> io::Result<Verdict> {
    let mut pos = 0;
    let mut last = None;
    let mut shift = None;
    'chunks: while pos < limit {
        let bytes = r.bytes(pos, (limit - pos).min(4 * MIB) as usize)?;
        if bytes.is_empty() {
            break;
        }
        let next_pdf =
            amanecer_io::kernels::find_all(&bytes, b"%PDF-", 1, usize::from(pos == 0), bytes.len())
                .into_iter()
                .find(|at| (r.origin() + pos + at).is_multiple_of(512));
        let data = &bytes[..next_pdf.map_or(bytes.len(), |at| at as usize)];
        for candidate in START_XREF.captures_iter(data) {
            let entry = candidate.get(0).expect("xref match");
            let offset = decimal(&candidate[1]).expect("bounded xref number");
            if offset >= pos + entry.start() as u64 {
                continue;
            }
            let tag = r.bytes(offset, (limit - offset).min(32) as usize)?;
            if !tag.starts_with(b"xref") && !OBJECT.is_match(&tag) {
                if shift.is_none() && last.is_none() {
                    let lo = entry.start().saturating_sub(1 << 16);
                    if let Some(index) = data[lo..entry.start()]
                        .windows(4)
                        .rposition(|word| word == b"xref")
                    {
                        if let Some(gap) = (pos + (lo + index) as u64)
                            .checked_sub(offset)
                            .filter(|gap| *gap > 0 && gap.is_multiple_of(512))
                        {
                            shift = Some((gap, offset));
                        }
                    }
                }
                continue;
            }
            let mut end = pos + entry.end() as u64;
            let tail = r.bytes(end, (limit - end).min(2) as usize)?;
            end += if tail == b"\r\n" {
                2
            } else {
                u64::from(matches!(tail.first(), Some(b'\r' | b'\n')))
            };
            last = Some((end, offset));
            let next = r.bytes(end, (limit - end).min(64) as usize)?;
            let at = next
                .iter()
                .position(|byte| !matches!(byte, b'\r' | b'\n' | b'\t' | b' ' | 0))
                .unwrap_or(next.len());
            let next = &next[at..];
            if !next.starts_with(b"xref") && !next.starts_with(b"%") && !OBJECT.is_match(next) {
                break 'chunks;
            }
        }
        if next_pdf.is_some()
            || last.is_some_and(|(end, _)| end.saturating_add(64) < pos + data.len() as u64)
        {
            break;
        }
        pos += if data.len() > 64 {
            data.len() - 64
        } else {
            data.len()
        } as u64;
    }
    let Some((end, xref)) = last else {
        return Ok(shift.map_or_else(
            || Verdict::partial(0, limit, PDF),
            |(gap, offset)| Verdict::partial(0, offset, PDF).meta(vec![("_gap", gap.into())]),
        ));
    };
    if linear != 0 && end > linear && (end - linear).is_multiple_of(512) {
        return Ok(Verdict::partial(0, linear, PDF).meta(vec![("_gap", (end - linear).into())]));
    }
    let whole = if end <= 64 * MIB {
        r.bytes(0, end as usize)?
    } else {
        r.bytes(xref, (limit - xref).min(1 << 16) as usize)?
    };
    let mut checked = 0;
    for row in XREF.captures_iter(&whole) {
        let first = decimal(&row[1]).unwrap_or(u64::MAX);
        let count = decimal(&row[2]).unwrap_or(u64::MAX).min(5000);
        let start = row.get(0).expect("xref").end();
        for i in 0..count {
            let at = start + 20 * i as usize;
            let Some(record) = whole.get(at..at + 18) else {
                break;
            };
            let Some(offset) = decimal(&record[..10]) else {
                break;
            };
            if record[17] != b'n' {
                continue;
            }
            let object = r.bytes(offset, limit.saturating_sub(offset).min(24) as usize)?;
            let number = first.checked_add(i).map(|n| n.to_string());
            if !number.is_some_and(|expected| {
                OBJECT
                    .captures(&object)
                    .is_some_and(|match_| &match_[1] == expected.as_bytes())
            }) {
                return Ok(Verdict::partial(0, offset, PDF));
            }
            checked += 1;
            if checked > 20000 {
                break;
            }
        }
    }
    let mut metadata = pdf_title(r, end)?;
    metadata.push(("_joincheck", true.into()));
    Ok(Verdict::structure(end, PDF).meta(metadata))
}

fn binaryish(bytes: &[u8]) -> bool {
    let end = bytes.len().saturating_sub(64).max(1);
    (0..end).step_by(128).any(|i| {
        let sample = &bytes[i..(i + 256).min(bytes.len())];
        sample.len() >= 64 && sample.iter().filter(|&&byte| byte >= 128).count() * 4 > sample.len()
    })
}

pub(in crate::carve) fn pdf_join(r: &mut impl Reader, length: u64) -> io::Result<bool> {
    static STREAM: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"(?-u:stream\r?\n)").expect("stream marker regex"));
    if length > 64 * MIB {
        return Ok(true);
    }
    let bytes = r.bytes(0, length as usize)?;
    let mut pos = 32.min(bytes.len());
    while pos <= bytes.len() {
        let marker = STREAM.find_at(&bytes, pos);
        let stop = marker.as_ref().map_or(bytes.len(), |m| m.start());
        if binaryish(&bytes[pos..stop]) {
            return Ok(false);
        }
        let Some(marker) = marker else {
            return Ok(true);
        };
        let start = marker.end();
        let Some(end) = bytes[start..]
            .windows(9)
            .position(|word| word == b"endstream")
            .map(|index| start + index)
        else {
            return Ok(false);
        };
        let head = &bytes[marker.start().saturating_sub(1024)..marker.start()];
        let head = &head[head
            .windows(3)
            .rposition(|words| words == b"obj")
            .unwrap_or(head.len().saturating_sub(1))..];
        let body = &bytes[start..end];
        if head.windows(12).any(|word| word == b"/FlateDecode") {
            if amanecer_io::compression::inflate(body, "zlib", (64 * MIB) as usize, false).is_none()
            {
                return Ok(false);
            }
        } else if !head.windows(7).any(|word| word == b"/Filter")
            && !binaryish(&body[..body.len().min(256)])
            && binaryish(body)
        {
            return Ok(false);
        }
        pos = end + 9;
    }
    Ok(true)
}
