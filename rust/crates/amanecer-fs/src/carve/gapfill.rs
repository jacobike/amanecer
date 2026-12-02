// SPDX-License-Identifier: GPL-3.0-or-later
//! Foreign sectors inside a carved span. A file split into sector-aligned fragments with other
//! data between them, carved as one run from its header, holds that data. Whole sectors inside the
//! span that are foreign by evidence of their own (ASCII text with the word separators carver text
//! runs need, or one byte repeated: unwritten or wiped space) are gap candidates. They are removed only when that makes
//! the file pass a check of its family that the run with them fails:
//!
//! - JPEG: the first scan Huffman-decodes to exactly the MCU count of its frame, every restart
//!   interval to DRI MCUs (`validate::scan_whole`).
//! - PNG: every chunk CRC-32 (the walk is `checked`).
//! - GIF: every image's LZW code stream decodes to exactly width x height pixels.
//! - TIFF: IFD0 parses, names the image size and a strip or tile table whose entries all lie in
//!   the file; every ASCII value stored outside its entry ends with NUL, an XMP packet starts with
//!   `<` and an ICC profile holds `acsp` at byte 36.
//! - HEIF: every `hvc1` item named by `iinf` and placed by `iloc` is a chain of length-prefixed
//!   NAL units that tiles its extents exactly.
//! - BMP: uncompressed (`BI_RGB`, `BI_BITFIELDS`, 8 to 32 bits): with row padding, every padding
//!   byte is zero; without, only runs after which the bytes continue the row above at least twice
//!   as closely (sum of absolute byte differences over one row) as the run itself does are
//!   candidates, and every join must still show it. A uniform image gives the run no worse a fit,
//!   so it is never cut.
//!
//! A file that passes its check with the sectors in place is never cut, and nothing is removed
//! from a family without a check. The runs found in the span are tried all together, then without
//! the first one, without the first two, and so on (text inside a header, such as XMP in a TIFF,
//! comes first). Removing runs can move the end of a file whose header states its size: the bytes
//! that come into the span are searched for more runs, which are removed as well only when the
//! file still passes without them. The search is charged to the file's work budget (`Budget`):
//! every sector looked at, every walk and every check.

use super::validate::{self, Reader, Verdict};
use super::{Budget, Join, Level, Signature, Stream, View, JOIN_COST};
use std::io;

pub(super) const FAMILIES: &[&str] = &["jpeg", "png", "gif", "bmp", "tiff", "bmff"];
/// More foreign runs than this inside one file are not a few gaps.
const MAX_RUNS: usize = 16;
const MAX_ROUNDS: usize = 8;
const SECTOR: u64 = 512;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Evidence {
    Pass,
    Fail,
    /// No check applies.
    Unknown,
    /// An uncompressed BMP without row padding, judged join by join.
    Rows,
}

impl From<Option<bool>> for Evidence {
    fn from(value: Option<bool>) -> Self {
        match value {
            Some(true) => Self::Pass,
            Some(false) => Self::Fail,
            None => Self::Unknown,
        }
    }
}

impl From<bool> for Evidence {
    fn from(value: bool) -> Self {
        Some(value).into()
    }
}

/// A whole sector that holds one byte repeated, or ASCII text: printable characters, tabs and line
/// ends only, with at least one space, tab, CR or LF in 80 bytes (the separators carver text runs
/// need). Image samples and compressed data pass as text far less often than under the
/// control-byte test alone, which takes every byte above 0x7F for a character.
fn foreign(sector: &[u8]) -> bool {
    if sector.len() as u64 != SECTOR {
        return false;
    }
    if sector.iter().all(|&byte| byte == sector[0]) {
        return true;
    }
    let ascii = sector
        .iter()
        .all(|&byte| matches!(byte, 0x20..=0x7e | b'\t' | b'\n' | b'\r'));
    let spaces = sector
        .iter()
        .filter(|&&byte| matches!(byte, b' ' | b'\t' | b'\n' | b'\r'))
        .count();
    ascii && spaces * 80 >= sector.len()
}

/// Maximal runs of foreign sectors at stream sector boundaries from `a`, among the sectors that
/// end by `b`; a run that reaches `b` goes on while the sectors stay foreign. Returns the runs and
/// where the search stopped.
fn runs(
    stream: &mut Stream<'_>,
    a: u64,
    b: u64,
    work: &mut Budget,
) -> io::Result<(Vec<(u64, u64)>, u64)> {
    let start = a.div_ceil(SECTOR) * SECTOR;
    let stop = b.min(stream.size) / SECTOR * SECTOR;
    let mut pos = start;
    let mut out: Vec<(u64, u64)> = Vec::new();
    let mut sector = [0u8; SECTOR as usize];
    loop {
        let touching = out.last().is_some_and(|run| run.1 == pos);
        if pos + SECTOR > stream.size || pos >= stop && !touching {
            break;
        }
        let n = stream.read(pos, &mut sector)?;
        if foreign(&sector[..n]) {
            match out.last_mut() {
                Some(run) if run.1 == pos => run.1 = pos + SECTOR,
                _ => out.push((pos, pos + SECTOR)),
            }
        }
        pos += SECTOR;
    }
    work.charge(pos - start);
    Ok((out, pos))
}

fn pieces(start: u64, cut: &[(u64, u64)]) -> Vec<(u64, u64)> {
    let mut out = vec![(0, start)];
    let mut removed = 0;
    for &(a, b) in cut {
        out.push((a - start - removed, b));
        removed += b - a;
    }
    out
}

pub(super) fn to_stream(pieces: &[(u64, u64)], at: u64) -> u64 {
    let i = pieces.partition_point(|&(logical, _)| logical <= at) - 1;
    pieces[i].1 + at - pieces[i].0
}

/// The end of IFD0's entry count, from a TIFF header whose IFD offset lies in range.
fn tiff_reach(r: &mut impl Reader) -> io::Result<Option<u64>> {
    let h = r.bytes(0, 8)?;
    if h.len() < 8 || !(h.starts_with(b"II*\0") || h.starts_with(b"MM\0*")) {
        return Ok(None);
    }
    let first = u64::from(if h[0] == b'I' {
        u32::from_le_bytes(h[4..8].try_into().unwrap())
    } else {
        u32::from_be_bytes(h[4..8].try_into().unwrap())
    });
    Ok((first >= 8 && first + 2 <= r.limit()).then_some(first + 2))
}

/// The file at stream offset `start` with foreign runs removed. `verdict`: the walk of the whole
/// run (None when it did not parse).
pub(super) fn excise(
    stream: &mut Stream<'_>,
    sig: Signature,
    start: u64,
    verdict: Option<&Verdict>,
    limit: u64,
    work: &mut Budget,
) -> io::Result<Option<Join>> {
    let family = sig.name;
    if !FAMILIES.contains(&family) {
        return Ok(None);
    }
    let heif = |v: &Verdict| family != "bmff" || matches!(v.kind, "heic" | "avif");
    let origin = [(0, start)];
    // `whole`: the run with its foreign sectors walks to an end, so it must fail its check first.
    let (reach, whole) = match verdict {
        None if family == "tiff" => {
            let mut orig = View {
                stream,
                pieces: &origin,
                limit,
            };
            match tiff_reach(&mut orig)? {
                Some(reach) => (reach, false),
                None => return Ok(None),
            }
        }
        None => return Ok(None),
        Some(v) if v.level == Level::Structure && heif(v) => (v.length, true),
        // A broken walk: up to the sector after the break.
        Some(v) if v.level == Level::Partial && heif(v) => {
            (v.good.max(v.fail).saturating_add(1 + SECTOR), false)
        }
        Some(_) => return Ok(None),
    };
    let body = if family == "jpeg" {
        let mut orig = View {
            stream,
            pieces: &origin,
            limit,
        };
        let head = orig.bytes(0, 1 << 18)?;
        match validate::scan_start(&head) {
            Some(at) => at,
            None => return Ok(None),
        }
    } else {
        SECTOR
    };
    // An unpadded BMP: a run is a candidate only when the bytes after it continue the row above
    // better than it does (image samples that read as text fail this).
    let rows = if family == "bmp" {
        let mut orig = View {
            stream,
            pieces: &origin,
            limit,
        };
        bmp_rows(&mut orig, reach.min(limit))?.filter(|g| g.1 == g.3)
    } else {
        None
    };
    let (mut found, scanned) = runs(
        stream,
        start + body.max(SECTOR),
        start.saturating_add(reach),
        work,
    )?;
    if let Some(g) = rows {
        found = keep_rows(stream, start, g, found)?;
    }
    if found.is_empty() || found.len() > MAX_RUNS || work.spent() {
        return Ok(None);
    }
    if whole {
        let v = verdict.expect("a structure walk");
        work.charge(JOIN_COST.saturating_add(v.length));
        let mut orig = View {
            stream,
            pieces: &origin,
            limit,
        };
        if matches!(
            evidence(family, &mut orig, v)?,
            Evidence::Pass | Evidence::Unknown
        ) {
            return Ok(None);
        }
    }
    for i in 0..found.len() {
        let got = attempt(stream, sig, start, &found[i..], scanned, rows, work)?;
        if got.is_some() || work.spent() {
            return Ok(got);
        }
    }
    Ok(None)
}

type Geometry = (u64, u64, u64, u64);

/// The runs after which the bytes continue the row above at least twice as closely as the run
/// itself does (sum of absolute byte differences over one row, at most 64 KiB).
fn keep_rows(
    stream: &mut Stream<'_>,
    start: u64,
    (off, stride, _, _): Geometry,
    found: Vec<(u64, u64)>,
) -> io::Result<Vec<(u64, u64)>> {
    let k = stride.min(1 << 16) as usize;
    let mut out = Vec::new();
    for (a, b) in found {
        if a - start < off + stride {
            continue;
        }
        let (mut above, mut during, mut after) = (vec![0; k], vec![0; k], vec![0; k]);
        let got = [
            stream.read(a - stride, &mut above)?,
            stream.read(a, &mut during)?,
            stream.read(b, &mut after)?,
        ];
        if got.iter().any(|&n| n != k) {
            continue;
        }
        if 2 * distance(&after, &above) < distance(&during, &above) {
            out.push((a, b));
        }
    }
    Ok(out)
}

fn distance(row: &[u8], above: &[u8]) -> u64 {
    row.iter()
        .zip(above)
        .map(|(&x, &y)| u64::from(x.abs_diff(y)))
        .sum()
}

/// Walk the file with the runs in `cut` removed. The bytes the walk reaches beyond what was
/// searched are searched for more runs, which are removed too, for at most `MAX_ROUNDS` walks;
/// the last layout whose whole walk passes its check is the answer (a run found further on is
/// kept out only when the file still passes without it).
#[allow(clippy::too_many_arguments)]
fn attempt(
    stream: &mut Stream<'_>,
    sig: Signature,
    start: u64,
    cut: &[(u64, u64)],
    mut scanned: u64,
    rows: Option<Geometry>,
    work: &mut Budget,
) -> io::Result<Option<Join>> {
    let mut cut = cut.to_vec();
    let mut best = None;
    for _ in 0..MAX_ROUNDS {
        let layout = pieces(start, &cut);
        let (lo, so) = *layout.last().expect("a first piece");
        let limit = sig.limit.min(stream.size - so + lo);
        if limit <= lo {
            return Ok(best);
        }
        let result = validate::validate(
            sig.name,
            &mut View {
                stream,
                pieces: &layout,
                limit,
            },
        )?;
        work.spend(result.as_ref(), lo);
        let Some(w) = result else {
            return Ok(best);
        };
        if work.spent() {
            return Ok(best);
        }
        let whole = w.level.verified();
        let reach = if whole {
            w.length
        } else {
            w.good.max(w.fail).saturating_add(1 + SECTOR)
        };
        let end = to_stream(&layout, reach);
        if whole && w.length != 0 && w.length > lo {
            work.charge(JOIN_COST.saturating_add(w.length));
            let mut new = View {
                stream,
                pieces: &layout,
                limit: w.length,
            };
            let mut e = evidence(sig.name, &mut new, &w)?;
            if e == Evidence::Rows {
                e = rows_better(stream, &layout, w.length)?.into();
            }
            if e == Evidence::Pass {
                best = Some(Join {
                    verdict: w,
                    pieces: layout,
                });
            }
            if work.spent() {
                return Ok(best);
            }
        }
        if end <= scanned {
            return Ok(best);
        }
        let (mut more, at) = runs(stream, scanned, end, work)?;
        scanned = at;
        if let Some(g) = rows {
            more = keep_rows(stream, start, g, more)?;
        }
        if more.is_empty() {
            return Ok(best);
        }
        let mut more = more.as_slice();
        if let (Some(last), Some(first)) = (cut.last_mut(), more.first()) {
            if first.0 == last.1 {
                last.1 = first.1;
                more = &more[1..];
            }
        }
        cut.extend_from_slice(more);
        if cut.len() > MAX_RUNS || work.spent() {
            return Ok(best);
        }
    }
    Ok(best)
}

pub(super) fn evidence(family: &str, r: &mut impl Reader, v: &Verdict) -> io::Result<Evidence> {
    Ok(match family {
        "jpeg" => validate::scan_whole(r, v.length)?.into(),
        "png" => (v.level == Level::Checked).into(),
        "gif" => {
            let data = r.bytes(0, v.length as usize)?;
            gif_whole(&data).into()
        }
        "bmp" => bmp_whole(r, v.length)?,
        "tiff" => tiff_whole(r, v.length)?.into(),
        "bmff" => heif_whole(r, v.length)?.into(),
        _ => Evidence::Unknown,
    })
}

/// Every image of the GIF (GIF89a specification, appendix F: variable-length LZW) decodes to
/// exactly its width x height pixels before its end code (or the end of its data), and the blocks
/// lead to the trailer.
fn gif_whole(b: &[u8]) -> bool {
    if b.len() < 13 {
        return false;
    }
    let table = |flags: u8| {
        if flags & 0x80 != 0 {
            3usize << ((flags & 7) + 1)
        } else {
            0
        }
    };
    let mut p = 13 + table(b[10]);
    let mut images = 0;
    while p < b.len() {
        match b[p] {
            0x3b => return images > 0,
            0x21 => {
                p += 2;
                while p < b.len() && b[p] != 0 {
                    p += 1 + usize::from(b[p]);
                }
                p += 1;
                continue;
            }
            0x2c if p + 11 <= b.len() => {}
            _ => return false,
        }
        let w = usize::from(u16::from_le_bytes([b[p + 5], b[p + 6]]));
        let h = usize::from(u16::from_le_bytes([b[p + 7], b[p + 8]]));
        p += 10 + table(b[p + 9]);
        if p >= b.len() {
            return false;
        }
        let mcs = b[p];
        p += 1;
        let mut data = Vec::new();
        while p < b.len() && b[p] != 0 {
            let end = (p + 1 + usize::from(b[p])).min(b.len());
            data.extend_from_slice(&b[p + 1..end]);
            p += 1 + usize::from(b[p]);
        }
        p += 1;
        if !(2..=8).contains(&mcs) || !lzw_count(&data, mcs, w * h) {
            return false;
        }
        images += 1;
    }
    false
}

/// True when the LZW codes in `data` (least significant bit first; the code size grows when the
/// next code reaches 2^size, up to 12 bits) give exactly `want` pixels before the end code or the
/// end of the data.
fn lzw_count(data: &[u8], mcs: u8, want: usize) -> bool {
    let clear = 1usize << mcs;
    let eoi = clear + 1;
    let (mut size, mut next, mut prev, mut out) = (u32::from(mcs) + 1, eoi + 1, None, 0usize);
    let mut lens = vec![0usize; 4096];
    lens[..clear].fill(1);
    let (mut acc, mut have, mut i) = (0u32, 0u32, 0usize);
    loop {
        while have < size {
            let Some(&byte) = data.get(i) else {
                return out == want;
            };
            acc |= u32::from(byte) << have;
            i += 1;
            have += 8;
        }
        let code = (acc & ((1 << size) - 1)) as usize;
        acc >>= size;
        have -= size;
        if code == clear {
            (size, next, prev) = (u32::from(mcs) + 1, eoi + 1, None);
            continue;
        }
        if code == eoi {
            return out == want;
        }
        match prev {
            None => {
                if code > clear {
                    return false;
                }
                out += 1;
            }
            Some(prev) => {
                let k = if code < next {
                    lens[code]
                } else if code == next {
                    lens[prev] + 1
                } else {
                    return false;
                };
                if next < 4096 {
                    lens[next] = lens[prev] + 1;
                    next += 1;
                    if next == 1 << size && size < 12 {
                        size += 1;
                    }
                }
                out += k;
            }
        }
        if out > want {
            return false;
        }
        prev = Some(code);
    }
}

/// (pixel offset, stride, rows, bytes per row) of an uncompressed BMP whose pixel array lies in
/// the file.
pub(super) fn bmp_rows(
    r: &mut impl Reader,
    length: u64,
) -> io::Result<Option<(u64, u64, u64, u64)>> {
    let h = r.bytes(0, 54)?;
    if h.len() < 54 {
        return Ok(None);
    }
    let le32 = |at: usize| u32::from_le_bytes(h[at..at + 4].try_into().unwrap());
    let le16 = |at: usize| u16::from_le_bytes(h[at..at + 2].try_into().unwrap());
    let (off, dib) = (u64::from(le32(10)), le32(14));
    if dib == 12 {
        return Ok(None);
    }
    let (w, height, bpp, comp) = (le32(18) as i32, le32(22) as i32, le16(28), le32(30));
    if !matches!(comp, 0 | 3) || !matches!(bpp, 8 | 16 | 24 | 32) || w <= 0 || height == 0 {
        return Ok(None);
    }
    let bits = u64::from(w as u32) * u64::from(bpp);
    let stride = bits.div_ceil(32) * 4;
    let rows = u64::from(height.unsigned_abs());
    if off + stride * rows > length {
        return Ok(None);
    }
    Ok(Some((off, stride, rows, bits.div_ceil(8))))
}

pub(super) fn bmp_whole(r: &mut impl Reader, length: u64) -> io::Result<Evidence> {
    let Some((off, stride, rows, used)) = bmp_rows(r, length)? else {
        return Ok(Evidence::Unknown);
    };
    if stride == used {
        return Ok(Evidence::Rows);
    }
    for y in 0..rows {
        let pad = r.bytes(off + y * stride + used, (stride - used) as usize)?;
        if pad.len() as u64 != stride - used || pad.iter().any(|&byte| byte != 0) {
            return Ok(Evidence::Fail);
        }
    }
    Ok(Evidence::Pass)
}

/// At every join of a BMP without row padding the bytes after the removed run differ from the
/// row above at most half as much as the run itself does.
fn rows_better(stream: &mut Stream<'_>, layout: &[(u64, u64)], length: u64) -> io::Result<bool> {
    let mut new = View {
        stream,
        pieces: layout,
        limit: length,
    };
    let Some((off, stride, rows, _)) = bmp_rows(&mut new, length)? else {
        return Ok(false);
    };
    let k = stride.min(1 << 16);
    for i in 1..layout.len() {
        let j = layout[i].0;
        if j < off + stride || j + k > off + stride * rows {
            return Ok(false);
        }
        let mut new = View {
            stream,
            pieces: layout,
            limit: length,
        };
        let above = new.bytes(j - stride, k as usize)?;
        let after = new.bytes(j, k as usize)?;
        let mut run = vec![0; k as usize];
        let n = stream.read(to_stream(&layout[..i], j), &mut run)?;
        if above.len() as u64 != k || after.len() as u64 != k || n as u64 != k {
            return Ok(false);
        }
        let distance = |row: &[u8]| -> u64 {
            row.iter()
                .zip(&above)
                .map(|(&x, &y)| u64::from(x.abs_diff(y)))
                .sum()
        };
        if 2 * distance(&after) >= distance(&run) {
            return Ok(false);
        }
    }
    Ok(true)
}

/// IFD0 (TIFF 6.0 section 2) has 1..999 entries, ImageWidth and ImageLength, and a strip
/// (StripOffsets, StripByteCounts) or tile table of equal non-zero counts whose every entry lies
/// inside the file after the header, and every ASCII value longer than 4 bytes ends with NUL.
fn tiff_whole(r: &mut impl Reader, length: u64) -> io::Result<bool> {
    let h = r.bytes(0, 8)?;
    if h.len() < 8 || !(h.starts_with(b"II*\0") || h.starts_with(b"MM\0*")) {
        return Ok(false);
    }
    let little = h[0] == b'I';
    let short = |b: &[u8]| {
        let b = [b[0], b[1]];
        u64::from(if little {
            u16::from_le_bytes(b)
        } else {
            u16::from_be_bytes(b)
        })
    };
    let long = |b: &[u8]| {
        let b = [b[0], b[1], b[2], b[3]];
        u64::from(if little {
            u32::from_le_bytes(b)
        } else {
            u32::from_be_bytes(b)
        })
    };
    let first = long(&h[4..8]);
    if first < 8 || first + 2 > length {
        return Ok(false);
    }
    let n = short(&r.bytes(first, 2)?);
    if !(1..1000).contains(&n) || first + 2 + 12 * n > length {
        return Ok(false);
    }
    let raw = r.bytes(first + 2, 12 * n as usize)?;
    let mut tags = std::collections::BTreeMap::new();
    for entry in raw.as_chunks::<12>().0 {
        tags.insert(
            short(&entry[0..2]),
            (
                short(&entry[2..4]),
                long(&entry[4..8]),
                entry[8..12].to_vec(),
            ),
        );
    }
    if !tags.contains_key(&256) || !tags.contains_key(&257) {
        return Ok(false);
    }
    for (&tag, &(kind, count, ref field)) in &tags {
        let at = long(field);
        let (probe, expected): (u64, &[u8]) = if kind == 2 && count > 4 {
            // ASCII ends with NUL (section 2, type 2).
            (at + count - 1, b"\0")
        } else if tag == 700 && matches!(kind, 1 | 7) && count > 4 {
            // XMP: an XML packet.
            (at, b"<")
        } else if tag == 34675 && kind == 7 && count >= 128 {
            // ICC profile: 'acsp' at byte 36 (ICC.1 7.2).
            (at + 36, b"acsp")
        } else {
            continue;
        };
        if at + count > length || r.bytes(probe, expected.len())? != expected {
            return Ok(false);
        }
    }
    let mut values = |tag: u64| -> io::Result<Option<Vec<u64>>> {
        let (kind, count, field) = &tags[&tag];
        let width = match kind {
            3 => 2,
            4 => 4,
            _ => return Ok(None),
        };
        if !(1..1 << 16).contains(count) {
            return Ok(None);
        }
        let size = width * count;
        let data = if size <= 4 {
            field.clone()
        } else {
            let at = long(field);
            if at + size > length {
                return Ok(None);
            }
            let data = r.bytes(at, size as usize)?;
            if data.len() as u64 != size {
                return Ok(None);
            }
            data
        };
        Ok(Some(
            data.chunks_exact(width as usize)
                .take(*count as usize)
                .map(|b| if width == 2 { short(b) } else { long(b) })
                .collect(),
        ))
    };
    let pairs: Vec<(u64, u64)> = [(273, 279), (324, 325)]
        .into_iter()
        .filter(|(a, c)| tags.contains_key(a) && tags.contains_key(c))
        .collect();
    if pairs.is_empty() {
        return Ok(false);
    }
    for (a, c) in pairs {
        let (Some(offsets), Some(counts)) = (values(a)?, values(c)?) else {
            return Ok(false);
        };
        if offsets.len() != counts.len()
            || offsets
                .iter()
                .zip(&counts)
                .any(|(&o, &k)| o < 8 || o + k > length)
        {
            return Ok(false);
        }
    }
    Ok(true)
}

/// (type, body start, body end) of the boxes in b[p..end]; stops at one that does not fit.
fn boxes(b: &[u8], mut p: usize, end: usize) -> Vec<([u8; 4], usize, usize)> {
    let mut out = Vec::new();
    while p + 8 <= end {
        let mut size = u64::from(u32::from_be_bytes(b[p..p + 4].try_into().unwrap()));
        let kind: [u8; 4] = b[p + 4..p + 8].try_into().unwrap();
        let mut header = 8;
        if size == 1 {
            if p + 16 > end {
                break;
            }
            size = u64::from_be_bytes(b[p + 8..p + 16].try_into().unwrap());
            header = 16;
        } else if size == 0 {
            size = (end - p) as u64;
        }
        if size < header || p as u64 + size > end as u64 {
            break;
        }
        out.push((kind, p + header as usize, p + size as usize));
        p += size as usize;
    }
    out
}

fn uint(b: &[u8], p: usize, n: usize) -> Option<u64> {
    b.get(p..p + n)
        .map(|bytes| bytes.iter().fold(0u64, |acc, &x| acc << 8 | u64::from(x)))
}

/// Every `hvc1` item of the HEIF file (ISO/IEC 23008-12; `iinf` and `iloc` per ISO/IEC 14496-12
/// 8.11) is stored in the file (construction method 0) and its extents hold a chain of NAL units
/// with 4-byte lengths (ISO/IEC 14496-15) that ends exactly at the end of the last one; None when
/// the file names no such item or its tables cannot be read.
fn heif_whole(r: &mut impl Reader, length: u64) -> io::Result<Option<bool>> {
    let mut meta = None;
    let mut p = 0u64;
    while p + 8 <= length {
        let h = r.bytes(p, 16)?;
        let mut size = u64::from(u32::from_be_bytes(h[0..4].try_into().unwrap()));
        let mut header = 8;
        if size == 1 {
            if h.len() < 16 {
                return Ok(None);
            }
            size = u64::from_be_bytes(h[8..16].try_into().unwrap());
            header = 16;
        } else if size == 0 {
            size = length - p;
        }
        if size < header || p.saturating_add(size) > length {
            return Ok(None);
        }
        if &h[4..8] == b"meta" {
            meta = Some((p + header, p + size));
            break;
        }
        p += size;
    }
    let Some((a, z)) = meta.filter(|(a, z)| z - a <= 1 << 20) else {
        return Ok(None);
    };
    let b = r.bytes(a, (z - a) as usize)?;
    let mut hvc1 = std::collections::BTreeSet::new();
    let mut places = std::collections::BTreeMap::new();
    for (kind, a, z) in boxes(&b, 4, b.len()) {
        if &kind == b"iinf" && a + 4 <= z {
            let q = a + 4 + if b[a] == 0 { 2 } else { 4 };
            for (kind, a2, z2) in boxes(&b, q, z) {
                if &kind == b"infe" && a2 + 4 <= z2 && b[a2] >= 2 {
                    let w = if b[a2] == 2 { 2 } else { 4 };
                    if a2 + 4 + w + 6 <= z2 && &b[a2 + 4 + w + 2..a2 + 4 + w + 6] == b"hvc1" {
                        hvc1.insert(uint(&b, a2 + 4, w));
                    }
                }
            }
        } else if &kind == b"iloc" {
            let Some(got) = iloc(&b, a, z) else {
                return Ok(None);
            };
            places = got;
        }
    }
    if hvc1.is_empty() {
        return Ok(None);
    }
    for item in hvc1 {
        let Some((method, extents)) = item.and_then(|item| places.get(&item)) else {
            return Ok(None);
        };
        if *method != 0 || extents.is_empty() {
            return Ok(None);
        }
        let mut data = Vec::new();
        for &(o, n) in extents {
            if n == 0 || o.saturating_add(n) > length {
                return Ok(Some(false));
            }
            data.extend(r.bytes(o, n as usize)?);
        }
        let mut q = 0;
        while q < data.len() {
            if q + 5 > data.len() {
                return Ok(Some(false));
            }
            let n = u32::from_be_bytes(data[q..q + 4].try_into().unwrap()) as usize;
            if n == 0 || q + 4 + n > data.len() || data[q + 4] & 0x80 != 0 {
                return Ok(Some(false));
            }
            q += 4 + n;
        }
    }
    Ok(Some(true))
}

type Placement = (u64, Vec<(u64, u64)>);

/// item_ID: (construction method, extents) from an `iloc` box body.
fn iloc(b: &[u8], a: usize, z: usize) -> Option<std::collections::BTreeMap<u64, Placement>> {
    if a + 8 > z {
        return None;
    }
    let v = b[a];
    if v > 2 {
        return None;
    }
    let (osz, lsz, bsz) = (
        usize::from(b[a + 4] >> 4),
        usize::from(b[a + 4] & 15),
        usize::from(b[a + 5] >> 4),
    );
    let isz = if matches!(v, 1 | 2) {
        usize::from(b[a + 5] & 15)
    } else {
        0
    };
    if [osz, lsz, bsz, isz].iter().any(|x| !matches!(x, 0 | 4 | 8)) {
        return None;
    }
    let w = if v < 2 { 2 } else { 4 };
    let count = uint(b, a + 6, w)?;
    let mut q = a + 6 + w;
    let mut out = std::collections::BTreeMap::new();
    for _ in 0..count {
        let item = uint(b, q, w);
        q += w;
        let mut method = 0;
        if matches!(v, 1 | 2) {
            method = uint(b, q, 2)? & 15;
            q += 2;
        }
        q += 2;
        let base = if bsz != 0 { uint(b, q, bsz) } else { Some(0) };
        q += bsz;
        let n = uint(b, q, 2);
        q += 2;
        let (Some(item), Some(base), Some(n)) = (item, base, n) else {
            return None;
        };
        let mut extents = Vec::new();
        for _ in 0..n {
            q += isz;
            let o = if osz != 0 { uint(b, q, osz) } else { Some(0) };
            let l = if lsz != 0 {
                uint(b, q + osz, lsz)
            } else {
                Some(0)
            };
            let (Some(o), Some(l)) = (o, l) else {
                return None;
            };
            if q + osz + lsz > z {
                return None;
            }
            q += osz + lsz;
            extents.push((base.saturating_add(o), l));
        }
        out.insert(item, (method, extents));
    }
    Some(out)
}
