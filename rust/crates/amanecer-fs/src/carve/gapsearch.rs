// SPDX-License-Identifier: GPL-3.0-or-later
//! Gaps of any content inside a carved span, located by the file's own format.
//!
//! A file split into sector-aligned fragments with other data between them, carved as one run
//! from its header, holds that data. `gapfill` removes such data when it is foreign by its own
//! content (text, one repeated byte); here the data may be anything (random, compressed, part of
//! another file), and only the format locates where the file breaks and where it resumes:
//!
//! - JPEG: the first scan is Huffman-decoded (T.81 F.2.2) up to the first code no table holds,
//!   the first DC size above 11, the first block past 63 coefficients or the first marker inside
//!   an MCU; the break lies at a sector boundary at or before that byte.
//! - GIF: every image's LZW code stream (GIF89a appendix F) is decoded through its data
//!   sub-blocks up to the first code past the table, the first pixel past width x height, the
//!   first sub-block after a shorter one, or the first block that is no extension, image or
//!   trailer.
//! - TIFF: IFD0 is read at its stated offset or whole sectors past it (writers that place it after
//!   the image data); every strip, Deflate or LZW coded, must inflate or decode to exactly the
//!   bytes its rows hold (zlib's Adler-32 for Deflate, the end code for LZW, TIFF 6.0 section 13),
//!   and a strip that does not is where the file breaks.
//! - BMP (uncompressed, 8 to 32 bits) and uncompressed TIFF: each sector of the pixel rows is
//!   compared with the bytes one row above it (sum of absolute differences); a sector that
//!   differs at least twice as much as the sector before it is where the rows may break.
//!
//! From a JPEG or GIF break, every split at a sector (cluster) boundary from the break back over
//! `MAX_SPLITS` units (for JPEG from 4 bytes past it, what the failing symbol may have read) is
//! tried with every gap of 1 to `max_gap` units, as in Garfinkel's
//! bifragment gap carving (DFRWS 2007, section 5.2.1). Each join is walked on from the state of
//! the walk at its split; the joins whose walk holds furthest past the split (`CAP` bytes at the
//! most) are followed first (`DESCENTS` of them, each with an equal share of the work left), and
//! the next break is searched the same way, for at most four pieces. When the run as one piece
//! walked to an end marker, the joins that hold beyond those followed are walked to that end, with
//! a quarter of the work left, for one that passes. A TIFF strip that fails is joined at the
//! smallest whole-sector shift at which it or a later strip decodes, with the split the first
//! sector boundary at which the strips between decode. A BMP or uncompressed TIFF break is joined
//! at the gap after which the sector continues the row above most closely, kept only when it
//! differs from the row above less than half as much as every removed sector does from the row
//! above where it would lie, and the whole row after the join passes the row test of `gapfill`.
//!
//! A file is kept only when the whole of it then passes its format's check and failed it as one
//! run: a file that passes as is is never cut. The search is deterministic and charged to the
//! file's work budget (`Budget`), as the Python reference (`carve/gapsearch.py`) charges it.

use super::gapfill::{self, Evidence};
use super::validate::{self, Reader, ScanTables, Verdict};
use super::{Budget, Join, Level, Signature, Stream, View, JOIN_COST};
use std::io;
use std::rc::Rc;

pub(super) const FAMILIES: &[&str] = &["jpeg", "gif", "bmp", "tiff"];
/// Units before a break where a split is tried.
const MAX_SPLITS: usize = 8;
/// Bytes a join must hold past its split to rank with the best.
const CAP: u64 = 4096;
/// Joins followed from one break.
const DESCENTS: usize = 4;
const MAX_PIECES: usize = 4;
/// Charged for every join tried, besides the bytes its walk covers.
const TRY_COST: u64 = 1024;
/// JPEG scan data decoded per read.
const WINDOW: u64 = 1 << 20;
/// An MCU of at most 10 blocks never takes more bytes than this.
const MARGIN: u64 = 4096;
/// Checkpoints kept this far before where a walk stops.
const KEEP: u64 = 1 << 20;
/// Strips after a failing one in which a TIFF's shift is looked for.
const NEXT_STRIPS: usize = 8;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Status {
    Pass,
    Fail,
    Held,
    Stop,
}

#[derive(Clone)]
struct GifState {
    p: u64,
    left: u64,
    acc: u64,
    have: u32,
    out: u64,
    want: u64,
    mcs: u32,
    /// Size of the image's first data sub-block; -1 after a shorter one.
    bs: i32,
    frames: u64,
    size: u32,
    next: usize,
    prev: Option<usize>,
    /// None: a fresh table (just after a clear code).
    lens: Option<Rc<Vec<u32>>>,
    done: bool,
}

#[derive(Clone)]
enum State {
    Jpeg {
        pos: u64,
        bit: u32,
        mcu: u64,
        head: Rc<ScanTables>,
    },
    Gif(GifState),
}

type Checkpoint = (u64, State);
type Layout = Vec<(u64, u64)>;

/// `Pass`: the format's walk reached the end of the file at `at`; `Fail`: it breaks at logical
/// offset `at`; `Held`: no break before `at`, the cap. `cks`: states sorted by key, each reading no
/// byte at or after its key.
struct Walk {
    status: Status,
    at: u64,
    cks: Vec<Checkpoint>,
}

impl Walk {
    fn new(status: Status, at: u64, cks: Vec<Checkpoint>) -> Self {
        Self { status, at, cks }
    }

    /// The last checkpoint that reads nothing at or after `s`.
    fn resume(&self, s: u64) -> Option<Checkpoint> {
        let i = self.cks.partition_point(|(key, _)| *key <= s);
        i.checked_sub(1).map(|i| self.cks[i].clone())
    }
}

/// The checkpoints from `KEEP` bytes before `at` on, and the last one before that.
fn trim(cks: &mut Vec<Checkpoint>, at: u64) {
    let i = cks.partition_point(|(key, _)| *key < at.saturating_sub(KEEP));
    cks.drain(..i.saturating_sub(1));
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Family {
    Jpeg,
    Gif,
}

/// The file at stream offset `start` with gaps removed. `verdict`: the walk of the whole run (None
/// when it did not parse).
#[allow(clippy::too_many_arguments)]
pub(super) fn search(
    stream: &mut Stream<'_>,
    sig: Signature,
    start: u64,
    verdict: Option<&Verdict>,
    limit: u64,
    unit: u64,
    max_gap: u64,
    work: &mut Budget,
) -> io::Result<Option<Join>> {
    let family = sig.name;
    if !FAMILIES.contains(&family) || verdict.is_some_and(|v| v.level == Level::Checked) {
        return Ok(None);
    }
    if family == "tiff" {
        return tiff(stream, sig, start, unit, max_gap, work);
    }
    let Some(v) = verdict else {
        return Ok(None);
    };
    let origin = [(0, start)];
    if family == "bmp" {
        if v.level != Level::Structure {
            return Ok(None);
        }
        let mut r = View {
            stream,
            pieces: &origin,
            limit,
        };
        let Some((off, stride, rows, _)) = gapfill::bmp_rows(&mut r, v.length)? else {
            return Ok(None);
        };
        work.charge(JOIN_COST.saturating_add(v.length));
        if gapfill::bmp_whole(&mut r, v.length)? == Evidence::Pass {
            return Ok(None);
        }
        return rows_search(
            stream, sig, start, unit, max_gap, work, off, stride, rows, None,
        );
    }
    let kind = if family == "jpeg" {
        let mut r = View {
            stream,
            pieces: &origin,
            limit,
        };
        if matches!(jpeg_head(&mut r)?, Head::Unread) {
            return Ok(None);
        }
        Family::Jpeg
    } else {
        Family::Gif
    };
    let first = walk(
        kind,
        &mut View {
            stream,
            pieces: &origin,
            limit,
        },
        None,
        limit,
        u64::MAX,
    )?;
    work.charge(TRY_COST.saturating_add(first.at));
    if first.status != Status::Fail {
        return Ok(None);
    }
    if v.level == Level::Structure {
        work.charge(JOIN_COST.saturating_add(v.length));
        let mut r = View {
            stream,
            pieces: &origin,
            limit: v.length,
        };
        if gapfill::evidence(family, &mut r, v)? != Evidence::Fail {
            return Ok(None);
        }
    }
    let end = (v.level == Level::Structure).then(|| start + v.length);
    level(stream, sig, kind, &origin, &first, unit, max_gap, work, end)
}

fn walk(
    kind: Family,
    r: &mut impl Reader,
    ck: Option<&Checkpoint>,
    cap: u64,
    stop: u64,
) -> io::Result<Walk> {
    match kind {
        Family::Jpeg => {
            let mut w = jpeg_walk(r, ck, cap)?;
            trim(&mut w.cks, w.at);
            Ok(w)
        }
        Family::Gif => gif_walk(r, ck, cap, stop),
    }
}

/// The state a candidate join resumes from at split `s`: for JPEG the last MCU start before it,
/// for GIF the state whose next byte is `s`, walked from the last checkpoint before it.
fn at_split(
    kind: Family,
    r: &mut impl Reader,
    res: &Walk,
    s: u64,
    work: &mut Budget,
) -> io::Result<Option<Checkpoint>> {
    let ck = res.resume(s);
    if kind == Family::Jpeg {
        return Ok(ck);
    }
    let Some(ck) = ck else {
        return Ok(None);
    };
    let w = gif_walk(r, Some(&ck), r.limit(), s)?;
    work.charge(s.saturating_sub(ck.0));
    Ok(Some(if w.status == Status::Stop {
        w.cks.last().expect("the state at the split").clone()
    } else {
        ck
    }))
}

/// Joins after the break of walk `res` over `pieces`: the first layout whose whole file passes.
#[allow(clippy::too_many_arguments)]
fn level(
    stream: &mut Stream<'_>,
    sig: Signature,
    kind: Family,
    pieces: &[(u64, u64)],
    res: &Walk,
    unit: u64,
    max_gap: u64,
    work: &mut Budget,
    end: Option<u64>,
) -> io::Result<Option<Join>> {
    let (lo, so) = *pieces.last().expect("a first piece");
    let base = so - lo;
    let mut splits = Vec::new();
    // A JPEG walk that fails at a byte read the symbol there and up to 4 bytes after it.
    let reach = if kind == Family::Jpeg { 4 } else { 0 };
    let Some(mut s) = ((base + res.at + reach) / unit * unit).checked_sub(base) else {
        return Ok(None);
    };
    while s > lo && splits.len() < MAX_SPLITS {
        splits.push(s);
        s = match s.checked_sub(unit) {
            Some(s) => s,
            None => break,
        };
    }
    let old_limit = sig.limit.min(stream.size - so + lo);
    let mut cks = Vec::new();
    for &s in &splits {
        let mut old = View {
            stream,
            pieces,
            limit: old_limit,
        };
        cks.push(at_split(kind, &mut old, res, s, work)?);
    }
    let mut ranked = Vec::new();
    for g in 1..=max_gap {
        for (i, &s) in splits.iter().enumerate() {
            if work.spent() {
                return Ok(None);
            }
            let at = base + s + g * unit;
            if at >= stream.size {
                continue;
            }
            let mut cand = pieces.to_vec();
            cand.push((s, at));
            let limit = sig.limit.min(stream.size - at + s);
            let ck = cks[i].as_ref();
            let w = walk_or_fail(
                kind,
                &mut View {
                    stream,
                    pieces: &cand,
                    limit,
                },
                ck,
                limit.min(s + CAP),
                s,
            )?;
            work.charge(TRY_COST + w.at.saturating_sub(ck.map_or(0, |c| c.0)));
            if w.status == Status::Pass {
                if let Some(join) = whole(stream, sig, &cand, work, None)? {
                    return Ok(Some(join));
                }
                continue;
            }
            let progress = if w.status == Status::Held {
                CAP
            } else {
                CAP.min(w.at.saturating_sub(s))
            };
            if progress > 0 {
                ranked.push((progress, g, s, cand, i, limit, w.status == Status::Held));
            }
        }
    }
    ranked.sort_by_key(|&(progress, g, s, ..)| {
        (std::cmp::Reverse(progress), g, std::cmp::Reverse(s))
    });
    if let Some(end) = end.filter(|_| ranked.len() > DESCENTS) {
        // The file's end is known (the run walked to an end marker): the joins that hold beyond
        // those followed are walked to it, with a quarter of the work left, for one that passes.
        let part = work.0 / 4;
        let mut share = Budget(part);
        for t in ranked[DESCENTS..].iter().filter(|t| t.6) {
            if share.spent() {
                break;
            }
            let (s, k, limit) = (t.2, t.4, t.5);
            let (last, source) = *t.3.last().expect("a join");
            let Some(stop) = (end + last).checked_sub(source).filter(|&stop| stop > s) else {
                continue;
            };
            let ck = cks[k].as_ref();
            let w = walk_or_fail(
                kind,
                &mut View {
                    stream,
                    pieces: &t.3,
                    limit,
                },
                ck,
                limit.min(stop),
                s,
            )?;
            share.charge(TRY_COST + w.at.saturating_sub(ck.map_or(0, |c| c.0)));
            if w.status == Status::Pass {
                if let Some(join) = whole(stream, sig, &t.3, &mut share, None)? {
                    work.charge(part - share.0);
                    return Ok(Some(join));
                }
            }
        }
        work.charge(part - share.0);
    }
    ranked.truncate(DESCENTS);
    let n = ranked.len() as u64;
    for (i, (_, _, s, cand, k, limit, _)) in ranked.into_iter().enumerate() {
        if work.spent() {
            return Ok(None);
        }
        // Each join followed may spend an equal share of what is left.
        let part = work.0 / (n - i as u64);
        let mut share = Budget(part);
        let ck = cks[k].as_ref();
        let w = walk_or_fail(
            kind,
            &mut View {
                stream,
                pieces: &cand,
                limit,
            },
            ck,
            limit,
            s,
        )?;
        share.charge(TRY_COST + w.at.saturating_sub(ck.map_or(0, |c| c.0)));
        let got = if w.status == Status::Pass {
            whole(stream, sig, &cand, &mut share, None)?
        } else if w.status == Status::Fail && w.at > s && cand.len() < MAX_PIECES {
            level(stream, sig, kind, &cand, &w, unit, max_gap, &mut share, end)?
        } else {
            None
        };
        work.charge(part - share.0);
        if got.is_some() {
            return Ok(got);
        }
    }
    Ok(None)
}

fn walk_or_fail(
    kind: Family,
    r: &mut impl Reader,
    ck: Option<&Checkpoint>,
    cap: u64,
    s: u64,
) -> io::Result<Walk> {
    walk(kind, r, ck, cap, u64::MAX).map(|w| {
        if w.status == Status::Stop {
            Walk::new(Status::Fail, s, Vec::new())
        } else {
            w
        }
    })
}

type Check<'c> = &'c mut dyn FnMut(&mut View<'_, '_>, &Verdict) -> io::Result<bool>;

/// The join when the file read through `pieces` validates whole and passes its family's check
/// (`check` for TIFF, `gapfill::evidence` otherwise).
fn whole(
    stream: &mut Stream<'_>,
    sig: Signature,
    pieces: &[(u64, u64)],
    work: &mut Budget,
    check: Option<Check<'_>>,
) -> io::Result<Option<Join>> {
    let (lo, so) = *pieces.last().expect("a first piece");
    let limit = sig.limit.min(stream.size.saturating_sub(so) + lo);
    if limit <= lo {
        return Ok(None);
    }
    let result = validate::validate(
        sig.name,
        &mut View {
            stream,
            pieces,
            limit,
        },
    )?;
    work.spend(result.as_ref(), lo);
    let Some(w) = result.filter(|w| w.level.verified() && w.length != 0 && w.length > lo) else {
        return Ok(None);
    };
    work.charge(JOIN_COST.saturating_add(w.length));
    let ok = if let Some(check) = check {
        let mut r = View {
            stream,
            pieces,
            limit: w.length,
        };
        check(&mut r, &w)?
    } else {
        let mut r = View {
            stream,
            pieces,
            limit: w.length,
        };
        match gapfill::evidence(sig.name, &mut r, &w)? {
            Evidence::Pass => true,
            Evidence::Rows => match gapfill::bmp_rows(&mut r, w.length)? {
                Some((off, stride, rows, _)) => {
                    rows_hold(stream, pieces, w.length, off, stride, rows)?
                }
                None => false,
            },
            _ => false,
        }
    };
    Ok(ok.then(|| Join {
        verdict: w,
        pieces: pieces.to_vec(),
    }))
}

// ---------------------------------------------------------------- JPEG

enum Head {
    Tables(ScanTables),
    /// Where the marker segments before the first scan break.
    Break(u64),
    /// Nothing this decoder reads (progressive, no frame size).
    Unread,
}

fn jpeg_head(r: &mut impl Reader) -> io::Result<Head> {
    let head = r.bytes(0, 1 << 18)?;
    match validate::scan_tables(&head) {
        Some(Some(tables)) => return Ok(Head::Tables(tables)),
        Some(None) => return Ok(Head::Unread),
        None => {}
    }
    let mut p = 2u64;
    while p < 1 << 18 {
        let m = r.bytes(p, 4)?;
        if m.len() < 4 || m[0] != 0xff {
            return Ok(Head::Break(p));
        }
        let t = m[1];
        if t == 0xff {
            p += 1;
            continue;
        }
        let n = u64::from(u16::from_be_bytes([m[2], m[3]]));
        if matches!(t, 0x00 | 0x01 | 0xd8 | 0xd9) || (0xd0..=0xd7).contains(&t) || n < 2 {
            return Ok(Head::Break(p));
        }
        if matches!(t, 0xc2 | 0xc3) || (0xc5..=0xcf).contains(&t) && !matches!(t, 0xc8 | 0xcc) {
            return Ok(Head::Unread);
        }
        if t == 0xda {
            return Ok(Head::Break(p));
        }
        p += 2 + n;
    }
    Ok(Head::Unread)
}

fn jpeg_walk(r: &mut impl Reader, ck: Option<&Checkpoint>, cap: u64) -> io::Result<Walk> {
    let (mut pos, mut bit, mut mcu, head) = match ck {
        None => match jpeg_head(r)? {
            Head::Tables(tables) => (tables.start, 0u32, 0u64, Rc::new(tables)),
            Head::Break(at) => return Ok(Walk::new(Status::Fail, at, Vec::new())),
            Head::Unread => return Ok(Walk::new(Status::Fail, 0, Vec::new())),
        },
        Some((
            _,
            State::Jpeg {
                pos,
                bit,
                mcu,
                head,
            },
        )) => (*pos, *bit, *mcu, head.clone()),
        Some(_) => return Ok(Walk::new(Status::Fail, 0, Vec::new())),
    };
    let (total, dri) = (head.mcus, head.interval);
    let end = cap.min(r.limit());
    let mut cks: Vec<Checkpoint> = Vec::new();
    loop {
        if pos >= end {
            let status = if end < r.limit() {
                Status::Held
            } else {
                Status::Fail
            };
            return Ok(Walk::new(status, end, cks));
        }
        let want = mcu
            .checked_div(dri)
            .map_or(total, |done| total.min((done + 1) * dri));
        let span = WINDOW.min(end - pos);
        // A window that reaches the cap reads `MARGIN` bytes past it, so the MCUs that start
        // before the cap decode whole.
        let ext = if pos + span >= end && end < r.limit() {
            span + MARGIN
        } else {
            span
        };
        let raw = r.bytes(pos, ext as usize + 1)?;
        let short = (raw.len() as u64) < ext;
        let n = raw.len().min(ext as usize);
        let mut seg = Vec::with_capacity(n);
        let mut stuffs: Vec<u64> = Vec::new();
        let mut i = 0usize;
        let mut marker: Option<usize> = None;
        loop {
            let Some(j) = raw[i.min(n)..n]
                .iter()
                .position(|&b| b == 0xff)
                .map(|k| i + k)
            else {
                if i < n {
                    seg.extend_from_slice(&raw[i..n]);
                }
                break;
            };
            if j + 1 >= raw.len() {
                // The last byte there is: data, not a marker.
                seg.extend_from_slice(&raw[i..=j]);
                break;
            }
            if raw[j + 1] == 0 {
                seg.extend_from_slice(&raw[i..=j]);
                stuffs.push(seg.len() as u64);
                i = j + 2;
                if i >= n {
                    break;
                }
                continue;
            }
            seg.extend_from_slice(&raw[i..j]);
            marker = Some(j);
            break;
        }
        let reaches = short || pos + span >= end;
        let fin = marker.is_some() || short || reaches && end >= r.limit();
        let (status, used, done, marks) = mcus(&seg, bit, &head.blocks, mcu, want, fin);
        mcu = done;
        let at = |u: u64| {
            let k = u >> 3;
            pos + k + stuffs.partition_point(|&x| x <= k) as u64
        };
        trim(&mut cks, pos);
        for (u, m) in marks {
            let key = at(u) + u64::from(u & 7 != 0);
            cks.push((
                key,
                State::Jpeg {
                    pos: at(u),
                    bit: (u & 7) as u32,
                    mcu: m,
                    head: head.clone(),
                },
            ));
        }
        let marker_at = marker.map(|m| pos + m as u64);
        match status {
            Status::Fail => {
                let at = match used {
                    Some(u) => at(u),
                    None => marker_at.unwrap_or(pos + n as u64),
                };
                return Ok(Walk::new(Status::Fail, at, cks));
            }
            Status::Held => {
                let u = used.expect("an MCU start");
                if reaches {
                    return Ok(Walk::new(Status::Held, at(u), cks));
                }
                (pos, bit) = (at(u), (u & 7) as u32);
                continue;
            }
            _ => {}
        }
        let Some(first) = marker_at else {
            return Ok(Walk::new(Status::Fail, at(used.expect("the end")), cks));
        };
        let mut m = first;
        while r.bytes(m + 1, 1)? == [0xff] {
            // Fill bytes before a marker (B.1.1.2).
            m += 1;
        }
        if mcu == total {
            return Ok(Walk::new(Status::Pass, first, cks));
        }
        let expect = 0xd0 + ((mcu / dri - 1) % 8) as u8;
        if r.bytes(m + 1, 1)? != [expect] {
            return Ok(Walk::new(Status::Fail, first, cks));
        }
        (pos, bit) = (m + 2, 0);
    }
}

/// Decode MCUs from bit `bit` of `seg` (stuffing removed; bits past its end read as 1-bits) until
/// `want` are done: (status, bit offset, MCUs done, checkpoints as (bit offset, MCU)). `Fail`: at
/// that bit offset, or at the marker that ends `seg` when it is None. `Held`: `seg` is not final
/// and the next MCU may need bytes past it (its start). `Pass`: `want` reached with less than a
/// byte of 1-bits left in a final `seg`.
#[allow(clippy::type_complexity)]
fn mcus(
    seg: &[u8],
    bit: u32,
    blocks: &[(Vec<u16>, Vec<u16>)],
    mut mcu: u64,
    want: u64,
    fin: bool,
) -> (Status, Option<u64>, u64, Vec<(u64, u64)>) {
    let n = seg.len();
    let nbits = n as u64 * 8;
    let byte = |i: usize| seg.get(i).copied().unwrap_or(0xff);
    let word = |i: usize| {
        u64::from(u32::from_be_bytes([
            byte(i),
            byte(i + 1),
            byte(i + 2),
            byte(i + 3),
        ]))
    };
    let mut used = u64::from(bit);
    let mut marks = Vec::new();
    let mut acc = word(0) & ((1u64 << (32 - bit)) - 1);
    let mut have = 32 - bit;
    let mut i = 4usize;
    let stop = if fin {
        nbits as i64
    } else {
        nbits as i64 - (MARGIN * 8) as i64
    };
    let fail_at = |used: u64| if used < nbits { Some(used) } else { None };
    while mcu < want {
        if fin && used as i64 > stop {
            return (Status::Fail, None, mcu, marks);
        }
        if !fin && used as i64 >= stop {
            return (Status::Held, Some(used), mcu, marks);
        }
        marks.push((used, mcu));
        for (dc, ac) in blocks {
            if have < 32 {
                acc = (acc & ((1u64 << have) - 1)) << 32 | word(i);
                i += 4;
                have += 32;
            }
            let e = dc[((acc >> (have - 16)) & 0xffff) as usize];
            if e == 0 || (e & 255) > 11 {
                return (Status::Fail, fail_at(used), mcu, marks);
            }
            let s = u32::from(e & 255);
            have -= u32::from(e >> 8) + s;
            used += u64::from(u32::from(e >> 8) + s);
            let mut k = 1;
            while k < 64 {
                if have < 32 {
                    acc = (acc & ((1u64 << have) - 1)) << 32 | word(i);
                    i += 4;
                    have += 32;
                }
                let e = ac[((acc >> (have - 16)) & 0xffff) as usize];
                if e == 0 {
                    return (Status::Fail, fail_at(used), mcu, marks);
                }
                let rs = e & 255;
                let s = u32::from(rs & 15);
                if s == 0 {
                    have -= u32::from(e >> 8);
                    used += u64::from(e >> 8);
                    if rs != 0xf0 {
                        break;
                    }
                    k += 16;
                } else {
                    k += rs >> 4;
                    if k > 63 {
                        return (Status::Fail, fail_at(used), mcu, marks);
                    }
                    have -= u32::from(e >> 8) + s;
                    used += u64::from(u32::from(e >> 8) + s);
                    k += 1;
                }
            }
            if k > 64 {
                return (Status::Fail, fail_at(used), mcu, marks);
            }
        }
        mcu += 1;
    }
    if used > nbits {
        return (Status::Fail, None, mcu, marks);
    }
    let left = nbits - used;
    if !fin
        || left >= 8
        || left != 0 && u64::from(seg[n - 1]) & ((1 << left) - 1) != (1 << left) - 1
    {
        return (Status::Fail, Some(used), mcu, marks);
    }
    (Status::Pass, Some(used), mcu, marks)
}

// ---------------------------------------------------------------- GIF

fn gif_walk(r: &mut impl Reader, ck: Option<&Checkpoint>, cap: u64, stop: u64) -> io::Result<Walk> {
    let mut cks = Vec::new();
    let end = cap.min(r.limit());
    let ended = |end: u64, limit: u64| {
        if end < limit {
            Status::Held
        } else {
            Status::Fail
        }
    };
    let (mut p, mut frames, mut img) = match ck {
        None => {
            let h = r.bytes(0, 13)?;
            if h.len() < 13 || !(h.starts_with(b"GIF87a") || h.starts_with(b"GIF89a")) {
                return Ok(Walk::new(Status::Fail, 0, cks));
            }
            let table = if h[10] & 0x80 != 0 {
                3u64 << ((h[10] & 7) + 1)
            } else {
                0
            };
            (13 + table, 0u64, None)
        }
        Some((_, State::Gif(state))) => (state.p, state.frames, Some(state.clone())),
        Some(_) => return Ok(Walk::new(Status::Fail, 0, cks)),
    };
    loop {
        let state = match img.take() {
            Some(state) => state,
            None => {
                if p >= end {
                    return Ok(Walk::new(ended(end, r.limit()), end, cks));
                }
                let t = r.bytes(p, 1)?;
                if t == b";" {
                    return Ok(if frames > 0 {
                        Walk::new(Status::Pass, p + 1, cks)
                    } else {
                        Walk::new(Status::Fail, p, cks)
                    });
                }
                if t == b"!" {
                    p += 2;
                    loop {
                        if p >= end {
                            return Ok(Walk::new(ended(end, r.limit()), end, cks));
                        }
                        let b = r.bytes(p, 1)?;
                        let Some(&b) = b.first() else {
                            return Ok(Walk::new(Status::Fail, p, cks));
                        };
                        p += 1 + u64::from(b);
                        if b == 0 {
                            break;
                        }
                    }
                    continue;
                }
                if t != b"," {
                    return Ok(Walk::new(Status::Fail, p, cks));
                }
                let d = r.bytes(p, 11)?;
                if d.len() < 11 {
                    return Ok(Walk::new(Status::Fail, p, cks));
                }
                let w = u64::from(u16::from_le_bytes([d[5], d[6]]));
                let h = u64::from(u16::from_le_bytes([d[7], d[8]]));
                let flags = d[9];
                p += 10
                    + if flags & 0x80 != 0 {
                        3u64 << ((flags & 7) + 1)
                    } else {
                        0
                    };
                let b = r.bytes(p, 1)?;
                let Some(&mcs) = b.first().filter(|&&b| (2..=8).contains(&b)) else {
                    return Ok(Walk::new(Status::Fail, p, cks));
                };
                p += 1;
                frames += 1;
                GifState {
                    p,
                    left: 0,
                    acc: 0,
                    have: 0,
                    out: 0,
                    want: w * h,
                    mcs: u32::from(mcs),
                    bs: 0,
                    frames,
                    size: 0,
                    next: 0,
                    prev: None,
                    lens: None,
                    done: false,
                }
            }
        };
        match gif_image(r, state, end, stop, &mut cks)? {
            (None, at) => p = at,
            (Some(status), at) => return Ok(Walk::new(status, at, cks)),
        }
    }
}

/// Decode one image's data sub-blocks from `state`: (None, offset after its block terminator)
/// when it holds exactly its pixels, else (status, offset); `Stop` with the state pushed to `cks`
/// when the next byte to read is `stop`.
fn gif_image(
    r: &mut impl Reader,
    state: GifState,
    end: u64,
    stop: u64,
    cks: &mut Vec<Checkpoint>,
) -> io::Result<(Option<Status>, u64)> {
    let GifState {
        mut p,
        mut left,
        mut acc,
        mut have,
        mut out,
        want,
        mcs,
        mut bs,
        frames,
        mut size,
        mut next,
        mut prev,
        lens,
        mut done,
    } = state;
    let clear = 1usize << mcs;
    let eoi = clear + 1;
    let mut lens = match lens {
        None => {
            (size, next, prev) = (mcs + 1, eoi + 1, None);
            let mut l = vec![0u32; 4096];
            l[..clear].fill(1);
            l
        }
        Some(l) => l.as_ref().clone(),
    };
    macro_rules! snapshot {
        ($fresh:expr) => {{
            let lens = if $fresh {
                None
            } else {
                Some(Rc::new(lens.clone()))
            };
            cks.push((
                p,
                State::Gif(GifState {
                    p,
                    left,
                    acc,
                    have,
                    out,
                    want,
                    mcs,
                    bs,
                    frames,
                    size,
                    next,
                    prev,
                    lens,
                    done: if $fresh { false } else { done },
                }),
            ));
        }};
    }
    let ended = |limit: u64| {
        if end < limit {
            Status::Held
        } else {
            Status::Fail
        }
    };
    loop {
        if left == 0 {
            if p == stop {
                snapshot!(false);
                return Ok((Some(Status::Stop), p));
            }
            if p >= end {
                return Ok((Some(ended(r.limit())), end));
            }
            let b = r.bytes(p, 1)?;
            let Some(&b) = b.first() else {
                return Ok((Some(Status::Fail), p));
            };
            p += 1;
            if b == 0 {
                return Ok(if done || out == want {
                    (None, p)
                } else {
                    (Some(Status::Fail), p - 1)
                });
            }
            if bs < 0 {
                return Ok((Some(Status::Fail), p - 1));
            }
            if bs == 0 {
                bs = i32::from(b);
            } else if i32::from(b) != bs {
                // A shorter sub-block is the image's last.
                bs = -1;
            }
            left = u64::from(b);
        }
        let n = if p < stop && stop < p + left {
            stop - p
        } else {
            left
        };
        let chunk = r.bytes(p, n as usize)?;
        if (chunk.len() as u64) < n {
            return Ok((Some(Status::Fail), p + chunk.len() as u64));
        }
        if done {
            p += n;
            left -= n;
            if p == stop {
                snapshot!(false);
                return Ok((Some(Status::Stop), p));
            }
            continue;
        }
        for &x in &chunk {
            p += 1;
            left -= 1;
            acc |= u64::from(x) << have;
            have += 8;
            while have >= size {
                let code = (acc & ((1u64 << size) - 1)) as usize;
                acc >>= size;
                have -= size;
                if code == clear {
                    (size, next, prev) = (mcs + 1, eoi + 1, None);
                    snapshot!(true);
                    continue;
                }
                if code == eoi {
                    if out != want {
                        return Ok((Some(Status::Fail), p));
                    }
                    done = true;
                    break;
                }
                match prev {
                    None => {
                        if code > clear {
                            return Ok((Some(Status::Fail), p));
                        }
                        out += 1;
                    }
                    Some(before) => {
                        let k = if code < next {
                            lens[code]
                        } else if code == next {
                            lens[before] + 1
                        } else {
                            return Ok((Some(Status::Fail), p));
                        };
                        if next < 4096 {
                            lens[next] = lens[before] + 1;
                            next += 1;
                            if next == 1 << size && size < 12 {
                                size += 1;
                            }
                        }
                        out += u64::from(k);
                    }
                }
                if out > want {
                    return Ok((Some(Status::Fail), p));
                }
                prev = Some(code);
            }
            if done {
                break;
            }
        }
        if done {
            let skip = if p < stop && stop < p + left {
                stop - p
            } else {
                left
            };
            p += skip;
            left -= skip;
        }
        if p == stop {
            snapshot!(false);
            return Ok((Some(Status::Stop), p));
        }
    }
}

// ---------------------------------------------------------------- rows (BMP, TIFF)

fn distance(a: &[u8], b: &[u8]) -> u64 {
    a.iter()
        .zip(b)
        .map(|(&x, &y)| u64::from(x.abs_diff(y)))
        .sum()
}

/// Sum of absolute differences between the unit at logical `x` and the bytes one row above.
fn row_cost(r: &mut impl Reader, x: u64, stride: u64, unit: u64) -> io::Result<Option<u64>> {
    let a = r.bytes(x, unit as usize)?;
    let b = r.bytes(x - stride, unit as usize)?;
    Ok((a.len() as u64 == unit && b.len() as u64 == unit).then(|| distance(&a, &b)))
}

fn read(stream: &mut Stream<'_>, at: u64, n: u64) -> io::Result<Vec<u8>> {
    let mut buf = vec![0; n as usize];
    let got = stream.read(at, &mut buf)?;
    buf.truncate(got);
    Ok(buf)
}

/// Joins in the pixel rows `[off, off + stride * rows)` of the file at `start`: at a unit that
/// differs from the row above at least twice as much as the unit before it, the gap after which
/// the unit continues the row above most closely.
#[allow(clippy::too_many_arguments)]
fn rows_search(
    stream: &mut Stream<'_>,
    sig: Signature,
    start: u64,
    unit: u64,
    max_gap: u64,
    work: &mut Budget,
    off: u64,
    stride: u64,
    rows: u64,
    tiff_rows: Option<()>,
) -> io::Result<Option<Join>> {
    let end = off.saturating_add(stride.saturating_mul(rows));
    let mut pieces = vec![(0, start)];
    let mut x = off + stride;
    x += (unit - (start + x) % unit) % unit;
    let mut prev: Option<u64> = None;
    while x + unit <= end && !work.spent() {
        let (lo, so) = *pieces.last().expect("a first piece");
        let limit = stream.size - so + lo;
        let Some(mut cur) = row_cost(
            &mut View {
                stream,
                pieces: &pieces,
                limit,
            },
            x,
            stride,
            unit,
        )?
        else {
            return Ok(None);
        };
        work.charge(2 * unit);
        if prev.is_some_and(|prev| cur >= 2 * prev) && cur > 0 && pieces.len() < MAX_PIECES {
            if let Some((mut new, mut best)) =
                row_join(stream, &pieces, x, cur, stride, unit, max_gap, work)?
            {
                // The rows may break one unit later, the unit at `x` being the file's own: a
                // join there that resumes elsewhere wins when its removed bytes fit the row
                // above at least twice as much worse, relative to the join, as those of the
                // join at `x`.
                let next = row_cost(
                    &mut View {
                        stream,
                        pieces: &pieces,
                        limit,
                    },
                    x + unit,
                    stride,
                    unit,
                )?;
                work.charge(2 * unit);
                if let Some(next) = next {
                    if let Some((later, cost)) =
                        row_join(stream, &pieces, x + unit, next, stride, unit, max_gap, work)?
                    {
                        let resumes = |layout: &[(u64, u64)]| layout.last().expect("a join").1;
                        if resumes(&later) != resumes(&new) + unit && next * best > 2 * cur * cost {
                            x += unit;
                            (new, best) = (later, cost);
                        }
                    }
                }
                pieces = new;
                cur = best;
            }
        }
        prev = Some(cur);
        x += unit;
    }
    if pieces.len() == 1 || work.spent() {
        return Ok(None);
    }
    if tiff_rows.is_none() {
        return whole(stream, sig, &pieces, work, None);
    }
    let layout = pieces.clone();
    whole_rows(stream, sig, &pieces, work, &layout, off, stride, rows)
}

/// `whole` with the row test of `rows_hold` as the check (uncompressed TIFF).
#[allow(clippy::too_many_arguments)]
fn whole_rows(
    stream: &mut Stream<'_>,
    sig: Signature,
    pieces: &[(u64, u64)],
    work: &mut Budget,
    layout: &[(u64, u64)],
    off: u64,
    stride: u64,
    rows: u64,
) -> io::Result<Option<Join>> {
    let (lo, so) = *pieces.last().expect("a first piece");
    let limit = sig.limit.min(stream.size.saturating_sub(so) + lo);
    if limit <= lo {
        return Ok(None);
    }
    let result = validate::validate(
        sig.name,
        &mut View {
            stream,
            pieces,
            limit,
        },
    )?;
    work.spend(result.as_ref(), lo);
    let Some(w) = result.filter(|w| w.level.verified() && w.length != 0 && w.length > lo) else {
        return Ok(None);
    };
    work.charge(JOIN_COST.saturating_add(w.length));
    let ok = rows_hold(stream, layout, w.length, off, stride, rows)?;
    Ok(ok.then(|| Join {
        verdict: w,
        pieces: pieces.to_vec(),
    }))
}

/// The pieces with a join at `x` and its cost, for the gap whose next unit differs least from the
/// row above `x`, when that is less than half the difference of every unit it removes from the
/// row above where it would lie, and the whole row after the join continues the row above.
#[allow(clippy::too_many_arguments)]
fn row_join(
    stream: &mut Stream<'_>,
    pieces: &[(u64, u64)],
    x: u64,
    cur: u64,
    stride: u64,
    unit: u64,
    max_gap: u64,
    work: &mut Budget,
) -> io::Result<Option<(Layout, u64)>> {
    let (lo, so) = *pieces.last().expect("a first piece");
    let p = so + x - lo;
    let mut best: Option<(u64, u64)> = None;
    let gaps = max_gap.min(((stream.size - p) / unit).saturating_sub(1));
    for g in 1..=gaps {
        let mut cand = pieces.to_vec();
        cand.push((x, p + g * unit));
        let limit = stream.size - p - g * unit + x;
        let c = row_cost(
            &mut View {
                stream,
                pieces: &cand,
                limit,
            },
            x,
            stride,
            unit,
        )?;
        work.charge(2 * unit);
        if let Some(c) = c {
            if best.is_none_or(|(b, _)| c < b) {
                best = Some((c, g));
            }
        }
    }
    let Some((best, bg)) = best.filter(|&(b, _)| 2 * b < cur) else {
        return Ok(None);
    };
    let old_limit = stream.size - so + lo;
    // A removed unit is no row of the image: it differs from the bytes one row above where it
    // would lie (as the file reads with the join) more than twice as much as the join does.
    let mut new = pieces.to_vec();
    new.push((x, p + bg * unit));
    let new_limit = stream.size - p - bg * unit + x;
    for j in 0..bg {
        let a = read(stream, p + j * unit, unit)?;
        let b = View {
            stream,
            pieces: &new,
            limit: new_limit,
        }
        .bytes(x + j * unit - stride, unit as usize)?;
        work.charge(2 * unit);
        if a.len() as u64 != unit || b.len() as u64 != unit || 2 * best >= distance(&a, &b) {
            return Ok(None);
        }
    }
    // The whole row after the join continues the row above, as `rows_hold` judges it.
    let k = stride.min(1 << 16);
    let above = View {
        stream,
        pieces,
        limit: old_limit,
    }
    .bytes(x - stride, k as usize)?;
    let after = View {
        stream,
        pieces: &new,
        limit: new_limit,
    }
    .bytes(x, k as usize)?;
    let run = read(stream, p, k)?;
    work.charge(3 * k);
    if above.len() as u64 != k
        || after.len() as u64 != k
        || run.len() as u64 != k
        || 2 * distance(&after, &above) >= distance(&run, &above)
    {
        return Ok(None);
    }
    Ok(Some((new, best)))
}

/// At every join the row of bytes after it differs from the row above at most half as much as
/// the removed bytes at the join do (the row test of `gapfill` for BMP, any row layout).
fn rows_hold(
    stream: &mut Stream<'_>,
    pieces: &[(u64, u64)],
    length: u64,
    off: u64,
    stride: u64,
    rows: u64,
) -> io::Result<bool> {
    let k = stride.min(1 << 16);
    for i in 1..pieces.len() {
        let j = pieces[i].0;
        if j < off + stride || j + k > off + stride * rows {
            return Ok(false);
        }
        let mut new = View {
            stream,
            pieces,
            limit: length,
        };
        let above = new.bytes(j - stride, k as usize)?;
        let after = new.bytes(j, k as usize)?;
        let run = read(stream, gapfill::to_stream(&pieces[..i], j), k)?;
        if above.len() as u64 != k || after.len() as u64 != k || run.len() as u64 != k {
            return Ok(false);
        }
        if 2 * distance(&after, &above) >= distance(&run, &above) {
            return Ok(false);
        }
    }
    Ok(true)
}

// ---------------------------------------------------------------- TIFF

/// IFD0 of a TIFF read at `shift` past its stated offset: strips (offset, bytes, bytes decoded) in
/// offset order, compression and the row geometry.
#[derive(PartialEq, Eq)]
struct Tiff {
    little: bool,
    first: u64,
    shift: u64,
    strips: Vec<(u64, u64, u64)>,
    comp: u64,
    stride: u64,
    rows: u64,
}

fn type_size(kind: u64) -> Option<u64> {
    Some(match kind {
        1 | 2 | 6 | 7 => 1,
        3 | 8 => 2,
        4 | 9 | 11 | 13 => 4,
        5 | 10 | 12 => 8,
        _ => return None,
    })
}

/// Tiff from IFD0 at `read(first + shift ..)`: 1 to 999 entries in strictly ascending tag order
/// with known types, the image size, one sample plane, strips (not tiles) of equal counts whose
/// bytes lie after the header, and sample sizes that are whole bytes.
fn ifd(
    read: &mut dyn FnMut(u64, u64) -> io::Result<Vec<u8>>,
    little: bool,
    first: u64,
    shift: u64,
) -> io::Result<Option<Tiff>> {
    let u16_at = |b: &[u8]| {
        let b = [b[0], b[1]];
        u64::from(if little {
            u16::from_le_bytes(b)
        } else {
            u16::from_be_bytes(b)
        })
    };
    let u32_at = |b: &[u8]| {
        let b = [b[0], b[1], b[2], b[3]];
        u64::from(if little {
            u32::from_le_bytes(b)
        } else {
            u32::from_be_bytes(b)
        })
    };
    let nb = read(first + shift, 2)?;
    if nb.len() < 2 {
        return Ok(None);
    }
    let n = u16_at(&nb);
    if !(1..1000).contains(&n) {
        return Ok(None);
    }
    let raw = read(first + shift + 2, 12 * n)?;
    if (raw.len() as u64) < 12 * n {
        return Ok(None);
    }
    let mut tags = std::collections::BTreeMap::new();
    let mut last = None;
    for e in raw.as_chunks::<12>().0 {
        let (tag, kind, count) = (u16_at(&e[0..2]), u16_at(&e[2..4]), u32_at(&e[4..8]));
        if last.is_some_and(|last| tag <= last) || type_size(kind).is_none() {
            return Ok(None);
        }
        last = Some(tag);
        tags.insert(tag, (kind, count, [e[8], e[9], e[10], e[11]]));
    }
    // None: the tag cannot be read; Some(default) when it is absent.
    let mut values = |tag: u64, default: Option<Vec<u64>>| -> io::Result<Option<Vec<u64>>> {
        let Some(&(kind, count, field)) = tags.get(&tag) else {
            return Ok(default);
        };
        if !matches!(kind, 3 | 4) || !(1..1 << 20).contains(&count) {
            return Ok(None);
        }
        let width = if kind == 3 { 2 } else { 4 };
        let size = width * count;
        let data = if size <= 4 {
            field.to_vec()
        } else {
            let b = read(u32_at(&field) + shift, size)?;
            if b.len() as u64 != size {
                return Ok(None);
            }
            b
        };
        Ok(Some(
            data.chunks_exact(width as usize)
                .take(count as usize)
                .map(|b| if width == 2 { u16_at(b) } else { u32_at(b) })
                .collect(),
        ))
    };
    let (Some(w), Some(h), Some(offs), Some(counts)) = (
        values(256, None)?,
        values(257, None)?,
        values(273, None)?,
        values(279, None)?,
    ) else {
        return Ok(None);
    };
    let (Some(comp), Some(spp)) = (values(259, Some(vec![1]))?, values(277, Some(vec![1]))?) else {
        return Ok(None);
    };
    let (Some(bps), Some(rps), Some(planar)) = (
        values(258, Some(vec![1]))?,
        values(278, Some(vec![0xffff_ffff]))?,
        values(284, Some(vec![1]))?,
    ) else {
        return Ok(None);
    };
    if offs.len() != counts.len() {
        return Ok(None);
    }
    if offs.is_empty()
        || tags.contains_key(&322)
        || planar[0] != 1
        || w[0] == 0
        || h[0] == 0
        || rps[0] == 0
    {
        return Ok(None);
    }
    if bps.iter().any(|b| b % 8 != 0) || !(bps.len() == 1 || bps.len() as u64 == spp[0]) {
        return Ok(None);
    }
    let bits = if bps.len() as u64 == spp[0] {
        bps.iter().sum::<u64>()
    } else {
        bps[0].saturating_mul(spp[0])
    };
    let stride = w[0].saturating_mul(bits) / 8;
    let per = rps[0].min(h[0]);
    let mut order: Vec<usize> = (0..offs.len()).collect();
    order.sort_by_key(|&k| offs[k]);
    let mut strips = Vec::new();
    for k in order {
        if offs[k] < 8 || counts[k] == 0 {
            return Ok(None);
        }
        let rows = per.min(h[0].saturating_sub((k as u64).saturating_mul(per)));
        strips.push((offs[k], counts[k], rows.saturating_mul(stride)));
    }
    Ok(Some(Tiff {
        little,
        first,
        shift,
        strips,
        comp: comp[0],
        stride,
        rows: h[0],
    }))
}

/// A strip's bytes decode to exactly `want` bytes: Deflate (zlib stream, Adler-32, nothing after
/// it) or LZW (TIFF 6.0 section 13, ending with the end code).
fn strip_ok(comp: u64, data: &[u8], want: u64) -> bool {
    match comp {
        8 | 32946 => {
            if data.len() < 2
                || data[0] & 15 != 8
                || (u32::from(data[0]) << 8 | u32::from(data[1])) % 31 != 0
            {
                return false;
            }
            let mut d = flate2::Decompress::new(true);
            let mut out = vec![0u8; want as usize + 1];
            match d.decompress(data, &mut out, flate2::FlushDecompress::Finish) {
                Ok(flate2::Status::StreamEnd) => {
                    d.total_out() == want && d.total_in() == data.len() as u64
                }
                _ => false,
            }
        }
        5 => tiff_lzw(data, want),
        _ => false,
    }
}

/// True when the TIFF LZW codes in `data` (most significant bit first, 9 to 12 bits, the width
/// growing one code early) give exactly `want` bytes before the end code.
fn tiff_lzw(data: &[u8], want: u64) -> bool {
    let n = data.len();
    if n < 2 || data[0] != 0x80 || data[1] & 0x80 != 0 {
        return false;
    }
    let (mut acc, mut have, mut i, mut out) = (0u32, 0u32, 0usize, 0u64);
    let (mut size, mut next, mut prev) = (9u32, 258usize, None::<usize>);
    let mut lens = vec![0u64; 4096];
    lens[..256].fill(1);
    loop {
        while have < size {
            if i >= n {
                return false;
            }
            acc = (acc << 8 | u32::from(data[i])) & 0xff_ffff;
            i += 1;
            have += 8;
        }
        let code = ((acc >> (have - size)) & ((1 << size) - 1)) as usize;
        have -= size;
        if code == 256 {
            (size, next, prev) = (9, 258, None);
            continue;
        }
        if code == 257 {
            return out == want;
        }
        match prev {
            None => {
                if code > 255 {
                    return false;
                }
                out += 1;
            }
            Some(before) => {
                let k = if code < next {
                    lens[code]
                } else if code == next {
                    lens[before] + 1
                } else {
                    return false;
                };
                if next < 4096 {
                    lens[next] = lens[before] + 1;
                    next += 1;
                    if next + 1 >= 1 << size && size < 12 {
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

fn tiff(
    stream: &mut Stream<'_>,
    sig: Signature,
    start: u64,
    unit: u64,
    max_gap: u64,
    work: &mut Budget,
) -> io::Result<Option<Join>> {
    let h = read(stream, start, 8)?;
    if h.len() < 8 || !(h.starts_with(b"II*\0") || h.starts_with(b"MM\0*")) {
        return Ok(None);
    }
    let little = h[0] == b'I';
    let b = [h[4], h[5], h[6], h[7]];
    let first = u64::from(if little {
        u32::from_le_bytes(b)
    } else {
        u32::from_be_bytes(b)
    });
    if first < 8 {
        return Ok(None);
    }
    let size = stream.size;
    let mut t = None;
    for k in 0..=(MAX_PIECES as u64 - 1) * max_gap {
        if start + first + k * unit >= size {
            break;
        }
        work.charge(TRY_COST);
        let mut at = |o: u64, n: u64| -> io::Result<Vec<u8>> {
            if start + o < size {
                read(stream, start + o, n)
            } else {
                Ok(Vec::new())
            }
        };
        t = ifd(&mut at, little, first, k * unit)?;
        if t.is_some() {
            break;
        }
    }
    let Some(t) = t else {
        return Ok(None);
    };
    if work.spent() {
        return Ok(None);
    }
    if t.comp == 1 {
        let a = t.strips[0].0;
        let mut sum = 0;
        for &(o, c, _) in &t.strips {
            if o != a + sum {
                return Ok(None);
            }
            sum += c;
        }
        if sum < t.stride.saturating_mul(t.rows) || t.shift != 0 {
            return Ok(None);
        }
        return rows_search(
            stream,
            sig,
            start,
            unit,
            max_gap,
            work,
            a,
            t.stride,
            t.rows,
            Some(()),
        );
    }
    if !matches!(t.comp, 5 | 8 | 32946) {
        return Ok(None);
    }
    let ok_at =
        |stream: &mut Stream<'_>, work: &mut Budget, k: usize, sh: u64| -> io::Result<bool> {
            let (o, c, want) = t.strips[k];
            work.charge(TRY_COST + c);
            let data = if start + o + sh < stream.size {
                read(stream, start + o + sh, c)?
            } else {
                Vec::new()
            };
            Ok(strip_ok(t.comp, &data, want))
        };
    let ok_in = |stream: &mut Stream<'_>,
                 work: &mut Budget,
                 k: usize,
                 pieces: &[(u64, u64)]|
     -> io::Result<bool> {
        let (o, c, want) = t.strips[k];
        let (lo, so) = *pieces.last().expect("a first piece");
        work.charge(TRY_COST + c);
        let limit = stream.size - so + lo;
        let data = View {
            stream,
            pieces,
            limit,
        }
        .bytes(o, c as usize)?;
        Ok(strip_ok(t.comp, &data, want))
    };
    let mut pieces = vec![(0, start)];
    let (mut sh, mut k) = (0u64, 0usize);
    let total = t.shift;
    while k < t.strips.len() {
        if work.spent() {
            return Ok(None);
        }
        if ok_at(stream, work, k, sh)? {
            k += 1;
            continue;
        }
        if pieces.len() >= MAX_PIECES {
            return Ok(None);
        }
        let mut found = None;
        'strips: for j in k..t.strips.len().min(k + NEXT_STRIPS) {
            for g in 1..=max_gap {
                if total != 0 && sh + g * unit > total {
                    break;
                }
                if work.spent() {
                    return Ok(None);
                }
                if ok_at(stream, work, j, sh + g * unit)? {
                    found = Some((j, sh + g * unit));
                    break 'strips;
                }
            }
        }
        let Some((j, sh2)) = found else {
            return Ok(None);
        };
        let lo = if k > 0 {
            t.strips[k - 1].0 + t.strips[k - 1].1
        } else {
            t.strips[0].0
        };
        let hi = t.strips[j].0;
        let mut s = lo + (unit - (start + sh + lo) % unit) % unit;
        let mut join = None;
        while s <= hi {
            let mut cand = pieces.clone();
            cand.push((s, start + s + sh2));
            let mut all = true;
            for m in k..j {
                if !ok_in(stream, work, m, &cand)? {
                    all = false;
                    break;
                }
            }
            if all {
                join = Some(cand);
                break;
            }
            if work.spent() {
                return Ok(None);
            }
            s += unit;
        }
        let Some(join) = join else {
            return Ok(None);
        };
        (pieces, sh, k) = (join, sh2, j + 1);
    }
    if total != sh {
        if sh > total || pieces.len() >= MAX_PIECES {
            return Ok(None);
        }
        let (last, count, _) = *t.strips.last().expect("a strip");
        let end = last + count;
        let s = end + (unit - (start + sh + end) % unit) % unit;
        if s > first {
            return Ok(None);
        }
        pieces.push((s, start + s + total));
    }
    if pieces.len() == 1 {
        return Ok(None);
    }
    let mut check = |r: &mut View<'_, '_>, _w: &Verdict| -> io::Result<bool> {
        let mut at = |o: u64, n: u64| r.bytes(o, n as usize);
        let Some(u) = ifd(&mut at, t.little, t.first, 0)? else {
            return Ok(false);
        };
        if u.strips != t.strips {
            return Ok(false);
        }
        for &(o, c, want) in &t.strips {
            if !strip_ok(t.comp, &r.bytes(o, c as usize)?, want) {
                return Ok(false);
            }
        }
        Ok(true)
    };
    whole(stream, sig, &pieces, work, Some(&mut check))
}
