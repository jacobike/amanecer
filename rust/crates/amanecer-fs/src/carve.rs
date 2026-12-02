// SPDX-License-Identifier: GPL-3.0-or-later
//! Signature carving over a concatenation of disjoint input ranges.

mod gapfill;
mod gapsearch;
mod movie;
mod pngfrag;
mod ranges;
mod validate;
mod zipfrag;

use amanecer_io::ByteSource;
pub use ranges::{guest_unallocated, unallocated, SearchRanges};
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    io,
};
use validate::{validate, Reader, Verdict};

const MIB: u64 = 1 << 20;
const GIB: u64 = 1 << 30;
const WINDOW: u64 = 16 << 20;
pub const MIN_TEXT: u64 = 1024;
/// Bytes each fragment search may charge for one broken file (`carve --search-budget`).
pub const SEARCH_BUDGET: u64 = GIB;
/// Charged for every join tried: the window a validator reads at the least.
const JOIN_COST: u64 = MIB;

#[derive(Clone, Copy)]
pub struct Signature {
    name: &'static str,
    extension: &'static str,
    offsets: &'static [(u64, &'static [u8])],
    limit: u64,
    fragments: bool,
    /// Test of one sector for a header that has no fixed bytes.
    probe: Option<fn(&[u8]) -> bool>,
    /// Required alignment of the file start in the source: 512 (a sector), or 1 for the binary
    /// families also searched at any byte offset (`Stream::candidates`).
    align: u64,
}

macro_rules! signature {
    ($family:literal, $extension:literal, $limit:expr, $fragments:literal, $align:literal; $(($offset:literal, $bytes:expr)),+ $(,)?) => {
        Signature { name: $family, extension: $extension, offsets: &[$(($offset, $bytes)),+], limit: $limit, fragments: $fragments, probe: None, align: $align }
    };
}

const SIGNATURES: &[Signature] = &[
    signature!("jpeg", "jpg", 64*MIB, true, 1; (0,b"\xff\xd8\xff\xe0"), (0,b"\xff\xd8\xff\xe1"),
        (0,b"\xff\xd8\xff\xdb"), (0,b"\xff\xd8\xff\xee"), (0,b"\xff\xd8\xff\xc0"), (0,b"\xff\xd8\xff\xe2")),
    signature!("png", "png", 256*MIB, true, 1; (0, b"\x89PNG\r\n\x1a\n")),
    signature!("gif", "gif", 64*MIB, false, 1; (0, b"GIF87a"), (0, b"GIF89a")),
    signature!("bmp", "bmp", 256*MIB, false, 1; (0, b"BM")),
    signature!("tiff", "tif", 512*MIB, false, 1; (0,b"II*\0"), (0,b"MM\0*")),
    signature!("pcx", "pcx", 256*MIB, false, 1;
        (0,b"\x0a\x00\x01\x01"), (0,b"\x0a\x00\x01\x02"), (0,b"\x0a\x00\x01\x04"), (0,b"\x0a\x00\x01\x08"),
        (0,b"\x0a\x02\x01\x01"), (0,b"\x0a\x02\x01\x02"), (0,b"\x0a\x02\x01\x04"), (0,b"\x0a\x02\x01\x08"),
        (0,b"\x0a\x03\x01\x01"), (0,b"\x0a\x03\x01\x02"), (0,b"\x0a\x03\x01\x04"), (0,b"\x0a\x03\x01\x08"),
        (0,b"\x0a\x04\x01\x01"), (0,b"\x0a\x04\x01\x02"), (0,b"\x0a\x04\x01\x04"), (0,b"\x0a\x04\x01\x08"),
        (0,b"\x0a\x05\x01\x01"), (0,b"\x0a\x05\x01\x02"), (0,b"\x0a\x05\x01\x04"), (0,b"\x0a\x05\x01\x08")),
    signature!("riff", "riff", 4*GIB, false, 1; (0, b"RIFF")),
    signature!("bmff", "mp4", 16*GIB, false, 1; (4,b"ftyp")),
    signature!("qt", "mov", 16*GIB, false, 1; (4,b"mdat"), (4,b"moov"), (4,b"wide"), (4,b"pnot"), (4,b"free"), (4,b"skip")),
    signature!("flv", "flv", 4*GIB, true, 1; (0, b"FLV\x01")),
    signature!("ebml", "mkv", 16*GIB, false, 1; (0,b"\x1a\x45\xdf\xa3")),
    signature!("asf", "asf", 16*GIB, false, 1;
        (0,b"\x30\x26\xb2\x75\x8e\x66\xcf\x11\xa6\xd9\x00\xaa\x00\x62\xce\x6c")),
    signature!("mpegps", "mpg", 16*GIB, false, 1; (0,b"\0\0\x01\xba")),
    signature!("mp3", "mp3", 512*MIB, false, 1; (0,b"ID3")),
    signature!("flac", "flac", 2*GIB, false, 1; (0,b"fLaC")),
    signature!("au", "au", 4*GIB, false, 1; (0,b".snd")),
    signature!("zip", "zip", 4*GIB, true, 1; (0, b"PK\x03\x04")),
    signature!("7z", "7z", 16*GIB, false, 1; (0, b"7z\xbc\xaf\x27\x1c")),
    signature!("rar", "rar", 16*GIB, false, 1; (0, b"Rar!\x1a\x07\0"), (0, b"Rar!\x1a\x07\x01\0")),
    signature!("gzip", "gz", 4*GIB, true, 1; (0, b"\x1f\x8b\x08")),
    signature!("bzip2", "bz2", 4*GIB, false, 1; (0, b"BZh")),
    signature!("xz", "xz", 4*GIB, false, 1; (0,b"\xfd7zXZ\0")),
    // The probe finds V7 headers, which have no magic.
    Signature {
        probe: Some(validate::tar_v7),
        ..signature!("tar", "tar", 16*GIB, false, 1; (257, b"ustar"))
    },
    signature!("wim", "wim", 64*GIB, false, 1; (0,b"MSWIM\0\0\0")),
    signature!("ole", "ole", 2*GIB, false, 1; (0,b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1")),
    signature!("pdf", "pdf", 2*GIB, true, 1; (0,b"%PDF-")),
    signature!("pst", "pst", 64*GIB, false, 512; (0, b"!BDN")),
    signature!("eml", "eml", 256*MIB, false, 512; (0,b"Return-Path: "), (0,b"Received: "), (0,b"Delivered-To: "),
        (0,b"Message-ID: "), (0,b"MIME-Version: "), (0,b"From: ")),
    signature!("mbox", "mbox", 4*GIB, false, 512; (0,b"From ")),
    signature!("sqlite", "sqlite", 64*GIB, false, 1; (0, b"SQLite format 3\0")),
    signature!("pe", "exe", 2*GIB, false, 1; (0,b"MZ")),
    signature!("elf", "elf", 2*GIB, false, 1; (0,b"\x7fELF")),
    signature!("macho", "macho", 2*GIB, false, 1; (0,b"\xcf\xfa\xed\xfe"), (0,b"\xce\xfa\xed\xfe"),
        (0,b"\xfe\xed\xfa\xcf"), (0,b"\xfe\xed\xfa\xce"), (0,b"\xca\xfe\xba\xbe")),
    signature!("html", "html", 64*MIB, false, 512;
        (0,b"<!DOCTYPE html"), (0,b"<!doctype html"), (0,b"<!DOCTYPE HTML"), (0,b"<html"), (0,b"<HTML"),
        (0,b"\n<!DOCTYPE html"), (0,b"\n<!doctype html"), (0,b"\n<!DOCTYPE HTML"), (0,b"\n<html"), (0,b"\n<HTML"),
        (0,b"\r\n<!DOCTYPE html"), (0,b"\r\n<!doctype html"), (0,b"\r\n<!DOCTYPE HTML"), (0,b"\r\n<html"), (0,b"\r\n<HTML")),
    signature!("xml", "xml", 64*MIB, false, 512; (0,b"<?xml")),
    signature!("json", "json", 64*MIB, false, 512; (0,b"{\""), (0,b"{\n"), (0,b"{\r\n"), (0,b"[{"), (0,b"[\n")),
    signature!("pem", "pem", MIB, false, 512; (0,b"-----BEGIN ")),
    signature!("der", "cer", MIB, false, 512; (0,b"\x30\x82")),
    signature!("vm", "vm", 4096, false, 512; (0,b"conectix"), (0,b"vhdxfile"), (0,b"KDMV"), (0,b"QFI\xfb"), (64,b"\x7f\x10\xda\xbe")),
];

pub fn select(types: Option<&str>) -> Vec<Signature> {
    let chosen: Vec<_> = types.unwrap_or_default().split(',').collect();
    let filtered: Vec<_> = SIGNATURES
        .iter()
        .copied()
        .filter(|sig| chosen.contains(&sig.name) || chosen.contains(&sig.extension))
        .collect();
    if filtered.is_empty() {
        SIGNATURES.to_vec()
    } else {
        filtered
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Level {
    Checked,
    Structure,
    Unchecked,
    Partial,
    Handoff,
}

impl Level {
    pub fn check(self) -> &'static str {
        match self {
            Self::Checked => "checked",
            Self::Structure => "structure",
            Self::Unchecked => "unchecked",
            Self::Partial => "partial",
            Self::Handoff => "handoff",
        }
    }

    pub fn status(self) -> &'static str {
        match self {
            Self::Checked => "intact",
            Self::Structure | Self::Unchecked => "complete (unchecked)",
            Self::Partial => "partial",
            Self::Handoff => "handoff",
        }
    }

    fn verified(self) -> bool {
        matches!(self, Self::Checked | Self::Structure)
    }
}

pub struct Carved {
    pub offset: u64,
    pub length: u64,
    pub kind: &'static str,
    pub level: Level,
    pub extents: Vec<(u64, u64)>,
    pub metadata: Vec<(&'static str, Value)>,
    pub fragments: usize,
}

#[derive(Clone, Copy)]
struct Run {
    start: u64,
    source: u64,
    length: u64,
}

struct Stream<'a> {
    source: &'a mut dyn ByteSource,
    runs: Vec<Run>,
    size: u64,
}

impl<'a> Stream<'a> {
    fn new(source: &'a mut dyn ByteSource, ranges: &[(u64, u64)]) -> io::Result<Self> {
        let mut size = 0u64;
        let mut runs = Vec::new();
        let limit = source.len();
        for &(offset, length) in ranges {
            let length = length.min(limit.saturating_sub(offset));
            if length == 0 {
                continue;
            }
            runs.push(Run {
                start: size,
                source: offset,
                length,
            });
            size = size.checked_add(length).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "carve stream length overflows")
            })?;
        }
        Ok(Self { source, runs, size })
    }

    fn run(&self, at: u64) -> Run {
        self.runs[self
            .runs
            .partition_point(|run| run.start <= at)
            .saturating_sub(1)]
    }

    fn origin(&self, at: u64) -> u64 {
        let run = self.run(at);
        run.source + at - run.start
    }

    /// The stream offset of a source offset, or None outside every run.
    fn at_origin(&self, source: u64) -> Option<u64> {
        let i = self
            .runs
            .partition_point(|run| run.source <= source)
            .checked_sub(1)?;
        let run = self.runs[i];
        (source < run.source + run.length).then(|| run.start + source - run.source)
    }

    fn extents(&self, mut offset: u64, length: u64) -> Vec<(u64, u64)> {
        let end = offset.saturating_add(length).min(self.size);
        let mut out: Vec<(u64, u64)> = Vec::new();
        while offset < end {
            let run = self.run(offset);
            let take = (end - offset).min(run.start + run.length - offset);
            let start = run.source + offset - run.start;
            if let Some((_, n)) = out.last_mut().filter(|(last, n)| *last + *n == start) {
                *n += take;
            } else {
                out.push((start, take));
            }
            offset += take;
        }
        out
    }

    fn read(&mut self, mut offset: u64, bytes: &mut [u8]) -> io::Result<usize> {
        let count =
            usize::try_from((bytes.len() as u64).min(self.size.saturating_sub(offset))).unwrap();
        let mut left = &mut bytes[..count];
        while !left.is_empty() {
            let run = self.run(offset);
            let take = (run.start + run.length - offset).min(left.len() as u64) as usize;
            self.source
                .read_at(run.source + offset - run.start, &mut left[..take])?;
            offset += take as u64;
            left = &mut left[take..];
        }
        Ok(count)
    }

    /// Sorted (stream offset, signature index) of every header at a sector boundary of the source
    /// and, with `unaligned`, of the headers of families whose `align` is 1 at any other offset.
    fn candidates(
        &mut self,
        signatures: &[Signature],
        unaligned: bool,
    ) -> io::Result<Vec<(u64, usize)>> {
        let mut hits = BTreeSet::new();
        let mut window = Vec::new();
        // Patterns searched at any offset, by their first byte.
        let mut loose: Vec<Vec<(usize, u64, &[u8])>> = vec![Vec::new(); 256];
        for (i, sig) in signatures.iter().enumerate() {
            if unaligned && sig.align == 1 {
                for &(shift, pattern) in sig.offsets {
                    loose[usize::from(pattern[0])].push((i, shift, pattern));
                }
            }
        }
        let any_loose = loose.iter().any(|patterns| !patterns.is_empty());
        for run in &self.runs {
            let end = run.source + run.length;
            let mut offset = run.source;
            while offset < end {
                let advance = (end - offset).min(WINDOW);
                // Starts in this window may have a signature far into the same sector.
                let request = (end - offset).min(advance + 512);
                window.resize(request as usize, 0);
                self.source.read_at(offset, &mut window)?;
                let first = (512 - offset % 512) % 512;
                for start in (first..advance).step_by(512) {
                    for (i, sig) in signatures.iter().enumerate() {
                        if sig.offsets.iter().any(|&(shift, pattern)| {
                            window
                                .get((start + shift) as usize..)
                                .is_some_and(|buf| buf.starts_with(pattern))
                        }) || sig.probe.is_some_and(|probe| {
                            window
                                .get(start as usize..start as usize + 512)
                                .is_some_and(probe)
                        }) {
                            let stream = run.start + offset - run.source + start;
                            hits.insert((stream, sig.name, i));
                        }
                    }
                }
                if any_loose {
                    for (at, &byte) in window.iter().enumerate() {
                        for &(i, shift, pattern) in &loose[usize::from(byte)] {
                            let Some(start) = (at as u64).checked_sub(shift) else {
                                continue;
                            };
                            if start < advance
                                && !(offset + start).is_multiple_of(512)
                                && window[at..].starts_with(pattern)
                            {
                                let stream = run.start + offset - run.source + start;
                                hits.insert((stream, signatures[i].name, i));
                            }
                        }
                    }
                }
                offset += advance;
            }
        }
        Ok(hits.into_iter().map(|(offset, _, i)| (offset, i)).collect())
    }
}

struct View<'s, 'a> {
    stream: &'s mut Stream<'a>,
    pieces: &'s [(u64, u64)],
    limit: u64,
}

impl Reader for View<'_, '_> {
    fn limit(&self) -> u64 {
        self.limit
    }

    fn origin(&self) -> u64 {
        self.pieces[0].1
    }

    fn read(&mut self, mut at: u64, bytes: &mut [u8]) -> io::Result<usize> {
        let count = (self.limit.saturating_sub(at)).min(bytes.len() as u64) as usize;
        let mut rest = &mut bytes[..count];
        let mut read = 0;
        while !rest.is_empty() {
            let i = self.pieces.partition_point(|&(start, _)| start <= at) - 1;
            let (start, source) = self.pieces[i];
            let end = self.pieces.get(i + 1).map_or(self.limit, |p| p.0);
            let take = (end - at).min(rest.len() as u64) as usize;
            let got = self.stream.read(source + at - start, &mut rest[..take])?;
            read += got;
            if got < take {
                break;
            }
            at += take as u64;
            rest = &mut rest[take..];
        }
        Ok(read)
    }
}

fn candidate(stream: &mut Stream<'_>, sig: Signature, start: u64) -> io::Result<Option<Verdict>> {
    let limit = sig.limit.min(stream.size.saturating_sub(start));
    validate(
        sig.name,
        &mut View {
            stream,
            pieces: &[(0, start)],
            limit,
        },
    )
}

struct Join {
    verdict: Verdict,
    pieces: Vec<(u64, u64)>,
}

/// Work left for one fragment search (two pieces; three and four pieces) of one broken file: a
/// bound on the search, not a result.
/// Each join the validator is run on is charged `JOIN_COST` plus the bytes its walk covers (the
/// furthest of the split, the last good offset, the failure and the accepted length). Both
/// implementations try the same joins in the same order and charge them the same, so a search
/// stops at the same join on any machine and under any load.
struct Budget(u64);

impl Budget {
    fn spent(&self) -> bool {
        self.0 == 0
    }

    fn spend(&mut self, verdict: Option<&Verdict>, split: u64) {
        let walked = verdict.map_or(split, |v| split.max(v.good).max(v.fail).max(v.length));
        self.0 = self.0.saturating_sub(JOIN_COST.saturating_add(walked));
    }

    fn charge(&mut self, bytes: u64) {
        self.0 = self.0.saturating_sub(bytes);
    }
}

/// Disjoint half-open stream ranges, merged as they are added.
#[derive(Default)]
struct Spans(BTreeMap<u64, u64>);

impl Spans {
    fn add(&mut self, mut start: u64, mut end: u64) {
        let touching = self
            .0
            .range(..=end)
            .rev()
            .take_while(|&(_, &e)| e >= start)
            .map(|(&s, &e)| (s, e))
            .collect::<Vec<_>>();
        for (s, e) in touching {
            self.0.remove(&s);
            start = start.min(s);
            end = end.max(e);
        }
        self.0.insert(start, end);
    }

    fn contains(&self, at: u64) -> bool {
        self.0
            .range(..=at)
            .next_back()
            .is_some_and(|(_, &end)| at < end)
    }
}

fn embedded(
    stream: &mut Stream<'_>,
    candidates: &[(u64, usize)],
    signatures: &[Signature],
    start: u64,
    verdict: &Verdict,
    cache: &mut HashMap<u64, Option<u64>>,
) -> io::Result<Vec<(u64, u64)>> {
    let end = start
        .saturating_add(verdict.good.max(verdict.fail))
        .saturating_add(512);
    let first = candidates.partition_point(|&(offset, _)| offset <= start);
    let mut out = Vec::new();
    for &(offset, i) in &candidates[first..] {
        if offset > end || out.len() >= 8 {
            break;
        }
        if offset % 512 != 0 {
            continue;
        }
        let length = match cache.get(&offset) {
            Some(&length) => length,
            None => {
                let length = candidate(stream, signatures[i], offset)?
                    .filter(|v| v.level.verified() && v.length != 0)
                    .map(|v| v.length.div_ceil(512) * 512);
                cache.insert(offset, length);
                length
            }
        };
        if let Some(length) = length {
            out.push((offset - start, length));
        }
    }
    Ok(out)
}

#[allow(clippy::too_many_arguments)]
fn bifragment(
    stream: &mut Stream<'_>,
    sig: Signature,
    start: u64,
    verdict: &Verdict,
    unit: u64,
    max_gap: u64,
    embedded: &[(u64, u64)],
    blind: bool,
    work: &mut Budget,
) -> io::Result<Option<Join>> {
    let lo = start.saturating_add(verdict.good.max(1)) / unit * unit;
    let hi = start
        .saturating_add(verdict.fail.max(verdict.good.saturating_add(1)))
        .div_ceil(unit)
        .saturating_mul(unit);
    let hint = verdict.gap();
    let (step, max_splits) = if hint.is_some() {
        (512, 4096)
    } else {
        (unit, 32)
    };
    let splits = descending(lo, hi, step)
        .filter_map(|bound| bound.checked_sub(start).filter(|&split| split > 0))
        .take(max_splits)
        .collect::<Vec<_>>();
    let embedded = embedded
        .iter()
        .flat_map(|&(split, gap)| (0..9).map(move |k| (split, gap + k * 512, true)));
    let gaps = if splits.is_empty() || hint.is_some() {
        0
    } else {
        min_gap(stream, start, unit, max_gap)
    };
    let normal = || {
        hint.into_iter()
            .chain((1..=gaps).map(|gap| gap * unit))
            .flat_map(|gap| splits.iter().map(move |&split| (split, gap, false)))
    };
    let aligned = |&(split, gap, _): &(u64, u64, bool)| {
        (start + split).is_multiple_of(4096) && gap.is_multiple_of(4096)
    };
    let aligned_splits = splits
        .iter()
        .copied()
        .filter(|split| (start + split).is_multiple_of(4096))
        .collect::<Vec<_>>();
    let alignment = 4096 >> unit.trailing_zeros().min(12);
    let aligned_gaps = if aligned_splits.is_empty() {
        0
    } else {
        gaps / alignment
    };
    let preferred = hint
        .filter(|gap| gap.is_multiple_of(4096))
        .into_iter()
        .chain((1..=aligned_gaps).map(|gap| gap * alignment * unit))
        .flat_map(|gap| aligned_splits.iter().map(move |&split| (split, gap, false)));
    let mut variants: Box<dyn Iterator<Item = (u64, u64, bool)>> = if !blind {
        Box::new(embedded)
    } else if unit < 4096 {
        Box::new(
            embedded
                .chain(preferred)
                .chain(normal().filter(|item| !aligned(item))),
        )
    } else {
        Box::new(embedded.chain(normal()))
    };
    for (split, gap, embedded) in variants.by_ref().take(4096) {
        if work.spent() {
            break;
        }
        let limit = sig
            .limit
            .min(stream.size.saturating_sub(start.saturating_add(gap)));
        if limit <= split {
            continue;
        }
        let pieces = vec![(0, start), (split, start + split + gap)];
        let mut reader = View {
            stream,
            pieces: &pieces,
            limit,
        };
        let result = validate(sig.name, &mut reader)?;
        work.spend(result.as_ref(), split);
        if let Some(verdict) = result.filter(|v| v.length > split && v.level.verified()) {
            reader.limit = verdict.length.min(limit);
            if sig.name == "pdf" && !validate::pdf_join(&mut reader, verdict.length)? {
                continue;
            }
            if verdict.level == Level::Checked
                || embedded
                || verdict.join_checked()
                || sig.name == "jpeg" && validate::jpeg_join(&mut reader, split)?
            {
                return Ok(Some(Join { verdict, pieces }));
            }
        }
    }
    Ok(None)
}

/// False when the JPEG's header declares no restart interval (T.81 B.2.4.4): it holds no RST
/// markers, so `jpeg_join` has nothing to confirm a join with.
fn restarts(stream: &mut Stream<'_>, start: u64) -> io::Result<bool> {
    let mut head = vec![0; 1 << 18];
    let n = stream.read(start, &mut head)?;
    Ok(validate::restart_interval(&head[..n]).is_none_or(|interval| interval != 0))
}

fn min_gap(stream: &Stream<'_>, start: u64, unit: u64, max_gap: u64) -> u64 {
    max_gap.min(stream.size.saturating_sub(start) / unit)
}

fn descending(lo: u64, hi: u64, unit: u64) -> impl Iterator<Item = u64> {
    (0..=hi.saturating_sub(lo) / unit)
        .rev()
        .filter(move |_| lo <= hi)
        .map(move |index| lo + index * unit)
}

#[allow(clippy::too_many_arguments)]
fn multifragment(
    stream: &mut Stream<'_>,
    sig: Signature,
    start: u64,
    mut good: u64,
    mut fail: u64,
    unit: u64,
    max_gap: u64,
    work: &mut Budget,
) -> io::Result<Option<Join>> {
    let mut pieces = vec![(0, start)];
    let mut tries = 0;
    while pieces.len() < 4 {
        let (lo, source) = *pieces.last().expect("a first fragment");
        // Splits fall on cluster boundaries of the stream: logical 0 of this piece is at `base`.
        let base = source - lo;
        let begin = (good.max(lo + 1) + base) / unit * unit;
        let end = (fail.max(good + 1) + base)
            .div_ceil(unit)
            .saturating_mul(unit);
        let splits = descending(begin, end, unit)
            .filter_map(|bound| bound.checked_sub(base).filter(|&split| split > lo))
            .take(32)
            .collect::<Vec<_>>();
        if splits.is_empty() {
            break;
        }
        let mut next = None;
        'pairs: for gap in 1..=min_gap(stream, source, unit, max_gap) {
            for &split in &splits {
                tries += 1;
                if tries > 6000 || work.spent() {
                    return Ok(None);
                }
                let at = source.saturating_add(split - lo).saturating_add(gap * unit);
                if at >= stream.size {
                    continue;
                }
                let limit = sig.limit.min(stream.size - at + split);
                pieces.push((split, at));
                let mut reader = View {
                    stream,
                    pieces: &pieces,
                    limit,
                };
                let result = validate(sig.name, &mut reader)?;
                work.spend(result.as_ref(), split);
                if let Some(v) = result {
                    let continues = sig.name != "jpeg" || validate::jpeg_join(&mut reader, split)?;
                    if (v.level == Level::Checked
                        || v.level == Level::Structure && (v.join_checked() || sig.name == "jpeg"))
                        && v.length > split
                        && pieces.len() > 2
                        && continues
                    {
                        return Ok(Some(Join { verdict: v, pieces }));
                    }
                    if v.level == Level::Partial
                        && v.good >= split + 512
                        && v.fail > fail
                        && continues
                    {
                        next = Some((v.good, v.fail));
                        break 'pairs;
                    }
                }
                pieces.pop();
            }
        }
        let Some((new_good, new_fail)) = next else {
            break;
        };
        (good, fail) = (new_good, new_fail);
    }
    Ok(None)
}

pub struct Options {
    pub cluster: u64,
    pub max_gap: u64,
    pub fragments: bool,
    pub text: bool,
    pub text_minimum: u64,
    /// Also take headers off sector boundaries for the families whose `align` is 1.
    pub unaligned: bool,
    /// Bytes each fragment search may charge for one broken file (`Budget`).
    pub search_budget: u64,
}

pub fn carve(
    source: &mut dyn ByteSource,
    ranges: &[(u64, u64)],
    signatures: &[Signature],
    options: Options,
) -> io::Result<Vec<Carved>> {
    let Options {
        cluster,
        max_gap,
        fragments,
        text,
        text_minimum,
        unaligned,
        search_budget,
    } = options;
    // The largest cluster of a supported file system is exFAT's 32 MiB.
    if cluster == 0 || cluster > 32 * MIB {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "carve cluster must be 1 through 33554432 bytes",
        ));
    }
    let mut stream = Stream::new(source, ranges)?;
    let candidates = stream.candidates(signatures, unaligned)?;
    let mut out = Vec::new();
    let (mut claimed, mut soft) = (0, false);
    let mut cache = HashMap::new();
    let mut indexes = Rebuild::default();
    let mut held = Held::default();
    let mut covered = Spans::default();
    // The file holding the claim: family and stream start.
    let (mut claim_by, mut claim_start) = ("", 0);
    for &(start, i) in &candidates {
        let inside = start < claimed && !(soft && start % 512 == 0 && claimed - start < 512);
        if inside && !(CUT_BY_NESTED.contains(&claim_by) && start % 512 == 0) {
            continue;
        }
        if held.covers(start) {
            continue;
        }
        // A header off a sector boundary inside an earlier output is part of it (a thumbnail, a
        // member of an archive whose end was not found).
        let off_sector = !stream.origin(start).is_multiple_of(512);
        if off_sector && covered.contains(start) {
            continue;
        }
        let sig = signatures[i];
        let verdict = candidate(&mut stream, sig, start)?;
        // Foreign sectors removed from the run: a header that parses only without them (a TIFF
        // whose IFD lies past the gaps), then a file whose walk passes with them inside.
        let excised = if fragments
            && !off_sector
            && gapfill::FAMILIES.contains(&sig.name)
            && verdict.as_ref().is_none_or(|v| v.level == Level::Structure)
        {
            let limit = sig.limit.min(stream.size - start);
            match gapfill::excise(
                &mut stream,
                sig,
                start,
                verdict.as_ref(),
                limit,
                &mut Budget(search_budget),
            )? {
                None if gapsearch::FAMILIES.contains(&sig.name) => gapsearch::search(
                    &mut stream,
                    sig,
                    start,
                    verdict.as_ref(),
                    limit,
                    cluster,
                    max_gap,
                    &mut Budget(search_budget),
                )?,
                join => join,
            }
        } else {
            None
        };
        let (verdict, excised) = match excised {
            Some(join) => (Some(join.verdict), Some(join.pieces)),
            None => (verdict, None),
        };
        let Some(mut verdict) = verdict else {
            continue;
        };
        if inside {
            if !verdict.level.verified() || verdict.length == 0 {
                continue;
            }
            cut(&stream, &mut out, claim_start, start);
        }
        let offset = stream.origin(start);
        if verdict.level == Level::Handoff {
            if off_sector {
                continue;
            }
            out.push(Carved {
                offset,
                length: 0,
                kind: verdict.kind,
                level: Level::Handoff,
                extents: Vec::new(),
                metadata: verdict.metadata,
                fragments: 1,
            });
            continue;
        }
        let media = verdict.level == Level::Structure
            && matches!(sig.name, "qt" | "bmff")
            && excised.is_none();
        let media = media
            && if let Some((good, fail)) = movie::unplaced(&mut stream, start, verdict.length)? {
                let mut metadata = std::mem::take(&mut verdict.metadata);
                metadata.push(("_media", true.into()));
                verdict = Verdict {
                    length: 0,
                    level: Level::Partial,
                    kind: verdict.kind,
                    metadata,
                    good,
                    fail,
                };
                true
            } else {
                false
            };
        let limit = sig.limit.min(stream.size - start);
        let mut mapping = vec![(0, start)];
        if let Some(pieces) = excised {
            mapping = pieces;
            let note = pieces_note(&stream, &mapping);
            verdict.metadata.push(("fragments", note.into()));
        }
        // A header off a sector boundary is joined only when its walk verified bytes past the header.
        let joins = fragments && (!off_sector || verdict.good > 0);
        if verdict.level == Level::Partial && joins && matches!(sig.name, "zip" | "png") {
            if let Some(join) = rebuilt(&mut stream, start, sig, &mut indexes)? {
                verdict = join.verdict;
                mapping = join.pieces;
                let note = pieces_note(&stream, &mapping);
                verdict.metadata.push(("fragments", note.into()));
            }
        }
        if verdict.level == Level::Partial
            && joins
            && sig.fragments
            && (sig.name != "pdf" || verdict.gap().is_some())
        {
            let hints = if matches!(sig.name, "png" | "gzip" | "flv" | "zip" | "jpeg" | "pdf") {
                embedded(
                    &mut stream,
                    &candidates,
                    signatures,
                    start,
                    &verdict,
                    &mut cache,
                )?
            } else {
                Vec::new()
            };
            let blind = sig.name != "jpeg" || restarts(&mut stream, start)?;
            let join = bifragment(
                &mut stream,
                sig,
                start,
                &verdict,
                cluster,
                max_gap,
                &hints,
                blind,
                &mut Budget(search_budget),
            )?;
            let join =
                if join.is_none() && blind && matches!(sig.name, "png" | "flv" | "zip" | "jpeg") {
                    multifragment(
                        &mut stream,
                        sig,
                        start,
                        verdict.good,
                        verdict.fail,
                        cluster,
                        max_gap,
                        &mut Budget(search_budget),
                    )?
                } else {
                    join
                };
            if let Some(join) = join {
                verdict = join.verdict;
                mapping = join.pieces;
                let note = if mapping.len() == 2 {
                    let (split, second) = mapping[1];
                    format!("split at +{split}, gap {} bytes", second - start - split)
                } else {
                    pieces_note(&stream, &mapping)
                };
                verdict.metadata.push(("fragments", note.into()));
            }
        }
        if verdict.level == Level::Partial && joins && matches!(sig.name, "qt" | "bmff") && !media {
            if let Some(join) = movie::join(&mut stream, start, &verdict, sig, &candidates)? {
                verdict = join.verdict;
                mapping = join.pieces;
            }
        }
        if verdict.level == Level::Partial
            && fragments
            && !off_sector
            && gapfill::FAMILIES.contains(&sig.name)
        {
            let join = match gapfill::excise(
                &mut stream,
                sig,
                start,
                Some(&verdict),
                limit,
                &mut Budget(search_budget),
            )? {
                None if gapsearch::FAMILIES.contains(&sig.name) => gapsearch::search(
                    &mut stream,
                    sig,
                    start,
                    Some(&verdict),
                    limit,
                    cluster,
                    max_gap,
                    &mut Budget(search_budget),
                )?,
                join => join,
            };
            if let Some(join) = join {
                verdict = join.verdict;
                mapping = join.pieces;
                let note = pieces_note(&stream, &mapping);
                verdict.metadata.push(("fragments", note.into()));
            }
        }
        // Off a sector boundary only a whole file is kept; the bytes its walk verified still
        // belong to it (an Exif TIFF inside a broken JPEG is no file of its own).
        if off_sector && !verdict.level.verified() {
            if verdict.level == Level::Partial && verdict.good > 0 {
                covered.add(start, start + verdict.good.min(limit));
            }
            continue;
        }
        let length = if verdict.level == Level::Partial {
            if verdict.good < 4096 {
                continue;
            }
            verdict.good.min(limit)
        } else {
            verdict.length
        };
        if length == 0 {
            continue;
        }
        let extents: Vec<(u64, u64)> = mapping
            .iter()
            .enumerate()
            .flat_map(|(i, &(logical, source))| {
                let end = mapping.get(i + 1).map_or(length, |piece| piece.0);
                stream.extents(source, end - logical)
            })
            .collect();
        for &(source, n) in &extents {
            if let Some(at) = stream.at_origin(source) {
                covered.add(at, at + n);
            }
        }
        if verdict.level != Level::Partial && mapping.len() == 1 {
            claimed = start + length;
            soft = matches!(sig.name, "html" | "eml" | "mbox");
            (claim_by, claim_start) = (sig.name, start);
        } else if verdict.level == Level::Checked {
            held.add(&stream, &extents);
        }
        out.push(Carved {
            offset,
            length,
            kind: verdict.kind,
            level: verdict.level,
            extents,
            metadata: verdict
                .metadata
                .into_iter()
                .filter(|(name, _)| !name.starts_with('_'))
                .collect(),
            fragments: mapping.len(),
        });
    }
    // A file that starts inside a piece of a file reassembled under its own checksums is part of
    // that file's content, whichever was met first.
    out.retain(|file| file.level == Level::Checked || !held.covers_source(file.offset));
    if text {
        out.extend(text_runs(&mut stream, &out, cluster, text_minimum)?);
    }
    out.sort_by_key(|file| file.offset);
    Ok(out)
}

/// Families whose stated length gives the end and whose body is image samples that hold no other
/// file: another file validating whole at a sector boundary inside one means the samples stop
/// there, so the claim is cut to a partial file before it.
const CUT_BY_NESTED: &[&str] = &["bmp", "gif"];

/// The claiming file (the last one written, at stream offset `claim_start`) becomes partial up to
/// `start`, or is dropped when less than 4 KiB is left (as any partial file).
fn cut(stream: &Stream<'_>, out: &mut Vec<Carved>, claim_start: u64, start: u64) {
    let n = start - claim_start;
    if n < 4096 {
        out.pop();
        return;
    }
    let file = out.last_mut().expect("the claiming file");
    file.length = n;
    file.level = Level::Partial;
    file.extents = stream.extents(claim_start, n);
    file.metadata
        .push(("cut", format!("another file starts at +{n}").into()));
}

/// Extents of files reassembled from several pieces and verified by their own checksums: no other
/// file starts inside them.
#[derive(Default)]
struct Held {
    spans: Vec<(u64, u64)>,
    source: Vec<(u64, u64)>,
}

impl Held {
    fn add(&mut self, stream: &Stream<'_>, extents: &[(u64, u64)]) {
        for &(at, n) in extents {
            insert(&mut self.source, (at, at + n));
            if let Some(run) = stream
                .runs
                .iter()
                .find(|run| (run.source..run.source + run.length).contains(&at))
            {
                let base = run.start + at - run.source;
                insert(&mut self.spans, (base, base + n));
            }
        }
    }

    fn inside(spans: &[(u64, u64)], x: u64) -> bool {
        let i = spans.partition_point(|span| span.0 <= x);
        i > 0 && x < spans[i - 1].1
    }

    fn covers(&self, start: u64) -> bool {
        Self::inside(&self.spans, start)
    }

    fn covers_source(&self, offset: u64) -> bool {
        Self::inside(&self.source, offset)
    }
}

fn insert(spans: &mut Vec<(u64, u64)>, span: (u64, u64)) {
    let at = spans.partition_point(|s| *s <= span);
    spans.insert(at, span);
}

fn pieces_note(stream: &Stream<'_>, mapping: &[(u64, u64)]) -> String {
    mapping
        .iter()
        .map(|&(at, source)| format!("+{at} at {:#x}", stream.origin(source)))
        .collect::<Vec<_>>()
        .join("; ")
}

#[derive(Default)]
struct Rebuild {
    zip: Option<zipfrag::Indexes>,
    png: Option<pngfrag::Indexes>,
}

/// A file reassembled by its own structure (`zipfrag` from the central directory, `pngfrag`
/// chunk by chunk) and validated whole.
fn rebuilt(
    stream: &mut Stream<'_>,
    start: u64,
    sig: Signature,
    indexes: &mut Rebuild,
) -> io::Result<Option<Join>> {
    let got = if sig.name == "zip" {
        let index = indexes.zip.get_or_insert_with(zipfrag::Indexes::new);
        zipfrag::reassemble(stream, start, sig.limit, index)?
    } else {
        let index = indexes.png.get_or_insert_with(pngfrag::Indexes::new);
        pngfrag::reassemble(stream, start, sig.limit, index)?
    };
    let Some((pieces, total)) = got else {
        return Ok(None);
    };
    let verdict = validate(
        sig.name,
        &mut View {
            stream,
            pieces: &pieces,
            limit: total,
        },
    )?;
    Ok(verdict
        .filter(|v| v.level.verified() && v.length == total)
        .map(|verdict| Join { verdict, pieces }))
}

struct Text {
    start: u64,
    end: u64,
    length: u64,
    extents: Vec<(u64, u64)>,
}

fn text_runs(
    stream: &mut Stream<'_>,
    carved: &[Carved],
    unit: u64,
    minimum: u64,
) -> io::Result<Vec<Carved>> {
    let mut taken = Vec::new();
    for &(offset, length) in carved.iter().flat_map(|file| &file.extents) {
        if let Some(run) = stream
            .runs
            .iter()
            .find(|run| (run.source..run.source + run.length).contains(&offset))
        {
            taken.push((run.start + offset - run.source, length));
        }
    }
    taken.sort_unstable();
    let mut runs: Vec<Text> = Vec::new();
    let (mut pos, mut i) = (0, 0);
    let mut sample = vec![0; unit.min(512) as usize];
    while pos < stream.size {
        while i < taken.len() && taken[i].0 + taken[i].1 <= pos {
            i += 1;
        }
        if i < taken.len() && taken[i].0 <= pos {
            pos = (taken[i].0 + taken[i].1)
                .div_ceil(unit)
                .saturating_mul(unit);
            continue;
        }
        let got = stream.read(pos, &mut sample)?;
        if got > 0 && sample[0] >= 9 && super::recovered::verdict::is_text(&sample[..got]) {
            let limit = (64 * MIB).min(stream.size - pos);
            let length = validate::text_run(&mut View {
                stream,
                pieces: &[(0, pos)],
                limit,
            })?;
            let whole = if length >= 512 {
                length / 512 * 512
            } else {
                length
            };
            if length >= 64 && texty(stream, pos, whole)? {
                let end = (pos + length).div_ceil(unit).saturating_mul(unit);
                let extents = stream.extents(pos, length);
                if let Some(last) = runs.last_mut().filter(|last| last.end == pos) {
                    last.end = end;
                    last.length += length;
                    last.extents.extend(extents);
                } else {
                    runs.push(Text {
                        start: pos,
                        end,
                        length,
                        extents,
                    });
                }
                pos = end;
                continue;
            }
        }
        pos = pos.saturating_add(unit);
    }
    Ok(runs
        .into_iter()
        .filter(|run| run.length >= minimum)
        .map(|run| Carved {
            offset: stream.origin(run.start),
            kind: "txt",
            length: run.length,
            level: Level::Unchecked,
            extents: run.extents,
            metadata: Vec::new(),
            fragments: 1,
        })
        .collect())
}

/// Text rather than binary data that happens to hold no control bytes (image samples, compressed
/// streams). Text separates words or lines: at least one byte in 80 is a space, tab, CR or LF (a
/// base64 body with 76-character lines has one in 77; printable bytes at random, one in 95). Text
/// with no such separators is accepted only as valid UTF-8 whose bytes are mostly above 0x7F (CJK
/// scripts). A run that is not valid UTF-8 (an incomplete sequence at its very end aside) is a
/// legacy 8-bit encoding and also has at most 30% of its bytes above 0x7F. The caller passes the
/// run's whole sectors: the last partial one may hold the slack after a text file's end.
fn texty(stream: &mut Stream<'_>, pos: u64, length: u64) -> io::Result<bool> {
    let mut run = vec![0; length as usize];
    let n = stream.read(pos, &mut run)?;
    run.truncate(n);
    let high = run.iter().filter(|&&byte| byte >= 0x80).count();
    let spaces = run
        .iter()
        .filter(|&&byte| matches!(byte, b' ' | b'\t' | b'\r' | b'\n'))
        .count();
    let spaced = spaces * 80 >= n;
    Ok(match std::str::from_utf8(&run) {
        Ok(_) => spaced || high * 2 >= n,
        Err(error) if error.error_len().is_none() => spaced || high * 2 >= n,
        Err(_) => spaced && high * 10 <= n * 3,
    })
}

/// Read just enough to establish the true boundary of a supported file, excluding partial and
/// plausibility-only results.
pub fn validated_length(
    ext: &str,
    size: u64,
    read: &mut crate::recovered::Reader<'_>,
) -> io::Result<Option<u64>> {
    let length = file_verdict(ext, size, read)?
        .filter(|(length, level)| *length != 0 && level.verified())
        .map(|(length, _)| length);
    if ext == "xml" && length.is_none() {
        return validate::xml_extent::length(&mut FileInput { read, size });
    }
    Ok(length)
}

pub fn external_verdict(
    ext: &str,
    size: u64,
    read: &mut crate::recovered::Reader<'_>,
) -> io::Result<Level> {
    let verdict = match ext {
        "flv" | "jpg" | "jpeg" | "png" | "gif" | "bmp" | "tif" | "tiff" | "cr2" | "nef" | "arw"
        | "dng" | "wav" | "avi" | "webp" | "mp4" | "mov" | "m4a" | "3gp" | "heic" | "avif"
        | "mkv" | "webm" | "mp3" | "flac" | "zip" | "docx" | "xlsx" | "pptx" | "odt" | "ods"
        | "odp" | "jar" | "epub" | "apk" | "7z" | "rar" | "gz" | "tgz" | "bz2" | "xz" | "tar"
        | "pdf" | "doc" | "xls" | "ppt" | "msg" | "pst" | "ost" | "sqlite" | "db" | "exe"
        | "dll" | "elf" | "so" | "txt" | "log" | "csv" | "html" | "htm" | "xml" | "json"
        | "eml" | "mbox" | "pem" | "crt" | "key" | "cer" | "der" | "au" | "snd" | "asf" | "wma"
        | "wmv" | "mpg" | "mpeg" | "vob" | "wim" | "pcx" => file_verdict(ext, size, read)?,
        _ => None,
    };
    Ok(match verdict {
        Some((length, level)) if length == size && level != Level::Handoff => level,
        Some(_) => Level::Partial,
        None => Level::Unchecked,
    })
}

struct FileInput<'a, 'b> {
    read: &'a mut crate::recovered::Reader<'b>,
    size: u64,
}

impl Reader for FileInput<'_, '_> {
    fn limit(&self) -> u64 {
        self.size
    }
    fn read(&mut self, offset: u64, bytes: &mut [u8]) -> io::Result<usize> {
        let length = self.size.saturating_sub(offset).min(bytes.len() as u64) as usize;
        if length != 0 {
            (self.read)(offset, &mut bytes[..length])?;
        }
        Ok(length)
    }
}

fn file_verdict(
    ext: &str,
    size: u64,
    read: &mut crate::recovered::Reader<'_>,
) -> io::Result<Option<(u64, Level)>> {
    if matches!(ext, "txt" | "log" | "csv") {
        let length = validate::text_run(&mut FileInput { read, size })?;
        return Ok((length >= 16).then_some((length, Level::Unchecked)));
    }
    let family = match ext {
        "tgz" => "gzip",
        "cr2" | "nef" | "arw" | "dng" => "tiff",
        "docx" | "xlsx" | "pptx" | "odt" | "ods" | "odp" | "jar" | "epub" | "apk" => "zip",
        "crt" | "key" => "pem",
        "wav" | "avi" | "webp" => "riff",
        "ost" => "pst",
        "db" => "sqlite",
        "htm" => "html",
        "dll" => "pe",
        "so" => "elf",
        "mov" | "heic" | "avif" | "m4a" | "3gp" => "bmff",
        "svg" => "xml",
        "webm" => "ebml",
        "doc" | "xls" | "ppt" | "msg" => "ole",
        "snd" => "au",
        "wma" | "wmv" => "asf",
        "mpg" | "mpeg" | "vob" => "mpegps",
        other => other,
    };
    let Some(sig) = SIGNATURES
        .iter()
        .find(|sig| sig.name == family || sig.extension == family)
    else {
        return Ok(None);
    };
    Ok(validate(sig.name, &mut FileInput { read, size })?.map(|v| (v.length, v.level)))
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Disk(Vec<u8>);

    impl ByteSource for Disk {
        fn len(&self) -> u64 {
            self.0.len() as u64
        }

        fn read_at(&mut self, offset: u64, out: &mut [u8]) -> io::Result<()> {
            out.fill(0);
            if let Some(rest) = self.0.get(offset.min(self.len()) as usize..) {
                let count = out.len().min(rest.len());
                out[..count].copy_from_slice(&rest[..count]);
            }
            Ok(())
        }
    }

    #[test]
    fn the_largest_exfat_cluster_is_a_valid_carving_unit() {
        let mut disk = Disk(vec![0; 1 << 16]);
        disk.0[4096..4102].copy_from_slice(b"GIF89a");
        let options = Options {
            cluster: 32 * MIB,
            max_gap: 256,
            fragments: true,
            text: true,
            text_minimum: MIN_TEXT,
            unaligned: true,
            search_budget: SEARCH_BUDGET,
        };
        let found = carve(&mut disk, &[(0, 1 << 16)], &select(None), options).unwrap();
        assert!(found.iter().all(|file| file.offset == 4096));
    }

    /// A small deterministic generator for filler and member bodies.
    struct Noise(u64);

    impl Noise {
        fn bytes(&mut self, n: usize) -> Vec<u8> {
            (0..n)
                .map(|_| {
                    self.0 ^= self.0 << 13;
                    self.0 ^= self.0 >> 7;
                    self.0 ^= self.0 << 17;
                    (self.0 >> 24) as u8
                })
                .collect()
        }
    }

    fn archive(noise: &mut Noise, members: &[(&str, usize)]) -> Vec<u8> {
        use std::io::Write;
        let mut writer = zip::ZipWriter::new(io::Cursor::new(Vec::new()));
        let options = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated);
        for &(name, size) in members {
            writer.start_file(name, options).unwrap();
            let words = b"alpha ledger column total entry ".repeat(size / 32 + 1);
            writer.write_all(&words[..size]).unwrap();
            writer.write_all(&noise.bytes(size)).unwrap();
        }
        writer.finish().unwrap().into_inner()
    }

    fn png(noise: &mut Noise, chunks: usize) -> Vec<u8> {
        let chunk = |kind: &[u8], body: &[u8]| {
            let mut crc = crc32fast::Hasher::new();
            crc.update(kind);
            crc.update(body);
            [
                &(body.len() as u32).to_be_bytes()[..],
                kind,
                body,
                &crc.finalize().to_be_bytes(),
            ]
            .concat()
        };
        let mut out = b"\x89PNG\r\n\x1a\n".to_vec();
        out.extend(chunk(b"IHDR", &[0, 0, 0, 64, 0, 0, 0, 64, 8, 2, 0, 0, 0]));
        for i in 0..chunks {
            out.extend(chunk(b"IDAT", &noise.bytes(200 + i * 37 % 500)));
        }
        out.extend(chunk(b"IEND", b""));
        out
    }

    /// The parts written one after another from sector 8, each padded to whole sectors; a
    /// `None` part skips that many sectors. Returns the image and each part's offset.
    fn lay(noise: &mut Noise, parts: &[(Option<&[u8]>, u64)]) -> (Disk, Vec<u64>) {
        let mut disk = noise.bytes(1 << 21);
        let (mut pos, mut at) = (8 * 512, Vec::new());
        for &(part, skip) in parts {
            match part {
                Some(bytes) => {
                    disk[pos as usize..pos as usize + bytes.len()].copy_from_slice(bytes);
                    at.push(pos);
                    pos += (bytes.len() as u64).div_ceil(512) * 512;
                }
                None => pos += skip * 512,
            }
        }
        (Disk(disk), at)
    }

    fn run(disk: &mut Disk) -> Vec<Carved> {
        let options = Options {
            cluster: 512,
            max_gap: 256,
            fragments: true,
            text: false,
            text_minimum: MIN_TEXT,
            unaligned: true,
            search_budget: SEARCH_BUDGET,
        };
        let size = disk.len();
        carve(disk, &[(0, size)], &select(None), options).unwrap()
    }

    fn joined(disk: &Disk, file: &Carved) -> Vec<u8> {
        file.extents
            .iter()
            .flat_map(|&(at, n)| disk.0[at as usize..(at + n) as usize].to_vec())
            .collect()
    }

    #[test]
    fn a_zip_in_three_fragments_out_of_order_is_placed_by_its_directory() {
        let mut noise = Noise(11);
        let data = archive(
            &mut noise,
            &[
                ("alpha.txt", 3000),
                ("ledger.csv", 5000),
                ("notes/a.xml", 2500),
                ("b.bin", 4000),
            ],
        );
        let (a, rest) = data.split_at(5 * 512);
        let (b, c) = rest.split_at(9 * 512);
        let (mut disk, at) = lay(
            &mut noise,
            &[
                (Some(c), 0),
                (None, 3),
                (Some(a), 0),
                (None, 40),
                (Some(b), 0),
            ],
        );
        let found = run(&mut disk);
        let file = found.iter().find(|file| file.offset == at[1]).unwrap();
        assert_eq!(joined(&disk, file), data);
        assert_eq!((file.level, file.fragments), (Level::Checked, 3));
    }

    #[test]
    fn a_zip_missing_a_fragment_is_never_complete() {
        let mut noise = Noise(12);
        let data = archive(
            &mut noise,
            &[("alpha.txt", 3000), ("ledger.csv", 5000), ("c.xml", 2500)],
        );
        let (a, rest) = data.split_at(5 * 512);
        let c = &rest[7 * 512..];
        let (mut disk, at) = lay(&mut noise, &[(Some(a), 0), (None, 20), (Some(c), 0)]);
        for file in run(&mut disk).iter().filter(|file| file.offset == at[0]) {
            assert_eq!(file.level, Level::Partial);
        }
    }

    #[test]
    fn a_png_reversed_far_apart_is_placed_chunk_by_chunk() {
        let mut noise = Noise(13);
        let data = png(&mut noise, 120);
        let (a, b) = data.split_at(70 * 512);
        let (mut disk, at) = lay(&mut noise, &[(Some(b), 0), (None, 900), (Some(a), 0)]);
        let found = run(&mut disk);
        let file = found.iter().find(|file| file.offset == at[1]).unwrap();
        assert_eq!(joined(&disk, file), data);
        assert_eq!((file.level, file.fragments), (Level::Checked, 2));
    }

    #[test]
    fn a_png_chunk_over_three_fragments_is_joined_by_crc_algebra() {
        let mut noise = Noise(16);
        let mut data = png(&mut noise, 0);
        data.truncate(data.len() - 12);
        let chunk = |kind: &[u8], body: &[u8]| {
            let mut crc = crc32fast::Hasher::new();
            crc.update(kind);
            crc.update(body);
            [
                &(body.len() as u32).to_be_bytes()[..],
                kind,
                body,
                &crc.finalize().to_be_bytes(),
            ]
            .concat()
        };
        data.extend(chunk(b"IDAT", &noise.bytes(40000)));
        data.extend(chunk(b"IDAT", &noise.bytes(900)));
        data.extend(chunk(b"IEND", b""));
        let (a, rest) = data.split_at(20 * 512);
        let (b, c) = rest.split_at(41 * 512);
        type Layout<'a> = [(Option<&'a [u8]>, u64)];
        let orders: [&Layout<'_>; 2] = [
            &[
                (Some(a), 0),
                (None, 30),
                (Some(c), 0),
                (None, 200),
                (Some(b), 0),
            ],
            &[
                (Some(b), 0),
                (None, 7),
                (Some(a), 0),
                (None, 3),
                (Some(c), 0),
            ],
        ];
        for (k, order) in orders.iter().enumerate() {
            let (mut disk, at) = lay(&mut noise, order);
            let first = at[if k == 0 { 0 } else { 1 }];
            let found = run(&mut disk);
            let file = found.iter().find(|file| file.offset == first).unwrap();
            assert_eq!(joined(&disk, file), data);
            assert_eq!((file.level, file.fragments), (Level::Checked, 3));
        }
    }

    #[test]
    fn binary_without_control_bytes_is_not_text() {
        let mut noise = Noise(15);
        let samples: Vec<u8> = noise
            .bytes(8192)
            .into_iter()
            .map(|byte| {
                if byte < 0x20 || byte == 0x7f {
                    byte | 0xa0
                } else {
                    byte
                }
            })
            .collect();
        let words = "alpha ledger caf\u{e9} \u{6570}\u{636e}\n".repeat(300);
        let words = &words.as_bytes()[..6144];
        // printable, never a space
        let tones: Vec<u8> = noise
            .bytes(4096)
            .into_iter()
            .map(|byte| 0x21 + byte % 0x5e)
            .collect();
        let hanzi = "\u{6570}\u{636e}\u{8d26}\u{672c}\u{5217}\u{8868}".repeat(400);
        let hanzi = &hanzi.as_bytes()[..6144];
        let (mut disk, at) = lay(
            &mut noise,
            &[
                (Some(&samples), 0),
                (None, 4),
                (Some(words), 0),
                (None, 4),
                (Some(&tones), 0),
                (None, 4),
                (Some(hanzi), 0),
            ],
        );
        disk.0.truncate(1 << 16);
        let options = Options {
            cluster: 512,
            max_gap: 256,
            fragments: true,
            text: true,
            text_minimum: MIN_TEXT,
            unaligned: true,
            search_budget: SEARCH_BUDGET,
        };
        let found = carve(&mut disk, &[(0, 1 << 16)], &select(None), options).unwrap();
        let text: Vec<u64> = found
            .iter()
            .filter(|file| file.kind == "txt")
            .map(|file| file.offset)
            .collect();
        assert!(!text.contains(&at[0]) && text.contains(&at[1]), "{text:?}");
        assert!(!text.contains(&at[2]) && text.contains(&at[3]), "{text:?}");
    }

    #[test]
    fn a_file_inside_a_bitmap_cuts_its_claim() {
        let mut noise = Noise(14);
        let pixels = noise.bytes(600 * 200);
        let mut bitmap = b"BM".to_vec();
        for value in [54 + pixels.len() as u32, 0, 54, 40, 200, 200] {
            bitmap.extend(value.to_le_bytes());
        }
        bitmap.extend([1, 0, 24, 0]);
        for value in [0, pixels.len() as u32, 2835, 2835, 0, 0] {
            bitmap.extend(value.to_le_bytes());
        }
        bitmap.extend(&pixels);
        let inner = png(&mut noise, 40);
        let (first, rest) = bitmap.split_at(20 * 512);
        let (mut disk, at) = lay(
            &mut noise,
            &[(Some(first), 0), (Some(&inner), 0), (Some(rest), 0)],
        );
        let found = run(&mut disk);
        let nested = found.iter().find(|file| file.offset == at[1]).unwrap();
        assert_eq!(
            (joined(&disk, nested), nested.level),
            (inner, Level::Checked)
        );
        let outer = found.iter().find(|file| file.offset == at[0]).unwrap();
        assert_eq!(
            (outer.level, outer.length),
            (Level::Partial, first.len() as u64)
        );
    }

    fn carve_with(disk: &mut Disk, unaligned: bool, search_budget: u64) -> Vec<Carved> {
        let options = Options {
            cluster: 512,
            max_gap: 256,
            fragments: true,
            text: false,
            text_minimum: MIN_TEXT,
            unaligned,
            search_budget,
        };
        let size = disk.len();
        carve(disk, &[(0, size)], &select(None), options).unwrap()
    }

    #[test]
    fn a_file_off_a_sector_boundary_is_found_whole() {
        let mut noise = Noise(21);
        let alpha = png(&mut noise, 30);
        let mut disk = Disk(noise.bytes(1 << 20));
        let start = 8192 + 77;
        disk.0[start..start + alpha.len()].copy_from_slice(&alpha);
        let found = carve_with(&mut disk, true, SEARCH_BUDGET);
        let file = found
            .iter()
            .find(|file| file.offset == start as u64)
            .unwrap();
        assert_eq!(joined(&disk, file), alpha);
        assert_eq!(file.level, Level::Checked);
        let aligned = carve_with(&mut disk, false, SEARCH_BUDGET);
        assert!(aligned.iter().all(|file| file.offset != start as u64));
    }

    #[test]
    fn a_broken_file_off_a_sector_boundary_is_not_kept_nor_what_it_holds() {
        let mut noise = Noise(22);
        let inner = png(&mut noise, 2);
        // The second chunk of the outer PNG holds the inner one; its CRC still passes.
        let mut alpha = png(&mut noise, 80);
        let mut body = noise.bytes(37);
        body.extend(&inner);
        let mut crc = crc32fast::Hasher::new();
        crc.update(b"tEXt");
        crc.update(&body);
        let chunk = [
            &(body.len() as u32).to_be_bytes()[..],
            b"tEXt",
            &body,
            &crc.finalize().to_be_bytes(),
        ]
        .concat();
        alpha.splice(33..33, chunk);
        let mut disk = Disk(noise.bytes(1 << 20));
        let start = 8192 + 61;
        disk.0[start..start + 9000].copy_from_slice(&alpha[..9000]);
        let found = carve_with(&mut disk, true, SEARCH_BUDGET);
        assert!(found
            .iter()
            .all(|file| !(start as u64..start as u64 + 9000).contains(&file.offset)));
    }

    /// A PNG whose first byte is off a sector boundary, in two or three pieces that break and
    /// resume on sector boundaries of the image.
    fn pieces_from_an_odd_offset(cuts: &[usize]) -> (Disk, Vec<u8>, usize) {
        let mut noise = Noise(25);
        let alpha = png(&mut noise, 60);
        let mut disk = Disk(noise.bytes(1 << 20));
        let start = 8192 + 141;
        let (mut at, mut from) = (start, 0);
        for &cut in cuts.iter().chain([alpha.len()].iter()) {
            disk.0[at..at + cut - from].copy_from_slice(&alpha[from..cut]);
            at += cut - from + 1536;
            from = cut;
        }
        (disk, alpha, start)
    }

    #[test]
    fn fragments_of_a_file_that_starts_off_a_sector_boundary_are_joined() {
        for cuts in [vec![512 * 10 - 141], vec![512 * 10 - 141, 512 * 26 - 141]] {
            let (mut disk, alpha, start) = pieces_from_an_odd_offset(&cuts);
            let found = carve_with(&mut disk, true, SEARCH_BUDGET);
            let file = found
                .iter()
                .find(|file| file.offset == start as u64)
                .unwrap();
            assert_eq!(joined(&disk, file), alpha);
            assert_eq!(
                (file.level, file.fragments),
                (Level::Checked, cuts.len() + 1)
            );
        }
    }

    #[test]
    fn the_fragment_search_stops_on_work_not_time() {
        let (mut disk, _, start) = pieces_from_an_odd_offset(&[512 * 10 - 141]);
        let starved = carve_with(&mut disk, true, JOIN_COST);
        assert!(starved.iter().all(|file| file.offset != start as u64));
        let mut budget = Budget(10 * JOIN_COST);
        budget.spend(None, 4096);
        assert_eq!(budget.0, 9 * JOIN_COST - 4096);
        let walked = Verdict {
            good: 100,
            fail: 9000,
            ..Verdict::structure(0, "x")
        };
        budget.spend(Some(&walked), 4096);
        assert_eq!(budget.0, 8 * JOIN_COST - 4096 - 9000);
        assert!(!budget.spent());
        budget.spend(None, 9 * JOIN_COST);
        assert!(budget.spent());
    }

    const FILL: &[u8] = b"=== filler line of plain text, not part of any file ===\n";

    /// Bits packed into bytes, most or least significant first, the last byte padded with ones.
    fn pack(bits: &[u8], msb: bool) -> Vec<u8> {
        bits.chunks(8)
            .map(|chunk| {
                (0..8).fold(0u8, |byte, k| {
                    let bit = chunk.get(k).copied().unwrap_or(1);
                    byte | bit << if msb { 7 - k } else { k }
                })
            })
            .collect()
    }

    /// A grayscale baseline JPEG whose two one-bit Huffman tables code DC sizes 0 and 1 and the
    /// AC symbols EOB and (run 0, size 1): every block is random coefficients that decode.
    fn gapfill_jpeg(noise: &mut Noise, side: u16) -> Vec<u8> {
        let mut out =
            b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00".to_vec();
        out.extend(b"\xff\xc0\x00\x0b\x08");
        out.extend(side.to_be_bytes());
        out.extend(side.to_be_bytes());
        out.extend(b"\x01\x01\x11\x00\xff\xc4\x00\x28");
        for class in [0x00, 0x10] {
            out.extend([class, 2]);
            out.extend([0; 15]);
            out.extend([0, 1]);
        }
        out.extend(b"\xff\xda\x00\x08\x01\x01\x00\x00\x3f\x00");
        let mut bits = Vec::new();
        let blocks = usize::from(side).div_ceil(8).pow(2);
        let random = noise.bytes(blocks * 66);
        for block in random.chunks(66) {
            let size = block[0] & 1;
            bits.push(size);
            if size == 1 {
                bits.push(block[1] & 1);
            }
            let count = usize::from(block[2] % 64);
            for &byte in &block[3..3 + count] {
                bits.extend([1, byte & 1]);
            }
            if count < 63 {
                bits.push(0);
            }
        }
        for byte in pack(&bits, true) {
            out.push(byte);
            if byte == 0xff {
                out.push(0);
            }
        }
        out.extend(b"\xff\xd9");
        out
    }

    /// An 8-bit GIF of random pixels coded with 9-bit LZW codes: a clear code every 254 pixels
    /// keeps the table below 512 entries.
    fn gapfill_gif(noise: &mut Noise, w: u16, h: u16) -> Vec<u8> {
        let mut codes = Vec::new();
        let pixels = noise.bytes(usize::from(w) * usize::from(h));
        for run in pixels.chunks(254) {
            codes.push(256u16);
            codes.extend(run.iter().map(|&p| u16::from(p)));
        }
        codes.push(257);
        let bits: Vec<u8> = codes
            .iter()
            .flat_map(|&code| (0..9).map(move |i| (code >> i & 1) as u8))
            .collect();
        let lzw = pack(&bits, false);
        let mut out = b"GIF89a".to_vec();
        out.extend(w.to_le_bytes());
        out.extend(h.to_le_bytes());
        out.extend([0xf7, 0, 0]);
        out.extend(noise.bytes(768));
        out.push(b',');
        out.extend([0, 0, 0, 0]);
        out.extend(w.to_le_bytes());
        out.extend(h.to_le_bytes());
        out.extend([0, 8]);
        for block in lzw.chunks(255) {
            out.push(block.len() as u8);
            out.extend(block);
        }
        out.extend([0, b';']);
        out
    }

    /// A 24-bit BMP of a noisy diagonal gradient, or of one byte everywhere.
    fn gapfill_bmp(noise: &mut Noise, w: u32, h: u32, uniform: Option<u8>) -> Vec<u8> {
        let stride = (w * 3 + 3) & !3;
        let mut pixels = vec![0u8; (stride * h) as usize];
        for y in 0..h {
            let jitter = noise.bytes((w * 3) as usize);
            for x in 0..w * 3 {
                pixels[(y * stride + x) as usize] =
                    uniform.unwrap_or(((x + 2 * y) as u8).wrapping_add(jitter[x as usize] % 4));
            }
        }
        let mut out = b"BM".to_vec();
        out.extend((54 + pixels.len() as u32).to_le_bytes());
        out.extend([0, 0, 0, 0, 54, 0, 0, 0, 40, 0, 0, 0]);
        out.extend(w.to_le_bytes());
        out.extend(h.to_le_bytes());
        out.extend([1, 0, 24, 0, 0, 0, 0, 0]);
        out.extend((pixels.len() as u32).to_le_bytes());
        out.extend([0; 16]);
        out.extend(pixels);
        out
    }

    /// An image holding `data` at `at`, cut at the sector offsets `splits`, with `gaps` sectors of
    /// text after each piece but the last; random bytes elsewhere.
    fn gapfill_image(data: &[u8], splits: &[usize], gaps: &[usize], at: usize) -> Vec<u8> {
        let total = at + data.len() + gaps.iter().sum::<usize>() * 512 + 8192;
        let mut image = Noise(0x5eed ^ data.len() as u64).bytes(total);
        let (mut pos, mut prev) = (at, 0);
        let ends = splits.iter().copied().chain([data.len()]);
        for (cut, gap) in ends.zip(gaps.iter().copied().chain([0])) {
            image[pos..pos + cut - prev].copy_from_slice(&data[prev..cut]);
            pos += cut - prev;
            for (i, byte) in image[pos..pos + gap * 512].iter_mut().enumerate() {
                *byte = FILL[i % FILL.len()];
            }
            pos += gap * 512;
            prev = cut;
        }
        image
    }

    fn gapfill_carve(image: Vec<u8>, at: u64) -> Vec<(usize, Vec<u8>)> {
        let size = image.len() as u64;
        let mut disk = Disk(image);
        let options = Options {
            cluster: 512,
            max_gap: 256,
            fragments: true,
            text: true,
            text_minimum: MIN_TEXT,
            unaligned: true,
            search_budget: SEARCH_BUDGET,
        };
        let found = carve(&mut disk, &[(0, size)], &select(None), options).unwrap();
        found
            .iter()
            .filter(|file| file.offset == at)
            .map(|file| {
                let bytes = file.extents.iter().flat_map(|&(offset, n)| {
                    disk.0[offset as usize..(offset + n) as usize].to_vec()
                });
                (file.fragments, bytes.collect())
            })
            .collect()
    }

    #[test]
    fn gapfill_cases() {
        let mut noise = Noise(0x9e37_79b9_7f4a_7c15);
        let samples = [
            gapfill_jpeg(&mut noise, 768),
            gapfill_gif(&mut noise, 300, 200),
            gapfill_bmp(&mut noise, 300, 200, None),
            gapfill_bmp(&mut noise, 301, 200, None),
        ];
        for data in &samples {
            let n = data.len() / 512;
            let layouts: [(Vec<usize>, Vec<usize>); 2] = [
                (vec![n / 2 * 512], vec![7]),
                (
                    vec![n / 5 * 512, n / 2 * 512, n * 4 / 5 * 512],
                    vec![12, 3, 2],
                ),
            ];
            for (splits, gaps) in layouts {
                let image = gapfill_image(data, &splits, &gaps, 64 * 512);
                let found = gapfill_carve(image, 64 * 512);
                assert_eq!(
                    found,
                    vec![(splits.len() + 1, data.clone())],
                    "{:?}",
                    &data[..4]
                );
            }
        }
        // Image samples that are one printable byte everywhere are the file's own.
        let uniform = gapfill_bmp(&mut noise, 400, 100, Some(0x2a));
        let found = gapfill_carve(gapfill_image(&uniform, &[], &[], 64 * 512), 64 * 512);
        assert_eq!(found, vec![(1, uniform)]);
    }

    /// Canonical Huffman codes (T.81 C.2) by value: (length, code).
    fn huffman_codes(bits: &[u8; 16], values: &[u8]) -> HashMap<u8, (u32, u32)> {
        let mut out = HashMap::new();
        let (mut code, mut k) = (0u32, 0usize);
        for (n, &count) in bits.iter().enumerate() {
            for _ in 0..count {
                out.insert(values[k], (n as u32 + 1, code));
                code += 1;
                k += 1;
            }
            code <<= 1;
        }
        out
    }

    const DC_BITS: [u8; 16] = [0, 1, 5, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0];
    const AC_BITS: [u8; 16] = [0, 2, 1, 3, 3, 2, 4, 3, 5, 5, 4, 4, 0, 0, 1, 125];

    fn ac_values() -> Vec<u8> {
        let mut values = vec![0x01, 0x02, 0x03, 0x00];
        for run in 0..16u8 {
            for size in 1..11u8 {
                if !(run == 0 && size <= 3) {
                    values.push(run << 4 | size);
                }
            }
        }
        values.push(0xf0);
        values
    }

    /// A grayscale baseline JPEG whose Huffman tables have the code lengths of T.81 Annex K:
    /// smooth DC and a few low-frequency AC coefficients per block.
    fn gapsearch_jpeg(noise: &mut Noise, side: u16) -> Vec<u8> {
        let ac_vals = ac_values();
        let dc_vals: Vec<u8> = (0..12).collect();
        let dc = huffman_codes(&DC_BITS, &dc_vals);
        let ac = huffman_codes(&AC_BITS, &ac_vals);
        let mut bits: Vec<u8> = Vec::new();
        let put = |bits: &mut Vec<u8>, value: u32, n: u32| {
            bits.extend((0..n).map(|i| ((value >> (n - 1 - i)) & 1) as u8));
        };
        let coef = |v: i32| {
            let size = 32 - v.unsigned_abs().leading_zeros();
            let extra = if v > 0 {
                v as u32
            } else {
                (v + (1 << size) - 1) as u32
            };
            (size, extra)
        };
        for _ in 0..(u32::from(side) / 8).pow(2) {
            let r = noise.bytes(16);
            let (size, extra) = coef(i32::from(r[0] % 25) - 12);
            let (n, code) = dc[&(size as u8)];
            put(&mut bits, code, n);
            put(&mut bits, extra, size);
            let mut k = 0;
            for i in 0..usize::from(r[1] % 6 + 1) {
                let run = u32::from(r[2 + 2 * i] % 4);
                if k + run + 1 > 63 {
                    break;
                }
                k += run + 1;
                let magnitude = i32::from(r[3 + 2 * i] % 39 + 1);
                let value = if r[3 + 2 * i] & 0x80 != 0 {
                    -magnitude
                } else {
                    magnitude
                };
                let (size, extra) = coef(value);
                let (n, code) = ac[&((run << 4 | size) as u8)];
                put(&mut bits, code, n);
                put(&mut bits, extra, size);
            }
            if k < 63 {
                let (n, code) = ac[&0];
                put(&mut bits, code, n);
            }
        }
        while !bits.len().is_multiple_of(8) {
            bits.push(1);
        }
        let mut scan = Vec::new();
        for byte in bits
            .chunks(8)
            .map(|b| b.iter().fold(0u8, |acc, &bit| acc << 1 | bit))
        {
            scan.push(byte);
            if byte == 0xff {
                scan.push(0);
            }
        }
        let mut dht = vec![0x00];
        dht.extend(DC_BITS);
        dht.extend(&dc_vals);
        dht.push(0x10);
        dht.extend(AC_BITS);
        dht.extend(&ac_vals);
        let mut out =
            b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00".to_vec();
        out.extend([0xff, 0xc0, 0, 11, 8]);
        out.extend(side.to_be_bytes());
        out.extend(side.to_be_bytes());
        out.extend([1, 1, 0x11, 0]);
        out.extend([0xff, 0xc4]);
        out.extend((2 + dht.len() as u16).to_be_bytes());
        out.extend(dht);
        out.extend([0xff, 0xda, 0, 8, 1, 1, 0, 0, 0x3f, 0]);
        out.extend(scan);
        out.extend([0xff, 0xd9]);
        out
    }

    /// Smooth RGB samples with a little noise, row after row; `scene` picks the picture.
    fn gapsearch_pixels(noise: &mut Noise, w: usize, h: usize, scene: u32) -> Vec<u8> {
        let (fx, fy) = (23.0 + 9.0 * f64::from(scene), 17.0 + 5.0 * f64::from(scene));
        let jitter = noise.bytes(w * h * 3);
        let mut out = Vec::with_capacity(w * h * 3);
        for y in 0..h {
            for x in 0..w {
                for c in 0..3 {
                    let v = 128.0
                        + 60.0 * (x as f64 / fx + c as f64 + f64::from(scene)).sin()
                        + 50.0 * (y as f64 / fy - c as f64).cos()
                        + f64::from(jitter[(y * w + x) * 3 + c] % 7)
                        - 3.0;
                    out.push(v.clamp(0.0, 255.0) as u8);
                }
            }
        }
        out
    }

    /// A 24-bit bottom-up BMP, its rows padded to 4 bytes.
    fn gapsearch_bmp(noise: &mut Noise, w: usize, h: usize, scene: u32) -> Vec<u8> {
        let stride = (w * 3).div_ceil(4) * 4;
        let rows = gapsearch_pixels(noise, w, h, scene);
        let mut px = vec![0u8; stride * h];
        for y in 0..h {
            px[y * stride..y * stride + w * 3].copy_from_slice(&rows[y * w * 3..(y + 1) * w * 3]);
        }
        let mut out = b"BM".to_vec();
        out.extend((54 + px.len() as u32).to_le_bytes());
        out.extend([0; 4]);
        out.extend(54u32.to_le_bytes());
        out.extend(40u32.to_le_bytes());
        out.extend((w as i32).to_le_bytes());
        out.extend((h as i32).to_le_bytes());
        out.extend(1u16.to_le_bytes());
        out.extend(24u16.to_le_bytes());
        out.extend(0u32.to_le_bytes());
        out.extend((px.len() as u32).to_le_bytes());
        out.extend([0x13, 0x0b, 0, 0, 0x13, 0x0b, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        out.extend(px);
        out
    }

    /// An RGB TIFF: Deflate strips of 16 rows with IFD0 after the image data (as Pillow writes
    /// one), or one uncompressed strip after IFD0.
    fn gapsearch_tiff(noise: &mut Noise, w: u32, h: u32, compressed: bool, scene: u32) -> Vec<u8> {
        use std::io::Write;
        let stride = w as usize * 3;
        let px = gapsearch_pixels(noise, w as usize, h as usize, scene);
        let rows = if compressed { 16 } else { h };
        let strips: Vec<Vec<u8>> = px
            .chunks(rows as usize * stride)
            .map(|strip| {
                if compressed {
                    let mut z =
                        flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::new(6));
                    z.write_all(strip).unwrap();
                    z.finish().unwrap()
                } else {
                    strip.to_vec()
                }
            })
            .collect();
        let n = strips.len() as u32;
        let ifd_size = 2 + 12 * 10 + 4;
        let body: u32 = strips.iter().map(|s| s.len() as u32).sum();
        let (ifd_at, extra_at) = if compressed {
            let at = (8 + body).next_multiple_of(2);
            (at, at + ifd_size)
        } else {
            (8, 8 + ifd_size)
        };
        let (offs_at, counts_at, bps_at) = (extra_at, extra_at + 4 * n, extra_at + 8 * n);
        let mut offsets = Vec::new();
        let mut pos = if compressed { 8 } else { bps_at + 6 };
        for s in &strips {
            offsets.push(pos);
            pos += s.len() as u32;
        }
        let counts: Vec<u32> = strips.iter().map(|s| s.len() as u32).collect();
        let entry = |tag: u16, kind: u16, count: u32, value: [u8; 4]| {
            let mut e = tag.to_le_bytes().to_vec();
            e.extend(kind.to_le_bytes());
            e.extend(count.to_le_bytes());
            e.extend(value);
            e
        };
        let short = |v: u16| {
            let b = v.to_le_bytes();
            [b[0], b[1], 0, 0]
        };
        let long_or_at = |values: &[u32], at: u32| {
            if values.len() == 1 {
                values[0].to_le_bytes()
            } else {
                at.to_le_bytes()
            }
        };
        let mut ifd = 10u16.to_le_bytes().to_vec();
        for e in [
            entry(256, 4, 1, w.to_le_bytes()),
            entry(257, 4, 1, h.to_le_bytes()),
            entry(258, 3, 3, bps_at.to_le_bytes()),
            entry(259, 3, 1, short(if compressed { 8 } else { 1 })),
            entry(262, 3, 1, short(2)),
            entry(273, 4, n, long_or_at(&offsets, offs_at)),
            entry(277, 3, 1, short(3)),
            entry(278, 4, 1, rows.to_le_bytes()),
            entry(279, 4, n, long_or_at(&counts, counts_at)),
            entry(284, 3, 1, short(1)),
        ] {
            ifd.extend(e);
        }
        ifd.extend([0; 4]);
        let mut extra = Vec::new();
        if n > 1 {
            offsets.iter().for_each(|o| extra.extend(o.to_le_bytes()));
            counts.iter().for_each(|c| extra.extend(c.to_le_bytes()));
        } else {
            extra.extend([0; 8]);
        }
        extra.extend([8, 0, 8, 0, 8, 0]);
        let mut out = b"II*\0".to_vec();
        out.extend(ifd_at.to_le_bytes());
        if compressed {
            strips.iter().for_each(|s| out.extend(s));
            out.resize(ifd_at as usize, 0);
            out.extend(ifd);
            out.extend(extra);
        } else {
            out.extend(ifd);
            out.extend(extra);
            strips.iter().for_each(|s| out.extend(s));
        }
        out
    }

    /// The layout of `gapfill_image` with `fill` repeated in the gaps.
    fn gapsearch_image(
        data: &[u8],
        splits: &[usize],
        gaps: &[usize],
        at: usize,
        fill: &[u8],
    ) -> Vec<u8> {
        let mut image = gapfill_image(data, splits, gaps, at);
        let (mut pos, mut prev) = (at, 0);
        for (&cut, &gap) in splits.iter().zip(gaps) {
            pos += cut - prev;
            for (i, byte) in image[pos..pos + gap * 512].iter_mut().enumerate() {
                *byte = fill[i % fill.len()];
            }
            pos += gap * 512;
            prev = cut;
        }
        image
    }

    #[test]
    fn gapsearch_cases() {
        let mut noise = Noise(0x2545_f491_4f6c_dd1d);
        // JPEG scan data of the same encoder with the same tables decodes as the file's own: the
        // other file in a JPEG's gaps is a GIF.
        let kinds = [
            (
                "jpeg",
                gapsearch_jpeg(&mut noise, 512),
                gapfill_gif(&mut noise, 400, 300),
            ),
            (
                "gif",
                gapfill_gif(&mut noise, 400, 300),
                gapfill_gif(&mut noise, 400, 300),
            ),
            (
                "bmp",
                gapsearch_bmp(&mut noise, 320, 240, 0),
                gapsearch_bmp(&mut noise, 320, 240, 1),
            ),
            ("png", png(&mut noise, 120), png(&mut noise, 120)),
            (
                "tiff deflate",
                gapsearch_tiff(&mut noise, 200, 200, true, 0),
                gapsearch_tiff(&mut noise, 200, 200, true, 1),
            ),
            (
                "tiff",
                gapsearch_tiff(&mut noise, 200, 200, false, 0),
                gapsearch_tiff(&mut noise, 200, 200, false, 1),
            ),
        ];
        let random = Noise(0x7f4a_7c15).bytes(1 << 16);
        for (name, data, other) in &kinds {
            let n = data.len() / 512;
            let middle = other[other.len() / 4..].to_vec();
            for (gap, fill) in [("random", &random), ("other file", &middle)] {
                let layouts: [(Vec<usize>, Vec<usize>); 2] = [
                    (vec![n / 2 * 512], vec![9]),
                    (
                        vec![n / 5 * 512, n / 2 * 512, n * 4 / 5 * 512],
                        vec![21, 3, 40],
                    ),
                ];
                for (splits, gaps) in layouts {
                    let image = gapsearch_image(data, &splits, &gaps, 64 * 512, fill);
                    let found = gapfill_carve(image, 64 * 512);
                    let pieces = splits.len() + 1;
                    assert!(
                        found == vec![(pieces, data.clone())],
                        "{name} with {gap} gaps in {pieces} pieces"
                    );
                }
            }
        }
    }

    #[test]
    fn gapsearch_leaves_whole_files_alone() {
        let mut noise = Noise(0x0123_4567_89ab_cdef);
        for data in [
            gapsearch_jpeg(&mut noise, 256),
            gapfill_gif(&mut noise, 300, 200),
            gapsearch_bmp(&mut noise, 320, 240, 0),
            gapsearch_bmp(&mut noise, 301, 200, 0),
            gapsearch_tiff(&mut noise, 200, 200, true, 0),
            gapsearch_tiff(&mut noise, 200, 200, false, 0),
        ] {
            let found = gapfill_carve(gapfill_image(&data, &[], &[], 64 * 512), 64 * 512);
            assert!(found == vec![(1, data)]);
        }
    }
}
