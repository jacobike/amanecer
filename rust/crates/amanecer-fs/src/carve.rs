// SPDX-License-Identifier: GPL-3.0-or-later
//! Signature carving over a concatenation of disjoint input ranges.

mod movie;
mod ranges;
mod validate;

use amanecer_io::ByteSource;
pub use ranges::{guest_unallocated, unallocated, SearchRanges};
use serde_json::Value;
use std::{
    collections::{BTreeSet, HashMap},
    io,
    time::{Duration, Instant},
};
use validate::{validate, Reader, Verdict};

const MIB: u64 = 1 << 20;
const GIB: u64 = 1 << 30;
const WINDOW: u64 = 16 << 20;
pub const MIN_TEXT: u64 = 1024;

#[derive(Clone, Copy)]
pub struct Signature {
    name: &'static str,
    extension: &'static str,
    offsets: &'static [(u64, &'static [u8])],
    limit: u64,
    fragments: bool,
    /// Test of one sector for a header that has no fixed bytes.
    probe: Option<fn(&[u8]) -> bool>,
}

macro_rules! signature {
    ($family:literal, $extension:literal, $limit:expr, $fragments:literal; $(($offset:literal, $bytes:expr)),+ $(,)?) => {
        Signature { name: $family, extension: $extension, offsets: &[$(($offset, $bytes)),+], limit: $limit, fragments: $fragments, probe: None }
    };
}

const SIGNATURES: &[Signature] = &[
    signature!("jpeg", "jpg", 64*MIB, true; (0,b"\xff\xd8\xff\xe0"), (0,b"\xff\xd8\xff\xe1"),
        (0,b"\xff\xd8\xff\xdb"), (0,b"\xff\xd8\xff\xee"), (0,b"\xff\xd8\xff\xc0"), (0,b"\xff\xd8\xff\xe2")),
    signature!("png", "png", 256*MIB, true; (0, b"\x89PNG\r\n\x1a\n")),
    signature!("gif", "gif", 64*MIB, false; (0, b"GIF87a"), (0, b"GIF89a")),
    signature!("bmp", "bmp", 256*MIB, false; (0, b"BM")),
    signature!("tiff", "tif", 512*MIB, false; (0,b"II*\0"), (0,b"MM\0*")),
    signature!("pcx", "pcx", 256*MIB, false;
        (0,b"\x0a\x00\x01\x01"), (0,b"\x0a\x00\x01\x02"), (0,b"\x0a\x00\x01\x04"), (0,b"\x0a\x00\x01\x08"),
        (0,b"\x0a\x02\x01\x01"), (0,b"\x0a\x02\x01\x02"), (0,b"\x0a\x02\x01\x04"), (0,b"\x0a\x02\x01\x08"),
        (0,b"\x0a\x03\x01\x01"), (0,b"\x0a\x03\x01\x02"), (0,b"\x0a\x03\x01\x04"), (0,b"\x0a\x03\x01\x08"),
        (0,b"\x0a\x04\x01\x01"), (0,b"\x0a\x04\x01\x02"), (0,b"\x0a\x04\x01\x04"), (0,b"\x0a\x04\x01\x08"),
        (0,b"\x0a\x05\x01\x01"), (0,b"\x0a\x05\x01\x02"), (0,b"\x0a\x05\x01\x04"), (0,b"\x0a\x05\x01\x08")),
    signature!("riff", "riff", 4*GIB, false; (0, b"RIFF")),
    signature!("bmff", "mp4", 16*GIB, false; (4,b"ftyp")),
    signature!("qt", "mov", 16*GIB, false; (4,b"mdat"), (4,b"moov"), (4,b"wide"), (4,b"pnot"), (4,b"free"), (4,b"skip")),
    signature!("flv", "flv", 4*GIB, true; (0, b"FLV\x01")),
    signature!("ebml", "mkv", 16*GIB, false; (0,b"\x1a\x45\xdf\xa3")),
    signature!("asf", "asf", 16*GIB, false;
        (0,b"\x30\x26\xb2\x75\x8e\x66\xcf\x11\xa6\xd9\x00\xaa\x00\x62\xce\x6c")),
    signature!("mpegps", "mpg", 16*GIB, false; (0,b"\0\0\x01\xba")),
    signature!("mp3", "mp3", 512*MIB, false; (0,b"ID3")),
    signature!("flac", "flac", 2*GIB, false; (0,b"fLaC")),
    signature!("au", "au", 4*GIB, false; (0,b".snd")),
    signature!("zip", "zip", 4*GIB, true; (0, b"PK\x03\x04")),
    signature!("7z", "7z", 16*GIB, false; (0, b"7z\xbc\xaf\x27\x1c")),
    signature!("rar", "rar", 16*GIB, false; (0, b"Rar!\x1a\x07\0"), (0, b"Rar!\x1a\x07\x01\0")),
    signature!("gzip", "gz", 4*GIB, true; (0, b"\x1f\x8b\x08")),
    signature!("bzip2", "bz2", 4*GIB, false; (0, b"BZh")),
    signature!("xz", "xz", 4*GIB, false; (0,b"\xfd7zXZ\0")),
    // The probe finds V7 headers, which have no magic.
    Signature {
        probe: Some(validate::tar_v7),
        ..signature!("tar", "tar", 16*GIB, false; (257, b"ustar"))
    },
    signature!("wim", "wim", 64*GIB, false; (0,b"MSWIM\0\0\0")),
    signature!("ole", "ole", 2*GIB, false; (0,b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1")),
    signature!("pdf", "pdf", 2*GIB, true; (0,b"%PDF-")),
    signature!("pst", "pst", 64*GIB, false; (0, b"!BDN")),
    signature!("eml", "eml", 256*MIB, false; (0,b"Return-Path: "), (0,b"Received: "), (0,b"Delivered-To: "),
        (0,b"Message-ID: "), (0,b"MIME-Version: "), (0,b"From: ")),
    signature!("mbox", "mbox", 4*GIB, false; (0,b"From ")),
    signature!("sqlite", "sqlite", 64*GIB, false; (0, b"SQLite format 3\0")),
    signature!("pe", "exe", 2*GIB, false; (0,b"MZ")),
    signature!("elf", "elf", 2*GIB, false; (0,b"\x7fELF")),
    signature!("macho", "macho", 2*GIB, false; (0,b"\xcf\xfa\xed\xfe"), (0,b"\xce\xfa\xed\xfe"),
        (0,b"\xfe\xed\xfa\xcf"), (0,b"\xfe\xed\xfa\xce"), (0,b"\xca\xfe\xba\xbe")),
    signature!("html", "html", 64*MIB, false;
        (0,b"<!DOCTYPE html"), (0,b"<!doctype html"), (0,b"<!DOCTYPE HTML"), (0,b"<html"), (0,b"<HTML"),
        (0,b"\n<!DOCTYPE html"), (0,b"\n<!doctype html"), (0,b"\n<!DOCTYPE HTML"), (0,b"\n<html"), (0,b"\n<HTML"),
        (0,b"\r\n<!DOCTYPE html"), (0,b"\r\n<!doctype html"), (0,b"\r\n<!DOCTYPE HTML"), (0,b"\r\n<html"), (0,b"\r\n<HTML")),
    signature!("xml", "xml", 64*MIB, false; (0,b"<?xml")),
    signature!("json", "json", 64*MIB, false; (0,b"{\""), (0,b"{\n"), (0,b"{\r\n"), (0,b"[{"), (0,b"[\n")),
    signature!("pem", "pem", MIB, false; (0,b"-----BEGIN ")),
    signature!("der", "cer", MIB, false; (0,b"\x30\x82")),
    signature!("vm", "vm", 4096, false; (0,b"conectix"), (0,b"vhdxfile"), (0,b"KDMV"), (0,b"QFI\xfb"), (64,b"\x7f\x10\xda\xbe")),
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

    fn candidates(&mut self, signatures: &[Signature]) -> io::Result<Vec<(u64, usize)>> {
        let mut hits = BTreeSet::new();
        let mut window = Vec::new();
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

fn bifragment(
    stream: &mut Stream<'_>,
    sig: Signature,
    start: u64,
    verdict: &Verdict,
    unit: u64,
    max_gap: u64,
    embedded: &[(u64, u64)],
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
    let mut variants: Box<dyn Iterator<Item = (u64, u64, bool)>> = if unit < 4096 {
        Box::new(
            embedded
                .chain(preferred)
                .chain(normal().filter(|item| !aligned(item))),
        )
    } else {
        Box::new(embedded.chain(normal()))
    };
    let clock = Instant::now();
    for (split, gap, embedded) in variants.by_ref().take(4096) {
        if clock.elapsed() > Duration::from_secs(8) {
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
        if let Some(verdict) =
            validate(sig.name, &mut reader)?.filter(|v| v.length > split && v.level.verified())
        {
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

fn min_gap(stream: &Stream<'_>, start: u64, unit: u64, max_gap: u64) -> u64 {
    max_gap.min(stream.size.saturating_sub(start) / unit)
}

fn descending(lo: u64, hi: u64, unit: u64) -> impl Iterator<Item = u64> {
    (0..=hi.saturating_sub(lo) / unit)
        .rev()
        .filter(move |_| lo <= hi)
        .map(move |index| lo + index * unit)
}

fn multifragment(
    stream: &mut Stream<'_>,
    sig: Signature,
    start: u64,
    mut good: u64,
    mut fail: u64,
    unit: u64,
    max_gap: u64,
) -> io::Result<Option<Join>> {
    let mut pieces = vec![(0, start)];
    let clock = Instant::now();
    let mut tries = 0;
    while pieces.len() < 4 {
        let (lo, source) = *pieces.last().expect("a first fragment");
        let begin = good.max(lo + 1) / unit * unit;
        let end = fail.max(good + 1).div_ceil(unit).saturating_mul(unit);
        let splits = descending(begin, end, unit)
            .filter(|&split| split > lo)
            .take(32)
            .collect::<Vec<_>>();
        if splits.is_empty() {
            break;
        }
        let mut next = None;
        'pairs: for gap in 1..=min_gap(stream, source, unit, max_gap) {
            for &split in &splits {
                tries += 1;
                if tries > 6000 || clock.elapsed() > Duration::from_secs(8) {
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
    } = options;
    // The largest cluster of a supported file system is exFAT's 32 MiB.
    if cluster == 0 || cluster > 32 * MIB {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "carve cluster must be 1 through 33554432 bytes",
        ));
    }
    let mut stream = Stream::new(source, ranges)?;
    let candidates = stream.candidates(signatures)?;
    let mut out = Vec::new();
    let (mut claimed, mut soft) = (0, false);
    let mut cache = HashMap::new();
    for &(start, i) in &candidates {
        if start < claimed && !(soft && start % 512 == 0 && claimed - start < 512) {
            continue;
        }
        let sig = signatures[i];
        let Some(mut verdict) = candidate(&mut stream, sig, start)? else {
            continue;
        };
        let offset = stream.origin(start);
        if verdict.level == Level::Handoff {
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
        let limit = sig.limit.min(stream.size - start);
        let mut mapping = vec![(0, start)];
        if verdict.level == Level::Partial
            && fragments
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
            let join = bifragment(&mut stream, sig, start, &verdict, cluster, max_gap, &hints)?;
            let join = if join.is_none() && matches!(sig.name, "png" | "flv" | "zip" | "jpeg") {
                multifragment(
                    &mut stream,
                    sig,
                    start,
                    verdict.good,
                    verdict.fail,
                    cluster,
                    max_gap,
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
                    mapping
                        .iter()
                        .map(|&(at, source)| format!("+{at} at {:#x}", stream.origin(source)))
                        .collect::<Vec<_>>()
                        .join("; ")
                };
                verdict.metadata.push(("fragments", note.into()));
            }
        }
        if verdict.level == Level::Partial && fragments && matches!(sig.name, "qt" | "bmff") {
            if let Some(join) = movie::join(&mut stream, start, &verdict, sig, &candidates)? {
                verdict = join.verdict;
                mapping = join.pieces;
            }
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
        let extents = mapping
            .iter()
            .enumerate()
            .flat_map(|(i, &(logical, source))| {
                let end = mapping.get(i + 1).map_or(length, |piece| piece.0);
                stream.extents(source, end - logical)
            })
            .collect();
        if verdict.level != Level::Partial && mapping.len() == 1 {
            claimed = start + length;
            soft = matches!(sig.name, "html" | "eml" | "mbox");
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
    if text {
        out.extend(text_runs(&mut stream, &out, cluster, text_minimum)?);
    }
    out.sort_by_key(|file| file.offset);
    Ok(out)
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
            if length >= 64 {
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
        };
        let found = carve(&mut disk, &[(0, 1 << 16)], &select(None), options).unwrap();
        assert!(found.iter().all(|file| file.offset == 4096));
    }
}
