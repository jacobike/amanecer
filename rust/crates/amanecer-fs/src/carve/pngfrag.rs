// SPDX-License-Identifier: GPL-3.0-or-later
//! Reassembly of a PNG stored in fragments in any order, one chunk CRC-32 at a time; the same
//! search as `amanecer/carve/pngfrag.py`. Where a chunk fails, the continuation is back-solved
//! from chunk headers at sector-aligned displacements within `WINDOW` bytes (two pieces), or the
//! middle piece of a chunk split over three fragments is found by CRC-32 algebra over prefix CRCs
//! at every sector boundary. A join is kept only when exactly one candidate passes.

use super::zipfrag::{read, Index, Logical, Placed};
use super::Stream;
use std::{
    collections::{BTreeSet, HashMap},
    io,
};

const WINDOW: u64 = 64 << 20;
const MAX_PIECES: usize = 64;
const MAX_PLACES: usize = 64;
const CHECK_BYTES: i64 = 1 << 30;
const STRETCHES: i64 = 1 << 24;
const S: u64 = 512;
const SIG: &[u8] = b"\x89PNG\r\n\x1a\n";

#[derive(Default)]
pub(super) struct Indexes {
    by_type: HashMap<[u8; 4], Index>,
    prefix: Option<Prefix>,
}

impl Indexes {
    pub(super) fn new() -> Self {
        Self::default()
    }

    fn find(
        &mut self,
        stream: &mut Stream<'_>,
        kind: [u8; 4],
        lo: u64,
        hi: u64,
    ) -> io::Result<Vec<u64>> {
        self.by_type
            .entry(kind)
            .or_insert_with(|| Index::new(&kind))
            .find(stream, lo, hi)
    }

    fn prefixes(&mut self, stream: &mut Stream<'_>, lo: u64, hi: u64) -> io::Result<&Prefix> {
        if self
            .prefix
            .as_ref()
            .is_none_or(|p| (p.origin, p.end) != (lo, hi))
        {
            self.prefix = Some(Prefix::new(stream, lo, hi)?);
        }
        Ok(self.prefix.as_ref().expect("just built"))
    }
}

/// crc32 of stream[origin .. origin + 512 k] for k = 0..=n (origin sector-aligned).
struct Prefix {
    origin: u64,
    end: u64,
    p: Vec<u32>,
}

impl Prefix {
    fn new(stream: &mut Stream<'_>, origin: u64, end: u64) -> io::Result<Self> {
        let (mut p, mut c) = (vec![0u32], crc32fast::Hasher::new());
        let mut q = origin;
        while q < end {
            let b = read(stream, q, (end - q).min(1 << 20) as usize)?;
            for sector in b.as_chunks::<{ S as usize }>().0 {
                c.update(sector);
                p.push(c.clone().finalize());
            }
            if b.len() % S as usize != 0 || b.is_empty() {
                break;
            }
            q += b.len() as u64;
        }
        Ok(Self { origin, end, p })
    }
}

// CRC-32 over GF(2): a linear map on 32-bit values is 32 columns (the images of each bit);
// crc32(A + B) == shift(len(B), crc32(A)) ^ crc32(B).
type Map = [u32; 32];

fn times(cols: &Map, mut v: u32) -> u32 {
    let (mut out, mut i) = (0, 0);
    while v != 0 {
        if v & 1 != 0 {
            out ^= cols[i];
        }
        v >>= 1;
        i += 1;
    }
    out
}

fn compose(a: &Map, b: &Map) -> Map {
    b.map(|c| times(a, c))
}

fn identity() -> Map {
    std::array::from_fn(|b| 1 << b)
}

/// Shift by 2**i bytes, for i < 48.
fn powers() -> &'static [Map; 48] {
    static POWERS: std::sync::OnceLock<[Map; 48]> = std::sync::OnceLock::new();
    POWERS.get_or_init(|| {
        let mut m: Map = std::array::from_fn(|b| if b == 0 { 0xEDB8_8320 } else { 1 << (b - 1) });
        for _ in 0..3 {
            m = compose(&m, &m);
        }
        std::array::from_fn(|_| {
            let here = m;
            m = compose(&m, &m);
            here
        })
    })
}

fn shift_cols(mut n: u64) -> Map {
    let (mut cols, mut i) = (identity(), 0);
    while n != 0 {
        if n & 1 != 0 {
            cols = compose(&powers()[i], &cols);
        }
        n >>= 1;
        i += 1;
    }
    cols
}

fn inverse(cols: &Map) -> Map {
    let mut pairs: [(u32, u32); 32] = std::array::from_fn(|i| (cols[i], 1 << i));
    for j in 0..32 {
        let k = (j..32)
            .find(|&k| pairs[k].0 >> j & 1 != 0)
            .expect("a shift is invertible");
        pairs.swap(j, k);
        for k in 0..32 {
            if k != j && pairs[k].0 >> j & 1 != 0 {
                pairs[k] = (pairs[k].0 ^ pairs[j].0, pairs[k].1 ^ pairs[j].1);
            }
        }
    }
    std::array::from_fn(|j| pairs[j].1)
}

fn tables(cols: &Map) -> Vec<[u32; 256]> {
    (0..4)
        .map(|b| std::array::from_fn(|v| times(cols, (v as u32) << (8 * b))))
        .collect()
}

fn header(h: &[u8]) -> Option<(u64, [u8; 4])> {
    if h.len() < 8 {
        return None;
    }
    let length = u64::from(u32::from_be_bytes(h[..4].try_into().unwrap()));
    let kind: [u8; 4] = h[4..8].try_into().unwrap();
    (length <= 1 << 31 && kind.iter().all(u8::is_ascii_alphabetic)).then_some((length, kind))
}

fn chunk_ok(r: &mut Logical<'_, '_>, at: u64) -> io::Result<Option<(u64, [u8; 4])>> {
    let Some((length, kind)) = header(&r.bytes(at, 8)?) else {
        return Ok(None);
    };
    let mut crc = crc32fast::Hasher::new();
    crc.update(&kind);
    let (mut q, mut left) = (at + 8, length);
    while left > 0 {
        let b = r.bytes(q, left.min(1 << 20) as usize)?;
        if b.is_empty() {
            return Ok(None);
        }
        crc.update(&b);
        q += b.len() as u64;
        left -= b.len() as u64;
    }
    let stored = r.bytes(q, 4)?;
    if stored.len() < 4 || u32::from_be_bytes(stored[..4].try_into().unwrap()) != crc.finalize() {
        return Ok(None);
    }
    Ok(Some((length, kind)))
}

/// Bytes left to spend on one file's search: chunk bytes checked, and stretch CRCs evaluated by
/// the three-piece search. A bound on the search, not a result.
struct Budget {
    checks: i64,
    stretches: i64,
}

struct Spent;

/// (pieces (logical start, stream offset), length) of the PNG whose signature is at `start`.
pub(super) fn reassemble(
    stream: &mut Stream<'_>,
    start: u64,
    max_size: u64,
    indexes: &mut Indexes,
) -> io::Result<Option<Placed>> {
    if read(stream, start, 8)? != SIG {
        return Ok(None);
    }
    let (lo, hi) = (
        start.saturating_sub(WINDOW) / S * S,
        stream.size.min(start + WINDOW),
    );
    let mut pieces: Vec<(u64, i64)> = vec![(0, start as i64)];
    let mut kinds: BTreeSet<[u8; 4]> = [*b"IDAT", *b"IEND"].into();
    let mut budget = Budget {
        checks: CHECK_BYTES,
        stretches: STRETCHES,
    };
    let mut p = 8u64;
    loop {
        if p >= max_size {
            return Ok(None);
        }
        let got = chunk_ok(
            &mut Logical {
                stream,
                pieces: &pieces,
            },
            p,
        )?;
        if let Some((length, kind)) = got {
            kinds.insert(kind);
            p += 12 + length;
            if &kind == b"IEND" {
                break;
            }
            continue;
        }
        if pieces.len() >= MAX_PIECES {
            return Ok(None);
        }
        let Ok(Some(more)) = place(stream, indexes, &pieces, p, &kinds, lo, hi, &mut budget)?
        else {
            return Ok(None);
        };
        pieces.extend(more);
    }
    let out: Vec<(u64, u64)> = pieces
        .iter()
        .map(|&(at, d)| (at, (at as i64 + d) as u64))
        .collect();
    let mut spans: Vec<(i64, i64)> = out
        .iter()
        .enumerate()
        .map(|(i, &(at, so))| {
            let end = out.get(i + 1).map_or(p, |piece| piece.0);
            (so as i64, so as i64 + (end - at) as i64)
        })
        .collect();
    spans.sort_unstable();
    if spans[0].0 < 0
        || spans.iter().any(|s| s.1 > stream.size as i64)
        || spans.windows(2).any(|w| w[0].1 > w[1].0)
    {
        return Ok(None);
    }
    Ok(Some((out, p)))
}

/// Stream positions of plausible chunk headers of the given types in [lo, hi), sorted.
fn heads(
    stream: &mut Stream<'_>,
    indexes: &mut Indexes,
    kinds: &BTreeSet<[u8; 4]>,
    lo: u64,
    hi: u64,
) -> io::Result<Vec<i64>> {
    let mut out = BTreeSet::new();
    for &kind in kinds {
        for t in indexes.find(stream, kind, lo, hi)? {
            if t >= 4 && header(&read(stream, t - 4, 8)?).is_some() {
                out.insert(t as i64 - 4);
            }
        }
    }
    Ok(out.into_iter().collect())
}

type More = Result<Option<Vec<(u64, i64)>>, Spent>;

#[allow(clippy::too_many_arguments)]
fn place(
    stream: &mut Stream<'_>,
    indexes: &mut Indexes,
    pieces: &[(u64, i64)],
    cs: u64,
    kinds: &BTreeSet<[u8; 4]>,
    lo: u64,
    hi: u64,
    budget: &mut Budget,
) -> io::Result<More> {
    let (last, cur) = *pieces.last().unwrap();
    let hd = header(&Logical { stream, pieces }.bytes(cs, 8)?);
    let (targets, top) = match hd {
        Some((length, _)) => (vec![cs, cs + 12 + length], cs + 12 + length),
        None => (vec![cs], cs + 7),
    };
    let mut splits = Vec::new();
    let mut s = top / S * S;
    while s >= cs {
        if s > last {
            splits.push(s);
        }
        if s < S {
            break;
        }
        s -= S;
    }
    if splits.is_empty() {
        return Ok(Ok(None));
    }
    let heads = heads(stream, indexes, kinds, lo, hi)?;
    let places: BTreeSet<i64> = targets
        .iter()
        .flat_map(|&target| heads.iter().map(move |&h| h - target as i64))
        .filter(|&d| d.rem_euclid(S as i64) == 0 && d != cur)
        .collect();
    let mut places: Vec<i64> = places.into_iter().collect();
    places.sort_by_key(|&d| ((d - cur).unsigned_abs(), d));
    let mut trial = pieces.to_vec();
    trial.push((0, 0));
    let mut hits = BTreeSet::new();
    for &d in places.iter().take(MAX_PLACES) {
        for &s in &splits {
            *trial.last_mut().unwrap() = (s, d);
            let mut joined = Logical {
                stream,
                pieces: &trial,
            };
            let h2 = header(&joined.bytes(cs, 8)?);
            budget.checks -= 12 + h2.map_or(0, |h| h.0 as i64);
            if budget.checks < 0 {
                return Ok(Err(Spent));
            }
            if h2.is_some() && chunk_ok(&mut joined, cs)?.is_some() {
                hits.insert((s, d));
            }
        }
    }
    if !hits.is_empty() {
        return Ok(Ok((hits.len() == 1).then(|| hits.into_iter().collect())));
    }
    let Some((length, _)) = hd else {
        return Ok(Ok(None));
    };
    middle(
        stream,
        indexes,
        pieces,
        cs,
        12 + length,
        &heads,
        lo,
        hi,
        budget,
    )
}

/// Stream spans of the pieces, the last one ending at logical `upto`.
fn spans(pieces: &[(u64, i64)], upto: u64) -> Vec<(i64, i64)> {
    pieces
        .iter()
        .enumerate()
        .map(|(i, &(at, d))| {
            let end = pieces.get(i + 1).map_or(upto, |p| p.0);
            (at as i64 + d, end as i64 + d)
        })
        .collect()
}

/// Three-piece join of the chunk of `whole` bytes at logical `cs` (header in the current piece)
/// by CRC algebra: the chunk breaks at s1, continues in a middle piece of L bytes at t1 and ends
/// in a piece followed by the header at p. Kept only when exactly one (s1, t1, L, p) passes.
#[allow(clippy::too_many_arguments)]
fn middle(
    stream: &mut Stream<'_>,
    indexes: &mut Indexes,
    pieces: &[(u64, i64)],
    cs: u64,
    whole: u64,
    heads: &[i64],
    lo: u64,
    hi: u64,
    budget: &mut Budget,
) -> io::Result<More> {
    let last = pieces.last().unwrap().0;
    // logical position of the stored CRC
    let end = cs + whole - 4;
    let splits: Vec<u64> = ((cs + 8).div_ceil(S) * S..end.saturating_sub(S))
        .step_by(S as usize)
        .filter(|&s| s > last)
        .collect();
    if splits.is_empty() {
        return Ok(Ok(None));
    }
    let mut by_residue: HashMap<u64, Vec<i64>> = HashMap::new();
    for &h in heads {
        by_residue
            .entry(h.rem_euclid(S as i64) as u64)
            .or_default()
            .push(h);
    }
    let mut a_crc = HashMap::new();
    for &s in &splits {
        let a = Logical { stream, pieces }.bytes(cs + 4, (s - cs - 4) as usize)?;
        a_crc.insert(s, crc32fast::hash(&a));
    }
    let (origin, prefix) = {
        let pre = indexes.prefixes(stream, lo, hi)?;
        (pre.origin, pre.p.clone())
    };
    let n = prefix.len() as u64 - 1;
    let mut unshift: HashMap<u64, Map> = HashMap::new();
    let mut hits = BTreeSet::new();
    for m in 1..=(end - splits[0] - 1) / S {
        let length = m * S;
        let shift_l = shift_cols(length);
        let mut queries: HashMap<u32, Vec<(u64, i64, i64)>> = HashMap::new();
        for &s1 in &splits {
            if end <= s1 + length {
                continue;
            }
            // chunk data bytes in the third piece, which starts at p - c_len - 4
            let c_len = end - s1 - length;
            for &p in by_residue
                .get(&((c_len + 4) % S))
                .map_or(&[][..], |v| v.as_slice())
            {
                let t2 = p - c_len as i64 - 4;
                if t2 < lo as i64 {
                    continue;
                }
                let tail = read(stream, t2 as u64, c_len as usize + 4)?;
                if tail.len() < c_len as usize + 4 {
                    continue;
                }
                let inv = unshift
                    .entry(c_len)
                    .or_insert_with(|| inverse(&shift_cols(c_len)));
                let stored = u32::from_be_bytes(tail[c_len as usize..].try_into().unwrap());
                let want = times(inv, stored ^ crc32fast::hash(&tail[..c_len as usize]))
                    ^ times(&shift_l, a_crc[&s1]);
                queries.entry(want).or_default().push((s1, t2, p));
            }
        }
        if queries.is_empty() || n < m {
            continue;
        }
        budget.stretches -= (n - m + 1) as i64;
        if budget.stretches < 0 {
            return Ok(Err(Spent));
        }
        let t = tables(&shift_l);
        for i in 0..=(n - m) as usize {
            let c = prefix[i];
            let v = prefix[i + m as usize]
                ^ t[0][(c & 255) as usize]
                ^ t[1][(c >> 8 & 255) as usize]
                ^ t[2][(c >> 16 & 255) as usize]
                ^ t[3][(c >> 24) as usize];
            let Some(cands) = queries.get(&v) else {
                continue;
            };
            let t1 = (origin + i as u64 * S) as i64;
            for &(s1, t2, p) in cands {
                if let Some(hit) = check3(stream, pieces, cs, s1, t1, length, t2, p)? {
                    hits.insert(hit);
                }
            }
        }
    }
    if hits.len() != 1 {
        return Ok(Ok(None));
    }
    let (s1, t1, length, d2) = hits.into_iter().next().unwrap();
    Ok(Ok(Some(vec![(s1, t1 - s1 as i64), (s1 + length, d2)])))
}

/// (s1, t1, L, d2) when the middle piece [t1, t1 + L) and the third piece from t2 (up to the
/// header at p) overlap neither each other nor the pieces before, and the chunk passes.
#[allow(clippy::too_many_arguments)]
fn check3(
    stream: &mut Stream<'_>,
    pieces: &[(u64, i64)],
    cs: u64,
    s1: u64,
    t1: i64,
    length: u64,
    t2: i64,
    p: i64,
) -> io::Result<Option<(u64, i64, u64, i64)>> {
    let mut all = spans(pieces, s1);
    all.push((t1, t1 + length as i64));
    all.push((t2, p));
    all.sort_unstable();
    if all.windows(2).any(|w| w[0].1 > w[1].0) {
        return Ok(None);
    }
    let d2 = t2 - (s1 + length) as i64;
    let mut trial = pieces.to_vec();
    trial.push((s1, t1 - s1 as i64));
    trial.push((s1 + length, d2));
    let ok = chunk_ok(
        &mut Logical {
            stream,
            pieces: &trial,
        },
        cs,
    )?;
    Ok(ok.map(|_| (s1, t1, length, d2)))
}
