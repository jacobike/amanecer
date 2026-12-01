// SPDX-License-Identifier: GPL-3.0-or-later
//! Reassembly of a ZIP archive stored in fragments in any order, guided by its central directory
//! (PKWARE APPNOTE.TXT 6.3.10). The same search as `amanecer/carve/zipfrag.py`: end records within
//! `WINDOW` bytes of the first local header, nearest first; members located at sector-aligned
//! displacements; fragment boundaries where member CRC-32s pass.

use super::Stream;
use crc32fast::Hasher;
use flate2::{Decompress, FlushDecompress, Status};
use std::{collections::HashMap, io};

const WINDOW: u64 = 64 << 20;
const BLOCK: u64 = 16 << 20;
const MAX_EOCD: usize = 16;
const MAX_DIRECTORY: u64 = 16 << 20;
const MAX_PIECES: usize = 64;
const CHECK_BYTES: i64 = 4 << 30;
const LOC: &[u8] = b"PK\x03\x04";
const CEN: &[u8] = b"PK\x01\x02";
const END: &[u8] = b"PK\x05\x06";
const DESC: &[u8] = b"PK\x07\x08";

/// Pieces (logical start, stream offset) of a reassembled file, and its length.
pub(super) type Placed = (Vec<(u64, u64)>, u64);

/// Positions of a byte pattern in the stream, found one block at a time and kept.
pub(super) struct Index {
    pattern: Vec<u8>,
    blocks: HashMap<u64, Vec<u64>>,
}

impl Index {
    pub(super) fn new(pattern: &[u8]) -> Self {
        Self {
            pattern: pattern.to_vec(),
            blocks: HashMap::new(),
        }
    }

    pub(super) fn find(
        &mut self,
        stream: &mut Stream<'_>,
        lo: u64,
        hi: u64,
    ) -> io::Result<Vec<u64>> {
        let mut out = Vec::new();
        for block in lo / BLOCK..hi.div_ceil(BLOCK) {
            if !self.blocks.contains_key(&block) {
                let base = block * BLOCK;
                let mut buf = vec![0; (BLOCK as usize) + self.pattern.len() - 1];
                let n = stream.read(base, &mut buf)?;
                buf.truncate(n);
                let found = buf
                    .windows(self.pattern.len())
                    .take(BLOCK as usize)
                    .enumerate()
                    .filter(|(_, window)| *window == self.pattern.as_slice())
                    .map(|(i, _)| base + i as u64)
                    .collect();
                self.blocks.insert(block, found);
            }
            out.extend(
                self.blocks[&block]
                    .iter()
                    .copied()
                    .filter(|&p| lo <= p && p < hi),
            );
        }
        Ok(out)
    }
}

pub(super) struct Indexes {
    loc: Index,
    end: Index,
}

impl Indexes {
    pub(super) fn new() -> Self {
        Self {
            loc: Index::new(LOC),
            end: Index::new(END),
        }
    }
}

pub(super) fn read(stream: &mut Stream<'_>, at: u64, n: usize) -> io::Result<Vec<u8>> {
    let mut buf = vec![0; n];
    let got = stream.read(at, &mut buf)?;
    buf.truncate(got);
    Ok(buf)
}

fn u16_at(b: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([b[at], b[at + 1]])
}

fn u32_at(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(b[at..at + 4].try_into().unwrap())
}

/// (flags, method, crc, compressed, uncompressed, name length, extra length).
fn local(h: &[u8]) -> Option<(u16, u16, u32, u32, u32, u16, u16)> {
    (h.len() >= 30 && &h[..4] == LOC).then(|| {
        (
            u16_at(h, 6),
            u16_at(h, 8),
            u32_at(h, 14),
            u32_at(h, 18),
            u32_at(h, 22),
            u16_at(h, 26),
            u16_at(h, 28),
        )
    })
}

/// (offset, flags, method, crc, compressed, uncompressed, name)
type Entry = (u64, u16, u16, u32, u32, u32, Vec<u8>);

fn directory(cd: &[u8], count: usize) -> Option<Vec<Entry>> {
    let (mut out, mut p) = (Vec::new(), 0);
    while p < cd.len() {
        if p + 46 > cd.len() || &cd[p..p + 4] != CEN {
            return None;
        }
        let (nl, xl, cl) = (
            usize::from(u16_at(cd, p + 28)),
            usize::from(u16_at(cd, p + 30)),
            usize::from(u16_at(cd, p + 32)),
        );
        let name = cd.get(p + 46..p + 46 + nl)?.to_vec();
        out.push((
            u64::from(u32_at(cd, p + 42)),
            u16_at(cd, p + 8),
            u16_at(cd, p + 10),
            u32_at(cd, p + 16),
            u32_at(cd, p + 20),
            u32_at(cd, p + 24),
            name,
        ));
        p += 46 + nl + xl + cl;
    }
    (p == cd.len() && out.len() == count).then_some(out)
}

fn matches(h: &[u8], name: &[u8], entry: &Entry) -> bool {
    let Some((flags, method, crc, csz, usz, nl, _)) = local(h) else {
        return false;
    };
    if method != entry.2 || name != entry.6.as_slice() || usize::from(nl) != entry.6.len() {
        return false;
    }
    flags & 8 != 0 || (crc, csz, usz) == (entry.3, entry.4, entry.5)
}

/// Reader over pieces (logical start, displacement): logical x is stream x + displacement.
pub(super) struct Logical<'s, 'a> {
    pub(super) stream: &'s mut Stream<'a>,
    pub(super) pieces: &'s [(u64, i64)],
}

impl Logical<'_, '_> {
    pub(super) fn bytes(&mut self, mut off: u64, n: usize) -> io::Result<Vec<u8>> {
        let mut out = Vec::with_capacity(n);
        let end = off + n as u64;
        while off < end {
            let i = self.pieces.partition_point(|&(start, _)| start <= off) - 1;
            let hi = self.pieces.get(i + 1).map_or(end, |p| p.0).min(end);
            let k = (hi - off) as usize;
            let at = off as i64 + self.pieces[i].1;
            let mut buf = vec![0; k];
            let got = if at < 0 {
                0
            } else {
                self.stream.read(at as u64, &mut buf)?
            };
            out.extend_from_slice(&buf[..got]);
            if got < k {
                break;
            }
            off += k as u64;
        }
        Ok(out)
    }
}

fn member_ok(r: &mut Logical<'_, '_>, entry: &Entry, at: u64, end: u64) -> io::Result<bool> {
    let &(_, flags, method, crc, csz, usz, _) = entry;
    let h = r.bytes(at, 30)?;
    let Some(loc) = local(&h) else {
        return Ok(false);
    };
    if flags & 1 != 0 || !matches!(method, 0 | 8) || csz == u32::MAX || usz == u32::MAX {
        return Ok(false);
    }
    let name = r.bytes(at + 30, usize::from(loc.5))?;
    if !matches(&h, &name, entry) {
        return Ok(false);
    }
    let p = at + 30 + u64::from(loc.5) + u64::from(loc.6);
    let stop = p + u64::from(csz);
    if stop > end {
        return Ok(false);
    }
    let mut decoder = Decompress::new(false);
    let mut output = vec![0; 64 << 10];
    let mut hasher = Hasher::new();
    let (mut n, mut q, mut ended) = (0u64, p, false);
    while q < stop {
        let b = r.bytes(q, (stop - q).min(1 << 20) as usize)?;
        if b.is_empty() {
            return Ok(false);
        }
        q += b.len() as u64;
        if method == 0 {
            hasher.update(&b);
            n += b.len() as u64;
            continue;
        }
        let mut pos = 0;
        loop {
            if ended {
                return Ok(false);
            }
            let (before_in, before_out) = (decoder.total_in(), decoder.total_out());
            let Ok(status) = decoder.decompress(&b[pos..], &mut output, FlushDecompress::None)
            else {
                return Ok(false);
            };
            let consumed = (decoder.total_in() - before_in) as usize;
            let produced = (decoder.total_out() - before_out) as usize;
            hasher.update(&output[..produced]);
            n += produced as u64;
            pos += consumed;
            if status == Status::StreamEnd {
                ended = true;
                if pos < b.len() || q < stop {
                    return Ok(false);
                }
                break;
            }
            if pos == b.len() && produced < output.len() {
                break;
            }
            if consumed == 0 && produced == 0 {
                return Ok(false);
            }
        }
    }
    if method == 8 && !ended || hasher.finalize() != crc || n != u64::from(usz) {
        return Ok(false);
    }
    if flags & 8 != 0 {
        let t = r.bytes(stop, 16)?;
        let t = if t.starts_with(DESC) { &t[4..] } else { &t[..] };
        if t.len() < 12 || (u32_at(t, 0), u32_at(t, 4), u32_at(t, 8)) != (crc, csz, usz) {
            return Ok(false);
        }
    }
    Ok(true)
}

struct Spent;

struct Search<'s, 'a> {
    stream: &'s mut Stream<'a>,
    members: &'s [Entry],
    budget: i64,
}

impl Search<'_, '_> {
    fn start(&self, j: usize, b: usize, hi: u64) -> u64 {
        if j < b {
            self.members[j].0
        } else {
            hi
        }
    }

    fn ok(&mut self, j: usize, b: usize, hi: u64, pieces: &[(u64, i64)]) -> Result<bool, Spent> {
        self.budget -= i64::from(self.members[j].4).max(4096);
        if self.budget < 0 {
            return Err(Spent);
        }
        let end = self.start(j + 1, b, hi);
        let at = self.members[j].0;
        let mut reader = Logical {
            stream: self.stream,
            pieces,
        };
        Ok(member_ok(&mut reader, &self.members[j], at, end).unwrap_or(false))
    }

    #[allow(clippy::too_many_arguments)]
    fn boundary(
        &mut self,
        a: usize,
        b: usize,
        da: i64,
        db: i64,
        lo: u64,
        hi: u64,
        ends: &[i64],
    ) -> Result<Option<Vec<(u64, i64)>>, Spent> {
        let mut j1 = a;
        while j1 < b && self.ok(j1, b, hi, &[(0, da)])? {
            j1 += 1;
        }
        let mut j2 = b as i64 - 1;
        while j2 >= a as i64 && self.ok(j2 as usize, b, hi, &[(0, db)])? {
            j2 -= 1;
        }
        if j1 as i64 > j2 {
            for x in (j2 + 1) as usize..=j1 {
                let s = self.start(x, b, hi);
                if s.is_multiple_of(512) && lo < s && s <= hi {
                    return Ok(Some(vec![(s, db)]));
                }
            }
            return Ok(None);
        }
        if (j1 as i64) < j2 {
            return Ok(None);
        }
        let (first, last) = (self.start(j1, b, hi), self.start(j1 + 1, b, hi));
        // A piece lies inside the stream: the da piece ends by stream.size and the db piece starts
        // at or after 0, so the splits tried grow with the stream, not with the stated directory
        // offset.
        let top = (((last - 1) / 512 * 512) as i64)
            .min((self.stream.size as i64 - da).div_euclid(512) * 512);
        let n = if top > first as i64 {
            (top - first as i64 - 1) as u64 / 512 + 1
        } else {
            0
        };
        let splits = (0..n).map(|k| top as u64 - 512 * k);
        for s in splits.clone() {
            if s as i64 + db < 0 {
                break;
            }
            if self.ok(j1, b, hi, &[(0, da), (s, db)])? {
                return Ok(Some(vec![(s, db)]));
            }
        }
        for s1 in splits {
            let cut = s1 as i64 + da;
            let mut starts = ends.to_vec();
            starts.push(cut);
            starts.sort_unstable();
            starts.dedup();
            for &fm in &starts {
                if fm == cut {
                    continue;
                }
                for &pb in &starts {
                    let s2 = pb - db;
                    if pb == fm || s2 <= s1 as i64 || s2 >= last as i64 || s2 % 512 != 0 {
                        continue;
                    }
                    let pieces = [(0, da), (s1, fm - s1 as i64), (s2 as u64, db)];
                    if self.ok(j1, b, hi, &pieces)? {
                        return Ok(Some(pieces[1..].to_vec()));
                    }
                }
            }
        }
        Ok(None)
    }
}

fn ceil512(x: i64) -> i64 {
    x.div_euclid(512) * 512 + if x.rem_euclid(512) != 0 { 512 } else { 0 }
}

#[allow(clippy::too_many_arguments)]
fn layout(
    stream: &mut Stream<'_>,
    start: u64,
    indexes: &mut Indexes,
    members: &[Entry],
    cd_off: u64,
    cd_delta: i64,
    total: u64,
    lo: u64,
    hi: u64,
) -> io::Result<Option<Vec<(u64, u64)>>> {
    let locs = indexes.loc.find(stream, lo, hi)?;
    let mut by_residue: HashMap<u64, Vec<u64>> = HashMap::new();
    for p in locs {
        by_residue.entry(p % 512).or_default().push(p);
    }
    let mut anchors: Vec<(u64, i64, usize)> = vec![(0, start as i64, 0)];
    for (i, entry) in members.iter().enumerate().skip(1) {
        let at = entry.0;
        let want = at as i64 + anchors.last().unwrap().1;
        let mut best: Option<u64> = None;
        for &p in by_residue
            .get(&(want.rem_euclid(512) as u64))
            .map_or(&[][..], |v| v.as_slice())
        {
            let h = read(stream, p, 30)?;
            let Some(loc) = local(&h) else { continue };
            let name = read(stream, p + 30, usize::from(loc.5))?;
            if !matches(&h, &name, entry) {
                continue;
            }
            let key = |q: u64| ((q as i64 - want).unsigned_abs(), q);
            if best.is_none_or(|b| key(p) < key(b)) {
                best = Some(p);
            }
        }
        if let Some(p) = best {
            anchors.push((at, p as i64 - at as i64, i));
        }
    }
    let mut pieces: Vec<(u64, i64)> = vec![(0, start as i64)];
    let mut ends = vec![ceil512(total as i64 + cd_delta)];
    let mut search = Search {
        stream,
        members,
        budget: CHECK_BYTES,
    };
    for k in 1..=anchors.len() {
        let (a_at, da, ai) = anchors[k - 1];
        let (b_at, db, bi) = anchors
            .get(k)
            .copied()
            .unwrap_or((cd_off, cd_delta, members.len()));
        if da == db {
            continue;
        }
        let Ok(got) = search.boundary(ai, bi, da, db, a_at, b_at, &ends) else {
            return Ok(None);
        };
        let Some(got) = got else {
            return Ok(None);
        };
        for (s, d) in got {
            let prev = pieces.last().unwrap().1;
            ends.push(ceil512(s as i64 + prev));
            pieces.push((s, d));
        }
        if pieces.len() > MAX_PIECES {
            return Ok(None);
        }
    }
    Ok(Some(
        pieces
            .into_iter()
            .map(|(at, d)| (at, (at as i64 + d) as u64))
            .collect(),
    ))
}

/// (pieces (logical start, stream offset), length) of the archive whose first local header is at
/// stream offset `start`.
pub(super) fn reassemble(
    stream: &mut Stream<'_>,
    start: u64,
    max_size: u64,
    indexes: &mut Indexes,
) -> io::Result<Option<Placed>> {
    let h = read(stream, start, 30)?;
    let Some(loc) = local(&h) else {
        return Ok(None);
    };
    let name = read(stream, start + 30, usize::from(loc.5))?;
    let (lo, hi) = (
        start.saturating_sub(WINDOW),
        stream.size.min(start + WINDOW),
    );
    let mut ends = indexes.end.find(stream, lo, hi)?;
    ends.sort_by_key(|&e| (e.abs_diff(start), e));
    for &e in ends.iter().take(MAX_EOCD) {
        let mut rec = [0; 22];
        if stream.read(e, &mut rec)? < 22 {
            continue;
        }
        let (disk, cd_disk, count) = (u16_at(&rec, 4), u16_at(&rec, 6), u16_at(&rec, 10));
        let (cd_size, cd_off, clen) = (
            u64::from(u32_at(&rec, 12)),
            u64::from(u32_at(&rec, 16)),
            u64::from(u16_at(&rec, 20)),
        );
        if disk != 0 || cd_disk != 0 || count == 0 || cd_size > MAX_DIRECTORY || cd_size > e {
            continue;
        }
        let total = cd_off + cd_size + 22 + clen;
        let mut comment = vec![0; clen as usize];
        if total > max_size || stream.read(e + 22, &mut comment)? < comment.len() {
            continue;
        }
        let cd = read(stream, e - cd_size, cd_size as usize)?;
        let Some(mut members) = directory(&cd, usize::from(count)) else {
            continue;
        };
        members.sort();
        if members[0].0 != 0
            || !matches(&h, &name, &members[0])
            || members.last().unwrap().0 >= cd_off
            || members.windows(2).any(|w| w[0].0 == w[1].0)
        {
            continue;
        }
        let cd_delta = (e - cd_size) as i64 - cd_off as i64;
        let Some(pieces) = layout(
            stream, start, indexes, &members, cd_off, cd_delta, total, lo, hi,
        )?
        else {
            continue;
        };
        let mut spans: Vec<(i64, i64)> = pieces
            .iter()
            .enumerate()
            .map(|(i, &(at, so))| {
                let end = pieces.get(i + 1).map_or(total, |p| p.0);
                (so as i64, so as i64 + (end - at) as i64)
            })
            .collect();
        spans.sort_unstable();
        if spans[0].0 < 0
            || spans.iter().any(|s| s.1 > stream.size as i64)
            || spans.windows(2).any(|w| w[0].1 > w[1].0)
        {
            continue;
        }
        return Ok(Some((pieces, total)));
    }
    Ok(None)
}
