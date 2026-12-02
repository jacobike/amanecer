// SPDX-License-Identifier: GPL-3.0-or-later
use super::{be16, be32, latin1, le16, le32, Reader, Verdict};
use serde_json::Value;
use std::{
    collections::{btree_map::Entry, BTreeMap, BTreeSet, HashMap},
    io,
};

const JPEG: &str = "jpg";
type Metadata = Vec<(&'static str, Value)>;

fn record(metadata: &mut Metadata, key: &'static str, value: Value) {
    if let Some(field) = metadata.iter_mut().find(|(field, _)| *field == key) {
        field.1 = value;
    } else {
        metadata.push((key, value));
    }
}

pub(super) fn jpeg(r: &mut impl Reader) -> io::Result<Option<Verdict>> {
    if r.bytes(0, 3)? != [255, 216, 255] {
        return Ok(None);
    }
    let mut p = 2;
    let mut good = 2;
    let mut scan = false;
    let mut metadata = Vec::new();
    let mut marker = [0; 4];
    while p < r.limit() {
        let n = r.read(p, &mut marker)?;
        if n < 2 || marker[0] != 255 {
            break;
        }
        let tag = marker[1];
        match tag {
            0xff => {
                p += 1;
                continue;
            }
            0xd9 if scan => return Ok(Some(Verdict::structure(p + 2, JPEG).meta(metadata))),
            0xd9 => break,
            1 | 0xd0..=0xd7 => {
                p += 2;
                continue;
            }
            0 | 0xd8 => break,
            _ => {}
        }
        if n < 4 {
            break;
        }
        let length = usize::from(be16(&marker, 2));
        if length < 2 {
            break;
        }
        if tag == 0xe1 && !metadata.iter().any(|&(name, _)| name == "exif") {
            let payload = r.bytes(p + 4, length - 2)?;
            if let Some(exif) = payload.strip_prefix(b"Exif\0\0") {
                metadata.push(("exif", true.into()));
                exif_tags(exif, &mut metadata);
            }
        }
        p += 2 + length as u64;
        if !scan {
            good = p;
        }
        if tag == 0xda {
            scan = true;
            let (end, valid, last) = jpeg_scan(r, p)?;
            p = end;
            good = last;
            if !valid {
                break;
            }
        }
    }
    Ok(Some(Verdict::partial(good, p, JPEG).meta(metadata)))
}

fn jpeg_scan(r: &mut impl Reader, mut offset: u64) -> io::Result<(u64, bool, u64)> {
    const WINDOW: usize = 1 << 16;
    const ZERO: usize = 4096;
    let mut next = None;
    let mut good = offset;
    let mut bytes = vec![0; WINDOW + ZERO - 1];
    while offset < r.limit() {
        let n = r.read(offset, &mut bytes)?;
        if n == 0 {
            break;
        }
        let scan_size = n.min(WINDOW);
        let mut zero_run = 0;
        let zero = bytes[..n].iter().enumerate().find_map(|(i, &byte)| {
            zero_run = if byte == 0 { zero_run + 1 } else { 0 };
            (zero_run == ZERO).then_some(i + 1 - zero_run)
        });
        let mut i = 0;
        loop {
            let next_byte = bytes[i..scan_size]
                .iter()
                .position(|&byte| byte == 0xff)
                .map(|j| i + j);
            if let Some(at) = zero.filter(|&at| next_byte.is_none_or(|marker| marker > at)) {
                return Ok((offset + at as u64, false, good));
            }
            let Some(j) = next_byte else {
                break;
            };
            if j + 1 >= scan_size {
                break;
            }
            match bytes[j + 1] {
                0 => i = j + 2,
                0xd0..=0xd7 => {
                    let index = bytes[j + 1] - 0xd0;
                    if next.is_some_and(|expect| index != expect) {
                        return Ok((offset + j as u64, false, good));
                    }
                    next = Some((index + 1) & 7);
                    good = offset + j as u64;
                    i = j + 2;
                }
                0xff => i = j + 1,
                0xd9 | 0xc4 | 0xda | 0xdb | 0xdd | 0xfe | 0xdc | 0xcc | 0xe0..=0xef => {
                    return Ok((offset + j as u64, true, good));
                }
                _ => return Ok((offset + j as u64, false, good)),
            }
        }
        offset += (scan_size - usize::from(scan_size > 1 && bytes[scan_size - 1] == 0xff)) as u64;
    }
    Ok((offset, false, good))
}

#[derive(Clone, Copy)]
struct TiffOrder(bool);
impl TiffOrder {
    fn parse(head: &[u8]) -> Option<Self> {
        if head.len() < 8 {
            return None;
        }
        match &head[..4] {
            b"II*\0" => Some(Self(true)),
            b"MM\0*" => Some(Self(false)),
            _ => None,
        }
    }
    fn short(self, data: &[u8], offset: usize) -> u16 {
        if self.0 {
            le16(data, offset)
        } else {
            be16(data, offset)
        }
    }
    fn long(self, data: &[u8], offset: usize) -> u32 {
        if self.0 {
            le32(data, offset)
        } else {
            be32(data, offset)
        }
    }
}

fn key(tag: u16) -> Option<&'static str> {
    Some(match tag {
        0x10e => "description",
        0x10f => "make",
        0x110 => "model",
        0x131 => "software",
        0x132 => "datetime",
        0x13b => "artist",
        0x8298 => "copyright",
        _ => return None,
    })
}

fn raw_text(bytes: &[u8]) -> String {
    latin1(bytes.split(|&b| b == 0).next().unwrap_or_default())
        .trim()
        .to_owned()
}

fn exif_tags(bytes: &[u8], output: &mut Metadata) {
    let Some(order) = TiffOrder::parse(bytes) else {
        return;
    };
    let first = order.long(bytes, 4) as usize;
    let Some(data) = bytes.get(first..).filter(|b| b.len() >= 2) else {
        return;
    };
    let count = usize::from(order.short(data, 0)).min(256);
    for (i, row) in data[2..].as_chunks::<12>().0.iter().take(count).enumerate() {
        let Some(name) = key(order.short(row, 0)) else {
            continue;
        };
        let n = order.long(row, 4) as usize;
        if order.short(row, 2) != 2 || !(1..512).contains(&n) {
            continue;
        }
        let p = if n <= 4 {
            first + 2 + 12 * i + 8
        } else {
            order.long(row, 8) as usize
        };
        let tail = bytes.get(p..).unwrap_or_default();
        let text = raw_text(&tail[..tail.len().min(n)]);
        if !text.is_empty() {
            record(output, name, text.into());
        }
    }
}

pub(super) fn tiff(r: &mut impl Reader) -> io::Result<Option<Verdict>> {
    let head = r.bytes(0, 16)?;
    let Some(order) = TiffOrder::parse(&head) else {
        return Ok(None);
    };
    let first = u64::from(order.long(&head, 4));
    let mut stack = vec![first];
    let mut ends = 8;
    let mut count = 0usize;
    let mut seen = BTreeSet::new();
    let mut metadata = Vec::new();
    let mut dng = false;
    while seen.len() < 64 {
        let Some(at) = stack.pop() else {
            break;
        };
        if at < 8 || at + 2 > r.limit() || !seen.insert(at) {
            continue;
        }
        let raw_count = r.bytes(at, 2)?;
        if raw_count.len() != 2 {
            return Ok(Some(Verdict::partial(8, at, "tif")));
        }
        let n = usize::from(order.short(&raw_count, 0));
        if !(1..1000).contains(&n) {
            if count > 0 {
                continue;
            }
            return Ok(None);
        }
        let length = 2 + 12 * n + 4;
        let data = r.bytes(at, length)?;
        if data.len() != length {
            return Ok(Some(Verdict::partial(8, at, "tif")));
        }
        count += 1;
        ends = ends.max(at + length as u64);
        let mut offsets = BTreeMap::<u16, Vec<u64>>::new();
        for row in data[2..2 + n * 12].as_chunks::<12>().0 {
            let (tag, kind) = (order.short(row, 0), order.short(row, 2));
            let n = order.long(row, 4);
            let width = match kind {
                1 | 2 | 6 | 7 => 1,
                3 | 8 => 2,
                4 | 9 | 11 | 13 => 4,
                5 | 10 | 12 => 8,
                _ => continue,
            };
            let size = width * u64::from(n);
            let external = u64::from(order.long(row, 8));
            if size > 4 {
                ends = ends.max(external + size);
            }
            let text_tag = key(tag).filter(|_| at == first && kind == 2 && (1..512).contains(&n));
            if let Some(name) = text_tag {
                let data = if n <= 4 {
                    row[8..8 + n as usize].to_vec()
                } else {
                    r.bytes(external, n as usize)?
                };
                let text = raw_text(&data);
                if !text.is_empty() {
                    record(&mut metadata, name, text.into());
                }
            }
            dng |= tag == 50706;
            if !matches!(tag, 273 | 279 | 324 | 325 | 513 | 514 | 330 | 34665 | 34853)
                || !matches!(kind, 3 | 4 | 13)
                || n >= 1 << 16
            {
                continue;
            }
            let data = if size <= 4 {
                row[8..8 + size as usize].to_vec()
            } else {
                r.bytes(external, size as usize)?
            };
            if data.len() < size as usize {
                return Ok(Some(Verdict::partial(8, at, "tif")));
            }
            let values = data
                .chunks_exact(width as usize)
                .map(|entry| {
                    if kind == 3 {
                        u64::from(order.short(entry, 0))
                    } else {
                        u64::from(order.long(entry, 0))
                    }
                })
                .collect();
            offsets.insert(tag, values);
        }
        for (at, size) in [(273, 279), (324, 325), (513, 514)] {
            if let (Some(at), Some(size)) = (offsets.get(&at), offsets.get(&size)) {
                for (&at, &size) in at.iter().zip(size) {
                    ends = ends.max(at + size);
                }
            }
        }
        for tag in [330, 34665, 34853] {
            if let Some(pointers) = offsets.remove(&tag) {
                stack.extend(pointers);
            }
        }
        let next = order.long(&data, 2 + 12 * n);
        if next != 0 {
            stack.push(next.into());
        }
    }
    if count == 0 {
        return Ok(None);
    }
    let make = metadata
        .iter()
        .find(|(key, _)| *key == "make")
        .and_then(|(_, value)| value.as_str())
        .unwrap_or_default()
        .to_uppercase();
    let kind = if head.get(8..10) == Some(b"CR") {
        "cr2"
    } else if dng {
        "dng"
    } else if make.starts_with("NIKON") {
        "nef"
    } else if make.starts_with("SONY") {
        "arw"
    } else {
        "tif"
    };
    let verdict = if ends > r.limit() {
        Verdict::partial(8, r.limit(), kind)
    } else {
        Verdict::structure(ends, kind)
    };
    Ok(Some(verdict.meta(metadata)))
}

type Huffman = HashMap<(u8, u32), u8>;
struct Context {
    dc: [Option<Huffman>; 16],
    ac: [Option<Huffman>; 16],
    blocks: Vec<(usize, usize)>,
    interval: u16,
    /// Offset of the first scan's entropy-coded data.
    start: usize,
    /// MCUs in the first scan; 0 when the frame gives no size.
    mcus: u64,
}

fn huffman(count: &[u8], values: &[u8]) -> Option<Huffman> {
    let mut table = Huffman::new();
    let (mut code, mut index) = (0, 0);
    for length in 1..=16 {
        for _ in 0..count[length - 1] {
            table.insert((length as u8, code), *values.get(index)?);
            code += 1;
            index += 1;
        }
        code <<= 1;
    }
    Some(table)
}

fn jpeg_table(bytes: &[u8]) -> Option<Context> {
    let mut context = Context {
        dc: std::array::from_fn(|_| None),
        ac: std::array::from_fn(|_| None),
        blocks: Vec::new(),
        interval: 0,
        start: 0,
        mcus: 0,
    };
    let mut components = BTreeMap::<u8, usize>::new();
    let mut sampling = BTreeMap::<u8, (u64, u64)>::new();
    let (mut width, mut height) = (0u64, 0u64);
    let mut p = 2;
    while let Some(prefix) = bytes.get(p..p + 4) {
        if prefix[0] != 255 {
            return None;
        }
        let marker = prefix[1];
        if marker == 255 {
            p += 1;
            continue;
        }
        let length = usize::from(be16(prefix, 2));
        if length < 2 {
            return None;
        }
        let body = bytes.get(p + 4..p + 2 + length)?;
        match marker {
            0xc0 | 0xc1 => {
                height = u64::from(be16(body.get(1..3)?, 0));
                width = u64::from(be16(body.get(3..5)?, 0));
                for i in 0..usize::from(*body.get(5)?) {
                    let c = *body.get(6 + i * 3)?;
                    let blocks = *body.get(7 + i * 3)?;
                    components.insert(c, usize::from((blocks >> 4) * (blocks & 15)));
                    sampling.insert(c, (u64::from(blocks >> 4), u64::from(blocks & 15)));
                }
            }
            0xc2 | 0xc3 | 0xc5 | 0xc6 | 0xc7 | 0xc9 | 0xca | 0xcb | 0xcd | 0xce | 0xcf => {
                return None;
            }
            0xc4 => {
                let mut q = 0;
                while let Some(spec) = body.get(q..q + 17) {
                    let n = spec[1..].iter().copied().map(usize::from).sum::<usize>();
                    let data = body.get(q + 17..q + 17 + n)?;
                    let id = usize::from(spec[0] & 15);
                    let table = huffman(&spec[1..], data)?;
                    match spec[0] >> 4 {
                        0 => context.dc[id] = Some(table),
                        1 => context.ac[id] = Some(table),
                        _ => {}
                    }
                    q += 17 + n;
                }
            }
            0xdd if body.len() >= 2 => context.interval = be16(body, 0),
            0xda => {
                let len = usize::from(*body.first()?);
                if components.is_empty() {
                    return None;
                }
                let mut ids = Vec::new();
                for i in 0..len {
                    let id = *body.get(1 + i * 2)?;
                    let count = *components.get(&id)?;
                    let select = *body.get(2 + 2 * i)?;
                    let (dc, ac) = (usize::from(select >> 4), usize::from(select & 15));
                    let count = if len > 1 { count } else { 1 };
                    if count > 0 && (context.dc[dc].is_none() || context.ac[ac].is_none()) {
                        return None;
                    }
                    context.blocks.extend(std::iter::repeat_n((dc, ac), count));
                    ids.push(id);
                }
                context.start = p + 2 + length;
                context.mcus = mcu_count(&sampling, width, height, &ids);
                return Some(context);
            }
            _ => {}
        }
        p += 2 + length;
    }
    None
}

/// MCUs in a scan of components `ids` (T.81 A.2.2 non-interleaved: one block each; A.2.3
/// interleaved); 0 when the frame gives no size (a DNL marker sets the height later).
fn mcu_count(sampling: &BTreeMap<u8, (u64, u64)>, width: u64, height: u64, ids: &[u8]) -> u64 {
    let hmax = sampling.values().map(|s| s.0).max().unwrap_or(0);
    let vmax = sampling.values().map(|s| s.1).max().unwrap_or(0);
    if width == 0 || height == 0 || hmax == 0 || vmax == 0 {
        return 0;
    }
    if ids.len() > 1 {
        return width.div_ceil(8 * hmax) * height.div_ceil(8 * vmax);
    }
    let (h, v) = sampling[&ids[0]];
    (width * h).div_ceil(hmax).div_ceil(8) * (height * v).div_ceil(vmax).div_ceil(8)
}

/// The first scan of a JPEG as `carve::gapsearch` decodes it: where its entropy-coded data
/// starts, its MCU count, the restart interval and, per block of an MCU, the DC and AC lookup
/// tables (`lookup`).
pub(in crate::carve) struct ScanTables {
    pub start: u64,
    pub mcus: u64,
    pub interval: u64,
    pub blocks: Vec<(Vec<u16>, Vec<u16>)>,
}

/// None when the markers before the first scan do not parse; `Some(None)` when they hold nothing
/// this decoder reads (no frame size, a code longer than its length allows).
pub(in crate::carve) fn scan_tables(head: &[u8]) -> Option<Option<ScanTables>> {
    let context = jpeg_table(head)?;
    if context.mcus == 0 {
        return Some(None);
    }
    let mut blocks = Vec::new();
    for &(d, a) in &context.blocks {
        let (Some(dc), Some(ac)) = (context.dc[d].as_ref(), context.ac[a].as_ref()) else {
            return Some(None);
        };
        let (Some(dc), Some(ac)) = (lookup(dc), lookup(ac)) else {
            return Some(None);
        };
        blocks.push((dc, ac));
    }
    Some(Some(ScanTables {
        start: context.start as u64,
        mcus: context.mcus,
        interval: u64::from(context.interval),
        blocks,
    }))
}

/// The offset of a JPEG's first scan data, when the tables before it parse and the frame gives
/// a size.
pub(in crate::carve) fn scan_start(head: &[u8]) -> Option<u64> {
    jpeg_table(head)
        .filter(|context| context.mcus != 0)
        .map(|context| context.start as u64)
}

/// True when the first scan of the JPEG read through `r` (`length` bytes) decodes to exactly the
/// MCU count of its frame: every restart interval holds DRI MCUs (the last one the rest) and ends
/// with 1-bit padding at RST0..7 in cyclic order, the last one at another marker. None when the
/// tables cannot be decoded here.
pub(in crate::carve) fn scan_whole(r: &mut impl Reader, length: u64) -> io::Result<Option<bool>> {
    let Some(context) = jpeg_table(&r.bytes(0, 1 << 18)?).filter(|context| context.mcus != 0)
    else {
        return Ok(None);
    };
    let start = context.start as u64;
    let data = r.bytes(start, length.saturating_sub(start) as usize)?;
    Ok(scan_ok(&context, &data))
}

/// 65536 entries: code length << 8 | symbol for every 16-bit prefix that starts with a code of
/// the table, 0 for none. None when a code is longer than its length allows (C.2).
fn lookup(table: &Huffman) -> Option<Vec<u16>> {
    let mut out = vec![0u16; 1 << 16];
    for (&(length, code), &symbol) in table {
        if code >= 1 << length {
            return None;
        }
        let k = 1usize << (16 - length);
        let at = code as usize * k;
        out[at..at + k].fill(u16::from(length) << 8 | u16::from(symbol));
    }
    Some(out)
}

fn scan_ok(context: &Context, data: &[u8]) -> Option<bool> {
    let mut dc = BTreeMap::new();
    let mut ac = BTreeMap::new();
    for &(d, a) in &context.blocks {
        if let Entry::Vacant(slot) = dc.entry(d) {
            slot.insert(lookup(context.dc[d].as_ref()?)?);
        }
        if let Entry::Vacant(slot) = ac.entry(a) {
            slot.insert(lookup(context.ac[a].as_ref()?)?);
        }
    }
    let blocks: Vec<(&[u16], &[u16])> = context
        .blocks
        .iter()
        .map(|(d, a)| (dc[d].as_slice(), ac[a].as_slice()))
        .collect();
    let (total, dri) = (context.mcus, u64::from(context.interval));
    let n = data.len();
    let (mut pos, mut done) = (0usize, 0u64);
    let mut segment = Vec::new();
    loop {
        // The next marker: 0xFF not followed by a stuffed zero.
        let mut m = pos;
        loop {
            match data
                .get(m..)
                .and_then(|rest| rest.iter().position(|&b| b == 0xff))
            {
                Some(i) if m + i + 1 < n && data[m + i + 1] == 0 => m += i + 2,
                Some(i) if m + i + 1 < n => {
                    m += i;
                    break;
                }
                _ => return Some(false),
            }
        }
        let want = if dri != 0 {
            dri.min(total - done)
        } else {
            total - done
        };
        segment.clear();
        let mut k = pos;
        while k < m {
            segment.push(data[k]);
            k += if data[k] == 0xff { 2 } else { 1 };
        }
        if !mcus(&segment, &blocks, want) {
            return Some(false);
        }
        // Fill bytes before a marker (B.1.1.2).
        while m + 1 < n && data[m + 1] == 0xff {
            m += 1;
        }
        if m + 1 >= n {
            return Some(false);
        }
        if done + want == total {
            return Some(true);
        }
        if u64::from(data[m + 1]) != 0xd0 + (done / dri) % 8 {
            return Some(false);
        }
        done += want;
        pos = m + 2;
    }
}

/// True when `segment` (stuffing removed) holds exactly `count` MCUs of `blocks` and less than a
/// byte of 1-bits after them.
fn mcus(segment: &[u8], blocks: &[(&[u16], &[u16])], count: u64) -> bool {
    let n = segment.len();
    let nbits = n as u64 * 8;
    // Lookahead past the end reads 1-bits.
    let byte = |i: usize| segment.get(i).copied().unwrap_or(0xff);
    let (mut acc, mut have, mut i, mut used) = (0u64, 0u32, 0usize, 0u64);
    macro_rules! refill {
        () => {
            if have < 32 {
                // Past the lookahead: more bits than the segment holds.
                if i > n + 4 {
                    return false;
                }
                let next = [byte(i), byte(i + 1), byte(i + 2), byte(i + 3)];
                acc = (acc & ((1u64 << have) - 1)) << 32 | u64::from(u32::from_be_bytes(next));
                i += 4;
                have += 32;
            }
        };
    }
    for _ in 0..count {
        for &(dc, ac) in blocks {
            refill!();
            let e = dc[((acc >> (have - 16)) & 0xffff) as usize];
            if e == 0 {
                return false;
            }
            let s = u32::from(e & 255);
            if s > 11 {
                return false;
            }
            have -= u32::from(e >> 8) + s;
            used += u64::from(u32::from(e >> 8) + s);
            let mut k = 1;
            while k < 64 {
                refill!();
                let e = ac[((acc >> (have - 16)) & 0xffff) as usize];
                if e == 0 {
                    return false;
                }
                let rs = e & 255;
                let s = u32::from(rs & 15);
                have -= u32::from(e >> 8) + s;
                used += u64::from(u32::from(e >> 8) + s);
                if s == 0 {
                    if rs != 0xf0 {
                        break;
                    }
                    k += 16;
                } else {
                    k += rs >> 4;
                    if k > 63 {
                        return false;
                    }
                    k += 1;
                }
            }
            if k > 64 {
                return false;
            }
        }
        if used > nbits {
            return false;
        }
    }
    if used > nbits {
        return false;
    }
    let left = nbits - used;
    if left >= 8 {
        return false;
    }
    left == 0 || u64::from(segment[n - 1]) & ((1 << left) - 1) == (1 << left) - 1
}

struct Bits {
    bytes: Vec<u8>,
    offset: usize,
}
impl Bits {
    fn next(&mut self, n: usize) -> Option<u32> {
        if self.offset + n > self.bytes.len() * 8 {
            return None;
        }
        let mut out = 0;
        for pos in self.offset..self.offset + n {
            out = out << 1 | u32::from((self.bytes[pos / 8] >> (7 - (pos % 8))) & 1);
        }
        self.offset += n;
        Some(out)
    }
    fn huff(&mut self, table: &Huffman) -> Option<u8> {
        let mut code = 0;
        for length in 1..=16 {
            code = (code << 1) | self.next(1)?;
            if let Some(&value) = table.get(&(length, code)) {
                return Some(value);
            }
        }
        None
    }
}

fn interval_ok(context: &Context, data: &[u8]) -> Option<()> {
    let mut bytes = Vec::new();
    let mut chunks = data.iter().copied();
    while let Some(byte) = chunks.next() {
        if byte == 255 && chunks.next() != Some(0) {
            return None;
        }
        bytes.push(byte);
    }
    let mut bits = Bits { bytes, offset: 0 };
    for _ in 0..context.interval {
        for &(dc, ac) in &context.blocks {
            let s = bits.huff(context.dc[dc].as_ref()?)?;
            if s > 11 {
                return None;
            }
            bits.next(s.into())?;
            let table = context.ac[ac].as_ref()?;
            let mut k = 1;
            while k < 64 {
                let rs = bits.huff(table)?;
                let (run, len) = (rs >> 4, rs & 15);
                if len == 0 {
                    if run != 15 {
                        break;
                    }
                    k += 16;
                } else {
                    k += run;
                    if k > 63 {
                        return None;
                    }
                    bits.next(len.into())?;
                    k += 1;
                }
            }
            if k > 64 {
                return None;
            }
        }
    }
    let left = bits.bytes.len() * 8 - bits.offset;
    (left < 8 && bits.next(left)? == (1 << left) - 1).then_some(())
}

/// The restart interval a JPEG header declares, when the tables before its first scan parse.
pub(in crate::carve) fn restart_interval(head: &[u8]) -> Option<u16> {
    jpeg_table(head).map(|context| context.interval)
}

pub(in crate::carve) fn jpeg_join(r: &mut impl Reader, split: u64) -> io::Result<bool> {
    let start = split.saturating_sub(1 << 16);
    let pivot = (split - start) as usize;
    let data = r.bytes(start, pivot + (1 << 16))?;
    let (mut first, mut second) = (None, None);
    let mut i = 0;
    while let Some(index) = data[i..].iter().position(|&byte| byte == 255) {
        let pos = i + index;
        let Some(&tag) = data.get(pos + 1) else {
            break;
        };
        if (0xd0..=0xd7).contains(&tag) {
            if pos < pivot {
                first = Some((tag, pos));
            } else {
                second = Some((tag, pos));
                break;
            }
        }
        i = pos + 2;
    }
    let (Some((before, lo)), Some((after, hi))) = (first, second) else {
        return Ok(false);
    };
    if after.wrapping_sub(before) & 7 != 1 {
        return Ok(false);
    }
    if let Some(context) = jpeg_table(&r.bytes(0, 1 << 18)?).filter(|context| context.interval > 0)
    {
        return Ok(interval_ok(&context, &data[lo + 2..hi]).is_some());
    }
    let segment = &data[pivot..hi];
    if segment
        .windows(64)
        .any(|bytes| bytes.iter().all(|&byte| byte == 0))
    {
        return Ok(false);
    }
    let mut i = 0;
    while let Some(index) = segment[i..].iter().position(|&byte| byte == 255) {
        let pos = i + index;
        let Some(&tag) = segment.get(pos + 1) else {
            break;
        };
        if !matches!(tag, 0 | 255) {
            return Ok(false);
        }
        i = pos + 2;
    }
    Ok(true)
}
