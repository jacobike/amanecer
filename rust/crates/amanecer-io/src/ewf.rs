// SPDX-License-Identifier: GPL-3.0-or-later
//! Expert Witness Format disk segments. Offsets follow the libewf format notes.
use crate::{invalid, ByteSource, Image, Raw};
use adler2::adler32_slice;
use flate2::read::ZlibDecoder;
use md5::{Digest, Md5};
use serde_json::{json, Value};
use sha1::Sha1;
use std::{
    collections::{BTreeMap, VecDeque},
    fs,
    io::{self, Read},
    path::{Path, PathBuf},
};

const SIG1: &[u8] = b"EVF\x09\x0d\x0a\xff\x00";
const SIG2: &[u8] = b"EVF2\x0d\x0a\x81\x00";
const MAX_CHUNK: u64 = 64 << 20;
const MAX_TABLE: u64 = 128 << 20;
const MAX_TEXT: u64 = 16 << 20;

#[derive(Default)]
struct Header {
    fields: BTreeMap<String, String>,
    keys: Vec<String>,
}

impl Header {
    fn insert(&mut self, key: String, value: String) {
        use std::collections::btree_map::Entry;
        match self.fields.entry(key) {
            Entry::Vacant(entry) => {
                self.keys.push(entry.key().clone());
                entry.insert(value);
            }
            Entry::Occupied(mut entry) => {
                entry.insert(value);
            }
        }
    }

    fn merge(&mut self, mut other: Self, prefix: &str) {
        for key in other.keys {
            let value = other.fields.remove(&key).expect("ordered header key");
            self.insert(format!("{prefix}{key}"), value);
        }
    }
}

pub fn is_ewf(head: &[u8]) -> bool {
    [
        SIG1,
        SIG2,
        b"LVF\x09\x0d\x0a\xff\x00",
        b"LEF2\x0d\x0a\x81\x00",
    ]
    .iter()
    .any(|signature| head.starts_with(signature))
}

#[derive(Eq, PartialEq)]
struct SegmentHeader {
    version: u8,
    number: u16,
    set: [u8; 16],
}

fn header(raw: &mut Raw) -> io::Result<Option<SegmentHeader>> {
    let mut bytes = [0; 32];
    raw.read_at(0, &mut bytes)?;
    Ok(if raw.len() >= 13 && bytes.starts_with(SIG1) {
        Some(SegmentHeader {
            version: 1,
            number: u16::from_le_bytes([bytes[9], bytes[10]]),
            set: [0; 16],
        })
    } else if raw.len() >= 32 && bytes.starts_with(SIG2) {
        let mut set = [0; 16];
        set.copy_from_slice(&bytes[16..32]);
        Some(SegmentHeader {
            version: 2,
            number: u16::from_le_bytes([bytes[12], bytes[13]]),
            set,
        })
    } else {
        None
    })
}

fn find_segments(path: &Path, reference: &SegmentHeader) -> io::Result<Vec<(PathBuf, Raw)>> {
    let Some(ext) = path.extension() else {
        return Ok(vec![(path.to_owned(), Raw::open(path)?)]);
    };
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mut paths = fs::read_dir(parent)?
        .map(|entry| entry.map(|entry| entry.file_name()))
        .collect::<io::Result<Vec<_>>>()?;
    paths.sort();
    let mut segments = BTreeMap::new();
    for name in paths {
        let candidate = path.with_file_name(&name);
        if candidate.file_stem() != path.file_stem() {
            continue;
        }
        let Some(suffix) = candidate.extension().and_then(|suffix| suffix.to_str()) else {
            continue;
        };
        let suffix = suffix.as_bytes();
        let shape = match suffix {
            [a, b, c] => {
                a.is_ascii_alphabetic() && b.is_ascii_alphanumeric() && c.is_ascii_alphanumeric()
            }
            [a, b'x', b, c] => {
                a.is_ascii_alphabetic() && b.is_ascii_alphanumeric() && c.is_ascii_alphanumeric()
            }
            _ => false,
        };
        if suffix.len() != ext.len() || !shape || !candidate.is_file() {
            continue;
        }
        let mut raw = Raw::open(&candidate)?;
        if let Some(found) = header(&mut raw)? {
            if found.version == reference.version && found.set == reference.set {
                segments.entry(found.number).or_insert((candidate, raw));
            }
        }
    }
    if segments.is_empty() {
        return Ok(vec![(path.to_owned(), Raw::open(path)?)]);
    }
    Ok(segments.into_values().collect())
}

#[derive(Clone, Copy)]
struct Chunk {
    segment: usize,
    offset: u64,
    length: u64,
    flags: u32,
}

#[derive(Default)]
struct Layout {
    version: u8,
    sectors: Option<u64>,
    bytes_per_sector: u64,
    sectors_per_chunk: u64,
    chunks: BTreeMap<u64, Chunk>,
    slots: u64,
    md5: Option<String>,
    sha1: Option<String>,
    header: Header,
    errors: Vec<(u32, u32)>,
    notes: Vec<String>,
}

pub fn open(path: &Path) -> io::Result<Image> {
    let mut first = Raw::open(path)?;
    let reference = header(&mut first)?.ok_or_else(|| {
        invalid("not an EWF disk image (logical evidence files are not disk images)")
    })?;
    let (paths, mut segments): (Vec<_>, Vec<_>) =
        find_segments(path, &reference)?.into_iter().unzip();
    let mut layout = Layout {
        version: reference.version,
        ..Layout::default()
    };
    for (index, raw) in segments.iter_mut().enumerate() {
        if layout.version == 1 {
            layout.parse_v1(raw, index)?;
        } else {
            layout.parse_v2(raw, index)?;
        }
    }
    let chunk_size = layout
        .bytes_per_sector
        .checked_mul(layout.sectors_per_chunk)
        .filter(|size| (1..=MAX_CHUNK).contains(size))
        .ok_or_else(|| invalid("EWF: missing volume geometry or implausible chunk size"))?;
    let length = match layout.sectors {
        Some(sectors) => sectors.checked_mul(layout.bytes_per_sector),
        None => layout.slots.checked_mul(chunk_size),
    }
    .ok_or_else(|| invalid("EWF: media size overflows"))?;
    let needed = length.div_ceil(chunk_size);
    if layout.slots < needed {
        layout.notes.push(format!(
            "chunk tables list {} of {needed} chunks; the rest read as zeros",
            layout.slots
        ));
    }
    let ext = path
        .extension()
        .and_then(|ext| ext.to_str())
        .map(|ext| format!(".{ext}"))
        .unwrap_or_default();
    let kind = format!(
        "ewf{} ({ext}, {} segment(s))",
        layout.version,
        segments.len()
    );
    let info = json!({
        "bytes_per_sector": layout.bytes_per_sector, "sectors_per_chunk": layout.sectors_per_chunk,
        "chunks": layout.slots, "stored_md5": layout.md5, "stored_sha1": layout.sha1,
        "acquisition_errors": layout.errors, "header": layout.header.fields, "notes": layout.notes
    });
    let acquisition_header_keys = std::mem::take(&mut layout.header.keys);
    let mut image = Image::from_source(
        path,
        kind,
        Ewf {
            layout,
            segments,
            length,
            chunk_size,
            cache: VecDeque::new(),
            bad_chunks: BTreeMap::new(),
        },
    );
    image.segments = Some(paths);
    image.acquisition_header_keys = acquisition_header_keys;
    if let Value::Object(fields) = info {
        image.extra_info = fields;
    }
    Ok(image)
}

fn region(raw: &mut Raw, offset: u64, len: u64, limit: u64) -> io::Result<Vec<u8>> {
    let stored = raw.len().saturating_sub(offset).min(len);
    if stored > limit {
        return Err(invalid("EWF section exceeds its read budget"));
    }
    let mut buffer = vec![0; stored as usize];
    raw.read_at(offset, &mut buffer)?;
    Ok(buffer)
}

impl Layout {
    fn parse_v1(&mut self, raw: &mut Raw, index: usize) -> io::Result<()> {
        let mut sections = Vec::new();
        let mut offset = 13;
        let mut desc = [0; 76];
        while raw.len().saturating_sub(offset) >= 76 {
            raw.read_at(offset, &mut desc)?;
            if le32(&desc, 72) != adler32_slice(&desc[..72]) {
                self.notes.push(format!(
                    "segment {}: section descriptor at {offset} fails its checksum",
                    index + 1
                ));
            }
            let name = String::from_utf8_lossy(&desc[..16])
                .trim_end_matches('\0')
                .to_owned();
            let next = le64(&desc, 16);
            let size = le64(&desc, 24).saturating_sub(76);
            let stop = matches!(name.as_str(), "next" | "done") || next <= offset;
            sections.push((offset, name, size));
            if stop {
                break;
            }
            offset = next;
        }
        for (number, (offset, name, size)) in sections.iter().enumerate() {
            let start = offset + 76;
            match name.as_str() {
                "volume" | "disk" | "data" if self.sectors_per_chunk == 0 => {
                    let body = region(raw, start, (*size).min(1052), 1052)?;
                    if body.len() >= 20 && le32(&body, 8) != 0 && le32(&body, 12) != 0 {
                        self.sectors_per_chunk = u64::from(le32(&body, 8));
                        self.bytes_per_sector = u64::from(le32(&body, 12));
                        self.sectors = Some(if body.len() == 1052 {
                            le64(&body, 16)
                        } else {
                            u64::from(le32(&body, 16))
                        });
                    }
                }
                "header" | "header2" if self.header.fields.is_empty() => {
                    self.header = text_table(&region(raw, start, *size, MAX_TEXT)?);
                }
                "hash" => self.md5 = Some(hex(&region(raw, start, 16, 16)?)),
                "digest" => {
                    let hash = region(raw, start, 36, 36)?;
                    if hash.len() >= 36 {
                        if hash[..16].iter().any(|&b| b != 0) {
                            self.md5 = Some(hex(&hash[..16]));
                        }
                        self.sha1 = hash[16..].iter().any(|&b| b != 0).then(|| hex(&hash[16..]));
                    }
                }
                "error2" => {
                    let hdr = region(raw, start, 520, 520)?;
                    if hdr.len() >= 4 {
                        let count = (u64::from(le32(&hdr, 0)) * 8).min(size.saturating_sub(520));
                        for item in region(raw, start + 520, count, MAX_TABLE)?
                            .as_chunks::<8>()
                            .0
                            .iter()
                        {
                            self.errors.push((le32(item, 0), le32(item, 4)));
                        }
                    }
                }
                "table" => {
                    let (good, mut entries) = v1_table(raw, start)?;
                    if !good {
                        if let Some((mirror, name, _)) = sections.get(number + 1) {
                            if name == "table2" {
                                self.notes.push(format!("segment {}: table at {offset} damaged; using its table2 mirror", index + 1));
                                entries = v1_table(raw, mirror + 76)?.1;
                            }
                        }
                    }
                    let mut offsets: Vec<_> = entries.iter().map(|&(offset, _)| offset).collect();
                    offsets.sort_unstable();
                    for (chunk, compressed) in entries {
                        let next = offsets
                            .get(offsets.partition_point(|&o| o <= chunk))
                            .copied()
                            .unwrap_or(raw.len());
                        let section = sections
                            .get(sections.partition_point(|(o, _, _)| *o <= chunk))
                            .map(|(o, _, _)| *o)
                            .unwrap_or(raw.len());
                        self.chunks.insert(
                            self.slots,
                            Chunk {
                                segment: index,
                                offset: chunk,
                                length: next.min(section).saturating_sub(chunk),
                                flags: if compressed { 1 } else { 2 },
                            },
                        );
                        self.slots += 1;
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }

    fn parse_v2(&mut self, raw: &mut Raw, index: usize) -> io::Result<()> {
        let mut sections = Vec::new();
        let mut offset = raw.len().saturating_sub(64);
        let mut desc = [0; 64];
        while offset >= 32 {
            raw.read_at(offset, &mut desc)?;
            if le32(&desc, 60) != adler32_slice(&desc[..60]) {
                self.notes.push(format!(
                    "segment {}: section descriptor at {offset} fails its checksum",
                    index + 1
                ));
            }
            let size = le64(&desc, 16);
            if let Some(start) = offset.checked_sub(size) {
                sections.push((le32(&desc, 0), start, size));
            }
            let previous = le64(&desc, 8);
            if previous >= offset {
                break;
            }
            offset = previous;
        }
        for (kind, start, size) in sections.into_iter().rev() {
            match kind {
                1 if self.sectors.is_none() => {
                    let table = text_table(&region(raw, start, size, MAX_TEXT)?);
                    self.sectors = table.fields.get("ts").and_then(|x| x.parse().ok());
                    if let Some(value) = table.fields.get("bp").and_then(|x| x.parse().ok()) {
                        self.bytes_per_sector = value;
                    }
                    self.header.merge(table, "device:");
                }
                2 => {
                    let table = text_table(&region(raw, start, size, MAX_TEXT)?);
                    if let Some(value) = table.fields.get("sb").and_then(|x| x.parse().ok()) {
                        self.sectors_per_chunk = value;
                    }
                    self.header.merge(table, "");
                }
                4 => {
                    let data = region(raw, start, size, MAX_TABLE)?;
                    if data.len() < 32 {
                        continue;
                    }
                    let first = le64(&data, 0);
                    let count = le32(&data, 8) as usize;
                    if le32(&data, 16) != adler32_slice(&data[..16]) {
                        self.notes.push(format!(
                            "segment {}: sector table at {start} fails its header checksum",
                            index + 1
                        ));
                    }
                    if first > self.slots.saturating_add(1 << 24) {
                        self.notes.push(format!("segment {}: sector table at {start} starts at implausible chunk {first}", index + 1));
                        continue;
                    }
                    self.slots = self.slots.max(first);
                    for (i, item) in data[32..]
                        .as_chunks::<16>()
                        .0
                        .iter()
                        .take(count)
                        .enumerate()
                    {
                        let chunk = first + i as u64;
                        self.chunks.insert(
                            chunk,
                            Chunk {
                                segment: index,
                                offset: le64(item, 0),
                                length: u64::from(le32(item, 8)),
                                flags: le32(item, 12) & 7,
                            },
                        );
                        self.slots = self.slots.max(chunk + 1);
                    }
                }
                8 => self.md5 = Some(hex(&region(raw, start, 16, 16)?)),
                9 => self.sha1 = Some(hex(&region(raw, start, 20, 20)?)),
                _ => {}
            }
        }
        if self.sectors_per_chunk == 0 && self.bytes_per_sector != 0 {
            self.sectors_per_chunk = 64;
        }
        Ok(())
    }
}

/// A chunk table is as long as its own entry count says, whatever size its section
/// descriptor gives. Entries the file does not hold are not listed, and then the header's
/// checksum alone says whether the table is good.
fn v1_table(raw: &mut Raw, start: u64) -> io::Result<(bool, Vec<(u64, bool)>)> {
    let head = region(raw, start, 24, 24)?;
    if head.len() < 24 {
        return Ok((false, Vec::new()));
    }
    let count = le32(&head, 0) as usize;
    let base = le64(&head, 8);
    let end = count * 4;
    let wanted = (end as u64 + 4).min(MAX_TABLE);
    let data = region(raw, start + 24, wanted, MAX_TABLE)?;
    let mut correct = le32(&head, 20) == adler32_slice(&head[..20]);
    if data.len() >= end + 4 {
        correct = correct && le32(&data, end) == adler32_slice(&data[..end]);
    }
    let entries = data
        .as_chunks::<4>()
        .0
        .iter()
        .take(count)
        .filter_map(|item| {
            let entry = le32(item, 0);
            base.checked_add(u64::from(entry & 0x7fff_ffff))
                .map(|offset| (offset, entry >> 31 == 1))
        })
        .collect();
    Ok((correct, entries))
}

fn text_table(raw: &[u8]) -> Header {
    let mut decoded = Vec::new();
    if ZlibDecoder::new(raw)
        .take(MAX_TEXT + 1)
        .read_to_end(&mut decoded)
        .is_err()
        || decoded.len() as u64 > MAX_TEXT
    {
        return Header::default();
    }
    let text = if decoded.starts_with(&[0xff, 0xfe])
        || decoded.starts_with(&[0xfe, 0xff])
        || decoded.get(1) == Some(&0)
    {
        let big = decoded.starts_with(&[0xfe, 0xff]);
        let units: Vec<_> = decoded
            .as_chunks::<2>()
            .0
            .iter()
            .map(|value| {
                if big {
                    u16::from_be_bytes([value[0], value[1]])
                } else {
                    u16::from_le_bytes([value[0], value[1]])
                }
            })
            .collect();
        String::from_utf16_lossy(&units)
    } else {
        decoded.into_iter().map(char::from).collect()
    };
    let lines: Vec<_> = text.trim_start_matches('\u{feff}').split('\n').collect();
    for pair in lines.windows(2) {
        let keys: Vec<_> = pair[0].trim_end_matches('\r').split('\t').collect();
        if keys.len() > 3 && keys.iter().all(|k| k.chars().count() <= 4) {
            let mut table = Header::default();
            for (key, value) in keys
                .into_iter()
                .zip(pair[1].trim_end_matches('\r').split('\t'))
                .filter(|(key, _)| !key.is_empty())
            {
                table.insert(key.to_owned(), value.to_owned());
            }
            return table;
        }
    }
    Header::default()
}

struct Ewf {
    layout: Layout,
    segments: Vec<Raw>,
    length: u64,
    chunk_size: u64,
    cache: VecDeque<(u64, Vec<u8>)>,
    bad_chunks: BTreeMap<String, String>,
}

impl Ewf {
    fn decode(&mut self, index: u64, want: u64) -> io::Result<Vec<u8>> {
        let chunk = self
            .layout
            .chunks
            .get(&index)
            .ok_or_else(|| invalid("chunk not listed in any table"))?;
        let raw = &mut self.segments[chunk.segment];
        if chunk.flags & 4 != 0 {
            let pattern = region(raw, chunk.offset, 8, 8)?;
            if pattern.is_empty() {
                return Ok(Vec::new());
            }
            return Ok(pattern
                .iter()
                .copied()
                .cycle()
                .take(want as usize)
                .collect());
        }
        if chunk.flags & 1 != 0 {
            let limit = self.chunk_size + 4096;
            let size = if chunk.length == 0 {
                limit
            } else {
                chunk.length.min(limit)
            };
            let packed = region(raw, chunk.offset, size, limit)?;
            let mut decoded = Vec::new();
            if packed.starts_with(b"BZh") {
                bzip2::read::BzDecoder::new(&packed[..])
                    .take(self.chunk_size + 1)
                    .read_to_end(&mut decoded)?;
            } else {
                ZlibDecoder::new(&packed[..])
                    .take(self.chunk_size + 1)
                    .read_to_end(&mut decoded)?;
            }
            if decoded.len() as u64 > self.chunk_size {
                return Err(invalid("compressed chunk expands past its declared size"));
            }
            decoded.truncate(want as usize);
            return Ok(decoded);
        }
        let mut bytes = region(raw, chunk.offset, want + 4, MAX_CHUNK + 4)?;
        if bytes.len() as u64 >= want + 4
            && (chunk.flags & 2 != 0 || self.layout.version == 1)
            && le32(&bytes, want as usize) != adler32_slice(&bytes[..want as usize])
        {
            self.bad_chunks
                .insert(index.to_string(), "Adler-32 mismatch (data kept)".into());
        }
        bytes.truncate(want as usize);
        Ok(bytes)
    }

    fn chunk(&mut self, index: u64) -> &[u8] {
        if let Some(pos) = self.cache.iter().position(|(cached, _)| index == *cached) {
            self.cache.swap(pos, 0);
        } else {
            let want = self.chunk_size.min(self.length - index * self.chunk_size);
            let mut bytes = match self.decode(index, want) {
                Ok(bytes) => bytes,
                Err(error) => {
                    self.bad_chunks.insert(index.to_string(), error.to_string());
                    Vec::new()
                }
            };
            if bytes.len() < want as usize {
                self.bad_chunks
                    .entry(index.to_string())
                    .or_insert_with(|| format!("short chunk ({} of {want} bytes)", bytes.len()));
                bytes.resize(want as usize, 0);
            }
            let capacity = ((16 << 20) / self.chunk_size).clamp(1, 64) as usize;
            if self.cache.len() == capacity {
                self.cache.pop_back();
            }
            self.cache.push_front((index, bytes));
        }
        &self.cache[0].1
    }
}

impl ByteSource for Ewf {
    fn len(&self) -> u64 {
        self.length
    }

    fn read_at(&mut self, mut offset: u64, out: &mut [u8]) -> io::Result<()> {
        let available = self.length.saturating_sub(offset).min(out.len() as u64) as usize;
        let (mut stored, beyond) = out.split_at_mut(available);
        beyond.fill(0);
        while !stored.is_empty() {
            let index = offset / self.chunk_size;
            let from = (offset % self.chunk_size) as usize;
            let chunk = self.chunk(index);
            let take = (chunk.len() - from).min(stored.len());
            stored[..take].copy_from_slice(&chunk[from..from + take]);
            offset += take as u64;
            stored = &mut stored[take..];
        }
        Ok(())
    }

    fn verify_stored_hashes(&mut self) -> io::Result<Option<Value>> {
        let needed = self.length.div_ceil(self.chunk_size);
        let stored = json!({"md5": self.layout.md5, "sha1": self.layout.sha1});
        let has_hash = self.layout.md5.is_some() || self.layout.sha1.is_some();
        let mapped = self.layout.chunks.len() as u64;
        if needed.saturating_sub(mapped) > 1 << 16 {
            return Ok(Some(
                json!({"stored":stored, "computed":null, "verified":false, "checks":{},
                "reason":format!("chunk tables map at most {mapped} of {needed} chunks"),
                "bad_chunks":self.bad_chunks}),
            ));
        }
        if self.layout.slots < needed && has_hash {
            return Ok(Some(
                json!({"stored":stored, "computed":null, "verified":false, "checks":{},
                "reason":format!("chunk tables list {} of {needed} chunks", self.layout.slots), "bad_chunks":self.bad_chunks}),
            ));
        }
        let mut md5 = Md5::new();
        let mut sha1 = self.layout.sha1.as_ref().map(|_| Sha1::new());
        for i in 0..needed {
            let chunk = self.chunk(i);
            md5.update(chunk);
            if let Some(hasher) = &mut sha1 {
                hasher.update(chunk);
            }
        }
        let md5 = hex(&md5.finalize());
        let sha1 = sha1.map(|hasher| hex(&hasher.finalize()));
        let mut checks = BTreeMap::new();
        if let Some(expected) = &self.layout.md5 {
            checks.insert("md5", expected == &md5);
        }
        if self.layout.sha1.is_some() {
            checks.insert("sha1", self.layout.sha1 == sha1);
        }
        Ok(Some(
            json!({"stored":stored, "computed":{"md5":md5,"sha1":sha1},
            "verified":has_hash.then(|| checks.values().all(|ok| *ok)),
            "checks":checks,"bad_chunks":self.bad_chunks}),
        ))
    }
}

fn hex(bytes: &[u8]) -> String {
    const HEX: &[u8] = b"0123456789abcdef";
    bytes
        .iter()
        .flat_map(|&byte| {
            [
                char::from(HEX[(byte >> 4) as usize]),
                char::from(HEX[(byte & 15) as usize]),
            ]
        })
        .collect()
}

fn le32(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(
        bytes[offset..offset + 4]
            .try_into()
            .expect("field in a validated record"),
    )
}

fn le64(bytes: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(
        bytes[offset..offset + 8]
            .try_into()
            .expect("field in a validated record"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn v1_table_length_comes_from_its_entry_count() {
        let mut table = vec![0u8; 24];
        table[..4].copy_from_slice(&2u32.to_le_bytes());
        table[8..16].copy_from_slice(&1000u64.to_le_bytes());
        let sum = adler32_slice(&table[..20]);
        table[20..24].copy_from_slice(&sum.to_le_bytes());
        table.extend(5u32.to_le_bytes());
        table.extend((0x8000_0000u32 | 9).to_le_bytes());
        let sum = adler32_slice(&table[24..32]);
        table.extend(sum.to_le_bytes());
        let path =
            std::env::temp_dir().join(format!("amanecer-io-ewf-table-{}", std::process::id()));
        std::fs::write(&path, &table).unwrap();
        let whole = v1_table(&mut Raw::open(&path).unwrap(), 0).unwrap();
        // Cut inside the entries: the header's checksum decides, and the entries present count.
        std::fs::write(&path, &table[..30]).unwrap();
        let cut = v1_table(&mut Raw::open(&path).unwrap(), 0).unwrap();
        std::fs::remove_file(&path).unwrap();
        assert_eq!(whole, (true, vec![(1005, false), (1009, true)]));
        assert_eq!(cut, (true, vec![(1005, false)]));
    }
}
