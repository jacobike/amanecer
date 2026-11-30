// SPDX-License-Identifier: GPL-3.0-or-later
//! Whether a ZIP-based file passes its own checksums, and whether they cover every byte of it.
//!
//! The rules are those of the reference (CPython 3.12 `zipfile`: open, then `testzip`), so that
//! damaged, concatenated, ZIP64 and otherwise unusual archives get the same verdict. Every input
//! gets a verdict: a malformed archive fails its checks, and only an error from reading the
//! evidence is an error.

use super::Checksums;
use flate2::{Decompress, FlushDecompress, Status};
use std::{
    collections::HashMap,
    io::{self, Read, Seek, SeekFrom},
};

const BAD: Checksums = Checksums {
    valid: false,
    whole: false,
};
const END: &[u8] = b"PK\x05\x06";
const END_LEN: u64 = 22;
const CENTRAL_LEN: usize = 46;
const LOCAL_LEN: i128 = 30;
const CHUNK: usize = 1 << 20;
const MAX_DIRECTORY: u64 = 256 << 20;
const MIN_WINDOW: u64 = 64 << 20;
const MAX_WINDOW: u64 = 256 << 20;
const LZMA_MEMORY: u64 = 512 << 20;
const CP437_HIGH: &str = "ÇüéâäàåçêëèïîìÄÅÉæÆôöòûùÿÖÜ¢£¥₧ƒáíóúñÑªº¿⌐¬½¼¡«»░▒▓│┤╡╢╖╕╣║╗╝╜╛┐└┴┬├─┼╞╟╚╔╩╦╠═╬╧╨╤╥╙╘╒╓╫╪┘┌█▄▌▐▀αßΓπΣσµτΦΘΩδ∞φε∩≡±≥≤⌠⌡÷≈°∙·√ⁿ²■\u{a0}";

struct Entry {
    original_name: String,
    name: String,
    version: u8,
    flags: u16,
    method: u16,
    crc: u32,
    compressed: u64,
    size: u64,
    header: i128,
    end: i128,
}

struct Source<R>(R, u64);

impl<R: Read + Seek> Source<R> {
    /// Up to `length` bytes at `offset`; shorter at the end of the file.
    fn at(&mut self, offset: u64, length: u64) -> io::Result<Vec<u8>> {
        let length = length.min(self.1.saturating_sub(offset));
        let mut bytes = vec![0; length as usize];
        if length != 0 {
            self.0.seek(SeekFrom::Start(offset))?;
            self.0.read_exact(&mut bytes)?;
        }
        Ok(bytes)
    }
}

struct End {
    directory_size: u64,
    directory_offset: u64,
    location: u64,
}

fn le16(bytes: &[u8], at: usize) -> u16 {
    u16::from_le_bytes(bytes[at..at + 2].try_into().expect("two bytes"))
}
fn le32(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(bytes[at..at + 4].try_into().expect("four bytes"))
}
fn le64(bytes: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(bytes[at..at + 8].try_into().expect("eight bytes"))
}

pub(super) fn status(reader: impl Read + Seek, size: u64) -> io::Result<Checksums> {
    let mut source = Source(reader, size);
    let Some(end) = end_record(&mut source)? else {
        return Ok(BAD);
    };
    let Some(mut entries) = directory(&mut source, &end)? else {
        return Ok(BAD);
    };
    // As testzip does, open each listed name; a repeated name means its last entry.
    let mut by_name = HashMap::new();
    for (index, entry) in entries.iter().enumerate() {
        by_name.insert(entry.name.as_str(), index);
    }
    let mut checked = HashMap::new();
    for entry in &entries {
        let index = by_name[entry.name.as_str()];
        let good = match checked.get(&index) {
            Some(&good) => good,
            None => member(&mut source, &entries[index])?,
        };
        checked.insert(index, good);
        if !good {
            return Ok(BAD);
        }
    }
    entries.sort_by_key(|entry| entry.header);
    Ok(Checksums {
        valid: true,
        whole: covers(&mut source, &entries)?,
    })
}

fn end_record<R: Read + Seek>(source: &mut Source<R>) -> io::Result<Option<End>> {
    let size = source.1;
    if size < END_LEN {
        return Ok(None);
    }
    let mut record = source.at(size - END_LEN, END_LEN)?;
    let mut location = size - END_LEN;
    if !record.starts_with(END) || record[20..] != [0, 0] {
        let start = size.saturating_sub(END_LEN + u64::from(u16::MAX));
        let tail = source.at(start, size - start)?;
        let Some(found) = tail.windows(4).rposition(|window| window == END) else {
            return Ok(None);
        };
        let Some(bytes) = tail.get(found..found + END_LEN as usize) else {
            return Ok(None);
        };
        record = bytes.to_vec();
        location = start + found as u64;
    }
    let end = End {
        directory_size: u64::from(le32(&record, 12)),
        directory_offset: u64::from(le32(&record, 16)),
        location,
    };
    zip64_end(source, end)
}

fn zip64_end<R: Read + Seek>(source: &mut Source<R>, end: End) -> io::Result<Option<End>> {
    let Some(locator_at) = end.location.checked_sub(20) else {
        return Ok(Some(end));
    };
    let locator = source.at(locator_at, 20)?;
    if locator.len() != 20 {
        return Ok(None);
    }
    if !locator.starts_with(b"PK\x06\x07") {
        return Ok(Some(end));
    }
    let relative = le64(&locator, 8);
    if le32(&locator, 4) != 0 || le32(&locator, 16) > 1 {
        return Ok(None);
    }
    let Some(mut at) = locator_at.checked_sub(56).filter(|&at| relative <= at) else {
        return Ok(None);
    };
    let mut extra = at - relative;
    let mut record = source.at(relative, 56)?;
    if record.len() != 56 {
        return Ok(None);
    }
    if !record.starts_with(b"PK\x06\x06") && relative != at {
        extra = 0;
        record = source.at(at, 56)?;
    }
    if record.len() != 56 || !record.starts_with(b"PK\x06\x06") {
        return Ok(None);
    }
    let (length, directory_size, directory_offset) =
        (le64(&record, 4), le64(&record, 40), le64(&record, 48));
    if directory_offset.checked_add(directory_size) != Some(relative)
        || length.checked_add(12) != 56u64.checked_add(extra)
    {
        return Ok(None);
    }
    at -= extra;
    Ok(Some(End {
        directory_size,
        directory_offset,
        location: at,
    }))
}

fn decode_name(bytes: &[u8], utf8: bool) -> Option<String> {
    if utf8 {
        return std::str::from_utf8(bytes).ok().map(str::to_owned);
    }
    Some(
        bytes
            .iter()
            .map(|&byte| match byte.checked_sub(0x80) {
                None => char::from(byte),
                Some(high) => CP437_HIGH
                    .chars()
                    .nth(usize::from(high))
                    .expect("128 high characters"),
            })
            .collect(),
    )
}

fn before_nul(name: &str) -> String {
    name.split('\0').next().unwrap_or_default().to_owned()
}

fn directory<R: Read + Seek>(source: &mut Source<R>, end: &End) -> io::Result<Option<Vec<Entry>>> {
    // Bytes before the archive (a concatenated or prefixed file) shift every recorded offset.
    let concat = i128::from(end.location)
        - i128::from(end.directory_size)
        - i128::from(end.directory_offset);
    let start = i128::from(end.directory_offset) + concat;
    let Ok(start) = u64::try_from(start) else {
        return Ok(None);
    };
    if end.directory_size.min(source.1) > MAX_DIRECTORY {
        return Ok(None);
    }
    let data = source.at(start, end.directory_size)?;
    let mut entries = Vec::new();
    let mut at = 0usize;
    let mut total = 0u64;
    let take = |at: &mut usize, length: usize| {
        let from = (*at).min(data.len());
        let to = from.saturating_add(length).min(data.len());
        *at = to;
        &data[from..to]
    };
    while total < end.directory_size {
        let fixed = take(&mut at, CENTRAL_LEN);
        if fixed.len() != CENTRAL_LEN || !fixed.starts_with(b"PK\x01\x02") {
            return Ok(None);
        }
        let (name_len, extra_len, comment_len) = (
            usize::from(le16(fixed, 28)),
            usize::from(le16(fixed, 30)),
            usize::from(le16(fixed, 32)),
        );
        let flags = le16(fixed, 8);
        let raw_name = take(&mut at, name_len);
        let Some(original_name) = decode_name(raw_name, flags & 0x800 != 0) else {
            return Ok(None);
        };
        let mut entry = Entry {
            name: before_nul(&original_name),
            original_name,
            version: fixed[6],
            flags,
            method: le16(fixed, 10),
            crc: le32(fixed, 16),
            compressed: u64::from(le32(fixed, 20)),
            size: u64::from(le32(fixed, 24)),
            header: i128::from(le32(fixed, 42)),
            end: 0,
        };
        let extra = take(&mut at, extra_len);
        take(&mut at, comment_len);
        if entry.version > 63 || !extra_fields(&mut entry, extra, crc32fast::hash(raw_name)) {
            return Ok(None);
        }
        entry.header += concat;
        entries.push(entry);
        total += (CENTRAL_LEN + name_len + extra_len + comment_len) as u64;
    }
    let mut order: Vec<_> = (0..entries.len()).collect();
    order.sort_by_key(|&index| entries[index].header);
    let mut next = i128::from(start);
    for &index in order.iter().rev() {
        entries[index].end = next;
        next = entries[index].header;
    }
    Ok(Some(entries))
}

fn extra_fields(entry: &mut Entry, mut extra: &[u8], name_crc: u32) -> bool {
    while extra.len() >= 4 {
        let (kind, length) = (le16(extra, 0), usize::from(le16(extra, 2)));
        let Some(mut data) = extra.get(4..4 + length) else {
            return false;
        };
        if kind == 1 {
            let mut field = || {
                let value = data.get(..8).map(|bytes| le64(bytes, 0));
                data = data.get(8..).unwrap_or_default();
                value
            };
            if entry.size == u64::from(u32::MAX) || entry.size == u64::MAX {
                let Some(value) = field() else { return false };
                entry.size = value;
            }
            if entry.compressed == u64::from(u32::MAX) {
                let Some(value) = field() else { return false };
                entry.compressed = value;
            }
            if entry.header == i128::from(u32::MAX) {
                let Some(value) = field() else { return false };
                entry.header = i128::from(value);
            }
        } else if kind == 0x7075 {
            if data.len() < 5 {
                return false;
            }
            if data[0] == 1 && le32(data, 1) == name_crc {
                let Ok(name) = std::str::from_utf8(&data[5..]) else {
                    return false;
                };
                if !name.is_empty() {
                    entry.name = before_nul(name);
                }
            }
        }
        extra = &extra[4 + length..];
    }
    true
}

/// Open one member and read it to its end, checking its CRC-32.
fn member<R: Read + Seek>(source: &mut Source<R>, entry: &Entry) -> io::Result<bool> {
    let Ok(header) = u64::try_from(entry.header) else {
        return Ok(false);
    };
    let fixed = source.at(header, LOCAL_LEN as u64)?;
    if fixed.len() != LOCAL_LEN as usize || !fixed.starts_with(b"PK\x03\x04") {
        return Ok(false);
    }
    let (name_len, extra_len) = (u64::from(le16(&fixed, 26)), u64::from(le16(&fixed, 28)));
    let name_at = header + LOCAL_LEN as u64;
    let name = source.at(name_at, name_len)?;
    let data = name_at
        .saturating_add(name.len() as u64)
        .saturating_add(extra_len);
    // Patched data, strong encryption and encryption cannot be read.
    if entry.flags & (0x20 | 0x40) != 0
        || decode_name(&name, le16(&fixed, 6) & 0x800 != 0).as_ref() != Some(&entry.original_name)
        || (i128::from(data) + i128::from(entry.compressed) > entry.end
            && entry.end != entry.header)
        || entry.flags & 1 != 0
    {
        return Ok(false);
    }
    let mut input = Compressed {
        source,
        at: data,
        left: entry.compressed,
    };
    let mut output = Output {
        left: entry.size,
        crc: crc32fast::Hasher::new(),
    };
    let readable = match entry.method {
        0 => stored(&mut input, &mut output)?,
        8 => deflated(&mut input, &mut output)?,
        12 => bzip2ed(&mut input, &mut output)?,
        14 => lzma(&mut input, &mut output)?,
        _ => false,
    };
    Ok(readable && output.crc.finalize() == entry.crc)
}

struct Compressed<'a, R> {
    source: &'a mut Source<R>,
    at: u64,
    left: u64,
}

impl<R: Read + Seek> Compressed<'_, R> {
    /// The next piece of the member's data: empty once all of it was read, `None` when the file
    /// ends first.
    fn next(&mut self) -> io::Result<Option<Vec<u8>>> {
        if self.left == 0 {
            return Ok(Some(Vec::new()));
        }
        let bytes = self.source.at(self.at, self.left.min(CHUNK as u64))?;
        if bytes.is_empty() {
            return Ok(None);
        }
        self.at += bytes.len() as u64;
        self.left -= bytes.len() as u64;
        Ok(Some(bytes))
    }
}

/// The member's decoded bytes, cut at its recorded size.
struct Output {
    left: u64,
    crc: crc32fast::Hasher,
}

impl Output {
    /// True once the recorded size has been reached.
    fn push(&mut self, bytes: &[u8]) -> bool {
        let take = self.left.min(bytes.len() as u64);
        self.crc.update(&bytes[..take as usize]);
        self.left -= take;
        self.left == 0
    }
}

fn stored<R: Read + Seek>(input: &mut Compressed<'_, R>, output: &mut Output) -> io::Result<bool> {
    loop {
        let Some(bytes) = input.next()? else {
            return Ok(false);
        };
        if output.push(&bytes) || input.left == 0 {
            return Ok(true);
        }
    }
}

fn deflated<R: Read + Seek>(
    input: &mut Compressed<'_, R>,
    output: &mut Output,
) -> io::Result<bool> {
    let mut decoder = Decompress::new(false);
    let mut pending = Vec::new();
    let mut used = 0;
    let mut decoded = vec![0; CHUNK];
    loop {
        if used == pending.len() {
            let Some(bytes) = input.next()? else {
                return Ok(false);
            };
            pending = bytes;
            used = 0;
        }
        let (read, written) = (decoder.total_in(), decoder.total_out());
        let Ok(status) = decoder.decompress(&pending[used..], &mut decoded, FlushDecompress::None)
        else {
            return Ok(false);
        };
        let read = (decoder.total_in() - read) as usize;
        let written = (decoder.total_out() - written) as usize;
        used += read;
        if output.push(&decoded[..written]) || status == Status::StreamEnd {
            return Ok(true);
        }
        // All the data is in and the decoder has nothing more to give.
        if input.left == 0 && used == pending.len() && written < decoded.len() {
            return Ok(true);
        }
        if read == 0 && written == 0 && used < pending.len() {
            return Ok(false);
        }
    }
}

/// The reference decodes each piece of bzip2 or LZMA data completely, so damage anywhere in a
/// piece fails the member even after its recorded size was reached. `step` decodes from its input
/// and returns the bytes read, the bytes written and whether the stream ended.
fn whole_pieces<R: Read + Seek>(
    input: &mut Compressed<'_, R>,
    output: &mut Output,
    mut pending: Vec<u8>,
    mut step: impl FnMut(&[u8], &mut [u8]) -> Option<(usize, usize, bool)>,
) -> io::Result<bool> {
    let mut decoded = vec![0; CHUNK];
    loop {
        let mut used = 0;
        loop {
            let Some((read, written, ended)) = step(&pending[used..], &mut decoded) else {
                return Ok(false);
            };
            used += read;
            output.push(&decoded[..written]);
            if ended {
                return Ok(true);
            }
            if used == pending.len() && written < decoded.len() {
                break;
            }
            if read == 0 && written == 0 {
                return Ok(false);
            }
        }
        if output.left == 0 || input.left == 0 {
            return Ok(true);
        }
        let Some(bytes) = input.next()? else {
            return Ok(false);
        };
        pending = bytes;
    }
}

fn bzip2ed<R: Read + Seek>(input: &mut Compressed<'_, R>, output: &mut Output) -> io::Result<bool> {
    let Some(first) = input.next()? else {
        return Ok(false);
    };
    let mut decoder = bzip2::Decompress::new(false);
    whole_pieces(input, output, first, |bytes, decoded| {
        let (read, written) = (decoder.total_in(), decoder.total_out());
        let status = decoder.decompress(bytes, decoded).ok()?;
        Some((
            (decoder.total_in() - read) as usize,
            (decoder.total_out() - written) as usize,
            status == bzip2::Status::StreamEnd,
        ))
    })
}

/// ZIP method 14: a version, a property length and the properties, then a raw LZMA1 stream. The
/// decoder takes them as a `.lzma` header of unknown length.
fn lzma<R: Read + Seek>(input: &mut Compressed<'_, R>, output: &mut Output) -> io::Result<bool> {
    let mut start = Vec::new();
    // Until the properties are complete there is nothing to decode.
    let properties = loop {
        let Some(bytes) = input.next()? else {
            return Ok(false);
        };
        start.extend(bytes);
        let length = start.get(2..4).map(|bytes| usize::from(le16(bytes, 0)));
        if length.is_some_and(|length| start.len() > 4 + length) {
            break length.unwrap_or_default();
        }
        if input.left == 0 {
            return Ok(true);
        }
    };
    if properties != 5 {
        return Ok(false);
    }
    let mut header = start[4..9].to_vec();
    // A damaged property may claim gigabytes. No match reaches back further than what has been
    // decoded, so a window as large as the member is always enough.
    let claimed = u64::from(le32(&header, 1));
    let window = claimed.min(output.left.clamp(MIN_WINDOW, MAX_WINDOW)) as u32;
    header[1..5].copy_from_slice(&window.to_le_bytes());
    header.extend_from_slice(&[0xff; 8]);
    let options = xz_native::DecoderOptions::new().memlimit(LZMA_MEMORY);
    let mut decoder = xz_native::LzmaDecoder::with_options(options);
    if !matches!(decoder.decode(&header, &mut [], false), Ok((13, 0, _))) {
        return Ok(false);
    }
    let first = start.split_off(9);
    whole_pieces(input, output, first, |bytes, decoded| {
        let (read, written, status) = decoder.decode(bytes, decoded, false).ok()?;
        Some((read, written, status == xz_native::Status::StreamEnd))
    })
}

/// True when the members tile the file up to the central directory, which ends exactly at the end
/// record that ends the file. `entries` are in the order of their headers.
fn covers<R: Read + Seek>(source: &mut Source<R>, entries: &[Entry]) -> io::Result<bool> {
    let Some(at) = source.1.checked_sub(END_LEN) else {
        return Ok(false);
    };
    let record = source.at(at, END_LEN)?;
    if !record.starts_with(END) || le16(&record, 20) != 0 {
        return Ok(false);
    }
    let count = usize::from(le16(&record, 10));
    let (length, offset) = (u64::from(le32(&record, 12)), u64::from(le32(&record, 16)));
    if offset + length != at {
        return Ok(false);
    }
    let mut position = 0u64;
    for entry in entries {
        let local = source.at(position, LOCAL_LEN as u64)?;
        if entry.header != i128::from(position)
            || local.len() != LOCAL_LEN as usize
            || !local.starts_with(b"PK\x03\x04")
        {
            return Ok(false);
        }
        position = position
            .saturating_add(LOCAL_LEN as u64)
            .saturating_add(u64::from(le16(&local, 26)))
            .saturating_add(u64::from(le16(&local, 28)))
            .saturating_add(entry.compressed);
        if entry.flags & 8 != 0 {
            let marker = source.at(position, 4)?;
            position = position.saturating_add(if marker == b"PK\x07\x08" { 16 } else { 12 });
        }
    }
    Ok(position == offset && entries.len() == count)
}
