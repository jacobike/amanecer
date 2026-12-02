// SPDX-License-Identifier: GPL-3.0-or-later
use super::{Level, MIB};
use crate::recovered::verdict::is_text;
use crc32fast::Hasher;
use flate2::{Decompress, FlushDecompress, Status};
use serde::de::IgnoredAny;
use serde_json::Value;
use std::io;

mod container;
mod document;
mod executable;
mod extra;
mod image;
mod media;
pub(super) mod xml_extent;
mod zip;
pub(super) use document::pdf_join;
pub(super) use image::{
    jpeg_join, restart_interval, scan_start, scan_tables, scan_whole, ScanTables,
};

pub(super) trait Reader {
    fn limit(&self) -> u64;
    fn origin(&self) -> u64 {
        0
    }
    fn read(&mut self, at: u64, output: &mut [u8]) -> io::Result<usize>;
    fn bytes(&mut self, offset: u64, n: usize) -> io::Result<Vec<u8>> {
        let n = (n as u64).min(self.limit().saturating_sub(offset)) as usize;
        let mut data = vec![0; n];
        let length = self.read(offset, &mut data)?;
        data.truncate(length);
        Ok(data)
    }
}

pub(super) struct Verdict {
    pub length: u64,
    pub level: Level,
    pub kind: &'static str,
    pub metadata: Vec<(&'static str, Value)>,
    pub good: u64,
    pub fail: u64,
}

impl Verdict {
    pub(super) fn gap(&self) -> Option<u64> {
        self.metadata
            .iter()
            .find_map(|(key, value)| if *key == "_gap" { value.as_u64() } else { None })
    }
    pub(super) fn join_checked(&self) -> bool {
        self.metadata
            .iter()
            .any(|(key, value)| *key == "_joincheck" && value == true)
    }
    fn new(length: u64, level: Level, kind: &'static str) -> Self {
        Self {
            length,
            level,
            kind,
            metadata: Vec::new(),
            good: 0,
            fail: 0,
        }
    }
    pub(super) fn structure(length: u64, kind: &'static str) -> Self {
        Self::new(length, Level::Structure, kind)
    }
    fn partial(good: u64, fail: u64, kind: &'static str) -> Self {
        Self {
            good,
            fail,
            ..Self::new(0, Level::Partial, kind)
        }
    }
    pub(super) fn meta(mut self, metadata: Vec<(&'static str, Value)>) -> Self {
        self.metadata = metadata;
        self
    }
}

fn le16(buf: &[u8], start: usize) -> u16 {
    u16::from_le_bytes(buf[start..start + 2].try_into().unwrap())
}
fn le32(buf: &[u8], start: usize) -> u32 {
    u32::from_le_bytes(buf[start..start + 4].try_into().unwrap())
}
fn le64(buf: &[u8], start: usize) -> u64 {
    u64::from_le_bytes(buf[start..start + 8].try_into().unwrap())
}
fn be16(buf: &[u8], start: usize) -> u16 {
    u16::from_be_bytes(buf[start..start + 2].try_into().unwrap())
}
fn be32(buf: &[u8], start: usize) -> u32 {
    u32::from_be_bytes(buf[start..start + 4].try_into().unwrap())
}
fn latin1(buf: &[u8]) -> String {
    buf.iter().copied().map(char::from).collect()
}

pub(super) fn validate(family: &str, r: &mut impl Reader) -> io::Result<Option<Verdict>> {
    match family {
        "png" => png(r),
        "jpeg" => image::jpeg(r),
        "tiff" => image::tiff(r),
        "gif" => gif(r),
        "bmp" => bmp(r),
        "riff" => riff(r),
        "gzip" => gzip(r),
        "zip" => zip::archive(r),
        "xz" => xz(r),
        "7z" => sevenzip(r),
        "tar" => tar(r),
        "pst" => pst(r),
        "sqlite" => sqlite(r),
        "html" => html(r),
        "xml" => xml(r),
        "json" => json(r),
        "eml" => eml(r),
        "mbox" => mbox(r),
        "der" => der(r),
        "rar" => extra::rar(r),
        "pem" => extra::pem(r),
        "pe" => executable::pe(r),
        "elf" => executable::elf(r),
        "macho" => executable::macho(r),
        "bmff" => media::bmff(r),
        "qt" => media::qt(r),
        "ebml" => media::ebml(r),
        "mp3" => media::mp3(r),
        "flac" => media::flac(r),
        "ole" => document::ole(r),
        "pdf" => document::pdf(r),
        "flv" => extra::flv(r),
        "bzip2" => extra::bzip2(r),
        "au" => container::au(r),
        "asf" => container::asf(r),
        "mpegps" => container::mpeg_ps(r),
        "wim" => container::wim(r),
        "pcx" => container::pcx(r),
        "vm" => vm(r),
        _ => Ok(None),
    }
}

fn xz(r: &mut impl Reader) -> io::Result<Option<Verdict>> {
    let header = r.bytes(0, 12)?;
    if header.len() < 12
        || !header.starts_with(b"\xfd7zXZ\0")
        || crc32fast::hash(&header[6..8]) != le32(&header, 8)
    {
        return Ok(None);
    }
    let mut position = 0;
    let size = r.limit();
    struct Forward<F>(F);
    impl<F: FnMut(&mut [u8]) -> io::Result<usize>> std::io::Read for Forward<F> {
        fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
            (self.0)(output)
        }
    }
    let length = crate::recovered::length::xz(
        Forward(|out: &mut [u8]| {
            let n = r.read(position, out)?;
            position += n as u64;
            Ok(n)
        }),
        size,
    )?;
    let verdict = length.map_or_else(
        || Verdict::partial(0, size, "xz"),
        |length| {
            Verdict::new(
                length,
                if header[7] & 0x0f != 0 {
                    Level::Checked
                } else {
                    Level::Structure
                },
                "xz",
            )
        },
    );
    Ok(Some(verdict))
}

fn png(r: &mut impl Reader) -> io::Result<Option<Verdict>> {
    const KIND: &str = "png";
    if r.bytes(0, 8)? != b"\x89PNG\r\n\x1a\n" {
        return Ok(None);
    }
    let mut p = 8;
    let mut metadata = Vec::new();
    let mut block = Vec::new();
    loop {
        let mut h = [0; 8];
        if r.read(p, &mut h)? < 8 {
            return Ok(Some(Verdict::partial(p, p, KIND).meta(metadata)));
        }
        let length = u64::from(be32(&h, 0));
        let kind = &h[4..8];
        if length > 1 << 31 || !kind.iter().all(u8::is_ascii_alphabetic) {
            return Ok(Some(Verdict::partial(p, p, KIND).meta(metadata)));
        }
        let mut crc = Hasher::new();
        crc.update(kind);
        let mut q = p + 8;
        let mut remaining = length;
        while remaining != 0 {
            block.resize(remaining.min(MIB) as usize, 0);
            let n = r.read(q, &mut block)?;
            if n == 0 {
                return Ok(Some(Verdict::partial(p, q, KIND).meta(metadata)));
            }
            crc.update(&block[..n]);
            q += n as u64;
            remaining -= n as u64;
        }
        let mut expected = [0; 4];
        if r.read(q, &mut expected)? < 4 || be32(&expected, 0) != crc.finalize() {
            return Ok(Some(Verdict::partial(p, q + 4, KIND).meta(metadata)));
        }
        if matches!(kind, b"tEXt" | b"iTXt") && length < 4096 {
            let text = r.bytes(p + 8, length as usize)?;
            if let Some(nul) = text.iter().position(|&byte| byte == 0) {
                let key = match &text[..nul] {
                    b"Title" => Some("title"),
                    b"Author" => Some("author"),
                    b"Description" => Some("description"),
                    _ => None,
                };
                if let Some(key) = key {
                    let first = text[nul + 1..]
                        .iter()
                        .position(|&byte| byte != 0)
                        .map_or(text.len(), |start| nul + 1 + start);
                    let value = latin1(&text[first..text.len().min(first + 200)]).into();
                    if let Some(field) = metadata.iter_mut().find(|(field, _)| *field == key) {
                        field.1 = value;
                    } else {
                        metadata.push((key, value));
                    }
                }
            }
        }
        p = q + 4;
        if kind == b"IEND" {
            return Ok(Some(Verdict::new(p, Level::Checked, KIND).meta(metadata)));
        }
    }
}

fn gif(r: &mut impl Reader) -> io::Result<Option<Verdict>> {
    const KIND: &str = "gif";
    let h = r.bytes(0, 13)?;
    if h.len() < 13 || !matches!(&h[..6], b"GIF87a" | b"GIF89a") {
        return Ok(None);
    }
    let table = |flags: u8| {
        if flags & 0x80 != 0 {
            3u64 << ((flags & 7) + 1)
        } else {
            0
        }
    };
    let mut p = 13 + table(h[10]);
    let mut frames = 0usize;
    let mut byte = [0];
    while p < r.limit() {
        r.read(p, &mut byte)?;
        match byte[0] {
            b';' if frames != 0 => {
                return Ok(Some(
                    Verdict::structure(p + 1, KIND).meta(vec![("frames", frames.into())]),
                ))
            }
            b'!' => p += 2,
            b',' => {
                let d = r.bytes(p, 10)?;
                if d.len() < 10 {
                    break;
                }
                p += 11 + table(d[9]);
                frames += 1;
            }
            _ => break,
        }
        loop {
            if r.read(p, &mut byte)? == 0 {
                return Ok(Some(Verdict::partial(p, p, KIND)));
            }
            p += 1 + u64::from(byte[0]);
            if byte[0] == 0 {
                break;
            }
        }
    }
    Ok(Some(Verdict::partial(p, p, KIND)))
}

fn bmp(r: &mut impl Reader) -> io::Result<Option<Verdict>> {
    const KIND: &str = "bmp";
    let h = r.bytes(0, 54)?;
    if h.len() < 30 || !h.starts_with(b"BM") {
        return Ok(None);
    }
    let (size, off, dib) = (le32(&h, 2), le32(&h, 10), le32(&h, 14));
    if !matches!(dib, 12 | 40 | 52 | 56 | 64 | 108 | 124) || !(26..size).contains(&off) || size < 30
    {
        return Ok(None);
    }
    let (planes, bpp) = if dib == 12 {
        (le16(&h, 22), le16(&h, 24))
    } else {
        let bpp = le16(&h, 28);
        let (w, height) = (le32(&h, 18) as i32, le32(&h, 22) as i32);
        if w <= 0
            || height == 0
            || u128::from(w as u32) * u128::from(height.unsigned_abs()) * u128::from(bpp) / 8
                > u128::from(size) * 64 + 1024
        {
            return Ok(None);
        }
        (le16(&h, 26), bpp)
    };
    if planes != 1 || !matches!(bpp, 1 | 4 | 8 | 16 | 24 | 32) {
        return Ok(None);
    }
    let size = u64::from(size);
    if size > r.limit() {
        Ok(Some(Verdict::partial(r.limit(), r.limit(), KIND)))
    } else {
        Ok(Some(Verdict::structure(size, KIND)))
    }
}

fn riff(r: &mut impl Reader) -> io::Result<Option<Verdict>> {
    let h = r.bytes(0, 12)?;
    if h.len() < 12 || !h.starts_with(b"RIFF") {
        return Ok(None);
    }
    let kind = match &h[8..12] {
        b"WAVE" => "wav",
        b"AVI " => "avi",
        b"WEBP" => "webp",
        b"RMID" => "mid",
        b"ACON" => "ani",
        b"CDXA" => "dat",
        _ => return Ok(None),
    };
    let total = 8 + u64::from(le32(&h, 4));
    let mut p = 12;
    let mut chunk = [0; 8];
    while p + 8 <= total {
        let got = r.read(p, &mut chunk)?;
        let named = got == 8 && chunk[..4].iter().all(|&byte| (32..127).contains(&byte));
        // A size field that counts its own 8-byte header: the chunks tile `size` bytes and no
        // chunk follows them (the only chunk that fits in the 8 bytes left is an empty one).
        if p == total - 8 && p > 12 && got == 8 && !(named && chunk[4..] == [0; 4]) {
            return Ok(Some(Verdict::structure(p, kind)));
        }
        if got < 8 {
            return Ok(Some(Verdict::partial(p, p, kind)));
        }
        if !named {
            return Ok((p < total - 8).then(|| Verdict::partial(p, p, kind)));
        }
        let length = u64::from(le32(&chunk, 4));
        p += 8 + length + (length & 1);
    }
    if p != total && p != total + 1 {
        return Ok(Some(Verdict::partial(12, p, kind)));
    }
    if total > r.limit() {
        return Ok(Some(Verdict::partial(12, r.limit(), kind)));
    }
    Ok(Some(Verdict::structure(total, kind)))
}

fn sevenzip(r: &mut impl Reader) -> io::Result<Option<Verdict>> {
    const KIND: &str = "7z";
    let h = r.bytes(0, 32)?;
    if h.len() < 32
        || !h.starts_with(b"7z\xbc\xaf\x27\x1c")
        || crc32fast::hash(&h[12..]) != le32(&h, 8)
    {
        return Ok(None);
    }
    let start = 32u64.saturating_add(le64(&h, 12));
    let end = start.saturating_add(le64(&h, 20));
    if end > r.limit() {
        return Ok(Some(Verdict::partial(32, r.limit(), KIND)));
    }
    let mut crc = Hasher::new();
    let mut bytes = Vec::new();
    let mut pos = start;
    while pos < end {
        bytes.resize((end - pos).min(MIB) as usize, 0);
        let n = r.read(pos, &mut bytes)?;
        if n == 0 {
            break;
        }
        pos += n as u64;
        crc.update(&bytes[..n]);
    }
    if pos != end || crc.finalize() != le32(&h, 28) {
        return Ok(Some(Verdict::partial(32, start, KIND)));
    }
    Ok(Some(Verdict::structure(end, KIND)))
}

fn gzip(r: &mut impl Reader) -> io::Result<Option<Verdict>> {
    const KIND: &str = "gz";
    let first = r.bytes(0, 10)?;
    if first.len() < 10 || !first.starts_with(b"\x1f\x8b\x08") || first[3] & 0xe0 != 0 {
        return Ok(None);
    }
    let (mut p, mut members) = (0, 0);
    let mut metadata = Vec::new();
    loop {
        let h = r.bytes(p, 10)?;
        if h.len() < 10 || !h.starts_with(b"\x1f\x8b\x08") {
            break;
        }
        let flags = h[3];
        let mut q = p + 10;
        if flags & 4 != 0 {
            let length = r.bytes(q, 2)?;
            if length.len() < 2 {
                return Ok(None);
            }
            q += 2 + u64::from(le16(&length, 0));
        }
        for bit in [8, 16] {
            if flags & bit == 0 {
                continue;
            }
            let field = r.bytes(q, 1024)?;
            let Some(end) = field.iter().position(|&byte| byte == 0) else {
                return Ok(Some(Verdict::partial(p, q, KIND)));
            };
            if bit == 8 && members == 0 {
                metadata.push(("name", latin1(&field[..end]).into()));
            }
            q += end as u64 + 1;
        }
        if flags & 2 != 0 {
            q += 2;
        }
        let Some((end, crc, size)) = deflate(r, q)? else {
            let result = if members == 0 {
                Verdict::partial(p, r.limit(), KIND)
            } else {
                Verdict::new(p, Level::Checked, KIND)
            };
            return Ok(Some(result.meta(metadata)));
        };
        let trailer = r.bytes(end, 8)?;
        if trailer.len() < 8 || le32(&trailer, 0) != crc || le32(&trailer, 4) != size {
            return Ok(Some(Verdict::partial(p, end, KIND).meta(metadata)));
        }
        p = end + 8;
        members += 1;
    }
    Ok(Some(Verdict::new(p, Level::Checked, KIND).meta(metadata)))
}

fn deflate(r: &mut impl Reader, offset: u64) -> io::Result<Option<(u64, u32, u32)>> {
    let mut decoder = Decompress::new(false);
    let mut input = vec![0; 64 << 10];
    let mut output = vec![0; 64 << 10];
    let mut crc = Hasher::new();
    let (mut pos, mut end) = (0, 0);
    loop {
        if pos == end {
            end = r.read(offset + decoder.total_in(), &mut input)?;
            pos = 0;
        }
        let (before, written) = (decoder.total_in(), decoder.total_out());
        let Ok(status) = decoder.decompress(&input[pos..end], &mut output, FlushDecompress::None)
        else {
            return Ok(None);
        };
        let consumed = (decoder.total_in() - before) as usize;
        let out = (decoder.total_out() - written) as usize;
        crc.update(&output[..out]);
        pos += consumed;
        if status == Status::StreamEnd {
            return Ok(Some((
                offset + decoder.total_in(),
                crc.finalize(),
                decoder.total_out() as u32,
            )));
        }
        if consumed == 0 && out == 0 {
            return Ok(None);
        }
    }
}

fn tar_octal(bytes: &[u8], default: i64) -> Option<i64> {
    let data: Vec<_> = bytes
        .iter()
        .map(|&byte| if byte == 0 { b' ' } else { byte })
        .collect();
    let text = std::str::from_utf8(&data).ok()?.trim();
    if text.is_empty() {
        Some(default)
    } else {
        i64::from_str_radix(text, 8).ok()
    }
}

fn tar_checksum(header: &[u8]) -> bool {
    let checksum = header[..148]
        .iter()
        .chain(&header[156..512])
        .copied()
        .map(i64::from)
        .sum::<i64>()
        + 256;
    tar_octal(&header[148..156], -1) == Some(checksum)
}

/// A V7 tar header, which has no magic: a name that starts with a printing character, numeric
/// fields holding nothing but octal digits, spaces and NULs, an octal digit in the sixth place
/// of the checksum field, and a checksum that matches.
pub(super) fn tar_v7(sector: &[u8]) -> bool {
    sector.len() >= 512
        && sector[0] >= 32
        && (b'0'..=b'7').contains(&sector[153])
        && sector[100..156]
            .iter()
            .all(|byte| matches!(byte, b'0'..=b'7' | b' ' | 0))
        && tar_checksum(sector)
}

fn tar(r: &mut impl Reader) -> io::Result<Option<Verdict>> {
    const KIND: &str = "tar";
    let (octal, valid) = (tar_octal, tar_checksum);
    let h = r.bytes(0, 512)?;
    if h.len() < 512
        || if &h[257..262] == b"ustar" {
            !valid(&h)
        } else {
            !tar_v7(&h)
        }
    {
        return Ok(None);
    }
    let mut pos = 0;
    let mut members = 0usize;
    let mut header = [0; 512];
    while pos < r.limit() {
        if r.read(pos, &mut header)? < 512 {
            return Ok(Some(Verdict::partial(pos, pos, KIND)));
        }
        if header.iter().all(|&b| b == 0) {
            if r.read(pos + 512, &mut header)? == 512 && header.iter().all(|&b| b == 0) {
                let end = pos + 1024;
                let padded = end.div_ceil(10240) * 10240;
                let length = if padded <= r.limit()
                    && r.bytes(end, (padded - end) as usize)?
                        .iter()
                        .all(|&b| b == 0)
                {
                    padded
                } else {
                    end
                };
                return Ok(Some(
                    Verdict::structure(length, KIND).meta(vec![("members", members.into())]),
                ));
            }
            return Ok(Some(Verdict::partial(pos, pos, KIND)));
        }
        if !valid(&header) {
            return Ok(Some(Verdict::partial(pos, pos, KIND)));
        }
        let Some(size) = octal(&header[124..136], 0).and_then(|n| u64::try_from(n).ok()) else {
            return Ok(Some(Verdict::partial(pos, pos, KIND)));
        };
        members += 1;
        pos = pos.saturating_add(512 + size.div_ceil(512) * 512);
    }
    Ok(Some(Verdict::partial(pos, r.limit(), KIND)))
}

fn pst(r: &mut impl Reader) -> io::Result<Option<Verdict>> {
    let h = r.bytes(0, 564)?;
    if h.len() < 512 || !h.starts_with(b"!BDN") || !matches!(&h[8..10], b"SM" | b"SO") {
        return Ok(None);
    }
    let kind = if &h[8..10] == b"SO" { "ost" } else { "pst" };
    let version = le16(&h, 10);
    let end = match version {
        23.. => le64(&h, 184),
        14 | 15 => u64::from(le32(&h, 172)),
        _ => return Ok(None),
    };
    if end < 512 {
        return Ok(None);
    }
    if end > r.limit() {
        return Ok(Some(Verdict::partial(512, r.limit(), kind)));
    }
    Ok(Some(Verdict::structure(end, kind)))
}

fn sqlite(r: &mut impl Reader) -> io::Result<Option<Verdict>> {
    const KIND: &str = "sqlite";
    let h = r.bytes(0, 108)?;
    if h.len() < 108 || !h.starts_with(b"SQLite format 3\0") {
        return Ok(None);
    }
    let page = match be16(&h, 16) {
        1 => 65536,
        page => u64::from(page),
    };
    if page < 512
        || !page.is_power_of_two()
        || h[21..24] != [0x40, 0x20, 0x20]
        || !matches!(h[100], 0x0d | 0x05)
    {
        return Ok(None);
    }
    let count = be32(&h, 28);
    if count == 0 || be32(&h, 24) != be32(&h, 92) {
        return Ok(Some(Verdict::partial(108, 108, KIND)));
    }
    let end = u64::from(count) * page;
    if end > r.limit() {
        return Ok(Some(Verdict::partial(108, r.limit(), KIND)));
    }
    Ok(Some(Verdict::structure(end, KIND)))
}

pub(super) fn text_run(r: &mut impl Reader) -> io::Result<u64> {
    text_at(r, 0)
}

fn text_at(r: &mut impl Reader, start: u64) -> io::Result<u64> {
    let mut p = start;
    let mut block = [0; 4096];
    while p < r.limit().min(start.saturating_add(64 * MIB)) {
        let n = r.read(p, &mut block)?;
        if n == 0 {
            break;
        }
        let bytes = &block[..n];
        if let Some(z) = bytes.iter().position(|&byte| byte == 0) {
            if z == 0 || is_text(&bytes[..z]) {
                return Ok(p + z as u64 - start);
            }
        }
        for (i, segment) in bytes.chunks(512).enumerate() {
            if is_text(segment) {
                continue;
            }
            let mut short = [b' '; 128];
            if segment.len() < 64 {
                short[..segment.len()].copy_from_slice(segment);
                if is_text(&short[..segment.len() + 64]) {
                    continue;
                }
            }
            return Ok(p + (i * 512) as u64 - start);
        }
        p += n as u64;
    }
    Ok(p - start)
}

fn html(r: &mut impl Reader) -> io::Result<Option<Verdict>> {
    const KIND: &str = "html";
    let head = r.bytes(0, 256)?.to_ascii_lowercase();
    let head = head.trim_ascii_start();
    if !head.starts_with(b"<!doctype html") && !head.starts_with(b"<html") {
        return Ok(None);
    }
    let n = text_run(r)?;
    let body = r.bytes(0, n as usize)?;
    let lower = body.to_ascii_lowercase();
    let Some(i) = lower.windows(7).rposition(|s| s == b"</html>") else {
        return Ok(Some(Verdict::new(n, Level::Unchecked, KIND)));
    };
    let mut end = i + 7;
    while end < body.len() && matches!(body[end], b'\r' | b'\n') {
        end += 1;
    }
    Ok(Some(
        Verdict::structure(end as u64, KIND).meta(markup_title(&body)),
    ))
}

fn markup_title(body: &[u8]) -> Vec<(&'static str, Value)> {
    let markup = body[..body.len().min(1 << 16)].to_ascii_lowercase();
    for (i, tag) in markup.windows(7).enumerate() {
        if tag != b"<title>" {
            continue;
        }
        let start = i + 7;
        if let Some(length) = markup[start..].iter().position(|&byte| byte == b'<') {
            let close = start + length;
            if (1..=300).contains(&length) && markup[close..].starts_with(b"</title>") {
                let title = String::from_utf8_lossy(&body[start..close]);
                return vec![("title", title.trim().into())];
            }
        }
    }
    Vec::new()
}

fn xml(r: &mut impl Reader) -> io::Result<Option<Verdict>> {
    use xml::reader::{ParserConfig, XmlEvent};

    if r.bytes(0, 5)? != b"<?xml" {
        return Ok(None);
    }
    let length = text_run(r)?;
    let body = r.bytes(0, length as usize)?;
    let mut parser = ParserConfig::new()
        .allow_multiple_root_elements(false)
        .ignore_comments(false)
        .create_reader(body.as_slice());
    let mut root = None;
    let mut depth = 0usize;
    let mut boundary = None;
    loop {
        match parser.next() {
            Ok(XmlEvent::StartElement { name, .. }) => {
                if root.is_none() {
                    root = Some(name.local_name);
                }
                depth += 1;
            }
            Ok(XmlEvent::EndElement { .. }) => {
                depth -= 1;
                if depth == 0 {
                    boundary = Some(body.len() - parser.source().len());
                }
            }
            Ok(XmlEvent::Comment(_) | XmlEvent::ProcessingInstruction { .. })
                if boundary.is_some() && depth == 0 =>
            {
                boundary = Some(body.len() - parser.source().len());
            }
            Ok(XmlEvent::EndDocument) | Err(_) => break,
            _ => {}
        }
    }
    if let Some(boundary) =
        boundary.filter(|&end| body.len() - end <= 1 << 16 || !body[end..].contains(&b'>'))
    {
        let end = boundary
            + body[boundary..]
                .iter()
                .take_while(|&&b| matches!(b, b'\r' | b'\n'))
                .count();
        let kind = if root.is_some_and(|name| name.ends_with("svg")) {
            "svg"
        } else {
            "xml"
        };
        return Ok(Some(
            Verdict::structure(end as u64, kind).meta(markup_title(&body)),
        ));
    }
    Ok(Some(Verdict::new(length, Level::Unchecked, "xml")))
}

fn json(r: &mut impl Reader) -> io::Result<Option<Verdict>> {
    let h = r.bytes(0, 2)?;
    if h.len() < 2
        || !matches!(h[0], b'{' | b'[')
        || !matches!(h[1], b'"' | b'\n' | b'\r' | b' ' | b'\t' | b'{' | b'[')
    {
        return Ok(None);
    }
    let size = text_run(r)?;
    let data = r.bytes(0, size as usize)?;
    if std::str::from_utf8(&data).is_err() {
        return Ok(None);
    }
    let mut stream = serde_json::Deserializer::from_slice(&data).into_iter::<IgnoredAny>();
    if !matches!(stream.next(), Some(Ok(_))) {
        return Ok(None);
    }
    let mut e = stream.byte_offset();
    while e < data.len() && matches!(data[e], b'\r' | b'\n') {
        e += 1;
    }
    Ok((e >= 16).then(|| Verdict::structure(e as u64, "json")))
}

fn mail_header(bytes: &[u8]) -> Option<(&[u8], &[u8])> {
    let colon = bytes.iter().position(|&b| b == b':')?;
    let name = &bytes[..colon];
    if !(2..=41).contains(&name.len())
        || !name[0].is_ascii_alphabetic()
        || !name[1..]
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || b == b'-')
        || bytes.get(colon + 1) != Some(&b' ')
    {
        return None;
    }
    Some((name, &bytes[colon + 1..]))
}

fn eml_header(r: &mut impl Reader, offset: u64) -> io::Result<Option<Vec<(&'static str, Value)>>> {
    let start = r.bytes(offset, 8192)?;
    let mut lines = start.split(|b| *b == b'\n');
    let first = lines.next().unwrap_or_default();
    if mail_header(first).is_none() {
        return Ok(None);
    }
    let mut hits = 0;
    let mut subject = None;
    for line in std::iter::once(first).chain(lines).take(200) {
        if line.is_empty() || line == b"\r" {
            break;
        }
        let mut fields = line.splitn(2, |&b| b == b':');
        let key = fields.next().unwrap_or_default().to_ascii_lowercase();
        if matches!(
            &key[..],
            b"from"
                | b"to"
                | b"subject"
                | b"date"
                | b"message-id"
                | b"received"
                | b"return-path"
                | b"mime-version"
                | b"delivered-to"
                | b"content-type"
        ) {
            hits += 1;
            if key == b"subject" {
                subject = fields.next().map(|body| {
                    String::from_utf8_lossy(body.trim_ascii())
                        .chars()
                        .take(200)
                        .collect::<String>()
                });
            }
        }
    }
    Ok((hits >= 3).then(|| subject.into_iter().map(|s| ("subject", s.into())).collect()))
}

fn eml(r: &mut impl Reader) -> io::Result<Option<Verdict>> {
    let Some(metadata) = eml_header(r, 0)? else {
        return Ok(None);
    };
    Ok(Some(
        Verdict::new(text_run(r)?, Level::Unchecked, "eml").meta(metadata),
    ))
}

fn mbox(r: &mut impl Reader) -> io::Result<Option<Verdict>> {
    let start = r.bytes(0, 1024)?;
    if !start.starts_with(b"From ") {
        return Ok(None);
    }
    let Some(eol) = start.iter().position(|&b| b == b'\n') else {
        return Ok(None);
    };
    if eml_header(r, eol as u64 + 1)?.is_none() {
        return Ok(None);
    }
    Ok(Some(Verdict::new(text_run(r)?, Level::Unchecked, "mbox")))
}

fn der_length(bytes: &[u8]) -> Option<(usize, usize)> {
    let head = *bytes.first()?;
    if head < 0x80 {
        return Some((usize::from(head), 1));
    }
    let count = usize::from(head & 0x7f);
    if !(1..=4).contains(&count) {
        return None;
    }
    let value = bytes
        .get(1..=count)?
        .iter()
        .fold(0usize, |n, &b| n << 8 | usize::from(b));
    Some((value, 1 + count))
}

fn der(r: &mut impl Reader) -> io::Result<Option<Verdict>> {
    let start = r.bytes(0, 16)?;
    if start.len() < 8 || start[0] != 0x30 {
        return Ok(None);
    }
    let Some((length, width)) = der_length(&start[1..]) else {
        return Ok(None);
    };
    if !(128..=1 << 20).contains(&length) {
        return Ok(None);
    }
    let total = length + width + 1;
    let content = r.bytes(0, total)?;
    if content.len() < total {
        return Ok(None);
    }
    let mut pos = 1 + width;
    for tag in [0x30, 0x30, 0x03] {
        if content.get(pos) != Some(&tag) {
            return Ok(None);
        }
        let Some((field, used)) = der_length(&content[pos + 1..]) else {
            return Ok(None);
        };
        let Some(end) = pos.checked_add(1 + used).and_then(|p| p.checked_add(field)) else {
            return Ok(None);
        };
        pos = end;
    }
    Ok((pos == total).then(|| Verdict::structure(total as u64, "cer")))
}

fn vm(r: &mut impl Reader) -> io::Result<Option<Verdict>> {
    let h = r.bytes(0, 80)?;
    let kind = if h.starts_with(b"conectix") {
        "vhd"
    } else if h.starts_with(b"vhdxfile") {
        "vhdx"
    } else if h.starts_with(b"KDMV") {
        "vmdk"
    } else if h.starts_with(b"QFI\xfb") && h.len() >= 8 && matches!(be32(&h, 4), 2 | 3) {
        "qcow2"
    } else if h.len() >= 72 && le32(&h, 64) == 0xBEDA107F {
        "vdi"
    } else {
        return Ok(None);
    };
    Ok(Some(Verdict::new(0, Level::Handoff, kind)))
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Bytes(Vec<u8>);
    impl Reader for Bytes {
        fn limit(&self) -> u64 {
            self.0.len() as u64
        }
        fn read(&mut self, at: u64, output: &mut [u8]) -> io::Result<usize> {
            let rest = self.0.get(at as usize..).unwrap_or_default();
            let count = rest.len().min(output.len());
            output[..count].copy_from_slice(&rest[..count]);
            Ok(count)
        }
    }

    type Walk = fn(&mut Bytes) -> io::Result<Option<Verdict>>;

    fn walk(f: Walk, data: &[u8]) -> Option<(Level, &'static str, u64, u64, u64)> {
        f(&mut Bytes(data.to_vec()))
            .unwrap()
            .map(|v| (v.level, v.kind, v.length, v.good, v.fail))
    }

    fn noise(n: usize, seed: u32) -> Vec<u8> {
        let mut state = seed;
        (0..n)
            .map(|_| {
                state = state.wrapping_mul(1_103_515_245).wrapping_add(12345);
                (state >> 16) as u8
            })
            .collect()
    }

    /// A WAV file whose RIFF size field holds the length of the whole file.
    fn wav_whole_size() -> Vec<u8> {
        let mut body = b"WAVEfmt ".to_vec();
        body.extend(16u32.to_le_bytes());
        body.extend([1, 0, 1, 0, 0x40, 0x1F, 0, 0, 0x40, 0x1F, 0, 0, 1, 0, 8, 0]);
        body.extend(b"data");
        body.extend(600u32.to_le_bytes());
        body.extend(noise(600, 1));
        let mut out = b"RIFF".to_vec();
        out.extend((8 + body.len() as u32).to_le_bytes());
        out.extend(body);
        out
    }

    #[test]
    fn riff_size_that_counts_the_whole_file() {
        let file = wav_whole_size();
        let whole = Some((Level::Structure, "wav", file.len() as u64, 0, 0));
        assert_eq!(walk(riff, &[&file[..], &[0xF1; 300]].concat()), whole);
        let named = [&file[..], b"LIST", &40u32.to_le_bytes(), &[0; 40]].concat();
        assert_eq!(walk(riff, &named), whole);
        // an empty chunk in the last 8 bytes is part of the file
        let mut empty = file.clone();
        empty[4..8].copy_from_slice(&(file.len() as u32 - 8).to_le_bytes());
        empty.truncate(file.len() - 8);
        empty.extend(b"junk\0\0\0\0");
        assert_eq!(
            walk(riff, &empty),
            Some((Level::Structure, "wav", empty.len() as u64, 0, 0))
        );
        // the stated end past the readable bytes stays partial
        assert_eq!(walk(riff, &file).map(|v| v.0), Some(Level::Partial));
    }

    fn v7_header(name: &[u8], size: u64) -> Vec<u8> {
        let mut h = vec![0; 512];
        h[..name.len()].copy_from_slice(name);
        for (at, width, value) in [
            (100, 8, 0o644),
            (108, 8, 0o1750),
            (116, 8, 0o1750),
            (124, 12, size),
            (136, 12, 0o14000000000),
        ] {
            let field = format!("{value:0w$o}\0", w = width - 1);
            h[at..at + width].copy_from_slice(field.as_bytes());
        }
        h[156] = b'0';
        h[148..156].copy_from_slice(b"        ");
        let sum: u32 = h.iter().map(|&b| u32::from(b)).sum();
        h[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
        h
    }

    #[test]
    fn tar_without_ustar_magic() {
        let mut file = Vec::new();
        for (i, size) in [1500u64, 512, 20].into_iter().enumerate() {
            file.extend(v7_header(format!("alpha/ledger{i}.dat").as_bytes(), size));
            file.extend(noise(size as usize, i as u32));
            file.resize(file.len().div_ceil(512) * 512, 0);
        }
        file.extend([0; 1024]);
        assert!(tar_v7(&file[..512]));
        assert_eq!(
            walk(tar, &[&file[..], &noise(600, 9)].concat()).map(|v| (v.0, v.2)),
            Some((Level::Structure, file.len() as u64))
        );
        // a name that starts with a control character, a field that is not octal, a checksum
        for (at, value) in [(0, 7), (110, b'9'), (1, b'b')] {
            let mut wrong = file[..512].to_vec();
            wrong[at] = value;
            assert!(!tar_v7(&wrong), "{at}");
            assert_eq!(walk(tar, &wrong), None);
        }
        assert!(!tar_v7(&[0; 512]));
    }

    fn id3v1() -> Vec<u8> {
        let mut tag = b"TAG".to_vec();
        for (text, width) in [
            (&b"alpha"[..], 30),
            (b"ledger", 30),
            (b"", 30),
            (b"2001", 4),
        ] {
            tag.extend(text);
            tag.resize(tag.len() + width - text.len(), 0);
        }
        tag.extend([0; 29]);
        tag.extend([3, 12]);
        tag
    }

    /// ID3v2 tag, whole MPEG-1 Layer III frames of 417 bytes, a last frame cut after `cut`
    /// bytes, an ID3v1 tag.
    fn mp3_cut(frames: usize, cut: usize) -> Vec<u8> {
        let mut out = b"ID3\x03\0\0\0\0\0\x10TIT2\0\0\0\x06\0\0\0alpha".to_vec();
        for i in 0..=frames {
            let mut frame = b"\xff\xfb\x90\x00".to_vec();
            frame.extend(noise(413, i as u32));
            out.extend(&frame[..if i == frames { cut } else { 417 }]);
        }
        out.extend(id3v1());
        out
    }

    #[test]
    fn mp3_cut_by_an_id3v1_tag() {
        let file = mp3_cut(30, 200);
        let whole = Some((Level::Structure, "mp3", file.len() as u64, 0, 0));
        assert_eq!(walk(media::mp3, &[&file[..], &[0; 900]].concat()), whole);
        assert_eq!(
            walk(media::mp3, &[&file[..], &noise(900, 77)].concat()),
            whole
        );
        // a tag whose text holds a control character is not a tag
        let mut wrong = file.clone();
        let at = wrong.len() - 120;
        wrong[at] = 1;
        assert_eq!(
            walk(media::mp3, &[&wrong[..], &[0; 900]].concat()).map(|v| (v.0, v.2)),
            Some((Level::Structure, file.len() as u64 - 128 - 200 + 417))
        );
        // a whole last frame followed by a tag, and a tag cut short
        let whole_frames = [&file[..file.len() - 128 - 200], &id3v1()].concat();
        assert_eq!(
            walk(media::mp3, &[&whole_frames[..], &[0; 900]].concat()),
            Some((Level::Structure, "mp3", whole_frames.len() as u64, 0, 0))
        );
        assert_eq!(
            walk(media::mp3, &whole_frames[..whole_frames.len() - 20]).map(|v| v.0),
            Some(Level::Partial)
        );
    }
}
