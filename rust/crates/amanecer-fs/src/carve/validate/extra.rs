// SPDX-License-Identifier: GPL-3.0-or-later
use super::{be32, le16, le32, Reader, Verdict};
use crate::carve::Level;
use crc32fast::Hasher;
use std::io;

pub(super) fn rar(r: &mut impl Reader) -> io::Result<Option<Verdict>> {
    let head = r.bytes(0, 8)?;
    if head.starts_with(b"Rar!\x1a\x07\x00") {
        return rar4(r);
    }
    if head == b"Rar!\x1a\x07\x01\x00" {
        return rar5(r);
    }
    Ok(None)
}

fn rar4(r: &mut impl Reader) -> io::Result<Option<Verdict>> {
    let mut pos = 7;
    while pos < r.limit() {
        let prefix = r.bytes(pos, 11)?;
        if prefix.len() < 7 {
            break;
        }
        let kind = prefix[2];
        let flags = le16(&prefix, 3);
        let header = usize::from(le16(&prefix, 5));
        if header < 7 || !(0x72..=0x7b).contains(&kind) {
            break;
        }
        let extra = if flags & 0x8000 != 0 && prefix.len() == 11 {
            u64::from(le32(&prefix, 7))
        } else {
            0
        };
        let data = r.bytes(pos, header)?;
        if kind != 0x72 && crc32fast::hash(&data[2..]) as u16 != le16(&prefix, 0) {
            break;
        }
        pos = pos.saturating_add(header as u64 + extra);
        if kind == 0x7b {
            return Ok(Some(Verdict::structure(pos, "rar")));
        }
    }
    Ok(Some(Verdict::partial(pos, pos, "rar")))
}

fn rar5(r: &mut impl Reader) -> io::Result<Option<Verdict>> {
    let mut pos = 8;
    let mut buffer = vec![0; 64 << 10];
    while pos < r.limit() {
        let prefix = r.bytes(pos, 32)?;
        if prefix.len() < 6 {
            break;
        }
        let Some((header_size, width)) = vint(&prefix[4..]) else {
            break;
        };
        let available = r.limit().saturating_sub(pos + 4 + width as u64);
        if header_size > available {
            break;
        }
        let mut crc = Hasher::new();
        let mut count = header_size + width as u64;
        let mut start = pos + 4;
        while count != 0 {
            let length = count.min(buffer.len() as u64) as usize;
            if r.read(start, &mut buffer[..length])? != length {
                return Ok(Some(Verdict::partial(pos, pos, "rar")));
            }
            crc.update(&buffer[..length]);
            count -= length as u64;
            start += length as u64;
        }
        if crc.finalize() != le32(&prefix, 0) {
            break;
        }
        let fields = r.bytes(pos + 4 + width as u64, 40.min(header_size) as usize)?;
        let Some((kind, k)) = vint(&fields) else {
            break;
        };
        let Some((flags, f)) = vint(&fields[k..]) else {
            break;
        };
        let mut remaining = &fields[k + f..];
        if flags & 1 != 0 {
            if let Some((_, extra_width)) = vint(remaining) {
                remaining = &remaining[extra_width..];
            }
        }
        let extra = if flags & 2 != 0 {
            vint(remaining).map_or(0, |(data, _)| data)
        } else {
            0
        };
        pos = start.saturating_add(extra);
        if kind == 5 {
            return Ok(Some(Verdict::structure(pos, "rar")));
        }
    }
    Ok(Some(Verdict::partial(pos, pos.min(r.limit()), "rar")))
}

fn vint(bytes: &[u8]) -> Option<(u64, usize)> {
    let mut value = 0u128;
    for (i, &byte) in bytes.iter().take(10).enumerate() {
        value |= u128::from(byte & 127) << (7 * i);
        if byte & 128 == 0 {
            return Some((value.try_into().ok()?, i + 1));
        }
    }
    None
}

pub(super) fn pem(r: &mut impl Reader) -> io::Result<Option<Verdict>> {
    let data = r.bytes(0, 1 << 20)?;
    let mut pos = 0;
    let mut labels = Vec::new();
    while let Some((length, label)) = pem_block(&data[pos..]) {
        labels.push(std::str::from_utf8(label).expect("ASCII label"));
        pos += length;
    }
    if labels.is_empty() {
        return Ok(None);
    }
    let kind = if labels.iter().any(|label| label.contains("KEY")) {
        "key"
    } else if labels.contains(&"CERTIFICATE") {
        "crt"
    } else {
        "pem"
    };
    Ok(Some(
        Verdict::structure(pos as u64, kind).meta(vec![("blocks", labels.join(", ").into())]),
    ))
}

fn pem_block(data: &[u8]) -> Option<(usize, &[u8])> {
    const BEGIN: &[u8] = b"-----BEGIN ";
    const SEPARATOR: &[u8] = b"-----";
    const END: &[u8] = b"-----END ";
    let rest = data.strip_prefix(BEGIN)?;
    let label_end = rest
        .iter()
        .position(|&byte| !(byte.is_ascii_uppercase() || byte.is_ascii_digit() || byte == b' '))?;
    if !(1..=40).contains(&label_end) {
        return None;
    }
    let label = &rest[..label_end];
    let after_label = rest[label_end..].strip_prefix(SEPARATOR)?;
    let body = after_label
        .strip_prefix(b"\r")
        .unwrap_or(after_label)
        .strip_prefix(b"\n")?;
    let terminator = [END, label, SEPARATOR].concat();
    let body_end = body.iter().position(|&byte| !matches!(byte, b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'+' | b'/' | b'=' | b'\r' | b'\n' | b':' | b',' | b'-' | b' ')).unwrap_or(body.len());
    let last = body_end.min(1 << 20);
    if last < 16 {
        return None;
    }
    let relative = body
        .get(16..last.saturating_add(terminator.len()).min(body.len()))?
        .windows(terminator.len())
        .position(|window| window == terminator)?;
    let close = relative + 16;
    if close > last || !pem_base64(&body[..close]) {
        return None;
    }
    let mut consumed = data.len() - body.len() + close + terminator.len();
    if data.get(consumed) == Some(&b'\r') {
        consumed += 1;
    }
    if data.get(consumed) == Some(&b'\n') {
        consumed += 1;
    }
    Some((consumed, label))
}

fn pem_base64(body: &[u8]) -> bool {
    let mut digits = 0;
    let mut padding = 0;
    for byte in body
        .split(|&byte| byte == b'\n')
        .filter(|line| !line.contains(&b':'))
        .flatten()
    {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/') {
            digits = (digits + 1) % 4;
            padding = 0;
        } else if *byte == b'=' && digits >= 2 {
            padding += 1;
            if digits + padding >= 4 {
                return true;
            }
        }
    }
    digits == 0
}

/// FLV, Annex E of the Adobe Flash Video File Format Specification, version 10.1.
///
/// E.2: the header is `FLV`, Version 1, TypeFlags whose reserved bits (0xFA) are zero and
/// DataOffset 9. E.3: the body is PreviousTagSize0 (zero), then tags, each followed by a 32-bit
/// PreviousTagSize equal to 11 + DataSize of the tag before it. E.4.1: a tag starts with two zero
/// reserved bits, the Filter bit and TagType 8, 9 or 18, has a 24-bit DataSize and StreamID zero.
///
/// The file ends after a PreviousTagSize when the next byte does not start a tag: the format has
/// no end marker. A tag whose trailing PreviousTagSize differs is where the walk breaks; `good`
/// is the start of that tag and `fail` the offset of the value. `_joincheck` is set when the
/// chain has at least one link past the first tag.
pub(super) fn flv(r: &mut impl Reader) -> io::Result<Option<Verdict>> {
    const KIND: &str = "flv";
    const HEADER: u64 = 9;
    const TAG: u64 = 11;
    const MAX_TAGS: u64 = 1 << 24;
    let head = r.bytes(0, 13)?;
    if head.len() < 13
        || !head.starts_with(b"FLV\x01")
        || head[4] & 0xfa != 0
        || u64::from(be32(&head, 5)) != HEADER
        || be32(&head, 9) != 0
    {
        return Ok(None);
    }
    let mut pos = HEADER + 4;
    let mut tags = 0u64;
    let mut tag = r.bytes(pos, TAG as usize)?;
    loop {
        let partial = |fail| {
            Ok(Some(
                Verdict::partial(pos, fail, KIND).meta(vec![("tags", tags.into())]),
            ))
        };
        let starts = tag
            .first()
            .is_some_and(|&first| first & 0xc0 == 0 && matches!(first & 0x1f, 8 | 9 | 18));
        if !starts {
            if tags == 0 {
                return partial(pos);
            }
            let mut metadata = vec![("tags", tags.into())];
            if tags > 1 {
                metadata.push(("_joincheck", true.into()));
            }
            return Ok(Some(Verdict::structure(pos, KIND).meta(metadata)));
        }
        if (tag.len() as u64) < TAG {
            return partial(r.limit());
        }
        if tag[8..11] != [0; 3] || tags >= MAX_TAGS {
            return partial(pos);
        }
        let size = u64::from(be32(&tag, 0) & 0x00ff_ffff);
        let end = pos + TAG + size;
        let next = r.bytes(end, 4 + TAG as usize)?;
        if next.len() < 4 {
            return partial(r.limit());
        }
        if u64::from(be32(&next, 0)) != TAG + size {
            return partial(end);
        }
        tags += 1;
        pos = end + 4;
        tag = next[4..].to_vec();
    }
}

pub(super) fn bzip2(r: &mut impl Reader) -> io::Result<Option<Verdict>> {
    use bzip2::{Decompress, Status};
    let head = r.bytes(0, 10)?;
    if head.len() != 10
        || !head.starts_with(b"BZh")
        || !(b'1'..=b'9').contains(&head[3])
        || &head[4..] != b"1AY&SY"
    {
        return Ok(None);
    }
    let mut decoder = Decompress::new(false);
    let mut input = vec![0; 64 << 10];
    let mut output = vec![0; 64 << 10];
    let limit = r.limit().min(1 << 31);
    let (mut pos, mut end) = (0usize, 0usize);
    loop {
        let (before, written) = (decoder.total_in(), decoder.total_out());
        if pos == end {
            let length = (limit - before).min(input.len() as u64) as usize;
            end = r.read(before, &mut input[..length])?;
            pos = 0;
        }
        let Ok(status) = decoder.decompress(&input[pos..end], &mut output) else {
            break;
        };
        let consumed = (decoder.total_in() - before) as usize;
        if status == Status::StreamEnd {
            return Ok(Some(Verdict::new(
                decoder.total_in(),
                Level::Checked,
                "bz2",
            )));
        }
        if consumed == 0 && decoder.total_out() == written {
            break;
        }
        pos += consumed;
    }
    Ok(Some(Verdict::partial(0, r.limit(), "bz2")))
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Bytes<'a>(&'a [u8]);
    impl Reader for Bytes<'_> {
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

    fn sample(sizes: &[usize]) -> Vec<u8> {
        let mut out = b"FLV\x01\x05\0\0\0\x09".to_vec();
        let mut previous = 0u32;
        for (i, &size) in sizes.iter().enumerate() {
            out.extend(previous.to_be_bytes());
            out.push(if i % 2 == 0 { 8 } else { 9 });
            out.extend(&(size as u32).to_be_bytes()[1..]);
            out.extend([0; 7]);
            out.extend((0..size).map(|n| (n * 7 + i) as u8 | 0x80));
            previous = 11 + size as u32;
        }
        out.extend(previous.to_be_bytes());
        out
    }

    fn walk(data: &[u8]) -> Option<(Level, u64, u64, u64, String)> {
        flv(&mut Bytes(data)).unwrap().map(|v| {
            let metadata = serde_json::Map::from_iter(
                v.metadata
                    .into_iter()
                    .map(|(key, value)| (key.to_string(), value)),
            );
            (
                v.level,
                v.length,
                v.good,
                v.fail,
                serde_json::Value::Object(metadata).to_string(),
            )
        })
    }

    #[test]
    fn flv_cases() {
        let file = sample(&[100, 0, 300]);
        assert_eq!(file.len(), 458);
        let whole = Some((
            Level::Structure,
            458,
            0,
            0,
            r#"{"_joincheck":true,"tags":3}"#.into(),
        ));
        assert_eq!(walk(&file), whole);
        let mut followed = file.clone();
        followed.extend(b"\x01junk".repeat(50));
        assert_eq!(walk(&followed), whole);
        // cut inside the third tag (it starts at 143) and inside its PreviousTagSize
        for cut in [150, 300, 456] {
            assert_eq!(
                walk(&file[..cut]),
                Some((Level::Partial, 0, 143, cut as u64, r#"{"tags":2}"#.into()))
            );
        }
        // cut on a tag boundary: nothing says more should follow
        assert_eq!(
            walk(&file[..143]),
            Some((
                Level::Structure,
                143,
                0,
                0,
                r#"{"_joincheck":true,"tags":2}"#.into()
            ))
        );
        let one = sample(&[5]);
        assert_eq!(
            walk(&one),
            Some((Level::Structure, 33, 0, 0, r#"{"tags":1}"#.into()))
        );
        assert_eq!(
            walk(&one[..13]),
            Some((Level::Partial, 0, 13, 13, r#"{"tags":0}"#.into()))
        );
        // a wrong PreviousTagSize, a non-zero StreamID, a DataSize of 0xFFFFFF
        let mut wrong = file.clone();
        wrong[127] ^= 1;
        assert_eq!(
            walk(&wrong),
            Some((Level::Partial, 0, 13, 124, r#"{"tags":0}"#.into()))
        );
        let mut stream = file.clone();
        stream[138] = 1;
        assert_eq!(
            walk(&stream),
            Some((Level::Partial, 0, 128, 128, r#"{"tags":1}"#.into()))
        );
        let mut huge = file.clone();
        huge[14..17].fill(0xff);
        assert_eq!(
            walk(&huge),
            Some((Level::Partial, 0, 13, 458, r#"{"tags":0}"#.into()))
        );
        // not FLV: reserved flag bits, another header size, a non-zero PreviousTagSize0, short input
        for (at, value) in [(4, 0x0d), (8, 10), (12, 1), (3, 2)] {
            let mut other = file.clone();
            other[at] = value;
            assert!(walk(&other).is_none());
        }
        assert!(walk(&file[..12]).is_none());
    }
}
