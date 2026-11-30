// SPDX-License-Identifier: GPL-3.0-or-later
//! Validate local and central ZIP entries against original sizes and CRCs.
use amanecer_native::kernels::find_all;
use std::collections::HashSet;

const LOCAL: &[u8] = b"PK\x03\x04";
const CENTRAL: &[u8] = b"PK\x01\x02";
const END: &[u8] = b"PK\x05\x06";
const DESCRIPTOR: &[u8] = b"PK\x07\x08";

pub enum ZipBody<'a, B> {
    Stored(&'a [u8]),
    Deflated(B),
}

impl<B: AsRef<[u8]>> AsRef<[u8]> for ZipBody<'_, B> {
    fn as_ref(&self) -> &[u8] {
        match self {
            Self::Stored(bytes) => bytes,
            Self::Deflated(bytes) => bytes.as_ref(),
        }
    }
}

pub struct ZipMember<'a, B> {
    pub offset: usize,
    pub name: &'a [u8],
    pub method: u16,
    pub body: ZipBody<'a, B>,
    pub how: String,
}

pub struct ZipCollection<'a, B> {
    pub members: Vec<ZipMember<'a, B>>,
    pub directory: Vec<ZipEntry<'a>>,
    pub logical_end: Option<usize>,
}

#[derive(Clone, Copy)]
struct Sizes {
    method: u16,
    crc: u32,
    stored: usize,
    unpacked: usize,
}

pub struct ZipEntry<'a> {
    pub name: &'a [u8],
    pub offset: usize,
    sizes: Sizes,
    extra: usize,
    comment: usize,
    name_len: usize,
}

impl ZipEntry<'_> {
    pub fn unpacked(&self) -> usize {
        self.sizes.unpacked
    }
}

fn u16_at(data: &[u8], i: usize) -> u16 {
    u16::from_le_bytes(data[i..i + 2].try_into().expect("header field"))
}

fn u32_at(data: &[u8], i: usize) -> u32 {
    u32::from_le_bytes(data[i..i + 4].try_into().expect("header field"))
}

fn clipped(data: &[u8], start: usize, len: usize) -> &[u8] {
    let start = start.min(data.len());
    &data[start..start + len.min(data.len() - start)]
}

fn starts(data: &[u8], marker: &[u8]) -> impl DoubleEndedIterator<Item = usize> {
    find_all(data, marker, 1, 0, data.len())
        .into_iter()
        .map(|n| n as usize)
}

fn entry(data: &[u8], p: usize) -> Option<ZipEntry<'_>> {
    let hdr = data.get(p..)?.first_chunk::<46>()?;
    let name_len = u16_at(hdr, 28) as usize;
    Some(ZipEntry {
        name: clipped(data, p + 46, name_len),
        offset: u32_at(hdr, 42) as usize,
        sizes: Sizes {
            method: u16_at(hdr, 10),
            crc: u32_at(hdr, 16),
            stored: u32_at(hdr, 20) as usize,
            unpacked: u32_at(hdr, 24) as usize,
        },
        extra: u16_at(hdr, 30) as usize,
        comment: u16_at(hdr, 32) as usize,
        name_len,
    })
}

fn directory(data: &[u8]) -> (Vec<ZipEntry<'_>>, Option<usize>) {
    for p in starts(data, END).rev() {
        let Some(hdr) = data[p..].first_chunk::<22>() else {
            continue;
        };
        let mut offset = u32_at(hdr, 16) as usize;
        let length = u32_at(hdr, 12) as usize;
        if offset.checked_add(length).is_none_or(|end| end > p)
            || clipped(data, offset, 4) != CENTRAL
        {
            continue;
        }
        let mut entries = Vec::new();
        while clipped(data, offset, 4) == CENTRAL {
            let Some(found) = entry(data, offset) else {
                break;
            };
            offset += 46 + found.name_len + found.extra + found.comment;
            entries.push(found);
        }
        return (entries, Some(p + 22));
    }
    (
        starts(data, CENTRAL)
            .filter_map(|p| entry(data, p))
            .filter(|e| {
                e.name_len < 1024 && matches!(e.sizes.method, 0 | 8) && e.offset < data.len()
            })
            .collect(),
        None,
    )
}

fn plausibility<E>(
    name: &[u8],
    printable: &mut impl FnMut(&[u8]) -> Result<bool, E>,
) -> Result<bool, E> {
    if name.is_empty() || name.len() > 1024 {
        return Ok(false);
    }
    if name.is_ascii() {
        return Ok(name.iter().all(|b| (0x20..=0x7e).contains(b)));
    }
    if str::from_utf8(name).is_err() {
        return Ok(false);
    }
    printable(name)
}

fn checked_body<'a, B: AsRef<[u8]>, E>(
    data: &'a [u8],
    start: usize,
    sizes: Sizes,
    inflate: &mut impl FnMut(&[u8], Option<usize>) -> Result<Option<(B, usize)>, E>,
) -> Result<Option<ZipBody<'a, B>>, E> {
    let stored = clipped(data, start, sizes.stored);
    if stored.len() != sizes.stored {
        return Ok(None);
    }
    let body = match sizes.method {
        0 => ZipBody::Stored(&stored[..stored.len().min(sizes.unpacked)]),
        8 => {
            let Some((body, _)) = inflate(stored, Some(sizes.unpacked))? else {
                return Ok(None);
            };
            ZipBody::Deflated(body)
        }
        _ => return Ok(None),
    };
    let bytes = body.as_ref();
    Ok((bytes.len() == sizes.unpacked && crc32fast::hash(bytes) == sizes.crc).then_some(body))
}

/// A bounded pass over local and central directory candidates, in the report's
/// insertion order. The caller supplies the same zlib backend as its writer.
/// An outer `None` delegates malformed descriptor diagnostics to the reference.
pub fn collect_zip<'a, B: AsRef<[u8]>, E>(
    data: &'a [u8],
    mut inflate: impl FnMut(&[u8], Option<usize>) -> Result<Option<(B, usize)>, E>,
    mut printable: impl FnMut(&[u8]) -> Result<bool, E>,
) -> Result<Option<ZipCollection<'a, B>>, E> {
    let mut members = Vec::new();
    let mut names = HashSet::new();
    let mut offsets = HashSet::new();
    let mut inside_until = 0;
    for p in starts(data, LOCAL) {
        if p < inside_until {
            continue;
        }
        let Some(hdr) = data[p..].first_chunk::<30>() else {
            continue;
        };
        let method = u16_at(hdr, 8);
        let name_len = u16_at(hdr, 26) as usize;
        if name_len >= 1024 || !matches!(method, 0 | 8) {
            continue;
        }
        let name = clipped(data, p + 30, name_len);
        let start = p + 30 + name_len + u16_at(hdr, 28) as usize;
        let mut stored = u32_at(hdr, 18) as usize;
        let body = if u16_at(hdr, 6) & 8 != 0 && stored == 0 {
            if method != 8 {
                continue;
            }
            let Some((body, consumed)) = inflate(clipped(data, start, 256 << 20), None)? else {
                continue;
            };
            stored = consumed;
            let start = start + consumed;
            let tail = clipped(data, start, 16);
            let fields = tail.strip_prefix(DESCRIPTOR).unwrap_or(tail);
            let Some(fields) = fields.first_chunk::<12>() else {
                return Ok(None);
            };
            if u32_at(fields, 4) as usize != consumed
                || u32_at(fields, 8) as usize != body.as_ref().len()
                || u32_at(fields, 0) != crc32fast::hash(body.as_ref())
            {
                continue;
            }
            Some(ZipBody::Deflated(body))
        } else {
            checked_body(
                data,
                start,
                Sizes {
                    method,
                    crc: u32_at(hdr, 14),
                    stored,
                    unpacked: u32_at(hdr, 22) as usize,
                },
                &mut inflate,
            )?
        };
        if let Some(body) = body {
            if names.insert(name) {
                let how = if plausibility(name, &mut printable)? {
                    "local header"
                } else {
                    "local header; NAME UNVERIFIED"
                };
                members.push(ZipMember {
                    offset: p,
                    name,
                    method,
                    body,
                    how: how.into(),
                });
                offsets.insert(p);
            }
            inside_until = start.saturating_add(stored);
        }
    }

    let (entries, logical_end) = directory(data);
    for e in &entries {
        if names.contains(e.name) || offsets.contains(&e.offset) {
            continue;
        }
        let Some(start) = e.offset.checked_add(30 + e.name.len()) else {
            continue;
        };
        let mut lengths = [e.extra, 0, 28, 36, 20, 24];
        lengths.sort_unstable();
        let mut previous = None;
        for extra in lengths {
            if previous.replace(extra) == Some(extra) {
                continue;
            }
            let Some(start) = start.checked_add(extra) else {
                continue;
            };
            let Some(body) = checked_body(data, start, e.sizes, &mut inflate)? else {
                continue;
            };
            let mut name = e.name;
            let mut how = String::from("central directory (local header unreadable)");
            let original = clipped(data, start - extra - e.name.len(), e.name.len());
            if clipped(data, e.offset, 4) == LOCAL
                && original != e.name
                && plausibility(original, &mut printable)?
                && !plausibility(name, &mut printable)?
            {
                name = original;
                how.push_str("; name from the local header (central directory name damaged)");
            }
            if !plausibility(name, &mut printable)? || names.contains(name) {
                how.push_str("; NAME UNVERIFIED");
            }
            members.push(ZipMember {
                offset: e.offset,
                name,
                method: e.sizes.method,
                body,
                how,
            });
            names.insert(name);
            offsets.insert(e.offset);
            break;
        }
    }
    Ok(Some(ZipCollection {
        members,
        directory: entries,
        logical_end,
    }))
}

fn inflate_native(data: &[u8], limit: Option<usize>) -> std::io::Result<Option<(Vec<u8>, usize)>> {
    let cap = limit.map_or(usize::MAX, |size| size.saturating_add(1));
    let Some(decoded) = super::deflate::prefix(data, false, cap, limit.is_some())? else {
        return Ok(None);
    };
    if limit.is_some() {
        Ok(Some((decoded.bytes, 0)))
    } else {
        Ok(decoded.ended.then_some((decoded.bytes, decoded.consumed)))
    }
}

pub fn native_zip(data: &[u8]) -> std::io::Result<Option<ZipCollection<'_, Vec<u8>>>> {
    collect_zip(data, inflate_native, |name| {
        Ok(super::text::printable(name)
            && !name
                .iter()
                .any(|byte| matches!(byte, b'\t' | b'\r' | b'\n'))
            && !name
                .windows(3)
                .any(|window| window == "\u{fffd}".as_bytes()))
    })
}
