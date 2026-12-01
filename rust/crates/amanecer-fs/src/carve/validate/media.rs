// SPDX-License-Identifier: GPL-3.0-or-later
use super::{be32, Reader, Verdict};
use std::io;

pub(super) fn bmff(r: &mut impl Reader) -> io::Result<Option<Verdict>> {
    let h = r.bytes(0, 16)?;
    if h.len() < 16 || &h[4..8] != b"ftyp" {
        return Ok(None);
    }
    let brand = &h[8..12];
    let kind = match brand {
        b"avif" => "avif",
        b"heic" | b"heix" | b"mif1" | b"msf1" | b"heim" | b"heis" | b"hevc" => "heic",
        b"qt  " => "mov",
        b"M4A " | b"M4B " => "m4a",
        other if other.starts_with(b"3g") => "3gp",
        _ => "mp4",
    };
    let expected: &[u8] = if matches!(kind, "heic" | "avif") {
        b"meta"
    } else {
        b"moov"
    };
    let mut pos = 0;
    let mut has_metadata = false;
    let mut header = [0; 16];
    while pos < r.limit() {
        let got = r.read(pos, &mut header)?;
        if got < 8 {
            break;
        }
        let tag = &header[4..8];
        if !matches!(
            tag,
            b"ftyp"
                | b"moov"
                | b"mdat"
                | b"free"
                | b"skip"
                | b"wide"
                | b"uuid"
                | b"meta"
                | b"pnot"
                | b"pdin"
                | b"moof"
                | b"mfra"
                | b"sidx"
                | b"styp"
                | b"emsg"
                | b"prft"
                | b"PICT"
                | b"junk"
                | b"iinf"
                | b"jp2h"
                | b"idat"
                | b"iloc"
                | b"ssix"
                | b"beam"
        ) {
            break;
        }
        let length = match be32(&header, 0) {
            0 => return Ok(Some(Verdict::partial(pos, r.limit(), kind))),
            1 if got < 16 => return Ok(Some(Verdict::partial(pos, pos, kind))),
            1 => u64::from_be_bytes(header[8..16].try_into().expect("8-byte box width")),
            amount => u64::from(amount),
        };
        if length < 8 {
            break;
        }
        has_metadata |= tag == expected;
        pos = pos.saturating_add(length);
    }
    Ok(Some(if !has_metadata {
        Verdict::partial(0, pos, kind)
    } else if pos > r.limit() {
        Verdict::partial(0, r.limit(), kind)
    } else {
        Verdict::structure(pos, kind)
    }))
}

fn variable_size(bytes: &[u8]) -> Option<(u64, usize, bool)> {
    let first = *bytes.first()?;
    if first == 0 {
        return None;
    }
    let count = first.leading_zeros() as usize + 1;
    let data = bytes.get(1..count)?;
    let initial = u64::from(first) & ((1 << (8 - count)) - 1);
    let value = data
        .iter()
        .fold(initial, |number, &byte| (number << 8) | u64::from(byte));
    Some((value, count, value == (1 << (7 * count)) - 1))
}

pub(super) fn ebml(r: &mut impl Reader) -> io::Result<Option<Verdict>> {
    let h = r.bytes(0, 64)?;
    let Some(rest) = h.strip_prefix(b"\x1a\x45\xdf\xa3") else {
        return Ok(None);
    };
    let Some((length, count, _)) = variable_size(rest).filter(|&(length, _, _)| length <= 4096)
    else {
        return Ok(None);
    };
    let header_end = 4 + count + length as usize;
    let head = r.bytes(0, header_end + 16)?;
    let kind = if head[..header_end.min(head.len())]
        .windows(4)
        .any(|window| window == b"webm")
    {
        "webm"
    } else {
        "mkv"
    };
    let Some(rest) = head
        .get(header_end..)
        .and_then(|tail| tail.strip_prefix(b"\x18\x53\x80\x67"))
    else {
        return Ok(Some(Verdict::partial(
            header_end as u64,
            header_end as u64,
            kind,
        )));
    };
    let Some((length, count, unknown)) = variable_size(rest) else {
        return Ok(Some(Verdict::partial(
            header_end as u64,
            header_end as u64,
            kind,
        )));
    };
    let end = (header_end + 4 + count) as u64 + length;
    Ok(Some(if unknown || end > r.limit() {
        Verdict::partial(header_end as u64, r.limit(), kind)
    } else {
        Verdict::structure(end, kind)
    }))
}

const ID3V1: u64 = 128; // 'TAG', title 30, artist 30, album 30, year 4, comment 30, genre 1

/// The fields of an ID3v1 tag: text padded with NUL or spaces, so no control characters; a year
/// of digits, spaces or NULs. ID3v1.1 keeps a track number in the last byte of the comment when
/// the byte before it is NUL.
fn id3v1(tag: &[u8]) -> bool {
    tag.len() >= ID3V1 as usize
        && tag.starts_with(b"TAG")
        && tag[93..97]
            .iter()
            .all(|&byte| matches!(byte, 0 | b' ' | b'0'..=b'9'))
        && tag[3..93]
            .iter()
            .chain(&tag[97..126])
            .chain(&tag[126..if tag[125] != 0 { 127 } else { 126 }])
            .all(|&byte| byte == 0 || byte >= 32)
}

/// Offset of a whole ID3v1 tag that starts inside `[from + 4, to)`, the body of the frame at
/// `from`.
fn id3v1_cut(r: &mut impl Reader, from: u64, to: u64) -> io::Result<Option<u64>> {
    let span = (to - from) as usize;
    let data = r.bytes(from, span + ID3V1 as usize)?;
    Ok((4..span.min(data.len().saturating_sub(ID3V1 as usize - 1)))
        .find(|&i| id3v1(&data[i..i + ID3V1 as usize]))
        .map(|i| from + i as u64))
}

pub(super) fn mp3(r: &mut impl Reader) -> io::Result<Option<Verdict>> {
    use crate::recovered::length::media::mpeg_frame;
    let h = r.bytes(0, 10)?;
    let mut metadata = Vec::new();
    let mut p = 0;
    let id3 = h.starts_with(b"ID3");
    if id3 {
        if h.len() != 10 || h[6..].iter().any(|byte| byte & 0x80 != 0) {
            return Ok(None);
        }
        let length = h[6..]
            .iter()
            .fold(0u64, |count, &digit| (count << 7) | u64::from(digit));
        p = 10 + length + if h[5] & 0x10 != 0 { 10 } else { 0 };
        let tag = r.bytes(10, length.min(4096) as usize)?;
        if let Some(i) = tag
            .windows(4)
            .position(|name| name == b"TIT2")
            .filter(|&i| i + 11 < tag.len())
        {
            let length = be32(&tag, i + 4) as usize;
            let end = (i + 10).saturating_add(length).min(tag.len());
            let data = tag.get(i + 11..end).unwrap_or_default();
            let title: String = data
                .iter()
                .copied()
                .filter(|&byte| byte != 0)
                .take(200)
                .map(char::from)
                .collect();
            metadata.push(("title", title.into()));
        }
    } else if h.first_chunk::<4>().copied().and_then(mpeg_frame).is_none() {
        return Ok(None);
    }
    let mut frames = 0;
    let mut last = p;
    let mut prefix = [0; 4];
    while p < r.limit() {
        if r.read(p, &mut prefix)? < 4 {
            break;
        }
        let Some(length) = mpeg_frame(prefix).filter(|length| *length >= 21) else {
            break;
        };
        last = p;
        p += length;
        frames += 1;
    }
    // An ID3v1 tag is the last 128 bytes of a file: one inside the span of the last frame means
    // the audio was cut inside that frame and the tag ends the file.
    if frames >= 8 && (p > r.limit() || r.bytes(p, 3)? != b"TAG") {
        if let Some(tag) = id3v1_cut(r, last, p.min(r.limit()))? {
            return Ok(Some(Verdict::structure(tag + ID3V1, "mp3").meta(metadata)));
        }
    }
    let verdict = if frames < 8 {
        if !id3 {
            return Ok(None);
        }
        Verdict::partial(p, p, "mp3")
    } else if p > r.limit() {
        Verdict::partial(last, r.limit(), "mp3")
    } else {
        if r.bytes(p, 3)? == b"TAG" {
            // An incomplete ID3v1 footer cannot be copied as complete evidence.
            if r.limit() - p < 128 {
                return Ok(Some(Verdict::partial(p, r.limit(), "mp3").meta(metadata)));
            }
            p += 128;
        }
        Verdict::structure(p, "mp3")
    };
    Ok(Some(verdict.meta(metadata)))
}

pub(super) fn flac(r: &mut impl Reader) -> io::Result<Option<Verdict>> {
    use crate::recovered::length::media::{crc16, flac_header};
    use std::sync::LazyLock;
    static TITLE: LazyLock<regex::bytes::Regex> = LazyLock::new(|| {
        regex::bytes::Regex::new(r"(?i-u)TITLE=([^\x00-\x1f]{1,200})")
            .expect("title regular expression")
    });
    if r.bytes(0, 4)? != b"fLaC" {
        return Ok(None);
    }
    let mut start = 4;
    let mut last = false;
    let mut title = None;
    for _ in 0..1024 {
        let header = r.bytes(start, 4)?;
        if header.len() != 4 {
            return Ok(Some(Verdict::partial(start, start, "flac")));
        }
        let length = u32::from_be_bytes([0, header[1], header[2], header[3]]) as usize;
        if header[0] & 0x7f == 4 && length < 65536 {
            let comment = r.bytes(start + 4, length)?;
            if let Some(found) = TITLE.captures(&comment) {
                title = Some(String::from_utf8_lossy(&found[1]).into_owned());
            }
        }
        start += 4 + length as u64;
        if header[0] & 0x80 != 0 {
            last = true;
            break;
        }
    }
    if !last {
        return Ok(None);
    }
    let metadata: Vec<_> = title
        .into_iter()
        .map(|title| ("title", title.into()))
        .collect();
    let info = r.bytes(8, 34)?;
    let mut cap = 256 << 20;
    if info.len() == 34 {
        let minimum = u64::from(super::be16(&info, 0));
        let packed = u64::from_be_bytes(info[10..18].try_into().expect("eight byte sample info"));
        let channels = ((packed >> 41) & 7) + 1;
        let bits = ((packed >> 36) & 31) + 1;
        let samples = packed & ((1 << 36) - 1);
        if minimum != 0 && samples != 0 {
            cap = cap.min(
                samples * channels * (bits + 7) / 8
                    + (samples / minimum + 2) * (32 + channels * 4)
                    + 4096,
            );
        }
    }
    let bytes = r.bytes(start, cap as usize)?;
    if !flac_header(&bytes[..bytes.len().min(16)]) {
        return Ok(Some(Verdict::partial(start, start, "flac").meta(metadata)));
    }
    let mut frame = 0;
    let mut shortest = None::<usize>;
    let mut longest = None::<usize>;
    loop {
        let mut cursor = frame + 2;
        let mut last_crc = frame;
        let mut crc = 0;
        let mut next = None;
        while let Some(tail) = bytes.get(cursor..) {
            let Some(offset) = tail
                .iter()
                .position(|&byte| byte == 0xff)
                .map(|i| i + cursor)
            else {
                break;
            };
            if offset + 1 >= bytes.len() {
                break;
            }
            if bytes[offset + 1] & 0xfe == 0xf8
                && offset - 2 >= last_crc
                && flac_header(&bytes[offset..(offset + 16).min(bytes.len())])
            {
                crc = crc16(&bytes[last_crc..offset - 2], crc);
                last_crc = offset - 2;
                if crc == super::be16(&bytes, last_crc) {
                    next = Some(offset);
                    break;
                }
            }
            cursor = offset + 1;
        }
        if let Some(next) = next {
            let length = next - frame;
            shortest = Some(shortest.map_or(length, |current| current.min(length)));
            longest = Some(longest.map_or(length, |current| current.max(length)));
            frame = next;
            continue;
        }
        let low = frame + shortest.map_or(8, |n| (n / 2).max(8));
        let end = bytes.len().min(frame + longest.map_or(1 << 16, |n| 2 * n));
        if low < end {
            let mut crc = crc16(&bytes[frame..low], 0);
            for (i, byte) in bytes[low..end].iter().enumerate() {
                crc = crc16(std::slice::from_ref(byte), crc);
                if crc == 0 {
                    return Ok(Some(
                        Verdict::structure(start + (low + i + 1) as u64, "flac").meta(metadata),
                    ));
                }
            }
        }
        return Ok(Some(
            Verdict::partial(start + frame as u64, start + bytes.len() as u64, "flac")
                .meta(metadata),
        ));
    }
}

/// QuickTime File Format Specification, "Movie atoms": the children of `moov` fill it exactly,
/// and one of them is the movie header `mvhd` (108 bytes; 120 in version 1 of ISO/IEC 14496-12
/// 8.2.2), a compressed movie `cmov` or a reference movie `rmra`.
fn qt_movie(r: &mut impl Reader, mut pos: u64, end: u64) -> io::Result<bool> {
    const MAX_CHILDREN: usize = 1024;
    let mut head = false;
    let mut children = 0;
    while pos < end {
        if children >= MAX_CHILDREN {
            return Ok(false);
        }
        let h = r.bytes(pos, 8)?;
        if h.len() < 8 {
            return Ok(false);
        }
        let size = u64::from(be32(&h, 0));
        if size < 8 || size > end - pos {
            return Ok(false);
        }
        match &h[4..8] {
            b"mvhd" if !matches!(size, 108 | 120) => return Ok(false),
            b"mvhd" | b"cmov" | b"rmra" => head = true,
            _ => {}
        }
        pos += size;
        children += 1;
    }
    Ok(head)
}

/// A QuickTime movie file without `ftyp` (QuickTime File Format Specification, "Atoms"; the
/// header is that of ISO/IEC 14496-12 4.2).
///
/// An atom has a 32-bit size and a four-character type; size 1 means a 64-bit size follows the
/// type and size 0 means the atom runs to the end of the file. A size smaller than its header is
/// not an atom. `wide` is the 8-byte placeholder for a 64-bit size and `pnot` is 20 bytes. A file
/// holds one `moov`; its children are walked. `PICT` is the preview data a `pnot` atom names.
///
/// The walk stops at the first thing that is not such an atom. That offset is the end of the
/// file when both `moov` and `mdat` were seen. Otherwise the verdict is partial: `fail` is where
/// the walk stopped and `good` the end of the last whole atom once a `moov` has been walked, 0
/// before that.
pub(super) fn qt(r: &mut impl Reader) -> io::Result<Option<Verdict>> {
    const KIND: &str = "mov";
    const MAX_ATOMS: usize = 1024;
    let limit = r.limit();
    let (mut pos, mut good, mut atoms) = (0u64, 0u64, 0);
    let (mut moov, mut mdat) = (false, false);
    while atoms < MAX_ATOMS {
        let h = r.bytes(pos, 16)?;
        if h.len() < 8 {
            break;
        }
        let tag = &h[4..8];
        let top = matches!(
            tag,
            b"mdat" | b"moov" | b"wide" | b"pnot" | b"free" | b"skip"
        ) || (pos != 0 && tag == b"PICT");
        if !top || (tag == b"moov" && moov) {
            break;
        }
        let (size, header) = match be32(&h, 0) {
            0 => return Ok(Some(Verdict::partial(good, limit, KIND))),
            1 if h.len() < 16 => break,
            1 => (
                u64::from_be_bytes(h[8..16].try_into().expect("8-byte atom size")),
                16,
            ),
            amount => (u64::from(amount), 8),
        };
        if size < header || (tag == b"wide" && size != 8) || (tag == b"pnot" && size != 20) {
            break;
        }
        let Some(end) = pos.checked_add(size).filter(|&end| end <= limit) else {
            return Ok(Some(Verdict::partial(good, limit, KIND)));
        };
        if tag == b"moov" {
            if !qt_movie(r, pos + header, end)? {
                break;
            }
            moov = true;
        } else if tag == b"mdat" {
            mdat = true;
        }
        pos = end;
        atoms += 1;
        if moov {
            good = pos;
        }
    }
    Ok(if atoms == 0 {
        None
    } else if moov && mdat {
        Some(Verdict::structure(pos, KIND))
    } else {
        Some(Verdict::partial(good, pos, KIND))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::carve::Level;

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

    fn atom(tag: &[u8; 4], body: &[u8]) -> Vec<u8> {
        let mut out = (8 + body.len() as u32).to_be_bytes().to_vec();
        out.extend(tag);
        out.extend(body);
        out
    }

    fn walk(data: &[u8]) -> Option<(Level, u64, u64, u64)> {
        qt(&mut Bytes(data))
            .unwrap()
            .map(|v| (v.level, v.length, v.good, v.fail))
    }

    #[test]
    fn qt_cases() {
        let moov = atom(
            b"moov",
            &[atom(b"mvhd", &[0; 100]), atom(b"trak", &[7; 40])].concat(),
        );
        let mdat = atom(b"mdat", &[0x55; 300]);
        assert_eq!((moov.len(), mdat.len()), (164, 308));
        // media data first, then the movie atom; unrelated bytes after it
        let late = [mdat.clone(), moov.clone()].concat();
        assert_eq!(walk(&late), Some((Level::Structure, 472, 0, 0)));
        let followed = [late.clone(), b"\xffjunk".repeat(50)].concat();
        assert_eq!(walk(&followed), Some((Level::Structure, 472, 0, 0)));
        // movie atom first, with 'wide', a preview and free space
        let early = [
            atom(b"pnot", &[0; 12]),
            atom(b"PICT", &[1; 9]),
            moov.clone(),
            atom(b"free", &[0; 4]),
            atom(b"wide", &[]),
            mdat.clone(),
        ]
        .concat();
        assert_eq!(early.len(), 529);
        assert_eq!(walk(&early), Some((Level::Structure, 529, 0, 0)));
        // truncated: inside 'mdat' after 'moov', inside 'moov' after 'mdat', inside a lone 'mdat'
        assert_eq!(walk(&early[..400]), Some((Level::Partial, 0, 221, 400)));
        assert_eq!(walk(&late[..400]), Some((Level::Partial, 0, 0, 400)));
        assert_eq!(walk(&mdat[..200]), Some((Level::Partial, 0, 0, 200)));
        // one of the two required atoms is missing
        let alone = [mdat.clone(), vec![0xee; 64]].concat();
        assert_eq!(walk(&alone), Some((Level::Partial, 0, 0, 308)));
        let bare = [moov.clone(), vec![0xee; 64]].concat();
        assert_eq!(walk(&bare), Some((Level::Partial, 0, 164, 164)));
        // a second 'moov' belongs to another file
        let twice = [late.clone(), moov.clone()].concat();
        assert_eq!(walk(&twice), Some((Level::Structure, 472, 0, 0)));
        // 64-bit sizes: one that fits, one that does not, one smaller than its header
        let mut wide = b"\0\0\0\x01mdat".to_vec();
        wide.extend(40u64.to_be_bytes());
        wide.extend([9; 24]);
        wide.extend(&moov);
        assert_eq!(walk(&wide), Some((Level::Structure, 204, 0, 0)));
        wide[8..16].copy_from_slice(&u64::MAX.to_be_bytes());
        assert_eq!(walk(&wide), Some((Level::Partial, 0, 0, 204)));
        wide[8..16].copy_from_slice(&15u64.to_be_bytes());
        assert_eq!(walk(&wide), None);
        // size 0 runs to an end the walk cannot know
        let open = [moov.clone(), b"\0\0\0\0mdat".to_vec(), vec![3; 50]].concat();
        assert_eq!(walk(&open), Some((Level::Partial, 0, 164, 222)));
        // not a movie: sizes below the header, a 'wide' or 'pnot' of another size, a 'moov'
        // whose children do not fill it or lack a movie header, other first types, short input
        for data in [
            b"\0\0\0\x07free\0\0\0\0".to_vec(),
            atom(b"wide", &[0; 4]),
            atom(b"pnot", &[0; 11]),
            atom(b"moov", &[0; 100]),
            atom(b"moov", &atom(b"trak", &[0; 40])),
            atom(
                b"moov",
                &[atom(b"mvhd", &[0; 100]), vec![0, 0, 0, 9, 1, 2, 3, 4, 5, 6]].concat(),
            ),
            atom(b"moov", &atom(b"mvhd", &[0; 60])),
            atom(b"PICT", &[0; 20]),
            atom(b"ftyp", &[0; 20]),
            b"\0\0\0\x08mda".to_vec(),
        ] {
            assert_eq!(walk(&data), None, "{data:?}");
        }
    }
}
