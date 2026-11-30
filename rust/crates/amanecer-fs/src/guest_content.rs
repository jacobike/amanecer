// SPDX-License-Identifier: GPL-3.0-or-later
//! Evidence from guest file signatures, text, end markers and internal structures.

use crate::recovered::{read_clipped, verdict, Extent, Reader};
use regex::bytes::Regex;
use std::{io, sync::OnceLock};

pub type Mapper<'a> = dyn FnMut(u64, u64) -> io::Result<bool> + 'a;

pub struct Anchor {
    pub offset: u64,
    pub length: u64,
    pub weight: f64,
    pub kind: String,
    pub search_prefix: Option<&'static [u8]>,
    pub check: Check,
}

pub enum Check {
    Magic(String),
    Text,
    Tail(&'static [u8]),
    ZipName(Vec<u8>),
    PdfStart,
    PdfObject(u64),
    PngChunk,
}

impl Check {
    pub fn matches(&self, data: &[u8]) -> Option<bool> {
        Some(match self {
            Self::Magic(extension) => {
                return verdict::check_head(
                    extension,
                    &data[..data.len().min(512)],
                    verdict::Kind::Guest,
                )
                .0
            }
            Self::Text => verdict::is_text(data),
            Self::Tail(marker) => {
                marker.is_empty() || data.windows(marker.len()).any(|window| window == *marker)
            }
            Self::ZipName(name) => {
                data.starts_with(b"PK\x03\x04")
                    && (name.is_empty()
                        || data.get(30..).is_some_and(|tail| tail.starts_with(name)))
            }
            Self::PdfStart => data.starts_with(b"xref"),
            Self::PdfObject(object) => pdf_object(data, *object),
            Self::PngChunk => png_check(data),
        })
    }
}

pub fn plan(
    name: &str,
    size: u64,
    extents: &[Extent],
    cluster: u64,
    read: &mut Reader<'_>,
    mapped: Option<&mut Mapper<'_>>,
) -> io::Result<Vec<Anchor>> {
    let Some(first) = extents
        .iter()
        .find_map(|&(file, _, disk)| (file == 0).then_some(disk).flatten())
    else {
        return Ok(Vec::new());
    };
    let extension = name
        .rsplit_once('.')
        .map_or_else(String::new, |(_, ext)| ext.to_lowercase());
    let mut out = Vec::new();
    if let Some(prefix) = verdict::magic(&extension).first() {
        let ole = matches!(extension.as_str(), "doc" | "xls" | "ppt" | "msg");
        out.push(Anchor {
            offset: first,
            length: if ole { size.clamp(16, 512) } else { 16 },
            weight: 1.5,
            kind: format!("magic:{extension}"),
            search_prefix: (prefix.len() >= 3).then_some(*prefix),
            check: Check::Magic(extension.clone()),
        });
    }
    if verdict::is_text_extension(&extension) {
        let step = if size <= 4 << 20 {
            cluster
        } else {
            cluster.saturating_mul(16)
        };
        let step = checked_step(step)?;
        for &(file, length, disk) in extents {
            if let Some(disk) = disk {
                for k in (0..length.min(size.saturating_sub(file))).step_by(step) {
                    // Past the end of the address space there is nothing to compare.
                    let Some(offset) = disk.checked_add(k) else {
                        break;
                    };
                    let length = 512.min(size - file - k);
                    if length >= 64 {
                        out.push(Anchor {
                            offset,
                            length,
                            weight: 0.5,
                            kind: "text".into(),
                            search_prefix: None,
                            check: Check::Text,
                        });
                    }
                }
            }
        }
    }
    if let (Some(mapped), Some(parser)) = (mapped, Format::from_extension(&extension)) {
        checked_step(cluster)?;
        let mut file = File {
            size,
            cluster,
            extents,
            read,
            mapped,
        };
        for (offset, length, check) in parser.anchors(&mut file)? {
            let Some(guest) = file.guest(offset) else {
                continue;
            };
            let Some(last) = offset.checked_add(length - 1) else {
                continue;
            };
            if (offset % cluster).saturating_add(length) <= cluster.saturating_mul(256)
                && guest
                    .checked_add(length - 1)
                    .is_some_and(|end| file.guest(last) == Some(end))
            {
                out.push(Anchor {
                    offset: guest,
                    length,
                    weight: 1.5,
                    kind: format!("format:{extension}"),
                    search_prefix: None,
                    check,
                });
            }
        }
    }
    if let Some((window, marker)) = verdict::tail(&extension).filter(|&(window, _)| size > window) {
        let end = size - window;
        for &(file, length, disk) in extents {
            if let Some(offset) = disk
                .filter(|_| file <= end && size <= file.saturating_add(length))
                .and_then(|disk| disk.checked_add(end - file))
            {
                out.push(Anchor {
                    offset,
                    length: window,
                    weight: 1.0,
                    kind: format!("tail:{extension}"),
                    search_prefix: None,
                    check: Check::Tail(marker),
                });
            }
        }
    }
    // A damaged record can place content at the very end of the address space. What does
    // not lie inside it whole cannot be compared with anything.
    out.retain(|anchor| anchor.offset.checked_add(anchor.length).is_some());
    Ok(out)
}

struct File<'a, 'read, 'map> {
    size: u64,
    cluster: u64,
    extents: &'a [Extent],
    read: &'a mut Reader<'read>,
    mapped: &'a mut Mapper<'map>,
}

impl File<'_, '_, '_> {
    fn guest(&self, offset: u64) -> Option<u64> {
        if offset >= self.size {
            return None;
        }
        self.extents.iter().find_map(|&(file, length, guest)| {
            let within = offset.checked_sub(file)?;
            guest.filter(|_| within < length)?.checked_add(within)
        })
    }

    fn mapped(&mut self, offset: u64, length: u64) -> io::Result<bool> {
        // A block at or past the end of the file has no place, so the walk ends there.
        let end = u128::from(offset) + u128::from(length);
        let mut block = u128::from(offset - offset % self.cluster);
        while block < end {
            let Some(guest) = u64::try_from(block).ok().and_then(|at| self.guest(at)) else {
                return Ok(false);
            };
            if !(self.mapped)(guest, 1)? {
                return Ok(false);
            }
            block += u128::from(self.cluster);
        }
        Ok(true)
    }

    /// Bytes of the file from `offset`; what has no place on the disk reads as zeros. Callers
    /// ask for bounded pieces.
    fn read(&mut self, offset: u64, length: usize) -> io::Result<Vec<u8>> {
        let mut bytes = vec![0; length];
        self.fill(offset, &mut bytes)?;
        Ok(bytes)
    }

    fn fill(&mut self, mut offset: u64, bytes: &mut [u8]) -> io::Result<()> {
        let mut cursor = 0;
        while cursor < bytes.len() {
            let Some(guest) = self.guest(offset) else {
                break;
            };
            let step =
                ((bytes.len() - cursor) as u64).min(self.cluster - offset % self.cluster) as usize;
            read_clipped(self.read, guest, &mut bytes[cursor..cursor + step])?;
            cursor += step;
            // A mapped offset lies below the file size, so the next one fits.
            offset += step as u64;
        }
        Ok(())
    }
}

enum Format {
    Zip,
    Pdf,
    Png,
}
type Inside = (u64, u64, Check);
/// The longest central directory entry: its fixed part and three fields of up to 65535 bytes.
const ZIP_ENTRY_SPAN: u64 = 46 + 3 * 65_535;

impl Format {
    fn from_extension(extension: &str) -> Option<Self> {
        Some(match extension {
            "zip" | "docx" | "xlsx" | "pptx" | "odt" | "ods" | "odp" | "jar" | "epub" | "apk" => {
                Self::Zip
            }
            "pdf" => Self::Pdf,
            "png" => Self::Png,
            _ => return None,
        })
    }

    fn anchors(self, file: &mut File<'_, '_, '_>) -> io::Result<Vec<Inside>> {
        match self {
            Self::Zip => zip(file),
            Self::Pdf => pdf(file),
            Self::Png => png(file),
        }
    }
}

fn zip(file: &mut File<'_, '_, '_>) -> io::Result<Vec<Inside>> {
    let tail_len = file.size.min(65_557);
    let tail_start = file.size - tail_len;
    if !file.mapped(tail_start, tail_len)? {
        return Ok(Vec::new());
    }
    let tail = file.read(tail_start, tail_len as usize)?;
    let Some(end) = tail.windows(4).rposition(|chunk| chunk == b"PK\x05\x06") else {
        return Ok(Vec::new());
    };
    let Some(end) = tail.get(end..end + 22) else {
        return Ok(Vec::new());
    };
    let length = u64::from(le32(end, 12));
    let start = u64::from(le32(end, 16));
    if start + length > file.size || !file.mapped(start, length)? {
        return Ok(Vec::new());
    }
    // The directory is read as far as its entries lead. An archive can state a length of
    // gigabytes for it; no more than the entries looked at is held.
    let mut directory = Vec::new();
    let mut held = 0u64; // directory offset of the first byte held
    let mut position = 0u64;
    let mut out = Vec::new();
    while out.len() < 2000 && position.saturating_add(46) <= length {
        if position - held >= 1 << 20 {
            directory.drain(..((position - held) as usize).min(directory.len()));
            held = position;
        }
        let wanted = (position.saturating_add(ZIP_ENTRY_SPAN).min(length) - held) as usize;
        if directory.len() < wanted {
            let have = directory.len();
            directory.resize(wanted, 0);
            file.fill(start + held + have as u64, &mut directory[have..])?;
        }
        let Some(entry) = directory
            .get((position - held) as usize..)
            .filter(|entry| entry.len() >= 46 && entry.starts_with(b"PK\x01\x02"))
        else {
            break;
        };
        let name = usize::from(le16(entry, 28));
        let extra = usize::from(le16(entry, 30));
        let comment = usize::from(le16(entry, 32));
        let local = u64::from(le32(entry, 42));
        let local_len = (30 + name) as u64;
        if local + local_len <= file.size && !file.mapped(local, local_len)? {
            out.push((
                local,
                local_len,
                Check::ZipName(entry[46..(46 + name).min(entry.len())].to_vec()),
            ));
        }
        position += (46 + name + extra + comment) as u64;
    }
    Ok(out)
}

fn pdf(file: &mut File<'_, '_, '_>) -> io::Result<Vec<Inside>> {
    static START: OnceLock<Regex> = OnceLock::new();
    static RECORD: OnceLock<Regex> = OnceLock::new();
    let tail_len = file.size.min(2048);
    let tail_start = file.size - tail_len;
    if !file.mapped(tail_start, tail_len)? {
        return Ok(Vec::new());
    }
    let start = START
        .get_or_init(|| Regex::new(r"(?-u:startxref\s+([0-9]+))").expect("fixed xref pattern"));
    let tail = file.read(tail_start, tail_len as usize)?;
    let Some(offset) = start
        .captures_iter(&tail)
        .last()
        .and_then(|field| decimal(&field[1]))
        .filter(|&offset| offset < file.size)
    else {
        return Ok(Vec::new());
    };
    if !file.mapped(offset, 4)? {
        return Ok(vec![(offset, 4, Check::PdfStart)]);
    }
    let table = file.read(offset, (file.size - offset).min(20 * 5_000 + 64) as usize)?;
    let record = RECORD.get_or_init(|| {
        Regex::new(r"(?-u:([0-9]{10}) ([0-9]{5}) ([nf]))").expect("fixed PDF record pattern")
    });
    let mut out = Vec::new();
    for (index, field) in record.captures_iter(&table).enumerate() {
        let offset = decimal(&field[1]).expect("matched ten decimal digits");
        if &field[3] == b"n" && offset > 0 && offset < file.size && !file.mapped(offset, 16)? {
            out.push((offset, 16, Check::PdfObject(index as u64)));
            if out.len() == 5_000 {
                break;
            }
        }
    }
    Ok(out)
}

fn pdf_object(data: &[u8], number: u64) -> bool {
    let space = |byte: &u8| matches!(byte, b'\t'..=b'\r' | b' ');
    let data = &data[data.iter().take_while(|byte| space(byte)).count()..];
    let number = number.to_string();
    let Some(rest) = data.strip_prefix(number.as_bytes()) else {
        return false;
    };
    let spaces = rest.iter().take_while(|byte| space(byte)).count();
    let digits = rest[spaces..]
        .iter()
        .take_while(|byte| byte.is_ascii_digit())
        .count();
    let tail = &rest[spaces + digits..];
    let end_spaces = tail.iter().take_while(|byte| space(byte)).count();
    spaces != 0 && digits != 0 && end_spaces != 0 && tail[end_spaces..].starts_with(b"obj")
}

fn png(file: &mut File<'_, '_, '_>) -> io::Result<Vec<Inside>> {
    if file.size < 33 || !file.mapped(0, 8)? || file.read(0, 8)? != b"\x89PNG\r\n\x1a\n" {
        return Ok(Vec::new());
    }
    let mut offset = 8;
    for _ in 0..100_000 {
        if file.size.saturating_sub(offset) < 12 {
            break;
        }
        if !file.mapped(offset, 8)? {
            return Ok(vec![(
                offset,
                (file.size - offset).min(1 << 20),
                Check::PngChunk,
            )]);
        }
        let bytes = file.read(offset, 8)?;
        let length = u64::from(be32(&bytes, 0));
        let kind = &bytes[4..8];
        if !png_kind(kind) || length > file.size || kind == b"IEND" {
            break;
        }
        // Past the end of the address space is past the end of the file.
        let Some(next) = offset.checked_add(12 + length) else {
            break;
        };
        offset = next;
    }
    Ok(Vec::new())
}

fn png_check(bytes: &[u8]) -> bool {
    if bytes.len() < 12 || !png_kind(&bytes[4..8]) {
        return false;
    }
    let length = u64::from(be32(bytes, 0));
    if 12 + length > bytes.len() as u64 {
        return true;
    }
    let end = 8 + length as usize;
    be32(bytes, end) == crc32fast::hash(&bytes[4..end])
}

fn png_kind(bytes: &[u8]) -> bool {
    matches!(
        bytes,
        b"IHDR"
            | b"PLTE"
            | b"IDAT"
            | b"IEND"
            | b"tEXt"
            | b"zTXt"
            | b"iTXt"
            | b"pHYs"
            | b"gAMA"
            | b"cHRM"
            | b"sRGB"
            | b"iCCP"
            | b"bKGD"
            | b"tIME"
            | b"sBIT"
            | b"hIST"
            | b"tRNS"
            | b"sPLT"
            | b"eXIf"
    )
}

fn decimal(bytes: &[u8]) -> Option<u64> {
    bytes.iter().try_fold(0u64, |value, &byte| {
        value.checked_mul(10)?.checked_add(u64::from(byte - b'0'))
    })
}

fn le16(bytes: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes(bytes[offset..offset + 2].try_into().expect("bounded field"))
}

fn le32(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(bytes[offset..offset + 4].try_into().expect("bounded field"))
}

fn be32(bytes: &[u8], offset: usize) -> u32 {
    u32::from_be_bytes(bytes[offset..offset + 4].try_into().expect("bounded field"))
}

fn checked_step(step: u64) -> io::Result<usize> {
    usize::try_from(step)
        .ok()
        .filter(|&step| step != 0)
        .ok_or_else(unsupported)
}

fn unsupported() -> io::Error {
    io::Error::new(io::ErrorKind::Unsupported, "invalid guest cluster size")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn zeros(_: u64, out: &mut [u8]) -> io::Result<()> {
        out.fill(0);
        Ok(())
    }

    fn kinds(anchors: &[Anchor]) -> Vec<(&str, u64, u64)> {
        anchors
            .iter()
            .map(|anchor| (anchor.kind.as_str(), anchor.offset, anchor.length))
            .collect()
    }

    #[test]
    fn text_at_the_end_of_the_address_space_keeps_the_anchors_that_have_a_place() {
        let start = u64::MAX - 4096;
        let extents = [(0, 3 * 4096, Some(start))];
        let anchors = plan("notes.txt", 3 * 4096, &extents, 4096, &mut zeros, None).unwrap();
        assert_eq!(kinds(&anchors), [("text", start, 512)]);
    }

    #[test]
    fn a_trailer_past_the_end_of_the_address_space_is_no_anchor() {
        let extents = [(0, 1000, Some(u64::MAX - 500))];
        let anchors = plan("paper.pdf", 1000, &extents, 4096, &mut zeros, None).unwrap();
        assert_eq!(kinds(&anchors), [("magic:pdf", u64::MAX - 500, 16)]);
    }

    #[test]
    fn an_archive_that_states_a_huge_directory_still_gives_its_other_anchors() {
        // The end record gives a central directory of 300 MiB that holds no entry.
        let size = 600u64 << 20;
        let mut end = [0u8; 22];
        end[..4].copy_from_slice(b"PK\x05\x06");
        end[12..16].copy_from_slice(&(300u32 << 20).to_le_bytes());
        end[16..20].copy_from_slice(&100u32.to_le_bytes());
        let mut read = |offset: u64, out: &mut [u8]| {
            out.fill(0);
            for (i, byte) in end.iter().enumerate() {
                if let Some(at) = (size - 22 + i as u64)
                    .checked_sub(offset)
                    .filter(|&at| at < out.len() as u64)
                {
                    out[at as usize] = *byte;
                }
            }
            Ok(())
        };
        let mut mapped = |_: u64, _: u64| Ok(true);
        let extents = [(0, size, Some(0))];
        let anchors = plan(
            "backup.zip",
            size,
            &extents,
            4096,
            &mut read,
            Some(&mut mapped),
        )
        .unwrap();
        assert_eq!(
            kinds(&anchors),
            [("magic:zip", 0, 16), ("tail:zip", size - 64, 64)]
        );
    }

    #[test]
    fn central_directory_entries_are_read_across_the_pieces_held() {
        // 40 entries with long names, 3 MiB in all; the local headers of the odd ones are
        // not placed yet and become anchors.
        let name = vec![b'n'; 60_000];
        let mut archive = vec![0u8; 4096];
        let directory = archive.len();
        for index in 0..40u32 {
            let mut entry = vec![0u8; 46];
            entry[..4].copy_from_slice(b"PK\x01\x02");
            entry[28..30].copy_from_slice(&(name.len() as u16).to_le_bytes());
            entry[30..32].copy_from_slice(&20_000u16.to_le_bytes());
            entry[42..46].copy_from_slice(&(index * 64).to_le_bytes());
            archive.extend_from_slice(&entry);
            archive.extend_from_slice(&name);
            archive.extend_from_slice(&[0; 20_000]);
        }
        let length = archive.len() - directory;
        let mut end = [0u8; 22];
        end[..4].copy_from_slice(b"PK\x05\x06");
        end[12..16].copy_from_slice(&(length as u32).to_le_bytes());
        end[16..20].copy_from_slice(&(directory as u32).to_le_bytes());
        archive.extend_from_slice(&end);
        let size = archive.len() as u64;
        let mut read = |offset: u64, out: &mut [u8]| {
            out.copy_from_slice(&archive[offset as usize..offset as usize + out.len()]);
            Ok(())
        };
        // Only the first cluster, which holds the local headers, has no place.
        let mut mapped = |offset: u64, _: u64| Ok(offset >= 4096);
        let extents = [(0, size, Some(0))];
        let anchors = plan(
            "backup.zip",
            size,
            &extents,
            4096,
            &mut read,
            Some(&mut mapped),
        )
        .unwrap();
        let inside = anchors
            .iter()
            .filter(|anchor| anchor.kind == "format:zip")
            .map(|anchor| (anchor.offset, anchor.length))
            .collect::<Vec<_>>();
        // Each local header lies in one extent and is shorter than 256 clusters.
        assert_eq!(inside.len(), 40);
        assert_eq!(inside[39], (39 * 64, 30 + 60_000));
    }
}
