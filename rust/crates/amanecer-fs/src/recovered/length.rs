// SPDX-License-Identifier: GPL-3.0-or-later
//! Lengths proved by the structure of mapped file content.
use super::{in_order, le16, le32, png_end, Extent, ExtentFile, Reader};
use std::io::{self, BufReader, Cursor, Read, Seek, SeekFrom};

pub(crate) mod document;
mod executable;
mod image;
pub(crate) mod media;

type Length = io::Result<Option<u64>>;

pub(crate) fn exact(
    extension: &str,
    read: &mut Reader<'_>,
    extents: &[Extent],
    size: u64,
) -> io::Result<Option<u64>> {
    let extents = in_order(extents, size);
    if extents
        .windows(2)
        .any(|pair| pair[0].0 + pair[0].1 > pair[1].0)
    {
        return Ok(None);
    }
    let mut input = BufReader::new(ExtentFile {
        extents,
        read,
        size,
        pos: 0,
    });
    match extension {
        "png" if fetch::<8>(&mut input, 0, size)? == Some(*b"\x89PNG\r\n\x1a\n") => {
            png_end(input, size, true)
        }
        "gif" => gif(&mut input, size),
        "bmp" => bmp(&mut input, size),
        "sqlite" | "db" => sqlite(&mut input, size),
        "wav" | "avi" | "webp" => riff(&mut input, size),
        "jpg" | "jpeg" => image::jpeg(&mut input, size),
        "tif" | "tiff" | "cr2" | "nef" | "arw" | "dng" => image::tiff(&mut input, size),
        "mp4" | "mov" | "m4a" | "3gp" | "heic" | "avif" => media::bmff(&mut input, size),
        "mkv" | "webm" => media::ebml(&mut input, size),
        "mp3" => media::mp3(&mut input, size),
        "flac" => media::flac(&mut input, size),
        "exe" | "dll" => executable::pe(&mut input, size),
        "elf" | "so" => executable::elf(&mut input, size),
        "pdf" => document::pdf(&mut input, size),
        "doc" | "xls" | "ppt" | "msg" => document::ole(&mut input, size),
        "xz" => xz(&mut input, size),
        "7z" | "gz" | "tgz" | "tar" | "pst" | "ost" | "cer" | "der" | "html" | "htm" | "xml"
        | "json" | "rar" | "pem" | "crt" | "key" | "flv" | "bz2" | "zip" | "docx" | "xlsx"
        | "pptx" | "odt" | "ods" | "odp" | "jar" | "epub" | "apk" => {
            crate::carve::validated_length(extension, size, &mut |offset, buffer| {
                input.seek(SeekFrom::Start(offset))?;
                input.read_exact(buffer)
            })
        }
        _ => Ok(None),
    }
}

/// Validate one complete XZ stream and return its encoded byte length.
pub(crate) fn xz(mut file: impl Read, size: u64) -> io::Result<Option<u64>> {
    if size < 12 {
        return Ok(None);
    }
    let mut header = [0; 12];
    file.read_exact(&mut header)?;
    if &header[..6] != b"\xfd7zXZ\0" || crc32fast::hash(&header[6..8]) != le32(&header, 8) {
        return Ok(None);
    }
    // Match the reference's single-stream decoder, which stops at the footer.
    let options = xz_native::DecoderOptions::new()
        .memlimit(256 << 20)
        .concatenated(false);
    let input = BufReader::new(Cursor::new(header).chain(file).take(size.min(1 << 31)));
    let mut decoder = xz_native::XzReader::with_options(input, options);
    if io::copy(&mut decoder, &mut io::sink()).is_err() {
        return Ok(None);
    }
    Ok(Some(decoder.progress().0))
}

#[cfg(test)]
mod tests {
    use super::xz;

    #[test]
    fn xz_length_requires_a_valid_index_and_footer() {
        let stream = b"\xfd7zXZ\x00\x00\x01i\"\xde6\x00\x00\x00\x00\x1c\xdfD!\x90B\x99\r\x01\x00\x00\x00\x00\x01YZ";
        let mut padded = stream.to_vec();
        padded.extend_from_slice(b"trailing sector");
        assert_eq!(
            xz(padded.as_slice(), padded.len() as u64).unwrap(),
            Some(32)
        );

        let truncated = &stream[..31];
        assert_eq!(xz(truncated, truncated.len() as u64).unwrap(), None);

        let mut invalid = *stream;
        invalid[24] ^= 1;
        let crc = crc32fast::hash(&invalid[24..30]);
        invalid[20..24].copy_from_slice(&crc.to_le_bytes());
        assert_eq!(xz(invalid.as_slice(), 32).unwrap(), None);
    }
}

fn read_at(
    file: &mut (impl Read + Seek),
    offset: u64,
    size: u64,
    count: usize,
) -> io::Result<Vec<u8>> {
    let mut bytes =
        vec![0; count.min(size.saturating_sub(offset).try_into().unwrap_or(usize::MAX))];
    if !bytes.is_empty() {
        file.seek(SeekFrom::Start(offset))?;
        file.read_exact(&mut bytes)?;
    }
    Ok(bytes)
}

#[derive(Clone, Copy)]
enum Endian {
    Little,
    Big,
}

impl Endian {
    fn u16(self, data: &[u8], offset: usize) -> u16 {
        let value = data[offset..offset + 2].try_into().expect("bounded field");
        match self {
            Self::Little => u16::from_le_bytes(value),
            Self::Big => u16::from_be_bytes(value),
        }
    }

    fn u32(self, data: &[u8], offset: usize) -> u32 {
        let value = data[offset..offset + 4].try_into().expect("bounded field");
        match self {
            Self::Little => u32::from_le_bytes(value),
            Self::Big => u32::from_be_bytes(value),
        }
    }

    fn u64(self, data: &[u8], offset: usize) -> u64 {
        let value = data[offset..offset + 8].try_into().expect("bounded field");
        match self {
            Self::Little => u64::from_le_bytes(value),
            Self::Big => u64::from_be_bytes(value),
        }
    }
}

fn fetch<const N: usize>(
    file: &mut (impl Read + Seek),
    offset: u64,
    size: u64,
) -> io::Result<Option<[u8; N]>> {
    if size.saturating_sub(offset) < N as u64 {
        return Ok(None);
    }
    let mut bytes = [0; N];
    file.seek(SeekFrom::Start(offset))?;
    file.read_exact(&mut bytes)?;
    Ok(Some(bytes))
}

fn bmp(file: &mut (impl Read + Seek), size: u64) -> io::Result<Option<u64>> {
    let Some(h) = fetch::<30>(file, 0, size)? else {
        return Ok(None);
    };
    let total = le32(&h, 2) as u64;
    let offset = le32(&h, 10) as u64;
    let dib = le32(&h, 14);
    if &h[..2] != b"BM"
        || !(30..=size).contains(&total)
        || !(26..total).contains(&offset)
        || !matches!(dib, 12 | 40 | 52 | 56 | 64 | 108 | 124)
    {
        return Ok(None);
    }
    let (planes, bpp) = if dib == 12 {
        (le16(&h, 22), le16(&h, 24))
    } else {
        let width = le32(&h, 18) as i32;
        let height = le32(&h, 22) as i32;
        let bpp = le16(&h, 28);
        if width <= 0
            || height == 0
            || width as u128 * height.unsigned_abs() as u128 * bpp as u128 / 8
                > total as u128 * 64 + 1024
        {
            return Ok(None);
        }
        (le16(&h, 26), bpp)
    };
    Ok((planes == 1 && matches!(bpp, 1 | 4 | 8 | 16 | 24 | 32)).then_some(total))
}

fn sqlite(file: &mut (impl Read + Seek), size: u64) -> io::Result<Option<u64>> {
    let Some(h) = fetch::<108>(file, 0, size)? else {
        return Ok(None);
    };
    let u32_at = |i| u32::from_be_bytes(h[i..i + 4].try_into().expect("bounded field"));
    let page = u16::from_be_bytes([h[16], h[17]]) as u64;
    let page = if page == 1 { 65536 } else { page };
    let count = u32_at(28) as u64;
    let end = page * count;
    Ok((&h[..16] == b"SQLite format 3\0"
        && page >= 512
        && page.is_power_of_two()
        && h[21..24] == [64, 32, 32]
        && matches!(h[100], 5 | 13)
        && count != 0
        && u32_at(24) == u32_at(92)
        && end <= size)
        .then_some(end))
}

fn gif(file: &mut (impl Read + Seek), size: u64) -> io::Result<Option<u64>> {
    let Some(head) = fetch::<13>(file, 0, size)? else {
        return Ok(None);
    };
    if !matches!(&head[..6], b"GIF87a" | b"GIF89a") {
        return Ok(None);
    }
    let table = |byte: u8| {
        if byte & 128 != 0 {
            3u64 << ((byte & 7) + 1)
        } else {
            0
        }
    };
    let mut pos = 13 + table(head[10]);
    let mut frame = false;
    while let Some([tag]) = fetch::<1>(file, pos, size)? {
        match tag {
            b';' => return Ok(frame.then_some(pos + 1)),
            b'!' => pos += 2,
            b',' => {
                let Some(desc) = fetch::<10>(file, pos, size)? else {
                    return Ok(None);
                };
                pos += 11 + table(desc[9]);
                frame = true;
            }
            _ => break,
        }
        loop {
            let Some([length]) = fetch::<1>(file, pos, size)? else {
                return Ok(None);
            };
            pos += 1 + length as u64;
            if length == 0 {
                break;
            }
        }
    }
    Ok(None)
}

fn riff(file: &mut (impl Read + Seek), size: u64) -> io::Result<Option<u64>> {
    let Some(head) = fetch::<12>(file, 0, size)? else {
        return Ok(None);
    };
    if &head[..4] != b"RIFF"
        || !matches!(
            &head[8..12],
            b"WAVE" | b"AVI " | b"WEBP" | b"RMID" | b"ACON" | b"CDXA"
        )
    {
        return Ok(None);
    }
    let total = 8 + le32(&head, 4) as u64;
    if total > size {
        return Ok(None);
    }
    let mut pos = 12;
    while pos + 8 <= total {
        let Some(chunk) = fetch::<8>(file, pos, size)? else {
            return Ok(None);
        };
        if !chunk[..4].iter().all(|byte| (32..127).contains(byte)) {
            return Ok(None);
        }
        let len = le32(&chunk, 4) as u64;
        pos += 8 + len + (len & 1);
    }
    Ok((pos == total || pos == total + 1).then_some(total))
}
