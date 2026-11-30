// SPDX-License-Identifier: GPL-3.0-or-later
use super::{deflate, fraction};
use amanecer_native::kernels::find_all;
use std::io;

const SIG: &[u8; 8] = b"\x89PNG\r\n\x1a\n";

struct Chunk<'a> {
    start: usize,
    name: &'a [u8; 4],
    body: &'a [u8],
    valid: bool,
}

impl Chunk<'_> {
    fn end(&self) -> usize {
        self.start + 12 + self.body.len()
    }
}

#[derive(Default)]
pub struct PngReport {
    pub parsed: bool,
    pub chunks: usize,
    pub chunks_crc_ok: usize,
    pub chunks_bad: Vec<String>,
    pub verified_fraction: f64,
    pub logical_end: Option<usize>,
    pub rows_kept: Option<u32>,
    pub rows_total: Option<u32>,
    pub survived_fraction: Option<f64>,
    pub reason: Option<&'static str>,
    pub note: Option<&'static str>,
}

pub type PngSalvage = (Option<Vec<u8>>, PngReport);

fn chunk_at(data: &[u8], start: usize) -> Option<Chunk<'_>> {
    let (header, rest) = data.get(start..)?.split_first_chunk::<8>()?;
    let size = u32::from_be_bytes(header[..4].try_into().ok()?) as usize;
    let name: &[u8; 4] = header[4..].try_into().ok()?;
    if !name.iter().all(u8::is_ascii_alphabetic) {
        return None;
    }
    let (body, trailer) = rest.split_at_checked(size)?;
    let checksum = u32::from_be_bytes(*trailer.first_chunk()?);
    let valid = checksum == crc32fast::hash(&data[start + 4..start + 8 + size]);
    Some(Chunk {
        start,
        name,
        body,
        valid,
    })
}

fn chunks(data: &[u8]) -> Vec<Chunk<'_>> {
    let mut pos = SIG.len();
    let mut output = Vec::new();
    while let Some(chunk) = chunk_at(data, pos) {
        pos = chunk.end();
        let end = chunk.name == b"IEND";
        output.push(chunk);
        if end {
            return output;
        }
    }
    let base = output.len();
    for name in [b"IDAT", b"IEND", b"tEXt", b"iTXt", b"zTXt"] {
        for candidate in find_all(data, name, 1, pos, data.len()) {
            let offset = candidate as usize;
            if offset >= pos + 4 {
                if let Some(chunk) = chunk_at(data, offset - 4).filter(|c| c.valid) {
                    output.push(chunk);
                }
            }
        }
    }
    output[base..].sort_unstable_by_key(|c| c.start);
    output
}

fn emit(output: &mut Vec<u8>, name: &[u8; 4], body: &[u8]) {
    output.extend((body.len() as u32).to_be_bytes());
    let checksum_start = output.len();
    output.extend(name);
    output.extend(body);
    output.extend(crc32fast::hash(&output[checksum_start..]).to_be_bytes());
}

/// The caller supplies the zlib backend for byte-identical IDAT repair.
/// An invalid IHDR length or an oversized repaired IDAT returns an outer `None`.
pub fn png<E, B: AsRef<[u8]>>(
    data: &[u8],
    inflate: impl FnOnce(&[u8], usize) -> Result<(B, bool), E>,
    deflate: impl FnOnce(&[u8]) -> Result<B, E>,
) -> Result<Option<PngSalvage>, E> {
    let mut report = PngReport::default();
    if !data.starts_with(SIG) {
        report.reason = Some("PNG signature unreadable");
        return Ok(Some((None, report)));
    }
    let chunks = chunks(data);
    let ok_bytes: usize = chunks
        .iter()
        .filter(|c| c.valid)
        .map(|c| 12 + c.body.len())
        .sum();
    report.parsed = true;
    report.chunks = chunks.len();
    report.chunks_bad = chunks
        .iter()
        .filter(|c| !c.valid)
        .map(|c| {
            format!(
                "{}@{}",
                str::from_utf8(c.name).expect("ASCII chunk type"),
                c.start
            )
        })
        .collect();
    report.chunks_crc_ok = chunks.len() - report.chunks_bad.len();
    report.verified_fraction = fraction(
        ok_bytes.saturating_add(SIG.len()).min(data.len()),
        data.len(),
    );
    report.logical_end = chunks.last().filter(|c| c.name == b"IEND").map(Chunk::end);
    let Some(ihdr) = chunks.iter().find(|c| c.valid && c.name == b"IHDR") else {
        report.reason = Some("IHDR lost: image dimensions unknown");
        return Ok(Some((None, report)));
    };
    let Ok(header) = <&[u8; 13]>::try_from(ihdr.body) else {
        return Ok(None);
    };
    let width = u32::from_be_bytes(header[..4].try_into().expect("IHDR width"));
    let height = u32::from_be_bytes(header[4..8].try_into().expect("IHDR height"));
    let channels = match header[9] {
        2 => 3,
        4 => 2,
        6 => 4,
        _ => 1,
    };
    let Some(first) = chunks.iter().position(|c| c.name == b"IDAT") else {
        report.reason = Some("no image data chunk survived");
        return Ok(Some((None, report)));
    };
    let run_end = first
        + chunks[first..]
            .iter()
            .take_while(|c| c.valid && c.name == b"IDAT")
            .count();
    if run_end == first {
        report.reason = Some("the first image data chunk fails its CRC");
        return Ok(Some((None, report)));
    }

    let run = &chunks[first..run_end];
    let mut stream = Vec::with_capacity(run.iter().map(|c| c.body.len()).sum());
    for c in run {
        stream.extend_from_slice(c.body);
    }
    let row_length = 1 + (u64::from(width) * channels * u64::from(header[8])).div_ceil(8);
    let image_length =
        usize::try_from(row_length.saturating_mul(u64::from(height))).unwrap_or(usize::MAX);
    let (raw, ended) = inflate(&stream, image_length)?;
    let raw = raw.as_ref();
    let rows = (raw.len() as u64 / row_length).min(u64::from(height)) as u32;
    let continuous = chunks[run_end..].iter().all(|c| c.name != b"IDAT");
    let complete = continuous && ended && rows == height;
    if !complete {
        report.reason = if header[12] != 0 {
            Some("interlaced image with damaged data: rows cannot be cut")
        } else if rows == 0 {
            Some("no complete row decodes")
        } else {
            None
        };
        if report.reason.is_some() {
            return Ok(Some((None, report)));
        }
    }

    let mut output = SIG.to_vec();
    if complete {
        emit(&mut output, b"IHDR", header);
    } else {
        let mut repaired = *header;
        repaired[4..8].copy_from_slice(&rows.to_be_bytes());
        repaired[10..].fill(0);
        emit(&mut output, b"IHDR", &repaired);
    }
    for c in chunks[..first]
        .iter()
        .filter(|c| c.valid && c.name != b"IHDR")
    {
        emit(&mut output, c.name, c.body);
    }
    if complete {
        for c in run {
            emit(&mut output, b"IDAT", c.body);
        }
    } else {
        let repaired = deflate(&raw[..(row_length * u64::from(rows)) as usize])?;
        if u32::try_from(repaired.as_ref().len()).is_err() {
            return Ok(None);
        }
        emit(&mut output, b"IDAT", repaired.as_ref());
        report.note = Some("image cut to the rows decoded from CRC-valid data");
    }
    emit(&mut output, b"IEND", b"");
    report.rows_kept = Some(rows);
    report.rows_total = Some(height);
    report.survived_fraction = Some(if complete {
        1.0
    } else {
        fraction(rows as usize, height as usize)
    });
    Ok(Some((Some(output), report)))
}

/// Inflate complete rows even when the CRC-valid IDAT run ends inside the stream.
fn inflate_prefix(stream: &[u8], limit: usize) -> io::Result<(Vec<u8>, bool)> {
    Ok(deflate::prefix(stream, true, limit, false)?.map_or_else(
        || (Vec::new(), false),
        |decoded| (decoded.bytes, decoded.ended),
    ))
}

pub fn native_png(data: &[u8]) -> io::Result<Option<PngSalvage>> {
    png(
        data,
        inflate_prefix,
        amanecer_native::salvage_zlib::compress,
    )
}
