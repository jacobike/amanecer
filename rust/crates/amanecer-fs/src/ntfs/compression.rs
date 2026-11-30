// SPDX-License-Identifier: GPL-3.0-or-later
//! LZNT1 compression units of ordinary NTFS compressed files.

use crate::recovered::{ordered, unsupported, Extent, Reader};
use std::io;

/// Content of a compressed file from its extents. `unit` is the compression unit in bytes;
/// `u64::MAX` stands for a unit past 64 bits, which a damaged record can ask for.
pub fn decode(
    read: &mut Reader<'_>,
    extents: &[Extent],
    size: u64,
    unit: u64,
) -> io::Result<Vec<u8>> {
    if unit == 0 || size > 256 << 20 {
        return Err(unsupported("NTFS file exceeds native decompression bounds"));
    }
    // The final compression unit may contain allocation past the logical EOF.
    // A fully allocated unit is stored raw, including when only its prefix is part of the file.
    let extent_limit = size.div_ceil(unit).saturating_mul(unit);
    let extents = ordered(extents, extent_limit)?;
    if extents
        .windows(2)
        .any(|pair| pair[0].0 + pair[0].1 > pair[1].0)
    {
        return Err(unsupported(
            "overlapping NTFS runs need the reference decoder",
        ));
    }
    let mut result = Vec::with_capacity(size as usize);
    let mut from = 0;
    while from < size {
        let end = from.saturating_add(unit);
        let count = (end.min(size) - from) as usize;
        let first = extents.partition_point(|&(at, length, _)| at + length <= from);
        // Disk offset and length of each allocated piece of the unit.
        let held: Vec<_> = extents[first..]
            .iter()
            .take_while(|extent| extent.0 < end)
            .filter_map(|&(at, length, source)| {
                let a = at.max(from);
                Some((source? + (a - at), (at + length).min(end) - a))
            })
            .collect();
        let stored = held.iter().map(|&(_, length)| length).sum::<u64>();
        let start = result.len();
        let mut clusters = Stored {
            read: &mut *read,
            held: held.into_iter(),
            current: (0, 0),
            buffer: Vec::new(),
            at: 0,
        };
        if stored == unit && unit != u64::MAX {
            result.resize(start + count, 0);
            clusters.take(&mut result[start..])?;
        } else if stored != 0 {
            inflate(|out| clusters.take(out), count, &mut result)?;
        }
        result.resize(start + count, 0);
        from = end;
    }
    Ok(result)
}

/// The allocated clusters of one compression unit, read in order and only as far as asked.
struct Stored<'a, 'b> {
    read: &'a mut Reader<'b>,
    held: std::vec::IntoIter<(u64, u64)>,
    current: (u64, u64),
    buffer: Vec<u8>,
    at: usize,
}

impl Stored<'_, '_> {
    /// Fill `out` as far as the clusters go, and say how far that was.
    fn take(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let mut done = 0;
        while done < out.len() {
            if self.at == self.buffer.len() {
                while self.current.1 == 0 {
                    match self.held.next() {
                        Some(next) => self.current = next,
                        None => return Ok(done),
                    }
                }
                let (source, length) = self.current;
                let step = length.min(64 << 10);
                self.buffer.resize(step as usize, 0);
                (self.read)(source, &mut self.buffer)?;
                self.current = (source + step, length - step);
                self.at = 0;
            }
            let step = (out.len() - done).min(self.buffer.len() - self.at);
            out[done..done + step].copy_from_slice(&self.buffer[self.at..self.at + step]);
            self.at += step;
            done += step;
        }
        Ok(done)
    }
}

pub fn decompress(mut input: &[u8], limit: usize) -> io::Result<Vec<u8>> {
    let mut decoded = Vec::new();
    inflate(
        |out| {
            let step = out.len().min(input.len());
            out[..step].copy_from_slice(&input[..step]);
            input = &input[step..];
            Ok(step)
        },
        limit,
        &mut decoded,
    )?;
    Ok(decoded)
}

/// Append up to `limit` bytes decoded from the LZNT1 stream that `take` hands out.
fn inflate(
    mut take: impl FnMut(&mut [u8]) -> io::Result<usize>,
    limit: usize,
    decoded: &mut Vec<u8>,
) -> io::Result<()> {
    let base = decoded.len();
    let mut bytes = [0; 4096];
    while decoded.len() - base < limit {
        let mut header = [0; 2];
        if take(&mut header)? < 2 {
            break;
        }
        let header = u16::from_le_bytes(header);
        if header == 0 {
            break;
        }
        let length = take(&mut bytes[..usize::from(header & 0x0fff) + 1])?;
        let mut chunk = &bytes[..length];
        if header & 0x8000 == 0 {
            decoded.extend_from_slice(chunk);
            continue;
        }
        // A chunk of a damaged stream may decode to more than the 4096 bytes a sound one
        // holds. It is decoded as it stands, like any other.
        let start = decoded.len();
        while let Some((&flags, next)) = chunk.split_first() {
            chunk = next;
            for bit in 0..8 {
                if chunk.is_empty() {
                    break;
                }
                let produced = decoded.len() - start;
                if flags & (1 << bit) == 0 {
                    decoded.push(chunk[0]);
                    chunk = &chunk[1..];
                    continue;
                }
                if chunk.len() < 2 {
                    return Err(invalid("truncated LZNT1 token"));
                }
                let token = usize::from(u16::from_le_bytes([chunk[0], chunk[1]]));
                chunk = &chunk[2..];
                let mut offset = produced.saturating_sub(1);
                let mut shift = 12u32;
                while offset >= 0x10 {
                    // 4096 bytes of tokens cannot decode to the 64 KiB this takes.
                    shift = shift
                        .checked_sub(1)
                        .ok_or_else(|| invalid("negative shift count"))?;
                    offset >>= 1;
                }
                let count = (token & ((1 << shift) - 1)) + 3;
                let distance = (token >> shift) + 1;
                if distance > produced {
                    return Err(invalid("LZNT1 back reference before the chunk"));
                }
                if distance == 1 {
                    let byte = decoded[decoded.len() - 1];
                    decoded.resize(decoded.len() + count, byte);
                } else {
                    let copy_start = decoded.len() - distance;
                    for copied in 0..count {
                        decoded.push(decoded[copy_start + copied]);
                    }
                }
            }
        }
    }
    decoded.truncate(base + limit);
    Ok(())
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One compressed chunk: a literal, then one back reference as long as the format allows.
    const LONG: [u8; 6] = [0x03, 0xb0, 0x02, b'A', 0xff, 0x0f];

    #[test]
    fn a_chunk_longer_than_4096_bytes_is_decoded_as_it_stands() {
        assert_eq!(decompress(&LONG, 5000).unwrap(), vec![b'A'; 4099]);
        assert_eq!(decompress(&LONG, 100).unwrap(), vec![b'A'; 100]);
        // Past 4096 bytes a token keeps three bits of length: five more bytes, eight back.
        let mut stream = vec![0x05, 0xb0, 0x06, b'A', 0xff, 0x0f, 0x3a, 0x00];
        let mut expected = vec![b'A'; 4104];
        assert_eq!(decompress(&stream, 5000).unwrap(), expected);
        // An uncompressed chunk follows where the long one ended.
        stream.extend([0x01, 0x30, b'x', b'y']);
        expected.extend(b"xy");
        assert_eq!(decompress(&stream, 5000).unwrap(), expected);
    }

    #[test]
    fn malformed_tokens_are_refused() {
        let before = decompress(&[0x02, 0xb0, 0x01, 0x00, 0x00], 16).unwrap_err();
        assert_eq!(before.kind(), io::ErrorKind::InvalidData);
        let cut = decompress(&[0x02, 0xb0, 0x02, b'A', 0xff], 16).unwrap_err();
        assert_eq!(cut.kind(), io::ErrorKind::InvalidData);
    }

    fn disk() -> Vec<u8> {
        let mut disk = vec![0; 3 * 4096];
        disk[..LONG.len()].copy_from_slice(&LONG);
        disk[4096..8192].fill(b'r');
        disk[8192..].fill(b's');
        disk
    }

    fn read(disk: &[u8]) -> impl FnMut(u64, &mut [u8]) -> io::Result<()> + '_ {
        |offset, out| {
            out.copy_from_slice(&disk[offset as usize..offset as usize + out.len()]);
            Ok(())
        }
    }

    #[test]
    fn units_are_stored_compressed_or_absent() {
        let disk = disk();
        // Two clusters to a unit: one held of two is a stream, two of two are the bytes
        // themselves, none is zeros.
        let extents = [
            (0, 4096, Some(0)),
            (4096, 4096, None),
            (8192, 8192, Some(4096)),
            (16384, 8192, None),
        ];
        let decoded = decode(&mut read(&disk), &extents, 24000, 8192).unwrap();
        let mut expected = vec![b'A'; 4099];
        expected.resize(8192, 0);
        expected.extend([b'r'; 4096]);
        expected.extend([b's'; 4096]);
        expected.resize(24000, 0);
        assert_eq!(decoded, expected);
    }

    #[test]
    fn a_unit_larger_than_the_file_is_one_stream() {
        let disk = disk();
        let extents = [(0, 4096, Some(0)), (4096, 4096, None)];
        for unit in [1 << 40, u64::MAX] {
            let decoded = decode(&mut read(&disk), &extents, 5000, unit).unwrap();
            let mut expected = vec![b'A'; 4099];
            expected.resize(5000, 0);
            assert_eq!(decoded, expected);
        }
    }
}
