// SPDX-License-Identifier: GPL-3.0-or-later
//! Read, verify and extract logical files from a list of disk extents.

pub(crate) mod length;
pub mod paths;
pub mod report;
#[cfg(test)]
pub(crate) mod sparse;
pub mod times;
pub mod verdict;
mod zipcheck;

use std::io::{self, Read, Seek, SeekFrom};

/// File offset, length, and optional offset on the disk. An absent offset is a hole.
pub type Extent = (u64, u64, Option<u64>);
pub struct GuestFile {
    pub path: String,
    pub size: u64,
    pub extents: Vec<Extent>,
    pub resident: Option<Vec<u8>>,
    pub codec: Option<(&'static str, u64)>,
}

pub type Reader<'a> = dyn FnMut(u64, &mut [u8]) -> io::Result<()> + 'a;
const IO_CHUNK: usize = 8 << 20;

#[derive(Clone, Copy)]
pub struct Allocation<'a> {
    pub origin: u64,
    pub unit: u64,
    pub bits: &'a [u8],
    pub units: u64,
}

impl Allocation<'_> {
    fn bytes_used(&self, start: u64, length: u64) -> io::Result<u64> {
        if self.unit == 0 {
            return Err(unsupported("invalid file allocation unit"));
        }
        // A stale record can name any range. The part outside the map is not marked in use.
        let end = u128::from(start) + u128::from(length);
        let available = self.units.min((self.bits.len() as u64).saturating_mul(8));
        let unit = u128::from(self.unit);
        let last_byte = u128::from(available) * unit;
        let origin = u128::from(self.origin);
        let from = u128::from(start).saturating_sub(origin).min(last_byte);
        let to = end.saturating_sub(origin).min(last_byte);
        if to <= from {
            return Ok(0);
        }
        // Both ends lie inside the map, so the unit numbers fit 64 bits. The byte count is at
        // most the length asked for.
        let first = (from / unit) as u64;
        let last = ((to - 1) / unit) as u64;
        let used = |cluster: u64| self.bits[(cluster / 8) as usize] & (1u8 << (cluster % 8)) != 0;
        if first == last {
            return Ok(if used(first) { (to - from) as u64 } else { 0 });
        }
        let start_bytes = if used(first) { unit - from % unit } else { 0 };
        let end_bytes = if used(last) { (to - 1) % unit + 1 } else { 0 };
        let interior = u128::from(popcount(self.bits, first + 1, last));
        Ok((start_bytes + end_bytes + interior * unit) as u64)
    }
}

fn popcount(bytes: &[u8], mut from: u64, to: u64) -> u64 {
    let mut count = 0;
    while from < to && !from.is_multiple_of(8) {
        count += u64::from((bytes[(from / 8) as usize] >> (from % 8)) & 1);
        from += 1;
    }
    if from == to {
        return count;
    }
    let whole = &bytes[(from / 8) as usize..(to / 8) as usize];
    let (chunks, remainder) = whole.as_chunks::<8>();
    count += chunks
        .iter()
        .map(|&bits| u64::from(u64::from_ne_bytes(bits).count_ones()))
        .sum::<u64>();
    count += remainder
        .iter()
        .map(|bits| u64::from(bits.count_ones()))
        .sum::<u64>();
    if !to.is_multiple_of(8) {
        let mask = (1u8 << (to % 8)) - 1;
        count += u64::from((bytes[(to / 8) as usize] & mask).count_ones());
    }
    count
}

pub fn deleted_coverage(
    extents: &[Extent],
    size: u64,
    allocation: Option<Allocation<'_>>,
) -> io::Result<(u64, u64)> {
    let (located, overwritten) = coverage(extents, size, allocation)?;
    match (u64::try_from(located), u64::try_from(overwritten)) {
        (Ok(located), Ok(overwritten)) => Ok((located, overwritten)),
        _ => Err(unsupported("file coverage overflows")),
    }
}

/// Located and overwritten bytes of a deleted file. Overlapping stale extents can add up to more
/// than any one size, so the sums are wide.
pub(crate) fn coverage(
    extents: &[Extent],
    size: u64,
    allocation: Option<Allocation<'_>>,
) -> io::Result<(u128, u128)> {
    let mut located = 0u128;
    let mut overwritten = 0u128;
    for &(start, length, source) in extents {
        let Some(source) = source else { continue };
        let length = length.min(size.saturating_sub(start));
        if length == 0 {
            continue;
        }
        located += u128::from(length);
        if let Some(allocation) = &allocation {
            overwritten += u128::from(allocation.bytes_used(source, length)?);
        }
    }
    Ok((located, overwritten))
}

pub(crate) fn unsupported(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::Unsupported, message)
}

/// One record whose metadata asks for more memory or time than a walk allows.
#[derive(Debug)]
struct OverBudget(&'static str);

impl std::fmt::Display for OverBudget {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.write_str(self.0)
    }
}

impl std::error::Error for OverBudget {}

pub(crate) fn over_budget(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, OverBudget(message))
}

/// `None` for the one file or directory whose own metadata exceeds a walk budget, so that the
/// caller passes over it and goes on with the others.
pub(crate) fn within_budget<T>(result: io::Result<T>) -> io::Result<Option<T>> {
    match result {
        Err(error)
            if error
                .get_ref()
                .is_some_and(|inner| inner.is::<OverBudget>()) =>
        {
            Ok(None)
        }
        other => other.map(Some),
    }
}

/// The extents that hold bytes of the file, in file order.
pub(crate) fn in_order(extents: &[Extent], size: u64) -> Vec<Extent> {
    let mut sorted = Vec::with_capacity(extents.len());
    for &(start, length, source) in extents {
        let length = length.min(size.saturating_sub(start));
        if length != 0 {
            sorted.push((start, length, source));
        }
    }
    sorted.sort_by_key(|&(start, _, _)| start);
    sorted
}

/// As `in_order`, for a reader that needs every address to lie inside the address space.
pub(crate) fn ordered(extents: &[Extent], size: u64) -> io::Result<Vec<Extent>> {
    let sorted = in_order(extents, size);
    if sorted
        .iter()
        .any(|&(_, length, source)| source.is_some_and(|at| at.checked_add(length).is_none()))
    {
        return Err(unsupported("file extent offset overflows"));
    }
    Ok(sorted)
}

/// Read at an address a damaged record supplied. Bytes past the end of the address space are
/// zeros, as bytes past the end of the disk are.
pub(crate) fn read_clipped(read: &mut Reader<'_>, offset: u64, out: &mut [u8]) -> io::Result<()> {
    let within = (u64::MAX - offset).min(out.len() as u64) as usize;
    let (inside, outside) = out.split_at_mut(within);
    outside.fill(0);
    if inside.is_empty() {
        Ok(())
    } else {
        read(offset, inside)
    }
}

pub fn copy_extents(
    extents: &[Extent],
    size: u64,
    mut transfer: impl FnMut(Option<u64>, u64, usize) -> io::Result<()>,
) -> io::Result<()> {
    for (start, length, source) in in_order(extents, size) {
        let Some(source) = source else { continue };
        // What lies past the end of the address space stays a hole.
        let length = length.min(u64::MAX - source);
        let mut copied = 0;
        while copied < length {
            let count = (length - copied).min(IO_CHUNK as u64) as usize;
            transfer((copied == 0).then_some(start), source + copied, count)?;
            copied += count as u64;
        }
    }
    Ok(())
}

struct ExtentFile<'a, 'b> {
    extents: Vec<Extent>,
    read: &'a mut Reader<'b>,
    size: u64,
    pos: u64,
}

impl Read for ExtentFile<'_, '_> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let size = self.size.saturating_sub(self.pos).min(out.len() as u64) as usize;
        if size == 0 {
            return Ok(0);
        }
        let rest = &mut out[..size];
        rest.fill(0);
        let end = self.pos + size as u64;
        // As the reference reads them: each byte comes from the extent that starts nearest at or
        // before it, and is zero where that one does not reach.
        let first = self
            .extents
            .partition_point(|&(at, _, _)| at <= self.pos)
            .saturating_sub(1);
        for (index, &(at, length, source)) in self.extents.iter().enumerate().skip(first) {
            if at >= end {
                break;
            }
            let next = self.extents.get(index + 1).map_or(u64::MAX, |next| next.0);
            let Some(source) = source else { continue };
            let a = at.max(self.pos);
            let b = (at + length).min(end).min(next);
            if a >= b {
                continue;
            }
            let start = (a - self.pos) as usize;
            let stop = (b - self.pos) as usize;
            if let Some(source) = source.checked_add(a - at) {
                read_clipped(self.read, source, &mut rest[start..stop])?;
            }
        }
        self.pos = end;
        Ok(size)
    }
}

impl Seek for ExtentFile<'_, '_> {
    fn seek(&mut self, to: SeekFrom) -> io::Result<u64> {
        let pos = match to {
            SeekFrom::Start(pos) => Some(pos),
            SeekFrom::Current(delta) => self.pos.checked_add_signed(delta),
            SeekFrom::End(delta) => self.size.checked_add_signed(delta),
        };
        self.pos = pos
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "file seek out of range"))?;
        Ok(self.pos)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Checksums {
    pub valid: bool,
    pub whole: bool,
}

const BAD: Checksums = Checksums {
    valid: false,
    whole: false,
};

pub fn check_extents(
    read: &mut Reader<'_>,
    extents: &[Extent],
    size: u64,
    png: bool,
) -> io::Result<Checksums> {
    let extents = in_order(extents, size);
    let file = ExtentFile {
        extents,
        read,
        size,
        pos: 0,
    };
    if png {
        png_status(file, size)
    } else {
        zipcheck::status(file, size)
    }
}

fn png_status(mut reader: impl Read + Seek, size: u64) -> io::Result<Checksums> {
    Ok(match png_end(&mut reader, size, false)? {
        Some(end) => Checksums {
            valid: true,
            whole: end == size,
        },
        None => BAD,
    })
}

fn png_end(mut reader: impl Read + Seek, size: u64, strict: bool) -> io::Result<Option<u64>> {
    let mut offset = 8;
    let mut buffer = Vec::new();
    let mut header = [0u8; 8];
    reader.seek(SeekFrom::Start(offset))?;
    while size.saturating_sub(offset) >= 12 {
        reader.read_exact(&mut header)?;
        let len = u64::from(u32::from_be_bytes(
            header[..4].try_into().expect("four bytes"),
        ));
        if len > size - offset - 12
            || (strict && (len > 1 << 31 || !header[4..].iter().all(u8::is_ascii_alphabetic)))
        {
            return Ok(None);
        }
        let mut crc = crc32fast::Hasher::new();
        crc.update(&header[4..]);
        let mut remaining = len;
        while remaining != 0 {
            let count = remaining.min(IO_CHUNK as u64) as usize;
            buffer.resize(count, 0);
            reader.read_exact(&mut buffer)?;
            crc.update(&buffer);
            remaining -= count as u64;
        }
        let mut expected = [0; 4];
        reader.read_exact(&mut expected)?;
        if u32::from_be_bytes(expected) != crc.finalize() {
            return Ok(None);
        }
        offset += 12 + len;
        if &header[4..] == b"IEND" {
            return Ok(Some(offset));
        }
    }
    Ok(None)
}

fn le16(bytes: &[u8], at: usize) -> u16 {
    u16::from_le_bytes(bytes[at..at + 2].try_into().expect("two bytes"))
}
fn le32(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(bytes[at..at + 4].try_into().expect("four bytes"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn copying_stops_at_the_end_of_the_address_space() {
        let extents = [(0, 4096, Some(7)), (4096, 4096, Some(u64::MAX - 100))];
        let mut copied = Vec::new();
        copy_extents(&extents, 8192, |at, source, count| {
            copied.push((at, source, count));
            Ok(())
        })
        .unwrap();
        // The rest of the second extent stays a hole, which reads as the zeros it would hold.
        assert_eq!(
            copied,
            [(Some(0), 7, 4096), (Some(4096), u64::MAX - 100, 100)]
        );
    }

    #[test]
    fn a_read_across_the_end_of_the_address_space_is_zero_filled() {
        let mut asked = Vec::new();
        let mut read = |offset: u64, out: &mut [u8]| {
            asked.push((offset, out.len()));
            out.fill(1);
            Ok(())
        };
        let mut out = [9; 8];
        read_clipped(&mut read, u64::MAX - 3, &mut out).unwrap();
        assert_eq!(out, [1, 1, 1, 0, 0, 0, 0, 0]);
        assert_eq!(asked, [(u64::MAX - 3, 3)]);
    }
}
