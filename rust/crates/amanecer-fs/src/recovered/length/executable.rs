// SPDX-License-Identifier: GPL-3.0-or-later
use super::{fetch, read_at, Endian, Length};
use std::io::{Read, Seek};

pub(super) fn pe(file: &mut (impl Read + Seek), size: u64) -> Length {
    let Some(head) = fetch::<64>(file, 0, size)? else {
        return Ok(None);
    };
    if &head[..2] != b"MZ" {
        return Ok(None);
    }
    let order = Endian::Little;
    let offset = u64::from(order.u32(&head, 60));
    if !(64..1 << 16).contains(&offset) {
        return Ok(None);
    }
    let Some(coff) = fetch::<24>(file, offset, size)? else {
        return Ok(None);
    };
    let count = usize::from(order.u16(&coff, 6));
    let optional_size = usize::from(order.u16(&coff, 20));
    if &coff[..4] != b"PE\0\0"
        || !(1..=96).contains(&count)
        || !(112..=240).contains(&optional_size)
    {
        return Ok(None);
    }
    let optional = read_at(file, offset + 24, size, optional_size)?;
    if optional.len() != optional_size {
        return Ok(None);
    }
    let directory = match order.u16(&optional, 0) {
        0x10b => 96,
        0x20b => 112,
        _ => return Ok(None),
    };
    let mut end = u64::from(order.u32(&optional, 60));
    if order.u32(&optional, directory - 4) > 4 && optional.len() >= directory + 40 {
        let certificate = u64::from(order.u32(&optional, directory + 32));
        let length = u64::from(order.u32(&optional, directory + 36));
        if certificate != 0 && length != 0 {
            end = end.max(certificate + length);
        }
    }
    let sections = read_at(file, offset + 24 + optional_size as u64, size, 40 * count)?;
    if sections.len() != 40 * count {
        return Ok(None);
    }
    for section in sections.as_chunks::<40>().0 {
        let length = u64::from(order.u32(section, 16));
        if length != 0 {
            end = end.max(u64::from(order.u32(section, 20)) + length);
        }
    }
    if end == 0 || end > size.min(1 << 32) {
        return Ok(None);
    }
    let checksum = order.u32(&optional, 64);
    if checksum != 0 && end <= 64 << 20 {
        let mut result = 0u32;
        let field = offset + 24 + 64;
        let mut data = read_at(file, 0, size, end as usize)?;
        if end & 1 != 0 {
            data.push(0);
        }
        for (i, &word) in data.as_chunks::<2>().0.iter().enumerate() {
            let pos = (2 * i) as u64;
            if pos != field && pos != field + 2 {
                result += u32::from(u16::from_le_bytes(word));
                result = (result & 0xffff) + (result >> 16);
            }
        }
        result = (result & 0xffff) + (result >> 16);
        if result + end as u32 != checksum {
            return Ok(None);
        }
    }
    Ok(Some(end))
}

pub(super) fn elf(file: &mut (impl Read + Seek), size: u64) -> Length {
    let head = read_at(file, 0, size, 64)?;
    if head.len() < 52 || &head[..4] != b"\x7fELF" || head[6] != 1 {
        return Ok(None);
    }
    let order = match head[5] {
        1 => Endian::Little,
        2 => Endian::Big,
        _ => return Ok(None),
    };
    let (program, section, field, header_size) = match head[4] {
        1 => (
            u64::from(order.u32(&head, 28)),
            u64::from(order.u32(&head, 32)),
            42,
            52,
        ),
        2 if head.len() == 64 => (order.u64(&head, 32), order.u64(&head, 40), 54, 64),
        _ => return Ok(None),
    };
    let program_unit = usize::from(order.u16(&head, field));
    let programs = usize::from(order.u16(&head, field + 2));
    let section_unit = usize::from(order.u16(&head, field + 4));
    let sections = usize::from(order.u16(&head, field + 6));
    if (programs != 0 && !matches!(program_unit, 32 | 56))
        || (sections != 0 && !matches!(section_unit, 40 | 64))
        || programs > 4096
        || sections > 65_000
    {
        return Ok(None);
    }
    let program_len = programs * program_unit;
    let section_len = sections * section_unit;
    let mut end = header_size
        .max(program.saturating_add(program_len as u64))
        .max(section.saturating_add(section_len as u64));
    if end > size.min(1 << 34) {
        return Ok(None);
    }
    if programs != 0 {
        let table = read_at(file, program, size, program_len)?;
        for row in table.chunks_exact(program_unit) {
            let (start, len) = if header_size == 52 {
                (u64::from(order.u32(row, 4)), u64::from(order.u32(row, 16)))
            } else if row.len() >= 40 {
                (order.u64(row, 8), order.u64(row, 32))
            } else {
                return Ok(None);
            };
            end = end.max(start.saturating_add(len));
        }
    }
    if sections != 0 {
        let table = read_at(file, section, size, section_len)?;
        for row in table.chunks_exact(section_unit) {
            if order.u32(row, 4) == 8 {
                continue;
            }
            let (start, len) = if header_size == 52 {
                (u64::from(order.u32(row, 16)), u64::from(order.u32(row, 20)))
            } else {
                (order.u64(row, 24), order.u64(row, 32))
            };
            end = end.max(start.saturating_add(len));
        }
    }
    Ok((end <= size.min(1 << 34)).then_some(end))
}
