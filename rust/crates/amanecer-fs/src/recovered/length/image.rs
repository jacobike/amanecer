// SPDX-License-Identifier: GPL-3.0-or-later
use super::{fetch, read_at, Endian, Length};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::{self, Read, Seek},
};

pub(super) fn jpeg(file: &mut (impl Read + Seek), size: u64) -> Length {
    if fetch::<3>(file, 0, size)? != Some([0xff, 0xd8, 0xff]) {
        return Ok(None);
    }
    let mut offset = 2;
    let mut saw_scan = false;
    while let Some([0xff, tag]) = fetch::<2>(file, offset, size)? {
        match tag {
            0xff => offset += 1,
            0xd9 => return Ok(saw_scan.then_some(offset + 2)),
            0x01 | 0xd0..=0xd7 => offset += 2,
            0x00 | 0xd8 => return Ok(None),
            _ => {
                let Some(raw) = fetch::<2>(file, offset + 2, size)? else {
                    return Ok(None);
                };
                let length = u64::from(u16::from_be_bytes(raw));
                if length < 2 {
                    return Ok(None);
                }
                offset += 2 + length;
                if tag == 0xda {
                    saw_scan = true;
                    let Some(marker) = entropy_end(file, offset, size)? else {
                        return Ok(None);
                    };
                    offset = marker;
                }
            }
        }
    }
    Ok(None)
}

fn entropy_end(file: &mut (impl Read + Seek), mut offset: u64, size: u64) -> Length {
    let mut next_restart = None;
    while offset < size {
        let bytes = read_at(file, offset, size, (1 << 16) + 4095)?;
        let count = bytes.len().min(1 << 16);
        let mut zeros = 0;
        let zero_run = bytes
            .iter()
            .position(|&value| {
                zeros = if value == 0 { zeros + 1 } else { 0 };
                zeros == 4096
            })
            .map(|end| end + 1 - 4096);
        let mut cursor = 0;
        loop {
            let marker = bytes[cursor..count]
                .iter()
                .position(|&b| b == 0xff)
                .map(|i| cursor + i);
            if zero_run.is_some_and(|zero| marker.is_none_or(|at| at > zero)) {
                return Ok(None);
            }
            let Some(at) = marker.filter(|&at| at + 1 < count) else {
                break;
            };
            let tag = bytes[at + 1];
            match tag {
                0xff => cursor = at + 1,
                0 => cursor = at + 2,
                0xd0..=0xd7 => {
                    if next_restart.is_some_and(|next| next != tag) {
                        return Ok(None);
                    }
                    next_restart = Some(0xd0 + (tag + 1) % 8);
                    cursor = at + 2;
                }
                0xd9 | 0xc4 | 0xda..=0xdd | 0xfe | 0xcc | 0xe0..=0xef => {
                    return Ok(Some(offset + at as u64));
                }
                _ => return Ok(None),
            }
        }
        offset += (count - usize::from(count > 1 && bytes[count - 1] == 0xff)) as u64;
    }
    Ok(None)
}

pub(super) fn tiff(file: &mut (impl Read + Seek), size: u64) -> Length {
    let Some(head) = fetch::<8>(file, 0, size)? else {
        return Ok(None);
    };
    let order = match &head[..4] {
        b"II*\0" => Endian::Little,
        b"MM\0*" => Endian::Big,
        _ => return Ok(None),
    };
    let mut queue = vec![u64::from(order.u32(&head, 4))];
    let mut seen = BTreeSet::new();
    let mut end = 8;
    let mut ifds = 0;
    while seen.len() < 64 {
        let Some(offset) = queue.pop() else { break };
        if offset < 8 || offset + 2 > size || !seen.insert(offset) {
            continue;
        }
        let count = usize::from(order.u16(&fetch::<2>(file, offset, size)?.expect("has room"), 0));
        if !(1..1000).contains(&count) {
            if ifds > 0 {
                continue;
            }
            return Ok(None);
        }
        let length = 2 + 12 * count + 4;
        let raw = read_at(file, offset, size, length)?;
        if raw.len() != length {
            return Ok(None);
        }
        ifds += 1;
        end = end.max(offset + length as u64);
        let mut arrays = BTreeMap::new();
        for row in raw[2..length - 4].as_chunks::<12>().0 {
            let tag = order.u16(row, 0);
            let kind = order.u16(row, 2);
            let count = order.u32(row, 4) as usize;
            let unit = match kind {
                1 | 2 | 6 | 7 => 1,
                3 | 8 => 2,
                4 | 9 | 11 | 13 => 4,
                5 | 10 | 12 => 8,
                _ => continue,
            };
            let len = (unit as u64) * (count as u64);
            let value = u64::from(order.u32(row, 8));
            if len > 4 {
                end = end.max(value + len);
            }
            if matches!(tag, 273 | 279 | 324 | 325 | 513 | 514 | 330 | 34665 | 34853)
                && matches!(kind, 3 | 4 | 13)
                && count < 1 << 16
            {
                let found = array(file, size, order, row, value, unit, len as usize)?;
                let Some(found) = found else { return Ok(None) };
                arrays.insert(tag, found);
            }
        }
        for (positions, sizes) in [(273, 279), (324, 325), (513, 514)] {
            if let (Some(positions), Some(sizes)) = (arrays.get(&positions), arrays.get(&sizes)) {
                for (&pos, &len) in positions.iter().zip(sizes) {
                    end = end.max(pos + len);
                }
            }
        }
        for tag in [330, 34665, 34853] {
            if let Some(values) = arrays.remove(&tag) {
                queue.extend(values);
            }
        }
        let next = order.u32(&raw, length - 4);
        if next != 0 {
            queue.push(u64::from(next));
        }
    }
    Ok((ifds > 0 && end <= size).then_some(end))
}

fn array(
    file: &mut (impl Read + Seek),
    size: u64,
    order: Endian,
    row: &[u8],
    offset: u64,
    unit: usize,
    len: usize,
) -> io::Result<Option<Vec<u64>>> {
    let data = if len > 4 {
        read_at(file, offset, size, len)?
    } else {
        row[8..8 + len].to_vec()
    };
    if data.len() != len {
        return Ok(None);
    }
    Ok(Some(
        data.chunks_exact(unit)
            .map(|word| {
                if unit == 2 {
                    u64::from(order.u16(word, 0))
                } else {
                    u64::from(order.u32(word, 0))
                }
            })
            .collect(),
    ))
}
