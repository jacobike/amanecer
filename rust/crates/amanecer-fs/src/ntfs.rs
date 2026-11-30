// SPDX-License-Identifier: GPL-3.0-or-later
//! NTFS FILE records and mapping pairs.

pub mod anchors;
pub mod compression;
pub mod deleted;
#[cfg(test)]
mod fixture;
pub mod host;
pub mod volume;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Attribute {
    pub kind: u32,
    pub name: String,
    pub resident: bool,
    pub value: Vec<u8>,
    pub runs: Vec<(u64, Option<i64>)>,
    pub data_size: u64,
    pub start_vcn: u64,
    pub flags: u16,
    pub unit: u8,
}

#[derive(Debug, Eq, PartialEq)]
pub struct Record {
    pub number: Option<u32>,
    pub sequence: u16,
    pub flags: u16,
    pub base_reference: u64,
    pub attributes: Vec<Attribute>,
    pub torn: bool,
}

/// A buffer too short for a FILE record header, or a sector size that cannot carry fixups.
/// The content of a record never makes the parser fail.
#[derive(Debug, Eq, PartialEq)]
pub struct UnsupportedRecord;

pub fn parse_record(raw: &[u8], sector: usize) -> Result<Option<Record>, UnsupportedRecord> {
    if !raw.starts_with(b"FILE") {
        return Ok(None);
    }
    if raw.len() < 48 || sector < 2 {
        return Err(UnsupportedRecord);
    }
    let mut bytes = raw.to_vec();
    let torn = !fixups(&mut bytes, sector);
    let first = usize::from(u16_at(&bytes, 20));
    let used = u32_at(&bytes, 24) as usize;
    let limit = if used == 0 {
        bytes.len()
    } else {
        used.min(bytes.len())
    };
    let mut record = Record {
        number: (first >= 48).then(|| u32_at(&bytes, 44)),
        sequence: u16_at(raw, 16),
        flags: u16_at(&bytes, 22),
        base_reference: u64_at(&bytes, 32) & 0x0000_ffff_ffff_ffff,
        attributes: Vec::new(),
        torn,
    };

    let mut offset = first;
    while offset != 0 && limit.saturating_sub(offset) >= 16 {
        let kind = u32_at(&bytes, offset);
        let length = u32_at(&bytes, offset + 4) as usize;
        if kind == u32::MAX || length < 16 || length > bytes.len() - offset {
            break;
        }
        // Attribute values are confined to the record, like the reference parser.
        let data = &bytes[offset..];
        let resident = data[8] == 0;
        let name_len = usize::from(data[9]) * 2;
        let name_offset = usize::from(u16_at(data, 10));
        let flags = u16_at(data, 12);
        let name_bytes = data
            .get(name_offset..data.len().min(name_offset + name_len))
            .unwrap_or_default();
        let mut attr = Attribute {
            kind,
            name: utf16_lossy(name_bytes),
            resident,
            value: Vec::new(),
            runs: Vec::new(),
            data_size: 0,
            start_vcn: 0,
            flags,
            unit: 0,
        };
        // A header that runs past the record ends the attributes, as a bad length does.
        if data.len() < if resident { 22 } else { 56 } {
            break;
        }
        if resident {
            let size = u32_at(data, 16) as usize;
            let start = usize::from(u16_at(data, 20));
            let end = start.saturating_add(size).min(data.len());
            attr.data_size = size as u64;
            attr.value = data.get(start..end).unwrap_or_default().to_vec();
        } else {
            attr.start_vcn = u64_at(data, 16);
            attr.unit = data[34];
            attr.data_size = u64_at(data, 48);
            let start = usize::from(u16_at(data, 32));
            if let Some(pairs) = data.get(start..length) {
                attr.runs = decode_mapping_pairs(pairs);
            }
        }
        record.attributes.push(attr);
        offset += length;
    }
    Ok(Some(record))
}

fn utf16_units(bytes: &[u8]) -> Vec<u16> {
    bytes
        .as_chunks::<2>()
        .0
        .iter()
        .copied()
        .map(u16::from_le_bytes)
        .collect()
}

fn utf16_lossy(bytes: &[u8]) -> String {
    let mut units = utf16_units(bytes);
    if !bytes.len().is_multiple_of(2) {
        units.push(0xfffd);
    }
    String::from_utf16_lossy(&units)
}

/// Restore sector trailers in an NTFS record and report whether all fixups match.
pub fn fixups(record: &mut [u8], sector: usize) -> bool {
    if record.len() < 48 || sector < 2 {
        return false;
    }
    let start = usize::from(u16_at(record, 4));
    let count = usize::from(u16_at(record, 6));
    if count < 2 || start + count * 2 > record.len() {
        return false;
    }
    let sequence = [record[start], record[start + 1]];
    let mut clean = true;
    for (i, end) in (sector..=record.len())
        .step_by(sector)
        .take(count - 1)
        .enumerate()
    {
        clean &= record[end - 2..end] == sequence;
        let at = start + (i + 1) * 2;
        let value = [record[at], record[at + 1]];
        record[end - 2..end].copy_from_slice(&value);
    }
    clean
}

/// Runs as (clusters, LCN, or none for a hole). A damaged record can hold fields wider than
/// eight bytes: a length past 64 bits is kept as `u64::MAX` and an LCN outside 64 bits as
/// `i64::MIN` or `i64::MAX`, none of which addresses a cluster. The running LCN itself stays
/// exact, so a later run that comes back into range keeps its place.
fn decode_mapping_pairs(mut bytes: &[u8]) -> Vec<(u64, Option<i64>)> {
    let mut runs = Vec::new();
    // The LCN is `lcn` plus `wraps` times 2^128.
    let mut lcn = 0i128;
    let mut wraps = 0i32;
    while let Some((&header, data)) = bytes.split_first() {
        let len = usize::from(header & 0xf);
        let delta = usize::from(header >> 4);
        if len == 0 || len + delta > data.len() {
            break;
        }
        let (run, data) = data.split_at(len);
        let (offset, data) = data.split_at(delta);
        let mut length = [0; 16];
        length[..len].copy_from_slice(run);
        let length = u64::try_from(u128::from_le_bytes(length)).unwrap_or(u64::MAX);
        let source = if let Some(&last) = offset.last() {
            let mut signed = [if last & 0x80 != 0 { 0xff } else { 0 }; 16];
            signed[..delta].copy_from_slice(offset);
            let step = i128::from_le_bytes(signed);
            let (sum, overflow) = lcn.overflowing_add(step);
            if overflow {
                wraps += if step < 0 { -1 } else { 1 };
            }
            lcn = sum;
            Some(match wraps {
                0 => i64::try_from(lcn).unwrap_or(if lcn < 0 { i64::MIN } else { i64::MAX }),
                ..0 => i64::MIN,
                _ => i64::MAX,
            })
        } else {
            None
        };
        runs.push((length, source));
        bytes = data;
    }
    runs
}

fn u16_at(data: &[u8], at: usize) -> u16 {
    u16::from_le_bytes(data[at..at + 2].try_into().expect("bounded field"))
}
fn u32_at(data: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(data[at..at + 4].try_into().expect("bounded field"))
}
fn u64_at(data: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(data[at..at + 8].try_into().expect("bounded field"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sparse_mapping_pairs_preserve_the_previous_lcn() {
        let pairs = [0x11, 3, 9, 0x01, 2, 0x11, 4, 0xfe, 0];
        assert_eq!(
            decode_mapping_pairs(&pairs),
            vec![(3, Some(9)), (2, None), (4, Some(7))],
        );
    }

    #[test]
    fn wide_mapping_pair_fields_are_runs_not_errors() {
        // Nine-byte fields holding small values are those values.
        let mut pairs = vec![0x99];
        pairs.extend([2, 0, 0, 0, 0, 0, 0, 0, 0]);
        pairs.extend([7, 0, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(decode_mapping_pairs(&pairs), vec![(2, Some(7))]);
        // A length and an LCN past 64 bits address nothing. The next LCN counts from the
        // exact one.
        let mut pairs = vec![0x99];
        pairs.extend([0, 0, 0, 0, 0, 0, 0, 0, 1]);
        pairs.extend([0, 0, 0, 0, 0, 0, 0, 0, 0x40]);
        pairs.extend([0x91, 5]);
        pairs.extend([9, 0, 0, 0, 0, 0, 0, 0, 0xc0]);
        pairs.extend([0x11, 1, 0x80]);
        assert_eq!(
            decode_mapping_pairs(&pairs),
            vec![(u64::MAX, Some(i64::MAX)), (5, Some(9)), (1, Some(-119))],
        );
        // Two steps that leave the signed 64-bit range and one that returns.
        let mut pairs = Vec::new();
        for _ in 0..2 {
            pairs.extend([0x81, 1]);
            pairs.extend(i64::MAX.to_le_bytes());
        }
        pairs.extend([0x91, 1]);
        pairs.extend(&(3 - 2 * i128::from(i64::MAX)).to_le_bytes()[..9]);
        assert_eq!(
            decode_mapping_pairs(&pairs),
            vec![(1, Some(i64::MAX)), (1, Some(i64::MAX)), (1, Some(3))],
        );
        // The running LCN stays exact past 128 bits.
        let mut pairs = Vec::new();
        for top in [0x40, 0xc0] {
            for _ in 0..600 {
                pairs.extend([0xf1, 1]);
                pairs.extend([0; 14]);
                pairs.push(top);
            }
        }
        pairs.extend([0x11, 1, 6]);
        let runs = decode_mapping_pairs(&pairs);
        assert_eq!(runs[599], (1, Some(i64::MAX)));
        assert_eq!(runs[1198], (1, Some(i64::MAX)));
        assert_eq!(runs[1199], (1, Some(0)));
        assert_eq!(runs[1200], (1, Some(6)));
    }

    #[test]
    fn attribute_header_cut_by_the_record_end_ends_the_attributes() {
        for nonresident in [0, 1] {
            let mut raw = vec![0u8; 1024];
            raw[..4].copy_from_slice(b"FILE");
            raw[4..8].copy_from_slice(&[48, 0, 3, 0]);
            raw[20..22].copy_from_slice(&56u16.to_le_bytes());
            raw[24..28].copy_from_slice(&1024u32.to_le_bytes());
            // A resident attribute of five bytes that reaches to the last sixteen bytes.
            raw[56..60].copy_from_slice(&0x80u32.to_le_bytes());
            raw[60..64].copy_from_slice(&952u32.to_le_bytes());
            raw[72..76].copy_from_slice(&5u32.to_le_bytes());
            raw[76..78].copy_from_slice(&24u16.to_le_bytes());
            raw[80..85].copy_from_slice(b"whole");
            raw[1008..1012].copy_from_slice(&0x80u32.to_le_bytes());
            raw[1012..1016].copy_from_slice(&16u32.to_le_bytes());
            raw[1016] = nonresident;
            let record = parse_record(&raw, 512).unwrap().unwrap();
            assert_eq!(record.attributes.len(), 1);
            assert_eq!(record.attributes[0].value, b"whole");
        }
    }
}
