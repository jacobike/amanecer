// SPDX-License-Identifier: GPL-3.0-or-later
//! VHDX structure and BAT examination for damaged files.

pub mod ciphertext;
pub mod rebuild;

use super::{
    le_u32, le_u64, vhdx_checksum, BAT_GUID, META_GUID, PARAM_GUID, SECTOR_GUID, SIZE_GUID,
};
use crate::kernels;
use std::{
    collections::{BTreeMap, BTreeSet},
    io,
};

const MIB: u64 = 1 << 20;
const SEARCH: u64 = 64 * MIB;
/// MS-VHDX 2.6.2.2: the largest virtual disk. A stored size past it did not survive.
pub const MAX_VIRTUAL_SIZE: u64 = 64 << 40;
const HEADER_OFFSETS: [u64; 2] = [64 << 10, 128 << 10];
const REGION_OFFSETS: [u64; 2] = [192 << 10, 256 << 10];

pub struct Finding {
    pub name: String,
    pub offset: u64,
    pub length: u64,
    pub ok: bool,
    pub entropy: Option<f64>,
    pub problem: &'static str,
}

pub struct Examination {
    pub findings: Vec<Finding>,
    pub block_size: Option<u64>,
    pub virtual_size: Option<u64>,
    pub logical_sector: u64,
    pub bat_offset: Option<u64>,
    pub bat_length: Option<u64>,
    pub metadata_offset: Option<u64>,
    pub region_table_ok: bool,
    pub known: BTreeMap<u64, u64>,
    pub absent: BTreeSet<u64>,
    pub unknown: BTreeSet<u64>,
    pub entries: Vec<(u64, u64, bool)>,
    pub block_size_source: Option<Option<&'static str>>,
}

#[derive(Clone, Copy)]
struct Region {
    guid: [u8; 16],
    offset: u64,
    length: u64,
}

#[derive(Clone, Copy)]
struct Geometry {
    block_size: u64,
    virtual_size: u64,
    logical_sector: u64,
}

impl Default for Geometry {
    fn default() -> Self {
        Self {
            block_size: 0,
            virtual_size: 0,
            logical_sector: 512,
        }
    }
}

pub type Reader<'a> = dyn FnMut(u64, &mut [u8]) -> io::Result<()> + 'a;

fn present(value: u64) -> bool {
    matches!(value & 7, 6 | 7)
}

fn payload_offset(value: u64) -> u64 {
    value & !(MIB - 1)
}

fn bat_entry_ok(value: u64, size: u64, payload: bool) -> bool {
    if (value >> 3) & ((1 << 17) - 1) != 0 {
        return false;
    }
    let state = value & 7;
    let offset = payload_offset(value);
    let addressable = (MIB..size).contains(&offset);
    if !payload {
        return matches!(state, 0 | 6) && (state == 0 && offset == 0 || addressable);
    }
    match state {
        6 | 7 => addressable,
        0..=2 => offset == 0,
        3 => true,
        _ => false,
    }
}

pub fn find_bat(size: u64, read: &mut Reader<'_>) -> io::Result<Option<u64>> {
    let mut buffer = vec![0; MIB as usize];
    let mut best = None;
    for offset in (MIB..size.min(SEARCH)).step_by(MIB as usize) {
        read(offset, &mut buffer)?;
        if buffer
            .as_chunks::<4096>()
            .0
            .iter()
            .any(|sector| matches!(&sector[..4], b"loge" | b"data"))
        {
            continue;
        }
        let (good, bad) = kernels::vhdx_bat_score(&buffer, size, offset);
        if good >= 2 && good > bad && best.is_none_or(|(_, old)| good - bad > old) {
            best = Some((offset, good - bad));
        }
    }
    Ok(best.map(|(offset, _)| offset))
}

fn metadata(data: &[u8]) -> Geometry {
    let mut out = Geometry::default();
    if !data.starts_with(b"metadata") {
        return out;
    }
    let count = u16::from_le_bytes([data[10], data[11]]);
    for entry in data[32..]
        .as_chunks::<32>()
        .0
        .iter()
        .take(usize::from(count).min(2047))
    {
        let offset = le_u32(entry, 16) as usize;
        let length = le_u32(entry, 20) as usize;
        let end = offset.saturating_add(length).min(data.len());
        let Some(item) = data.get(offset..end) else {
            continue;
        };
        let guid: [u8; 16] = entry[..16].try_into().expect("metadata GUID");
        match guid {
            PARAM_GUID if item.len() >= 8 => out.block_size = u64::from(le_u32(item, 0)),
            SIZE_GUID if item.len() >= 8 => out.virtual_size = le_u64(item, 0),
            SECTOR_GUID if item.len() >= 4 => out.logical_sector = u64::from(le_u32(item, 0)),
            _ => {}
        }
    }
    if !(MIB..=256 * MIB).contains(&out.block_size) || !out.block_size.is_power_of_two() {
        out.block_size = 0;
    }
    if !matches!(out.logical_sector, 512 | 4096) {
        out.logical_sector = 512;
    }
    if out.virtual_size > MAX_VIRTUAL_SIZE {
        out.virtual_size = 0;
    }
    out
}

fn examine_region(data: &[u8], size: u64) -> (Vec<Region>, bool) {
    if !data.starts_with(b"regi") {
        return (Vec::new(), false);
    }
    let entries = data[16..]
        .as_chunks::<32>()
        .0
        .iter()
        .take(le_u32(data, 8) as usize)
        .filter_map(|entry| {
            let guid = entry[..16].try_into().expect("region GUID");
            let offset = le_u64(entry, 16);
            let length = u64::from(le_u32(entry, 24));
            (matches!(guid, BAT_GUID | META_GUID)
                && (MIB..size).contains(&offset)
                && offset.is_multiple_of(MIB)
                && (1..=256 * MIB).contains(&length))
            .then_some(Region {
                guid,
                offset,
                length,
            })
        })
        .collect();
    (entries, vhdx_checksum(data))
}

fn find_metadata(size: u64, read: &mut Reader<'_>) -> io::Result<Option<(u64, Geometry)>> {
    let mut prefix = [0; 8];
    let mut raw = vec![0; MIB as usize];
    for offset in (0..size.min(SEARCH)).step_by(64 << 10) {
        read(offset, &mut prefix)?;
        if prefix == *b"metadata" {
            read(offset, &mut raw)?;
            let value = metadata(&raw);
            if value.block_size != 0 && value.virtual_size != 0 {
                return Ok(Some((offset, value)));
            }
        }
    }
    Ok(None)
}

pub fn entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0; 256];
    let mut order = Vec::new();
    for &byte in data {
        let count = &mut counts[usize::from(byte)];
        if *count == 0 {
            order.push(byte);
        }
        *count += 1;
    }
    // Keep encounter order, and use the same compensated sum as the Python reference.
    let (mut sum, mut correction) = (0.0_f64, 0.0);
    for byte in order {
        let probability = f64::from(counts[usize::from(byte)]) / data.len() as f64;
        let term = probability * probability.log2();
        let next = sum + term;
        correction += (sum - next) + term;
        sum = next;
    }
    -(sum + correction)
}

fn finding(
    name: String,
    offset: u64,
    length: u64,
    ok: bool,
    data: &[u8],
    problem: &'static str,
) -> Finding {
    let entropy = (entropy(data) * 1000.0).round_ties_even() / 1000.0;
    Finding {
        name,
        offset,
        length,
        ok,
        entropy: Some(entropy),
        problem,
    }
}

fn gcd(mut first: u64, mut second: u64) -> u64 {
    while second != 0 {
        (first, second) = (second, first % second);
    }
    first
}

fn block_spacing(raw: &[u8], size: u64) -> Option<u64> {
    let offsets: BTreeSet<_> = raw
        .as_chunks::<8>()
        .0
        .iter()
        .copied()
        .map(u64::from_le_bytes)
        .filter(|&value| present(value) && bat_entry_ok(value, size, true))
        .map(payload_offset)
        .collect();
    let spacing = offsets
        .iter()
        .zip(offsets.iter().skip(1))
        .map(|(first, second)| second - first)
        .fold(0, gcd);
    (spacing >= MIB && spacing.is_power_of_two()).then_some(spacing)
}

pub fn examine(size: u64, read: &mut Reader<'_>) -> io::Result<Examination> {
    let mut sample = vec![0; 65536];
    read(0, &mut sample[..8])?;
    let mut findings = vec![finding(
        "file identifier".into(),
        0,
        8,
        sample.starts_with(b"vhdxfile"),
        &sample[..8],
        "",
    )];
    for offset in HEADER_OFFSETS {
        let data = &mut sample[..4096];
        read(offset, data)?;
        findings.push(finding(
            format!("header at {} KiB", offset >> 10),
            offset,
            4096,
            data.starts_with(b"head") && vhdx_checksum(data),
            data,
            "signature or CRC",
        ));
    }
    let mut regions = None;
    for offset in REGION_OFFSETS {
        read(offset, &mut sample)?;
        let (sane, ok) = examine_region(&sample, size);
        let use_bad_crc =
            !ok && regions.is_none() && sane.len() == 2 && sane[0].guid != sane[1].guid;
        findings.push(finding(
            format!("region table at {} KiB", offset >> 10),
            offset,
            65536,
            ok,
            &sample,
            if use_bad_crc {
                "CRC fails; BAT and metadata entries still sane and used"
            } else {
                "signature or CRC"
            },
        ));
        if regions.is_none() && (ok || use_bad_crc) {
            regions = Some(sane);
        }
    }
    let region_table_ok = regions.is_some();
    let mut bat_offset = None;
    let mut bat_length = None;
    let mut metadata_offset = None;
    for region in regions.into_iter().flatten() {
        if region.guid == BAT_GUID {
            bat_offset = Some(region.offset);
            bat_length = Some(region.length);
        } else {
            metadata_offset = Some(region.offset);
        }
    }
    let mut geometry = Geometry::default();
    if let Some(offset) = metadata_offset {
        let mut data = vec![0; MIB as usize];
        read(offset, &mut data)?;
        geometry = metadata(&data);
    }
    if geometry.block_size == 0 || geometry.virtual_size == 0 {
        if let Some((offset, found)) = find_metadata(size, read)? {
            metadata_offset = Some(offset);
            geometry = found;
        }
    }
    read(metadata_offset.unwrap_or(0), &mut sample)?;
    findings.push(finding(
        "metadata".into(),
        metadata_offset.unwrap_or(0),
        65536,
        geometry.block_size != 0 && geometry.virtual_size != 0,
        &sample,
        if metadata_offset.is_none() {
            "not found"
        } else {
            "signature or items"
        },
    ));
    if bat_offset.is_none() {
        bat_offset = find_bat(size, read)?;
        if let Some(offset) = bat_offset {
            bat_length = Some(MIB);
            findings.push(Finding {
                name: "BAT located by search".into(),
                offset,
                length: MIB,
                ok: true,
                entropy: None,
                problem: "no usable region table",
            });
        }
    }
    let mut examination = Examination {
        findings,
        block_size: (geometry.block_size != 0).then_some(geometry.block_size),
        virtual_size: (geometry.virtual_size != 0).then_some(geometry.virtual_size),
        logical_sector: geometry.logical_sector,
        bat_offset,
        bat_length,
        metadata_offset,
        region_table_ok,
        known: BTreeMap::new(),
        absent: BTreeSet::new(),
        unknown: BTreeSet::new(),
        entries: Vec::new(),
        block_size_source: None,
    };
    if let Some((offset, length)) = bat_offset.zip(bat_length) {
        let mut raw = vec![0; length as usize];
        read(offset, &mut raw)?;
        if examination.block_size.is_none() {
            examination.block_size = block_spacing(&raw, size);
            examination.block_size_source =
                Some(examination.block_size.map(|_| "BAT offset spacing"));
        }
        if let Some(block_size) = examination.block_size {
            examination.read_entries(&raw, size, block_size, offset);
        }
    }
    Ok(examination)
}

impl Examination {
    fn read_entries(&mut self, raw: &[u8], size: u64, block_size: u64, bat_offset: u64) {
        let chunk_ratio = (1 << 23) * self.logical_sector / block_size;
        let nblocks = self.virtual_size.map(|size| size.div_ceil(block_size));
        let mut seen = BTreeMap::new();
        let mut block = 0;
        let mut bad_start = None;
        // A final valid entry flushes a run that reaches the end of the BAT.
        let sentinel = &[0; 8];
        for (index, entry) in raw
            .as_chunks::<8>()
            .0
            .iter()
            .chain(std::iter::once(sentinel))
            .enumerate()
        {
            let done = index >= raw.len() / 8 || nblocks.is_some_and(|count| block >= count);
            let value = u64::from_le_bytes(*entry);
            let bitmap = (index as u64 + 1).is_multiple_of(chunk_ratio + 1);
            let mut ok = done || bat_entry_ok(value, size, !bitmap);
            if !done && !bitmap {
                let offset = payload_offset(value);
                if ok && present(value) {
                    match seen.entry(offset) {
                        std::collections::btree_map::Entry::Occupied(previous) => {
                            let previous = *previous.get();
                            self.known.remove(&previous);
                            self.unknown.insert(previous);
                            ok = false;
                        }
                        std::collections::btree_map::Entry::Vacant(slot) => {
                            slot.insert(block);
                        }
                    }
                }
                if ok && present(value) {
                    self.known.insert(block, offset);
                } else if ok {
                    self.absent.insert(block);
                } else if nblocks.is_some() || value != 0 {
                    self.unknown.insert(block);
                }
                self.entries.push((block, value, ok));
                block += 1;
            }
            if !ok {
                bad_start.get_or_insert(index);
            } else if let Some(first) = bad_start.take() {
                let bytes = &raw[first * 8..index * 8];
                self.findings.push(finding(
                    format!("BAT entries {}-{}", first, index - 1),
                    bat_offset + first as u64 * 8,
                    bytes.len() as u64,
                    false,
                    &bytes[..bytes.len().min(65536)],
                    "reserved bits, state or offset",
                ));
            }
            if done {
                break;
            }
        }
        if nblocks.is_none() {
            while self.entries.last().is_some_and(|&(_, value, _)| value == 0) {
                let (block, _, _) = self.entries.pop().expect("known trailing entry");
                self.absent.remove(&block);
            }
            self.virtual_size = Some((self.entries.len() as u64).saturating_mul(block_size));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stored(virtual_size: u64) -> Vec<u8> {
        rebuild::metadata_region(rebuild::Metadata {
            block_size: MIB as u32,
            leave_allocated: false,
            has_parent: false,
            virtual_size,
            logical_sector: 512,
            physical_sector: 4096,
            page83: &[3; 16],
            locator: None,
        })
        .expect("metadata region")
    }

    #[test]
    fn a_virtual_size_past_the_format_limit_did_not_survive() {
        assert_eq!(
            metadata(&stored(MAX_VIRTUAL_SIZE)).virtual_size,
            MAX_VIRTUAL_SIZE
        );
        assert_eq!(metadata(&stored(MAX_VIRTUAL_SIZE + 512)).virtual_size, 0);
        // The size then comes from the BAT, as when the metadata is lost.
        let mut file = vec![0; 8 * MIB as usize];
        file[2 * MIB as usize..3 * MIB as usize].copy_from_slice(&stored(1 << 62));
        for block in 0..4u64 {
            let at = (3 * MIB + block * 8) as usize;
            file[at..at + 8].copy_from_slice(&(((4 + block) * MIB) | 6).to_le_bytes());
        }
        let ex = examine(file.len() as u64, &mut |offset, out| {
            out.fill(0);
            let start = (offset as usize).min(file.len());
            let end = (start + out.len()).min(file.len());
            out[..end - start].copy_from_slice(&file[start..end]);
            Ok(())
        })
        .expect("examination");
        assert_eq!(ex.block_size, Some(MIB));
        assert_eq!(ex.virtual_size, Some(4 * MIB));
        assert_eq!(ex.known.len(), 4);
        assert!(ex.unknown.is_empty());
        let metadata = ex
            .findings
            .iter()
            .find(|finding| finding.name == "metadata")
            .expect("metadata finding");
        assert!(!metadata.ok);
    }
}
