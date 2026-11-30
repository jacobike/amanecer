// SPDX-License-Identifier: GPL-3.0-or-later
//! VHDX block maps read through a reconstructed file rather than a single disk file.

use super::{
    le_u32, le_u64, vhdx_checksum, BAT_GUID, META_GUID, PARAM_GUID, PARENT_LOCATOR_GUID,
    SECTOR_GUID, SIZE_GUID,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    io,
    ops::Range,
};

const MIB: u64 = 1 << 20;
const TABLE_SIZE: usize = 64 << 10;
const MAX_BAT: u64 = 256 * MIB;
const HEADERS: [u64; 2] = [64 << 10, 128 << 10];
const REGIONS: [u64; 2] = [192 << 10, 256 << 10];
const PHYSICAL_SECTOR_GUID: [u8; 16] = [
    0xc7, 0x48, 0xa3, 0xcd, 0x5d, 0x44, 0x71, 0x44, 0x9c, 0xc9, 0xe9, 0x88, 0x52, 0x51, 0xc5, 0x56,
];

pub struct Layout {
    pub virtual_size: u64,
    pub block_size: u64,
    pub file_size: u64,
    pub metadata_end: u64,
    pub blocks: BTreeMap<u64, u64>,
    pub zero_blocks: BTreeSet<u64>,
    pub partial_blocks: BTreeMap<u64, Vec<Range<u64>>>,
    pub missing_bitmaps: BTreeSet<u64>,
    pub bitmap_tables: BTreeMap<u64, u64>,
    pub bitmap_absent_blocks: BTreeMap<u64, Vec<u64>>,
    pub creator: String,
    pub warnings: Vec<String>,
    pub logical_sector: u64,
    pub physical_sector: u64,
    pub has_parent: bool,
    pub log_dirty: bool,
    pub log_header: Option<LogHeader>,
    pub data_write_guid: Option<[u8; 16]>,
    pub parent_locator: Vec<(String, String)>,
}

#[derive(Clone, Copy)]
pub struct LogHeader {
    pub position: u64,
    pub sequence: u64,
    pub start: u64,
    pub length: u64,
    pub guid: [u8; 16],
}

struct Region {
    guid: [u8; 16],
    position: u64,
    length: u64,
}

pub type Reader<'a> = dyn FnMut(u64, &mut [u8]) -> io::Result<()> + 'a;

pub fn guid_text(guid: [u8; 16]) -> String {
    format!(
        "{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        le_u32(&guid, 0),
        u16::from_le_bytes([guid[4], guid[5]]),
        u16::from_le_bytes([guid[6], guid[7]]),
        guid[8],
        guid[9],
        guid[10],
        guid[11],
        guid[12],
        guid[13],
        guid[14],
        guid[15]
    )
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

pub fn parse(read: &mut Reader<'_>) -> io::Result<Layout> {
    let mut identifier = [0; 520];
    read(0, &mut identifier)?;
    let creator = if identifier.starts_with(b"vhdxfile") {
        utf16(&identifier[8..]).trim_end_matches('\0').to_owned()
    } else {
        String::new()
    };

    let mut header = [0; 4096];
    let mut current = None;
    for position in HEADERS {
        read(position, &mut header)?;
        if !header.starts_with(b"head") || !vhdx_checksum(&header) {
            continue;
        }
        let sequence = le_u64(&header, 8);
        if current
            .as_ref()
            .is_some_and(|(prior, _): &(LogHeader, _)| prior.sequence >= sequence)
        {
            continue;
        }
        current = Some((
            LogHeader {
                position,
                sequence,
                start: le_u64(&header, 72),
                length: u64::from(le_u32(&header, 68)),
                guid: header[48..64].try_into().expect("log GUID"),
            },
            header[32..48].try_into().expect("data write GUID"),
        ));
    }

    let mut table = [0; TABLE_SIZE];
    read(REGIONS[0], &mut table)?;
    let (mut regions, mut valid) = region_table(&table);
    if !valid {
        read(REGIONS[1], &mut table)?;
        let (alternate, alternate_valid) = region_table(&table);
        if alternate_valid || regions.is_empty() {
            regions = alternate;
            valid = alternate_valid;
        }
    }
    let mut warnings = Vec::new();
    if current.is_none() {
        warnings.push("no header passed its CRC-32C check".into());
    }
    if !valid {
        warnings.push("region table failed its CRC-32C check".into());
    }
    let mut state = Metadata {
        logical_sector: 512,
        physical_sector: 4096,
        ..Metadata::default()
    };
    let mut bat = None;
    let mut metadata_end = MIB;
    let mut file_size = 0;
    for region in regions {
        let end = region
            .position
            .checked_add(region.length)
            .ok_or_else(|| invalid("VHDX region overflows"))?;
        metadata_end = metadata_end.max(end);
        file_size = file_size.max(end);
        match region.guid {
            BAT_GUID => bat = Some((region.position, region.length)),
            META_GUID => {
                let mut data = vec![0; region.length.min(MIB) as usize];
                read(region.position, &mut data)?;
                state.parse(&data, &mut warnings);
            }
            _ => {}
        }
    }
    if state.block_size == 0 {
        return Err(invalid("cannot interpret VHDX container metadata"));
    }
    let mut blocks = BTreeMap::new();
    let mut zero_blocks = BTreeSet::new();
    let mut partial_blocks = BTreeMap::new();
    let mut missing_bitmaps = BTreeSet::new();
    let mut bitmap_tables = BTreeMap::new();
    let mut bitmap_absent_blocks = BTreeMap::<u64, Vec<u64>>::new();
    if let Some((position, length)) = bat {
        if length > MAX_BAT {
            return Err(invalid("VHDX BAT exceeds the supported size"));
        }
        let chunk_ratio = (1 << 23) * state.logical_sector / state.block_size;
        let num_blocks = state.virtual_size.div_ceil(state.block_size);
        let mut data = [0; 64 << 10];
        // The VHDX BAT places one bitmap pointer after every chunk's payload entries.
        let mut physical = 0;
        let mut block = 0;
        while physical < length / 8 && block < num_blocks {
            let count = (length / 8 - physical).min((data.len() / 8) as u64) as usize;
            let offset = position
                .checked_add(physical * 8)
                .ok_or_else(|| invalid("VHDX BAT offset overflows"))?;
            let data = &mut data[..count * 8];
            read(offset, data)?;
            for &entry in data.as_chunks::<8>().0 {
                physical += 1;
                if physical.is_multiple_of(chunk_ratio + 1) {
                    continue;
                }
                let value = u64::from_le_bytes(entry);
                if state.has_parent && matches!(value & 7, 0 | 2) {
                    let absent = bitmap_absent_blocks.entry(block / chunk_ratio).or_default();
                    if absent.len() < 256 {
                        absent.push(block % chunk_ratio);
                    }
                }
                match value & 7 {
                    2 => {
                        zero_blocks.insert(block);
                    }
                    6 | 7 => {
                        let position = value & !(MIB - 1);
                        blocks.insert(block, position);
                        file_size = file_size.max(
                            position
                                .checked_add(state.block_size)
                                .ok_or_else(|| invalid("VHDX BAT payload offset overflows"))?,
                        );
                        if state.has_parent && value & 7 == 7 {
                            missing_bitmaps.insert(block);
                        }
                    }
                    _ => {}
                }
                block += 1;
                if block == num_blocks {
                    break;
                }
            }
        }
        if !missing_bitmaps.is_empty() {
            let bitmaps = read_bitmaps(
                read,
                position,
                length,
                chunk_ratio,
                state.block_size / state.logical_sector,
                state.logical_sector,
                &missing_bitmaps,
            )?;
            (partial_blocks, bitmap_tables) = bitmaps;
            missing_bitmaps.retain(|block| !partial_blocks.contains_key(block));
            bitmap_absent_blocks.retain(|chunk, _| bitmap_tables.contains_key(chunk));
            if let Some(&offset) = bitmap_tables.values().max() {
                file_size = file_size.max(
                    offset
                        .checked_add(MIB)
                        .ok_or_else(|| invalid("VHDX BAT bitmap offset overflows"))?,
                );
            }
        }
    }
    let (log_header, data_write_guid) = current.unzip();
    let log_dirty = log_header.is_some_and(|header| header.guid != [0; 16]);
    if log_dirty {
        warnings.push("log is not empty (unreplayed writes may be missing)".into());
    }
    Ok(Layout {
        virtual_size: state.virtual_size,
        block_size: state.block_size,
        file_size,
        metadata_end,
        blocks,
        zero_blocks,
        partial_blocks,
        missing_bitmaps,
        bitmap_tables,
        bitmap_absent_blocks,
        creator,
        warnings,
        logical_sector: state.logical_sector,
        physical_sector: state.physical_sector,
        has_parent: state.has_parent,
        log_dirty,
        log_header,
        data_write_guid,
        parent_locator: state.parent_locator,
    })
}

type BitmapRanges = BTreeMap<u64, Vec<Range<u64>>>;

fn read_bitmaps(
    read: &mut Reader<'_>,
    bat_at: u64,
    bat_len: u64,
    chunk_ratio: u64,
    sectors_per_block: u64,
    sector_size: u64,
    partial: &BTreeSet<u64>,
) -> io::Result<(BitmapRanges, BTreeMap<u64, u64>)> {
    let mut ranges = BTreeMap::new();
    let mut tables = BTreeMap::new();
    let mut missing_tables = BTreeSet::new();
    let mut bytes = vec![0; (sectors_per_block / 8) as usize];
    for &block in partial {
        let chunk = block / chunk_ratio;
        if missing_tables.contains(&chunk) {
            continue;
        }
        let table = if let Some(&table) = tables.get(&chunk) {
            table
        } else {
            let index = (chunk + 1) * (chunk_ratio + 1) - 1;
            if (index + 1) * 8 > bat_len {
                missing_tables.insert(chunk);
                continue;
            }
            let mut entry = [0; 8];
            let at = bat_at
                .checked_add(index * 8)
                .ok_or_else(|| invalid("VHDX bitmap BAT offset overflows"))?;
            read(at, &mut entry)?;
            let value = u64::from_le_bytes(entry);
            if value & 7 != 6 {
                missing_tables.insert(chunk);
                continue;
            }
            let table = value & !(MIB - 1);
            tables.insert(chunk, table);
            table
        };
        let at = table
            .checked_add((block % chunk_ratio) * sectors_per_block / 8)
            .ok_or_else(|| invalid("VHDX bitmap offset overflows"))?;
        read(at, &mut bytes)?;
        if bytes.iter().all(|&byte| byte == 0) {
            continue;
        }
        let mut start = None;
        let mut spans = Vec::new();
        for index in 0..=sectors_per_block {
            let set =
                index < sectors_per_block && bytes[(index / 8) as usize] & (1 << (index % 8)) != 0;
            if set {
                start.get_or_insert(index);
            } else if let Some(start) = start.take() {
                spans.push(start * sector_size..index * sector_size);
            }
        }
        ranges.insert(block, spans);
    }
    Ok((ranges, tables))
}

fn region_table(table: &[u8; TABLE_SIZE]) -> (Vec<Region>, bool) {
    if !table.starts_with(b"regi") {
        return (Vec::new(), false);
    }
    let entries = table[16..]
        .as_chunks::<32>()
        .0
        .iter()
        .take(le_u32(table, 8) as usize)
        .map(|entry| Region {
            guid: entry[..16].try_into().expect("region GUID"),
            position: le_u64(entry, 16),
            length: u64::from(le_u32(entry, 24)),
        })
        .collect();
    (entries, vhdx_checksum(table))
}

#[derive(Default)]
struct Metadata {
    virtual_size: u64,
    block_size: u64,
    logical_sector: u64,
    physical_sector: u64,
    has_parent: bool,
    parent_locator: Vec<(String, String)>,
}

impl Metadata {
    fn parse(&mut self, data: &[u8], warnings: &mut Vec<String>) {
        if !data.starts_with(b"metadata") || data.len() < 32 {
            warnings.push("metadata table signature missing".into());
            return;
        }
        let count = usize::from(u16::from_le_bytes([data[10], data[11]]));
        for entry in data[32..].as_chunks::<32>().0.iter().take(count.min(2047)) {
            let id: [u8; 16] = entry[..16].try_into().expect("item GUID");
            let item = sliced(data, le_u32(entry, 16), le_u32(entry, 20));
            match id {
                PARAM_GUID if item.len() >= 8 => {
                    self.block_size = u64::from(le_u32(item, 0));
                    self.has_parent = le_u32(item, 4) & 2 != 0;
                }
                SIZE_GUID if item.len() >= 8 => self.virtual_size = le_u64(item, 0),
                SECTOR_GUID if item.len() >= 4 => self.logical_sector = u64::from(le_u32(item, 0)),
                PHYSICAL_SECTOR_GUID if item.len() >= 4 => {
                    self.physical_sector = u64::from(le_u32(item, 0));
                }
                PARENT_LOCATOR_GUID if item.len() >= 20 => self.parent_locator = locator(item),
                _ => {}
            }
        }
        if self.block_size != 0
            && (!(MIB..=256 * MIB).contains(&self.block_size) || !self.block_size.is_power_of_two())
        {
            warnings.push(format!(
                "implausible block size {} in metadata (ignored)",
                self.block_size
            ));
            self.block_size = 0;
        }
        if !matches!(self.logical_sector, 512 | 4096) {
            warnings.push(format!(
                "implausible logical sector size {} (512 assumed)",
                self.logical_sector
            ));
            self.logical_sector = 512;
        }
        if self.block_size == 0 || self.virtual_size == 0 {
            warnings.push("block size or virtual size missing from metadata".into());
        }
    }
}

fn locator(data: &[u8]) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    let count = usize::from(u16::from_le_bytes([data[18], data[19]]));
    for entry in data[20..].as_chunks::<12>().0.iter().take(count.min(64)) {
        let key_length = u32::from(u16::from_le_bytes([entry[8], entry[9]]));
        let value_length = u32::from(u16::from_le_bytes([entry[10], entry[11]]));
        let key = utf16(sliced(data, le_u32(entry, 0), key_length));
        let value = utf16(sliced(data, le_u32(entry, 4), value_length));
        if let Some((_, prior)) = out.iter_mut().find(|(name, _)| name == &key) {
            *prior = value;
        } else {
            out.push((key, value));
        }
    }
    out
}

fn utf16(data: &[u8]) -> String {
    let (words, tail) = data.as_chunks::<2>();
    let mut text = String::from_utf16_lossy(
        &words
            .iter()
            .copied()
            .map(u16::from_le_bytes)
            .collect::<Vec<_>>(),
    );
    if !tail.is_empty() {
        text.push('\u{fffd}');
    }
    text
}

fn sliced(data: &[u8], offset: u32, length: u32) -> &[u8] {
    let start = (offset as usize).min(data.len());
    &data[start..start.saturating_add(length as usize).min(data.len())]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vhdx_repair::rebuild::{self, Metadata};

    #[test]
    fn vhdx_layout_reads_known_bat_and_metadata_through_callback() {
        let mut bytes = vec![0; 4 * MIB as usize];
        let mut put = |offset: usize, data: &[u8]| {
            bytes[offset..offset + data.len()].copy_from_slice(data);
        };
        put(0, &rebuild::identifier("Récupération"));
        put(
            HEADERS[0] as usize,
            &rebuild::header(1, [1; 16], [2; 16], MIB, MIB as u32),
        );
        put(
            HEADERS[1] as usize,
            &rebuild::header(2, [5; 16], [6; 16], MIB, MIB as u32),
        );
        // The second region copy survives and must be selected.
        put(
            REGIONS[1] as usize,
            &rebuild::region_table((3 * MIB, MIB as u32), (2 * MIB, MIB as u32)),
        );
        let metadata = rebuild::metadata_region(Metadata {
            block_size: MIB as u32,
            leave_allocated: false,
            has_parent: false,
            virtual_size: 4 * MIB,
            logical_sector: 4096,
            physical_sector: 512,
            page83: &[0; 16],
            locator: None,
        })
        .unwrap();
        put(2 * MIB as usize, &metadata);
        put(3 * MIB as usize, &((4 * MIB) | 6).to_le_bytes());
        put(3 * MIB as usize + 16, &2u64.to_le_bytes());
        put(3 * MIB as usize + 24, &((5 * MIB) | 6).to_le_bytes());
        let parsed = parse(&mut |offset, out| {
            let start = offset as usize;
            out.copy_from_slice(&bytes[start..start + out.len()]);
            Ok(())
        })
        .unwrap();
        assert_eq!(parsed.creator, "Récupération");
        assert_eq!(parsed.data_write_guid, Some([6; 16]));
        assert_eq!(parsed.blocks, [(0, 4 * MIB), (3, 5 * MIB)].into());
        assert_eq!(parsed.file_size, 6 * MIB);
        assert_eq!(parsed.metadata_end, 4 * MIB);
        assert_eq!(parsed.logical_sector, 4096);
        assert_eq!(parsed.physical_sector, 512);
        assert!(!parsed.log_dirty);
        assert!(parsed.warnings.is_empty());
    }
}
