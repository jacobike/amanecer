// SPDX-License-Identifier: GPL-3.0-or-later
//! Write the VHDX structures reconstructed by repair.

use super::{kernels, BAT_GUID, META_GUID, MIB, PARAM_GUID, SECTOR_GUID, SIZE_GUID};
use crate::virtual_disk::PARENT_LOCATOR_GUID;

const PHYSICAL_SECTOR_GUID: [u8; 16] = [
    0xc7, 0x48, 0xa3, 0xcd, 0x5d, 0x44, 0x71, 0x44, 0x9c, 0xc9, 0xe9, 0x88, 0x52, 0x51, 0xc5, 0x56,
];
const PAGE83_GUID: [u8; 16] = [
    0xab, 0x12, 0xca, 0xbe, 0xe6, 0xb2, 0x23, 0x45, 0x93, 0xef, 0xc3, 0x09, 0xe0, 0x00, 0xc7, 0x46,
];

#[derive(Default)]
pub struct MetadataItems<'a> {
    pub parameters: Option<(u32, u32)>,
    pub virtual_size: Option<u64>,
    pub logical_sector: Option<u32>,
    pub physical_sector: Option<u32>,
    pub page83: Option<&'a [u8]>,
    pub locator: Option<&'a [u8]>,
}

pub fn read_items(data: &[u8]) -> MetadataItems<'_> {
    let mut items = MetadataItems::default();
    if data.len() < MIB as usize {
        return items;
    }
    let count = if data.starts_with(b"metadata") {
        usize::from(u16::from_le_bytes([data[10], data[11]]))
    } else {
        2047
    };
    for entry in data[32..].as_chunks::<32>().0.iter().take(count.min(2047)) {
        let guid: [u8; 16] = entry[..16].try_into().expect("metadata GUID");
        let offset = super::le_u32(entry, 16) as usize;
        let length = super::le_u32(entry, 20) as usize;
        if !(64 << 10..data.len()).contains(&offset) || !(1..=64 << 10).contains(&length) {
            continue;
        }
        let Some(item) = data.get(offset..offset + length) else {
            continue;
        };
        // The last entry for an item counts, as in a table read one entry at a time; an item too
        // short for its value did not survive.
        match guid {
            PARAM_GUID => {
                items.parameters =
                    (item.len() >= 8).then(|| (super::le_u32(item, 0), super::le_u32(item, 4)));
            }
            SIZE_GUID => items.virtual_size = (item.len() >= 8).then(|| super::le_u64(item, 0)),
            SECTOR_GUID => {
                items.logical_sector = (item.len() >= 4).then(|| super::le_u32(item, 0));
            }
            PHYSICAL_SECTOR_GUID => {
                items.physical_sector = (item.len() >= 4).then(|| super::le_u32(item, 0));
            }
            PAGE83_GUID => items.page83 = Some(item),
            PARENT_LOCATOR_GUID => items.locator = Some(item),
            _ => {}
        }
    }
    items
}

fn put(data: &mut [u8], offset: usize, value: &[u8]) {
    data[offset..offset + value.len()].copy_from_slice(value);
}

fn checksum(data: &mut [u8]) {
    let checksum = kernels::crc32c(data, 0);
    put(data, 4, &checksum.to_le_bytes());
}

pub fn identifier(creator: &str) -> Vec<u8> {
    let mut data = vec![0; 64 << 10];
    put(&mut data, 0, b"vhdxfile");
    for (index, pair) in creator.encode_utf16().take(256).enumerate() {
        put(&mut data, 8 + index * 2, &pair.to_le_bytes());
    }
    data
}

pub fn header(
    sequence: u64,
    file_write: [u8; 16],
    data_write: [u8; 16],
    log_offset: u64,
    log_length: u32,
) -> Vec<u8> {
    let mut data = vec![0; 4096];
    put(&mut data, 0, b"head");
    put(&mut data, 8, &sequence.to_le_bytes());
    put(&mut data, 16, &file_write);
    put(&mut data, 32, &data_write);
    put(&mut data, 66, &1u16.to_le_bytes());
    put(&mut data, 68, &log_length.to_le_bytes());
    put(&mut data, 72, &log_offset.to_le_bytes());
    checksum(&mut data);
    data
}

pub fn region_table(bat: (u64, u32), metadata: (u64, u32)) -> Vec<u8> {
    let mut data = vec![0; 64 << 10];
    put(&mut data, 0, b"regi");
    put(&mut data, 8, &2u32.to_le_bytes());
    for (index, (guid, (offset, length))) in [(BAT_GUID, bat), (META_GUID, metadata)]
        .into_iter()
        .enumerate()
    {
        let start = 16 + index * 32;
        put(&mut data, start, &guid);
        put(&mut data, start + 16, &offset.to_le_bytes());
        put(&mut data, start + 24, &length.to_le_bytes());
        put(&mut data, start + 28, &1u32.to_le_bytes());
    }
    checksum(&mut data);
    data
}

pub struct Metadata<'a> {
    pub block_size: u32,
    pub leave_allocated: bool,
    pub has_parent: bool,
    pub virtual_size: u64,
    pub logical_sector: u32,
    pub physical_sector: u32,
    pub page83: &'a [u8],
    pub locator: Option<&'a [u8]>,
}

pub fn metadata_region(metadata: Metadata<'_>) -> Option<Vec<u8>> {
    let mut params = [0; 8];
    let flags = u32::from(metadata.leave_allocated) | (u32::from(metadata.has_parent) << 1);
    put(&mut params, 0, &metadata.block_size.to_le_bytes());
    put(&mut params, 4, &flags.to_le_bytes());
    let mut page83 = [0; 16];
    let amount = page83.len().min(metadata.page83.len());
    page83[..amount].copy_from_slice(&metadata.page83[..amount]);
    let size = metadata.virtual_size.to_le_bytes();
    let logical = metadata.logical_sector.to_le_bytes();
    let physical = metadata.physical_sector.to_le_bytes();
    let mut entries: Vec<([u8; 16], u32, &[u8])> = vec![
        (PARAM_GUID, 4, &params),
        (SIZE_GUID, 6, &size),
        (PAGE83_GUID, 6, &page83),
        (SECTOR_GUID, 6, &logical),
        (PHYSICAL_SECTOR_GUID, 6, &physical),
    ];
    if let Some(locator) = metadata.locator.filter(|data| !data.is_empty()) {
        entries.push((PARENT_LOCATOR_GUID, 4, locator));
    }
    let mut position: usize = 64 << 10;
    let mut data = vec![0; MIB as usize];
    put(&mut data, 0, b"metadata");
    put(&mut data, 10, &(entries.len() as u16).to_le_bytes());
    for (index, (guid, flags, bytes)) in entries.into_iter().enumerate() {
        let table_offset = 32 + index * 32;
        let end = position.checked_add(bytes.len())?;
        if end > data.len() {
            return None;
        }
        put(&mut data, table_offset, &guid);
        put(
            &mut data,
            table_offset + 16,
            &(position as u32).to_le_bytes(),
        );
        put(
            &mut data,
            table_offset + 20,
            &(bytes.len() as u32).to_le_bytes(),
        );
        put(&mut data, table_offset + 24, &flags.to_le_bytes());
        put(&mut data, position, bytes);
        position = end.next_multiple_of(8);
    }
    Some(data)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(table: &mut [u8], index: usize, guid: [u8; 16], offset: u32, length: u32) {
        let at = 32 + 32 * index;
        table[at..at + 16].copy_from_slice(&guid);
        table[at + 16..at + 20].copy_from_slice(&offset.to_le_bytes());
        table[at + 20..at + 24].copy_from_slice(&length.to_le_bytes());
    }

    #[test]
    fn the_last_table_entry_for_an_item_counts_even_when_it_is_too_short() {
        let mut region = vec![0; MIB as usize];
        region[..8].copy_from_slice(b"metadata");
        region[10..12].copy_from_slice(&4u16.to_le_bytes());
        region[65536..65544].copy_from_slice(&(8 * MIB).to_le_bytes());
        region[65552..65556].copy_from_slice(&4096u32.to_le_bytes());
        entry(&mut region, 0, SIZE_GUID, 65536, 8);
        entry(&mut region, 1, SECTOR_GUID, 65552, 4);
        // A second entry for the size that is too short to hold one, and one past the region.
        entry(&mut region, 2, SIZE_GUID, 65536, 4);
        entry(&mut region, 3, SECTOR_GUID, MIB as u32 - 2, 4);
        let items = read_items(&region);
        assert_eq!(items.virtual_size, None);
        assert_eq!(items.logical_sector, Some(4096));
        // Without its signature the table is still read entry by entry.
        region[..8].fill(0);
        let items = read_items(&region);
        assert_eq!(items.virtual_size, None);
        assert_eq!(items.logical_sector, Some(4096));
        entry(&mut region, 2, [0; 16], 0, 0);
        assert_eq!(read_items(&region).virtual_size, Some(8 * MIB));
    }
}
