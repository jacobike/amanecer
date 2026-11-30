// SPDX-License-Identifier: GPL-3.0-or-later
//! A small NTFS volume built in memory for tests: 512-byte sectors, 4096-byte clusters and
//! index buffers, 1024-byte records, and an MFT of 64 records at cluster 4.

use std::io;

pub const CLUSTER: u64 = 4096;
pub const RECORD: usize = 1024;
pub const MFT: u64 = 4 * CLUSTER;
pub const AT_LIST: u32 = 0x20;
pub const AT_NAME: u32 = 0x30;
pub const AT_DATA: u32 = 0x80;
pub const AT_INDEX: u32 = 0xa0;
pub const AT_BITMAP: u32 = 0xb0;

pub fn boot(total_sectors: u64, mft_lcn: u64, mirror_lcn: u64) -> Vec<u8> {
    let mut boot = vec![0; 512];
    boot[3..11].copy_from_slice(b"NTFS    ");
    boot[11..13].copy_from_slice(&512u16.to_le_bytes());
    boot[13] = 8;
    boot[40..48].copy_from_slice(&total_sectors.to_le_bytes());
    boot[48..56].copy_from_slice(&mft_lcn.to_le_bytes());
    boot[56..64].copy_from_slice(&mirror_lcn.to_le_bytes());
    boot[64] = 0xf6;
    boot[68] = 0xf4;
    boot[510..].copy_from_slice(b"\x55\xaa");
    boot
}

/// One megabyte holding the boot sector, `$MFT` unless given, and the records given.
pub fn volume(boot: &[u8], records: &[(u32, Vec<u8>)]) -> Vec<u8> {
    let mut disk = vec![0; 1 << 20];
    disk[..512].copy_from_slice(boot);
    let first = [(0, record(0, 1, 0, &[mft_data()]))];
    for (number, bytes) in first.iter().chain(records) {
        let at = MFT as usize + *number as usize * RECORD;
        disk[at..at + RECORD].copy_from_slice(bytes);
    }
    disk
}

/// The `$DATA` attribute of `$MFT`: sixteen clusters from cluster 4.
pub fn mft_data() -> Vec<u8> {
    nonresident(AT_DATA, "", 0, 16 * CLUSTER, &[0x11, 16, 4], 0, 0)
}

/// A reader over the disk, with zeros past its end.
pub fn read(disk: &[u8]) -> impl FnMut(u64, &mut [u8]) -> io::Result<()> + '_ {
    |offset, out| {
        let start = offset.min(disk.len() as u64) as usize;
        let stored = out.len().min(disk.len() - start);
        out[..stored].copy_from_slice(&disk[start..start + stored]);
        out[stored..].fill(0);
        Ok(())
    }
}

pub fn record(number: u32, flags: u16, base: u64, attrs: &[Vec<u8>]) -> Vec<u8> {
    let mut record = vec![0; RECORD];
    let mut end = 56;
    for attr in attrs {
        record[end..end + attr.len()].copy_from_slice(attr);
        end += attr.len();
    }
    record[end..end + 4].copy_from_slice(&u32::MAX.to_le_bytes());
    header(&mut record, number, flags, base, end as u32 + 8);
    record
}

/// Fill in the FILE header and the fixups of a record whose attributes are in place.
pub fn header(record: &mut [u8], number: u32, flags: u16, base: u64, used: u32) {
    record[..4].copy_from_slice(b"FILE");
    record[4..8].copy_from_slice(&[48, 0, 3, 0]);
    record[16..18].copy_from_slice(&1u16.to_le_bytes());
    record[20..22].copy_from_slice(&56u16.to_le_bytes());
    record[22..24].copy_from_slice(&flags.to_le_bytes());
    record[24..28].copy_from_slice(&used.to_le_bytes());
    record[28..32].copy_from_slice(&(RECORD as u32).to_le_bytes());
    record[32..40].copy_from_slice(&base.to_le_bytes());
    record[44..48].copy_from_slice(&number.to_le_bytes());
    record[48..50].copy_from_slice(&[7, 7]);
    for (slot, end) in [(50, 512), (52, 1024)] {
        record.copy_within(end - 2..end, slot);
        record[end - 2..end].copy_from_slice(&[7, 7]);
    }
}

fn utf16(name: &str) -> Vec<u8> {
    name.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

pub fn resident(kind: u32, name: &str, value: &[u8]) -> Vec<u8> {
    let name = utf16(name);
    let start = (24 + name.len()).next_multiple_of(8);
    let mut attr = vec![0; (start + value.len()).next_multiple_of(8)];
    attr[..4].copy_from_slice(&kind.to_le_bytes());
    let length = attr.len() as u32;
    attr[4..8].copy_from_slice(&length.to_le_bytes());
    attr[9] = (name.len() / 2) as u8;
    attr[10..12].copy_from_slice(&24u16.to_le_bytes());
    attr[16..20].copy_from_slice(&(value.len() as u32).to_le_bytes());
    attr[20..22].copy_from_slice(&(start as u16).to_le_bytes());
    attr[24..24 + name.len()].copy_from_slice(&name);
    attr[start..start + value.len()].copy_from_slice(value);
    attr
}

pub fn nonresident(
    kind: u32,
    name: &str,
    start_vcn: u64,
    size: u64,
    pairs: &[u8],
    flags: u16,
    unit: u8,
) -> Vec<u8> {
    let name = utf16(name);
    let start = (64 + name.len()).next_multiple_of(8);
    let mut attr = vec![0; (start + pairs.len() + 1).next_multiple_of(8)];
    attr[..4].copy_from_slice(&kind.to_le_bytes());
    let length = attr.len() as u32;
    attr[4..8].copy_from_slice(&length.to_le_bytes());
    attr[8] = 1;
    attr[9] = (name.len() / 2) as u8;
    attr[10..12].copy_from_slice(&64u16.to_le_bytes());
    attr[12..14].copy_from_slice(&flags.to_le_bytes());
    attr[16..24].copy_from_slice(&start_vcn.to_le_bytes());
    attr[32..34].copy_from_slice(&(start as u16).to_le_bytes());
    attr[34] = unit;
    for field in [40, 48, 56] {
        attr[field..field + 8].copy_from_slice(&size.to_le_bytes());
    }
    attr[64..64 + name.len()].copy_from_slice(&name);
    attr[start..start + pairs.len()].copy_from_slice(pairs);
    attr
}

/// A `$FILE_NAME` attribute in the root directory.
pub fn name(text: &str) -> Vec<u8> {
    let text = utf16(text);
    let mut value = vec![0; 66];
    value[0] = 5;
    value[64] = (text.len() / 2) as u8;
    value[65] = 1;
    value.extend(text);
    resident(AT_NAME, "", &value)
}

/// One mapping pair: a length in `width` bytes and, unless it is a hole, a step of the LCN
/// in `step.1` bytes.
pub fn pair(length: u128, width: usize, step: Option<(i128, usize)>) -> Vec<u8> {
    let (step, wide) = step.unwrap_or((0, 0));
    let mut pair = vec![(wide << 4 | width) as u8];
    pair.extend(&length.to_le_bytes()[..width]);
    pair.extend(&step.to_le_bytes()[..wide]);
    pair
}
