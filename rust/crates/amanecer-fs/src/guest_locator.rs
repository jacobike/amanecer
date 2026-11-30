// SPDX-License-Identifier: GPL-3.0-or-later
//! Find candidate NTFS guests among the physical bytes of a damaged container.

use crate::{
    ntfs::{self, volume::Boot, Attribute, Record},
    recovered::Reader,
};
use amanecer_native::kernels;
use std::{collections::BTreeMap, io};

const MIB: u64 = 1 << 20;
const SECTOR: u64 = 512;
const WINDOW: u64 = 16 * MIB;

#[derive(Clone, Copy)]
pub struct Gpt {
    pub partition_offset: u64,
    pub disk_size: u64,
    pub host: i128,
}

pub struct Candidate {
    pub volume_offset: u64,
    pub disk_size: u64,
    pub boot: Boot,
    pub boots: Vec<u64>,
    pub gpt: Option<Gpt>,
    pub mft0: Vec<u64>,
}

/// Preserve the caller's range order, including when several ranges overlap.
pub(crate) fn scan(
    size: u64,
    ranges: &[(u64, u64)],
    signature: &[u8],
    read: &mut Reader<'_>,
    mut found: impl FnMut(u64, &mut Reader<'_>) -> io::Result<()>,
) -> io::Result<()> {
    let mut buf = Vec::new();
    for &(start, length) in ranges {
        let end = size.min(start.saturating_add(length));
        let Some(mut offset) = start.checked_next_multiple_of(SECTOR) else {
            continue;
        };
        while offset < end {
            let span = WINDOW.min(end - offset);
            let bytes = (span + signature.len() as u64 - 1).min(end - offset);
            buf.resize(bytes as usize, 0);
            read(offset, &mut buf)?;
            for relative in kernels::find_all(&buf, signature, SECTOR as usize, 0, buf.len()) {
                if relative < span {
                    found(offset + relative, read)?;
                }
            }
            offset += span;
        }
    }
    Ok(())
}

fn read_mft0(host: u64, boot: &Boot, read: &mut Reader<'_>) -> io::Result<bool> {
    let mut raw = vec![0; boot.record_size];
    read(host, &mut raw)?;
    let record = ntfs::parse_record(&raw, boot.sector).ok().flatten();
    let first_lcn = record
        .as_ref()
        .and_then(data)
        .filter(|attr| !attr.resident)
        .and_then(|attr| attr.runs.first())
        .and_then(|&(_, cluster)| cluster)
        .and_then(|cluster| u64::try_from(cluster).ok());
    if first_lcn != Some(boot.mft_lcn) {
        return Ok(false);
    }
    let offset = |n: u64| host.checked_add(n * boot.record_size as u64);
    let Some(bitmap) = offset(6) else {
        return Ok(false);
    };
    read(bitmap, &mut raw)?;
    if le32(&raw, 44) == 6 {
        let record = ntfs::parse_record(&raw, boot.sector).ok().flatten();
        if let Some(attr) = record.as_ref().and_then(data) {
            let size = boot.clusters().div_ceil(8);
            if !(size..=size + 4096).contains(&attr.data_size) {
                return Ok(false);
            }
        }
    }
    let mut prefix = [0; 48];
    for record in 1..=8 {
        let Some(offset) = offset(record) else {
            return Ok(false);
        };
        read(offset, &mut prefix)?;
        if !prefix.starts_with(b"FILE") || u64::from(le32(&prefix, 44)) != record {
            return Ok(false);
        }
    }
    Ok(true)
}

fn data(record: &Record) -> Option<&Attribute> {
    record
        .attributes
        .iter()
        .find(|attr| attr.kind == 0x80 && attr.name.is_empty())
}

fn le32(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(bytes[offset..offset + 4].try_into().expect("checked range"))
}

fn le64(bytes: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(bytes[offset..offset + 8].try_into().expect("checked range"))
}

pub(crate) fn gpt_candidates(
    size: u64,
    ranges: &[(u64, u64)],
    read: &mut Reader<'_>,
) -> io::Result<Vec<(Gpt, u64)>> {
    let mut candidates = Vec::new();
    scan(size, ranges, b"EFI PART", read, |host, read| {
        let mut header = [0; 512];
        read(host, &mut header)?;
        let entry_size = u64::from(le32(&header, 84));
        let count = le32(&header, 80);
        if entry_size < 128 || !(1..=1024).contains(&count) || le64(&header, 72) != 2 {
            return Ok(());
        }
        let Some(disk_size) = le64(&header, 32)
            .checked_add(1)
            .and_then(|count| count.checked_mul(SECTOR))
        else {
            return Ok(());
        };
        let mut entry = [0; 48];
        for number in 0..u64::from(count.min(128)) {
            let Some(offset) = host.checked_add(SECTOR + number * entry_size) else {
                break;
            };
            read(offset, &mut entry)?;
            if entry[..16] == [0; 16] {
                continue;
            }
            let first = le64(&entry, 32);
            let last = le64(&entry, 40);
            let Some(length) = last
                .checked_sub(first)
                .and_then(|value| value.checked_add(1))
                .and_then(|value| value.checked_mul(SECTOR))
            else {
                continue;
            };
            if let Some(partition_offset) = first.checked_mul(SECTOR) {
                candidates.push((
                    Gpt {
                        partition_offset,
                        disk_size,
                        host: i128::from(host) - i128::from(SECTOR),
                    },
                    length,
                ));
            }
        }
        Ok(())
    })?;
    Ok(candidates)
}

pub fn locate_ntfs(
    size: u64,
    free: &[(u64, u64)],
    excluded: &[u64],
    read: &mut Reader<'_>,
) -> io::Result<Vec<Candidate>> {
    let all = [(0, size)];
    let ranges = if free.is_empty() { &all } else { free };
    let mut groups = Vec::<([u8; 80], Boot, Vec<u64>)>::new();
    let mut boot_index = BTreeMap::new();
    scan(size, ranges, b"\xEB\x52\x90NTFS    ", read, |host, read| {
        if excluded.contains(&host) {
            return Ok(());
        }
        let mut raw = [0; 512];
        read(host, &mut raw)?;
        let Some(boot) = Boot::parse(&raw) else {
            return Ok(());
        };
        let volume_size = boot.total_sectors.saturating_mul(boot.sector as u64);
        if volume_size <= MIB {
            return Ok(());
        }
        let prefix = raw[..80].try_into().expect("boot prefix");
        let index = *boot_index.entry(prefix).or_insert(groups.len());
        if index == groups.len() {
            groups.push((prefix, boot, Vec::new()));
        }
        groups[index].2.push(host);
        Ok(())
    })?;
    if groups.is_empty() {
        return Ok(Vec::new());
    }
    let mut mft_candidates = Vec::new();
    scan(size, ranges, b"FILE", read, |host, read| {
        let mut prefix = [0; 48];
        read(host, &mut prefix)?;
        if le32(&prefix, 44) == 0 {
            mft_candidates.push(host);
        }
        Ok(())
    })?;
    let partitions = gpt_candidates(size, ranges, read)?;
    let mut out = Vec::new();
    for (prefix, boot, boots) in groups {
        let volume_size = boot.total_sectors.saturating_mul(boot.sector as u64);
        let hidden = u64::from(le32(&prefix, 0x1c)) * SECTOR;
        let gpt = partitions
            .iter()
            .find(|(_, length)| {
                (volume_size..=volume_size.saturating_add(2 * MIB)).contains(length)
            })
            .map(|&(gpt, _)| gpt);
        let volume_offset = if hidden != 0 {
            hidden
        } else {
            gpt.map_or(0, |gpt| gpt.partition_offset)
        };
        let gpt = gpt.filter(|gpt| gpt.partition_offset == volume_offset);
        let disk_size = if let Some(gpt) = gpt {
            gpt.disk_size
        } else {
            volume_offset
                .saturating_add(volume_size)
                .saturating_add(SECTOR)
                .div_ceil(MIB)
                .saturating_add(1)
                .saturating_mul(MIB)
        };
        let mut mft0 = Vec::new();
        for &host in &mft_candidates {
            if read_mft0(host, &boot, read)? {
                mft0.push(host);
            }
        }
        out.push(Candidate {
            volume_offset,
            disk_size,
            boot,
            boots,
            gpt,
            mft0,
        });
    }
    Ok(out)
}
