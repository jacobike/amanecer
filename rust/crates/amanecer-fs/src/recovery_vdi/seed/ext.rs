// SPDX-License-Identifier: GPL-3.0-or-later
//! Identify ext superblocks, backup groups, and root inode tables on the host.

use super::{block, Candidate, PlainLayout};
use crate::recovered::Reader;
use std::{collections::BTreeMap, io};

const WINDOW: u64 = 16 << 20;
const SECTOR: u64 = 512;
const SLACK: u64 = 1 << 20;

struct Superblock {
    host: u64,
    size: u64,
    block: u64,
    bpg: u64,
    first: u64,
    inode_size: u64,
    checksum: bool,
    wide: bool,
    uuid: [u8; 16],
}

pub(in crate::recovery_vdi) fn locate(
    host_limit: u64,
    ranges: &[(u64, u64)],
    partitions: &[(u64, u64)],
    layout: &impl PlainLayout,
    read: &mut Reader<'_>,
) -> io::Result<Vec<Candidate>> {
    let mut primaries = Vec::new();
    let mut backups = BTreeMap::<([u8; 16], u16), Option<u64>>::new();
    let mut raw = [0; 1024];
    for at in find(host_limit, ranges, 56, b"\x53\xef", 200_000, read)? {
        read(at, &mut raw)?;
        let shift = u32_at(&raw, 24);
        let bpg = u64::from(u32_at(&raw, 32));
        let ipg = u64::from(u32_at(&raw, 40));
        let rev = u32_at(&raw, 76);
        let first = u64::from(u32_at(&raw, 20));
        if shift > 6 || bpg == 0 || ipg == 0 || rev > 1 || first > 1 {
            continue;
        }
        let block = 1024u64 << shift;
        if bpg > 8 * block || ipg > 8 * block {
            continue;
        }
        let uuid: [u8; 16] = raw[104..120].try_into().expect("ext UUID");
        let group = u16_at(&raw, 90);
        if group != 0 {
            backups
                .entry((uuid, group))
                .and_modify(|host| *host = None)
                .or_insert(Some(at));
            continue;
        }
        let wide = u32_at(&raw, 96) & 0x80 != 0;
        let blocks = u64::from(u32_at(&raw, 4))
            | if wide {
                u64::from(u32_at(&raw, 336)) << 32
            } else {
                0
            };
        let Some(size) = blocks.checked_mul(block).filter(|&size| size >= 2048) else {
            continue;
        };
        let Some(host) = at.checked_sub(1024) else {
            continue;
        };
        let inode_size = if rev > 0 {
            u64::from(u16_at(&raw, 88))
        } else {
            128
        };
        if !(128..=block).contains(&inode_size) {
            continue;
        }
        primaries.push(Superblock {
            host,
            size,
            block,
            bpg,
            first,
            inode_size,
            checksum: u32_at(&raw, 100) & 0x400 != 0,
            wide: wide && u16_at(&raw, 254) >= 64,
            uuid,
        });
        if primaries.len() == 64 {
            break;
        }
    }
    let mut table_hosts = BTreeMap::<u64, Option<u64>>::new();
    let mut candidates = Vec::new();
    let mbrs = if partitions.is_empty() && !primaries.is_empty() {
        super::scan_mbrs(host_limit, ranges, read)?
    } else {
        Vec::new()
    };
    let place = |guest, host, role| {
        layout
            .file_offset(guest)
            .and_then(|file| block(layout, file, host, role, ranges, host_limit))
    };
    for sb in primaries {
        let starts = super::volume_starts(
            layout,
            host_limit,
            ranges,
            partitions,
            &mbrs,
            sb.size..=sb.size.saturating_add(sb.block.max(SLACK)),
            None,
        );
        let mut descriptor = [0; 64];
        read(sb.host + (sb.first + 1) * sb.block, &mut descriptor)?;
        let inode_table = u64::from(u32_at(&descriptor, 8))
            | if sb.wide {
                u64::from(u32_at(&descriptor, 40)) << 32
            } else {
                0
            };
        let root = if inode_table > 0 && inode_table < sb.size / sb.block {
            if let std::collections::btree_map::Entry::Vacant(slot) =
                table_hosts.entry(sb.inode_size)
            {
                slot.insert(root_table(host_limit, ranges, sb.inode_size, read)?);
            }
            table_hosts[&sb.inode_size].map(|host| (inode_table * sb.block, host))
        } else {
            None
        };
        for (volume, extra) in starts {
            let mut seeds: Vec<_> = extra.into_iter().collect();
            let Some(anchor) = volume
                .checked_add(1024)
                .and_then(|at| place(at, sb.host + 1024, "seed-ext-superblock"))
            else {
                continue;
            };
            seeds.push(anchor);
            if let Some(seed) = root.and_then(|(at, host)| {
                volume
                    .checked_add(at)
                    .and_then(|at| place(at, host, "seed-ext-root-inode"))
            }) {
                seeds.push(seed);
            }
            for (&(_, group), &host) in backups.range((sb.uuid, 0)..=(sb.uuid, u16::MAX)) {
                let Some(host) = host else {
                    continue;
                };
                let Some(relative) = (u64::from(group) * sb.bpg + sb.first)
                    .checked_mul(sb.block)
                    .filter(|&at| at < sb.size)
                else {
                    continue;
                };
                if let Some(seed) = volume
                    .checked_add(relative)
                    .and_then(|at| place(at, host, backup_label(group)))
                {
                    seeds.push(seed);
                }
            }
            candidates.push(Candidate {
                fs: "ext4",
                host: sb.host,
                volume,
                size: sb.size,
                unchecked_metadata: !sb.checksum,
                seeds: vec![seeds],
            });
        }
    }
    Ok(candidates)
}

fn root_table(
    size: u64,
    ranges: &[(u64, u64)],
    inode_size: u64,
    read: &mut Reader<'_>,
) -> io::Result<Option<u64>> {
    let mut raw = [0; 128];
    let mut found = None;
    for host in find(size, ranges, inode_size, b"\xed\x41", 5000, read)? {
        let Some(root) = host.checked_add(inode_size) else {
            continue;
        };
        let Some(lost) = host.checked_add(10 * inode_size) else {
            continue;
        };
        read(root, &mut raw)?;
        if u16_at(&raw, 26) < 3 || u32_at(&raw, 20) != 0 {
            continue;
        }
        read(lost, &mut raw)?;
        if u16_at(&raw, 0) & 0xf000 == 0x4000 && found.replace(host).is_some() {
            return Ok(None);
        }
    }
    Ok(found)
}

fn find(
    size: u64,
    ranges: &[(u64, u64)],
    relative: u64,
    signature: &[u8],
    limit: usize,
    read: &mut Reader<'_>,
) -> io::Result<Vec<u64>> {
    let mut matches = Vec::new();
    let mut bytes = Vec::new();
    for &(start, length) in ranges {
        let end = start.saturating_add(length).min(size);
        let Some(mut offset) = start.checked_next_multiple_of(SECTOR) else {
            continue;
        };
        while offset < end {
            let count = (end - offset).min(WINDOW);
            let length = (end - offset).min(count + relative + signature.len() as u64) as usize;
            bytes.resize(length, 0);
            read(offset, &mut bytes)?;
            for delta in (0..count as usize).step_by(SECTOR as usize) {
                if bytes
                    .get(delta + relative as usize..)
                    .is_some_and(|row| row.starts_with(signature))
                {
                    matches.push(offset + delta as u64);
                    if matches.len() == limit {
                        return Ok(matches);
                    }
                }
            }
            offset += count;
        }
    }
    Ok(matches)
}

fn backup_label(group: u16) -> &'static str {
    match group {
        1 => "seed-ext-backup-sb1",
        3 => "seed-ext-backup-sb3",
        5 => "seed-ext-backup-sb5",
        7 => "seed-ext-backup-sb7",
        9 => "seed-ext-backup-sb9",
        25 => "seed-ext-backup-sb25",
        27 => "seed-ext-backup-sb27",
        49 => "seed-ext-backup-sb49",
        81 => "seed-ext-backup-sb81",
        125 => "seed-ext-backup-sb125",
        243 => "seed-ext-backup-sb243",
        343 => "seed-ext-backup-sb343",
        625 => "seed-ext-backup-sb625",
        729 => "seed-ext-backup-sb729",
        2187 => "seed-ext-backup-sb2187",
        2401 => "seed-ext-backup-sb2401",
        3125 => "seed-ext-backup-sb3125",
        6561 => "seed-ext-backup-sb6561",
        15625 => "seed-ext-backup-sb15625",
        16807 => "seed-ext-backup-sb16807",
        19683 => "seed-ext-backup-sb19683",
        59049 => "seed-ext-backup-sb59049",
        _ => "seed-ext-backup-sb",
    }
}

fn u16_at(raw: &[u8], at: usize) -> u16 {
    u16::from_le_bytes(raw[at..at + 2].try_into().expect("ext u16"))
}

fn u32_at(raw: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(raw[at..at + 4].try_into().expect("ext u32"))
}
