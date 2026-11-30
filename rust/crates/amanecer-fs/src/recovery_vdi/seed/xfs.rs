// SPDX-License-Identifier: GPL-3.0-or-later
//! Locate XFS allocation groups independently of the lost block table.

use super::{block, scan_mbrs, volume_starts, Candidate, PlainLayout};
use crate::{guest_locator, recovered::Reader};
use std::{collections::HashMap, io};

const MIB: u64 = 1 << 20;
const MAX_PRIMARY: usize = 16;

pub(in crate::recovery_vdi) fn locate(
    limit: u64,
    ranges: &[(u64, u64)],
    partitions: &[(u64, u64)],
    layout: &impl PlainLayout,
    read: &mut Reader<'_>,
) -> io::Result<Vec<Candidate>> {
    type GroupKey = ([u8; 16], u64);
    let mut primaries = Vec::new();
    let mut groups = Vec::<(GroupKey, u64, bool)>::new();
    let mut by_group = HashMap::new();
    guest_locator::scan(limit, ranges, b"XFSB", read, |host, read| {
        let mut head = [0; 512];
        read(host, &mut head)?;
        let block_size = u64::from(be32(&head, 4));
        let sector = u64::from(u16::from_be_bytes([head[102], head[103]]));
        if !(512..=65536).contains(&block_size) || !matches!(sector, 512 | 1024 | 2048 | 4096) {
            return Ok(());
        }
        let Some(agf) = host.checked_add(sector) else {
            return Ok(());
        };
        let mut group_head = [0; 512];
        read(agf, &mut group_head)?;
        if !group_head.starts_with(b"XAGF") {
            return Ok(());
        }
        let number = u64::from(be32(&group_head, 8));
        let uuid = head[32..48].try_into().expect("XFS UUID");
        if number == 0 {
            if primaries.len() < MAX_PRIMARY {
                let data_blocks =
                    u64::from_be_bytes(head[8..16].try_into().expect("XFS data blocks"));
                let group_blocks = u64::from(be32(&head, 84));
                if let (Some(size), Some(stride)) = (
                    data_blocks.checked_mul(block_size),
                    group_blocks.checked_mul(block_size),
                ) {
                    if size > 0 && stride > 0 {
                        primaries.push((host, uuid, size, stride));
                    }
                }
            }
        } else if groups.len() < 1 << 20 {
            let key = (uuid, number);
            let index = *by_group.entry(key).or_insert(groups.len());
            if index == groups.len() {
                groups.push((key, host, true));
            } else {
                groups[index].2 = false;
            }
        }
        Ok(())
    })?;
    if primaries.is_empty() {
        return Ok(Vec::new());
    }
    let mbr = if partitions.is_empty() {
        scan_mbrs(limit, ranges, read)?
    } else {
        Vec::new()
    };
    let mut candidates = Vec::new();
    for (host, uuid, size, stride) in primaries {
        for (volume, prefix) in volume_starts(
            layout,
            limit,
            ranges,
            partitions,
            &mbr,
            size..=size.saturating_add(MIB),
            None,
        ) {
            let Some(primary) = layout
                .file_offset(volume)
                .and_then(|file| block(layout, file, host, "seed-xfs-sb0", ranges, limit))
            else {
                continue;
            };
            let mut seeds: Vec<_> = prefix.into_iter().chain([primary]).collect();
            for &((found_uuid, group), address, unique) in &groups {
                if !unique || found_uuid != uuid {
                    continue;
                }
                if let Some(seed) = group
                    .checked_mul(stride)
                    .and_then(|base| volume.checked_add(base))
                    .and_then(|offset| layout.file_offset(offset))
                    .and_then(|file| block(layout, file, address, label(group), ranges, limit))
                {
                    seeds.push(seed);
                }
            }
            candidates.push(Candidate {
                fs: "xfs",
                host,
                volume,
                size,
                seeds: vec![seeds],
                unchecked_metadata: false,
            });
        }
    }
    Ok(candidates)
}

fn label(group: u64) -> &'static str {
    const LABELS: [&str; 8] = [
        "seed-xfs-ag1",
        "seed-xfs-ag2",
        "seed-xfs-ag3",
        "seed-xfs-ag4",
        "seed-xfs-ag5",
        "seed-xfs-ag6",
        "seed-xfs-ag7",
        "seed-xfs-ag8",
    ];
    usize::try_from(group - 1)
        .ok()
        .and_then(|index| LABELS.get(index).copied())
        .unwrap_or("seed-xfs-ag")
}

fn be32(bytes: &[u8], offset: usize) -> u32 {
    u32::from_be_bytes(bytes[offset..offset + 4].try_into().expect("XFS field"))
}
