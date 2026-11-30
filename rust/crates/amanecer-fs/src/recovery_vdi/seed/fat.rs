// SPDX-License-Identifier: GPL-3.0-or-later
//! Locate FAT boot sectors, FAT copies, and exFAT root directories.

use super::{block, mbr_entries, volume_starts, Candidate, PlainLayout};
use crate::{fat::Geometry, recovered::Reader};
use std::{collections::BTreeMap, io};

const SECTOR: u64 = 512;
const WINDOW: u64 = 16 << 20;
const SLACK: u64 = 1 << 20;

#[derive(Clone, Copy, PartialEq)]
enum Kind {
    Fat32,
    Exfat,
}

impl Kind {
    fn name(self) -> &'static str {
        match self {
            Self::Fat32 => "fat32",
            Self::Exfat => "exfat",
        }
    }

    fn seed_sources(self) -> [&'static str; 3] {
        match self {
            Self::Fat32 => ["seed-fat32-boot", "seed-fat32-fat", "seed-fat32-root"],
            Self::Exfat => ["seed-exfat-boot", "seed-exfat-fat", "seed-exfat-root"],
        }
    }
}

pub(in crate::recovery_vdi) fn locate(
    host_limit: u64,
    ranges: &[(u64, u64)],
    partitions: &[(u64, u64)],
    layout: &impl PlainLayout,
    read: &mut Reader<'_>,
) -> io::Result<Vec<Candidate>> {
    let mut fat32 = Vec::new();
    let mut exfat = Vec::new();
    let mut fats = Vec::new();
    let mut mbrs = Vec::new();
    let mut mbr_hits = 0;
    sectors(host_limit, ranges, read, |host, raw| {
        if fat32.len() < 64 && &raw[82..90] == b"FAT32   " {
            fat32.push((host, Kind::Fat32));
        }
        if exfat.len() < 64 && raw.starts_with(b"\xeb\x76\x90EXFAT   ") {
            exfat.push((host, Kind::Exfat));
        }
        if fats.len() < 4
            && raw.starts_with(b"\xf8\xff\xff")
            && matches!(&raw[4..8], b"\xff\xff\xff\x0f" | b"\xff\xff\xff\xff")
        {
            fats.push(host);
        }
        if partitions.is_empty() && mbr_hits < 100_000 && raw[510..] == [0x55, 0xaa] {
            mbr_hits += 1;
            mbr_entries(host, raw, &mut mbrs);
        }
    })?;
    let mut root_cache = BTreeMap::new();
    let mut candidates = Vec::new();
    let place = |guest, host, role| {
        layout
            .file_offset(guest)
            .and_then(|file| block(layout, file, host, role, ranges, host_limit))
    };
    for (host, kind) in fat32.into_iter().chain(exfat).take(64) {
        let mut boot = [0; 4096];
        read(host, &mut boot[..512])?;
        let hidden = match kind {
            Kind::Fat32 => le32(&boot, 28),
            Kind::Exfat => u64::from_le_bytes(boot[64..72].try_into().expect("partition offset")),
        }
        .checked_mul(SECTOR)
        .filter(|&hidden| hidden != 0);
        if crate::probe(&boot) != Some(kind.name()) {
            continue;
        }
        let Ok(geometry) = Geometry::parse(&boot) else {
            continue;
        };
        let (size, fat, root) = (geometry.size, geometry.first, geometry.root_offset());
        let starts = volume_starts(
            layout,
            host_limit,
            ranges,
            partitions,
            &mbrs,
            size..=size.saturating_add(SLACK),
            hidden,
        );
        if starts.is_empty() {
            continue;
        }
        let roots = if kind == Kind::Exfat {
            let key = (geometry.units.div_ceil(8), geometry.unit);
            match root_cache.entry(key) {
                std::collections::btree_map::Entry::Occupied(entry) => entry.into_mut(),
                std::collections::btree_map::Entry::Vacant(entry) => {
                    entry.insert(find_roots(host_limit, ranges, read, key.0, key.1)?)
                }
            }
            .as_slice()
        } else {
            &[]
        };
        let [boot_source, fat_source, root_source] = kind.seed_sources();
        for (start, mbr) in starts {
            let Some(boot) = place(start, host, boot_source) else {
                continue;
            };
            let fat_seeds = fats
                .iter()
                .filter_map(|&host| place(start.checked_add(fat)?, host, fat_source));
            let root_seeds = roots
                .iter()
                .filter_map(|&host| place(start.checked_add(root)?, host, root_source));
            let roots = std::iter::once(None)
                .chain(root_seeds.map(Some))
                .collect::<Vec<_>>();
            let mut seeds = Vec::new();
            for fat in std::iter::once(None).chain(fat_seeds.map(Some)) {
                for root in &roots {
                    seeds.push(
                        mbr.iter()
                            .chain(std::iter::once(&boot))
                            .chain(fat.iter())
                            .chain(root.iter())
                            .cloned()
                            .collect(),
                    );
                }
            }
            candidates.push(Candidate {
                fs: kind.name(),
                host,
                volume: start,
                size,
                seeds,
                unchecked_metadata: false,
            });
        }
    }
    Ok(candidates)
}

fn find_roots(
    size: u64,
    ranges: &[(u64, u64)],
    read: &mut Reader<'_>,
    bitmap_len: u64,
    cluster: u64,
) -> io::Result<Vec<u64>> {
    let mut hits: [Vec<u64>; 8] = Default::default();
    let mut counts = [0; 8];
    let needle = bitmap_len.to_le_bytes();
    sectors(size, ranges, read, |host, raw| {
        for (index, entry) in raw[..256].as_chunks::<32>().0.iter().enumerate() {
            if counts[index] < 50 && entry[24..] == needle {
                counts[index] += 1;
                if entry[0] == 0x81 && matches!(host % cluster, 0 | 512) {
                    hits[index].push(host);
                }
            }
        }
    })?;
    Ok(hits.into_iter().flatten().take(4).collect())
}

pub(super) fn sectors(
    size: u64,
    ranges: &[(u64, u64)],
    read: &mut Reader<'_>,
    mut visit: impl FnMut(u64, &[u8]),
) -> io::Result<()> {
    let mut buffer = Vec::new();
    for &(start, length) in ranges {
        let Some(mut offset) = start.checked_next_multiple_of(SECTOR) else {
            continue;
        };
        let end = size.min(start.saturating_add(length));
        while let Some(length) = end.checked_sub(offset).filter(|&length| length >= SECTOR) {
            let length = WINDOW.min(length) / SECTOR * SECTOR;
            buffer.resize(length as usize, 0);
            read(offset, &mut buffer)?;
            for (index, raw) in buffer.as_chunks::<512>().0.iter().enumerate() {
                visit(offset + index as u64 * SECTOR, raw);
            }
            offset += length;
        }
    }
    Ok(())
}

fn le32(raw: &[u8], offset: usize) -> u64 {
    u32::from_le_bytes(raw[offset..offset + 4].try_into().expect("sector field")).into()
}
