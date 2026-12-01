// SPDX-License-Identifier: GPL-3.0-or-later
use super::MIB;
use crate::{ext, fat, ntfs::volume::Volume, probe, recovered::Reader, xfs};
use amanecer_io::ByteSource;
use std::io;

pub struct SearchRanges {
    pub cluster: u64,
    pub runs: Vec<(u64, u64)>,
    pub messages: Vec<String>,
}

struct VolumeInfo {
    /// As the volume states it. A damaged size field can exceed any disk.
    length: u128,
    origin: u64,
    units: u64,
    cluster: u64,
    bitmap: Option<Vec<u8>>,
}

impl VolumeInfo {
    fn free(&self) -> Option<Vec<(u64, u64)>> {
        let bitmap = self.bitmap.as_deref()?;
        Some(
            free_runs(bitmap, self.units)
                .into_iter()
                .map(|(start, length)| {
                    (
                        self.origin
                            .saturating_add(start.saturating_mul(self.cluster)),
                        length.saturating_mul(self.cluster),
                    )
                })
                .collect(),
        )
    }
}

/// The selected guest's free space only. A missing or unreliable allocation
/// map yields the whole volume, as in guest carving in the reference CLI.
pub fn guest_unallocated(source: &mut impl ByteSource, base: u64) -> io::Result<SearchRanges> {
    let mut boot = [0; 4096];
    source.read_at(base, &mut boot)?;
    let kind = probe(&boot)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "no supported file system"))?;
    let mut read = |offset, bytes: &mut [u8]| source.read_at(offset, bytes);
    let volume = volume(&boot, base, kind, &mut read)?;
    let runs = volume
        .free()
        .unwrap_or_else(|| vec![(base, clip(volume.length))]);
    Ok(SearchRanges {
        cluster: volume.cluster,
        runs,
        messages: Vec::new(),
    })
}

fn volume(
    boot: &[u8; 4096],
    base: u64,
    kind: &str,
    read: &mut Reader<'_>,
) -> io::Result<VolumeInfo> {
    let invalid = || io::Error::new(io::ErrorKind::InvalidData, "invalid file-system geometry");
    match kind {
        "ntfs" => {
            let volume = Volume::open(read, base)?;
            let bitmap = volume
                .allocation(&mut &mut *read)?
                .map(|allocation| allocation.bits);
            Ok(VolumeInfo {
                length: volume
                    .boot
                    .total_sectors
                    .checked_mul(volume.boot.sector as u64)
                    .ok_or_else(invalid)?
                    .into(),
                origin: base,
                units: volume.boot.clusters(),
                cluster: volume.layout.cluster,
                bitmap,
            })
        }
        "ext4" => {
            let volume = ext::Volume::open(read, base)?;
            Ok(VolumeInfo {
                length: u128::from(volume.blocks) * u128::from(volume.block_size),
                origin: base,
                units: volume.blocks,
                cluster: volume.block_size,
                bitmap: Some(volume.allocation(read)?),
            })
        }
        "fat12" | "fat16" | "fat32" | "exfat" => {
            let volume = fat::Volume::open(read, base)?;
            let length = if kind == "exfat" {
                u128::from(u64::from_le_bytes(boot[72..80].try_into().unwrap())) << boot[108]
            } else {
                let short = u16::from_le_bytes(boot[19..21].try_into().unwrap());
                let sectors = if short == 0 {
                    u32::from_le_bytes(boot[32..36].try_into().unwrap())
                } else {
                    u32::from(short)
                };
                u128::from(sectors)
                    * u128::from(u16::from_le_bytes(boot[11..13].try_into().unwrap()))
            };
            Ok(VolumeInfo {
                length,
                origin: base.checked_add(volume.heap).ok_or_else(invalid)?,
                units: volume.units.into(),
                cluster: volume.unit,
                bitmap: Some(volume.allocation(read)?),
            })
        }
        "xfs" => {
            let volume = xfs::Volume::open(read, base)?;
            let blocks = u64::from_be_bytes(boot[8..16].try_into().unwrap());
            Ok(VolumeInfo {
                length: u128::from(blocks) * u128::from(volume.unit),
                origin: base,
                units: volume.units,
                cluster: volume.unit,
                bitmap: Some(volume.allocation(read)?),
            })
        }
        _ => Err(invalid()),
    }
}

pub fn unallocated(source: &mut impl ByteSource) -> io::Result<SearchRanges> {
    let size = source.len();
    let mut boot = [0; 4096];
    source.read_at(0, &mut boot)?;
    let mut candidates = Vec::new();
    if probe(&boot).is_some() {
        candidates.push(0);
    } else {
        let table = crate::partitions(source)?;
        for partition in table.partitions {
            if partition.offset < size
                && (table.scheme != "mbr"
                    || !matches!(partition.kind.as_str(), "0x05" | "0x0f" | "0x85" | "0xee"))
            {
                candidates.push(partition.offset);
            }
        }
    }
    let mut covered = Vec::new();
    let mut runs = Vec::new();
    let mut messages = Vec::new();
    let mut cluster = 512;
    let mut read_volume = false;
    for base in candidates {
        source.read_at(base, &mut boot)?;
        let Some(kind) = probe(&boot) else { continue };
        if !read_volume {
            cluster = 4096;
        }
        let mut read = |offset, bytes: &mut [u8]| source.read_at(offset, bytes);
        let info = match volume(&boot, base, kind, &mut read) {
            Ok(info) => info,
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::InvalidData | io::ErrorKind::Unsupported
                ) =>
            {
                continue
            }
            Err(error) => return Err(error),
        };
        read_volume = true;
        cluster = info.cluster;
        let volume_end = base.saturating_add(clip(info.length));
        if let Some(free) = info.free() {
            let available = free.iter().map(|&(_, n)| n).sum::<u64>() as f64;
            messages.push(format!(
                "volume {base:#x} ({kind}): {:.1} MiB unallocated of {:.1} MiB",
                available / MIB as f64,
                info.length as f64 / MIB as f64
            ));
            runs.extend(free);
        } else {
            messages.push(format!(
                "volume {base:#x}: allocation map not trustworthy; carving all of it"
            ));
            runs.push((base, clip(info.length)));
        }
        covered.push((base, volume_end));
    }
    covered.sort_unstable();
    let mut pos = 0;
    for (start, end) in covered {
        if start > pos {
            runs.push((pos, start - pos));
        }
        pos = pos.max(end);
    }
    if pos < size {
        runs.push((pos, size - pos));
    }
    runs.retain_mut(|(offset, length)| {
        *length = (*length).min(size.saturating_sub(*offset));
        *length > 0
    });
    runs.sort_unstable();
    Ok(SearchRanges {
        cluster,
        runs,
        messages,
    })
}

fn clip(length: u128) -> u64 {
    u64::try_from(length).unwrap_or(u64::MAX)
}

fn free_runs(bitmap: &[u8], units: u64) -> Vec<(u64, u64)> {
    let mut runs: Vec<(u64, u64)> = Vec::new();
    let mut add = |start, end| {
        if let Some((previous, length)) = runs
            .last_mut()
            .filter(|(previous, length)| *previous + *length == start)
        {
            *length = end - *previous;
        } else {
            runs.push((start, end - start));
        }
    };
    for (position, &byte) in bitmap.iter().take(units.div_ceil(8) as usize).enumerate() {
        let base = position as u64 * 8;
        let end = (base + 8).min(units);
        if byte == 0 {
            add(base, end);
        } else if byte != 255 {
            for i in base..end {
                if byte & (1 << (i - base)) == 0 {
                    add(i, i + 1);
                }
            }
        }
    }
    let tail = bitmap.len() as u64 * 8;
    if tail < units {
        add(tail, units);
    }
    runs
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Disk(Vec<u8>);

    impl ByteSource for Disk {
        fn len(&self) -> u64 {
            self.0.len() as u64
        }

        fn read_at(&mut self, offset: u64, out: &mut [u8]) -> io::Result<()> {
            out.fill(0);
            if let Some(rest) = self.0.get(offset.min(self.len()) as usize..) {
                let count = out.len().min(rest.len());
                out[..count].copy_from_slice(&rest[..count]);
            }
            Ok(())
        }
    }

    #[test]
    fn a_volume_that_states_an_impossible_size_is_still_covered() {
        // XFS: 4096-byte blocks, one group of 1024 blocks, and a block count of 2^64 - 1.
        let mut disk = Disk(vec![0; 1 << 20]);
        let boot = &mut disk.0;
        boot[..4].copy_from_slice(b"XFSB");
        boot[4..8].copy_from_slice(&4096u32.to_be_bytes());
        boot[8..16].copy_from_slice(&u64::MAX.to_be_bytes());
        boot[84..88].copy_from_slice(&1024u32.to_be_bytes());
        boot[88..92].copy_from_slice(&1u32.to_be_bytes());
        boot[102..108].copy_from_slice(&[2, 0, 1, 0, 0, 16]);
        boot[120] = 12;
        boot[123] = 4;
        boot[124] = 10;
        let found = unallocated(&mut disk).unwrap();
        // No free-space tree is readable, so every block counts as in use and nothing of the
        // volume is searched; the volume covers the rest of the disk.
        assert_eq!(found.cluster, 4096);
        assert!(found.runs.is_empty());
        assert_eq!(
            found.messages,
            ["volume 0x0 (xfs): 0.0 MiB unallocated of 72057594037927936.0 MiB"]
        );
        assert!(guest_unallocated(&mut disk, 0).unwrap().runs.is_empty());
    }
}
