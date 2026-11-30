// SPDX-License-Identifier: GPL-3.0-or-later
//! Counterfeit-capacity detection on a read-only image.
use crate::{ntfs, recovered::Reader, refs};
use amanecer_io::ByteSource;
use std::{collections::BTreeSet, io};

const MIB: u64 = 1 << 20;
const GIB: u64 = 1 << 30;

pub struct Report {
    pub real_capacity: Option<u64>,
    pub mode: &'static str,
    pub evidence: Vec<String>,
}

pub fn detect(
    size: u64,
    allocated: &[(u64, u64)],
    sample: usize,
    probes: u64,
    read: &mut Reader<'_>,
) -> io::Result<Report> {
    detect_with_allocation(size, sample, probes, read, |edge| {
        allocated.iter().fold(0u64, |sum, &(offset, length)| {
            sum.saturating_add(
                offset
                    .saturating_add(length)
                    .saturating_sub(offset.max(edge)),
            )
        })
    })
}

/// Locate the selected host volume and apply the same sampling as the Python command.
pub fn detect_host(image: &mut impl ByteSource, offset: Option<i64>) -> io::Result<Report> {
    let size = image.len();
    let allocation = host_allocation(image, offset)?;
    detect_with_allocation(
        size,
        64 * 1024,
        512,
        &mut |offset, bytes| image.read_at(offset, bytes),
        |edge| allocation.beyond(edge),
    )
}

fn detect_with_allocation(
    size: u64,
    sample: usize,
    probes: u64,
    read: &mut Reader<'_>,
    allocated_beyond: impl FnOnce(u64) -> u64,
) -> io::Result<Report> {
    if !(1..=16 << 20).contains(&sample) || probes == 0 {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "unsupported capacity sampling geometry",
        ));
    }
    let mut report = Report {
        real_capacity: None,
        mode: "genuine",
        evidence: Vec::new(),
    };
    let mut periods = BTreeSet::new();
    let mut period = 64 * MIB;
    while period < size {
        periods.insert(period);
        let Some(next) = period.checked_mul(2) else {
            break;
        };
        period = next;
    }
    for scale in [2, 4, 8, 16, 32, 64, 128, 256, 512] {
        for factor in [1_000_000_000f64 / GIB as f64, 0.93, 0.95] {
            let period = ((scale as f64 * GIB as f64 * factor) as u64 / MIB) * MIB;
            if period > 0 && period < size {
                periods.insert(period);
            }
        }
    }
    let mut a = vec![0; sample];
    let mut b = vec![0; sample];
    let sample = sample as u64;
    for period in periods {
        let step = sample.max((size - period) / probes);
        let (mut tested, mut same) = (0, 0);
        for offset in (period..size.saturating_sub(sample)).step_by(stride(step)) {
            read(offset, &mut a)?;
            if constant(&a) {
                continue;
            }
            read(offset - period, &mut b)?;
            tested += 1;
            same += u64::from(a == b);
        }
        if tested >= 8 && same as f64 / tested as f64 > 0.9 {
            report.real_capacity = Some(period);
            report.mode = "wrap";
            let mib = period / MIB;
            report.evidence.push(format!("{same}/{tested} non-constant probes beyond {mib} MiB repeat the data {mib} MiB lower"));
            return Ok(report);
        }
    }

    let mut last = 0;
    let step = sample.max(size / probes.saturating_mul(8));
    for offset in (0..size).step_by(stride(step)) {
        read(offset, &mut a)?;
        if !constant(&a) {
            last = offset.saturating_add(sample);
        }
    }
    if last >= size.saturating_sub(step) {
        return Ok(report);
    }
    let lo = last.saturating_sub(step) / MIB * MIB;
    let hi = size.min(last.saturating_add(step));
    let mut edge = lo;
    a.resize(MIB as usize, 0);
    for offset in (lo..hi).step_by(MIB as usize) {
        read(offset, &mut a)?;
        if !constant(&a) {
            edge = offset.saturating_add(MIB);
        }
    }

    let trailing_allocated = allocated_beyond(edge);
    if trailing_allocated > 16 * MIB {
        report.real_capacity = Some(edge);
        report.mode = "discard";
        report.evidence.push(format!(
            "{:.0} MiB marked allocated by the file system lies beyond {} MiB, where every sample reads constant",
            trailing_allocated as f64 / MIB as f64, edge / MIB
        ));
    } else {
        report.mode = "unknown";
        report.evidence.push(format!(
            "data ends at {} MiB; the last {:.0} MiB read constant. Consistent with unused space or with a discarding fake drive",
            edge / MIB, (size as f64 - edge as f64) / MIB as f64
        ));
    }
    Ok(report)
}

enum HostAllocation {
    Unavailable,
    Ntfs {
        base: u64,
        unit: u64,
        clusters: u64,
        end: u64,
        bitmap: Option<Vec<u8>>,
    },
    Refs {
        base: u64,
        end: u64,
        free: Vec<(u64, u64)>,
    },
}

impl HostAllocation {
    fn beyond(&self, edge: u64) -> u64 {
        match self {
            Self::Unavailable => 0,
            Self::Ntfs {
                base,
                unit,
                clusters,
                end,
                bitmap,
            } => {
                let start = (*base).max(edge);
                let Some(bitmap) = bitmap else {
                    return end.saturating_sub(start);
                };
                // NTFS free extents cover whole clusters. The reference includes
                // any remaining sectors described by the boot in the complement.
                let cluster_end = base.saturating_add(clusters * unit);
                let mut limit = (*clusters).min(bitmap.len() as u64 * 8);
                let tail_start = if cluster_end > *end && limit == *clusters {
                    // The complement clips its final allocated range at the image
                    // boundary, even if the host boot advertises a larger volume.
                    limit = last_free_bit(bitmap, limit).map_or(0, |cluster| cluster + 1);
                    base.saturating_add(limit * unit)
                } else {
                    cluster_end
                };
                let tail = end.saturating_sub(tail_start.max(start));
                let cluster = (start - base) / unit;
                if cluster >= limit {
                    return tail;
                }
                let first = bitmap[(cluster / 8) as usize] >> (cluster % 8) & 1;
                let first_length = if first != 0 {
                    unit - (start - base) % unit
                } else {
                    0
                };
                let remaining = count_bits(bitmap, cluster + 1, limit);
                first_length + remaining * unit + tail
            }
            Self::Refs { base, end, free } => {
                let mut pos = *base;
                let mut allocated = 0u64;
                for &(offset, length) in free {
                    allocated = allocated.saturating_add(offset.saturating_sub(pos.max(edge)));
                    pos = pos.max(offset.saturating_add(length));
                }
                allocated.saturating_add(end.saturating_sub(pos.max(edge)))
            }
        }
    }
}

fn last_free_bit(bitmap: &[u8], len: u64) -> Option<u64> {
    let full = (len / 8) as usize;
    if !len.is_multiple_of(8) {
        let free = !bitmap[full] & ((1 << (len % 8)) - 1);
        if free != 0 {
            return Some(full as u64 * 8 + u64::from(free.ilog2()));
        }
    }
    let i = bitmap[..full].iter().rposition(|&byte| byte != 0xFF)?;
    Some(i as u64 * 8 + u64::from((!bitmap[i]).ilog2()))
}

fn count_bits(bitmap: &[u8], from: u64, to: u64) -> u64 {
    let full_start = from.div_ceil(8);
    let full_end = to / 8;
    let set = |bit: u64| u64::from(bitmap[(bit / 8) as usize] >> (bit % 8) & 1);
    if full_start >= full_end {
        return (from..to).map(set).sum();
    }
    (from..full_start * 8).map(set).sum::<u64>()
        + bitmap[full_start as usize..full_end as usize]
            .iter()
            .map(|byte| u64::from(byte.count_ones()))
            .sum::<u64>()
        + (full_end * 8..to).map(set).sum::<u64>()
}

fn host_allocation(
    image: &mut impl ByteSource,
    selected: Option<i64>,
) -> io::Result<HostAllocation> {
    use ntfs::volume::{Boot, Volume};
    let size = image.len();
    let mut sector = [0; 512];
    let mut parts = Vec::new();
    if selected.is_none() {
        image.read_at(0, &mut sector)?;
        if sector[510..512] == *b"\x55\xaa" && Boot::parse(&sector).is_none() {
            parts = crate::partitions(image)?.partitions;
        }
    }
    let mut read = |offset, bytes: &mut [u8]| image.read_at(offset, bytes);
    let mut ntfs_bases = Vec::new();
    if let Some(selected) = selected {
        ntfs_bases.extend(u64::try_from(selected));
    } else {
        ntfs_bases.extend(
            parts
                .iter()
                .filter(|part| {
                    matches!(part.kind.as_str(), "0x07" | "0x27" | "basic data")
                        && part.offset < size
                })
                .map(|part| part.offset),
        );
        if ntfs_bases.is_empty() {
            ntfs_bases.push(0);
        }
    }
    let mut ntfs = ntfs_bases
        .iter()
        .find_map(|&base| Volume::open(&mut read, base).ok());
    if ntfs.is_none() && size >= 512 {
        let last = size - 512;
        read(last, &mut sector)?;
        ntfs = Boot::parse(&sector).and_then(|boot| {
            let volume_size = boot.total_sectors.checked_mul(boot.sector as u64)?;
            let base = last.checked_sub(volume_size)?;
            Volume::open_with_boot(&mut read, base, boot).ok()
        });
    }
    if let Some(volume) = ntfs {
        let unit = volume.layout.cluster;
        let base = volume.layout.volume_offset;
        let end = base
            .saturating_add(volume.boot.total_sectors * volume.boot.sector as u64)
            .min(size);
        return Ok(HostAllocation::Ntfs {
            base,
            unit,
            clusters: volume.boot.clusters(),
            end,
            bitmap: volume.allocation_bitmap(&mut read)?,
        });
    }
    let refs_bases = if selected.is_some() {
        ntfs_bases
    } else {
        std::iter::once(0)
            .chain(
                parts
                    .iter()
                    .map(|part| part.offset)
                    .filter(|&offset| offset != 0 && offset < size),
            )
            .collect()
    };
    for base in refs_bases {
        read(base, &mut sector)?;
        if refs::probe(&sector) {
            if let Ok(volume) = refs::Volume::open(&mut read, base, size) {
                let mut free = volume.allocation_free_extents(&mut read)?;
                free.sort_unstable();
                let volume_size = crate::le64(&sector, 24) * u64::from(crate::le32(&sector, 32));
                return Ok(HostAllocation::Refs {
                    base,
                    end: (base + volume_size).min(size),
                    free,
                });
            }
            break;
        }
    }
    Ok(HostAllocation::Unavailable)
}

fn stride(step: u64) -> usize {
    usize::try_from(step).unwrap_or(usize::MAX)
}

fn constant(data: &[u8]) -> bool {
    let (words, tail) = data.as_chunks::<8>();
    let first = data[0];
    let word = u64::from_ne_bytes([first; 8]);
    words.iter().all(|v| u64::from_ne_bytes(*v) == word) && tail.iter().all(|&v| v == first)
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
            if let Some(bytes) = self.0.get(offset as usize..) {
                let length = out.len().min(bytes.len());
                out[..length].copy_from_slice(&bytes[..length]);
            }
            Ok(())
        }
    }

    #[test]
    fn ntfs_backup_boot_recovers_base_even_with_explicit_wrong_offset() {
        let base = 1 << 20;
        let span = 512 * 128;
        let mut disk = Disk(vec![0; base + span + 512]);
        let boot = &mut disk.0[base + span..];
        boot[3..11].copy_from_slice(b"NTFS    ");
        boot[11..13].copy_from_slice(&512u16.to_le_bytes());
        boot[13] = 8;
        boot[40..48].copy_from_slice(&128u64.to_le_bytes());
        boot[48..56].copy_from_slice(&1u64.to_le_bytes());
        boot[64] = 246;
        boot[68] = 1;
        boot[510..512].copy_from_slice(b"\x55\xaa");
        for selected in [None, Some(2048)] {
            let result = host_allocation(&mut disk, selected).unwrap();
            assert!(
                matches!(result, HostAllocation::Ntfs { base: found, .. } if found == base as u64)
            );
            assert_eq!(result.beyond((base + 512) as u64), (span - 512) as u64);
        }
    }

    #[test]
    fn ntfs_bitmap_clips_the_final_extent_and_counts_partial_clusters() {
        let allocation = HostAllocation::Ntfs {
            base: 4096,
            unit: 4096,
            clusters: 11,
            end: 4096 + 9 * 4096 + 1024,
            // Four allocated clusters, then the final allocated extent begins at cluster 7.
            bitmap: Some(vec![0b1000_1111, 0b0000_0111]),
        };
        assert_eq!(allocation.beyond(4096 + 2 * 4096 + 512), 4 * 4096 + 512);
    }
}
