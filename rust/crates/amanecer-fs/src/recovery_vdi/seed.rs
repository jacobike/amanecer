// SPDX-License-Identifier: GPL-3.0-or-later
//! Locate a file-system guest whose container blocks were written out of order.

use super::{
    file_ranges, fragment_end, free_at, mib, overflow, with_known, AnchorSet, Extent, Offset,
    PlacementOptions, PlainLayout,
};
use crate::{
    guest_locator,
    ntfs::{self, volume::Boot},
    recovered::Reader,
};
use amanecer_io::ByteSource;
use std::{
    collections::{BTreeMap, BTreeSet},
    io,
    ops::RangeInclusive,
};

pub(super) mod ext;
pub(super) mod fat;
pub(super) mod xfs;

pub(super) struct Candidate {
    pub fs: &'static str,
    pub host: u64,
    pub volume: u64,
    pub size: u64,
    pub seeds: Vec<Vec<Extent>>,
    pub unchecked_metadata: bool,
}

pub(super) struct MbrPartition {
    start: u64,
    len: u64,
    host: u64,
    index: usize,
}

pub(super) fn mbr_entries(host: u64, boot: &[u8], out: &mut Vec<MbrPartition>) {
    if boot[510..] != [0x55, 0xaa] {
        return;
    }
    for (index, row) in boot[446..510].as_chunks::<16>().0.iter().enumerate() {
        let sectors = |offset| {
            u64::from(u32::from_le_bytes(
                row[offset..offset + 4]
                    .try_into()
                    .expect("MBR sector field"),
            )) * 512
        };
        let (start, len) = (sectors(8), sectors(12));
        if matches!(row[0], 0 | 0x80) && row[4] != 0 && start != 0 && len != 0 {
            out.push(MbrPartition {
                host,
                index,
                start,
                len,
            });
        }
    }
}

pub(super) fn scan_mbrs(
    host_limit: u64,
    ranges: &[(u64, u64)],
    read: &mut Reader<'_>,
) -> io::Result<Vec<MbrPartition>> {
    let mut out = Vec::new();
    let mut count = 0;
    fat::sectors(host_limit, ranges, read, |host, boot| {
        if boot[510..] == [0x55, 0xaa] && count < 100_000 {
            mbr_entries(host, boot, &mut out);
            count += 1;
        }
    })?;
    Ok(out)
}

pub(super) fn volume_starts(
    layout: &impl PlainLayout,
    host_limit: u64,
    ranges: &[(u64, u64)],
    partitions: &[(u64, u64)],
    mbrs: &[MbrPartition],
    sizes: RangeInclusive<u64>,
    hidden: Option<u64>,
) -> Vec<(u64, Option<Extent>)> {
    let allowed = |start, len| sizes.contains(&len) && hidden.is_none_or(|hidden| hidden == start);
    if !partitions.is_empty() {
        return partitions
            .iter()
            .filter(|&&(start, len)| allowed(start, len))
            .map(|&(start, _)| (start, None))
            .collect();
    }
    let mut starts = Vec::new();
    if let Some(file) = layout.file_offset(0) {
        let mut mbrs = mbrs
            .iter()
            .filter(|mbr| allowed(mbr.start, mbr.len))
            .collect::<Vec<_>>();
        if !layout.guest_mode().is_some_and(|mode| mode.identity) {
            mbrs.sort_by_key(|mbr| (mbr.len, mbr.index));
        }
        starts.extend(mbrs.into_iter().filter_map(|mbr| {
            block(layout, file, mbr.host, "seed-mbr", ranges, host_limit)
                .map(|seed| (mbr.start, Some(seed)))
        }));
    }
    starts.extend(hidden.map(|start| (start, None)));
    starts.push((0, None));
    starts
}

const MAX_BOOT_HITS: usize = 1024;
const MAX_MFT_HITS: usize = 4096;
const MAX_TRIALS: usize = 1024;

pub(super) fn locate(
    source: &mut impl ByteSource,
    layout: &impl PlainLayout,
    original: &Extent,
    base: Vec<Extent>,
    host_limit: u64,
    options: &PlacementOptions<'_>,
    messages: &mut Vec<String>,
) -> io::Result<Option<Vec<Extent>>> {
    let size = source.len();
    let all = [(0, host_limit)];
    let host_free = if options.host_free.is_empty() {
        &all
    } else {
        options.host_free
    };
    let mut read = |offset, out: &mut [u8]| source.read_at(offset, out);
    let mut fixed = Vec::new();
    let mut partitions = Vec::new();
    if let Some(file) = layout.file_offset(512) {
        let mut hit = None;
        for (gpt, len) in guest_locator::gpt_candidates(size, host_free, &mut read)? {
            if gpt.disk_size != layout.virtual_size() {
                continue;
            }
            if hit.is_none() {
                hit = u64::try_from(gpt.host + 512).ok();
            }
            if hit == u64::try_from(gpt.host + 512).ok() {
                partitions.push((gpt.partition_offset, len));
            }
        }
        if let Some(host) = hit {
            if let Some(seed) = block(
                layout,
                file,
                host,
                "seed-gpt",
                options.host_free,
                host_limit,
            ) {
                fixed.push(seed);
            }
        }
    }

    let mut boots = Vec::new();
    let mut seen_boots = BTreeSet::new();
    guest_locator::scan(
        size,
        host_free,
        b"\xeb\x52\x90NTFS    ",
        &mut read,
        |host, read| {
            if boots.len() >= MAX_BOOT_HITS || seen_boots.contains(&host) {
                return Ok(());
            }
            let mut bytes = [0; 512];
            read(host, &mut bytes)?;
            if let Some(boot) = Boot::parse(&bytes) {
                seen_boots.insert(host);
                let hidden = u64::from(u32::from_le_bytes(
                    bytes[28..32].try_into().expect("NTFS hidden sectors"),
                )) * 512;
                boots.push((host, hidden, boot));
            }
            Ok(())
        },
    )?;
    let mut mfts = Vec::new();
    if !boots.is_empty() {
        let mut seen_mfts = BTreeSet::new();
        guest_locator::scan(size, host_free, b"FILE", &mut read, |host, read| {
            if mfts.len() >= MAX_MFT_HITS || !host.is_multiple_of(1024) || seen_mfts.contains(&host)
            {
                return Ok(());
            }
            let mut prefix = [0; 48];
            read(host, &mut prefix)?;
            if prefix[44..48] == [0; 4] {
                seen_mfts.insert(host);
                mfts.push(host);
            }
            Ok(())
        })?;
    }

    let baseline = with_seeds(base.clone(), &fixed, options.exclude);
    let baseline_score = score(source, layout, &baseline, options)?;
    let mut best = BTreeMap::<u64, (f64, Vec<Extent>)>::new();
    let mut trials = 0;
    for (host, hidden, boot) in boots {
        let cluster = boot.sector as u64 * boot.sectors_per_cluster;
        let Some(bytes) = boot.total_sectors.checked_mul(boot.sector as u64) else {
            continue;
        };
        if bytes == 0 {
            continue;
        }
        let volumes = if partitions.is_empty() {
            (hidden > 0 && hidden < layout.virtual_size())
                .then_some(hidden)
                .into_iter()
                .collect()
        } else {
            partitions
                .iter()
                .filter(|&&(offset, len)| {
                    (hidden == 0 || offset == hidden)
                        && (bytes..=bytes.saturating_add(2 * cluster)).contains(&len)
                })
                .map(|&(offset, _)| offset)
                .collect::<Vec<_>>()
        };
        for volume in volumes {
            let Some(mft_file) = boot
                .mft_lcn
                .checked_mul(cluster)
                .and_then(|pos| volume.checked_add(pos))
                .and_then(|pos| layout.file_offset(pos))
            else {
                continue;
            };
            for (boot_pos, role) in [
                (Some(volume), "seed-ntfs-boot"),
                (volume.checked_add(bytes), "seed-ntfs-backup-boot"),
            ] {
                let Some(boot_extent) =
                    boot_pos
                        .and_then(|pos| layout.file_offset(pos))
                        .and_then(|file| {
                            block(layout, file, host, role, options.host_free, host_limit)
                        })
                else {
                    continue;
                };
                for &mft in &mfts {
                    if trials >= MAX_TRIALS {
                        break;
                    }
                    if !mft_matches(source, mft, &boot)? {
                        continue;
                    }
                    let Some(mft_extent) = block(
                        layout,
                        mft_file,
                        mft,
                        "seed-mft",
                        options.host_free,
                        host_limit,
                    ) else {
                        continue;
                    };
                    let seeds = vec![boot_extent.clone(), mft_extent];
                    let map = with_seeds(baseline.clone(), &seeds, options.exclude);
                    let added = score(source, layout, &map, options)? - baseline_score;
                    trials += 1;
                    if added > 0. && best.get(&volume).is_none_or(|(prior, _)| added > *prior) {
                        best.insert(volume, (added, seeds));
                    }
                }
            }
        }
    }
    let mut read = |offset, bytes: &mut [u8]| source.read_at(offset, bytes);
    let mut candidates = ext::locate(host_limit, host_free, &partitions, layout, &mut read)?;
    candidates.extend(xfs::locate(
        host_limit,
        host_free,
        &partitions,
        layout,
        &mut read,
    )?);
    candidates.extend(fat::locate(
        host_limit,
        host_free,
        &partitions,
        layout,
        &mut read,
    )?);
    for candidate in candidates {
        for seeds in candidate.seeds {
            let map = with_seeds(baseline.clone(), &seeds, options.exclude);
            let added = score(source, layout, &map, options)? - baseline_score;
            if added > 0.
                && best
                    .get(&candidate.volume)
                    .is_none_or(|(prior, _)| added > *prior)
            {
                best.insert(candidate.volume, (added, seeds));
            }
        }
    }
    fixed.extend(best.into_values().flat_map(|(_, seeds)| seeds));
    let mut trial = base;
    for seed in fixed {
        let host = seed.host.expect("seed is mapped");
        if seed_allowed(&trial, &seed, options.exclude) {
            messages.push(format!(
                "seed: file [{:.3}, {:.3}) MiB at host {:.3} MiB via {}",
                mib(seed.file),
                mib(seed.end()),
                mib(host),
                seed.source
            ));
            trial = with_known(trial, std::slice::from_ref(&seed));
        }
    }
    let evidence = AnchorSet::gather(source, layout, &trial, options.parent)?;
    if evidence.anchors.is_empty() || evidence.volumes.is_empty() {
        return Ok(None);
    }
    let Some(header_index) = trial.iter().position(|row| row.source == "header-fragment") else {
        return Ok(None);
    };
    let header = trial.remove(header_index);
    let start = header.end();
    let mut end = fragment_end(&evidence, source, original, options.cluster)?;
    if let Some(next) = trial.iter().find(|row| row.file >= start) {
        end = end.min(next.file);
    }
    let host = original.host.expect("header is mapped");
    let mut fixed = start;
    for anchor in evidence
        .specific(&(start..end))
        .filter(|anchor| !anchor.weak())
    {
        if anchor.check(source, Offset::from(host) + Offset::from(anchor.file))? == Some(true) {
            let end = anchor
                .file
                .checked_add(anchor.length as u64)
                .and_then(|pos| pos.checked_next_multiple_of(options.cluster))
                .ok_or_else(overflow)?;
            fixed = fixed.max(end);
        }
    }
    fixed = fixed.min(end.max(start));
    let mut rows = vec![Extent {
        length: fixed,
        ..header.clone()
    }];
    if end > fixed {
        rows.push(Extent {
            file: fixed,
            length: end - fixed,
            host: Some(host.checked_add(fixed).ok_or_else(overflow)?),
            source: "continuation",
            weight: 0.5,
        });
    }
    Ok(Some(with_known(trial, &rows)))
}

fn block(
    layout: &impl PlainLayout,
    file: u64,
    host: u64,
    source: &'static str,
    free: &[(u64, u64)],
    host_limit: u64,
) -> Option<Extent> {
    let length = layout.block_size();
    let start = if layout.guest_mode().is_some_and(|mode| mode.identity) {
        file / length * length
    } else {
        layout
            .blocks()
            .values()
            .copied()
            .find(|&start| start <= file && file - start < length)
            .unwrap_or(file)
    };
    let (lo, hi) = free_at(free, host).map_or((0, host_limit), |(start, len)| (start, start + len));
    let end = start
        .checked_add(length)?
        .min(file.checked_add(hi.checked_sub(host)?)?)
        .min(layout.file_size());
    let start = start.max(file.saturating_sub(host.saturating_sub(lo)));
    (start < end).then(|| Extent {
        file: start,
        length: end - start,
        host: Some(host - (file - start)),
        source,
        weight: 0.5,
    })
}

fn mft_matches(source: &mut impl ByteSource, host: u64, boot: &Boot) -> io::Result<bool> {
    let mut bytes = vec![0; boot.record_size];
    source.read_at(host, &mut bytes)?;
    let record = ntfs::parse_record(&bytes, boot.sector).ok().flatten();
    let first = record
        .as_ref()
        .and_then(|record| {
            record.attributes.iter().find(|attribute| {
                attribute.kind == 0x80 && attribute.name.is_empty() && !attribute.resident
            })
        })
        .and_then(|attribute| attribute.runs.first())
        .and_then(|&(_, lcn)| lcn)
        .and_then(|lcn| u64::try_from(lcn).ok());
    Ok(first == Some(boot.mft_lcn))
}

fn seed_allowed(map: &[Extent], seed: &Extent, exclude: &[(u64, u64)]) -> bool {
    let host = seed.host.expect("seed is mapped");
    let span = host..host + seed.length;
    !map.iter().any(|row| row.overlaps_host(&span))
        && !exclude
            .iter()
            .any(|&(start, len)| start < span.end && span.start < start.saturating_add(len))
}

pub(super) fn with_seeds(
    mut map: Vec<Extent>,
    seeds: &[Extent],
    exclude: &[(u64, u64)],
) -> Vec<Extent> {
    for seed in seeds {
        if seed_allowed(&map, seed, exclude) {
            map = with_known(map, std::slice::from_ref(seed));
        }
    }
    map
}

pub(super) fn score<L: PlainLayout>(
    source: &mut impl ByteSource,
    layout: &L,
    map: &[Extent],
    options: &PlacementOptions<'_>,
) -> io::Result<f64> {
    let evidence = AnchorSet::gather(source, layout, map, options.parent)?;
    let (mut strong, mut weak) = (0., 0.);
    for anchor in evidence.specific(&(0..layout.file_size())) {
        let host = file_ranges(map, anchor.file, anchor.file + 1)
            .next()
            .and_then(|(_, host)| host);
        if let Some(host) = host {
            let score = match anchor.check(source, Offset::from(host))? {
                Some(true) => anchor.weight,
                Some(false) => -anchor.weight,
                None => 0.,
            };
            if anchor.weak() {
                weak += score;
            } else {
                strong += score;
            }
        }
    }
    Ok(strong + weak.min(2.))
}
