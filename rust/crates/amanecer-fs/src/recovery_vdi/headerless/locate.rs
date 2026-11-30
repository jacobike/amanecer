// SPDX-License-Identifier: GPL-3.0-or-later
//! Score non-NTFS volumes for recovery without a container block table.

use super::{guest_locator, mib, seed, ByteSource, Extent, Layout, Options, PlacementOptions, MIB};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    io,
};

pub(super) fn guests(
    source: &mut impl ByteSource,
    options: &Options<'_>,
    messages: &mut Vec<String>,
) -> io::Result<Vec<(Layout, Vec<Extent>)>> {
    let size = if options.free.is_empty() {
        options
            .host_limit
            .unwrap_or_else(|| source.len())
            .min(source.len())
    } else {
        source.len()
    };
    let all = [(0, size)];
    let free = if options.free.is_empty() {
        &all[..]
    } else {
        options.free
    };
    let mut read = |offset, bytes: &mut [u8]| source.read_at(offset, bytes);
    let gpts = guest_locator::gpt_candidates(size, free, &mut read)?;
    let partitions = gpts
        .iter()
        .map(|(gpt, length)| (gpt.partition_offset, *length))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect::<Vec<_>>();
    let temporary = identity(1 << 46, 0, 0, "fat32", 1 << 16);
    let mut candidates = seed::ext::locate(size, free, &partitions, &temporary, &mut read)?;
    candidates.extend(seed::xfs::locate(
        size,
        free,
        &partitions,
        &temporary,
        &mut read,
    )?);
    candidates.extend(seed::fat::locate(
        size,
        free,
        &partitions,
        &temporary,
        &mut read,
    )?);

    let mut groups: Vec<seed::Candidate> = Vec::new();
    let mut by_key = HashMap::new();
    for candidate in candidates {
        if options.excluded.contains(&candidate.host) {
            continue;
        }
        let key = (candidate.fs, candidate.host, candidate.volume);
        let index = *by_key.entry(key).or_insert(groups.len());
        if index == groups.len() {
            groups.push(candidate);
        } else {
            groups[index].seeds.extend(candidate.seeds);
        }
    }
    let place = PlacementOptions {
        host_free: options.free,
        cluster: options.cluster,
        parent: None,
        exclude: &[],
    };
    let mut out = Vec::new();
    for candidate in groups {
        let seed::Candidate {
            fs,
            host,
            volume,
            size,
            seeds,
            unchecked_metadata,
        } = candidate;
        if matches!(fs, "fat32" | "exfat")
            && [6 * 512, 12 * 512].into_iter().any(|delta| {
                host.checked_sub(delta)
                    .is_some_and(|host| by_key.contains_key(&(fs, host, volume)))
            })
        {
            continue;
        }
        let gpt = gpts.iter().find_map(|(gpt, length)| {
            (gpt.partition_offset == volume && (size..=size.saturating_add(MIB)).contains(length))
                .then(|| {
                    u64::try_from(gpt.host)
                        .ok()
                        .map(|host| (gpt.disk_size, host))
                })
                .flatten()
        });
        let Some(vsize) = gpt.map(|(size, _)| size).or_else(|| {
            volume
                .checked_add(size)?
                .checked_next_multiple_of(MIB)?
                .checked_add(MIB)
        }) else {
            continue;
        };
        let mut layout = identity(vsize, volume, host, fs, MIB);
        layout.unchecked_metadata = unchecked_metadata;
        layout.host_limit = options.host_limit;
        let gpt = gpt.map(|(_, host)| Extent {
            file: 0,
            length: 1024,
            host: Some(host),
            source: "seed-gpt",
            weight: 0.5,
        });
        let mut seen = BTreeSet::new();
        let mut best = None;
        for mut seeds in seeds
            .into_iter()
            .filter(|seeds| {
                seen.insert(
                    seeds
                        .iter()
                        .map(|seed| (seed.file, seed.length, seed.host, seed.source))
                        .collect::<Vec<_>>(),
                )
            })
            .take(32)
        {
            seeds.extend(gpt.clone());
            let map = seed::with_seeds(Vec::new(), &seeds, &[]);
            let score = seed::score(source, &layout, &map, &place)?;
            if score > 0. && best.as_ref().is_none_or(|(prior, _)| score > *prior) {
                best = Some((score, seeds));
            }
        }
        if let Some((score, seeds)) = best {
            let (name, primary, offset) = super::fs_metadata(fs);
            messages.push(format!(
                "guest {name} volume: {primary} at host {:.3} MiB, virtual offset {:.3} MiB, seeds confirmed by anchors (score {score:.1})",
                mib(host + offset), mib(volume),
            ));
            out.push((score, layout, seeds));
        }
    }
    out.sort_by(|(a, _, _), (b, _, _)| b.total_cmp(a));
    Ok(out
        .into_iter()
        .take(8)
        .map(|(_, layout, seeds)| (layout, seeds))
        .collect())
}

fn identity(size: u64, volume: u64, host: u64, fs: &'static str, block_size: u64) -> Layout {
    Layout {
        virtual_size: size,
        file_size: size,
        volume,
        block_size,
        block_used: None,
        mft_host: None,
        unchecked_metadata: false,
        host_limit: None,
        fs,
        anchor: host,
        dense: false,
        bitmaps: false,
        blocks: BTreeMap::new(),
        absent: Default::default(),
    }
}
