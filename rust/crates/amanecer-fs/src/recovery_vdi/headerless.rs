// SPDX-License-Identifier: GPL-3.0-or-later
//! Reconstruct a file-system guest directly when the container's block table is lost.

use super::{
    assemble_placements, mib, overflow, read_file, seed, with_known, Anchor, AnchorSet, Extent,
    Initialized, ParentGuest, PlacementOptions, PlainLayout, Recovery,
};
use crate::{
    guest_locator,
    placement::{Fragment, Offset},
};
use amanecer_io::{
    vhdx_repair::{ciphertext, Examination},
    ByteSource,
};
use std::{
    collections::{BTreeMap, BTreeSet, HashSet},
    io,
    ops::Range,
};

const MIB: u64 = 1 << 20;
mod locate;

#[derive(Clone, Copy)]
pub(super) struct Mode {
    pub(super) identity: bool,
    pub(super) host_limit: Option<u64>,
    block: Option<u64>,
    bitmap: bool,
}

impl Mode {
    pub(super) fn more_candidates(
        self,
        source: &mut impl ByteSource,
        gap: &Range<u64>,
        map: &[Extent],
        evidence: &AnchorSet,
        proposed: &mut Vec<(Offset, &'static str)>,
        next_blocks: &mut HashSet<Offset>,
    ) -> io::Result<()> {
        if self.bitmap
            && self
                .block
                .is_some_and(|block| gap.start.is_multiple_of(block))
        {
            for (base, _) in proposed
                .iter_mut()
                .filter(|(_, why)| *why == "continuation")
            {
                if read_bitmap(source, *base + Offset::from(gap.start))? {
                    *base += 512;
                }
            }
        }
        if !self.identity {
            return Ok(());
        }
        let Some(previous) = map
            .iter()
            .filter(|row| row.host.is_some() && row.end() <= gap.start)
            .max_by_key(|row| row.end())
        else {
            return Ok(());
        };
        let mut seen: HashSet<_> = proposed.iter().map(|&(base, _)| base).collect();
        let first: Vec<_> = evidence.specific(gap).take(3).collect();
        let priors = [1 << 16, MIB, 2 * MIB, 32 * MIB];
        for &block in self
            .block
            .as_ref()
            .map_or(priors.as_slice(), std::slice::from_ref)
        {
            let end = previous
                .end()
                .checked_next_multiple_of(block)
                .ok_or_else(overflow)?;
            let host_end = Offset::from(previous.host.expect("mapped previous fragment"))
                + Offset::from(end - previous.file);
            for anchor in &first {
                let block_start = Offset::from(anchor.file / block * block);
                for delta in [0, 512] {
                    let base = host_end + delta - block_start;
                    if seen.insert(base) {
                        proposed.push((base, "next-block"));
                        next_blocks.insert(base);
                    }
                }
            }
        }
        Ok(())
    }

    pub(super) fn clip(
        self,
        pivot: Offset,
        bounds: Range<Offset>,
        base: Offset,
        map: &[Extent],
    ) -> Range<Offset> {
        let (mut lo, mut hi) = (bounds.start, bounds.end);
        if let Some(block) = self.block.map(Offset::from) {
            let start = pivot.div_euclid(block) * block;
            lo = lo.max(start);
            hi = hi.min(start + block);
        }
        let host_pivot = pivot + base;
        for row in map {
            let Some(host) = row.host.map(Offset::from) else {
                continue;
            };
            let end = host + Offset::from(row.length);
            if end <= host_pivot {
                lo = lo.max(end - base);
            } else if host > host_pivot {
                hi = hi.min(host - base);
            }
        }
        lo..lo.max(hi)
    }

    pub(super) fn edge_fixed(self, first: &Fragment, second: &Fragment) -> bool {
        let first_located = first.source == "located";
        let second_located = second.source == "located";
        (first_located && second_located)
            || ((first_located || second_located)
                && self
                    .block
                    .is_some_and(|block| (first.start + first.length) % Offset::from(block) == 0))
    }
}

pub(super) fn confidence_fragments(fragments: Vec<Fragment>) -> Vec<Fragment> {
    let mut merged: Vec<Fragment> = Vec::with_capacity(fragments.len());
    for row in fragments {
        if let Some(prior) = merged.last_mut().filter(|prior| {
            prior.start + prior.length == row.start
                && prior.host + prior.length == row.host
                && !prior.source.starts_with("seed")
                && !row.source.starts_with("seed")
                && prior.source.ends_with("-weak") == row.source.ends_with("-weak")
        }) {
            prior.length += row.length;
        } else {
            merged.push(row);
        }
    }
    merged
}

#[derive(Clone)]
pub struct Layout {
    pub virtual_size: u64,
    pub volume: u64,
    pub block_size: u64,
    pub file_size: u64,
    pub block_used: Option<u64>,
    pub mft_host: Option<u64>,
    pub fs: &'static str,
    unchecked_metadata: bool,
    host_limit: Option<u64>,
    anchor: u64,
    pub dense: bool,
    pub bitmaps: bool,
    blocks: BTreeMap<u64, u64>,
    absent: std::sync::Arc<BTreeSet<u64>>,
}

pub type Headerless = Recovery<Layout>;

impl Layout {
    pub fn kind(&self) -> &'static str {
        match (self.dense, self.fs) {
            (true, _) => "guest-dense",
            (false, "fat12") => "guest-fat12",
            (false, "fat16") => "guest-fat16",
            (false, "fat32") => "guest-fat32",
            (false, "exfat") => "guest-exfat",
            (false, "xfs") => "guest-xfs",
            (false, "ext4") => "guest-ext4",
            _ => "guest-ntfs",
        }
    }

    pub fn stored_blocks(&self) -> impl Iterator<Item = (u64, u64)> + '_ {
        (0..if self.dense {
            0
        } else {
            self.virtual_size.div_ceil(self.block_size)
        })
            .map(|index| (index, index * self.block_size))
            .chain(self.blocks.iter().map(|(&index, &file)| (index, file)))
    }
}

impl PlainLayout for Layout {
    const FORMAT: &'static str = "headerless guest";

    fn parse(_: &mut impl ByteSource, _: &[Extent], _: bool) -> io::Result<Self> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "headerless layout is selected from guest file system evidence",
        ))
    }
    fn virtual_size(&self) -> u64 {
        self.virtual_size
    }
    fn block_size(&self) -> u64 {
        self.block_size
    }
    fn file_size(&self) -> u64 {
        self.file_size
    }
    fn metadata_end(&self) -> u64 {
        0
    }
    fn blocks(&self) -> &BTreeMap<u64, u64> {
        &self.blocks
    }
    fn warnings(&self) -> &[String] {
        &[]
    }
    fn file_offset(&self, offset: u64) -> Option<u64> {
        if !self.dense {
            return (offset < self.virtual_size).then_some(offset);
        }
        self.blocks
            .get(&(offset / self.block_size))
            .map(|&start| start + offset % self.block_size)
    }
    fn segment(&self, offset: u64, end: u64) -> (u64, Option<u64>) {
        let length = if self.dense {
            (self.block_size - offset % self.block_size).min(end - offset)
        } else if offset < self.virtual_size {
            self.virtual_size.min(end) - offset
        } else {
            end - offset
        };
        (length, self.file_offset(offset))
    }
    fn needs_table(&self, gap: &Range<u64>) -> bool {
        if self.dense {
            self.bitmaps
                && self
                    .blocks
                    .values()
                    .any(|&start| start - 512 < gap.end && gap.start < start)
        } else {
            // Nothing is needed past the end of the virtual disk (a seed may lie there when a
            // damaged boot sector names a volume offset beyond it).
            let end = gap.end.min(self.virtual_size);
            end > gap.start
                && (self.absent.is_empty()
                    || (gap.start / self.block_size..end.div_ceil(self.block_size))
                        .any(|block| !self.absent.contains(&block)))
        }
    }
    fn guest_mode(&self) -> Option<Mode> {
        Some(Mode {
            identity: !self.dense,
            host_limit: self.host_limit,
            block: (!self.dense).then_some(self.block_used).flatten(),
            bitmap: self.bitmaps,
        })
    }
    fn extra_volume(&self) -> Option<u64> {
        Some(self.volume)
    }
    fn structural_anchors(&self) -> Vec<Anchor> {
        if self.dense && self.bitmaps {
            self.blocks
                .values()
                .map(|&start| Anchor::sector_bitmap(start - 512))
                .collect()
        } else {
            Vec::new()
        }
    }
    fn read_guest(
        &self,
        source: &mut impl ByteSource,
        map: &[Extent],
        _: Option<&dyn ParentGuest>,
        offset: u64,
        bytes: &mut [u8],
    ) -> io::Result<()> {
        let end = offset
            .checked_add(bytes.len() as u64)
            .ok_or_else(overflow)?;
        let mut at = offset;
        while at < end {
            let (length, file) = self.segment(at, end);
            let out = &mut bytes[(at - offset) as usize..(at - offset + length) as usize];
            if let Some(file) = file {
                read_file(source, map, file, out)?;
            } else {
                out.fill(0);
            }
            at += length;
        }
        Ok(())
    }
}

impl Headerless {
    pub fn read_guest(
        &self,
        source: &mut impl ByteSource,
        offset: u64,
        bytes: &mut [u8],
    ) -> io::Result<()> {
        self.layout
            .read_guest(source, &self.map, None, offset, bytes)
    }
    pub fn host_ranges(&self, offset: u64, size: u64) -> io::Result<Vec<(u64, Option<u64>)>> {
        self.host_ranges_with(&self.layout, offset, size)
    }
    pub fn unconfirmed_bytes(&self, offset: u64, size: u64) -> io::Result<u64> {
        self.unconfirmed_bytes_with(&self.layout, offset, size)
    }
}

pub struct Options<'a> {
    pub free: &'a [(u64, u64)],
    pub excluded: &'a [u64],
    pub cluster: u64,
    pub host_limit: Option<u64>,
}

pub fn recover(
    source: &mut impl ByteSource,
    options: Options<'_>,
    messages: &mut Vec<String>,
) -> io::Result<Vec<Headerless>> {
    if options.cluster == 0
        || !options.free.is_sorted_by_key(|&(offset, _)| offset)
        || options
            .free
            .iter()
            .any(|&(offset, length)| offset.checked_add(length).is_none())
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid headerless recovery geometry",
        ));
    }
    let candidates = guest_locator::locate_ntfs(
        source.len(),
        options.free,
        options.excluded,
        &mut |offset, bytes| source.read_at(offset, bytes),
    )?;
    let mut out = Vec::new();
    // One candidate whose metadata cannot be interpreted is passed over; the others are assembled.
    let assembled = |result: io::Result<Headerless>, host, messages: &mut Vec<String>| match result
    {
        Ok(result) => Ok(Some(result)),
        Err(error) if super::uninterpretable(&error) => {
            messages.push(format!(
                "guest candidate at host {:.3} MiB: cannot interpret guest metadata; skipped",
                mib(host)
            ));
            Ok(None)
        }
        Err(error) => Err(error),
    };
    for candidate in candidates {
        for &mft in &candidate.mft0 {
            let result = assemble_guest(source, &candidate, Some(mft), &options, None);
            let Some(mut result) = assembled(result, mft, messages)? else {
                continue;
            };
            messages.append(&mut result.messages);
            out.push(result);
        }
    }
    for (layout, seeds) in locate::guests(source, &options, messages)? {
        let host = layout.anchor;
        let result = assemble_guest_layout(source, layout, &seeds, &options);
        let Some(mut result) = assembled(result, host, messages)? else {
            continue;
        };
        messages.append(&mut result.messages);
        if !result.guest_volumes.is_empty() {
            out.push(result);
        }
    }
    mark_ciphertext(source, &mut out, false)?;
    Ok(out)
}

/// Repair a container with no usable block table by examining its entire file.
pub fn repair(source: &mut impl ByteSource) -> io::Result<Vec<Headerless>> {
    repair_ntfs(source, None)
}

/// Recover guest data of a recognized VHDX: valid BAT entries are fixed pieces, and the payload
/// slots they do not claim stand in for host free space.
pub fn repair_vhdx(source: &mut impl ByteSource, ex: &Examination) -> io::Result<Vec<Headerless>> {
    repair_ntfs(source, Some(ex))
}

/// Whether valid BAT entries fix the payload slot grid of an examined VHDX.
pub fn repair_slot_grid(ex: &Examination) -> bool {
    ex.block_size.is_some() && !ex.known.is_empty()
}

fn repair_ntfs(
    source: &mut impl ByteSource,
    ex: Option<&Examination>,
) -> io::Result<Vec<Headerless>> {
    let size = source.len();
    let free = [(0, size)];
    let grid = ex.is_some_and(repair_slot_grid);
    let placements = match ex {
        None => vec![(0, size)],
        Some(ex) => match ex.block_size {
            None => vec![(MIB.min(size), size - MIB.min(size))],
            Some(block) => match ex.known.values().min() {
                Some(first) => {
                    let taken: BTreeSet<u64> = ex.known.values().copied().collect();
                    repair_slots(size, repair_first_slot(ex), block, first % block, &taken)
                }
                None => {
                    let first = repair_first_slot(ex).min(size);
                    vec![(first, size - first)]
                }
            },
        },
    };
    let known = ex.map_or_else(Vec::new, |ex| known_pieces(ex, size));
    let options = Options {
        free: &placements,
        excluded: &[],
        cluster: 4096,
        host_limit: None,
    };
    let candidates = guest_locator::locate_ntfs(size, &free, &[], &mut |offset, bytes| {
        source.read_at(offset, bytes)
    })?;
    let mut repaired = Vec::new();
    let geometry = ex.map(|ex| RepairGeometry {
        ex,
        block: ex.block_size,
        known: &known,
    });
    for candidate in candidates {
        let without_mft = candidate.mft0.is_empty().then_some(None);
        for mft in candidate.mft0.iter().copied().map(Some).chain(without_mft) {
            let mut result = assemble_guest(source, &candidate, mft, &options, geometry)?;
            if let Some(ex) = ex {
                // No valid entry fixes the slot grid: take its phase from the anchored placements.
                let inferred = if grid {
                    None
                } else {
                    inferred_slot_grid(&result)
                };
                if let Some((block, phase, votes)) = inferred {
                    let free =
                        repair_slots(size, repair_first_slot(ex), block, phase, &BTreeSet::new());
                    let fixed = Options {
                        free: &free,
                        ..options
                    };
                    let mut retry = assemble_guest(
                        source,
                        &candidate,
                        mft,
                        &fixed,
                        Some(RepairGeometry {
                            ex,
                            block: Some(block),
                            known: &known,
                        }),
                    )?;
                    result.messages.append(&mut retry.messages);
                    retry.messages = result.messages;
                    retry.notes.push(format!(
                        "payload slot grid inferred from anchor placements: offset {:.0} MiB modulo {:.0} MiB ({votes} placements agree)",
                        mib(phase), mib(block)
                    ));
                    result = retry;
                }
                result.notes.insert(0, format!("BAT: {} entries valid and present, {} valid and absent, {} unknown (failed their structure checks)",
                    ex.known.len(), ex.absent.len(), ex.unknown.len()));
            }
            repaired.push(result);
        }
    }
    mark_ciphertext(source, &mut repaired, true)?;
    Ok(repaired)
}

/// The blocks whose BAT entries passed their checks, as fixed pieces in block order.
fn known_pieces(ex: &Examination, size: u64) -> Vec<Extent> {
    let Some(block) = ex.block_size else {
        return Vec::new();
    };
    ex.known
        .iter()
        .filter_map(|(&index, &host)| {
            Some(Extent {
                file: index.checked_mul(block)?,
                length: block.min(size.checked_sub(host)?),
                host: Some(host),
                source: "located",
                weight: 0.,
            })
        })
        .filter(|piece| piece.length > 0 && piece.file.checked_add(piece.length).is_some())
        .collect()
}

fn repair_first_slot(ex: &Examination) -> u64 {
    let bat_end = ex.bat_offset.map_or(0, |start| {
        start.saturating_add(ex.bat_length.unwrap_or(MIB))
    });
    let metadata_end = ex
        .metadata_offset
        .map_or(0, |start| start.saturating_add(MIB));
    (4 * MIB).max(bat_end).max(metadata_end)
}

fn inferred_slot_grid(result: &Headerless) -> Option<(u64, u64, usize)> {
    let block = result.layout.block_used?;
    let mut votes = BTreeMap::<u64, (usize, usize)>::new();
    for (index, row) in result.fragments.iter().enumerate() {
        if !matches!(row.source.as_str(), "anchor-vote" | "free-extent-start") {
            continue;
        }
        let base = i128::from(row.host_offset) - i128::from(row.file_offset % block);
        if base.rem_euclid(i128::from(MIB)) == 0 {
            let phase = base.rem_euclid(i128::from(block)) as u64;
            votes.entry(phase).or_insert((0, index)).0 += 1;
        }
    }
    let (phase, (count, _)) = votes
        .into_iter()
        .max_by_key(|&(_, (count, first))| (count, std::cmp::Reverse(first)))?;
    (count >= 2).then_some((block, phase, count))
}

/// Payload slots on the grid `phase` modulo `block` from `first` on, without those in `taken`,
/// preceded by the space between `first` and the first slot.
fn repair_slots(
    size: u64,
    first: u64,
    block: u64,
    phase: u64,
    taken: &BTreeSet<u64>,
) -> Vec<(u64, u64)> {
    let step = (first.saturating_sub(phase)).div_ceil(block);
    let start = phase.saturating_add(step.saturating_mul(block));
    let mut slots: Vec<_> = (first < start)
        .then_some((first, start - first))
        .into_iter()
        .collect();
    let mut offset = start;
    while offset < size {
        if !taken.contains(&offset) {
            slots.push((offset, block.min(size - offset)));
        }
        let Some(next) = offset.checked_add(block) else {
            break;
        };
        offset = next;
    }
    slots
}

#[derive(Clone, Copy)]
struct RepairGeometry<'a> {
    ex: &'a Examination,
    block: Option<u64>,
    known: &'a [Extent],
}

fn assemble_guest(
    source: &mut impl ByteSource,
    candidate: &guest_locator::Candidate,
    mft: Option<u64>,
    options: &Options<'_>,
    repair: Option<RepairGeometry<'_>>,
) -> io::Result<Headerless> {
    // A boot sector whose MFT position no disk can hold names no place for an MFT seed; the
    // volume is then read from its boot sector and the fixed pieces alone.
    let mft_relative = (candidate.boot.sector as u64)
        .checked_mul(candidate.boot.sectors_per_cluster)
        .and_then(|cluster| candidate.boot.mft_lcn.checked_mul(cluster));
    let boot = candidate
        .boots
        .iter()
        .copied()
        .find(|&boot| {
            mft.zip(mft_relative).is_some_and(|(mft, relative)| {
                mft.checked_sub(boot) == Some(relative) && boot < mft
            })
        })
        .unwrap_or(candidate.boots[0]);
    let piece = |file, length, host, source| Extent {
        file,
        length,
        host: Some(host),
        source,
        weight: 0.5,
    };
    let mut seeds = vec![piece(candidate.volume_offset, 512, boot, "seed-ntfs-boot")];
    let mft_virtual =
        mft_relative.and_then(|relative| candidate.volume_offset.checked_add(relative));
    if let Some((mft, file)) = mft.zip(mft_virtual) {
        seeds.push(piece(
            file,
            candidate.boot.record_size as u64 * 8,
            mft,
            "seed-mft",
        ));
    }
    if let Some(gpt) = candidate.gpt.and_then(|gpt| u64::try_from(gpt.host).ok()) {
        seeds.push(piece(0, 1024, gpt, "seed-gpt"));
    }
    let size = repair
        .and_then(|repair| repair.ex.virtual_size)
        .filter(|&size| size > 0)
        .unwrap_or(candidate.disk_size);
    let block = repair.and_then(|repair| repair.block);
    let layout = Layout {
        virtual_size: size,
        volume: candidate.volume_offset,
        block_size: block.unwrap_or(MIB),
        file_size: size,
        block_used: block,
        mft_host: mft,
        fs: "ntfs",
        unchecked_metadata: false,
        host_limit: options.host_limit,
        anchor: mft.unwrap_or(boot),
        dense: false,
        bitmaps: false,
        blocks: BTreeMap::new(),
        absent: repair
            .map(|repair| repair.ex.absent.clone())
            .unwrap_or_default()
            .into(),
    };
    if let Some(repair) = repair.filter(|repair| !repair.known.is_empty()) {
        // Pieces a surviving block table fixes precede the seeds (see `run`).
        seeds.splice(0..0, repair.known.iter().cloned());
    }
    assemble_guest_layout(source, layout, &seeds, options)
}

fn fs_metadata(fs: &str) -> (&'static str, &'static str, u64) {
    match fs {
        "ext4" => ("ext2/3/4", "primary superblock", 1024),
        "xfs" => ("XFS", "AG 0 superblock", 0),
        "fat12" => ("FAT12", "boot sector", 0),
        "fat16" => ("FAT16", "boot sector", 0),
        "fat32" => ("FAT32", "boot sector", 0),
        "exfat" => ("exFAT", "boot region", 0),
        _ => unreachable!("unsupported headerless guest"),
    }
}

fn assemble_guest_layout(
    source: &mut impl ByteSource,
    geometry: Layout,
    seeds: &[Extent],
    options: &Options<'_>,
) -> io::Result<Headerless> {
    let select = |block_used: Option<u64>, bitmaps| Layout {
        block_size: block_used.unwrap_or(MIB),
        block_used,
        bitmaps,
        ..geometry.clone()
    };
    let mut result = run(source, select(geometry.block_used, false), seeds, options)?;
    let mut log = std::mem::take(&mut result.messages);
    if geometry.block_used.is_none() && !result.guest_volumes.is_empty() {
        let spans = confirmed_spans(source, &result)?;
        if let Some(block) = infer_block(&spans) {
            log.push(format!(
                "inferred block size {} KiB; reassembling with placements clipped to it",
                block >> 10
            ));
            result = run(source, select(Some(block), false), seeds, options)?;
            log.append(&mut result.messages);
            if !result.guest_volumes.is_empty() && bitmap_before_blocks(source, &result, block)? {
                log.push("sector bitmaps precede the blocks (VHD); reassembling with continuations that skip them".into());
                result = run(source, select(Some(block), true), seeds, options)?;
                log.append(&mut result.messages);
            }
        }
        if !result.guest_volumes.is_empty() {
            if let Some(dense) = choose_dense(source, &result, seeds, options, &mut log)? {
                result = dense;
            }
            if geometry.fs != "ntfs" && !result.layout.dense {
                let initial = result.layout.block_used;
                let (matching, bad) = self_score(source, &result)?;
                let label =
                    initial.map_or_else(|| "no".to_owned(), |size| (size >> 10).to_string());
                log.push(format!(
                    "block by block ({label} KiB blocks): anchors {matching:.1} match / {bad:.1} contradict"
                ));
                let mut best = matching - 2. * bad;
                for block in [MIB, 2 * MIB, 32 * MIB] {
                    if Some(block) == initial {
                        continue;
                    }
                    let trial = run(source, select(Some(block), false), seeds, options)?;
                    let (matching, bad) = self_score(source, &trial)?;
                    log.push(format!("placements clipped to {} KiB blocks: anchors {matching:.1} match / {bad:.1} contradict", block >> 10));
                    let score = matching - 2. * bad;
                    if !trial.guest_volumes.is_empty() && score > best {
                        best = score;
                        result = trial;
                    }
                }
            }
        }
    }
    let (name, location) = match geometry.fs {
        "ntfs" => (
            "NTFS",
            geometry.mft_host.map_or_else(
                || "no copy of MFT record 0 found".into(),
                |host| format!("MFT record 0 at {:.3} MiB", mib(host)),
            ),
        ),
        fs => {
            let (name, primary, _) = fs_metadata(fs);
            (
                name,
                format!("{primary} at host {:.3} MiB", mib(geometry.anchor)),
            )
        }
    };
    result.notes.push(format!(
        "guest {name} volume at virtual {:.3} MiB; {location}; {}",
        mib(geometry.volume),
        result.layout.block_used.map_or_else(
            || "block size not inferred".into(),
            |size| format!(
                "block size {} KiB{}",
                size >> 10,
                if geometry.block_used.is_none() {
                    " (inferred)"
                } else {
                    ""
                }
            )
        )
    ));
    if geometry.unchecked_metadata && result.layout.block_used.is_none() {
        result.unconfirmed = vec![(0, result.layout.file_size)];
        result.notes.push("ext guest metadata has no checksums and the container block size is unknown; recovered file placements are unconfirmed".into());
    }
    result.messages = log;
    Ok(result)
}

fn run(
    source: &mut impl ByteSource,
    layout: Layout,
    seeds: &[Extent],
    options: &Options<'_>,
) -> io::Result<Headerless> {
    // Rows named "located" come from a surviving block table: fixed, and placed before any seed.
    let located = |row: &&Extent| row.source == "located";
    let known: Vec<_> = seeds.iter().filter(located).cloned().collect();
    let mut map = with_known(Vec::new(), &known);
    let mut messages = Vec::new();
    for seed in seeds.iter().filter(|row| !located(row)) {
        let host = seed.host.expect("mapped seed");
        if !map
            .iter()
            .any(|row: &Extent| row.overlaps_host(&(host..host + seed.length)))
        {
            map = with_known(map, std::slice::from_ref(seed));
            messages.push(format!(
                "seed: virtual [{:.3}, {:.3}) MiB at host {:.3} MiB via {}",
                mib(seed.file),
                mib(seed.end()),
                mib(host),
                seed.source
            ));
        }
    }
    let found = !AnchorSet::gather(source, &layout, &map, None)?
        .anchors
        .is_empty();
    let notes = vec![if found {
        "guest file system located from its own structures (container block table unknown)".into()
    } else {
        "guest seeds placed but no guest file system readable from them".into()
    }];
    assemble_placements(
        source,
        Initialized {
            header: layout.anchor,
            layout,
            map,
            notes,
            messages,
        },
        PlacementOptions {
            host_free: options.free,
            cluster: options.cluster,
            parent: None,
            exclude: &[],
        },
    )
}

fn confirmed_spans(
    source: &mut impl ByteSource,
    result: &Headerless,
) -> io::Result<Vec<Range<u64>>> {
    let mut spans = Vec::new();
    let evidence = AnchorSet::gather(source, &result.layout, &result.map, None)?;
    for row in &result.map {
        if row.source.starts_with("seed") || row.source.ends_with("-weak") {
            continue;
        }
        let Some(host) = row.host else { continue };
        let mut first = None;
        let mut end = 0;
        for anchor in evidence.specific(&(row.file..row.end())) {
            if anchor.check(source, Offset::from(host + anchor.file - row.file))? == Some(true) {
                first.get_or_insert(anchor.file);
                end = anchor.file + 1;
            }
        }
        if let Some(first) = first {
            spans.push(first..end);
        }
    }
    Ok(spans)
}

fn infer_block(spans: &[Range<u64>]) -> Option<u64> {
    if spans.len() < 4 {
        return None;
    }
    (16..=28).map(|shift| 1u64 << shift).find(|block| {
        spans
            .iter()
            .all(|span| span.start / block == (span.end - 1) / block)
    })
}

pub(super) fn is_sector_bitmap(bytes: &[u8]) -> bool {
    if bytes.len() != 512 || bytes[0] != 0xff {
        return false;
    }
    let length = bytes
        .iter()
        .rposition(|&byte| byte != 0)
        .map_or(0, |end| end + 1);
    length >= 8
        && bytes[..length]
            .iter()
            .filter(|&&byte| byte != 0xff)
            .take(2)
            .count()
            <= 1
}

fn read_bitmap(source: &mut impl ByteSource, host: Offset) -> io::Result<bool> {
    let Ok(host) = u64::try_from(host) else {
        return Ok(false);
    };
    let mut raw = [0; 512];
    source.read_at(host, &mut raw)?;
    Ok(is_sector_bitmap(&raw))
}

fn bitmap_before_blocks(
    source: &mut impl ByteSource,
    result: &Headerless,
    block: u64,
) -> io::Result<bool> {
    let mut yes = 0;
    let mut no = 0;
    for row in &result.map {
        let Some(host) = row.host.filter(|&host| host >= 512) else {
            continue;
        };
        if row.source.starts_with("seed")
            || row.source.ends_with("-weak")
            || !row.file.is_multiple_of(block)
        {
            continue;
        }
        if read_bitmap(source, Offset::from(host - 512))? {
            yes += 1;
        } else {
            no += 1;
        }
    }
    Ok(yes >= 2 && yes > 2 * no)
}

fn mark_ciphertext(
    source: &mut impl ByteSource,
    results: &mut [Headerless],
    whole_file: bool,
) -> io::Result<()> {
    let spans: BTreeSet<_> = if whole_file && !results.is_empty() {
        [(0, source.len())].into_iter().collect()
    } else {
        results
            .iter()
            .flat_map(|r| {
                r.map
                    .iter()
                    .filter_map(|row| row.host.map(|host| (host, host + row.length)))
            })
            .collect()
    };
    let mut flags = Vec::new();
    for (lo, hi) in spans {
        flags.extend(ciphertext::flagged(
            &mut |offset, data| source.read_at(offset, data),
            lo,
            hi,
        )?);
    }
    flags.sort_unstable();
    let total: u64 = flags.iter().map(|&(_, length)| length).sum();
    for result in results {
        let mut placed = 0;
        let mut ranges = std::mem::take(&mut result.unconfirmed);
        for row in &result.map {
            let Some(start) = row.host else { continue };
            let end = start + row.length;
            let from = flags
                .partition_point(|&(offset, _)| offset <= start)
                .saturating_sub(1);
            for &(flag, length) in flags[from..].iter().take_while(|&&(flag, _)| flag < end) {
                let (lo, hi) = (start.max(flag), end.min(flag + length));
                if hi > lo {
                    ranges.push((row.file + lo - start, row.file + hi - start));
                    placed += hi - lo;
                }
            }
        }
        ranges.sort_unstable();
        for (lo, hi) in ranges {
            if let Some(last) = result.unconfirmed.last_mut().filter(|last| lo <= last.1) {
                last.1 = last.1.max(hi);
            } else {
                result.unconfirmed.push((lo, hi));
            }
        }
        result.notes.push(format!("{:.1} MiB of the mapped bytes look like ciphertext (incompressible, or non-text runs inside text); {:.1} MiB of them are mapped into this guest and marked unconfirmed (compressed data looks the same)", mib(total), mib(placed)));
    }
    Ok(())
}

fn choose_dense(
    source: &mut impl ByteSource,
    original: &Headerless,
    seeds: &[Extent],
    options: &Options<'_>,
    log: &mut Vec<String>,
) -> io::Result<Option<Headerless>> {
    let allocation = guest_allocation(source, original)?;
    if allocation.is_none() && original.layout.fs == "ntfs" {
        return Ok(None);
    }
    let (matching, bad) = self_score(source, original)?;
    let threshold = (matching - 2. * bad) * 1.05 + 2.;
    let initial_block = original.layout.block_used;
    let label = initial_block.map_or_else(|| "no".to_owned(), |block| (block >> 10).to_string());
    log.push(format!(
        "block by block ({label} KiB blocks): anchors {matching:.1} match / {bad:.1} contradict"
    ));
    let mut top: Option<(f64, Headerless)> = None;
    for block in initial_block.into_iter().chain(
        [1 << 16, MIB, 2 * MIB, 8 * MIB, 16 * MIB, 32 * MIB]
            .into_iter()
            .filter(|&block| Some(block) != initial_block),
    ) {
        let bitmaps: &[bool] = if Some(block) == initial_block && original.layout.bitmaps {
            &[true]
        } else if block == 2 * MIB {
            &[false, true]
        } else {
            &[false]
        };
        for &bitmaps in bitmaps {
            let layout = dense_layout(original, allocation.as_ref(), block, bitmaps)?;
            let (score, result) = run_dense(source, layout, seeds, options, log, "")?;
            if !result.guest_volumes.is_empty() && top.as_ref().is_none_or(|(old, _)| score > *old)
            {
                top = Some((score, result));
            }
        }
    }
    if original.layout.fs != "ntfs" {
        for _ in 0..3 {
            let Some((score, current)) = &top else { break };
            let Some(allocation) = guest_allocation(source, current)? else {
                break;
            };
            let current = &current.layout;
            let layout = dense_layout(
                original,
                Some(&allocation),
                current.block_size,
                current.bitmaps,
            )?;
            let changed = layout
                .blocks
                .keys()
                .filter(|key| !current.blocks.contains_key(key))
                .count()
                + current
                    .blocks
                    .keys()
                    .filter(|key| !layout.blocks.contains_key(key))
                    .count();
            if changed == 0 {
                break;
            }
            let what = format!(" ({changed} blocks' stored state re-read)");
            let (new_score, result) = run_dense(source, layout, seeds, options, log, &what)?;
            if result.guest_volumes.is_empty() || new_score <= *score {
                break;
            }
            top = Some((new_score, result));
        }
    }
    Ok(top
        .filter(|(score, _)| *score > threshold)
        .map(|(_, result)| result))
}

fn run_dense(
    source: &mut impl ByteSource,
    layout: Layout,
    seeds: &[Extent],
    options: &Options<'_>,
    log: &mut Vec<String>,
    what: &str,
) -> io::Result<(f64, Headerless)> {
    let seeds = seeds
        .iter()
        .filter_map(|seed| {
            layout.file_offset(seed.file).map(|file| Extent {
                file,
                ..seed.clone()
            })
        })
        .collect::<Vec<_>>();
    let block = layout.block_size;
    let mode = if layout.bitmaps {
        " with sector bitmaps"
    } else {
        ""
    };
    let result = run(source, layout, &seeds, options)?;
    let (matching, bad) = self_score(source, &result)?;
    log.push(format!("front-to-back layout, {} KiB blocks{mode}{what}: anchors {matching:.1} match / {bad:.1} contradict", block >> 10));
    Ok((matching - 2. * bad, result))
}

fn self_score(source: &mut impl ByteSource, result: &Headerless) -> io::Result<(f64, f64)> {
    let evidence = AnchorSet::gather(source, &result.layout, &result.map, None)?;
    let mut matched = 0.0f64;
    let mut bad = 0.0f64;
    for anchor in evidence
        .specific(&(0..u64::MAX))
        .filter(|anchor| !anchor.weak())
    {
        let row = result
            .map
            .get(result.map.partition_point(|row| row.end() <= anchor.file));
        let Some(row) = row.filter(|row| row.file <= anchor.file) else {
            continue;
        };
        let Some(host) = row.host else { continue };
        match anchor.check(source, Offset::from(host + (anchor.file - row.file)))? {
            Some(true) => matched += anchor.weight,
            Some(false) => bad += anchor.weight,
            None => {}
        }
    }
    Ok((
        (matched * 10.).round_ties_even() / 10.,
        (bad * 10.).round_ties_even() / 10.,
    ))
}

struct Allocation {
    bits: Vec<u8>,
    cluster: u64,
    clusters: u64,
    size: u64,
}

impl Allocation {
    fn used(&self, cluster: u64) -> bool {
        cluster < self.clusters
            && self
                .bits
                .get((cluster / 8) as usize)
                .is_some_and(|&bits| bits & (1 << (cluster % 8)) != 0)
    }
}

/// The guest's own record of what it wrote. A volume whose maps cannot be interpreted has none.
fn guest_allocation(
    source: &mut impl ByteSource,
    result: &Headerless,
) -> io::Result<Option<Allocation>> {
    match recorded_guest_allocation(source, result) {
        Err(error) if super::uninterpretable(&error) => Ok(None),
        other => other,
    }
}

fn recorded_guest_allocation(
    source: &mut impl ByteSource,
    result: &Headerless,
) -> io::Result<Option<Allocation>> {
    use crate::ntfs::volume::Volume;
    let mut read = |offset, bytes: &mut [u8]| result.read_guest(source, offset, bytes);
    let written = |allocation: Option<(Vec<u8>, u64)>, cluster| {
        allocation.map(|(bits, size)| Allocation {
            bits,
            cluster,
            clusters: size / cluster,
            size,
        })
    };
    match result.layout.fs {
        "fat12" | "fat16" | "fat32" | "exfat" => {
            let volume = match crate::fat::Volume::open(&mut read, result.layout.volume) {
                Ok(volume) => volume,
                Err(error) if error.kind() == io::ErrorKind::InvalidData => return Ok(None),
                Err(error) => return Err(error),
            };
            return Ok(written(volume.written_allocation(&mut read)?, volume.unit));
        }
        "xfs" => {
            let volume = match crate::xfs::Volume::open(&mut read, result.layout.volume) {
                Ok(volume) => volume,
                Err(error) if error.kind() == io::ErrorKind::InvalidData => return Ok(None),
                Err(error) => return Err(error),
            };
            return Ok(written(volume.written_allocation(&mut read)?, volume.unit));
        }
        "ext4" => {
            let volume = match crate::ext::Volume::open(&mut read, result.layout.volume) {
                Ok(volume) => volume,
                Err(error) if error.kind() == io::ErrorKind::InvalidData => return Ok(None),
                Err(error) => return Err(error),
            };
            return Ok(written(
                volume.written_allocation(&mut read)?,
                volume.block_size,
            ));
        }
        _ => {}
    }
    let volume = match Volume::open(&mut read, result.layout.volume) {
        Ok(volume) => volume,
        Err(error) if error.kind() == io::ErrorKind::Unsupported => return Ok(None),
        Err(error) => return Err(error),
    };
    let clusters = volume.boot.clusters();
    let bitmap = volume
        .allocation(&mut read)?
        .map(|allocation| allocation.bits)
        .filter(|bitmap| !bitmap.is_empty() && (bitmap.len() as u64) * 8 >= clusters);
    let bits = match bitmap {
        Some(bits) => bits,
        None => {
            let Some(bits) = volume.recorded_allocation(&mut read)? else {
                return Ok(None);
            };
            bits
        }
    };
    let alloc = Allocation {
        bits,
        cluster: volume.layout.cluster,
        clusters,
        size: volume
            .boot
            .total_sectors
            .checked_mul(volume.boot.sector as u64)
            .ok_or_else(overflow)?,
    };
    let mut checked = 0;
    let mut bad = 0;
    for file in volume.guest_files(&mut read)? {
        for (_, bytes, guest) in file.extents {
            let Some(guest) = guest.filter(|_| bytes > 0) else {
                continue;
            };
            let pos = Offset::from(guest) - Offset::from(result.layout.volume);
            let cl = Offset::from(alloc.cluster);
            let start = pos.div_euclid(cl);
            let end = (pos + Offset::from(bytes) - 1).div_euclid(cl);
            for at in [Some(start), (end != start).then_some(end)]
                .into_iter()
                .flatten()
            {
                checked += 1;
                bad += usize::from(
                    !u64::try_from(at)
                        .ok()
                        .is_some_and(|cluster| alloc.used(cluster)),
                );
            }
        }
    }
    Ok((checked > 0 && bad * 100 <= checked).then_some(alloc))
}

fn dense_layout(
    original: &Headerless,
    alloc: Option<&Allocation>,
    block: u64,
    bitmaps: bool,
) -> io::Result<Layout> {
    let vsize = original.layout.virtual_size;
    let volume = original.layout.volume;
    let first = volume
        .checked_add(512)
        .ok_or_else(overflow)?
        .div_ceil(block);
    let end = alloc.map_or(Ok(first), |alloc| {
        volume
            .checked_add(
                alloc
                    .clusters
                    .checked_mul(alloc.cluster)
                    .ok_or_else(overflow)?,
            )
            .ok_or_else(overflow)
            .map(|end| end / block)
    })?;
    let backup = alloc
        .filter(|_| original.layout.fs == "ntfs")
        .map(|alloc| {
            volume
                .checked_add(alloc.size)
                .ok_or_else(overflow)
                .map(|end| end.saturating_sub(512) / block)
        })
        .transpose()?;
    let pre = if bitmaps { 512 } else { 0 };
    let mut blocks = BTreeMap::new();
    let mut file = 0u64;
    for index in 0..vsize.div_ceil(block) {
        if let Some(alloc) =
            alloc.filter(|_| (first..end).contains(&index) && Some(index) != backup)
        {
            let start = index * block - volume;
            let stop = start.checked_add(block).ok_or_else(overflow)?;
            if start.is_multiple_of(alloc.cluster)
                && stop.is_multiple_of(alloc.cluster)
                && !(start / alloc.cluster..stop / alloc.cluster).any(|cluster| alloc.used(cluster))
            {
                continue;
            }
        }
        blocks.insert(index, file.checked_add(pre).ok_or_else(overflow)?);
        file = file.checked_add(pre + block).ok_or_else(overflow)?;
    }
    Ok(Layout {
        virtual_size: vsize,
        volume,
        block_size: block,
        file_size: file,
        block_used: Some(block),
        mft_host: original.layout.mft_host,
        fs: original.layout.fs,
        unchecked_metadata: original.layout.unchecked_metadata,
        host_limit: original.layout.host_limit,
        anchor: original.header,
        dense: true,
        bitmaps,
        blocks,
        absent: Default::default(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;

    struct Disk(Vec<u8>);

    impl ByteSource for Disk {
        fn len(&self) -> u64 {
            self.0.len() as u64
        }

        fn read_at(&mut self, offset: u64, out: &mut [u8]) -> io::Result<()> {
            out.fill(0);
            let start = (offset as usize).min(self.0.len());
            let end = start.saturating_add(out.len()).min(self.0.len());
            out[..end - start].copy_from_slice(&self.0[start..end]);
            Ok(())
        }
    }

    /// The 8 MiB NTFS volume of the fuzz corpus: non-zero sectors, gzip-compressed.
    fn ntfs_volume() -> Vec<u8> {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../../tests/fuzz/corpus/ntfs.raw.seed");
        let mut raw = Vec::new();
        flate2::read::GzDecoder::new(&std::fs::read(path).expect("NTFS seed")[..])
            .read_to_end(&mut raw)
            .expect("gzip seed");
        assert_eq!(&raw[..4], b"AMSP");
        let word = |at: usize| u64::from_le_bytes(raw[at..at + 8].try_into().unwrap()) as usize;
        let mut volume = vec![0; word(4)];
        let mut at = 12;
        while at < raw.len() {
            let offset = word(at);
            let length = u32::from_le_bytes(raw[at + 8..at + 12].try_into().unwrap()) as usize;
            volume[offset..offset + length].copy_from_slice(&raw[at + 12..at + 12 + length]);
            at += 12 + length;
        }
        volume
    }

    /// A container whose payload blocks follow 4 MiB of structures in the given order.
    fn container(guest: &[u8], order: &[u64]) -> (Disk, BTreeMap<u64, u64>) {
        let mut file = vec![0; 4 * MIB as usize];
        let mut slots = BTreeMap::new();
        for &block in order {
            slots.insert(block, file.len() as u64);
            let start = (block * MIB) as usize;
            file.extend_from_slice(&guest[start..start + MIB as usize]);
        }
        (Disk(file), slots)
    }

    fn examined(size: u64, known: BTreeMap<u64, u64>, absent: &[u64]) -> Examination {
        let blocks = size.div_ceil(MIB);
        let absent: BTreeSet<u64> = absent.iter().copied().collect();
        Examination {
            findings: Vec::new(),
            block_size: Some(MIB),
            virtual_size: Some(size),
            logical_sector: 512,
            bat_offset: Some(3 * MIB),
            bat_length: Some(MIB),
            metadata_offset: Some(2 * MIB),
            region_table_ok: true,
            unknown: (0..blocks)
                .filter(|block| !known.contains_key(block) && !absent.contains(block))
                .collect(),
            known,
            absent,
            entries: Vec::new(),
            block_size_source: None,
        }
    }

    fn guest_bytes(source: &mut Disk, result: &Headerless) -> Vec<u8> {
        let mut bytes = vec![0; result.layout.virtual_size as usize];
        result
            .read_guest(source, 0, &mut bytes)
            .expect("guest view");
        bytes
    }

    #[test]
    fn slots_skip_the_claimed_ones_and_keep_the_grid_of_the_valid_entries() {
        let taken: BTreeSet<u64> = [5 * MIB, 7 * MIB].into();
        // 2 MiB blocks on the odd grid; structures end at 4 MiB; the last slot is cut short.
        assert_eq!(
            repair_slots(10 * MIB + 5, 4 * MIB, 2 * MIB, MIB, &taken),
            [(4 * MIB, MIB), (9 * MIB, MIB + 5)]
        );
        assert_eq!(
            repair_slots(6 * MIB, 4 * MIB, MIB, 0, &BTreeSet::new()),
            [(4 * MIB, MIB), (5 * MIB, MIB)]
        );
        // Structures that end past the end of the file leave no slot, only the space before one.
        assert_eq!(
            repair_slots(3 * MIB, 4 * MIB + 1, MIB, 0, &BTreeSet::new()),
            [(4 * MIB + 1, MIB - 1)]
        );
    }

    #[test]
    fn valid_entries_are_fixed_and_the_failed_one_is_placed_by_the_guest() {
        let guest = ntfs_volume();
        let (mut disk, mut slots) = container(&guest, &[0, 1, 2, 3, 4, 5, 6, 7]);
        // The entry of the block that holds the boot sector and MFT record 0 failed its checks.
        slots.remove(&0);
        let ex = examined(guest.len() as u64, slots, &[]);
        assert!(repair_slot_grid(&ex));
        let results = repair_vhdx(&mut disk, &ex).expect("repair");
        let [result] = results.as_slice() else {
            panic!("one guest expected, got {}", results.len());
        };
        assert_eq!(result.guest_volumes, [0]);
        assert_eq!(guest_bytes(&mut disk, result), guest);
        for row in &result.fragments {
            let located = row.source == "located";
            assert_eq!(located, row.file_offset >= MIB, "{}", row.source);
            assert!(!located || row.host_offset == row.file_offset + 4 * MIB);
        }
        assert!(result.notes[0]
            .starts_with("BAT: 7 entries valid and present, 0 valid and absent, 1 unknown"));
    }

    #[test]
    fn blocks_out_of_order_with_gaps_that_have_several_free_slots() {
        let guest = ntfs_volume();
        let order = [3, 0, 6, 1, 7, 2, 5, 4];
        let (mut disk, mut slots) = container(&guest, &order);
        // Two failed entries whose slots are not adjacent to their neighbours'.
        slots.remove(&0);
        slots.remove(&5);
        let ex = examined(guest.len() as u64, slots, &[]);
        let results = repair_vhdx(&mut disk, &ex).expect("repair");
        assert_eq!(results.len(), 1);
        let recovered = guest_bytes(&mut disk, &results[0]);
        // The block with the boot sector and the MFT is anchored; what is placed is never wrong.
        assert_eq!(recovered[..MIB as usize], guest[..MIB as usize]);
        for (index, (got, want)) in recovered
            .chunks(MIB as usize)
            .zip(guest.chunks(MIB as usize))
            .enumerate()
        {
            assert!(
                got == want || got.iter().all(|&byte| byte == 0),
                "block {index}"
            );
        }
    }

    #[test]
    fn every_copy_of_mft_record_0_gives_a_reconstruction() {
        let guest = ntfs_volume();
        let (mut disk, slots) = container(&guest, &[0, 1, 2, 3, 4, 5, 6, 7]);
        // An older copy of the first block lies in a slot no entry names.
        let copy = disk.0[4 * MIB as usize..5 * MIB as usize].to_vec();
        disk.0.extend_from_slice(&copy);
        let ex = examined(guest.len() as u64, slots, &[]);
        let results = repair_vhdx(&mut disk, &ex).expect("repair");
        let hosts: Vec<_> = results.iter().map(|r| r.layout.mft_host).collect();
        assert_eq!(hosts, [Some(4 * MIB + 16384), Some(12 * MIB + 16384)]);
        for result in &results {
            assert_eq!(guest_bytes(&mut disk, result), guest);
        }
    }

    #[test]
    fn two_guest_volumes_and_several_absent_blocks() {
        let volume = ntfs_volume();
        let sectors = (volume.len() / 512) as u32;
        let mut disk_image = vec![0; MIB as usize];
        disk_image[510..512].copy_from_slice(b"\x55\xaa");
        for (index, serial) in [0x11, 0x22].into_iter().enumerate() {
            let start = 2048 + index as u32 * sectors;
            let entry = 446 + 16 * index;
            disk_image[entry + 4] = 7;
            disk_image[entry + 8..entry + 12].copy_from_slice(&start.to_le_bytes());
            disk_image[entry + 12..entry + 16].copy_from_slice(&sectors.to_le_bytes());
            let mut copy = volume.clone();
            copy[0x1c..0x20].copy_from_slice(&start.to_le_bytes());
            copy[0x48] ^= serial;
            let boot = copy[..512].to_vec();
            let end = copy.len();
            copy[end - 512..].copy_from_slice(&boot);
            disk_image.extend_from_slice(&copy);
        }
        let blocks: Vec<u64> = (0..disk_image.len() as u64 / MIB).collect();
        let empty: Vec<u64> = blocks
            .iter()
            .copied()
            .filter(|&block| {
                disk_image[(block * MIB) as usize..((block + 1) * MIB) as usize]
                    .iter()
                    .all(|&byte| byte == 0)
            })
            .collect();
        assert!(empty.len() > 1, "{empty:?}");
        let (mut disk, mut slots) = container(&disk_image, &blocks);
        slots.retain(|block, _| !empty.contains(block));
        // The first block of the second volume lost its entry.
        slots.remove(&9);
        let ex = examined(disk_image.len() as u64, slots, &empty);
        let results = repair_vhdx(&mut disk, &ex).expect("repair");
        let volumes: BTreeSet<u64> = results
            .iter()
            .flat_map(|result| result.guest_volumes.iter().copied())
            .collect();
        assert_eq!(volumes, [MIB, 9 * MIB].into());
        assert!(results.len() >= 2);
        for result in &results {
            let recovered = guest_bytes(&mut disk, result);
            for block in blocks.iter().filter(|&&block| block != 9) {
                let range = (block * MIB) as usize..((block + 1) * MIB) as usize;
                assert!(
                    recovered[range.clone()] == disk_image[range],
                    "block {block}"
                );
            }
        }
    }

    #[test]
    fn nothing_is_placed_past_the_end_of_the_virtual_disk() {
        let mut guest = ntfs_volume();
        // A damaged hidden-sectors field puts the volume 128 GiB into an 8 MiB disk.
        guest[0x1c..0x20].copy_from_slice(&0x1000_0000u32.to_le_bytes());
        let (mut disk, mut slots) = container(&guest, &[0, 1, 2, 3, 4, 5, 6, 7]);
        // The entry of its first block failed, so the boot sector and the MFT are seeds there.
        slots.remove(&0);
        let size = guest.len() as u64;
        let ex = examined(size, slots, &[]);
        let results = repair_vhdx(&mut disk, &ex).expect("repair");
        assert!(results
            .iter()
            .any(|result| result.layout.volume == 0x1000_0000 * 512));
        for result in &results {
            for row in &result.fragments {
                assert!(
                    row.file_offset < size || row.source.starts_with("seed"),
                    "{} at {}",
                    row.source,
                    row.file_offset
                );
            }
        }
    }

    #[test]
    fn a_slot_cut_short_by_the_end_of_the_file_is_kept_as_far_as_it_goes() {
        let guest = ntfs_volume();
        let (mut disk, slots) = container(&guest, &[0, 1, 2, 3, 4, 5, 6, 7]);
        let cut = disk.0.len() - 300_000;
        disk.0.truncate(cut);
        let ex = examined(guest.len() as u64, slots, &[]);
        let pieces = known_pieces(&ex, disk.len());
        assert_eq!(pieces.len(), 8);
        assert_eq!(pieces[7].length, MIB - 300_000);
        let results = repair_vhdx(&mut disk, &ex).expect("repair");
        assert_eq!(results.len(), 1);
        let recovered = guest_bytes(&mut disk, &results[0]);
        let kept = guest.len() - 300_000;
        assert_eq!(recovered[..kept], guest[..kept]);
        assert!(recovered[kept..].iter().all(|&byte| byte == 0));
    }
}
