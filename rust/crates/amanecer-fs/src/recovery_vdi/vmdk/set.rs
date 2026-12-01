// SPDX-License-Identifier: GPL-3.0-or-later
//! Reconstruct the extents named by a standalone VMDK descriptor as one sparse logical file.

use super::{
    free_at, initial_warnings, invalid, overflow, read_bounded, read_file, sector, tables,
    unsupported, Extent, Header, HostOptions, Links, ParentGuest, PlainLayout, Recovery, Tables,
    SECTOR,
};
use crate::recovery_vdi::reconstruct_known;
use amanecer_io::ByteSource;
use std::{
    collections::{BTreeMap, BTreeSet},
    io,
    ops::Range,
};

const MIB: u64 = 1 << 20;
const MAX_BLOCKS: u64 = 1 << 25;
const MAX_ASSIGNMENTS: usize = 24;
const MAX_ASSIGNMENT_ATTEMPTS: usize = 1 << 20;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Sparse,
    Flat,
    Zero,
    Other,
}

pub struct Part {
    pub kind: Kind,
    pub name: String,
    pub format: String,
    pub size: u64,
    pub offset: u64,
    pub start: u64,
}

pub struct Descriptor {
    pub parts: Vec<Part>,
    pub capacity: u64,
    pub warnings: Vec<String>,
    pub links: Links,
}

pub struct SparseCandidate {
    pub offset: u64,
    pub capacity: u64,
    pub names: Vec<String>,
}

#[derive(Clone)]
pub struct Subfile {
    pub index: usize,
    pub base: u64,
    pub size: u64,
}

pub struct Placement {
    pub index: usize,
    pub offset: Option<u64>,
    pub method: String,
}

pub type SetRecovery = Recovery<SetLayout>;

pub struct SetLayout {
    pub stride: u64,
    pub pending: usize,
    pub files: Vec<Subfile>,
    pub blocks: BTreeMap<u64, u64>,
    pub zero: BTreeSet<u64>,
    pub warnings: Vec<String>,
    pub block_size: u64,
    pub file_size: u64,
    pub size: u64,
    tables: Vec<Range<u64>>,
}

impl SetRecovery {
    pub fn read_guest(
        &self,
        source: &mut impl ByteSource,
        offset: u64,
        out: &mut [u8],
    ) -> io::Result<()> {
        self.layout.read_guest(source, &self.map, None, offset, out)
    }

    pub fn host_ranges(&self, offset: u64, length: u64) -> io::Result<Vec<(u64, Option<u64>)>> {
        self.host_ranges_with(&self.layout, offset, length)
    }

    pub fn unconfirmed_bytes(&self, offset: u64, length: u64) -> io::Result<u64> {
        self.unconfirmed_bytes_with(&self.layout, offset, length)
    }
}

impl PlainLayout for SetLayout {
    const FORMAT: &'static str = "VMDK";

    fn parse(
        _source: &mut impl ByteSource,
        _map: &[Extent],
        _replay_log: bool,
    ) -> io::Result<Self> {
        Err(invalid("VMDK set layout needs a descriptor"))
    }

    fn virtual_size(&self) -> u64 {
        self.size
    }
    fn block_size(&self) -> u64 {
        self.block_size
    }
    fn file_size(&self) -> u64 {
        self.file_size
    }
    fn metadata_end(&self) -> u64 {
        self.tables
            .first()
            .filter(|table| table.start == 0)
            .map_or(0, |table| table.end)
    }
    fn blocks(&self) -> &BTreeMap<u64, u64> {
        &self.blocks
    }
    fn warnings(&self) -> &[String] {
        &self.warnings
    }
    fn needs_table(&self, gap: &Range<u64>) -> bool {
        self.tables
            .iter()
            .any(|table| gap.start < table.end && table.start < gap.end)
    }

    fn read_guest(
        &self,
        source: &mut impl ByteSource,
        map: &[Extent],
        parent: Option<&dyn ParentGuest>,
        offset: u64,
        out: &mut [u8],
    ) -> io::Result<()> {
        out.fill(0);
        let length = self.size.saturating_sub(offset).min(out.len() as u64);
        let mut pos = offset;
        let end = offset + length;
        while pos < end {
            let (count, file) = self.segment(pos, end);
            let start = (pos - offset) as usize;
            let bytes = &mut out[start..start + count as usize];
            if let Some(file) = file {
                read_file(source, map, file, bytes)?;
            } else if let Some(parent) =
                parent.filter(|_| !self.zero.contains(&(pos / self.block_size)))
            {
                parent.read(source, pos, bytes)?;
            }
            pos += count;
        }
        Ok(())
    }
}

pub(super) fn parse_layout(
    source: &mut impl ByteSource,
    descriptor: &Descriptor,
    stride: u64,
    map: &[Extent],
) -> io::Result<SetLayout> {
    let mut block_size = MIB;
    let mut sparse = BTreeMap::new();
    let mut pending = 0;
    let mut warnings = descriptor.warnings.clone();
    for (index, part) in descriptor.parts.iter().enumerate() {
        block_size = common_block(block_size, part.size);
        if part.kind == Kind::Flat {
            block_size = common_block(block_size, part.offset);
        }
        if part.kind != Kind::Sparse {
            continue;
        }
        let base = index as u64 * stride;
        let (header, tables, sub_warnings) = match sparse_at(source, |source, file, out| {
            let pos = base.checked_add(file).ok_or_else(overflow)?;
            read_bounded_part(source, map, pos, stride.saturating_sub(file), out)
        })? {
            Some(parts) => parts,
            None => {
                pending += 1;
                continue;
            }
        };
        if header.virtual_size() != part.size {
            warnings.push(format!(
                "extent {index} ({}): header capacity {} sectors, descriptor {}",
                part.name,
                header.capacity,
                part.size / SECTOR
            ));
        }
        block_size = common_block(block_size, header.block_size());
        sparse.insert(index, (header, tables, sub_warnings));
    }
    let mut layout = SetLayout {
        stride,
        pending,
        files: Vec::new(),
        blocks: BTreeMap::new(),
        zero: BTreeSet::new(),
        warnings,
        block_size,
        file_size: 1,
        size: descriptor.capacity,
        tables: Vec::new(),
    };
    let mut count = 0u64;
    for (index, part) in descriptor.parts.iter().enumerate() {
        let base = index as u64 * stride;
        let first = part.start / block_size;
        let size = match part.kind {
            Kind::Flat => {
                let blocks = part.size / block_size;
                count = count.checked_add(blocks).ok_or_else(overflow)?;
                block_budget(count)?;
                for i in 0..blocks {
                    layout
                        .blocks
                        .insert(first + i, base + part.offset + i * block_size);
                }
                part.offset + part.size
            }
            Kind::Zero => {
                let blocks = part.size / block_size;
                count = count.checked_add(blocks).ok_or_else(overflow)?;
                block_budget(count)?;
                layout.zero.extend(first..first + blocks);
                continue;
            }
            Kind::Sparse => {
                if let Some((header, tables, warnings)) = sparse.remove(&index) {
                    let per = header.block_size() / block_size;
                    count = count
                        .checked_add(
                            ((tables.blocks.len() + tables.zero.len()) as u64)
                                .checked_mul(per)
                                .ok_or_else(overflow)?,
                        )
                        .ok_or_else(overflow)?;
                    block_budget(count)?;
                    let mut size = sector(
                        header
                            .overhead
                            .max(header.directory.checked_add(1).ok_or_else(overflow)?),
                    )?;
                    let metadata = sector(header.overhead)?.max(SECTOR);
                    if size > stride {
                        return Err(invalid("VMDK extent metadata exceeds its composite slot"));
                    }
                    for (grain, file) in tables.blocks {
                        let end = file.checked_add(header.block_size()).ok_or_else(overflow)?;
                        if end > stride {
                            return Err(invalid("VMDK grain exceeds its composite slot"));
                        }
                        size = size.max(end);
                        for i in 0..per {
                            layout
                                .blocks
                                .insert(first + grain * per + i, base + file + i * block_size);
                        }
                    }
                    for grain in tables.zero {
                        let index = first + grain * per;
                        layout.zero.extend(index..index + per);
                    }
                    layout.tables.push(base..base + metadata);
                    layout.warnings.extend(
                        warnings
                            .iter()
                            .map(|warning| format!("extent {index}: {warning}")),
                    );
                    size
                } else {
                    layout.warnings.push(format!("extent {index} ({}): sparse header not located (yet); its grains read as absent", part.name));
                    0
                }
            }
            Kind::Other => {
                layout.warnings.push(format!(
                    "extent {index} ({}): type {} is not supported; reads as absent",
                    part.name, part.format
                ));
                continue;
            }
        };
        layout.files.push(Subfile { index, base, size });
        layout.file_size = layout.file_size.max(base + size);
    }
    layout.warnings.extend(descriptor.links.warning());
    Ok(layout)
}

fn common_block(block: u64, size: u64) -> u64 {
    block.min(1 << size.trailing_zeros().min(20))
}

fn block_budget(count: u64) -> io::Result<()> {
    if count > MAX_BLOCKS {
        return Err(unsupported(
            "VMDK descriptor extents exceed the block-map budget",
        ));
    }
    Ok(())
}

fn read_bounded_part(
    source: &mut impl ByteSource,
    map: &[Extent],
    offset: u64,
    available: u64,
    out: &mut [u8],
) -> io::Result<()> {
    let length = available.min(out.len() as u64) as usize;
    out[length..].fill(0);
    read_file(source, map, offset, &mut out[..length])
}

fn sparse_at<S: ByteSource>(
    source: &mut S,
    mut read: impl FnMut(&mut S, u64, &mut [u8]) -> io::Result<()>,
) -> io::Result<Option<(Header, Tables, Vec<String>)>> {
    let mut bytes = [0; 512];
    read(source, 0, &mut bytes)?;
    let Ok(header) = Header::parse(&bytes) else {
        return Ok(None);
    };
    if header.stream() {
        return Ok(None);
    }
    let mut warnings = initial_warnings(&header);
    let tables = tables(
        &header,
        &mut |file, out| read(source, file, out),
        &mut warnings,
    )?;
    Ok(Some((header, tables, warnings)))
}

pub fn reconstruct<S: ByteSource>(
    source: &mut S,
    descriptor_offset: u64,
    descriptor: &Descriptor,
    candidates: &[SparseCandidate],
    options: HostOptions<'_>,
    intact: impl FnMut(&mut S, &SetRecovery) -> usize,
) -> io::Result<(SetRecovery, Vec<Placement>)> {
    reconstruct_with_parent(
        source,
        descriptor_offset,
        descriptor,
        candidates,
        options,
        (None, &[]),
        intact,
    )
}

pub(super) fn reconstruct_with_parent<S: ByteSource>(
    source: &mut S,
    descriptor_offset: u64,
    descriptor: &Descriptor,
    candidates: &[SparseCandidate],
    options: HostOptions<'_>,
    parent: (Option<&dyn ParentGuest>, &[(u64, u64)]),
    mut intact: impl FnMut(&mut S, &SetRecovery) -> usize,
) -> io::Result<(SetRecovery, Vec<Placement>)> {
    if options.cluster == 0 {
        return Err(invalid("invalid VMDK host cluster size"));
    }
    let stride = descriptor
        .parts
        .iter()
        .try_fold(source.len(), |bound, part| {
            part.offset
                .checked_add(part.size)
                .and_then(|size| size.checked_add(MIB))
                .map(|size| bound.max(size))
                .ok_or_else(overflow)
        })?
        .max(1 << 30)
        .checked_next_power_of_two()
        .ok_or_else(overflow)?;
    stride
        .checked_mul(descriptor.parts.len() as u64)
        .ok_or_else(overflow)?;
    let Search {
        assignments,
        named,
        limited,
        exhausted,
    } = assignments(descriptor, candidates, options.free);
    let starts = if descriptor
        .parts
        .first()
        .is_some_and(|part| part.kind == Kind::Sparse)
    {
        vec![None]
    } else {
        let sector_zero = sector_zero_candidates(source, descriptor.capacity, &options)?;
        if sector_zero.is_empty() {
            vec![None]
        } else {
            sector_zero.into_iter().map(Some).collect()
        }
    };
    let multi = assignments.len() * starts.len() > 1;
    let mut best = None;
    let parse = |source: &mut S, map: &[Extent], _| parse_layout(source, descriptor, stride, map);
    for assignment in &assignments {
        for &start in &starts {
            let Some(head) = start.or_else(|| assignment.get(&0).copied()) else {
                continue;
            };
            let mut known = Vec::new();
            for (&index, &offset) in assignment.iter().filter(|(&i, _)| i != 0) {
                let length = known_length(source, offset, options.free, stride)?;
                known.push(Extent {
                    file: index as u64 * stride,
                    length,
                    host: Some(offset),
                    source: "located",
                    weight: 0.,
                });
            }
            let options = HostOptions {
                free: options.free,
                limit: options.limit,
                hints: options.hints,
                cluster: options.cluster,
            };
            let mut recovery = reconstruct_known(
                source,
                head,
                options,
                parent.0,
                parent.1,
                (&known, parse),
                false,
            )?;
            if multi {
                recovery.messages.clear();
            }
            let score = (
                intact(source, &recovery),
                recovery.guest_volumes.len(),
                std::cmp::Reverse(recovery.unconfirmed.iter().map(|(a, b)| b - a).sum::<u64>()),
            );
            if best.as_ref().is_none_or(|(winner, _, _)| score > *winner) {
                best = Some((score, recovery, assignment));
            }
        }
    }
    let Some((_, mut recovery, assignment)) = best else {
        let mut layout = parse(source, &[], false)?;
        layout.file_size = 0;
        return Ok((Recovery {
            header: descriptor_offset, layout, fragments: Vec::new(), guest_volumes: Vec::new(),
            notes: vec!["descriptor found, but no extent could be located on the host (guest sector 0 of a flat extent, or a sparse extent header of the right capacity)".into()],
            messages: Vec::new(), unconfirmed: Vec::new(), map: Vec::new(),
        }, Vec::new()));
    };
    let mut notes = Vec::new();
    if exhausted {
        notes.push("sparse extent assignment search reached its limit; unverified assignments were skipped".into());
    }
    if limited {
        notes.push(format!("more than {MAX_ASSIGNMENTS} ways to assign sparse extent headers; only the first {MAX_ASSIGNMENTS} tried"));
    }
    notes.append(&mut recovery.notes);
    if assignments.len() > 1 {
        notes.push(format!("sparse extent order inferred from guest file verdicts over {} assignments (no host file-system record names the extents)", assignments.len()));
    }
    recovery.notes = notes;
    let placements = descriptor
        .parts
        .iter()
        .enumerate()
        .filter(|(_, part)| part.kind == Kind::Sparse)
        .map(|(index, _)| {
            let offset = assignment.get(&index).copied();
            let method = if offset.is_none() {
                "not found".into()
            } else if named.contains_key(&index) {
                "host MFT name".into()
            } else if assignments.len() > 1 {
                format!("best of {} assignments", assignments.len())
            } else {
                "only header of that capacity".into()
            };
            Placement {
                index,
                offset,
                method,
            }
        })
        .collect();
    Ok((recovery, placements))
}

fn known_length(
    source: &mut impl ByteSource,
    host: u64,
    free: &[(u64, u64)],
    stride: u64,
) -> io::Result<u64> {
    let header = Header::read(source, host)?;
    let metadata = sector(header.overhead)?.max(SECTOR).min(stride);
    let Some((start, length)) = free_at(free, host) else {
        return Ok(metadata);
    };
    let room = (start + length - host).min(source.len() - host).min(stride);
    let Some((_, table, _)) = sparse_at(source, |source, file, out| {
        read_bounded(source, host, room, file, out)
    })?
    else {
        return Ok(metadata.min(room));
    };
    Ok(table
        .blocks
        .values()
        .map(|&file| file + header.block_size())
        .max()
        .filter(|&end| end <= room)
        .unwrap_or(metadata.min(room)))
}

type Assignment = BTreeMap<usize, u64>;

struct Search {
    assignments: Vec<Assignment>,
    named: Assignment,
    limited: bool,
    exhausted: bool,
}

fn assignments(
    descriptor: &Descriptor,
    candidates: &[SparseCandidate],
    free: &[(u64, u64)],
) -> Search {
    let mut named = BTreeMap::new();
    let mut choices = Vec::new();
    let mut pool = BTreeSet::new();
    for (index, part) in descriptor
        .parts
        .iter()
        .enumerate()
        .filter(|(_, part)| part.kind == Kind::Sparse)
    {
        let available: Vec<_> = candidates
            .iter()
            .filter(|item| {
                item.capacity == part.size
                    && (free.is_empty() || free_at(free, item.offset).is_some())
            })
            .collect();
        let basename = part
            .name
            .rsplit(['/', '\\'])
            .next()
            .unwrap_or_default()
            .to_lowercase();
        let mut matching = available.iter().filter(|item| {
            !basename.is_empty()
                && item
                    .names
                    .iter()
                    .any(|name| name.to_lowercase() == basename)
        });
        if let (Some(item), None) = (matching.next(), matching.next()) {
            named.insert(index, item.offset);
        } else {
            let row: Vec<_> = available.iter().map(|item| item.offset).collect();
            pool.extend(row.iter().copied());
            choices.push((index, row));
        }
    }
    let used: BTreeSet<_> = named.values().copied().collect();
    let target = choices.len().min(pool.difference(&used).count());
    let (mut assignments, exhausted) = if target > 0 {
        enumerate(&choices[..target], &named, used)
    } else {
        (Vec::new(), false)
    };
    let limited = assignments.len() >= MAX_ASSIGNMENTS;
    if assignments.is_empty() {
        assignments.push(named.clone());
    }
    Search {
        assignments,
        named,
        limited,
        exhausted,
    }
}

fn enumerate(
    choices: &[(usize, Vec<u64>)],
    named: &Assignment,
    mut used: BTreeSet<u64>,
) -> (Vec<Assignment>, bool) {
    let mut cursors = vec![0; choices.len()];
    let mut selected = Vec::with_capacity(choices.len());
    let mut found = Vec::new();
    for _ in 0..MAX_ASSIGNMENT_ATTEMPTS {
        let depth = selected.len();
        if depth == choices.len() {
            let mut assignment = named.clone();
            assignment.extend(
                choices
                    .iter()
                    .zip(&selected)
                    .map(|((index, _), &offset)| (*index, offset)),
            );
            found.push(assignment);
            if found.len() == MAX_ASSIGNMENTS {
                return (found, false);
            }
        } else if let Some(&offset) = choices[depth].1.get(cursors[depth]) {
            cursors[depth] += 1;
            if used.insert(offset) {
                selected.push(offset);
            }
            continue;
        } else {
            cursors[depth] = 0;
        }
        let Some(offset) = selected.pop() else {
            return (found, false);
        };
        used.remove(&offset);
    }
    (found, true)
}

fn sector_zero_candidates(
    source: &mut impl ByteSource,
    capacity: u64,
    options: &HostOptions<'_>,
) -> io::Result<Vec<u64>> {
    const LIMIT: usize = 8;
    const WINDOW: u64 = 1 << 20;
    let cluster = options.cluster;
    let end = source.len().min(options.limit.unwrap_or(source.len()));
    let mut candidates = Vec::new();
    let mut window = vec![0u8; WINDOW as usize + 1024];
    let mut base = None;
    let mut boot = [0u8; 1536];
    for host in (0..end).step_by(usize::try_from(cluster).map_err(|_| overflow())?) {
        if !options.free.is_empty() && free_at(options.free, host).is_none() {
            continue;
        }
        let base = match base {
            Some(base) if host - base < WINDOW => base,
            _ => {
                source.read_at(host, &mut window)?;
                base = Some(host);
                host
            }
        };
        let start = (host - base) as usize;
        let sectors = &window[start..start + 1024];
        if host.is_multiple_of(SECTOR)
            && sectors[512..520] == *b"EFI PART"
            && le64(&sectors[544..552]).checked_add(1) == Some(capacity / SECTOR)
        {
            candidates.push((3, host));
            if candidates.iter().filter(|row| row.0 == 3).count() >= LIMIT {
                break;
            }
            continue;
        }
        if candidates.iter().any(|row| row.0 == 3)
            || candidates.len() >= LIMIT
            || sectors[510..512] != *b"\x55\xaa"
        {
            continue;
        }
        if fs_signature(&sectors[..512]) {
            candidates.push((1, host));
            continue;
        }
        if let Some(partition) = sectors[446..510].as_chunks::<16>().0.iter().find(|row| {
            matches!(
                row[4],
                0x07 | 0x83 | 0x0b | 0x0c | 0x01 | 0x04 | 0x06 | 0x0e | 0xee
            )
        }) {
            let start = u64::from(le32(&partition[8..12]));
            let count = u64::from(le32(&partition[12..16]));
            if start != 0 && start + count <= capacity / SECTOR {
                source.read_at(
                    host.checked_add(start * SECTOR).ok_or_else(overflow)?,
                    &mut boot,
                )?;
                if fs_signature(&boot) || boot[..4] == *b"XFSB" || boot[1080..1082] == *b"\x53\xef"
                {
                    candidates.push((2, host));
                }
            }
        }
    }
    if candidates.iter().any(|row| row.0 == 3) {
        candidates.retain(|row| row.0 == 3);
    }
    candidates.sort_by_key(|row| std::cmp::Reverse(row.0));
    Ok(candidates
        .into_iter()
        .take(LIMIT)
        .map(|(_, host)| host)
        .collect())
}

fn fs_signature(boot: &[u8]) -> bool {
    matches!(&boot[3..11], b"NTFS    " | b"EXFAT   ")
        || boot[82..90] == *b"FAT32   "
        || crate::fat::Small::parse(boot).is_some()
}

fn le32(bytes: &[u8]) -> u32 {
    u32::from_le_bytes(bytes.try_into().expect("little-endian word"))
}

fn le64(bytes: &[u8]) -> u64 {
    u64::from_le_bytes(bytes.try_into().expect("little-endian word"))
}
