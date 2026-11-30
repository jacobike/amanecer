// SPDX-License-Identifier: GPL-3.0-or-later
//! Hosted sparse VMDK layouts and stream-optimized recovery.

pub mod chain;
pub mod set;

use super::{
    free_at, overflow, read_file, reconstruct_internal, Extent, HostOptions, ParentGuest,
    PlainLayout, Recovery,
};
use crate::ntfs::volume::Boot;
use amanecer_io::{compression::inflate, ByteSource};
use std::{
    cell::RefCell,
    collections::{BTreeMap, BTreeSet, HashSet},
    io,
};

const SECTOR: u64 = 512;
const GD_AT_END: u64 = u64::MAX;
const FLAG_REDUNDANT: u32 = 2;
const FLAG_ZERO: u32 = 4;
const FLAG_COMPRESSED: u32 = 1 << 16;
const MAX_GD: u64 = 1 << 22;
const MAX_TABLE_WORDS: u64 = 1 << 25;
/// Grain markers indexed per stream as possible continuations.
const CANDIDATE_LIMIT: usize = 1 << 22;

pub type SparseRecovery = Recovery<SparseLayout>;

#[derive(Clone)]
pub struct Header {
    pub version: u32,
    pub flags: u32,
    capacity: u64,
    grain_size: u64,
    descriptor_offset: u64,
    descriptor_size: u64,
    table_entries: u64,
    redundant: u64,
    directory: u64,
    overhead: u64,
    clean_newline: bool,
}

impl Header {
    fn parse(bytes: &[u8; 512]) -> io::Result<Self> {
        let u32_at = |i| u32::from_le_bytes(bytes[i..i + 4].try_into().expect("header word"));
        let u64_at = |i| u64::from_le_bytes(bytes[i..i + 8].try_into().expect("header word"));
        let header = Self {
            version: u32_at(4),
            flags: u32_at(8),
            capacity: u64_at(12),
            grain_size: u64_at(20),
            descriptor_offset: u64_at(28),
            descriptor_size: u64_at(36),
            table_entries: u32_at(44).into(),
            redundant: u64_at(48),
            directory: u64_at(56),
            overhead: u64_at(64),
            clean_newline: bytes[73..77] == *b"\n \r\n",
        };
        if bytes[..4] != *b"KDMV"
            || !(1..=1 << 42).contains(&header.capacity)
            || !(1..=1 << 16).contains(&header.grain_size)
            || !(1..=4096).contains(&header.table_entries)
            || header
                .capacity
                .div_ceil(header.grain_size * header.table_entries)
                > MAX_GD
        {
            return Err(invalid("invalid sparse VMDK geometry"));
        }
        Ok(header)
    }

    pub fn read(source: &mut impl ByteSource, offset: u64) -> io::Result<Self> {
        let mut bytes = [0; 512];
        source.read_at(offset, &mut bytes)?;
        Self::parse(&bytes)
    }

    pub fn stream(&self) -> bool {
        self.flags & FLAG_COMPRESSED != 0 || self.directory == GD_AT_END
    }

    pub fn virtual_size(&self) -> u64 {
        self.capacity * SECTOR
    }

    pub fn block_size(&self) -> u64 {
        self.grain_size * SECTOR
    }
}

#[derive(Default)]
struct Tables {
    zero: BTreeSet<u64>,
    blocks: BTreeMap<u64, u64>,
    directory: u64,
}

fn tables(
    header: &Header,
    read: &mut impl FnMut(u64, &mut [u8]) -> io::Result<()>,
    warnings: &mut Vec<String>,
) -> io::Result<Tables> {
    if header.directory == GD_AT_END {
        return Ok(Tables::default());
    }
    let count = header
        .capacity
        .div_ceil(header.grain_size * header.table_entries);
    let mut directory_data = vec![0; count as usize * 4];
    let mut table_data = vec![0; header.table_entries as usize * 4];
    let mut best: Option<Tables> = None;
    let mut words = 0;
    for (name, directory) in [
        ("primary", header.directory),
        ("redundant", header.redundant),
    ] {
        if directory == 0 || (name == "redundant" && header.flags & FLAG_REDUNDANT == 0) {
            continue;
        }
        read_sectors(read, directory, &mut directory_data)?;
        let mut blocks = BTreeMap::new();
        let mut zero = BTreeSet::new();
        let mut seen = HashSet::new();
        for (i, word) in directory_data.as_chunks::<4>().0.iter().enumerate() {
            let table = u32::from_le_bytes(*word);
            if table == 0 {
                continue;
            }
            if !seen.insert(table) {
                warnings.push(format!(
                    "{name} grain directory names grain table {table} twice"
                ));
                continue;
            }
            words += header.table_entries;
            if words > MAX_TABLE_WORDS {
                return Err(unsupported("VMDK grain tables exceed the recovery budget"));
            }
            read(u64::from(table) * SECTOR, &mut table_data)?;
            let first = i as u64 * header.table_entries;
            for (j, word) in table_data.as_chunks::<4>().0.iter().enumerate() {
                let grain = u32::from_le_bytes(*word);
                if grain > 1 {
                    blocks.insert(first + j as u64, u64::from(grain) * SECTOR);
                } else if grain == 1 && header.flags & FLAG_ZERO != 0 {
                    zero.insert(first + j as u64);
                }
            }
        }
        let populated = !blocks.is_empty();
        if best
            .as_ref()
            .is_none_or(|best| best.blocks.len() < blocks.len())
        {
            best = Some(Tables {
                blocks,
                zero,
                directory,
            });
        }
        if name == "primary" && populated {
            break;
        }
    }
    if let Some(best) = best {
        if best.directory != header.directory {
            warnings.push("primary grain directory unusable; redundant copy used".into());
        }
        Ok(best)
    } else {
        warnings.push("no readable grain directory".into());
        Ok(Tables::default())
    }
}

fn descriptor(
    header: &Header,
    mut read: impl FnMut(u64, &mut [u8]) -> io::Result<()>,
) -> io::Result<String> {
    if header.descriptor_offset == 0 || !(1..2048).contains(&header.descriptor_size) {
        return Ok(String::new());
    }
    let mut bytes = vec![0; header.descriptor_size as usize * SECTOR as usize];
    read_sectors(&mut read, header.descriptor_offset, &mut bytes)?;
    Ok(
        String::from_utf8_lossy(bytes.split(|&byte| byte == 0).next().unwrap_or_default())
            .into_owned(),
    )
}

fn initial_warnings(header: &Header) -> Vec<String> {
    if header.clean_newline {
        Vec::new()
    } else {
        vec!["newline-detection bytes damaged (file was transferred in text mode?)".into()]
    }
}

#[derive(Default)]
pub struct Links {
    pub cid: String,
    pub parent_cid: String,
    pub parent_hint: String,
}

impl Links {
    pub fn from_fields(cid: String, mut parent_cid: String, parent_hint: String) -> Self {
        if parent_cid.eq_ignore_ascii_case("ffffffff") {
            parent_cid.clear();
        }
        Self {
            cid,
            parent_cid,
            parent_hint,
        }
    }

    fn parse(descriptor: &str) -> Self {
        let field = |name| {
            descriptor
                .lines()
                .filter_map(|line| line.split_once('='))
                .find(|(key, _)| key.trim() == name)
                .map_or("", |(_, value)| value.trim().trim_matches('"'))
        };
        Self::from_fields(
            field("CID").to_lowercase(),
            field("parentCID").to_lowercase(),
            field("parentFileNameHint").to_owned(),
        )
    }

    pub fn warning(&self) -> Option<String> {
        (!self.parent_cid.is_empty()).then(|| {
            format!(
                "delta link; parent {} (CID {}) is needed for unchanged grains",
                super::hint_repr(&self.parent_hint),
                self.parent_cid,
            )
        })
    }
}

pub struct SparseLayout {
    pub header: Header,
    pub descriptor: String,
    pub links: Links,
    pub zero: BTreeSet<u64>,
    pub blocks: BTreeMap<u64, u64>,
    pub warnings: Vec<String>,
    pub file_size: u64,
    metadata: u64,
}

pub fn reconstruct_sparse(
    source: &mut impl ByteSource,
    offset: u64,
    options: HostOptions<'_>,
) -> io::Result<SparseRecovery> {
    reconstruct_internal(source, offset, options, None, &[], false)
}

impl SparseRecovery {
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

impl PlainLayout for SparseLayout {
    const FORMAT: &'static str = "VMDK";

    fn parse(source: &mut impl ByteSource, map: &[Extent], _replay_log: bool) -> io::Result<Self> {
        let mut read = |pos, out: &mut [u8]| read_file(source, map, pos, out);
        let mut bytes = [0; 512];
        read(0, &mut bytes)?;
        let header = Header::parse(&bytes)?;
        if header.stream() {
            return Err(invalid("expected a hosted sparse VMDK"));
        }
        let descriptor = descriptor(&header, &mut read)?;
        let links = Links::parse(&descriptor);
        let mut warnings = initial_warnings(&header);
        let Tables { blocks, zero, .. } = tables(&header, &mut read, &mut warnings)?;
        warnings.extend(links.warning());
        let metadata = sector(
            header
                .overhead
                .max(header.directory.checked_add(1).ok_or_else(overflow)?),
        )?;
        let file_size = blocks
            .values()
            .map(|offset| offset + header.block_size())
            .max()
            .unwrap_or(0)
            .max(metadata);
        Ok(Self {
            header,
            descriptor,
            links,
            zero,
            blocks,
            warnings,
            file_size,
            metadata,
        })
    }

    fn virtual_size(&self) -> u64 {
        self.header.virtual_size()
    }
    fn block_size(&self) -> u64 {
        self.header.block_size()
    }
    fn file_size(&self) -> u64 {
        self.file_size
    }
    fn metadata_end(&self) -> u64 {
        self.metadata
    }
    fn blocks(&self) -> &BTreeMap<u64, u64> {
        &self.blocks
    }
    fn warnings(&self) -> &[String] {
        &self.warnings
    }

    fn read_guest(
        &self,
        source: &mut impl ByteSource,
        map: &[Extent],
        parent: Option<&dyn ParentGuest>,
        offset: u64,
        out: &mut [u8],
    ) -> io::Result<()> {
        let block_size = self.block_size();
        out.fill(0);
        let limit = self
            .virtual_size()
            .saturating_sub(offset)
            .min(out.len() as u64) as usize;
        let mut done = 0;
        while done < limit {
            let position = offset + done as u64;
            let length = (block_size - position % block_size).min((limit - done) as u64) as usize;
            if let Some(file) = self.file_offset(position) {
                read_file(source, map, file, &mut out[done..done + length])?;
            } else if let Some(parent) =
                parent.filter(|_| !self.zero.contains(&(position / block_size)))
            {
                parent.read(source, position, &mut out[done..done + length])?;
            }
            done += length;
        }
        Ok(())
    }
}

pub struct StreamRecovery {
    pub header: Header,
    pub links: Links,
    offset: u64,
    zero: BTreeSet<u64>,
    pub file_size: u64,
    pub table_source: &'static str,
    pub warnings: Vec<String>,
    pub notes: Vec<String>,
    pub messages: Vec<String>,
    pub guest_volumes: Vec<u64>,
    pub grains: BTreeMap<u64, (u64, u64)>,
    pub missing_grains: BTreeMap<u64, u64>,
    pub unconfirmed: Vec<(u64, u64)>,
    pub partial_without_table: bool,
    pub footer_headers: Vec<u64>,
    map: Vec<Extent>,
    cache: RefCell<Option<(u64, Vec<u8>)>>,
}

pub fn reconstruct_stream(
    source: &mut impl ByteSource,
    offset: u64,
    options: HostOptions<'_>,
) -> io::Result<StreamRecovery> {
    map_stream(source, offset, options, &[], false)
}

fn map_stream(
    source: &mut impl ByteSource,
    offset: u64,
    options: HostOptions<'_>,
    exclude: &[(u64, u64)],
    supplied: bool,
) -> io::Result<StreamRecovery> {
    let header = Header::read(source, offset)?;
    let host_limit = source.len().min(options.limit.unwrap_or(source.len()));
    let room = |at| {
        let limit = free_at(options.free, at).map_or(host_limit, |(start, length)| {
            (start + length).min(host_limit)
        });
        exclude
            .iter()
            .filter_map(|&(start, length)| {
                (start.saturating_add(length) > at).then_some(start.max(at))
            })
            .fold(limit, u64::min)
    };
    let metadata_size = sector(header.overhead)?;
    offset.checked_add(metadata_size).ok_or_else(overflow)?;
    // The header's fragment may end before the tables do.
    let metadata_mapped = metadata_size.min(room(offset).saturating_sub(offset));
    if !header.stream() || (supplied && (metadata_size == 0 || metadata_mapped < metadata_size)) {
        return Err(unsupported(
            "stream-optimized VMDK metadata is not mapped in one extent",
        ));
    }
    let metadata_limit = if supplied {
        host_limit
    } else {
        metadata_mapped
    };
    let mut read = |file, out: &mut [u8]| read_bounded(source, offset, metadata_limit, file, out);
    let links = Links::parse(&descriptor(&header, &mut read)?);
    let mut warnings = initial_warnings(&header);
    let mut tables = tables(&header, &mut read, &mut warnings)?;
    let grain_count = header.capacity.div_ceil(header.grain_size);
    let duplicate_locations = || {
        if tables
            .blocks
            .values()
            .is_sorted_by(|left, right| left < right)
        {
            return false;
        }
        let mut seen = HashSet::new();
        tables.blocks.values().any(|&offset| !seen.insert(offset))
    };
    let invalid_table = tables
        .blocks
        .last_key_value()
        .is_some_and(|(&index, _)| index >= grain_count)
        || tables
            .zero
            .last()
            .is_some_and(|&index| index >= grain_count)
        || tables.blocks.values().any(|&at| at < metadata_size)
        || duplicate_locations();
    if invalid_table {
        if supplied {
            return Err(invalid(
                "supplied VMDK stream has an inconsistent grain directory",
            ));
        }
        tables = Tables::default();
    }
    let table = tables.blocks;
    let mut walk = StreamWalk {
        header: &header,
        options,
        host_limit,
        table: &table,
        exclude,
        map: Vec::from_iter(
            (metadata_mapped > 0)
                .then(|| stream_extent(0, metadata_mapped, offset, "header-fragment")),
        ),
        grains: BTreeMap::new(),
        messages: Vec::new(),
        candidates: None,
        candidates_cut: false,
        encoded: Vec::new(),
    };
    let mut file_start = metadata_size;
    let mut host_start = offset + metadata_size;
    let mut file = file_start;
    let mut host = host_start;
    let mut marker = [0; 512];
    let mut last_index = None;
    let mut footer_headers = Vec::new();
    let mut end_marker = false;
    let mut unconfirmed = Vec::new();
    let mut tentative = None;
    if supplied && !table.is_empty() {
        for (&index, &at) in &table {
            if at < metadata_size || host_limit.saturating_sub(at) < SECTOR {
                return Err(invalid(
                    "supplied VMDK stream table points outside the file",
                ));
            }
            source.read_at(at, &mut marker)?;
            let Some(StreamItem::Grain(grain)) = stream_item(&header, &marker) else {
                return Err(invalid(
                    "supplied VMDK stream table points to an invalid grain",
                ));
            };
            if grain.index != index
                || host_limit - at < grain.length()
                || !walk.check(source, at, grain)?
            {
                return Err(invalid(
                    "supplied VMDK stream table and verified grains disagree",
                ));
            }
            walk.grains.insert(index, (at, grain.size));
        }
        file = host_limit;
        walk.push_extent(file_start, file, host_start);
    } else {
        loop {
            let limit = room(host_start);
            let available = limit.saturating_sub(host);
            let item = if available >= SECTOR {
                source.read_at(host, &mut marker)?;
                stream_item(&header, &marker)
            } else {
                None
            };
            match item {
                Some(StreamItem::Grain(grain))
                    if footer_headers.is_empty()
                        && grain.length() <= available
                        && walk.expected(grain.index, file)
                        && walk.check(source, host, grain)? =>
                {
                    walk.grains.insert(grain.index, (file, grain.size));
                    last_index = Some(last_index.map_or(grain.index, |i: u64| i.max(grain.index)));
                    file += grain.length();
                    host += grain.length();
                }
                Some(StreamItem::Metadata {
                    kind: 0,
                    length: SECTOR,
                }) if (header.directory != GD_AT_END || !footer_headers.is_empty())
                    && table.values().all(|&at| at < file) =>
                {
                    end_marker = true;
                    file += SECTOR;
                    walk.push_extent(file_start, file, host_start);
                    break;
                }
                Some(StreamItem::Metadata { kind, length })
                    if footer_headers.is_empty() && kind != 0 && length <= available =>
                {
                    if kind == 3 && length == 2 * SECTOR {
                        source.read_at(host + SECTOR, &mut marker)?;
                        if Header::parse(&marker).is_ok_and(|footer| {
                            footer.capacity == header.capacity
                                && footer.grain_size == header.grain_size
                        }) {
                            footer_headers.push(host + SECTOR);
                        }
                    }
                    file += length;
                    host += length;
                }
                _ if supplied && available == 0 => {
                    walk.push_extent(file_start, file, host_start);
                    break;
                }
                _ if supplied => {
                    return Err(invalid(
                        "supplied VMDK stream contains an unverified grain or marker",
                    ));
                }
                _ => {
                    let current = match item {
                        Some(StreamItem::Grain(grain)) if walk.expected(grain.index, file) => {
                            Some(grain)
                        }
                        _ => None,
                    };
                    let stop = StreamBreak {
                        file,
                        host,
                        host_start,
                        limit,
                        last_index,
                        current,
                    };
                    let join = if table.is_empty() {
                        last_index.is_none_or(|index| index + 1 < grain_count)
                    } else {
                        table.values().any(|&expected| expected >= file)
                    };
                    let local = if table.is_empty() && footer_headers.is_empty() {
                        walk.next_after_grain(source, stop)?
                    } else {
                        None
                    };
                    let join = if join && footer_headers.is_empty() {
                        walk.find_join(source, stop, local.is_none())?
                    } else {
                        None
                    };
                    let Some(join) = join else {
                        walk.push_extent(file_start, file, host_start);
                        let next = if !table.is_empty() && footer_headers.is_empty() {
                            walk.next_expected_in_place(source, stop)?
                        } else {
                            local
                        };
                        // Nothing adjoins the break. The stream goes on at the next grain
                        // found anywhere; the stretch before it is lost.
                        let next = match next {
                            None if footer_headers.is_empty() => {
                                walk.next_anywhere(source, stop, &room)?
                            }
                            next => next,
                        };
                        if let Some(next) = next {
                            unconfirmed.push((file, next.file));
                            walk.messages.push(format!(
                                "stream: fragment {} ends at file {file:#x}; next at host {:#x} (grain {} found by its marker; stretch lost)",
                                walk.messages.len() + 1, next.host, next.index,
                            ));
                            file = next.file;
                            file_start = next.file;
                            host = next.host;
                            host_start = next.host;
                            continue;
                        }
                        if walk.grains.is_empty() {
                            return Err(no_surviving_grains(supplied));
                        }
                        break;
                    };
                    let boundary = file + join.head;
                    walk.push_extent(file_start, boundary, host_start);
                    // A standalone marker can belong to another stream
                    // with the same geometry. Commit a marker-only join once
                    // the sequence reaches the end, or keep the verified prefix.
                    if join.split.is_none() {
                        tentative.get_or_insert(TentativeJoin {
                            file,
                            map_len: walk.map.len(),
                            messages_len: walk.messages.len(),
                            footer_len: footer_headers.len(),
                            unconfirmed_len: unconfirmed.len(),
                        });
                    }
                    let reason = if let Some(grain) = join.split {
                        walk.grains.insert(grain.index, (file, grain.size));
                        last_index = Some(grain.index);
                        file += grain.length();
                        format!("grain {} joined across the boundary", grain.index)
                    } else {
                        format!("grain {} starts the next fragment", join.index)
                    };
                    walk.messages.push(format!(
                    "stream: fragment {} ends at file {boundary:#x}; next at host {:#x} ({reason})",
                    walk.messages.len() + 1,
                    join.start,
                ));
                    file_start = boundary;
                    host_start = join.start;
                    host = join.next;
                }
            }
        }
    }
    if let Some(boundary) = tentative.filter(|_| !end_marker) {
        file = boundary.file;
        walk.map.truncate(boundary.map_len);
        walk.messages.truncate(boundary.messages_len);
        walk.grains.retain(|_, (at, _)| *at < file);
        footer_headers.truncate(boundary.footer_len);
        unconfirmed.truncate(boundary.unconfirmed_len);
        if walk.grains.is_empty() {
            return Err(no_surviving_grains(supplied));
        }
    }
    let StreamWalk {
        map,
        grains,
        messages,
        candidates_cut,
        ..
    } = walk;
    let table_source = if table.is_empty() {
        "grain markers"
    } else {
        "grain directory (header)"
    };
    if table.is_empty() {
        warnings.clear();
    }
    if invalid_table {
        warnings.push("grain directory is inconsistent; using surviving grain markers".into());
    }
    let missing_grains: BTreeMap<_, _> = table
        .iter()
        .filter(|(index, offset)| {
            grains
                .get(index)
                .is_none_or(|(marker, _)| marker != *offset)
        })
        .map(|(&index, &offset)| (index, offset))
        .collect();
    if missing_grains.values().any(|&at| {
        let covered = map.partition_point(|extent| extent.end() <= at);
        map.get(covered).is_some_and(|extent| extent.file < at + 12)
    }) {
        return Err(invalid(
            "VMDK stream table references overlap verified stream bytes",
        ));
    }
    let mut notes = warnings.clone();
    if metadata_mapped < metadata_size {
        notes.push(
            "header area of the stream crosses a fragment boundary; tables there may be incomplete"
                .into(),
        );
    }
    if !supplied && !end_marker {
        notes.push(format!(
            "stream ends without an end-of-stream marker at file offset {file:#x}: no continuation found",
        ));
    }
    if !unconfirmed.is_empty() {
        let placement = if table.is_empty() {
            "are approximate"
        } else {
            "from the grain directory"
        };
        notes.push(format!(
            "{} stretch(es) of the stream could not be followed (overwritten or missing); later grains were placed by their markers, their file offsets {placement}",
            unconfirmed.len(),
        ));
    }
    if candidates_cut {
        notes.push(format!(
            "the host holds more than {CANDIDATE_LIMIT} grain markers of this geometry; only the first {CANDIDATE_LIMIT} were tried as continuations"
        ));
    }
    if !table.is_empty() {
        notes.push(format!(
            "grain directory lists {} grains; {} placed",
            table.len(),
            table.len() - missing_grains.len(),
        ));
    }
    let footer_headers = if end_marker {
        Vec::from_iter(footer_alias(source, &header, &map, file)?)
    } else {
        Vec::new()
    };
    let mut recovery = StreamRecovery {
        header,
        links,
        offset,
        zero: tables.zero,
        file_size: file,
        table_source,
        warnings,
        notes,
        messages,
        guest_volumes: Vec::new(),
        grains,
        missing_grains,
        // A stretch of no length (the next grain follows on in the file) leaves nothing unconfirmed.
        unconfirmed: unconfirmed
            .into_iter()
            .filter(|(start, end)| end > start)
            .collect(),
        partial_without_table: !end_marker && table.is_empty() && !supplied,
        footer_headers,
        map,
        cache: RefCell::new(None),
    };
    recovery.guest_volumes = stream_volumes(&mut StreamGuest {
        recovery: &recovery,
        source,
    })?;
    Ok(recovery)
}

/// The host offset of the header repeated in a complete stream's footer: the candidate found
/// there is this container, not another one.
fn footer_alias(
    source: &mut impl ByteSource,
    header: &Header,
    map: &[Extent],
    size: u64,
) -> io::Result<Option<u64>> {
    let Some(start) = size.checked_sub(3 * SECTOR).filter(|&start| {
        header.directory == GD_AT_END
            && header
                .overhead
                .checked_mul(SECTOR)
                .is_some_and(|metadata| start >= metadata)
    }) else {
        return Ok(None);
    };
    let Some(host) = map
        .iter()
        .find(|extent| extent.file <= start && start < extent.end())
        .filter(|extent| extent.end() >= size)
        .and_then(|extent| Some(extent.host? + (start - extent.file)))
    else {
        return Ok(None);
    };
    let mut sectors = [0; 3 * SECTOR as usize];
    source.read_at(host, &mut sectors)?;
    let (marker, rest) = sectors.split_at(SECTOR as usize);
    let (footer, end) = rest.split_at(SECTOR as usize);
    let metadata = |sector: &[u8], kind: u32, length: u64| {
        sector[..8] == length.to_le_bytes()
            && sector[8..12] == [0; 4]
            && sector[12..16] == kind.to_le_bytes()
            && sector[16..].iter().all(|&byte| byte == 0)
    };
    if !metadata(marker, 3, 1) || !metadata(end, 0, 0) {
        return Ok(None);
    }
    let mut original = [0; SECTOR as usize];
    read_file(source, map, 0, &mut original)?;
    // Only the grain directory offsets change in the repeated header.
    if original[..48] != footer[..48] || original[64..] != footer[64..] {
        return Ok(None);
    }
    let directory = u64::from_le_bytes(footer[56..64].try_into().expect("directory sector"));
    let placed = directory
        .checked_mul(SECTOR)
        .is_some_and(|at| at > 0 && at < start + SECTOR);
    Ok(placed.then_some(host + SECTOR))
}

#[derive(Clone, Copy)]
struct Grain {
    index: u64,
    size: u64,
}

impl Grain {
    fn length(self) -> u64 {
        (self.size + 12).next_multiple_of(SECTOR)
    }

    fn from_marker(header: &Header, lba: u64, size: u64) -> Option<Self> {
        (lba < header.capacity
            && lba.is_multiple_of(header.grain_size)
            && (1..=header.block_size() + 2048).contains(&size))
        .then_some(Self {
            index: lba / header.grain_size,
            size,
        })
    }

    fn validates(self, header: &Header, bytes: &[u8]) -> bool {
        let lba = self.index * header.grain_size;
        let wanted = header.block_size().min((header.capacity - lba) * SECTOR);
        inflate(bytes, "zlib", header.block_size() as usize, false)
            .is_some_and(|bytes| bytes.len() as u64 >= wanted)
    }
}

enum StreamItem {
    Grain(Grain),
    Metadata { kind: u32, length: u64 },
}

fn stream_item(header: &Header, marker: &[u8; 512]) -> Option<StreamItem> {
    let lba = u64::from_le_bytes(marker[..8].try_into().expect("marker LBA"));
    let size = u64::from(u32::from_le_bytes(
        marker[8..12].try_into().expect("marker size"),
    ));
    if size > 0 {
        return Grain::from_marker(header, lba, size).map(StreamItem::Grain);
    }
    let kind = u32::from_le_bytes(marker[12..16].try_into().expect("marker type"));
    (kind <= 3 && lba <= 1 << 20 && marker[16..].iter().all(|&byte| byte == 0)).then(|| {
        StreamItem::Metadata {
            kind,
            length: (1 + lba) * SECTOR,
        }
    })
}

#[derive(Clone, Copy)]
struct StreamBreak {
    file: u64,
    host: u64,
    host_start: u64,
    limit: u64,
    last_index: Option<u64>,
    current: Option<Grain>,
}

struct TentativeJoin {
    file: u64,
    map_len: usize,
    messages_len: usize,
    footer_len: usize,
    unconfirmed_len: usize,
}

struct ExpectedGrain {
    index: u64,
    file: u64,
    host: u64,
}

struct StreamJoin {
    head: u64,
    start: u64,
    next: u64,
    index: u64,
    split: Option<Grain>,
}

struct StreamCandidate {
    rank: u8,
    host: u64,
    grain: Grain,
}

struct StreamWalk<'a> {
    header: &'a Header,
    options: HostOptions<'a>,
    host_limit: u64,
    table: &'a BTreeMap<u64, u64>,
    exclude: &'a [(u64, u64)],
    map: Vec<Extent>,
    grains: BTreeMap<u64, (u64, u64)>,
    messages: Vec<String>,
    candidates: Option<BTreeMap<u64, Vec<StreamCandidate>>>,
    /// The host holds more grain markers than the index keeps.
    candidates_cut: bool,
    encoded: Vec<u8>,
}

impl StreamWalk<'_> {
    fn expected(&self, grain: u64, file: u64) -> bool {
        self.table.get(&grain).is_none_or(|&mapped| mapped == file)
    }

    fn expected_join(&self, grain: u64, file: u64) -> bool {
        self.table.is_empty() || self.table.get(&grain) == Some(&file)
    }

    fn push_extent(&mut self, file: u64, end: u64, host: u64) {
        if end > file {
            self.map
                .push(stream_extent(file, end - file, host, "stream-walk"));
        }
    }

    fn check(&mut self, source: &mut impl ByteSource, host: u64, grain: Grain) -> io::Result<bool> {
        self.encoded.resize(grain.size as usize, 0);
        source.read_at(host + 12, &mut self.encoded)?;
        Ok(grain.validates(self.header, &self.encoded))
    }

    fn next_after_grain(
        &mut self,
        source: &mut impl ByteSource,
        stop: StreamBreak,
    ) -> io::Result<Option<ExpectedGrain>> {
        let Some(damaged) = stop.current else {
            return Ok(None);
        };
        let Some(host) = stop.host.checked_add(damaged.length()) else {
            return Ok(None);
        };
        let file = stop
            .file
            .checked_add(damaged.length())
            .ok_or_else(overflow)?;
        if stop.limit.saturating_sub(host) < SECTOR {
            return Ok(None);
        }
        let mut marker = [0; 512];
        source.read_at(host, &mut marker)?;
        let Some(StreamItem::Grain(next)) = stream_item(self.header, &marker) else {
            return Ok(None);
        };
        if next.index <= damaged.index
            || stop.last_index.is_some_and(|last| next.index <= last)
            || next.length() > stop.limit - host
            || !self.check(source, host, next)?
        {
            return Ok(None);
        }
        Ok(Some(ExpectedGrain {
            index: next.index,
            file,
            host,
        }))
    }

    fn next_expected_in_place(
        &mut self,
        source: &mut impl ByteSource,
        stop: StreamBreak,
    ) -> io::Result<Option<ExpectedGrain>> {
        const VERIFY_LIMIT: usize = 256;
        let mut later: Vec<_> = self
            .table
            .iter()
            .filter(|(&index, &file)| {
                file > stop.file && stop.last_index.is_none_or(|last| index > last)
            })
            .collect();
        later.sort_unstable_by_key(|(&index, &file)| (file, index));
        let mut marker = [0; 512];
        for (&index, &file) in later.into_iter().take(VERIFY_LIMIT) {
            let Some(host) = stop.host.checked_add(file - stop.file) else {
                break;
            };
            if stop.limit.saturating_sub(host) < SECTOR {
                break;
            }
            source.read_at(host, &mut marker)?;
            let Some(StreamItem::Grain(grain)) = stream_item(self.header, &marker) else {
                continue;
            };
            if grain.index == index
                && grain.length() <= stop.limit - host
                && self.check(source, host, grain)?
            {
                return Ok(Some(ExpectedGrain { index, file, host }));
            }
        }
        Ok(None)
    }

    /// The first verified grain after the last one read, wherever it lies outside the ranges
    /// already followed. Without a grain directory its file offset is approximate.
    fn next_anywhere(
        &mut self,
        source: &mut impl ByteSource,
        stop: StreamBreak,
        room: &impl Fn(u64) -> u64,
    ) -> io::Result<Option<ExpectedGrain>> {
        if self.map.len() >= 100_000 {
            return Ok(None);
        }
        if self.candidates.is_none() {
            let (candidates, cut) = stream_candidates(
                source,
                self.header,
                self.options.free,
                self.host_limit,
                CANDIDATE_LIMIT,
            )?;
            self.candidates = Some(candidates);
            self.candidates_cut = cut;
        }
        let candidates = self.candidates.take().expect("candidate index");
        let start_index = stop.last_index.map_or(0, |index| index + 1);
        let follows = stop
            .file
            .checked_add(stop.current.map_or(0, |grain| grain.length()))
            .ok_or_else(overflow)?;
        let mut found = None;
        'search: for (&index, rows) in candidates.range(start_index..).take(64) {
            // A directory entry before the break cannot be where this grain belongs now.
            let expected = self.table.get(&index).copied();
            if expected.is_some_and(|file| file < stop.file) {
                continue;
            }
            for &StreamCandidate { host, grain, .. } in rows {
                let used = self.map.iter().any(|extent| {
                    extent
                        .host
                        .is_some_and(|from| from <= host && host - from < extent.length)
                });
                if used || host == stop.host || grain.length() > room(host).saturating_sub(host) {
                    continue;
                }
                if self.check(source, host, grain)? {
                    found = Some(ExpectedGrain {
                        index,
                        file: expected.unwrap_or(follows),
                        host,
                    });
                    break 'search;
                }
            }
        }
        self.candidates = Some(candidates);
        Ok(found)
    }

    fn find_join(
        &mut self,
        source: &mut impl ByteSource,
        stop: StreamBreak,
        allow_detached: bool,
    ) -> io::Result<Option<StreamJoin>> {
        let cluster = self.options.cluster;
        let step = usize::try_from(cluster).unwrap_or(usize::MAX);
        if step == 0
            || self.map.len() >= 100_000
            || (stop.current.is_none() && (!allow_detached || !stop.host.is_multiple_of(cluster)))
        {
            return Ok(None);
        }
        if self.candidates.is_none() {
            let (candidates, cut) = stream_candidates(
                source,
                self.header,
                self.options.free,
                self.host_limit,
                CANDIDATE_LIMIT,
            )?;
            self.candidates = Some(candidates);
            self.candidates_cut = cut;
        }
        let candidates = self.candidates.as_ref().expect("candidate index");
        let start_index = stop.last_index.map_or(0, |index| index + 1);
        let location_available = |start, end, used_end| {
            if start >= end
                || end > self.host_limit
                || (start < used_end && stop.host_start < end)
                || self
                    .exclude
                    .iter()
                    .any(|&(base, size)| start < base.saturating_add(size) && base < end)
                || self
                    .map
                    .iter()
                    .any(|extent| extent.overlaps_host(&(start..end)))
            {
                return false;
            }
            self.options.free.is_empty()
                || free_at(self.options.free, start)
                    .is_some_and(|(base, length)| end <= base + length)
        };
        let next_rows = candidates
            .range(start_index..)
            .take(64)
            .flat_map(|(_, rows)| rows);
        if let Some(grain) = stop.current {
            let length = grain.length();
            for &StreamCandidate {
                host: next,
                grain: candidate,
                ..
            } in next_rows.clone()
            {
                if candidate.index <= grain.index
                    || !self.expected_join(candidate.index, stop.file + length)
                {
                    continue;
                }
                let first = cluster - stop.host % cluster;
                for head in (first..length).step_by(step) {
                    let tail = length - head;
                    let Some(start) = next.checked_sub(tail) else {
                        continue;
                    };
                    let end = next.checked_add(candidate.length()).ok_or_else(overflow)?;
                    if head < 12
                        || head > stop.limit.saturating_sub(stop.host)
                        || !start.is_multiple_of(cluster)
                        || !location_available(start, end, stop.host + head)
                    {
                        continue;
                    }
                    let packed = grain.size as usize;
                    let split = ((head - 12) as usize).min(packed);
                    self.encoded.resize(packed, 0);
                    source.read_at(stop.host + 12, &mut self.encoded[..split])?;
                    source.read_at(start, &mut self.encoded[split..])?;
                    if grain.validates(self.header, &self.encoded) {
                        return Ok(Some(StreamJoin {
                            head,
                            start,
                            next,
                            index: candidate.index,
                            split: Some(grain),
                        }));
                    }
                }
            }
        }
        if allow_detached && stop.host.is_multiple_of(cluster) {
            let wanted = self
                .table
                .iter()
                .filter(|(_, at)| **at >= stop.file)
                .min_by_key(|(&index, &at)| (at, index))
                .map(|(&index, _)| index);
            for &StreamCandidate {
                host: next, grain, ..
            } in next_rows
            {
                if !next.is_multiple_of(cluster)
                    || wanted.is_some_and(|index| index != grain.index)
                    || !self.expected_join(grain.index, stop.file)
                    || !location_available(next, next + grain.length(), stop.host)
                {
                    continue;
                }
                self.encoded.resize(grain.size as usize, 0);
                source.read_at(next + 12, &mut self.encoded)?;
                if grain.validates(self.header, &self.encoded) {
                    return Ok(Some(StreamJoin {
                        head: 0,
                        start: next,
                        next,
                        index: grain.index,
                        split: None,
                    }));
                }
            }
        }
        Ok(None)
    }
}

/// A stream with nothing left in it is passed over; one the user supplied as a parent is not.
fn no_surviving_grains(supplied: bool) -> io::Error {
    const REASON: &str = "stream-optimized VMDK has no verified surviving grains";
    let error = unsupported(REASON);
    if supplied {
        error
    } else {
        super::skip_candidate(error, REASON)
    }
}

fn stream_extent(file: u64, length: u64, host: u64, source: &'static str) -> Extent {
    Extent {
        file,
        length,
        host: Some(host),
        source,
        weight: 1.0,
    }
}

fn stream_candidates(
    source: &mut impl ByteSource,
    header: &Header,
    free: &[(u64, u64)],
    limit: u64,
    budget: usize,
) -> io::Result<(BTreeMap<u64, Vec<StreamCandidate>>, bool)> {
    const CHUNK: u64 = 1 << 20;
    let whole = [(0, limit)];
    let spans = if free.is_empty() { &whole } else { free };
    let mut candidates = BTreeMap::<u64, Vec<StreamCandidate>>::new();
    let mut buffer = vec![0; CHUNK as usize];
    let mut count = 0;
    'spans: for &(start, length) in spans {
        let end = start.saturating_add(length).min(limit);
        let mut host = start.next_multiple_of(SECTOR);
        while host < end {
            let size = (end - host).min(CHUNK);
            source.read_at(host, &mut buffer[..size as usize])?;
            for (index, row) in buffer[..size as usize].chunks(SECTOR as usize).enumerate() {
                if row.len() < 14 || row[12] != 0x78 {
                    continue;
                }
                let rank = match row[13] {
                    0x9c => 0,
                    0xda => 1,
                    0x01 => 2,
                    0x5e => 3,
                    _ => continue,
                };
                let lba = u64::from_le_bytes(row[..8].try_into().expect("candidate LBA"));
                let bytes = u32::from_le_bytes(row[8..12].try_into().expect("candidate size"));
                if let Some(grain) = Grain::from_marker(header, lba, u64::from(bytes)) {
                    let at = host + index as u64 * SECTOR;
                    candidates
                        .entry(grain.index)
                        .or_default()
                        .push(StreamCandidate {
                            rank,
                            host: at,
                            grain,
                        });
                    count += 1;
                    if count >= budget {
                        // The index is bounded; the walk goes on with what it holds.
                        break 'spans;
                    }
                }
            }
            host += size;
        }
    }
    for rows in candidates.values_mut() {
        rows.sort_unstable_by_key(|row| (row.rank, row.host));
    }
    Ok((candidates, count >= budget))
}

struct StreamGuest<'a, S> {
    recovery: &'a StreamRecovery,
    source: &'a mut S,
}

impl<S: ByteSource> ByteSource for StreamGuest<'_, S> {
    fn len(&self) -> u64 {
        self.recovery.header.virtual_size()
    }

    fn read_at(&mut self, offset: u64, out: &mut [u8]) -> io::Result<()> {
        self.recovery.read_guest(self.source, offset, out)
    }
}

fn stream_volumes(guest: &mut impl ByteSource) -> io::Result<Vec<u64>> {
    let mut boot = [0u8; 512];
    guest.read_at(0, &mut boot)?;
    if Boot::parse(&boot).is_some() {
        return Ok(vec![0]);
    }
    let mut starts = Vec::new();
    for part in crate::partitions(guest)?.partitions {
        if part.offset >= guest.len()
            || !matches!(part.kind.as_str(), "0x07" | "0x27" | "basic data")
        {
            continue;
        }
        guest.read_at(part.offset, &mut boot)?;
        if Boot::parse(&boot).is_some() {
            starts.push(part.offset);
        }
    }
    Ok(starts)
}

impl StreamRecovery {
    pub fn read_file(
        &self,
        source: &mut (impl ByteSource + ?Sized),
        offset: u64,
        out: &mut [u8],
    ) -> io::Result<()> {
        read_file(source, &self.map, offset, out)
    }

    pub fn fragments(&self) -> impl Iterator<Item = (u64, u64, u64, &'static str)> + '_ {
        self.map
            .iter()
            .filter_map(|extent| Some((extent.file, extent.length, extent.host?, extent.source)))
    }

    pub fn blocks(&self) -> impl Iterator<Item = (u64, u64, u64)> + '_ {
        let found = self
            .grains
            .iter()
            .map(|(&index, &(marker, size))| (index, marker + 8, size + 4));
        // Even when a grain is missing, its table entry identifies the offset
        // of the mandatory four-byte compressed size field in the stream.
        found.chain(
            self.missing_grains
                .iter()
                .map(|(&index, &marker)| (index, marker + 8, 4)),
        )
    }

    fn blocks_parent(&self, index: u64) -> bool {
        self.partial_without_table || self.missing_grains.contains_key(&index)
    }

    pub fn read_guest(
        &self,
        source: &mut (impl ByteSource + ?Sized),
        offset: u64,
        out: &mut [u8],
    ) -> io::Result<()> {
        out.fill(0);
        let size = self.header.block_size();
        let limit = self
            .header
            .virtual_size()
            .saturating_sub(offset)
            .min(out.len() as u64) as usize;
        let mut done = 0;
        while done < limit {
            let pos = offset + done as u64;
            let index = pos / size;
            let within = (pos % size) as usize;
            let length = (size as usize - within).min(limit - done);
            if let Some(&(marker, packed)) = self.grains.get(&index) {
                let mut cache = self.cache.borrow_mut();
                if cache.as_ref().is_none_or(|(known, _)| *known != index) {
                    let mut encoded = vec![0; packed as usize];
                    self.read_file(source, marker + 12, &mut encoded)?;
                    let decoded = inflate(&encoded, "zlib", size as usize, false)
                        .ok_or_else(|| invalid("verified VMDK grain is no longer readable"))?;
                    *cache = Some((index, decoded));
                }
                let bytes = &cache.as_ref().expect("decoded grain").1;
                let copied = bytes.len().saturating_sub(within).min(length);
                if copied > 0 {
                    out[done..done + copied].copy_from_slice(&bytes[within..within + copied]);
                }
            }
            done += length;
        }
        Ok(())
    }

    pub fn host_ranges(&self, offset: u64, length: u64) -> io::Result<Vec<(u64, Option<u64>)>> {
        let end = offset.checked_add(length).ok_or_else(overflow)?;
        let block_size = self.header.block_size();
        let mut spans = Vec::new();
        let mut pos = offset;
        while pos < end {
            let take = (end - pos).min(block_size - pos % block_size);
            let host = self
                .grains
                .get(&(pos / block_size))
                .and_then(|(marker, _)| {
                    let file = marker + 8;
                    let index = self.map.partition_point(|extent| extent.end() <= file);
                    let extent = self.map.get(index)?;
                    let host = extent.host?;
                    (extent.file <= file).then(|| host + file - extent.file)
                });
            spans.push((take, host));
            pos += take;
        }
        Ok(spans)
    }
}

fn read_bounded(
    source: &mut impl ByteSource,
    host: u64,
    size: u64,
    file: u64,
    out: &mut [u8],
) -> io::Result<()> {
    let count = size.saturating_sub(file).min(out.len() as u64) as usize;
    out[count..].fill(0);
    if count > 0 {
        source.read_at(
            host.checked_add(file).ok_or_else(overflow)?,
            &mut out[..count],
        )?;
    }
    Ok(())
}

/// Read at a sector the header names. One past every addressable byte holds nothing.
fn read_sectors(
    read: &mut impl FnMut(u64, &mut [u8]) -> io::Result<()>,
    sector: u64,
    out: &mut [u8],
) -> io::Result<()> {
    match sector
        .checked_mul(SECTOR)
        .filter(|start| start.checked_add(out.len() as u64).is_some())
    {
        Some(start) => read(start, out),
        None => {
            out.fill(0);
            Ok(())
        }
    }
}

fn sector(offset: u64) -> io::Result<u64> {
    offset.checked_mul(SECTOR).ok_or_else(overflow)
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn unsupported(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::Unsupported, message)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write as _;

    struct Disk(Vec<u8>);

    impl ByteSource for Disk {
        fn len(&self) -> u64 {
            self.0.len() as u64
        }

        fn read_at(&mut self, offset: u64, out: &mut [u8]) -> io::Result<()> {
            out.fill(0);
            if let Some(bytes) = usize::try_from(offset).ok().and_then(|at| self.0.get(at..)) {
                let length = out.len().min(bytes.len());
                out[..length].copy_from_slice(&bytes[..length]);
            }
            Ok(())
        }
    }

    const GRAIN: usize = 4096;
    const GRAINS: usize = 4;

    /// A stream-optimized extent of four grains with its tables in the footer.
    fn stream() -> Vec<u8> {
        let mut file = vec![0; GRAIN];
        file[..4].copy_from_slice(b"KDMV");
        file[4..8].copy_from_slice(&3u32.to_le_bytes());
        file[8..12].copy_from_slice(&(1u32 | 1 << 16 | 1 << 17).to_le_bytes());
        file[12..20].copy_from_slice(&((GRAINS * GRAIN / 512) as u64).to_le_bytes());
        file[20..28].copy_from_slice(&((GRAIN / 512) as u64).to_le_bytes());
        file[44..48].copy_from_slice(&512u32.to_le_bytes());
        file[56..64].copy_from_slice(&GD_AT_END.to_le_bytes());
        file[64..72].copy_from_slice(&((GRAIN / 512) as u64).to_le_bytes());
        file[73..77].copy_from_slice(b"\n \r\n");
        file[77..79].copy_from_slice(&1u16.to_le_bytes());
        let header = file[..512].to_vec();
        for index in 0..GRAINS {
            let mut encoder =
                flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
            encoder.write_all(&[b'A' + index as u8; GRAIN]).unwrap();
            let data = encoder.finish().unwrap();
            let start = file.len();
            file.extend(((index * GRAIN / 512) as u64).to_le_bytes());
            file.extend((data.len() as u32).to_le_bytes());
            file.extend(data);
            file.resize(start + (file.len() - start).next_multiple_of(512), 0);
        }
        let mut marker = [0; 512];
        marker[..8].copy_from_slice(&1u64.to_le_bytes());
        marker[12..16].copy_from_slice(&3u32.to_le_bytes());
        file.extend(marker);
        let mut footer = header;
        footer[56..64].copy_from_slice(&2u64.to_le_bytes());
        file.extend(footer);
        file.extend([0; 512]);
        file
    }

    fn host(file: &[u8]) -> Disk {
        let mut bytes = vec![0; 2 * GRAIN];
        bytes.extend(file);
        bytes.resize(bytes.len() + 4 * GRAIN, 0);
        Disk(bytes)
    }

    fn recover(disk: &mut Disk, free: &[(u64, u64)]) -> io::Result<StreamRecovery> {
        let options = HostOptions {
            free,
            limit: None,
            hints: &[],
            cluster: 4096,
        };
        reconstruct_stream(disk, 2 * GRAIN as u64, options)
    }

    fn guest(disk: &mut Disk, recovery: &StreamRecovery) -> Vec<u8> {
        let mut bytes = vec![0; GRAINS * GRAIN];
        recovery.read_guest(disk, 0, &mut bytes).unwrap();
        bytes
    }

    fn expected() -> Vec<u8> {
        (0..GRAINS)
            .flat_map(|index| [b'A' + index as u8; GRAIN])
            .collect()
    }

    #[test]
    fn complete_stream_names_its_footer_copy() {
        let file = stream();
        let mut disk = host(&file);
        let recovery = recover(&mut disk, &[]).unwrap();
        assert_eq!(guest(&mut disk, &recovery), expected());
        assert_eq!(recovery.file_size, file.len() as u64);
        assert_eq!(
            recovery.footer_headers,
            [(2 * GRAIN + file.len() - 1024) as u64]
        );
    }

    #[test]
    fn stream_without_its_end_marker_keeps_the_footer_candidate() {
        // The reference skips the header copy in the footer only for a stream it followed to
        // the end; a cut one leaves that copy to be reported as a candidate of its own.
        let mut file = stream();
        let end = file.len();
        file[end - 512] = 0xff;
        let mut disk = host(&file);
        let recovery = recover(&mut disk, &[]).unwrap();
        assert_eq!(guest(&mut disk, &recovery), expected());
        assert!(recovery.footer_headers.is_empty());
    }

    #[test]
    fn stream_header_naming_no_metadata_area_is_followed() {
        // Overhead of zero sectors: the grains are found by their markers from file offset 0.
        let mut file = stream();
        file[64..72].fill(0);
        let end = file.len();
        file[end - 1024 + 64..end - 1024 + 72].fill(0);
        let mut disk = host(&file);
        let recovery = recover(&mut disk, &[]).unwrap();
        assert_eq!(guest(&mut disk, &recovery), expected());
        assert_eq!(recovery.grains.len(), GRAINS);
    }

    #[test]
    fn stream_tables_past_addressable_offsets_read_as_absent() {
        // A grain directory sector that no offset can express holds no tables.
        let mut file = stream();
        file[56..64].copy_from_slice(&(1u64 << 62).to_le_bytes());
        file[36..44].copy_from_slice(&1u64.to_le_bytes());
        file[28..36].copy_from_slice(&(1u64 << 62).to_le_bytes());
        let mut disk = host(&file);
        let recovery = recover(&mut disk, &[]).unwrap();
        assert_eq!(guest(&mut disk, &recovery), expected());
        assert_eq!(recovery.table_source, "grain markers");
    }

    #[test]
    fn marker_index_stops_at_its_budget() {
        // More markers than the index keeps: it holds the first ones and says it was cut.
        // The recovery goes on with those.
        let mut disk = host(&stream());
        let header = Header::read(&mut disk, 2 * GRAIN as u64).unwrap();
        let size = disk.len();
        let (index, cut) = stream_candidates(&mut disk, &header, &[], size, 3).unwrap();
        assert!(cut);
        assert_eq!(index.keys().copied().collect::<Vec<_>>(), [0, 1, 2]);
        let (index, cut) = stream_candidates(&mut disk, &header, &[], size, 5).unwrap();
        assert!(!cut);
        assert_eq!(index.len(), GRAINS);
    }

    #[test]
    fn stream_header_fragment_shorter_than_its_metadata() {
        // The host extent holding the header ends inside the metadata area. The grains that
        // follow in the next extent are still found, and the report says the tables may be cut.
        let file = stream();
        let mut disk = host(&file);
        let start = 2 * GRAIN as u64;
        let free = [(start, 512), (start + GRAIN as u64, file.len() as u64)];
        let recovery = recover(&mut disk, &free).unwrap();
        assert_eq!(guest(&mut disk, &recovery), expected());
        assert_eq!(
            recovery.notes[0],
            "header area of the stream crosses a fragment boundary; tables there may be incomplete"
        );
    }
}
