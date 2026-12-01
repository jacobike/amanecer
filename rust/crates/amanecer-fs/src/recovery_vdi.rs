// SPDX-License-Identifier: GPL-3.0-or-later
//! Reassemble VDI file ranges on evidence using the guest's on-disk metadata.

pub mod backing;
pub mod chain;
mod evidence;
pub mod headerless;
pub mod qcow2;
mod seed;
pub mod vhd;
pub mod vhdx;
pub mod vmdk;

use self::chain::Chain;
use self::evidence::{Anchor, AnchorSet, HostIndex};
pub use crate::placement::HostHint;
use crate::placement::{Candidate, Confidence, Fragment, Host, Offset, Policy, Score};
use amanecer_io::ByteSource;
use std::{
    cell::RefCell,
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    io,
    ops::Range,
};

const MIB: f64 = 1_048_576.0;
const VDI_MAGIC: [u8; 4] = [0x7f, 0x10, 0xda, 0xbe];

pub struct VdiLayout {
    pub virtual_size: u64,
    pub block_size: u64,
    pub file_size: u64,
    pub metadata_end: u64,
    pub blocks: BTreeMap<u64, u64>,
    pub zero: BTreeSet<u64>,
    pub image_type: u32,
    pub creator: String,
    pub uuid_create: String,
    pub uuid_linkage: String,
    pub blocks_allocated: u32,
    pub warnings: Vec<String>,
}

pub struct RecoveredFragment {
    pub file_offset: u64,
    pub length: u64,
    pub host_offset: u64,
    pub source: String,
    pub anchors_match: usize,
    pub anchors_mismatch: usize,
}

pub struct Recovery<L> {
    pub header: u64,
    pub layout: L,
    pub fragments: Vec<RecoveredFragment>,
    pub guest_volumes: Vec<u64>,
    pub notes: Vec<String>,
    pub messages: Vec<String>,
    pub unconfirmed: Vec<(u64, u64)>,
    map: Vec<Extent>,
}

pub type VdiRecovery = Recovery<VdiLayout>;

pub trait ParentGuest {
    fn read(&self, host: &mut dyn ByteSource, offset: u64, out: &mut [u8]) -> io::Result<()>;
}

trait PlainLayout: Sized {
    const FORMAT: &'static str;
    fn parse(source: &mut impl ByteSource, map: &[Extent], replay_log: bool) -> io::Result<Self>;
    fn virtual_size(&self) -> u64;
    fn block_size(&self) -> u64;
    fn file_size(&self) -> u64;
    fn metadata_end(&self) -> u64;
    fn blocks(&self) -> &BTreeMap<u64, u64>;
    fn warnings(&self) -> &[String];
    fn file_offset(&self, offset: u64) -> Option<u64> {
        self.blocks()
            .get(&(offset / self.block_size()))
            .map(|&start| start + offset % self.block_size())
    }
    fn segment(&self, offset: u64, end: u64) -> (u64, Option<u64>) {
        let length = (self.block_size() - offset % self.block_size()).min(end - offset);
        (length, self.file_offset(offset))
    }
    fn needs_table(&self, _gap: &Range<u64>) -> bool {
        false
    }
    fn guest_mode(&self) -> Option<headerless::Mode> {
        None
    }
    fn extra_volume(&self) -> Option<u64> {
        None
    }
    fn structural_anchors(&self) -> Vec<Anchor> {
        Vec::new()
    }
    fn ambiguous_anchor(&self, _guest_offset: u64) -> bool {
        false
    }
    fn begin_guest_evidence(&self) {}
    fn guest_anchor_cipher(&self) -> Option<amanecer_io::Qcow2RecoveryCipher> {
        None
    }
    fn read_guest(
        &self,
        source: &mut impl ByteSource,
        map: &[Extent],
        parent: Option<&dyn ParentGuest>,
        offset: u64,
        out: &mut [u8],
    ) -> io::Result<()>;
    fn refresh(
        &mut self,
        _source: &mut impl ByteSource,
        _map: &[Extent],
        _notes: &mut Vec<String>,
    ) {
    }
    fn refresh_after_placement(
        &mut self,
        _source: &mut impl ByteSource,
        _map: &[Extent],
        _notes: &mut Vec<String>,
        _messages: &mut Vec<String>,
    ) {
    }
    fn extend_unconfirmed(&self, _unconfirmed: &mut Vec<(u64, u64)>) {}
    fn patch_covers(&self, _range: &Range<u64>) -> bool {
        false
    }
    fn patch_intersects(&self, _range: &Range<u64>) -> bool {
        false
    }
    fn patch_host(&self, _map: &[Extent]) -> Option<u64> {
        None
    }
}

pub struct HostOptions<'a> {
    pub free: &'a [(u64, u64)],
    pub limit: Option<u64>,
    pub hints: &'a [HostHint],
    pub cluster: u64,
}

#[derive(Clone, Debug)]
struct Extent {
    file: u64,
    length: u64,
    host: Option<u64>,
    source: &'static str,
    weight: f64,
}

impl Extent {
    fn end(&self) -> u64 {
        self.file + self.length
    }

    fn overlaps_host(&self, span: &Range<u64>) -> bool {
        self.host
            .is_some_and(|host| host < span.end && span.start < host + self.length)
    }

    fn fragment(&self) -> Option<Fragment> {
        Some(Fragment {
            start: self.file.into(),
            length: self.length.into(),
            host: self.host?.into(),
            source: self.source.into(),
        })
    }
}

impl<L> Recovery<L> {
    /// Prefer fewer borrowed host bytes, then more complete stored blocks.
    pub fn placement_rank(
        &self,
        excluded: &[(u64, u64)],
        stored: impl Iterator<Item = (u64, u64)>,
    ) -> (std::cmp::Reverse<u128>, usize) {
        let borrowed = self
            .map
            .iter()
            .filter_map(|row| row.host.map(|host| (host, host + row.length)))
            .flat_map(|(start, end)| {
                excluded.iter().map(move |&(host, length)| {
                    u128::from(
                        end.min(host.saturating_add(length))
                            .saturating_sub(start.max(host)),
                    )
                })
            })
            .sum();
        let complete = stored
            .filter(|&(file, length)| {
                file.checked_add(length).is_some_and(|end| {
                    file_ranges(&self.map, file, end).all(|(_, host)| host.is_some())
                })
            })
            .count();
        (std::cmp::Reverse(borrowed), complete)
    }

    pub fn read_file(
        &self,
        source: &mut (impl ByteSource + ?Sized),
        offset: u64,
        out: &mut [u8],
    ) -> io::Result<()> {
        read_file(source, &self.map, offset, out)
    }

    pub fn file_host_ranges(
        &self,
        offset: u64,
        length: u64,
    ) -> io::Result<Vec<(u64, Option<u64>)>> {
        let end = offset.checked_add(length).ok_or_else(overflow)?;
        Ok(file_ranges(&self.map, offset, end)
            .map(|(span, host)| (span.end - span.start, host))
            .collect())
    }

    fn host_ranges_with(
        &self,
        layout: &impl PlainLayout,
        offset: u64,
        len: u64,
    ) -> io::Result<Vec<(u64, Option<u64>)>> {
        let mut pos = offset;
        let end = pos.checked_add(len).ok_or_else(overflow)?;
        let mut spans = Vec::new();
        while pos < end {
            let (length, file) = layout.segment(pos, end);
            if let Some(start) = file {
                for (span, host) in file_ranges(
                    &self.map,
                    start,
                    start.checked_add(length).ok_or_else(overflow)?,
                ) {
                    let host = host.or_else(|| {
                        layout
                            .patch_covers(&span)
                            .then(|| layout.patch_host(&self.map))
                            .flatten()
                    });
                    spans.push((span.end - span.start, host));
                }
            } else {
                spans.push((length, None));
            }
            pos += length;
        }
        Ok(spans)
    }

    fn unconfirmed_bytes_with(
        &self,
        layout: &impl PlainLayout,
        offset: u64,
        len: u64,
    ) -> io::Result<u64> {
        let mut pos = offset;
        let end = pos.checked_add(len).ok_or_else(overflow)?;
        let mut count = 0;
        while pos < end {
            let (length, file) = layout.segment(pos, end);
            if let Some(start) = file {
                let stop = start.checked_add(length).ok_or_else(overflow)?;
                count += self
                    .unconfirmed
                    .iter()
                    .map(|&(a, b)| b.min(stop).saturating_sub(a.max(start)))
                    .sum::<u64>();
            }
            pos += length;
        }
        Ok(count)
    }
}

impl VdiRecovery {
    pub fn read_guest(
        &self,
        source: &mut (impl ByteSource + ?Sized),
        offset: u64,
        out: &mut [u8],
    ) -> io::Result<()> {
        self.layout.read_guest(source, &self.map, offset, out)
    }

    pub fn host_ranges(&self, offset: u64, len: u64) -> io::Result<Vec<(u64, Option<u64>)>> {
        self.host_ranges_with(&self.layout, offset, len)
    }

    pub fn unconfirmed_bytes(&self, offset: u64, len: u64) -> io::Result<u64> {
        self.unconfirmed_bytes_with(&self.layout, offset, len)
    }
}

impl VdiLayout {
    fn parse(source: &mut impl ByteSource, map: &[Extent]) -> io::Result<Self> {
        let mut header = [0; 512];
        read_file(source, map, 0, &mut header)?;
        let image_type = le32(&header, 0x4c);
        let map_offset = u64::from(le32(&header, 0x154));
        let metadata_end = u64::from(le32(&header, 0x158));
        let virtual_size =
            u64::from_le_bytes(header[0x170..0x178].try_into().expect("VDI virtual size"));
        let block_size = u64::from(le32(&header, 0x178));
        let extra = u64::from(le32(&header, 0x17c));
        let count = u64::from(le32(&header, 0x180));
        let blocks_allocated = le32(&header, 0x184);
        if header[0x40..0x44] != VDI_MAGIC
            || le32(&header, 0x44) >> 16 != 1
            || !(1..=4).contains(&image_type)
            || block_size == 0
            || !block_size.is_multiple_of(512)
            || block_size * count < virtual_size
            || map_offset == 0
            || metadata_end == 0
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "cannot interpret VDI container metadata",
            ));
        }
        let mut blocks = BTreeMap::new();
        let mut zero = BTreeSet::new();
        let mut warnings = Vec::new();
        let mut seen = HashSet::new();
        let mut skipped = 0u64;
        let mut file_size = metadata_end;
        let count = count.min(1 << 24);
        let mut table = [0u8; 8192];
        let table_capacity = table.len() / 4;
        for first in (0..count).step_by(table_capacity) {
            let chunk = (count - first).min(table_capacity as u64) as usize;
            read_file(source, map, map_offset + 4 * first, &mut table[..4 * chunk])?;
            for (slot, &entry) in table[..4 * chunk].as_chunks::<4>().0.iter().enumerate() {
                let entry = u32::from_le_bytes(entry);
                let index = first + slot as u64;
                match entry {
                    u32::MAX => continue,
                    entry if entry == u32::MAX - 1 => {
                        if image_type == 4 {
                            zero.insert(index);
                        }
                    }
                    entry
                        if u64::from(entry) >= u64::from(blocks_allocated.max(1)) * 2
                            || !seen.insert(entry) =>
                    {
                        skipped += 1;
                        if skipped <= MAX_ENTRY_WARNINGS {
                            warnings.push(format!("block map entry {index} points to stored block {entry}, implausible; skipped"));
                        }
                    }
                    entry => {
                        let position = u64::from(entry)
                            .checked_mul(block_size + extra)
                            .and_then(|offset| offset.checked_add(metadata_end + extra))
                            .ok_or_else(overflow)?;
                        file_size =
                            file_size.max(position.checked_add(block_size).ok_or_else(overflow)?);
                        blocks.insert(index, position);
                    }
                }
            }
        }
        if skipped > MAX_ENTRY_WARNINGS {
            // A damaged block count can name millions of entries: the rest are counted.
            warnings.push(format!(
                "{} more block map entries point to implausible stored blocks; skipped",
                skipped - MAX_ENTRY_WARNINGS
            ));
        }
        if image_type == 4 {
            warnings.push(
                "differencing image; the parent (uuidLinkage) is needed for unallocated blocks"
                    .into(),
            );
        }
        let creator = header[..64]
            .split(|byte| *byte == 0)
            .next()
            .unwrap_or_default()
            .iter()
            .map(|&byte| char::from(byte))
            .collect::<String>()
            .trim()
            .to_owned();
        Ok(Self {
            virtual_size,
            block_size,
            file_size,
            metadata_end,
            blocks,
            zero,
            image_type,
            creator,
            uuid_create: uuid(&header[0x188..0x198]),
            uuid_linkage: uuid(&header[0x1a8..0x1b8]),
            blocks_allocated,
            warnings,
        })
    }

    fn file_offset(&self, offset: u64) -> Option<u64> {
        self.blocks
            .get(&(offset / self.block_size))
            .map(|&start| start + offset % self.block_size)
    }

    fn read_guest(
        &self,
        source: &mut (impl ByteSource + ?Sized),
        map: &[Extent],
        offset: u64,
        out: &mut [u8],
    ) -> io::Result<()> {
        self.read_guest_fallback(source, map, offset, out, |_, _, bytes| {
            bytes.fill(0);
            Ok(())
        })
    }

    fn read_guest_fallback<T: ByteSource + ?Sized>(
        &self,
        source: &mut T,
        map: &[Extent],
        mut offset: u64,
        out: &mut [u8],
        mut missing: impl FnMut(&mut T, u64, &mut [u8]) -> io::Result<()>,
    ) -> io::Result<()> {
        let mut rest = out;
        while !rest.is_empty() {
            let take = (self.block_size - offset % self.block_size).min(rest.len() as u64) as usize;
            if let Some(file) = self.file_offset(offset) {
                read_file(source, map, file, &mut rest[..take])?;
            } else if self.zero.contains(&(offset / self.block_size)) {
                rest[..take].fill(0);
            } else {
                missing(source, offset, &mut rest[..take])?;
            }
            offset = offset.checked_add(take as u64).ok_or_else(overflow)?;
            rest = &mut rest[take..];
        }
        Ok(())
    }
}

impl PlainLayout for VdiLayout {
    const FORMAT: &'static str = "VDI";

    fn parse(source: &mut impl ByteSource, map: &[Extent], _replay_log: bool) -> io::Result<Self> {
        Self::parse(source, map)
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
        self.metadata_end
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
        self.read_guest_fallback(source, map, offset, out, |source, position, bytes| {
            if let Some(parent) = parent {
                parent.read(source, position, bytes)
            } else {
                bytes.fill(0);
                Ok(())
            }
        })
    }

    fn refresh(&mut self, source: &mut impl ByteSource, map: &[Extent], notes: &mut Vec<String>) {
        if self.image_type == 4 && !self.uuid_linkage.is_empty() {
            if let Ok(reparsed) = VdiLayout::parse(source, map) {
                if reparsed.block_size == self.block_size
                    && reparsed.virtual_size == self.virtual_size
                    && reparsed.file_size <= source.len().max(self.file_size)
                {
                    notes.retain(|note| {
                        !self.warnings.contains(note) || reparsed.warnings.contains(note)
                    });
                    for warning in &reparsed.warnings {
                        if !notes.contains(warning) {
                            notes.push(warning.clone());
                        }
                    }
                    *self = VdiLayout {
                        file_size: self.file_size.max(reparsed.file_size),
                        ..reparsed
                    };
                }
            }
        }
    }
}

fn uuid(buf: &[u8]) -> String {
    if buf.iter().all(|&byte| byte == 0) {
        return String::new();
    }
    let mut value = format!(
        "{:08x}-{:04x}-{:04x}-",
        le32(buf, 0),
        u16::from_le_bytes([buf[4], buf[5]]),
        u16::from_le_bytes([buf[6], buf[7]])
    );
    use std::fmt::Write;
    for (index, byte) in buf.iter().enumerate().skip(8) {
        if index == 10 {
            value.push('-');
        }
        write!(value, "{byte:02x}").expect("format into String");
    }
    value
}

fn le32(data: &[u8], pos: usize) -> u32 {
    u32::from_le_bytes(data[pos..pos + 4].try_into().expect("four-byte field"))
}

/// Implausible VDI block map entries named one by one in the warnings.
const MAX_ENTRY_WARNINGS: u64 = 1000;

fn overflow() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "VDI recovery offset overflows")
}

fn file_ranges(
    map: &[Extent],
    start: u64,
    end: u64,
) -> impl Iterator<Item = (Range<u64>, Option<u64>)> + '_ {
    let mut pos = start;
    let mut index = map.partition_point(|item| item.end() <= pos);
    std::iter::from_fn(move || {
        if pos >= end {
            return None;
        }
        let (stop, host) = match map.get(index) {
            Some(item) if item.file <= pos => {
                index += 1;
                (
                    item.end().min(end),
                    item.host.map(|host| host + (pos - item.file)),
                )
            }
            Some(item) => (item.file.min(end), None),
            None => (end, None),
        };
        let span = pos..stop;
        pos = stop;
        Some((span, host))
    })
}

fn read_file(
    source: &mut (impl ByteSource + ?Sized),
    map: &[Extent],
    start: u64,
    out: &mut [u8],
) -> io::Result<()> {
    let end = start.checked_add(out.len() as u64).ok_or_else(overflow)?;
    for (span, host) in file_ranges(map, start, end) {
        let dst = &mut out[(span.start - start) as usize..(span.end - start) as usize];
        if let Some(host) = host {
            source.read_at(host, dst)?;
        } else {
            dst.fill(0);
        }
    }
    Ok(())
}

fn file_mapped(map: &[Extent], offset: u64) -> bool {
    map.get(map.partition_point(|item| item.end() <= offset))
        .is_some_and(|item| item.file <= offset && item.host.is_some())
}

pub fn reconstruct(
    source: &mut impl ByteSource,
    header: u64,
    host_free: &[(u64, u64)],
    cluster: u64,
) -> io::Result<VdiRecovery> {
    reconstruct_with(
        source,
        header,
        HostOptions {
            free: host_free,
            limit: None,
            hints: &[],
            cluster,
        },
    )
}

pub fn reconstruct_with(
    source: &mut impl ByteSource,
    header: u64,
    options: HostOptions<'_>,
) -> io::Result<VdiRecovery> {
    reconstruct_internal(source, header, options, None, &[], false)
}

/// Reassemble a child using its existing chain's parent evidence and host exclusions.
pub fn reconstruct_child(
    source: &mut impl ByteSource,
    header: u64,
    options: HostOptions<'_>,
    chain: &Chain<'_>,
) -> io::Result<VdiRecovery> {
    let Some(parent) = chain.below() else {
        return reconstruct_with(source, header, options);
    };
    let exclude = parent.host_extents();
    let free = subtract(options.free, &exclude)?;
    reconstruct_internal(
        source,
        header,
        HostOptions {
            free: &free,
            ..options
        },
        Some(&parent),
        &exclude,
        false,
    )
}

/// Prefer a reconstruction that borrows fewer parent bytes, then maps more whole blocks.
pub fn should_replace(original: &VdiRecovery, rebuilt: &VdiRecovery, chain: &Chain<'_>) -> bool {
    let Some(parent) = chain.below() else {
        return false;
    };
    let excluded = parent.host_extents();
    placement_rank(rebuilt, &excluded) >= placement_rank(original, &excluded)
}

fn placement_rank<L: PlainLayout>(
    recovery: &Recovery<L>,
    excluded: &[(u64, u64)],
) -> (std::cmp::Reverse<u128>, usize) {
    recovery.placement_rank(
        excluded,
        recovery
            .layout
            .blocks()
            .values()
            .map(|&file| (file, recovery.layout.block_size())),
    )
}

fn subtract(free: &[(u64, u64)], exclude: &[(u64, u64)]) -> io::Result<Vec<(u64, u64)>> {
    let mut remaining = Vec::new();
    for &(start, length) in free {
        let end = start.checked_add(length).ok_or_else(overflow)?;
        let mut pos = start;
        for &(host, length) in exclude {
            if host >= end {
                break;
            }
            let stop = host.checked_add(length).ok_or_else(overflow)?;
            if stop <= pos {
                continue;
            }
            if host > pos {
                remaining.push((pos, host - pos));
            }
            pos = stop;
            if pos >= end {
                break;
            }
        }
        if pos < end {
            remaining.push((pos, end - pos));
        }
    }
    Ok(remaining)
}

fn reconstruct_internal<L: PlainLayout>(
    source: &mut impl ByteSource,
    header: u64,
    options: HostOptions<'_>,
    parent: Option<&dyn ParentGuest>,
    exclude: &[(u64, u64)],
    replay_log: bool,
) -> io::Result<Recovery<L>> {
    reconstruct_known(
        source,
        header,
        options,
        parent,
        exclude,
        (&[], |source, map, replay| L::parse(source, map, replay)),
        replay_log,
    )
}

/// A candidate whose own header or block table cannot be interpreted. Recovery reports it and
/// goes on to the next candidate; errors reading the evidence stay errors.
#[derive(Debug)]
struct Unreadable {
    cause: io::Error,
    /// Why the report says nothing was assembled.
    reason: &'static str,
}

impl std::fmt::Display for Unreadable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.cause.fmt(f)
    }
}

impl std::error::Error for Unreadable {}

fn unreadable(error: io::Error) -> io::Error {
    if uninterpretable(&error) {
        skip_candidate(error, "cannot interpret container metadata")
    } else {
        error
    }
}

/// The error says metadata could not be interpreted, not that reading the evidence failed.
fn uninterpretable(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::InvalidData | io::ErrorKind::UnexpectedEof | io::ErrorKind::Unsupported
    )
}

fn skip_candidate(cause: io::Error, reason: &'static str) -> io::Error {
    io::Error::new(cause.kind(), Unreadable { cause, reason })
}

/// Why nothing could be assembled, when the fault lies in the candidate itself.
pub fn unreadable_reason(error: &io::Error) -> Option<&'static str> {
    let inner = error.get_ref()?.downcast_ref::<Unreadable>()?;
    Some(inner.reason)
}

fn reconstruct_known<L: PlainLayout, S: ByteSource>(
    source: &mut S,
    header: u64,
    options: HostOptions<'_>,
    parent: Option<&dyn ParentGuest>,
    exclude: &[(u64, u64)],
    context: (&[Extent], impl Fn(&mut S, &[Extent], bool) -> io::Result<L>),
    replay_log: bool,
) -> io::Result<Recovery<L>> {
    let (known, parse) = context;
    let HostOptions {
        free: host_free,
        limit,
        hints,
        cluster,
    } = options;
    if cluster == 0
        || header >= source.len()
        || !host_free.is_sorted_by_key(|&(start, _)| start)
        || host_free
            .iter()
            .any(|&(start, length)| start.checked_add(length).is_none())
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid {} recovery geometry", L::FORMAT),
        ));
    }
    let host_limit = source.len().min(
        limit
            .filter(|&limit| limit > 0)
            .unwrap_or_else(|| source.len()),
    );
    let room = |offset| {
        free_at(host_free, offset).map_or(host_limit.saturating_sub(offset), |(start, length)| {
            start + length - offset
        })
    };
    let origin_at = |offset, length| {
        with_known(
            vec![Extent {
                file: 0,
                length,
                host: Some(offset),
                source: "header-fragment",
                weight: 0.,
            }],
            known,
        )
    };
    let mut messages = Vec::new();
    let found = header;
    let (header, layout) = if let Some(view) = source.capacity_view().filter(|view| view.wrap) {
        let period = view.bytes.get();
        let mut best = None;
        let mut failure = None;
        let mut offset = header % period;
        while offset < source.len() {
            let available = room(offset);
            match parse(source, &origin_at(offset, available), replay_log) {
                Ok(layout) => {
                    let map = origin_at(offset, available.min(layout.file_size()));
                    let evidence = AnchorSet::gather(source, &layout, &map, parent)?;
                    let length = fragment_end(&evidence, source, &map[0], cluster)?;
                    let key = (length, free_at(host_free, offset).is_some());
                    if best.as_ref().is_none_or(|(old, _, _)| key > *old) {
                        best = Some((key, offset, layout));
                    }
                }
                Err(error) => failure = Some(error),
            }
            let Some(next) = offset.checked_add(period) else {
                break;
            };
            offset = next;
        }
        let (_, offset, layout) = best.ok_or_else(|| failure.map_or_else(overflow, unreadable))?;
        (offset, layout)
    } else {
        let map = origin_at(header, room(header));
        let primary = parse(source, &map, replay_log);
        let layout = match primary {
            Ok(layout) => through_hint(
                source,
                layout,
                hints,
                &mut messages,
                (known, &parse),
                replay_log,
            ),
            Err(error) => {
                let want = hints.iter().filter_map(|hint| hint.size).max().unwrap_or(0);
                let Some(hint) = pick_hint(hints, want) else {
                    return Err(unreadable(error));
                };
                parse(source, &with_known(hint_map(hint)?, known), replay_log)
                    .map_err(|_| unreadable(error))?
            }
        };
        (header, layout)
    };
    let origin = |length| origin_at(header, length);
    let mut map = origin(room(header).min(layout.file_size()));
    let original = map[0].clone();
    let mut evidence = AnchorSet::gather(source, &layout, &map, parent)?;
    let end = fragment_end(&evidence, source, &original, cluster)?;
    header.checked_add(end).ok_or_else(overflow)?;
    map = origin(end);
    messages.push(format!(
        "fragment 0: file [0, {:.3} MiB) at host {:.3} MiB",
        mib(end),
        mib(header)
    ));
    let mut notes = layout.warnings().to_vec();
    if header != found {
        notes.push(format!(
            "header read at physical {:.3} MiB placed at logical alias {:.3} MiB (wrapping medium)",
            mib(found),
            mib(header)
        ));
    }
    if let Some(hint) = pick_hint(hints, layout.file_size()) {
        if !fits(hint, layout.file_size()) {
            notes.push(format!("host file-system records start at the header, but none fits the container's size ({} checked); not used", hints.len()));
        } else {
            map = apply_hint(
                source,
                &layout,
                hint,
                &mut notes,
                &mut messages,
                parent,
                known,
            )?;
        }
    }
    evidence = AnchorSet::gather(source, &layout, &map, parent)?;
    let placement = PlacementOptions {
        host_free,
        cluster,
        parent,
        exclude,
    };
    if (evidence.anchors.is_empty() && evidence.volumes.is_empty())
        || evidence::data_volume_missing(source, &layout, &map, parent, &evidence.volumes)?
    {
        let base = origin(end.min(layout.metadata_end().max(cluster)));
        if let Some(seeded) = seed::locate(
            source,
            &layout,
            &original,
            base,
            host_limit,
            &placement,
            &mut messages,
        )? {
            map = seeded;
            notes.push(
                "guest file system located by host-wide search (blocks out of virtual order)"
                    .into(),
            );
        } else {
            notes.push("guest file system not readable from fragment 0 and no seed found".into());
        }
    }
    assemble_placements(
        source,
        Initialized {
            header,
            layout,
            map,
            notes,
            messages,
        },
        placement,
    )
}

struct Initialized<L> {
    header: u64,
    layout: L,
    map: Vec<Extent>,
    notes: Vec<String>,
    messages: Vec<String>,
}

struct PlacementOptions<'a> {
    host_free: &'a [(u64, u64)],
    cluster: u64,
    parent: Option<&'a dyn ParentGuest>,
    exclude: &'a [(u64, u64)],
}

fn assemble_placements<L: PlainLayout>(
    source: &mut impl ByteSource,
    initialized: Initialized<L>,
    options: PlacementOptions<'_>,
) -> io::Result<Recovery<L>> {
    let Initialized {
        header,
        mut layout,
        mut map,
        mut notes,
        mut messages,
    } = initialized;
    let PlacementOptions {
        host_free,
        cluster,
        parent,
        exclude,
    } = options;
    let guest = layout.guest_mode();
    let capacity = source.capacity_view();
    let wrapping = capacity.is_some_and(|view| view.wrap);
    let host = Host {
        size: guest
            .and_then(|guest| guest.host_limit)
            .unwrap_or_else(|| source.len())
            .min(source.len())
            .into(),
        free: host_free
            .iter()
            .map(|&(a, b)| (a.into(), b.into()))
            .collect(),
    };
    let mut index = HostIndex::new(cluster);
    let mut banned = HashSet::new();
    let mut next_blocks = HashSet::new();
    let mut last_resort = false;
    // Until a partially present block's sector bitmap is read, which of its sectors the file
    // holds is a guess. The guess is not used to place anything while the bitmap can be placed.
    let mut bitmaps_first = true;
    let mut unplaced = Vec::new();
    for _ in 0..6 {
        let mut placed = false;
        let mut deferred = false;
        unplaced.clear();
        map.retain(|row| row.host.is_some());
        for _ in 0..256 {
            let mut evidence = AnchorSet::gather(source, &layout, &map, parent)?;
            if revalidate(
                &layout,
                source,
                &mut map,
                &evidence,
                cluster,
                &mut banned,
                &mut messages,
            )? {
                evidence = AnchorSet::gather(source, &layout, &map, parent)?;
            }
            if bitmaps_first && evidence.has_ambiguous() {
                deferred = true;
                evidence = evidence.settled();
            }
            let Some(gap) = first_gap(&layout, &map) else {
                break;
            };
            let mut proposed = candidates(
                &gap, &layout, &map, &evidence, host_free, source, &mut index,
            )?;
            if let Some(mode) = guest {
                mode.more_candidates(
                    source,
                    &gap,
                    &map,
                    &evidence,
                    &mut proposed,
                    &mut next_blocks,
                )?;
            }
            let mut best = None;
            let selection = Selection {
                gap: &gap,
                map: &map,
                evidence: &evidence,
                host: &host,
                cluster,
                last_resort,
                banned: &banned,
                exclude,
                guest,
                wrapping,
                next_blocks: &next_blocks,
            };
            for &(base, why) in &proposed {
                selection.consider(base, why, &mut index, source, &mut best)?;
            }
            if best.is_none() && last_resort && !guest.is_some_and(|mode| mode.identity) {
                let seen: HashSet<_> = proposed.iter().map(|(base, _)| *base).collect();
                for base in block_starts(&gap, &map, &evidence, host_free, cluster, source)? {
                    if !seen.contains(&base) {
                        selection.consider(
                            base,
                            "free-extent-start-block",
                            &mut index,
                            source,
                            &mut best,
                        )?;
                    }
                }
            }
            let Some((base, why, winner)) = best else {
                unplaced.push(format!(
                    "no placement found for file range [{:.3}, {:.3}) MiB",
                    mib(gap.start),
                    mib(gap.end)
                ));
                insert(
                    &mut map,
                    Extent {
                        file: gap.start,
                        length: gap.end - gap.start,
                        host: None,
                        source: "unplaced",
                        weight: 0.,
                    },
                );
                continue;
            };
            let start = u64::try_from(winner.range.start).map_err(|_| overflow())?;
            let end = u64::try_from(winner.range.end).map_err(|_| overflow())?;
            let at = u64::try_from(winner.range.start + base).map_err(|_| overflow())?;
            let host_span = at..at.checked_add(end - start).ok_or_else(overflow)?;
            let mut removed = Vec::new();
            map.retain(|row| {
                if row.overlaps_host(&host_span) {
                    removed.push(row.clone());
                    false
                } else {
                    true
                }
            });
            for row in removed {
                let at = row.host.expect("host overlap excludes unmapped extents");
                banned.insert((row.file, Offset::from(at) - Offset::from(row.file)));
                map.retain(|other| {
                    other.host.is_some() || !(other.file < row.end() && row.file < other.end())
                });
                messages.push(format!("displaced: file [{:.3}, {:.3}) MiB at host {:.3} MiB (weaker than the new placement)",
                    mib(row.file), mib(row.end()), mib(at)));
            }
            insert(
                &mut map,
                Extent {
                    file: start,
                    length: end - start,
                    host: Some(at),
                    source: source_variant(why, last_resort),
                    weight: winner.weight,
                },
            );
            placed = true;
            layout.refresh_after_placement(source, &map, &mut notes, &mut messages);
            messages.push(format!("fragment: file [{:.3}, {:.3}) MiB at host {:.3} MiB via {why}{}; anchors {} match / {} mismatch",
                mib(start), mib(end), mib(at), if last_resort { " (last resort)" } else { "" }, winner.matched, winner.mismatched));
        }
        if !placed {
            if bitmaps_first && deferred {
                bitmaps_first = false;
                continue;
            }
            if last_resort {
                break;
            }
            last_resort = true;
        }
    }
    notes.append(&mut unplaced);
    map.retain(|row| row.host.is_some());
    layout.refresh(source, &map, &mut notes);
    let evidence = AnchorSet::gather(source, &layout, &map, parent)?;
    let mut fragments = Vec::new();
    let native: Vec<_> = map.iter().filter_map(Extent::fragment).collect();
    for (row, fragment) in map.iter().zip(&native) {
        let (anchors_match, anchors_mismatch) =
            evidence.model.fragment_stats(fragment, |i, offset| {
                evidence.anchors[i].check(source, offset)
            })?;
        fragments.push(RecoveredFragment {
            file_offset: row.file,
            length: row.length,
            host_offset: row.host.expect("mapped fragment"),
            source: row.source.into(),
            anchors_match,
            anchors_mismatch,
        });
    }
    let confidence_map = if guest.is_some() {
        headerless::confidence_fragments(native)
    } else {
        native
    };
    let mut unconfirmed: Vec<_> = evidence
        .model
        .unconfirmed(
            &host,
            &confidence_map,
            Confidence {
                wrap: capacity
                    .filter(|view| view.wrap)
                    .map(|view| view.bytes.get().into()),
                min_support: 4.,
                weak_cap: 2.,
            },
            |i, offset| evidence.anchors[i].check(source, offset),
            |a, b| {
                Ok(guest
                    .is_some_and(|mode| mode.edge_fixed(&confidence_map[a], &confidence_map[b])))
            },
        )?
        .into_iter()
        .map(|(a, b)| (a as u64, b as u64))
        .collect();
    layout.extend_unconfirmed(&mut unconfirmed);
    if !unconfirmed.is_empty() {
        let bytes = unconfirmed
            .iter()
            .map(|&(start, end)| end - start)
            .sum::<u64>();
        notes.push(format!("{:.1} MiB of the container lie at fragment edges that no anchor or free-space boundary fixes; files there are marked 'unconfirmed'", mib(bytes)));
    }
    if let Some(view) = capacity {
        let cap = view.bytes.get();
        if view.wrap {
            notes.push(format!(
                "medium wraps every {:.0} MiB; container ranges past it were read modulo the capacity and kept only where anchors confirm them",
                mib(cap)
            ));
        } else {
            let beyond = fragments
                .iter()
                .map(|fragment| {
                    fragment
                        .host_offset
                        .saturating_add(fragment.length)
                        .saturating_sub(fragment.host_offset.max(cap))
                })
                .sum::<u64>();
            notes.push(format!(
                "medium stores only the first {:.0} MiB; {:.1} MiB of the container lies beyond it and reads as zeros",
                mib(cap), mib(beyond)
            ));
        }
    }
    Ok(Recovery {
        header,
        layout,
        fragments,
        guest_volumes: evidence.volumes,
        notes,
        messages,
        unconfirmed,
        map,
    })
}

fn fits(hint: &HostHint, size: u64) -> bool {
    hint.size
        .is_none_or(|hint_size| hint_size.abs_diff(size) <= (size / 8).max(1 << 20))
}

fn pick_hint(hints: &[HostHint], size: u64) -> Option<&HostHint> {
    hints.iter().min_by_key(|hint| {
        let lower = hint.name.to_lowercase();
        let preferred = [".vhdx", ".avhdx", ".vhd", ".avhd", ".vmdk"]
            .iter()
            .any(|suffix| lower.ends_with(suffix));
        let distance = hint.size.filter(|&s| s > 0).unwrap_or(size).abs_diff(size);
        (distance > (size / 8).max(1 << 20), !preferred, distance)
    })
}

fn hint_map(hint: &HostHint) -> io::Result<Vec<Extent>> {
    let mut map = Vec::new();
    for &(file, length, host) in &hint.extents {
        let end = file.checked_add(length).ok_or_else(overflow)?;
        host.checked_add(length).ok_or_else(overflow)?;
        let mut uncovered = Vec::new();
        // FileMap retains the first mapping for an overlapping file range.
        for (range, mapped) in file_ranges(&map, file, end) {
            if mapped.is_none() {
                uncovered.push(Extent {
                    file: range.start,
                    length: range.end - range.start,
                    host: Some(host + (range.start - file)),
                    source: "host-mft-record",
                    weight: 0.,
                });
            }
        }
        for row in uncovered {
            insert(&mut map, row);
        }
    }
    Ok(map)
}

fn through_hint<L: PlainLayout, S: ByteSource>(
    source: &mut S,
    layout: L,
    hints: &[HostHint],
    messages: &mut Vec<String>,
    context: (&[Extent], impl Fn(&mut S, &[Extent], bool) -> io::Result<L>),
    replay_log: bool,
) -> L {
    let Some(hint) =
        pick_hint(hints, layout.file_size()).filter(|hint| fits(hint, layout.file_size()))
    else {
        return layout;
    };
    let (known, parse) = context;
    let alternate =
        hint_map(hint).and_then(|map| parse(source, &with_known(map, known), replay_log));
    match alternate {
        Ok(other)
            if other.block_size() == layout.block_size()
                && other.virtual_size() == layout.virtual_size()
                && (other.blocks().len() > layout.blocks().len()
                    || (layout.guest_anchor_cipher().is_none()
                        && other.guest_anchor_cipher().is_some())) =>
        {
            messages.push("container metadata read through the host record's extents (the header's fragment is shorter)".into());
            other
        }
        _ => layout,
    }
}

fn apply_hint(
    source: &mut impl ByteSource,
    layout: &impl PlainLayout,
    hint: &HostHint,
    notes: &mut Vec<String>,
    messages: &mut Vec<String>,
    parent: Option<&dyn ParentGuest>,
    known: &[Extent],
) -> io::Result<Vec<Extent>> {
    let mut map = with_known(hint_map(hint)?, known);
    let evidence = AnchorSet::gather(source, layout, &map, parent)?;
    let total = map.len();
    let mut keep = Vec::with_capacity(total);
    for row in map.drain(..) {
        let host = row.host.expect("runlist extent is mapped");
        if evidence.net_support(
            source,
            &(row.file..row.end()),
            Offset::from(host) - Offset::from(row.file),
        )? >= 0.
        {
            keep.push(row);
        }
    }
    let mut note = format!(
        "host file-system record {} of the deleted file survives: {} of its {total} extents kept",
        hint_repr(&hint.name),
        keep.len()
    );
    let dropped = total - keep.len();
    if dropped != 0 {
        note.push_str(&format!(", {dropped} contradicted by guest anchors"));
    }
    notes.push(note.clone());
    messages.push(note);
    Ok(with_known(keep, known))
}

fn with_known(mut map: Vec<Extent>, known: &[Extent]) -> Vec<Extent> {
    for row in known {
        let host = row.host.expect("known extent is mapped");
        let uncovered: Vec<_> = file_ranges(&map, row.file, row.end())
            .filter_map(|(range, mapped)| mapped.is_none().then_some(range))
            .collect();
        for range in uncovered {
            insert(
                &mut map,
                Extent {
                    file: range.start,
                    length: range.end - range.start,
                    host: Some(host + (range.start - row.file)),
                    source: row.source,
                    weight: row.weight,
                },
            );
        }
    }
    map
}

fn hint_repr(name: &str) -> String {
    use regex::Regex;
    use std::fmt::Write;
    use std::sync::LazyLock;
    static NON_PRINTABLE: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"[\p{C}\p{Z}]").expect("non-printable characters"));
    let quote = if name.contains('\'') && !name.contains('"') {
        '"'
    } else {
        '\''
    };
    let mut out = quote.to_string();
    for ch in name.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            c if c == quote => {
                out.push('\\');
                out.push(c);
            }
            c if c != ' ' && NON_PRINTABLE.is_match(c.encode_utf8(&mut [0; 4])) => {
                let code = u32::from(c);
                match code {
                    0..=0xff => write!(out, "\\x{code:02x}"),
                    0x100..=0xffff => write!(out, "\\u{code:04x}"),
                    _ => write!(out, "\\U{code:08x}"),
                }
                .expect("format into String");
            }
            c => out.push(c),
        }
    }
    out.push(quote);
    out
}

fn source_variant(source: &'static str, weak: bool) -> &'static str {
    if !weak {
        return source;
    }
    match source {
        "anchor-vote" => "anchor-vote-weak",
        "free-extent-start" => "free-extent-start-weak",
        "free-extent-start-block" => "free-extent-start-block-weak",
        "free-extent-end" => "free-extent-end-weak",
        "next-block" => "next-block-weak",
        _ => "continuation-weak",
    }
}

fn variable(source: &str) -> bool {
    matches!(
        source.trim_end_matches("-weak"),
        "anchor-vote"
            | "free-extent-start"
            | "free-extent-start-block"
            | "free-extent-end"
            | "continuation"
    )
}

fn fragment_end(
    evidence: &AnchorSet,
    source: &mut impl ByteSource,
    row: &Extent,
    cluster: u64,
) -> io::Result<u64> {
    let base = Offset::from(row.host.expect("only placed fragments can be bounded"))
        - Offset::from(row.file);
    let end = evidence.model.fragment_end(
        row.file.into()..row.end().into(),
        base,
        cluster.into(),
        6,
        &mut |i, offset| evidence.anchors[i].check(source, offset),
    )?;
    u64::try_from(end).map_err(|_| overflow())
}

fn mib(offset: u64) -> f64 {
    offset as f64 / MIB
}

fn insert(map: &mut Vec<Extent>, row: Extent) {
    if row.length > 0 {
        let index = map.partition_point(|item| item.file < row.file);
        map.insert(index, row);
    }
}

fn first_gap(layout: &impl PlainLayout, map: &[Extent]) -> Option<Range<u64>> {
    let mut pos = 0;
    for stop in map
        .iter()
        .map(|item| (item.file, item.end()))
        .chain(std::iter::once((layout.file_size(), layout.file_size())))
    {
        let gap = pos..stop.0;
        if !gap.is_empty()
            && (layout.needs_table(&gap)
                || layout
                    .blocks()
                    .values()
                    .any(|&block| block < gap.end && gap.start < block + layout.block_size()))
        {
            return Some(gap);
        }
        pos = pos.max(stop.1);
    }
    None
}

fn free_at(free: &[(u64, u64)], offset: u64) -> Option<(u64, u64)> {
    free[..free.partition_point(|&(start, _)| start <= offset)]
        .last()
        .copied()
        .filter(|&(start, length)| offset < start + length)
}

fn candidates(
    gap: &Range<u64>,
    layout: &impl PlainLayout,
    map: &[Extent],
    evidence: &AnchorSet,
    free: &[(u64, u64)],
    source: &mut impl ByteSource,
    index: &mut HostIndex,
) -> io::Result<Vec<(Offset, &'static str)>> {
    let mut proposed = Vec::new();
    let always_continue = layout.guest_mode().is_some();
    let mut seen = HashSet::new();
    let mut add = |base, source| {
        if seen.insert(base) {
            proposed.push((base, source));
        }
    };
    for row in map {
        let Some(host) = row.host else {
            continue;
        };
        let head = host + row.length;
        let base = Offset::from(host) - Offset::from(row.file);
        if (free.is_empty() || always_continue) && (row.end() == gap.start || row.file == gap.end)
            || !(free.is_empty() || always_continue)
                && ((row.end() == gap.start
                    && free
                        .iter()
                        .any(|&(start, len)| start < head && head < start + len))
                    || (row.file == gap.end
                        && host > 0
                        && variable(row.source)
                        && free_at(free, host - 1).is_some()))
        {
            add(base, "continuation");
        }
    }
    for row in map.iter().filter(|row| row.source.starts_with("seed")) {
        let Some(host) = row.host else {
            continue;
        };
        if row.end() == gap.start && free_at(free, host + row.length).is_some()
            || row.file == gap.end && host > 0 && free_at(free, host - 1).is_some()
        {
            add(Offset::from(host) - Offset::from(row.file), "continuation");
        }
    }
    for &(start, _) in free {
        if !map
            .iter()
            .any(|row| row.overlaps_host(&(start..start.saturating_add(1))))
        {
            add(
                Offset::from(start) - Offset::from(gap.start),
                "free-extent-start",
            );
        }
    }
    if gap.end < layout.file_size()
        && map
            .iter()
            .any(|row| row.file == gap.end && row.host.is_some())
    {
        for &(start, len) in free {
            let end = start + len;
            if len > 0 && !map.iter().any(|row| row.overlaps_host(&((end - 1)..end))) {
                add(Offset::from(end) - Offset::from(gap.end), "free-extent-end");
            }
        }
    }
    let mut votes: Vec<(Offset, f64)> = Vec::new();
    let mut slots = HashMap::new();
    let mut compressed = 0;
    let mut encrypted = 0;
    let search_streams = free.is_empty() || source.capacity_view().is_some_and(|view| view.wrap);
    for anchor in evidence
        .anchors
        .iter()
        .filter(|anchor| gap.contains(&anchor.file))
        .take(20000)
    {
        if anchor.is_compressed() {
            compressed += 1;
            if compressed > 2 || !search_streams {
                continue;
            }
        }
        if anchor.is_encrypted() {
            if !search_streams || !anchor.search_encrypted() {
                continue;
            }
            encrypted += 1;
            if encrypted > 3 {
                continue;
            }
        }
        let hits = index.positions(anchor, source, free)?;
        let weight = anchor.weight / hits.len().max(1) as f64;
        for hit in hits {
            let base = Offset::from(hit) - Offset::from(anchor.file);
            let slot = *slots.entry(base).or_insert_with(|| {
                votes.push((base, 0.));
                votes.len() - 1
            });
            votes[slot].1 += weight;
        }
    }
    votes.sort_by(|a, b| b.1.total_cmp(&a.1));
    let aliases = source
        .capacity_view()
        .filter(|view| view.wrap)
        .map_or(1, |view| source.len().div_ceil(view.bytes.get()));
    let limit = usize::try_from(aliases)
        .unwrap_or(usize::MAX)
        .saturating_mul(200);
    for (base, _) in votes.into_iter().take(limit) {
        add(base, "anchor-vote");
    }
    Ok(proposed)
}

fn block_starts(
    gap: &Range<u64>,
    map: &[Extent],
    evidence: &AnchorSet,
    free: &[(u64, u64)],
    cluster: u64,
    source: &mut impl ByteSource,
) -> io::Result<Vec<Offset>> {
    let mut out = Vec::new();
    let Some(begin) = gap
        .start
        .checked_add(1)
        .and_then(|n| n.checked_add((cluster - n % cluster) % cluster))
    else {
        return Ok(out);
    };
    if (free.len() as u64).saturating_mul(gap.end.saturating_sub(begin) / cluster) > 400_000 {
        return Ok(out);
    }
    let rel: Vec<_> = evidence
        .anchors
        .iter()
        .filter(|anchor| gap.contains(&anchor.file) && !anchor.weak())
        .collect();
    if rel.len() < 2 {
        return Ok(out);
    }
    for &(host, len) in free {
        if len == 0 || map.iter().any(|row| row.overlaps_host(&(host..host + 1))) {
            continue;
        }
        for file in (begin..gap.end).step_by(usize::try_from(cluster).unwrap_or(usize::MAX)) {
            let i = rel.partition_point(|anchor| anchor.file < file);
            let Some(&other) = rel.get(i + 1) else {
                break;
            };
            if other.file - file >= len {
                break;
            }
            let base = Offset::from(host) - Offset::from(file);
            if rel[i].check(source, Offset::from(rel[i].file) + base)? == Some(true)
                && other.check(source, Offset::from(other.file) + base)? == Some(true)
            {
                out.push(base);
            }
        }
    }
    Ok(out)
}

type Winner = (Offset, &'static str, Score);

struct Selection<'a> {
    gap: &'a Range<u64>,
    map: &'a [Extent],
    evidence: &'a AnchorSet,
    host: &'a Host,
    cluster: u64,
    last_resort: bool,
    banned: &'a HashSet<(u64, Offset)>,
    exclude: &'a [(u64, u64)],
    guest: Option<headerless::Mode>,
    wrapping: bool,
    next_blocks: &'a HashSet<Offset>,
}

impl Selection<'_> {
    fn consider(
        &self,
        base: Offset,
        why: &'static str,
        index: &mut HostIndex,
        source: &mut impl ByteSource,
        best: &mut Option<Winner>,
    ) -> io::Result<()> {
        if self.banned.contains(&(self.gap.start, base)) {
            return Ok(());
        }
        let anchors = &self.evidence.anchors;
        let lo = anchors.partition_point(|anchor| anchor.file < self.gap.start);
        let hi = anchors.partition_point(|anchor| anchor.file < self.gap.end);
        let rel = &anchors[lo..hi];
        let continuation = why == "continuation" && self.last_resort;
        if !rel.is_empty() && !(continuation && self.guest.is_some()) {
            let mut matched = false;
            for anchor in rel.iter().step_by((rel.len() / 64).max(1)) {
                if anchor.check(source, Offset::from(anchor.file) + base)? == Some(true) {
                    matched = true;
                    break;
                }
            }
            if !matched {
                return Ok(());
            }
        }
        let source = RefCell::new(source);
        let candidate = Candidate {
            gap: self.gap.start.into()..self.gap.end.into(),
            base,
            at_free_start: why.starts_with("free-extent-start"),
            continuation,
        };
        let policy = Policy {
            cluster: self.cluster.into(),
            require_free: self.wrapping || self.guest.is_some(),
            min_accept: if self.last_resort || (!continuation && self.next_blocks.contains(&base)) {
                1.5
            } else {
                2.5
            },
            weak_cap: 2.,
        };
        let score = self.evidence.model.score(
            self.host,
            candidate,
            policy,
            |i, offset| anchors[i].check(&mut **source.borrow_mut(), offset),
            |i| index.multiplicity(&anchors[i], &mut **source.borrow_mut()),
            |pivot, span, base| {
                Ok(self
                    .guest
                    .map_or(span.clone(), |mode| mode.clip(pivot, span, base, self.map)))
            },
        )?;
        if score.weight <= 0. {
            return Ok(());
        }
        // Of two placements with equal evidence, the one that reaches the end of the gap wins: it
        // needs no further fragment between itself and the next known piece.
        let gap_end = Offset::from(self.gap.end);
        if best.as_ref().is_some_and(|(_, _, selected)| {
            score.weight < selected.weight
                || (score.weight == selected.weight
                    && !(score.range.end == gap_end && selected.range.end < gap_end))
        }) {
            return Ok(());
        }
        // a placement dropped earlier may start inside the gap, not at its first byte
        if u64::try_from(score.range.start).is_ok_and(|file| self.banned.contains(&(file, base))) {
            return Ok(());
        }
        let start = u64::try_from(score.range.start + base).map_err(|_| overflow())?;
        let end = u64::try_from(score.range.end + base).map_err(|_| overflow())?;
        if self
            .exclude
            .iter()
            .any(|&(host, length)| host < end && start < host + length)
        {
            return Ok(());
        }
        if self.map.iter().any(|row| {
            row.overlaps_host(&(start..end))
                && (!(variable(row.source)
                    || (self.guest.is_some()
                        && row.source.trim_end_matches("-weak") == "next-block"))
                    || row.weight >= score.weight)
        }) {
            return Ok(());
        }
        *best = Some((base, why, score));
        Ok(())
    }
}

fn revalidate(
    layout: &impl PlainLayout,
    source: &mut impl ByteSource,
    map: &mut Vec<Extent>,
    evidence: &AnchorSet,
    cluster: u64,
    banned: &mut HashSet<(u64, Offset)>,
    messages: &mut Vec<String>,
) -> io::Result<bool> {
    let mut changed = false;
    let meta = layout.metadata_end().max(cluster);
    let meta = meta
        .checked_add((cluster - meta % cluster) % cluster)
        .ok_or_else(overflow)?;
    for row in map.clone() {
        let Some(host) = row.host else {
            continue;
        };
        let header = row.source == "header-fragment" && row.file == 0 && row.end() > meta;
        if !header && !variable(row.source) {
            continue;
        }
        let base = Offset::from(host) - Offset::from(row.file);
        if row.source.trim_end_matches("-weak") == "anchor-vote"
            && !evidence.has_support(source, &(row.file..row.end()), base)?
        {
            map.retain(|x| x.file != row.file);
            banned.insert((row.file, base));
            messages.push(format!("dropped: file [{:.3}, {:.3}) MiB at host {:.3} MiB (no anchor supports it any more)",
                mib(row.file), mib(row.end()), mib(host)));
            changed = true;
            continue;
        }
        let mut end = fragment_end(evidence, source, &row, cluster)?;
        if header {
            end = end.max(meta);
        }
        if end >= row.end() {
            continue;
        }
        map.retain(|x| {
            x.file != row.file && (x.host.is_some() || !(x.file < row.end() && end < x.end()))
        });
        banned.insert((end, base));
        if end > row.file {
            insert(
                map,
                Extent {
                    length: end - row.file,
                    ..row.clone()
                },
            );
        }
        if let Some(tail) = evidence.confirmed_tail(source, &(end..row.end()), base, cluster)? {
            insert(
                map,
                Extent {
                    file: tail,
                    length: row.end() - tail,
                    host: Some(host + (tail - row.file)),
                    source: if header { "continuation" } else { row.source },
                    weight: 0.,
                },
            );
            messages.push(format!("kept: file [{:.3}, {:.3}) MiB of that placement (anchors confirm it again after the contradiction)",
                mib(tail), mib(row.end())));
        }
        messages.push(format!("trimmed: file [{:.3}, {:.3}) MiB at host {:.3} MiB now ends at {:.3} MiB (new evidence contradicts it)",
            mib(row.file), mib(row.end()), mib(host), mib(end)));
        changed = true;
    }
    Ok(changed)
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
            if let Some(bytes) = usize::try_from(offset).ok().and_then(|at| self.0.get(at..)) {
                let length = out.len().min(bytes.len());
                out[..length].copy_from_slice(&bytes[..length]);
            }
            Ok(())
        }
    }

    #[test]
    fn damaged_block_count_does_not_list_every_entry() {
        // A block count far beyond the file: the map reads as zeros there, each entry naming
        // stored block 0 again. The first thousand are listed and the rest counted.
        let mut disk = Disk(vec![0; 1 << 20]);
        let header = &mut disk.0;
        header[0x40..0x44].copy_from_slice(&VDI_MAGIC);
        header[0x44..0x48].copy_from_slice(&0x10001u32.to_le_bytes());
        header[0x4c..0x50].copy_from_slice(&1u32.to_le_bytes());
        header[0x154..0x158].copy_from_slice(&512u32.to_le_bytes());
        header[0x158..0x15c].copy_from_slice(&0x80000u32.to_le_bytes());
        header[0x170..0x178].copy_from_slice(&(1u64 << 20).to_le_bytes());
        header[0x178..0x17c].copy_from_slice(&(1u32 << 20).to_le_bytes());
        header[0x180..0x184].copy_from_slice(&0x7fff_ffffu32.to_le_bytes());
        header[0x184..0x188].copy_from_slice(&1u32.to_le_bytes());
        let map = [Extent {
            file: 0,
            length: 1 << 20,
            host: Some(0),
            source: "given-file",
            weight: 0.,
        }];
        let layout = VdiLayout::parse(&mut disk, &map).unwrap();
        assert_eq!(layout.blocks.len(), 1);
        assert_eq!(layout.warnings.len(), 1001);
        assert_eq!(
            layout.warnings[0],
            "block map entry 1 points to stored block 0, implausible; skipped"
        );
        assert_eq!(
            layout.warnings[1000],
            format!(
                "{} more block map entries point to implausible stored blocks; skipped",
                (1 << 24) - 1 - 1000
            )
        );
    }
}
