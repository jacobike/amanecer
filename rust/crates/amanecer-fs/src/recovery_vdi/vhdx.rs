// SPDX-License-Identifier: GPL-3.0-or-later
//! Reassemble a VHDX with a readable BAT through the shared block placement engine.

use super::{
    file_ranges, overflow, read_file, reconstruct_internal, Anchor, Extent, HostOptions,
    ParentGuest, PlainLayout, Recovery,
};
use amanecer_io::{
    replay_vhdx_recovered, vhdx_layout, ByteSource, VhdxRecoveryLog, VhdxReplay, VhdxReplayDetails,
};
use serde::{ser::SerializeMap, Serialize, Serializer};
use std::{collections::BTreeMap, io, ops::Range};

pub mod chain;

pub type VhdxRecovery = Recovery<Layout>;

pub struct Layout {
    pub info: vhdx_layout::Layout,
    pub log: Option<VhdxRecoveryLog>,
    pub stale: Option<&'static str>,
    pub identifier: Option<String>,
    replay_log: bool,
}

pub struct Locator<'a>(pub &'a [(String, String)]);

impl Serialize for Locator<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut output = serializer.serialize_map(Some(self.0.len()))?;
        for (key, value) in self.0 {
            output.serialize_entry(key, value)?;
        }
        output.end()
    }
}

pub(super) enum Segment {
    Stored(u64),
    Zero,
    Absent,
}

pub fn reconstruct(
    source: &mut impl ByteSource,
    header: u64,
    options: HostOptions<'_>,
    replay_log: bool,
) -> io::Result<VhdxRecovery> {
    reconstruct_internal(source, header, options, None, &[], replay_log)
}

impl Layout {
    pub fn replay(&self) -> Option<&VhdxReplay> {
        match &self.log {
            Some(VhdxRecoveryLog::Active(log)) => Some(log),
            _ => None,
        }
    }

    pub fn log_details(&self) -> Option<&VhdxReplayDetails> {
        self.log.as_ref().map(|log| match log {
            VhdxRecoveryLog::Active(log) => &log.details,
            VhdxRecoveryLog::Empty(details) => details,
        })
    }

    pub(super) fn guest_segment(&self, offset: u64, end: u64) -> (u64, Segment) {
        let block_size = self.info.block_size;
        let (block, within) = (offset / block_size, offset % block_size);
        let length = (block_size - within).min(end - offset);
        let Some(&start) = self.info.blocks.get(&block) else {
            let state = if self.info.zero_blocks.contains(&block) {
                Segment::Zero
            } else {
                Segment::Absent
            };
            return (length, state);
        };
        if let Some(spans) = self.info.partial_blocks.get(&block) {
            let next = spans.partition_point(|span| span.end <= within);
            match spans.get(next) {
                Some(span) if span.start <= within => {
                    return (
                        length.min(span.end - within),
                        Segment::Stored(start + within),
                    );
                }
                Some(span) => return (length.min(span.start - within), Segment::Absent),
                None => return (length, Segment::Absent),
            }
        }
        (length, Segment::Stored(start + within))
    }

    fn reparsed(&self, source: &mut impl ByteSource, map: &[Extent]) -> Option<Self> {
        let layout = Self::parse(source, map, self.replay_log).ok()?;
        (layout.info.virtual_size == self.info.virtual_size
            && layout.info.block_size == self.info.block_size
            && layout.info.file_size <= source.len().max(self.info.file_size))
        .then_some(layout)
    }

    fn adopt(&mut self, mut layout: Self, notes: &mut Vec<String>) {
        notes.retain(|note| {
            !self.info.warnings.contains(note) || layout.info.warnings.contains(note)
        });
        for note in &layout.info.warnings {
            if !notes.contains(note) {
                notes.push(note.clone());
            }
        }
        layout.info.file_size = layout.info.file_size.max(self.info.file_size);
        *self = layout;
    }
}

impl VhdxRecovery {
    pub fn read_replayed(
        &self,
        source: &mut (impl ByteSource + ?Sized),
        offset: u64,
        out: &mut [u8],
    ) -> io::Result<()> {
        read_file(source, &self.map, offset, out)?;
        if let Some(log) = self.layout.replay() {
            log.read(offset, out);
        }
        Ok(())
    }

    pub fn replayed_file_size(&self) -> u64 {
        self.layout
            .replay()
            .map_or(self.layout.info.file_size, |log| {
                self.layout.info.file_size.max(log.patch_end())
            })
    }

    pub fn read_guest(
        &self,
        source: &mut impl ByteSource,
        offset: u64,
        out: &mut [u8],
    ) -> io::Result<()> {
        self.layout.read_guest(source, &self.map, None, offset, out)
    }

    pub fn host_ranges(&self, offset: u64, len: u64) -> io::Result<Vec<(u64, Option<u64>)>> {
        self.host_ranges_with(&self.layout, offset, len)
    }

    pub fn unconfirmed_bytes(&self, offset: u64, len: u64) -> io::Result<u64> {
        self.unconfirmed_bytes_with(&self.layout, offset, len)
    }

    /// Whether the sector bitmap of the partially present block at a guest offset lies where
    /// no evidence fixes the placement: which of its sectors the file holds is then a guess.
    pub(super) fn bitmap_unconfirmed(&self, offset: u64) -> bool {
        let info = &self.layout.info;
        let block = offset / info.block_size;
        if self.unconfirmed.is_empty() || !info.partial_blocks.contains_key(&block) {
            return false;
        }
        let sectors = info.block_size / info.logical_sector;
        let chunk_ratio = (1 << 23) / sectors;
        let Some(&table) = info.bitmap_tables.get(&(block / chunk_ratio)) else {
            return false;
        };
        let start = table + (block % chunk_ratio) * sectors / 8;
        let end = start + sectors / 8;
        self.unconfirmed.iter().any(|&(a, b)| a < end && start < b)
    }
}

impl PlainLayout for Layout {
    const FORMAT: &'static str = "VHDX";

    fn parse(source: &mut impl ByteSource, map: &[Extent], replay_log: bool) -> io::Result<Self> {
        let bound = source.len();
        let mut read = |pos, out: &mut [u8]| read_file(source, map, pos, out);
        let mut info = vhdx_layout::parse(&mut read)?;
        let mut log = None;
        let mut stale = None;
        if info.log_dirty {
            if replay_log {
                let header = info.log_header.expect("a dirty log has a header");
                let replayed = replay_vhdx_recovered(&mut read, bound, header)?;
                match &replayed {
                    VhdxRecoveryLog::Active(replay) => {
                        let mut updated = vhdx_layout::parse(&mut |pos, out| {
                            read(pos, out)?;
                            replay.read(pos, out);
                            Ok(())
                        })?;
                        let mut warnings: Vec<_> = info
                            .warnings
                            .into_iter()
                            .filter(|note| !note.starts_with("log is not empty"))
                            .collect();
                        warnings.push(replay.note.clone());
                        for note in updated.warnings {
                            if !warnings.contains(&note) {
                                warnings.push(note);
                            }
                        }
                        updated.warnings = warnings;
                        info = updated;
                    }
                    VhdxRecoveryLog::Empty(details) => {
                        info.warnings.extend_from_slice(&details.notes);
                        stale = Some("VHDX log holds updates that could not be replayed");
                    }
                }
                log = Some(replayed);
            } else {
                info.warnings
                    .push("log replay disabled (--no-log-replay)".into());
                stale = Some("log replay disabled");
            }
        }
        if !info.missing_bitmaps.is_empty() {
            info.warnings.push(format!(
                "{} partially present block(s) whose sector bitmap is not readable: taken whole, and reported unconfirmed",
                info.missing_bitmaps.len()
            ));
        }
        let identifier = info
            .data_write_guid
            .map(|guid| format!("{{{}}}", vhdx_layout::guid_text(guid)));
        Ok(Self {
            info,
            log,
            stale,
            identifier,
            replay_log,
        })
    }

    fn virtual_size(&self) -> u64 {
        self.info.virtual_size
    }

    fn block_size(&self) -> u64 {
        self.info.block_size
    }

    fn file_size(&self) -> u64 {
        self.info.file_size
    }

    fn metadata_end(&self) -> u64 {
        self.info.metadata_end
    }

    fn blocks(&self) -> &BTreeMap<u64, u64> {
        &self.info.blocks
    }

    fn warnings(&self) -> &[String] {
        &self.info.warnings
    }

    fn file_offset(&self, offset: u64) -> Option<u64> {
        self.segment(offset, offset.saturating_add(1)).1
    }

    fn segment(&self, offset: u64, end: u64) -> (u64, Option<u64>) {
        let (length, source) = self.guest_segment(offset, end);
        match source {
            Segment::Stored(file) => (length, Some(file)),
            Segment::Zero | Segment::Absent => (length, None),
        }
    }

    fn needs_table(&self, gap: &Range<u64>) -> bool {
        self.info
            .bitmap_tables
            .values()
            .any(|&file| file < gap.end && gap.start < file + (1 << 20))
    }

    fn structural_anchors(&self) -> Vec<Anchor> {
        if self.info.missing_bitmaps.is_empty() {
            return Vec::new();
        }
        let sectors = self.info.block_size / self.info.logical_sector;
        let chunk_ratio = (1 << 23) / sectors;
        self.info
            .bitmap_tables
            .iter()
            .filter_map(|(&chunk, &file)| {
                let region = chunk * chunk_ratio..(chunk + 1) * chunk_ratio;
                let partial: Vec<_> = self
                    .info
                    .partial_blocks
                    .range(region.clone())
                    .map(|(&block, _)| block)
                    .chain(self.info.missing_bitmaps.range(region).copied())
                    .map(|block| (block % chunk_ratio) as usize)
                    .collect();
                if partial.is_empty() {
                    return None;
                }
                let absent = self
                    .info
                    .bitmap_absent_blocks
                    .get(&chunk)
                    .into_iter()
                    .flatten()
                    .map(|&index| index as usize)
                    .collect();
                Some(Anchor::vhdx_bitmap(
                    file,
                    (sectors / 8) as usize,
                    partial,
                    absent,
                ))
            })
            .collect()
    }

    fn ambiguous_anchor(&self, guest_offset: u64) -> bool {
        self.info
            .missing_bitmaps
            .contains(&(guest_offset / self.info.block_size))
    }

    fn refresh(&mut self, source: &mut impl ByteSource, map: &[Extent], notes: &mut Vec<String>) {
        if !self.info.has_parent {
            return;
        }
        if let Some(layout) = self.reparsed(source, map) {
            self.adopt(layout, notes);
        }
    }

    fn refresh_after_placement(
        &mut self,
        source: &mut impl ByteSource,
        map: &[Extent],
        notes: &mut Vec<String>,
        messages: &mut Vec<String>,
    ) {
        if self.info.missing_bitmaps.is_empty() {
            return;
        }
        let Some(layout) = self.reparsed(source, map).filter(|layout| {
            layout.info.blocks.len() > self.info.blocks.len()
                || layout.info.missing_bitmaps.len() < self.info.missing_bitmaps.len()
        }) else {
            return;
        };
        messages.push(format!(
            "block tables re-read: {} blocks known",
            layout.info.blocks.len()
        ));
        self.adopt(layout, notes);
    }

    fn extend_unconfirmed(&self, unconfirmed: &mut Vec<(u64, u64)>) {
        if !self.info.missing_bitmaps.is_empty() {
            unconfirmed.extend(self.info.missing_bitmaps.iter().filter_map(|block| {
                let &file = self.info.blocks.get(block)?;
                Some((file, file + self.info.block_size))
            }));
            unconfirmed.sort_unstable();
        }
    }

    fn read_guest(
        &self,
        source: &mut impl ByteSource,
        map: &[Extent],
        parent: Option<&dyn ParentGuest>,
        offset: u64,
        out: &mut [u8],
    ) -> io::Result<()> {
        let end = offset.checked_add(out.len() as u64).ok_or_else(overflow)?;
        let mut pos = offset;
        while pos < end {
            let (length, place) = self.guest_segment(pos, end);
            let bytes = &mut out[(pos - offset) as usize..(pos + length - offset) as usize];
            match place {
                Segment::Stored(file) => {
                    read_file(source, map, file, bytes)?;
                    if let Some(log) = self.replay() {
                        log.read(file, bytes);
                    }
                    let unknown = self
                        .info
                        .missing_bitmaps
                        .contains(&(pos / self.info.block_size));
                    if let Some(parent) = parent.filter(|_| unknown) {
                        // The sector bitmap is not read yet: a zero sector is more likely
                        // one the child does not hold.
                        let mut at = pos;
                        let mut rest = &mut bytes[..];
                        while !rest.is_empty() {
                            let to_boundary = (512 - at % 512).min(rest.len() as u64) as usize;
                            let (sector, tail) = rest.split_at_mut(to_boundary);
                            if sector.iter().all(|&byte| byte == 0) {
                                parent.read(source, at, sector)?;
                            }
                            at += to_boundary as u64;
                            rest = tail;
                        }
                    }
                }
                Segment::Absent if parent.is_some() => {
                    parent
                        .expect("a parent was checked")
                        .read(source, pos, bytes)?;
                }
                Segment::Absent | Segment::Zero => bytes.fill(0),
            }
            pos += length;
        }
        Ok(())
    }

    fn patch_covers(&self, range: &Range<u64>) -> bool {
        self.replay().is_some_and(|log| log.covers(range))
    }

    fn patch_intersects(&self, range: &Range<u64>) -> bool {
        self.replay().is_some_and(|log| log.intersects(range))
    }

    fn patch_host(&self, map: &[Extent]) -> Option<u64> {
        let offset = self.replay()?.details.log_offset;
        Some(
            file_ranges(map, offset, offset + 1)
                .next()
                .and_then(|(_, host)| host)
                .unwrap_or(0),
        )
    }
}
