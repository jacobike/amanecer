// SPDX-License-Identifier: GPL-3.0-or-later
//! Merge VHDX layers by data-write GUID or recorded parent file name.

use super::{Layout, Locator, Segment, VhdxRecovery};
use crate::{
    placement::HostHint,
    recovery_vdi::{
        chain::{attribution, find_guest_volumes, Attribution, ChainReport, LayerReport, Source},
        hint_repr, overflow, placement_rank, reconstruct_internal, subtract, Extent, HostOptions,
        ParentGuest, PlainLayout,
    },
};
use amanecer_io::{ByteSource, Format, Image};
use serde::Serialize;
use std::{
    cell::RefCell,
    collections::{BTreeMap, HashSet},
    io,
    ops::Range,
    path::Path,
};

pub(in crate::recovery_vdi) const DATA_WRITE_GUID: &str = "vhdx_data_write_guid";

pub struct Given {
    source: RefCell<Image>,
    pub(in crate::recovery_vdi) recovery: VhdxRecovery,
    name: Option<String>,
}

impl Given {
    pub fn open(path: &Path) -> io::Result<Option<Self>> {
        let mut source = Image::open(path, Format::Raw)?;
        let map = vec![Extent {
            file: 0,
            length: source.len(),
            host: Some(0),
            source: "given-file",
            weight: 0.,
        }];
        let mut layout = match Layout::parse(&mut source, &map, true) {
            Ok(layout) => layout,
            Err(error) if super::super::uninterpretable(&error) => return Ok(None),
            Err(error) => return Err(error),
        };
        layout.info.file_size = source.len();
        Ok(Some(Self {
            source: RefCell::new(source),
            recovery: VhdxRecovery {
                header: 0,
                layout,
                map,
                fragments: Vec::new(),
                guest_volumes: Vec::new(),
                notes: Vec::new(),
                messages: Vec::new(),
                unconfirmed: Vec::new(),
            },
            name: path
                .file_name()
                .and_then(|name| name.to_str())
                .map(ToOwned::to_owned),
        }))
    }

    pub fn identifier(&self) -> Option<&str> {
        self.recovery.layout.identifier.as_deref()
    }

    pub(in crate::recovery_vdi) fn read_guest(
        &self,
        offset: u64,
        out: &mut [u8],
    ) -> io::Result<()> {
        self.recovery
            .read_guest(&mut *self.source.borrow_mut(), offset, out)
    }
}

#[derive(Clone, Copy)]
pub struct Layer<'a> {
    pub label: &'a str,
    pub matched_by: &'static str,
    recovery: &'a VhdxRecovery,
    given: Option<&'a Given>,
    hints: &'a [HostHint],
}

impl<'a> Layer<'a> {
    pub fn recovered(recovery: &'a VhdxRecovery, label: &'a str, hints: &'a [HostHint]) -> Self {
        Self {
            label,
            matched_by: "top",
            recovery,
            given: None,
            hints,
        }
    }

    pub fn given(given: &'a Given, label: &'a str) -> Self {
        Self {
            label,
            matched_by: "top",
            recovery: &given.recovery,
            given: Some(given),
            hints: &[],
        }
    }

    fn matches(self, parent: &ParentReference<'_>) -> Option<&'static str> {
        if self
            .recovery
            .layout
            .identifier
            .as_ref()
            .is_some_and(|guid| {
                parent.identifiers[DATA_WRITE_GUID]
                    .iter()
                    .any(|wanted| guid == wanted)
            })
        {
            return Some(DATA_WRITE_GUID);
        }
        let name = parent
            .name
            .rsplit(['\\', '/'])
            .next()
            .unwrap_or_default()
            .to_lowercase();
        if !name.is_empty()
            && (self
                .given
                .and_then(|given| given.name.as_deref())
                .is_some_and(|given| given.to_lowercase() == name)
                || self
                    .hints
                    .iter()
                    .any(|hint| hint.name.to_lowercase() == name))
        {
            return Some("name");
        }
        None
    }

    fn read_file(
        &self,
        host: &mut (impl ByteSource + ?Sized),
        offset: u64,
        out: &mut [u8],
    ) -> io::Result<()> {
        if let Some(given) = self.given {
            self.recovery
                .read_replayed(&mut *given.source.borrow_mut(), offset, out)
        } else {
            self.recovery.read_replayed(host, offset, out)
        }
    }
}

pub struct Chain<'a> {
    pub layers: Vec<Layer<'a>>,
}

impl<'a> Chain<'a> {
    pub fn build(mut top: Layer<'a>, pool: &[Layer<'a>]) -> Self {
        top.matched_by = "top";
        let mut layers = vec![top];
        let mut seen = HashSet::from([std::ptr::from_ref(top.recovery)]);
        let mut current = top;
        while let Some(parent) = parent_reference(&current.recovery.layout) {
            let Some(candidate) = pool.iter().copied().find_map(|mut layer| {
                if seen.contains(&std::ptr::from_ref(layer.recovery)) {
                    return None;
                }
                layer.matched_by = layer.matches(&parent)?;
                Some(layer)
            }) else {
                break;
            };
            layers.push(candidate);
            seen.insert(std::ptr::from_ref(candidate.recovery));
            current = candidate;
        }
        Self { layers }
    }

    pub fn len_bytes(&self) -> u64 {
        self.layers[0].recovery.layout.info.virtual_size
    }

    pub fn stale(&self) -> Option<&'static str> {
        self.layers
            .iter()
            .find_map(|layer| layer.recovery.layout.stale)
    }

    pub fn read_guest(
        &self,
        host: &mut (impl ByteSource + ?Sized),
        offset: u64,
        out: &mut [u8],
    ) -> io::Result<()> {
        let end = offset.checked_add(out.len() as u64).ok_or_else(overflow)?;
        for (span, source) in self.walk(offset..end) {
            let bytes = &mut out[(span.start - offset) as usize..(span.end - offset) as usize];
            if let (Source::Layer(index), Some(file)) = source {
                self.layers[index].read_file(host, file, bytes)?;
            } else {
                bytes.fill(0);
            }
        }
        Ok(())
    }

    pub fn host_ranges(&self, offset: u64, length: u64) -> io::Result<Vec<(u64, Option<u64>)>> {
        let end = offset.checked_add(length).ok_or_else(overflow)?;
        let mut result = Vec::new();
        for (span, (source, _)) in self.walk(offset..end) {
            let length = span.end - span.start;
            if let Source::Layer(index) = source {
                result.extend(
                    self.layers[index]
                        .recovery
                        .host_ranges(span.start, length)?,
                );
            } else {
                result.push((length, None));
            }
        }
        Ok(result)
    }

    /// Bytes of a guest range whose source no evidence fixes: stored where a layer's placement
    /// is unconfirmed, or in a partially present block whose sector bitmap lies there.
    pub fn unconfirmed_bytes(&self, offset: u64, length: u64) -> io::Result<u64> {
        let end = offset.checked_add(length).ok_or_else(overflow)?;
        let mut total = 0;
        let mut pos = offset;
        while pos < end {
            let mut stop = end;
            for layer in &self.layers {
                let recovery = layer.recovery;
                let (length, location) = recovery.layout.guest_segment(pos, stop);
                stop = pos + length;
                if recovery.bitmap_unconfirmed(pos) {
                    total += length;
                    break;
                }
                match location {
                    Segment::Stored(_) => {
                        total += recovery.unconfirmed_bytes(pos, length)?;
                        break;
                    }
                    Segment::Zero => break,
                    Segment::Absent => {}
                }
            }
            pos = stop;
        }
        Ok(total)
    }

    pub fn report(
        &self,
        host: &mut impl ByteSource,
    ) -> io::Result<ChainReport<'a, ParentReference<'a>>> {
        let top = &self.layers[0].recovery.layout.info;
        let Attribution {
            counts,
            zeros,
            absent,
            runs,
        } = attribution(
            self.walk(0..top.virtual_size)
                .map(|(span, (source, _))| (span, source)),
            self.layers.len(),
            |i| self.layers[i].label,
            top.block_size,
        );
        let mut notes = Vec::new();
        let last = self.layers.last().expect("a chain has a top layer");
        if last.recovery.layout.info.has_parent {
            if self.layers.len() == 1 {
                notes.push("parent not found; unchanged blocks read as zeros".into());
            } else {
                notes.push(format!(
                    "chain ends at {}, which itself has a parent that was not found; blocks absent from every layer read as zeros",
                    hint_repr(last.label)
                ));
            }
        }
        let layers = self
            .layers
            .iter()
            .zip(counts)
            .map(|(layer, bytes_served)| {
                let layout = &layer.recovery.layout;
                LayerReport {
                    label: layer.label,
                    container: "vhdx",
                    matched_by: layer.matched_by,
                    header_host_offset: layer.recovery.header,
                    bytes_served,
                    blocks_present_in_layer: layout.info.blocks.len(),
                    parent_reference: parent_reference(layout),
                    identifiers: layout
                        .identifier
                        .as_deref()
                        .map(|guid| BTreeMap::from([(DATA_WRITE_GUID, guid)]))
                        .unwrap_or_default(),
                }
            })
            .collect();
        Ok(ChainReport {
            tool: "amanecer",
            container: "chain",
            virtual_size: top.virtual_size,
            block_unit: top.block_size,
            layers,
            bytes_explicit_zero: zeros,
            bytes_in_no_layer: absent,
            block_sources: runs,
            guest_ntfs_volumes: find_guest_volumes(&mut Guest { chain: self, host })?,
            notes,
        })
    }

    fn walk(
        &self,
        range: Range<u64>,
    ) -> impl Iterator<Item = (Range<u64>, (Source, Option<u64>))> + '_ {
        let mut pos = range.start;
        std::iter::from_fn(move || {
            if pos >= range.end {
                return None;
            }
            let start = pos;
            let mut end = range.end;
            for (index, layer) in self.layers.iter().enumerate() {
                let (length, location) = layer.recovery.layout.guest_segment(pos, end);
                end = pos + length;
                match location {
                    Segment::Stored(file) => {
                        pos = end;
                        return Some((start..pos, (Source::Layer(index), Some(file))));
                    }
                    Segment::Zero => {
                        pos = end;
                        return Some((start..pos, (Source::Zero, None)));
                    }
                    Segment::Absent => {}
                }
            }
            pos = end;
            Some((start..pos, (Source::Absent, None)))
        })
    }

    pub fn reassemble_child(
        &self,
        host: &mut impl ByteSource,
        options: HostOptions<'_>,
        replay_log: bool,
    ) -> io::Result<Option<VhdxRecovery>> {
        if self.layers.len() < 2 {
            return Ok(None);
        }
        let below = Self {
            layers: self.layers[1..].to_vec(),
        };
        let mut excluded: Vec<_> = below
            .layers
            .iter()
            .filter(|layer| layer.given.is_none())
            .flat_map(|layer| &layer.recovery.map)
            .filter_map(|row| row.host.map(|host| (host, row.length)))
            .collect();
        excluded.sort_unstable();
        let free = subtract(options.free, &excluded)?;
        let original = self.layers[0].recovery;
        let rebuilt = reconstruct_internal(
            host,
            original.header,
            HostOptions {
                free: &free,
                ..options
            },
            Some(&below),
            &excluded,
            replay_log,
        )?;
        Ok(
            (placement_rank(&rebuilt, &excluded) >= placement_rank(original, &excluded))
                .then_some(rebuilt),
        )
    }
}

impl ParentGuest for Chain<'_> {
    fn read(&self, host: &mut dyn ByteSource, offset: u64, out: &mut [u8]) -> io::Result<()> {
        self.read_guest(host, offset, out)
    }
}

struct Guest<'a, 'b, T> {
    chain: &'a Chain<'b>,
    host: &'a mut T,
}

impl<T: ByteSource> ByteSource for Guest<'_, '_, T> {
    fn len(&self) -> u64 {
        self.chain.len_bytes()
    }

    fn read_at(&mut self, offset: u64, out: &mut [u8]) -> io::Result<()> {
        self.chain.read_guest(self.host, offset, out)
    }
}

#[derive(Serialize)]
pub struct ParentReference<'a> {
    #[serde(rename = "match")]
    identifiers: BTreeMap<&'static str, Vec<String>>,
    name: &'a str,
    locator: Locator<'a>,
}

impl<'a> ParentReference<'a> {
    pub(in crate::recovery_vdi) fn matches_identifier(&self, key: &str, value: &str) -> bool {
        self.identifiers
            .get(key)
            .is_some_and(|ids| ids.iter().any(|id| id == value))
    }

    pub(in crate::recovery_vdi) fn name(&self) -> &'a str {
        self.name
    }
}

pub(in crate::recovery_vdi) fn parent_reference(layout: &Layout) -> Option<ParentReference<'_>> {
    if !layout.info.has_parent {
        return None;
    }
    let value =
        |key: &str| {
            layout.info.parent_locator.iter().find_map(|(name, value)| {
                (name == key && !value.is_empty()).then_some(value.as_str())
            })
        };
    let links = ["parent_linkage", "parent_linkage2"]
        .iter()
        .filter_map(|key| value(key).map(str::to_lowercase))
        .collect();
    let name = ["relative_path", "absolute_win32_path", "volume_path"]
        .iter()
        .find_map(|key| value(key))
        .unwrap_or_default();
    Some(ParentReference {
        identifiers: BTreeMap::from([(DATA_WRITE_GUID, links)]),
        name,
        locator: Locator(&layout.info.parent_locator),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use amanecer_io::vhdx_layout;

    const MIB: u64 = 1 << 20;

    fn layer(
        blocks: &[(u64, u64)],
        partial: &[(u64, Range<u64>)],
        table: Option<u64>,
        length: u64,
    ) -> VhdxRecovery {
        let info = vhdx_layout::Layout {
            virtual_size: 4 * MIB,
            block_size: 2 * MIB,
            file_size: length,
            metadata_end: 4 * MIB,
            blocks: blocks.iter().copied().collect(),
            zero_blocks: Default::default(),
            partial_blocks: partial
                .iter()
                .map(|(block, held)| (*block, vec![held.clone()]))
                .collect(),
            missing_bitmaps: Default::default(),
            bitmap_tables: table.into_iter().map(|file| (0, file)).collect(),
            bitmap_absent_blocks: Default::default(),
            creator: String::new(),
            warnings: Vec::new(),
            logical_sector: 512,
            physical_sector: 4096,
            has_parent: table.is_some(),
            log_dirty: false,
            log_header: None,
            data_write_guid: None,
            parent_locator: Vec::new(),
        };
        VhdxRecovery {
            header: 0,
            layout: Layout {
                info,
                log: None,
                stale: None,
                identifier: None,
                replay_log: true,
            },
            map: vec![Extent {
                file: 0,
                length,
                host: Some(0),
                source: "given-file",
                weight: 0.,
            }],
            fragments: Vec::new(),
            guest_volumes: Vec::new(),
            notes: Vec::new(),
            messages: Vec::new(),
            unconfirmed: Vec::new(),
        }
    }

    fn merged<'a>(child: &'a VhdxRecovery, parent: &'a VhdxRecovery) -> Chain<'a> {
        Chain {
            layers: vec![
                Layer::recovered(child, "child", &[]),
                Layer::recovered(parent, "parent", &[]),
            ],
        }
    }

    #[test]
    fn sectors_left_to_the_parent_by_an_unconfirmed_bitmap_are_unconfirmed() {
        // The child holds 4 KiB of block 0; its sector bitmap block is the file's last MiB.
        let parent = layer(&[(0, 4 * MIB), (1, 6 * MIB)], &[], None, 8 * MIB);
        let mut child = layer(&[(0, 4 * MIB)], &[(0, 4096..8192)], Some(6 * MIB), 7 * MIB);
        assert_eq!(
            merged(&child, &parent)
                .unconfirmed_bytes(0, 2 * MIB)
                .unwrap(),
            0
        );

        // Nothing fixes where the tail lies: the bitmap read there may be another file's.
        child.unconfirmed = vec![(6 * MIB, 7 * MIB)];
        let chain = merged(&child, &parent);
        assert_eq!(chain.unconfirmed_bytes(0, 4096).unwrap(), 4096);
        assert_eq!(chain.unconfirmed_bytes(4096, 4096).unwrap(), 4096);
        assert_eq!(chain.unconfirmed_bytes(0, 2 * MIB).unwrap(), 2 * MIB);
        // Block 1 is absent from the child by its block table, which the header fragment holds.
        assert_eq!(chain.unconfirmed_bytes(2 * MIB, 2 * MIB).unwrap(), 0);

        // An unconfirmed payload placement counts as before.
        child.unconfirmed = vec![(4 * MIB, 6 * MIB)];
        assert_eq!(
            merged(&child, &parent)
                .unconfirmed_bytes(0, 2 * MIB)
                .unwrap(),
            4096
        );
    }
}
