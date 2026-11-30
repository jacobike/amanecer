// SPDX-License-Identifier: GPL-3.0-or-later
//! Identify VDI parents and read the guest disk assembled from a chain.

use super::{overflow, Extent, ParentGuest, VdiLayout, VdiRecovery};
use amanecer_io::{ByteSource, Format, Image};
use serde::Serialize;
use std::{
    cell::RefCell,
    collections::{BTreeMap, HashSet},
    io,
    ops::Range,
    path::Path,
};

pub struct GivenVdi {
    source: RefCell<Image>,
    pub recovery: VdiRecovery,
}

impl GivenVdi {
    pub fn open(path: &Path) -> io::Result<Option<Self>> {
        let mut source = Image::open(path, Format::Raw)?;
        let map = vec![Extent {
            file: 0,
            length: source.len(),
            host: Some(0),
            source: "given-file",
            weight: 0.,
        }];
        let mut layout = match VdiLayout::parse(&mut source, &map) {
            Ok(layout) => layout,
            Err(error) if super::uninterpretable(&error) => return Ok(None),
            Err(error) => return Err(error),
        };
        layout.file_size = source.len();
        let recovery = VdiRecovery {
            header: 0,
            layout,
            map,
            fragments: Vec::new(),
            guest_volumes: Vec::new(),
            unconfirmed: Vec::new(),
            notes: Vec::new(),
            messages: Vec::new(),
        };
        Ok(Some(Self {
            source: RefCell::new(source),
            recovery,
        }))
    }

    pub(super) fn read_guest(&self, offset: u64, out: &mut [u8]) -> io::Result<()> {
        self.recovery
            .read_guest(&mut *self.source.borrow_mut(), offset, out)
    }
}

#[derive(Clone, Copy)]
pub struct Layer<'a> {
    pub recovery: &'a VdiRecovery,
    pub label: &'a str,
    given: Option<&'a GivenVdi>,
}

impl<'a> Layer<'a> {
    pub fn recovered(recovery: &'a VdiRecovery, label: &'a str) -> Self {
        Self {
            recovery,
            label,
            given: None,
        }
    }

    pub fn given(container: &'a GivenVdi, label: &'a str) -> Self {
        Self {
            recovery: &container.recovery,
            label,
            given: Some(container),
        }
    }

    fn read_guest(
        self,
        host: &mut (impl ByteSource + ?Sized),
        offset: u64,
        out: &mut [u8],
    ) -> io::Result<()> {
        if let Some(given) = self.given {
            given.read_guest(offset, out)
        } else {
            self.recovery.read_guest(host, offset, out)
        }
    }
}

pub struct Chain<'a> {
    pub layers: Vec<Layer<'a>>,
}

impl<'a> Chain<'a> {
    pub fn build(top: Layer<'a>, pool: &[Layer<'a>]) -> Self {
        let mut layers = vec![top];
        let mut seen = HashSet::from([std::ptr::from_ref(top.recovery)]);
        let mut current = top;
        while let Some(uuid) = parent_uuid(&current.recovery.layout) {
            let Some(parent) = pool.iter().copied().find(|entry| {
                entry.recovery.layout.uuid_create == uuid
                    && !seen.contains(&std::ptr::from_ref(entry.recovery))
            }) else {
                break;
            };
            layers.push(parent);
            seen.insert(std::ptr::from_ref(parent.recovery));
            current = parent;
        }
        Self { layers }
    }

    pub(super) fn below(&self) -> Option<Self> {
        (self.layers.len() > 1).then(|| Self {
            layers: self.layers[1..].to_vec(),
        })
    }

    pub fn len_bytes(&self) -> u64 {
        self.layers[0].recovery.layout.virtual_size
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
            match source {
                Source::Layer(index) => self.layers[index].read_guest(host, span.start, bytes)?,
                _ => bytes.fill(0),
            }
        }
        Ok(())
    }

    pub fn host_ranges(&self, offset: u64, length: u64) -> io::Result<Vec<(u64, Option<u64>)>> {
        let end = offset.checked_add(length).ok_or_else(overflow)?;
        let mut result = Vec::new();
        for (span, source) in self.walk(offset..end) {
            let length = span.end - span.start;
            match source {
                Source::Layer(index) => result.extend(
                    self.layers[index]
                        .recovery
                        .host_ranges(span.start, length)?,
                ),
                _ => result.push((length, None)),
            }
        }
        Ok(result)
    }

    pub fn unconfirmed_bytes(&self, offset: u64, length: u64) -> io::Result<u64> {
        let end = offset.checked_add(length).ok_or_else(overflow)?;
        let mut total = 0;
        for (span, source) in self.walk(offset..end) {
            if let Source::Layer(index) = source {
                total += self.layers[index]
                    .recovery
                    .unconfirmed_bytes(span.start, span.end - span.start)?;
            }
        }
        Ok(total)
    }

    pub fn guest_volumes(&self, host: &mut impl ByteSource) -> io::Result<Vec<u64>> {
        find_guest_volumes(&mut Guest { chain: self, host })
    }

    pub fn report(&self, host: &mut impl ByteSource) -> io::Result<ChainReport<'a>> {
        let top = self.layers[0].recovery;
        let unit = top.layout.block_size;
        let Attribution {
            counts,
            zeros,
            absent,
            runs,
        } = attribution(
            self.walk(0..top.layout.virtual_size),
            self.layers.len(),
            |index| self.layers[index].label,
            unit,
        );
        let mut notes = Vec::new();
        let last = self.layers.last().expect("a chain has a top layer");
        if parent_uuid(&last.recovery.layout).is_some() {
            if self.layers.len() == 1 {
                notes.push("parent not found; unchanged blocks read as zeros".into());
            } else {
                notes.push(format!("chain ends at {}, which itself has a parent that was not found; blocks absent from every layer read as zeros", super::hint_repr(last.label)));
            }
        }
        let layers = self
            .layers
            .iter()
            .zip(counts)
            .enumerate()
            .map(|(index, (layer, bytes_served))| {
                let recovery = layer.recovery;
                let mut identifiers = BTreeMap::new();
                if !recovery.layout.uuid_create.is_empty() {
                    identifiers.insert("vdi_uuid", recovery.layout.uuid_create.as_str());
                }
                LayerReport {
                    label: layer.label,
                    container: "vdi",
                    matched_by: if index == 0 { "top" } else { "vdi_uuid" },
                    header_host_offset: recovery.header,
                    bytes_served,
                    blocks_present_in_layer: recovery.layout.blocks.len(),
                    parent_reference: parent_uuid(&recovery.layout).map(ParentReference::new),
                    identifiers,
                }
            })
            .collect();
        Ok(ChainReport {
            tool: "amanecer",
            container: "chain",
            virtual_size: top.layout.virtual_size,
            block_unit: unit,
            layers,
            bytes_explicit_zero: zeros,
            bytes_in_no_layer: absent,
            block_sources: runs,
            guest_ntfs_volumes: self.guest_volumes(host)?,
            notes,
        })
    }

    pub(super) fn host_extents(&self) -> Vec<(u64, u64)> {
        let mut result = self
            .layers
            .iter()
            .filter(|layer| layer.given.is_none())
            .flat_map(|layer| layer.recovery.map.iter())
            .filter_map(|row| row.host.map(|host| (host, row.length)))
            .collect::<Vec<_>>();
        result.sort_unstable();
        result
    }

    fn walk(&self, range: Range<u64>) -> impl Iterator<Item = (Range<u64>, Source)> + '_ {
        let mut pos = range.start;
        std::iter::from_fn(move || {
            if pos == range.end {
                return None;
            }
            let mut available = range.end - pos;
            let mut source = Source::Absent;
            for (index, layer) in self.layers.iter().enumerate() {
                let layout = &layer.recovery.layout;
                let block = pos / layout.block_size;
                available = available.min(layout.block_size - pos % layout.block_size);
                if layout.blocks.contains_key(&block) {
                    source = Source::Layer(index);
                    break;
                }
                if layout.zero.contains(&block) {
                    source = Source::Zero;
                    break;
                }
            }
            let start = pos;
            pos += available;
            Some((start..pos, source))
        })
    }
}

impl ParentGuest for Chain<'_> {
    fn read(&self, host: &mut dyn ByteSource, offset: u64, out: &mut [u8]) -> io::Result<()> {
        self.read_guest(host, offset, out)
    }
}

pub fn parent_uuid(layout: &VdiLayout) -> Option<&str> {
    (layout.image_type == 4 && !layout.uuid_linkage.is_empty())
        .then_some(layout.uuid_linkage.as_str())
}

#[derive(Clone, Copy)]
pub(super) enum Source {
    Layer(usize),
    Zero,
    Absent,
}

impl Source {
    fn label<'a>(self, layer_label: impl Fn(usize) -> &'a str) -> &'a str {
        match self {
            Self::Layer(index) => layer_label(index),
            Self::Zero => "zero",
            Self::Absent => "absent",
        }
    }
}

pub(super) struct Attribution<'a> {
    pub counts: Vec<u64>,
    pub zeros: u64,
    pub absent: u64,
    pub runs: Vec<BlockRun<'a>>,
}

pub(super) fn attribution<'a>(
    spans: impl Iterator<Item = (Range<u64>, Source)>,
    layer_count: usize,
    layer_label: impl Fn(usize) -> &'a str,
    unit: u64,
) -> Attribution<'a> {
    let mut counts = vec![0u64; layer_count];
    let mut zeros = 0;
    let mut absent = 0;
    let mut runs: Vec<BlockRun<'_>> = Vec::new();
    let mut partial = None;
    for (span, source) in spans {
        match source {
            Source::Layer(index) => counts[index] += span.end - span.start,
            Source::Zero => zeros += span.end - span.start,
            Source::Absent => absent += span.end - span.start,
        }
        let mut first = span.start / unit;
        let tag = source.label(&layer_label);
        let full_end = span.end / unit;
        if let Some((block, previous)) = partial.take() {
            debug_assert_eq!(block, first);
            let tag = if tag == previous { tag } else { "mixed" };
            if first == full_end {
                partial = Some((first, tag));
                continue;
            }
            push_run(&mut runs, first, first, tag);
            first += 1;
        }
        if first < full_end {
            push_run(&mut runs, first, full_end - 1, tag);
        }
        if !span.end.is_multiple_of(unit) {
            partial = Some((full_end, tag));
        }
    }
    if let Some((block, tag)) = partial {
        push_run(&mut runs, block, block, tag);
    }
    Attribution {
        counts,
        zeros,
        absent,
        runs,
    }
}

pub(super) fn find_guest_volumes(reader: &mut impl ByteSource) -> io::Result<Vec<u64>> {
    let size = reader.len();
    let mut boot = [0u8; 512];
    reader.read_at(0, &mut boot)?;
    if crate::ntfs::volume::Boot::parse(&boot).is_some() {
        return Ok(vec![0]);
    }
    let table = crate::partitions(reader)?;
    let mut starts = Vec::new();
    for partition in table.partitions {
        if !matches!(partition.kind.as_str(), "0x07" | "0x27" | "basic data")
            || partition.offset >= size
        {
            continue;
        }
        reader.read_at(partition.offset, &mut boot)?;
        if crate::ntfs::volume::Boot::parse(&boot).is_some() {
            starts.push(partition.offset);
        }
    }
    Ok(starts)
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
pub struct ChainReport<'a, P = ParentReference<'a>> {
    pub tool: &'static str,
    pub container: &'static str,
    pub virtual_size: u64,
    pub block_unit: u64,
    pub layers: Vec<LayerReport<'a, P>>,
    pub bytes_explicit_zero: u64,
    pub bytes_in_no_layer: u64,
    pub block_sources: Vec<BlockRun<'a>>,
    pub guest_ntfs_volumes: Vec<u64>,
    pub notes: Vec<String>,
}

#[derive(Serialize)]
pub struct LayerReport<'a, P = ParentReference<'a>> {
    pub label: &'a str,
    pub container: &'static str,
    pub matched_by: &'static str,
    pub header_host_offset: u64,
    pub bytes_served: u64,
    pub blocks_present_in_layer: usize,
    pub parent_reference: Option<P>,
    pub identifiers: BTreeMap<&'static str, &'a str>,
}

#[derive(Serialize)]
pub struct ParentReference<'a> {
    #[serde(rename = "match")]
    pub identifiers: BTreeMap<&'static str, &'a str>,
}

impl<'a> ParentReference<'a> {
    fn new(uuid: &'a str) -> Self {
        Self {
            identifiers: BTreeMap::from([("vdi_uuid", uuid)]),
        }
    }
}

#[derive(Serialize)]
pub struct BlockRun<'a> {
    pub first_block: u64,
    pub last_block: u64,
    pub layer: &'a str,
}

fn push_run<'a>(runs: &mut Vec<BlockRun<'a>>, start: u64, end: u64, tag: &'a str) {
    if let Some(last) = runs
        .last_mut()
        .filter(|last| last.layer == tag && last.last_block + 1 == start)
    {
        last.last_block = end;
    } else if runs.len() < 20000 {
        runs.push(BlockRun {
            first_block: start,
            last_block: end,
            layer: tag,
        });
    }
}
