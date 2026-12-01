// SPDX-License-Identifier: GPL-3.0-or-later
//! Merge recovered VMDK extents by their recorded CID and virtual capacity.

use super::{
    map_stream, read_file, set, Extent, Header, HostOptions, Links, ParentGuest, PlainLayout,
    SparseLayout, SparseRecovery, StreamRecovery,
};
use crate::recovery_vdi::{
    chain::{attribution, find_guest_volumes, Attribution, ChainReport, LayerReport, Source},
    hint_repr, overflow, placement_rank, reconstruct_internal,
};
use amanecer_io::{mapped::Source as GuestSource, ByteSource, Format, Image};
use serde::Serialize;
use std::{
    cell::RefCell,
    collections::{BTreeMap, HashSet},
    fs, io,
    ops::Range,
    path::Path,
};

pub(in crate::recovery_vdi) const CID: &str = "vmdk_cid";

pub struct Given {
    recovery: GivenRecovery,
    source: RefCell<Box<dyn ByteSource>>,
}

enum GivenRecovery {
    Sparse(SparseRecovery),
    Set(set::SetRecovery, Links),
    Stream(StreamRecovery),
}

impl Given {
    pub fn open(path: &Path) -> io::Result<Option<Self>> {
        let mut source = Image::open(path, Format::Raw)?;
        let header = match Header::read(&mut source, 0) {
            Ok(header) => header,
            Err(error) if super::super::uninterpretable(&error) => return Ok(None),
            Err(error) => return Err(error),
        };
        if header.stream() {
            let recovery = map_stream(
                &mut source,
                0,
                HostOptions {
                    free: &[],
                    limit: None,
                    hints: &[],
                    cluster: 4096,
                },
                &[],
                true,
            )?;
            return Ok(Some(Self {
                source: RefCell::new(Box::new(source)),
                recovery: GivenRecovery::Stream(recovery),
            }));
        }
        let map = given_map(source.len(), "given-file");
        let layout = match SparseLayout::parse(&mut source, &map, false) {
            Ok(layout) => layout,
            Err(error) if super::super::uninterpretable(&error) => return Ok(None),
            Err(error) => return Err(error),
        };
        Ok(Some(Self {
            source: RefCell::new(Box::new(source)),
            recovery: GivenRecovery::Sparse(empty_recovery(layout, map)),
        }))
    }

    pub fn open_set(path: &Path, spec: &set::Descriptor) -> io::Result<Self> {
        let mut files = Vec::with_capacity(spec.parts.len());
        let mut bound = 0;
        for part in &spec.parts {
            let base = part.name.rsplit(['/', '\\']).next().unwrap_or_default();
            if base.is_empty()
                || matches!(base, "." | "..")
                || base.contains(':')
                || !matches!(part.kind, set::Kind::Sparse | set::Kind::Flat)
            {
                files.push(None);
                continue;
            }
            let file = path.with_file_name(base);
            match fs::symlink_metadata(&file) {
                Ok(metadata) if metadata.is_file() => {
                    let source = Image::open(&file, Format::Raw)?;
                    bound = bound.max(source.len());
                    files.push(Some(source));
                }
                Err(error) if error.kind() == io::ErrorKind::NotFound => files.push(None),
                Err(error) => return Err(error),
                Ok(_) => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "expected a regular sibling VMDK extent",
                    ))
                }
            }
        }
        let stride = bound
            .checked_add(1 << 20)
            .ok_or_else(overflow)?
            .max(1 << 30)
            .checked_next_power_of_two()
            .ok_or_else(overflow)?;
        let length = stride
            .checked_mul(files.len() as u64)
            .ok_or_else(overflow)?;
        let map = files
            .iter()
            .enumerate()
            .filter_map(|(index, file)| {
                let base = index as u64 * stride;
                Some(Extent {
                    file: base,
                    length: file.as_ref()?.len(),
                    host: Some(base),
                    source: "given-set",
                    weight: 0.,
                })
            })
            .collect::<Vec<_>>();
        let mut source = SetSource {
            files,
            stride,
            length,
        };
        let layout = set::parse_layout(&mut source, spec, stride, &map)?;
        let links = Links::from_fields(
            spec.links.cid.clone(),
            spec.links.parent_cid.clone(),
            spec.links.parent_hint.clone(),
        );
        Ok(Self {
            source: RefCell::new(Box::new(source)),
            recovery: GivenRecovery::Set(empty_recovery(layout, map), links),
        })
    }

    pub fn links(&self) -> &Links {
        match &self.recovery {
            GivenRecovery::Sparse(recovery) => &recovery.layout.links,
            GivenRecovery::Set(_, links) => links,
            GivenRecovery::Stream(recovery) => &recovery.links,
        }
    }

    fn span_at(&self, offset: u64, end: u64) -> (u64, Option<GuestSource>) {
        let layer = Layer::given(self, "");
        let (next, block, within) = layer.block_at(offset, end);
        let source = match block {
            Block::Plain(file) => Some(GuestSource::Container(file + within)),
            // A grain named by the supplied table still masks its parent if its bytes are missing.
            Block::Compressed | Block::Unknown => {
                Some(GuestSource::Compressed(offset / layer.data.unit(), within))
            }
            Block::Zero => None,
            Block::Absent => Some(GuestSource::Parent(offset)),
        };
        (next, source)
    }

    pub(in crate::recovery_vdi) fn read_guest(
        &self,
        offset: u64,
        out: &mut [u8],
    ) -> io::Result<()> {
        let mut source = self.source.borrow_mut();
        let layer = Layer::given(self, "");
        let end = offset.checked_add(out.len() as u64).ok_or_else(overflow)?;
        let mut pos = offset;
        while pos < end {
            let (next, state) = self.span_at(pos, end);
            let bytes = &mut out[(pos - offset) as usize..(next - offset) as usize];
            match state {
                Some(GuestSource::Container(file)) => {
                    layer.read_stored(&mut **source, pos, Some(file), bytes)?;
                }
                Some(GuestSource::Compressed(..)) => {
                    layer.read_stored(&mut **source, pos, None, bytes)?;
                }
                None | Some(GuestSource::Parent(_)) => bytes.fill(0),
            }
            pos = next;
        }
        Ok(())
    }

    fn data(&self) -> Data<'_> {
        match &self.recovery {
            GivenRecovery::Sparse(recovery) => Data::Sparse(recovery),
            GivenRecovery::Set(recovery, links) => Data::Set(recovery, links),
            GivenRecovery::Stream(recovery) => Data::Stream(recovery),
        }
    }
}

struct SetSource {
    files: Vec<Option<Image>>,
    stride: u64,
    length: u64,
}

impl ByteSource for SetSource {
    fn len(&self) -> u64 {
        self.length
    }

    fn read_at(&mut self, mut offset: u64, mut out: &mut [u8]) -> io::Result<()> {
        while !out.is_empty() && offset < self.length {
            let slot = (offset / self.stride) as usize;
            let inner = offset % self.stride;
            let count = (self.stride - inner).min(out.len() as u64) as usize;
            let (first, rest) = out.split_at_mut(count);
            if let Some(file) = self.files[slot].as_mut() {
                file.read_at(inner, first)?;
            } else {
                first.fill(0);
            }
            offset += count as u64;
            out = rest;
        }
        out.fill(0);
        Ok(())
    }
}

fn given_map(length: u64, source: &'static str) -> Vec<Extent> {
    vec![Extent {
        file: 0,
        length,
        host: Some(0),
        source,
        weight: 0.,
    }]
}

fn empty_recovery<L>(layout: L, map: Vec<Extent>) -> super::Recovery<L> {
    super::Recovery {
        header: 0,
        layout,
        map,
        fragments: Vec::new(),
        guest_volumes: Vec::new(),
        notes: Vec::new(),
        messages: Vec::new(),
        unconfirmed: Vec::new(),
    }
}

#[derive(Clone, Copy)]
enum Data<'a> {
    Sparse(&'a SparseRecovery),
    Set(&'a set::SetRecovery, &'a Links),
    Stream(&'a StreamRecovery),
}

impl Data<'_> {
    fn len(self) -> u64 {
        match self {
            Self::Sparse(row) => row.layout.virtual_size(),
            Self::Set(row, _) => row.layout.size,
            Self::Stream(row) => row.header.virtual_size(),
        }
    }

    fn unit(self) -> u64 {
        match self {
            Self::Sparse(row) => row.layout.block_size(),
            Self::Set(row, _) => row.layout.block_size,
            Self::Stream(row) => row.header.block_size(),
        }
    }

    fn header(self) -> u64 {
        match self {
            Self::Sparse(row) => row.header,
            Self::Set(row, _) => row.header,
            Self::Stream(row) => row.offset,
        }
    }
}

#[derive(Clone, Copy)]
pub struct Layer<'a> {
    pub label: &'a str,
    matched_by: &'static str,
    data: Data<'a>,
    given: Option<&'a Given>,
}

impl<'a> Layer<'a> {
    pub fn sparse(recovery: &'a SparseRecovery, label: &'a str) -> Self {
        Self {
            label,
            matched_by: "top",
            data: Data::Sparse(recovery),
            given: None,
        }
    }

    pub fn set(recovery: &'a set::SetRecovery, links: &'a Links, label: &'a str) -> Self {
        Self {
            label,
            matched_by: "top",
            data: Data::Set(recovery, links),
            given: None,
        }
    }

    pub fn stream(recovery: &'a StreamRecovery, label: &'a str) -> Self {
        Self {
            label,
            matched_by: "top",
            data: Data::Stream(recovery),
            given: None,
        }
    }

    pub fn given(given: &'a Given, label: &'a str) -> Self {
        Self {
            label,
            matched_by: "top",
            data: given.data(),
            given: Some(given),
        }
    }

    pub fn has_parent(self) -> bool {
        !self.links().parent_cid.is_empty()
    }

    pub(in crate::recovery_vdi) fn links(self) -> &'a Links {
        match self.data {
            Data::Sparse(row) => &row.layout.links,
            Data::Set(_, links) => links,
            Data::Stream(row) => &row.links,
        }
    }

    pub(in crate::recovery_vdi) fn size(self) -> u64 {
        self.data.len()
    }

    pub(in crate::recovery_vdi) fn block_at(self, offset: u64, end: u64) -> (u64, Block, u64) {
        let unit = self.data.unit();
        let (block, within) = (offset / unit, offset % unit);
        (
            offset + (unit - within).min(end - offset),
            self.block(block),
            within,
        )
    }

    fn block(self, index: u64) -> Block {
        let (stored, zero) = match self.data {
            Data::Sparse(row) => (
                row.layout.blocks.get(&index).copied().map(Block::Plain),
                &row.layout.zero,
            ),
            Data::Set(row, _) => (
                row.layout.blocks.get(&index).copied().map(Block::Plain),
                &row.layout.zero,
            ),
            Data::Stream(row) => {
                if row.grains.contains_key(&index) {
                    return Block::Compressed;
                }
                if row.zero.contains(&index) {
                    return Block::Zero;
                }
                return if row.blocks_parent(index) {
                    Block::Unknown
                } else {
                    Block::Absent
                };
            }
        };
        stored.unwrap_or_else(|| {
            if zero.contains(&index) {
                Block::Zero
            } else {
                Block::Absent
            }
        })
    }

    pub(in crate::recovery_vdi) fn blocks_present(self) -> usize {
        match self.data {
            Data::Sparse(row) => row.layout.blocks.len(),
            Data::Set(row, _) => row.layout.blocks.len(),
            Data::Stream(row) => row.grains.len() + row.missing_grains.len(),
        }
    }

    pub(in crate::recovery_vdi) fn map(self) -> &'a [Extent] {
        match self.data {
            Data::Sparse(row) => &row.map,
            Data::Set(row, _) => &row.map,
            Data::Stream(row) => &row.map,
        }
    }

    pub(in crate::recovery_vdi) fn read(
        self,
        host: &mut dyn ByteSource,
        guest: u64,
        file: Option<u64>,
        out: &mut [u8],
    ) -> io::Result<()> {
        if let Some(given) = self.given {
            return self.read_stored(&mut **given.source.borrow_mut(), guest, file, out);
        }
        self.read_stored(host, guest, file, out)
    }

    fn read_stored(
        self,
        source: &mut dyn ByteSource,
        guest: u64,
        file: Option<u64>,
        out: &mut [u8],
    ) -> io::Result<()> {
        if let Data::Stream(row) = self.data {
            return row.read_guest(source, guest, out);
        }
        read_file(source, self.map(), file.expect("plain stored block"), out)
    }

    pub(in crate::recovery_vdi) fn host_ranges(
        self,
        start: u64,
        length: u64,
    ) -> io::Result<Vec<(u64, Option<u64>)>> {
        match self.data {
            Data::Sparse(row) => row.host_ranges(start, length),
            Data::Set(row, _) => row.host_ranges(start, length),
            Data::Stream(row) => row.host_ranges(start, length),
        }
    }

    pub(in crate::recovery_vdi) fn unconfirmed(self, start: u64, length: u64) -> io::Result<u64> {
        match self.data {
            Data::Sparse(row) => row.unconfirmed_bytes(start, length),
            Data::Set(row, _) => row.unconfirmed_bytes(start, length),
            Data::Stream(_) => Ok(0),
        }
    }
}

pub(in crate::recovery_vdi) enum Block {
    Plain(u64),
    Compressed,
    Unknown,
    Zero,
    Absent,
}

pub struct Chain<'a> {
    pub layers: Vec<Layer<'a>>,
}

#[derive(Serialize)]
pub struct ParentReference<'a> {
    #[serde(rename = "match")]
    identifiers: BTreeMap<&'static str, &'a str>,
    name: &'a str,
}

impl<'a> Chain<'a> {
    /// The chain from `top` down to the last parent found in `pool`. A parent is the first layer
    /// whose CID equals the child's parentCID as written (both lowercased): tools write CIDs with
    /// or without leading zeros, so a parentCID of any length links, and the virtual sizes are not
    /// compared.
    pub fn build(top: Layer<'a>, pool: &[Layer<'a>]) -> Self {
        let mut layers = vec![top];
        let mut current = top;
        let mut seen = HashSet::from([top.label]);
        while current.has_parent() {
            let Some(mut parent) = pool.iter().copied().find(|parent| {
                !seen.contains(parent.label) && parent.links().cid == current.links().parent_cid
            }) else {
                break;
            };
            parent.matched_by = CID;
            layers.push(parent);
            seen.insert(parent.label);
            current = parent;
        }
        Self { layers }
    }

    pub fn len_bytes(&self) -> u64 {
        self.layers[0].data.len()
    }

    pub fn read_guest(
        &self,
        host: &mut dyn ByteSource,
        offset: u64,
        out: &mut [u8],
    ) -> io::Result<()> {
        let end = offset.checked_add(out.len() as u64).ok_or_else(overflow)?;
        for (span, (source, file)) in self.walk(offset..end) {
            let bytes = &mut out[(span.start - offset) as usize..(span.end - offset) as usize];
            if let Source::Layer(index) = source {
                self.layers[index].read(host, span.start, file, bytes)?;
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
                result.extend(self.layers[index].host_ranges(span.start, length)?);
            } else {
                result.push((length, None));
            }
        }
        Ok(result)
    }

    pub fn unconfirmed_bytes(&self, offset: u64, length: u64) -> io::Result<u64> {
        let end = offset.checked_add(length).ok_or_else(overflow)?;
        self.walk(offset..end)
            .try_fold(0u64, |total, (span, (source, _))| {
                if let Source::Layer(index) = source {
                    return self.layers[index]
                        .unconfirmed(span.start, span.end - span.start)
                        .and_then(|count| total.checked_add(count).ok_or_else(overflow));
                }
                Ok(total)
            })
    }

    pub fn report(
        &self,
        host: &mut impl ByteSource,
    ) -> io::Result<ChainReport<'a, ParentReference<'a>>> {
        let block_unit = self.layers[0].data.unit();
        let virtual_size = self.len_bytes();
        let Attribution {
            counts,
            zeros,
            absent,
            runs,
        } = attribution(
            self.walk(0..virtual_size)
                .map(|(span, (source, _))| (span, source)),
            self.layers.len(),
            |index| self.layers[index].label,
            block_unit,
        );
        let last = self.layers[self.layers.len() - 1];
        let mut notes = Vec::new();
        if last.has_parent() {
            notes.push(if self.layers.len() == 1 {
                "parent not found; unchanged blocks read as zeros".into()
            } else {
                format!("chain ends at {}, which itself has a parent that was not found; blocks absent from every layer read as zeros", hint_repr(last.label))
            });
        }
        for layer in &self.layers {
            if let Data::Stream(row) = layer.data {
                if row.partial_without_table || !row.missing_grains.is_empty() {
                    notes.push(format!(
                        "stream layer {} is incomplete; parent data withheld for unverified grains",
                        hint_repr(layer.label),
                    ));
                }
            }
        }
        let layers = self
            .layers
            .iter()
            .zip(counts)
            .map(|(layer, bytes_served)| {
                let links = layer.links();
                LayerReport {
                    label: layer.label,
                    container: "vmdk",
                    matched_by: layer.matched_by,
                    header_host_offset: layer.data.header(),
                    bytes_served,
                    blocks_present_in_layer: layer.blocks_present(),
                    parent_reference: layer.has_parent().then(|| ParentReference {
                        identifiers: BTreeMap::from([(CID, links.parent_cid.as_str())]),
                        name: &links.parent_hint,
                    }),
                    identifiers: if links.cid.is_empty() {
                        BTreeMap::new()
                    } else {
                        BTreeMap::from([(CID, links.cid.as_str())])
                    },
                }
            })
            .collect();
        Ok(ChainReport {
            tool: "amanecer",
            container: "chain",
            virtual_size,
            block_unit,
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
        let available = range.end.min(self.len_bytes());
        std::iter::from_fn(move || {
            if pos >= range.end {
                return None;
            }
            let start = pos;
            if start >= available {
                pos = range.end;
                return Some((start..pos, (Source::Absent, None)));
            }
            let mut end = available;
            for (index, layer) in self.layers.iter().enumerate() {
                let unit = layer.data.unit();
                let grain = start / unit;
                let within = start % unit;
                end = end.min(start + unit - within);
                let source = match layer.block(grain) {
                    Block::Plain(file) => (Source::Layer(index), Some(file + within)),
                    Block::Compressed => (Source::Layer(index), None),
                    Block::Zero => (Source::Zero, None),
                    Block::Unknown => (Source::Absent, None),
                    Block::Absent => continue,
                };
                pos = end;
                return Some((start..pos, source));
            }
            pos = end;
            Some((start..pos, (Source::Absent, None)))
        })
    }

    fn parent_exclusions(&self) -> Vec<(u64, u64)> {
        self.layers
            .iter()
            .skip(1)
            .filter(|layer| layer.given.is_none())
            .flat_map(|layer| {
                layer
                    .map()
                    .iter()
                    .filter_map(|extent| Some((extent.host?, extent.length)))
            })
            .collect()
    }

    pub fn rebuild_sparse(
        &self,
        source: &mut impl ByteSource,
        initial: &SparseRecovery,
        options: HostOptions<'_>,
    ) -> io::Result<Option<SparseRecovery>> {
        let exclude = self.parent_exclusions();
        let parent = Self {
            layers: self.layers[1..].to_vec(),
        };
        let alternate = reconstruct_internal(
            source,
            initial.header,
            options,
            Some(&parent),
            &exclude,
            false,
        )?;
        let improve = placement_rank(&alternate, &exclude) >= placement_rank(initial, &exclude);
        Ok(improve.then_some(alternate))
    }

    pub fn rebuild_stream(
        &self,
        source: &mut impl ByteSource,
        initial: &StreamRecovery,
        options: HostOptions<'_>,
    ) -> io::Result<Option<StreamRecovery>> {
        let exclude = self.parent_exclusions();
        if initial.map.iter().any(|extent| {
            exclude.iter().any(|&(start, length)| {
                extent.overlaps_host(&(start..start.saturating_add(length)))
            })
        }) {
            map_stream(source, initial.offset, options, &exclude, false).map(Some)
        } else {
            Ok(None)
        }
    }

    pub fn rebuild_set<S: ByteSource>(
        &self,
        source: &mut S,
        descriptor: (u64, &set::Descriptor),
        candidates: &[set::SparseCandidate],
        initial: &set::SetRecovery,
        options: HostOptions<'_>,
        intact: impl FnMut(&mut S, &set::SetRecovery) -> usize,
    ) -> io::Result<Option<(set::SetRecovery, Vec<set::Placement>)>> {
        let exclude = self.parent_exclusions();
        let parent = Self {
            layers: self.layers[1..].to_vec(),
        };
        let alternate = set::reconstruct_with_parent(
            source,
            descriptor.0,
            descriptor.1,
            candidates,
            options,
            (Some(&parent), &exclude),
            intact,
        )?;
        let improve = placement_rank(&alternate.0, &exclude) >= placement_rank(initial, &exclude);
        Ok(improve.then_some(alternate))
    }
}

impl ParentGuest for Chain<'_> {
    fn read(&self, host: &mut dyn ByteSource, offset: u64, out: &mut [u8]) -> io::Result<()> {
        self.read_guest(host, offset, out)
    }
}

struct Guest<'a, 'b, S> {
    chain: &'a Chain<'b>,
    host: &'a mut S,
}

impl<S: ByteSource> ByteSource for Guest<'_, '_, S> {
    fn len(&self) -> u64 {
        self.chain.len_bytes()
    }

    fn read_at(&mut self, offset: u64, out: &mut [u8]) -> io::Result<()> {
        self.chain.read_guest(self.host, offset, out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const GRAIN: usize = 4096;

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

    /// A monolithic sparse extent: one grain of header, descriptor and tables, then one grain
    /// per stored entry of `grains`.
    fn sparse(cid: &str, parent_cid: &str, grains: &[Option<u8>]) -> Vec<u8> {
        let sectors = (GRAIN / 512) as u64;
        let mut file = vec![0; GRAIN];
        file[..4].copy_from_slice(b"KDMV");
        file[4..8].copy_from_slice(&1u32.to_le_bytes());
        file[8..12].copy_from_slice(&5u32.to_le_bytes());
        file[12..20].copy_from_slice(&(grains.len() as u64 * sectors).to_le_bytes());
        file[20..28].copy_from_slice(&sectors.to_le_bytes());
        file[28..36].copy_from_slice(&1u64.to_le_bytes());
        file[36..44].copy_from_slice(&1u64.to_le_bytes());
        file[44..48].copy_from_slice(&128u32.to_le_bytes());
        file[56..64].copy_from_slice(&2u64.to_le_bytes());
        file[64..72].copy_from_slice(&sectors.to_le_bytes());
        file[73..77].copy_from_slice(b"\n \r\n");
        let descriptor = format!("# Disk DescriptorFile\nCID={cid}\nparentCID={parent_cid}\n");
        file[512..512 + descriptor.len()].copy_from_slice(descriptor.as_bytes());
        file[1024..1028].copy_from_slice(&3u32.to_le_bytes());
        for (index, grain) in grains.iter().enumerate() {
            if let Some(fill) = grain {
                let sector = (file.len() / 512) as u32;
                file[1536 + index * 4..1540 + index * 4].copy_from_slice(&sector.to_le_bytes());
                file.extend([*fill; GRAIN]);
            }
        }
        file
    }

    fn recovery(host: &mut Disk, at: u64, length: u64) -> SparseRecovery {
        let map = vec![Extent {
            file: 0,
            length,
            host: Some(at),
            source: "test",
            weight: 0.,
        }];
        let layout = SparseLayout::parse(host, &map, false).unwrap();
        empty_recovery(layout, map)
    }

    #[test]
    fn parent_cid_without_leading_zeros_links_a_parent_of_another_size() {
        // A CID written without its leading zero, in another case in the child, and a parent one
        // grain larger than the child: the reference links them by the CID text alone.
        let parent = sparse(
            "97186d5",
            "ffffffff",
            &[Some(b'a'), Some(b'b'), Some(b'c'), Some(b'd'), Some(b'e')],
        );
        let child = sparse("af8ba551", "97186D5", &[Some(b'T'), None, None, None]);
        let mut bytes = child.clone();
        bytes.resize(1 << 20, 0);
        bytes.extend(&parent);
        let mut host = Disk(bytes);
        let top = recovery(&mut host, 0, child.len() as u64);
        let base = recovery(&mut host, 1 << 20, parent.len() as u64);
        let pool = [Layer::sparse(&top, "child"), Layer::sparse(&base, "parent")];
        let chain = Chain::build(pool[0], &pool);
        assert_eq!(chain.layers.len(), 2);
        assert_eq!(chain.layers[1].label, "parent");
        assert_eq!(chain.layers[1].matched_by, CID);
        let mut guest = vec![0; 4 * GRAIN];
        chain.read_guest(&mut host, 0, &mut guest).unwrap();
        let expected = b"Tbcd".map(|fill| [fill; GRAIN]).concat();
        assert_eq!(guest, expected);
        let report = chain.report(&mut host).unwrap();
        assert!(report.notes.is_empty(), "{:?}", report.notes);
    }
}
