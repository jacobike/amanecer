// SPDX-License-Identifier: GPL-3.0-or-later
use crate::{invalid, kernels, unsupported, ByteSource, Image, Raw};
pub(crate) mod qcow2;
pub mod vhdx_layout;
pub mod vhdx_repair;

use crate::compression::Compression;
use std::{
    collections::{BTreeMap, BTreeSet, HashSet},
    io,
    ops::Range,
    path::{Path, PathBuf},
};

pub(crate) const DIFFERENCING_NOTE: &str =
    "differencing disk: blocks not stored here belong to the parent and read as zeros";
pub enum Disk {
    Vdi,
    Vhd,
    Vhdx,
    Qcow2,
    Vmdk,
    VmdkSet,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum LayerId {
    Vhd([u8; 16]),
    Vhdx([u8; 16]),
    Vdi { create: [u8; 16], modify: [u8; 16] },
    Vmdk(u32),
}

pub fn detect(raw: &mut Raw, head: &[u8; 4096]) -> io::Result<Option<Disk>> {
    let fixed = if raw.len() >= 512 {
        let mut tail = [0; 512];
        raw.read_at(raw.len() - 512, &mut tail)?;
        tail.starts_with(b"conectix")
            && be_u32(&tail, 60) == 2
            && be_u64(&tail, 48).checked_add(512) == Some(raw.len())
    } else {
        false
    };
    Ok(if head.starts_with(b"# Disk DescriptorFile") {
        Some(Disk::VmdkSet)
    } else if head.starts_with(b"KDMV") {
        Some(Disk::Vmdk)
    } else if head.starts_with(b"vhdxfile") {
        Some(Disk::Vhdx)
    } else if head.starts_with(b"conectix") {
        Some(Disk::Vhd)
    } else if head.starts_with(b"QFI\xfb") {
        Some(Disk::Qcow2)
    } else if le_u32(head, 0x40) == 0xBEDA107F {
        Some(Disk::Vdi)
    } else {
        fixed.then_some(Disk::Vhd)
    })
}

pub fn open(path: &Path, raw: Raw, disk: Disk, parent: Option<Image>) -> io::Result<Image> {
    match disk {
        Disk::VmdkSet => crate::vmdk_set::open(path, raw, parent),
        Disk::Vhd => open_vhd(path, raw, parent),
        Disk::Vdi => BlockDisk::open_vdi(path, raw, parent),
        Disk::Vhdx => open_vhdx(path, raw, parent),
        Disk::Qcow2 => qcow2::open(path, raw, None, parent),
        Disk::Vmdk => open_vmdk(path, raw, parent),
    }
}

const GD_AT_END: u64 = u64::MAX;
/// How many warnings about single table entries one image keeps.
const MAX_ENTRY_NOTES: usize = 1024;

/// A sparse extent header whose geometry stays inside the bounds of the format.
pub(crate) struct SparseHeader {
    flags: u32,
    pub(crate) capacity: u64,
    pub(crate) grain: u64,
    descriptor: u64,
    descriptor_size: u64,
    entries: u64,
    redundant: u64,
    directory: u64,
    overhead: u64,
}

impl SparseHeader {
    pub(crate) fn parse(sector: &[u8; 512]) -> Option<Self> {
        let header = Self {
            flags: le_u32(sector, 8),
            capacity: le_u64(sector, 12),
            grain: le_u64(sector, 20),
            descriptor: le_u64(sector, 28),
            descriptor_size: le_u64(sector, 36),
            entries: u64::from(le_u32(sector, 44)),
            redundant: le_u64(sector, 48),
            directory: le_u64(sector, 56),
            overhead: le_u64(sector, 64),
        };
        (sector.starts_with(b"KDMV")
            && (1..=1 << 16).contains(&header.grain)
            && (1..=4096).contains(&header.entries)
            && (1..=1 << 42).contains(&header.capacity)
            && header.tables() <= 1 << 22)
            .then_some(header)
    }

    fn tables(&self) -> u64 {
        self.capacity.div_ceil(self.grain * self.entries)
    }

    pub(crate) fn stream(&self) -> bool {
        self.flags & (1 << 16) != 0 || self.directory == GD_AT_END
    }

    pub(crate) fn tables_at_end(&self) -> bool {
        self.directory == GD_AT_END
    }
}

pub(crate) fn newline_note(sector: &[u8; 512]) -> Option<String> {
    (sector[73..77] != *b"\n \r\n")
        .then(|| "newline-detection bytes damaged (file was transferred in text mode?)".to_owned())
}

/// False when the grain directory the header names runs past the end of the file.
fn tables_inside_file(sector: &[u8; 512], size: u64) -> bool {
    let grain = le_u64(sector, 20);
    let per_table = u64::from(le_u32(sector, 44));
    let directory = le_u64(sector, 56);
    if directory == GD_AT_END || grain == 0 || per_table == 0 {
        return true;
    }
    let tables = le_u64(sector, 12).div_ceil(grain).div_ceil(per_table);
    u128::from(directory) * 512 + u128::from(tables) * 4 <= u128::from(size)
}

/// Bytes at a sector the metadata names; sectors past the end of the file read as zeros.
fn read_sectors(raw: &mut Raw, sector: u64, out: &mut [u8]) -> io::Result<()> {
    match sector.checked_mul(512) {
        Some(offset) => raw.read_at(offset, out),
        None => {
            out.fill(0);
            Ok(())
        }
    }
}

fn embedded_descriptor(raw: &mut Raw, header: &SparseHeader) -> io::Result<String> {
    if header.descriptor == 0 || !(1..2048).contains(&header.descriptor_size) {
        return Ok(String::new());
    }
    let mut text = vec![0; header.descriptor_size as usize * 512];
    read_sectors(raw, header.descriptor, &mut text)?;
    let text = text.split(|byte| *byte == 0).next().unwrap_or_default();
    Ok(String::from_utf8_lossy(text).into_owned())
}

#[derive(Default)]
pub(crate) struct SparseTables {
    /// Grain number to the file offset its table entry names.
    pub(crate) grains: BTreeMap<u64, u64>,
    pub(crate) zeros: BTreeSet<u64>,
}

/// The grains of the primary directory, or of the redundant one when the primary lists none.
/// A table named twice is used once; a table past the end of the file lists nothing.
pub(crate) fn sparse_tables(
    raw: &mut Raw,
    header: &SparseHeader,
    notes: &mut Vec<String>,
) -> io::Result<SparseTables> {
    let mut best: Option<(bool, SparseTables)> = None;
    let mut repeats = 0;
    let mut pointers = vec![0; header.tables() as usize * 4];
    let mut table = vec![0; header.entries as usize * 4];
    for (name, directory) in [
        ("primary", header.directory),
        ("redundant", header.redundant),
    ] {
        let redundant = name == "redundant";
        if directory == 0 || (redundant && header.flags & 2 == 0) {
            continue;
        }
        read_sectors(raw, directory, &mut pointers)?;
        let mut found = SparseTables::default();
        let mut seen = HashSet::new();
        for (i, pointer) in pointers.as_chunks::<4>().0.iter().enumerate() {
            let sector = le_u32(pointer, 0);
            if sector == 0 {
                continue;
            }
            if !seen.insert(sector) {
                if repeats < MAX_ENTRY_NOTES {
                    repeats += 1;
                    notes.push(format!(
                        "{name} grain directory names grain table {sector} twice"
                    ));
                }
                continue;
            }
            let offset = u64::from(sector) * 512;
            if offset >= raw.len() {
                continue;
            }
            raw.read_at(offset, &mut table)?;
            let first = i as u64 * header.entries;
            for (j, pointer) in table.as_chunks::<4>().0.iter().enumerate() {
                match le_u32(pointer, 0) {
                    0 => {}
                    1 => {
                        if header.flags & 4 != 0 {
                            found.zeros.insert(first + j as u64);
                        }
                    }
                    sector => {
                        found
                            .grains
                            .insert(first + j as u64, u64::from(sector) * 512);
                    }
                }
            }
        }
        let usable = !redundant && !found.grains.is_empty();
        if best
            .as_ref()
            .is_none_or(|(_, prior)| found.grains.len() > prior.grains.len())
        {
            best = Some((redundant, found));
        }
        if usable {
            break;
        }
    }
    let Some((redundant, found)) = best else {
        notes.push("no readable grain directory".into());
        return Ok(SparseTables::default());
    };
    if redundant {
        notes.push("primary grain directory unusable; redundant copy used".into());
    }
    Ok(found)
}

/// Where each compressed grain's marker lies: from the grain tables when they list any,
/// else from following the markers for as long as every grain inflates.
fn stream_grains(
    raw: &mut Raw,
    header: &SparseHeader,
    listed: BTreeMap<u64, u64>,
    notes: &mut Vec<String>,
) -> io::Result<BTreeMap<u64, u64>> {
    if !header.tables_at_end() && !listed.is_empty() {
        return Ok(listed);
    }
    const LIMIT: u128 = 1 << 62;
    let grain_bytes = header.grain * 512;
    let mut grains = BTreeMap::new();
    let mut position = u128::from(header.overhead) * 512;
    let mut ended = false;
    let mut footer = None;
    let mut marker = [0; 512];
    let mut input = Vec::new();
    let mut decoded = vec![0; grain_bytes as usize + 1];
    while position < LIMIT {
        let at = position as u64;
        raw.read_at(at, &mut marker)?;
        let value = le_u64(&marker, 0);
        let size = u64::from(le_u32(&marker, 8));
        if size != 0 {
            let length = u128::from((12 + size).div_ceil(512) * 512);
            if !value.is_multiple_of(header.grain)
                || value >= header.capacity
                || size > grain_bytes + 2048
                || position + length > LIMIT
            {
                break;
            }
            input.resize(size as usize, 0);
            raw.read_at(at + 12, &mut input)?;
            let wanted = grain_bytes.min((header.capacity - value) * 512) as usize;
            match Compression::Zlib.decode(&input, &mut decoded, grain_bytes as usize) {
                Ok(produced) if produced >= wanted => {}
                _ => break,
            }
            grains.insert(value / header.grain, at);
            position += length;
        } else {
            let kind = le_u32(&marker, 12);
            let length = (1 + u128::from(value)) * 512;
            if kind > 3
                || marker[16..].iter().any(|&byte| byte != 0)
                || value > 1 << 20
                || position + length > LIMIT
            {
                break;
            }
            if kind == 0 {
                position += 512;
                ended = true;
                break;
            }
            if kind == 3 {
                let mut sector = [0; 512];
                raw.read_at(at + 512, &mut sector)?;
                footer = Some(sector);
            }
            position += length;
        }
    }
    if let Some(footer) = footer.as_ref().and_then(SparseHeader::parse) {
        if footer.directory != 0 && !footer.tables_at_end() {
            grains.extend(sparse_tables(raw, &footer, &mut Vec::new())?.grains);
        }
    }
    if !ended {
        notes.push(format!(
            "stream walk stopped at file offset {position:#x} (end of the mapped part or a damaged grain)"
        ));
    }
    Ok(grains)
}

pub(crate) fn open_vmdk(path: &Path, mut raw: Raw, parent: Option<Image>) -> io::Result<Image> {
    let mut sector = [0; 512];
    raw.read_at(0, &mut sector)?;
    if !tables_inside_file(&sector, raw.len()) {
        return Err(invalid(
            "vmdk: block table unreadable or unsupported variant (it lies past the end of the file)",
        ));
    }
    let Some(header) = SparseHeader::parse(&sector) else {
        return Err(invalid(
            "vmdk: block table unreadable or unsupported variant",
        ));
    };
    let mut notes = Vec::from_iter(newline_note(&sector));
    let links = crate::vmdk_set::Links::embedded(&embedded_descriptor(&mut raw, &header)?);
    let len = header.capacity * 512;
    links.check(parent.as_ref(), len)?;
    let mut backing = parent.map(Backing::new);
    let tables = if header.tables_at_end() {
        SparseTables::default()
    } else {
        sparse_tables(&mut raw, &header, &mut notes)?
    };
    if let Some(backing) = &mut backing {
        backing
            .inherited
            .extend(tables.zeros.iter().map(|&block| (block, Vec::new())));
    }
    let block_size = header.grain * 512;
    let mut image = if header.stream() {
        let grains = stream_grains(&mut raw, &header, tables.grains, &mut notes)?;
        if links.has_parent() && backing.is_none() {
            notes.push(DIFFERENCING_NOTE.into());
        }
        let files = backing_files(&backing);
        let disk = StreamDisk {
            raw,
            grains,
            grain: header.grain,
            len,
            backing,
            cache: None,
            input: Vec::new(),
            decoded: Vec::new(),
        };
        let mut image = Image::from_source(path, "vmdk (as input disk)", disk);
        image.additional_files = files;
        image.block_size = Some(block_size);
        image.stored_blocks = Some(0);
        image.notes = notes;
        image
    } else {
        if let Some(warning) = links.warning() {
            notes.push(warning);
            if backing.is_none() {
                notes.push(DIFFERENCING_NOTE.into());
            }
        }
        let disk = BlockDisk {
            raw,
            len,
            block_size,
            blocks: tables.grains,
            partial: BTreeMap::new(),
            compressed: None,
            backing,
        };
        disk.into_image(path, "vmdk (as input disk)", notes)
    };
    image.layer_id = links.cid.map(LayerId::Vmdk);
    Ok(image)
}

/// A stream-optimized extent: each grain is a zlib stream behind a marker that names it.
struct StreamDisk {
    raw: Raw,
    /// Grain number to the file offset of its marker.
    grains: BTreeMap<u64, u64>,
    /// Sectors per grain.
    grain: u64,
    len: u64,
    backing: Option<Backing>,
    cache: Option<u64>,
    input: Vec<u8>,
    decoded: Vec<u8>,
}

impl StreamDisk {
    /// A grain whose marker names another sector, or whose data is not one complete zlib
    /// stream of at most a grain, reads as zeros; a shorter grain is padded with zeros.
    fn load(&mut self, block: u64, offset: u64) -> io::Result<()> {
        if self.cache == Some(block) {
            return Ok(());
        }
        self.cache = None;
        let size = self.grain as usize * 512;
        let mut marker = [0; 12];
        self.raw.read_at(offset, &mut marker)?;
        let length = le_u32(&marker, 8) as usize;
        self.decoded.resize(size + 1, 0);
        let mut produced = 0;
        if block.checked_mul(self.grain) == Some(le_u64(&marker, 0))
            && (1..=size + 2048).contains(&length)
        {
            self.input.resize(length, 0);
            self.raw
                .read_at(offset.saturating_add(12), &mut self.input)?;
            produced = Compression::Zlib
                .decode(&self.input, &mut self.decoded, size)
                .unwrap_or(0);
        }
        self.decoded[produced..].fill(0);
        self.cache = Some(block);
        Ok(())
    }
}

impl ByteSource for StreamDisk {
    fn len(&self) -> u64 {
        self.len
    }

    fn read_at(&mut self, mut offset: u64, out: &mut [u8]) -> io::Result<()> {
        let block_size = self.grain * 512;
        let available = self.len.saturating_sub(offset).min(out.len() as u64) as usize;
        let (mut data, beyond) = out.split_at_mut(available);
        beyond.fill(0);
        while !data.is_empty() {
            let block = offset / block_size;
            let within = offset % block_size;
            let take = (block_size - within).min(data.len() as u64) as usize;
            let (here, rest) = data.split_at_mut(take);
            if let Some(&marker) = self.grains.get(&block) {
                self.load(block, marker)?;
                here.copy_from_slice(&self.decoded[within as usize..within as usize + take]);
            } else {
                here.fill(0);
                if let Some(backing) = &mut self.backing {
                    backing.read(block, within, offset, here)?;
                }
            }
            offset += take as u64;
            data = rest;
        }
        Ok(())
    }
}

struct BlockDisk {
    raw: Raw,
    blocks: BTreeMap<u64, u64>,
    partial: BTreeMap<u64, Vec<Range<u64>>>,
    compressed: Option<CompressedBlocks>,
    backing: Option<Backing>,
    len: u64,
    block_size: u64,
}

pub(crate) struct Backing {
    image: Image,
    inherited: BTreeMap<u64, Vec<Range<u64>>>,
}

fn backing_files(backing: &Option<Backing>) -> Vec<PathBuf> {
    backing.as_ref().map_or_else(Vec::new, |backing| {
        backing
            .image
            .source_paths()
            .map(Path::to_path_buf)
            .collect()
    })
}

impl Backing {
    fn new(image: Image) -> Self {
        Self {
            image,
            inherited: BTreeMap::new(),
        }
    }

    fn mask_stored(&mut self, block: u64, stored: &[Range<u64>], size: u64) {
        let mut inherited = Vec::new();
        let mut start = 0;
        for range in stored {
            if start < range.start {
                inherited.push(start..range.start);
            }
            start = range.end;
        }
        if start < size {
            inherited.push(start..size);
        }
        self.inherited.insert(block, inherited);
    }

    fn read(&mut self, block: u64, within: u64, offset: u64, out: &mut [u8]) -> io::Result<()> {
        let Some(ranges) = self.inherited.get(&block) else {
            return self.image.read_at(offset, out);
        };
        let end = within + out.len() as u64;
        for range in ranges {
            let start = range.start.max(within);
            let stop = range.end.min(end);
            if start < stop {
                self.image.read_at(
                    offset + (start - within),
                    &mut out[(start - within) as usize..(stop - within) as usize],
                )?;
            }
        }
        Ok(())
    }
}

#[derive(Default)]
struct CompressedBlocks {
    locations: BTreeMap<u64, (u64, usize)>,
    cache: Option<u64>,
    input: Vec<u8>,
    decoded: Vec<u8>,
    codec: Compression,
}

impl CompressedBlocks {
    fn read(
        &mut self,
        raw: &mut impl ByteSource,
        block: u64,
        size: usize,
        within: usize,
        out: &mut [u8],
    ) -> io::Result<()> {
        let (offset, length) = self.locations[&block];
        if self.cache != Some(block) {
            self.cache = None;
            self.input.resize(length, 0);
            self.decoded.resize(size + 1, 0);
            raw.read_at(offset, &mut self.input)?;
            if self.codec.decode(&self.input, &mut self.decoded, size)? != size {
                return Err(invalid(
                    "compressed block does not decode to its declared size",
                ));
            }
            self.cache = Some(block);
        }
        out.copy_from_slice(&self.decoded[within..within + out.len()]);
        Ok(())
    }
}

impl BlockDisk {
    fn open_vdi(path: &Path, mut raw: Raw, parent: Option<Image>) -> io::Result<Image> {
        let mut head = [0; 512];
        raw.read_at(0, &mut head)?;
        let version = le_u32(&head, 0x44);
        let kind = le_u32(&head, 0x4c);
        let map_offset = u64::from(le_u32(&head, 0x154));
        let data_offset = u64::from(le_u32(&head, 0x158));
        let len = u64::from_le_bytes(head[0x170..0x178].try_into().expect("fixed header range"));
        let block_size = u64::from(le_u32(&head, 0x178));
        let extra = u64::from(le_u32(&head, 0x17c));
        let count = u64::from(le_u32(&head, 0x180));
        let allocated = u64::from(le_u32(&head, 0x184));
        if version >> 16 != 1
            || !(1..=4).contains(&kind)
            || block_size == 0
            || block_size % 512 != 0
            || count * block_size < len
            || map_offset == 0
            || data_offset == 0
        {
            return Err(invalid(
                "vdi: block table unreadable or unsupported variant",
            ));
        }

        let linkage: [u8; 16] = head[0x1a8..0x1b8].try_into().expect("linkage UUID");
        let parent_modify = &head[0x1b8..0x1c8];
        if let Some(parent) = &parent {
            let matching = matches!(parent.layer_id, Some(LayerId::Vdi { create, modify })
                if create == linkage && (parent_modify == [0; 16] || parent_modify == modify));
            if kind != 4 || linkage == [0; 16] || parent.len() != len || !matching {
                return Err(invalid(
                    "vdi: supplied parent does not match the recorded UUIDs and size",
                ));
            }
        }
        let mut backing = parent.map(Backing::new);
        let mut blocks = BTreeMap::new();
        let mut seen = HashSet::new();
        let mut notes = Vec::new();
        // Implausible map entries are named one by one up to a bound; the rest are counted.
        const MAX_MAP_NOTES: u64 = 1000;
        let mut skipped = 0u64;
        let mut buf = [0; 8192];
        let mut index = 0;
        // Entries past the end of the file read as zeros, like the rest of the map.
        let count = count.min(1 << 24);
        while index < count {
            let entries = (count - index).min((buf.len() / 4) as u64);
            raw.read_at(map_offset + index * 4, &mut buf[..entries as usize * 4])?;
            for slot in buf[..entries as usize * 4].as_chunks::<4>().0.iter() {
                let entry = le_u32(slot, 0);
                if entry < u32::MAX - 1 {
                    let stored = u64::from(entry);
                    if stored >= allocated.max(1) * 2 || !seen.insert(stored) {
                        skipped += 1;
                        if skipped <= MAX_MAP_NOTES {
                            notes.push(format!("block map entry {index} points to stored block {entry}, implausible; skipped"));
                        }
                    } else if let Some(offset) = stored
                        .checked_mul(block_size + extra)
                        .and_then(|x| x.checked_add(data_offset + extra))
                    {
                        blocks.insert(index, offset);
                    }
                } else if entry == u32::MAX - 1 {
                    if let Some(backing) = &mut backing {
                        backing.inherited.insert(index, Vec::new());
                    }
                }
                index += 1;
            }
        }
        if skipped > MAX_MAP_NOTES {
            notes.push(format!(
                "{} more block map entries point to implausible stored blocks; skipped",
                skipped - MAX_MAP_NOTES
            ));
        }
        if kind == 4 {
            notes.push(
                "differencing image; the parent (uuidLinkage) is needed for unallocated blocks"
                    .into(),
            );
        }
        if kind == 4 && linkage != [0; 16] && backing.is_none() {
            notes.push(DIFFERENCING_NOTE.into());
        }
        let mut image = Self {
            raw,
            blocks,
            partial: BTreeMap::new(),
            compressed: None,
            backing,
            len,
            block_size,
        }
        .into_image(path, "vdi (as input disk)", notes);
        image.layer_id = Some(LayerId::Vdi {
            create: head[0x188..0x198].try_into().expect("create UUID"),
            modify: head[0x198..0x1a8].try_into().expect("modify UUID"),
        });
        Ok(image)
    }
}

impl ByteSource for BlockDisk {
    fn len(&self) -> u64 {
        self.len
    }

    fn read_at(&mut self, mut offset: u64, out: &mut [u8]) -> io::Result<()> {
        let available = self.len.saturating_sub(offset).min(out.len() as u64) as usize;
        let (mut data, beyond) = out.split_at_mut(available);
        beyond.fill(0);
        while !data.is_empty() {
            let block = offset / self.block_size;
            let within = offset % self.block_size;
            let take = (self.block_size - within).min(data.len() as u64) as usize;
            let (here, rest) = data.split_at_mut(take);
            if let Some(physical) = self.blocks.get(&block).and_then(|p| p.checked_add(within)) {
                if let Some(ranges) = self.partial.get(&block) {
                    here.fill(0);
                    if let Some(backing) = &mut self.backing {
                        backing.read(block, within, offset, here)?;
                    }
                    let first = ranges.partition_point(|range| range.end <= within);
                    let end = within + take as u64;
                    for range in ranges[first..].iter().take_while(|range| range.start < end) {
                        let start = (range.start.max(within) - within) as usize;
                        let stop = (range.end.min(end) - within) as usize;
                        self.raw
                            .read_at(physical + start as u64, &mut here[start..stop])?;
                    }
                } else {
                    self.raw.read_at(physical, here)?;
                }
            } else if let Some(compressed) = self
                .compressed
                .as_mut()
                .filter(|compressed| compressed.locations.contains_key(&block))
            {
                compressed.read(
                    &mut self.raw,
                    block,
                    self.block_size as usize,
                    within as usize,
                    here,
                )?;
            } else {
                here.fill(0);
                if let Some(backing) = &mut self.backing {
                    backing.read(block, within, offset, here)?;
                }
            }
            offset += take as u64;
            data = rest;
        }
        Ok(())
    }
}

pub(crate) fn le_u32(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes(b[o..o + 4].try_into().expect("fixed field offset"))
}
fn be_u32(b: &[u8], o: usize) -> u32 {
    u32::from_be_bytes(b[o..o + 4].try_into().expect("fixed field offset"))
}
fn be_u64(b: &[u8], o: usize) -> u64 {
    u64::from_be_bytes(b[o..o + 8].try_into().expect("fixed field offset"))
}

fn vhd_checksum(bytes: &[u8], field: usize) -> bool {
    let sum: u32 = bytes[..field]
        .iter()
        .chain(&bytes[field + 4..])
        .map(|&byte| u32::from(byte))
        .sum();
    be_u32(bytes, field) == !sum
}

/// A fixed disk: the guest's bytes from the start of the file, for the size the footer gives.
struct FixedDisk {
    raw: Raw,
    len: u64,
}

impl ByteSource for FixedDisk {
    fn len(&self) -> u64 {
        self.len
    }

    fn read_at(&mut self, offset: u64, out: &mut [u8]) -> io::Result<()> {
        let available = self.len.saturating_sub(offset).min(out.len() as u64) as usize;
        let (stored, beyond) = out.split_at_mut(available);
        beyond.fill(0);
        self.raw.read_at(offset, stored)
    }
}

/// A file that ends in a fixed disk's footer with a correct checksum is that disk; any other
/// is read through the footer copy and the dynamic header at its start.
fn open_vhd(path: &Path, mut raw: Raw, parent: Option<Image>) -> io::Result<Image> {
    let mut footer = [0; 512];
    if raw.len() >= 512 {
        raw.read_at(raw.len() - 512, &mut footer)?;
    }
    if !footer.starts_with(b"conectix") || !vhd_checksum(&footer, 64) || be_u32(&footer, 60) != 2 {
        return open_dynamic_vhd(path, raw, parent);
    }
    if parent.is_some() {
        return Err(unsupported("parent for this disk type"));
    }
    let len = be_u64(&footer, 48);
    let mut image = Image::from_source(path, "vhd (as input disk)", FixedDisk { raw, len });
    image.block_size = Some(2 << 20);
    image.layer_id = Some(LayerId::Vhd(
        footer[68..84].try_into().expect("footer UUID"),
    ));
    Ok(image)
}

fn open_dynamic_vhd(path: &Path, mut raw: Raw, parent: Option<Image>) -> io::Result<Image> {
    let unreadable = || invalid("vhd: block table unreadable or unsupported variant");
    let mut footer = [0; 512];
    raw.read_at(0, &mut footer)?;
    if !footer.starts_with(b"conectix") {
        return Err(unreadable());
    }
    let differencing = match be_u32(&footer, 60) {
        3 => false,
        4 => true,
        _ => return Err(unreadable()),
    };
    let mut notes = Vec::new();
    if !vhd_checksum(&footer, 64) {
        notes.push("footer copy at offset 0 missing or its checksum is wrong".into());
    }
    let size = be_u64(&footer, 48);
    let mut header = [0; 1024];
    raw.read_at(be_u64(&footer, 16), &mut header)?;
    let block_size = u64::from(be_u32(&header, 32));
    if !header.starts_with(b"cxsparse") || block_size == 0 {
        return Err(unreadable());
    }
    if !vhd_checksum(&header, 36) {
        notes.push("dynamic disk header checksum is wrong".into());
    }
    // Such a header maps nothing: every block reads as absent.
    let usable = block_size.is_multiple_of(512);
    if !usable {
        notes.push("dynamic header has no usable block size".into());
    }
    if let Some(parent) = &parent {
        let uuid: [u8; 16] = header[40..56].try_into().expect("descriptor UUID");
        if !differencing || parent.layer_id != Some(LayerId::Vhd(uuid)) || parent.len() != size {
            return Err(invalid(
                "vhd: supplied parent does not match the recorded UUID and size",
            ));
        }
    }
    if differencing {
        let name = String::from_utf16_lossy(
            &header[64..576]
                .as_chunks::<2>()
                .0
                .iter()
                .copied()
                .map(u16::from_be_bytes)
                .collect::<Vec<_>>(),
        );
        if usable {
            notes.push(format!(
                "differencing disk; parent {} is needed for unchanged blocks",
                name_repr(name.trim_end_matches('\0'))
            ));
        }
        if parent.is_none() {
            notes.push(DIFFERENCING_NOTE.into());
        }
    }

    // Table entries and blocks past the end of the file read as zeros.
    let table = be_u64(&header, 16);
    let entries = if usable {
        u64::from(be_u32(&header, 28)).min(1 << 22)
    } else {
        0
    };
    let bitmap = (block_size / 512).div_ceil(8).div_ceil(512) * 512;
    let mut blocks = BTreeMap::new();
    let mut partial = BTreeMap::new();
    let mut backing = parent.map(Backing::new);
    let mut bits = vec![0; if differencing { bitmap as usize } else { 0 }];
    let mut ranges: Option<(u32, Vec<Range<u64>>)> = None;
    let mut storage = [0; 8192];
    let mut index = 0;
    while index < entries {
        let n = (entries - index).min((storage.len() / 4) as u64) as usize;
        match table.checked_add(index * 4) {
            Some(offset) => raw.read_at(offset, &mut storage[..n * 4])?,
            None => storage[..n * 4].fill(0),
        }
        for item in storage[..n * 4].as_chunks::<4>().0 {
            let sector = be_u32(item, 0);
            if sector != u32::MAX {
                let offset = u64::from(sector) * 512;
                blocks.insert(index, offset + bitmap);
                if differencing {
                    if ranges.as_ref().is_none_or(|(prior, _)| *prior != sector) {
                        let present = if offset < raw.len() {
                            raw.read_at(offset, &mut bits)?;
                            bitmap_ranges(&bits, block_size / 512, 512, true)
                        } else {
                            Vec::new()
                        };
                        ranges = Some((sector, present));
                    }
                    let present = ranges.as_ref().expect("ranges were just read").1.clone();
                    if let Some(backing) = &mut backing {
                        backing.mask_stored(index, &present, block_size);
                    }
                    partial.insert(index, present);
                }
            }
            index += 1;
        }
    }
    let disk = BlockDisk {
        raw,
        len: size,
        block_size,
        blocks,
        partial,
        compressed: None,
        backing,
    };
    let mut image = disk.into_image(path, "vhd (as input disk)", notes);
    image.layer_id = Some(LayerId::Vhd(
        footer[68..84].try_into().expect("footer UUID"),
    ));
    Ok(image)
}

fn bitmap_ranges(bits: &[u8], sectors: u64, unit: u64, high_first: bool) -> Vec<Range<u64>> {
    let mut ranges = Vec::new();
    let mut start = None;
    for sector in 0..sectors {
        let bit = (sector % 8) as u8;
        let mask = if high_first { 0x80 >> bit } else { 1 << bit };
        if bits[(sector / 8) as usize] & mask != 0 {
            start.get_or_insert(sector * unit);
        } else if let Some(first) = start.take() {
            ranges.push(first..sector * unit);
        }
    }
    if let Some(first) = start {
        ranges.push(first..sectors * unit);
    }
    ranges
}

pub(crate) fn name_repr(name: &str) -> String {
    use std::fmt::Write;
    let quote = if name.contains('\'') && !name.contains('"') {
        '"'
    } else {
        '\''
    };
    let mut out = String::from(quote);
    for ch in name.chars() {
        match ch {
            '\n' => out.push_str("\\n"),
            '\t' => out.push_str("\\t"),
            '\r' => out.push_str("\\r"),
            '\\' => out.push_str("\\\\"),
            ch if ch == quote => {
                out.push('\\');
                out.push(ch);
            }
            ch if ch.is_control() || (ch.is_whitespace() && ch != ' ') => {
                let ch = ch as u32;
                if ch <= 0xff {
                    write!(out, "\\x{ch:02x}").unwrap();
                } else {
                    write!(out, "\\u{ch:04x}").unwrap();
                }
            }
            _ => out.push(ch),
        }
    }
    out.push(quote);
    out
}

impl BlockDisk {
    fn into_image(self, path: &Path, kind: &str, notes: Vec<String>) -> Image {
        let count = self.blocks.len();
        let block_size = self.block_size;
        let additional_files = backing_files(&self.backing);
        let mut image = Image::from_source(path, kind, self);
        image.additional_files = additional_files;
        image.block_size = Some(block_size);
        image.stored_blocks = Some(count);
        image.notes = notes;
        image
    }
}

const BAT_GUID: [u8; 16] = [
    0x66, 0x77, 0xc2, 0x2d, 0x23, 0xf6, 0x00, 0x42, 0x9d, 0x64, 0x11, 0x5e, 0x9b, 0xfd, 0x4a, 0x08,
];
const META_GUID: [u8; 16] = [
    0x06, 0xa2, 0x7c, 0x8b, 0x90, 0x47, 0x9a, 0x4b, 0xb8, 0xfe, 0x57, 0x5f, 0x05, 0x0f, 0x88, 0x6e,
];
const PARAM_GUID: [u8; 16] = [
    0x37, 0x67, 0xa1, 0xca, 0x36, 0xfa, 0x43, 0x4d, 0xb3, 0xb6, 0x33, 0xf0, 0xaa, 0x44, 0xe7, 0x6b,
];
const SIZE_GUID: [u8; 16] = [
    0x24, 0x42, 0xa5, 0x2f, 0x1b, 0xcd, 0x76, 0x48, 0xb2, 0x11, 0x5d, 0xbe, 0xd8, 0x3b, 0xf4, 0xb8,
];
const SECTOR_GUID: [u8; 16] = [
    0x1d, 0xbf, 0x41, 0x81, 0x6f, 0xa9, 0x09, 0x47, 0xba, 0x47, 0xf2, 0x33, 0xa8, 0xfa, 0xab, 0x5f,
];
const PARENT_LOCATOR_GUID: [u8; 16] = [
    0x2d, 0x5f, 0xd3, 0xa8, 0x0b, 0xb3, 0x4d, 0x45, 0xab, 0xf7, 0xd3, 0xd8, 0x48, 0x34, 0xab, 0x0c,
];
const VHDX_LOCATOR_TYPE: [u8; 16] = [
    0xb7, 0xef, 0x4a, 0xb0, 0x9e, 0xd1, 0x81, 0x4a, 0xb7, 0x89, 0x25, 0xb8, 0xe9, 0x44, 0x59, 0x13,
];

fn locator_matches(locator: &[u8], guid: [u8; 16]) -> bool {
    if locator.len() < 20 || locator[..16] != VHDX_LOCATOR_TYPE {
        return false;
    }
    let guid = format!(
        "{:08x}-{:04x}-{:04x}-{:04x}-{:012x}",
        le_u32(&guid, 0),
        u16::from_le_bytes([guid[4], guid[5]]),
        u16::from_le_bytes([guid[6], guid[7]]),
        u16::from_be_bytes([guid[8], guid[9]]),
        be_u64(&guid, 8) & 0xffff_ffff_ffff
    );
    let decode = |start: usize, length: usize| {
        let (pairs, remainder) = locator
            .get(start..start.checked_add(length)?)?
            .as_chunks::<2>();
        remainder.is_empty().then(|| {
            String::from_utf16_lossy(
                &pairs
                    .iter()
                    .copied()
                    .map(u16::from_le_bytes)
                    .collect::<Vec<_>>(),
            )
        })
    };
    let count = u16::from_le_bytes([locator[18], locator[19]]) as usize;
    locator[20..]
        .as_chunks::<12>()
        .0
        .iter()
        .take(count)
        .any(|entry| {
            let key_len = u16::from_le_bytes([entry[8], entry[9]]) as usize;
            let val_len = u16::from_le_bytes([entry[10], entry[11]]) as usize;
            let key = decode(le_u32(entry, 0) as usize, key_len);
            matches!(key.as_deref(), Some("parent_linkage" | "parent_linkage2"))
                && decode(le_u32(entry, 4) as usize, val_len).is_some_and(|value| {
                    let value = value.trim_end_matches('\0');
                    let value = value
                        .strip_prefix('{')
                        .and_then(|v| v.strip_suffix('}'))
                        .unwrap_or(value);
                    value.eq_ignore_ascii_case(&guid)
                })
        })
}

pub(crate) fn vhdx_checksum(data: &[u8]) -> bool {
    let prefix = kernels::crc32c(&data[..4], 0);
    let checksum = kernels::crc32c(&data[8..], kernels::crc32c(&[0; 4], prefix));
    le_u32(data, 4) == checksum
}

pub(crate) fn le_u64(bytes: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(
        bytes[offset..offset + 8]
            .try_into()
            .expect("validated field"),
    )
}

/// What the region and metadata tables say, with the warnings their damage earns.
#[derive(Default)]
struct VhdxInfo {
    bat: (u64, u64),
    block_size: u64,
    size: u64,
    logical_sector: u64,
    has_parent: bool,
    locator: Vec<u8>,
    warnings: Vec<String>,
}

type VhdxRegions = Vec<([u8; 16], u64, u64)>;

fn vhdx_regions(raw: &mut Raw, offset: u64) -> io::Result<(VhdxRegions, bool)> {
    let mut table = vec![0; 64 << 10];
    raw.read_at(offset, &mut table)?;
    if !table.starts_with(b"regi") {
        return Ok((Vec::new(), false));
    }
    let count = le_u32(&table, 8) as usize;
    let regions = table[16..]
        .as_chunks::<32>()
        .0
        .iter()
        .take(count)
        .map(|entry| {
            let guid = entry[..16].try_into().expect("region GUID");
            (guid, le_u64(entry, 16), u64::from(le_u32(entry, 24)))
        })
        .collect();
    Ok((regions, vhdx_checksum(&table)))
}

fn vhdx_metadata(raw: &mut Raw, start: u64, length: u64, info: &mut VhdxInfo) -> io::Result<()> {
    let mut meta = vec![0; length.min(1 << 20) as usize];
    raw.read_at(start, &mut meta)?;
    if !meta.starts_with(b"metadata") {
        info.warnings
            .push("metadata table signature missing".into());
        return Ok(());
    }
    let truncated = || invalid("vhdx: metadata table is truncated");
    let count = meta.get(10..12).ok_or_else(truncated)?;
    let count = usize::from(u16::from_le_bytes([count[0], count[1]])).min(2047);
    for index in 0..count {
        let entry = meta
            .get(32 + 32 * index..56 + 32 * index)
            .ok_or_else(truncated)?;
        let start = (le_u32(entry, 16) as usize).min(meta.len());
        let end = start
            .saturating_add(le_u32(entry, 20) as usize)
            .min(meta.len());
        let item = &meta[start..end];
        if entry[..16] == PARAM_GUID && item.len() >= 8 {
            info.block_size = u64::from(le_u32(item, 0));
            info.has_parent = le_u32(item, 4) & 2 != 0;
        } else if entry[..16] == SIZE_GUID && item.len() >= 8 {
            info.size = le_u64(item, 0);
        } else if entry[..16] == SECTOR_GUID && item.len() >= 4 {
            info.logical_sector = u64::from(le_u32(item, 0));
        } else if entry[..16] == PARENT_LOCATOR_GUID && item.len() >= 20 {
            info.locator = item.to_vec();
        }
    }
    if info.block_size != 0
        && (!(1 << 20..=256 << 20).contains(&info.block_size) || !info.block_size.is_power_of_two())
    {
        info.warnings.push(format!(
            "implausible block size {} in metadata (ignored)",
            info.block_size
        ));
        info.block_size = 0;
    }
    if !matches!(info.logical_sector, 512 | 4096) {
        info.warnings.push(format!(
            "implausible logical sector size {} (512 assumed)",
            info.logical_sector
        ));
        info.logical_sector = 512;
    }
    if info.block_size == 0 || info.size == 0 {
        info.warnings
            .push("block size or virtual size missing from metadata".into());
    }
    Ok(())
}

/// The region table that passes its checksum, else whichever names regions, and the metadata
/// those regions hold. Damage is recorded, not refused.
fn vhdx_parse(raw: &mut Raw, header: bool, dirty: bool) -> io::Result<VhdxInfo> {
    let (mut regions, mut valid) = vhdx_regions(raw, 192 << 10)?;
    if !valid {
        let (other, other_valid) = vhdx_regions(raw, 256 << 10)?;
        if other_valid || regions.is_empty() {
            regions = other;
            valid = other_valid;
        }
    }
    let mut info = VhdxInfo {
        logical_sector: 512,
        ..Default::default()
    };
    if !header {
        info.warnings
            .push("no header passed its CRC-32C check".into());
    }
    if !valid {
        info.warnings
            .push("region table failed its CRC-32C check".into());
    }
    for (guid, start, length) in regions {
        if guid == BAT_GUID {
            info.bat = (start, length);
        } else if guid == META_GUID {
            vhdx_metadata(raw, start, length, &mut info)?;
        }
    }
    if dirty {
        info.warnings
            .push("log is not empty (unreplayed writes may be missing)".into());
    }
    Ok(info)
}

/// A differencing disk with partly present blocks whose sector bitmap could not be read.
/// Such a block is taken whole; over a parent, its all-zero sectors are the parent's.
struct UnknownBitmaps {
    disk: BlockDisk,
    unknown: BTreeSet<u64>,
}

impl ByteSource for UnknownBitmaps {
    fn len(&self) -> u64 {
        self.disk.len
    }

    fn read_at(&mut self, mut offset: u64, out: &mut [u8]) -> io::Result<()> {
        let size = self.disk.block_size;
        let available = self.disk.len.saturating_sub(offset).min(out.len() as u64) as usize;
        let (mut data, beyond) = out.split_at_mut(available);
        beyond.fill(0);
        while !data.is_empty() {
            let block = offset / size;
            let take = (size - offset % size).min(data.len() as u64) as usize;
            let (here, rest) = data.split_at_mut(take);
            self.disk.read_at(offset, here)?;
            if let Some(backing) = self
                .disk
                .backing
                .as_mut()
                .filter(|_| self.unknown.contains(&block))
            {
                let mut done = 0;
                while done < take {
                    let at = offset + done as u64;
                    let n = ((512 - at % 512) as usize).min(take - done);
                    let sector = &mut here[done..done + n];
                    if sector.iter().all(|&byte| byte == 0) {
                        backing.read(block, at % size, at, sector)?;
                    }
                    done += n;
                }
            }
            offset += take as u64;
            data = rest;
        }
        Ok(())
    }
}

fn open_vhdx(path: &Path, mut raw: Raw, parent: Option<Image>) -> io::Result<Image> {
    let unreadable = || invalid("vhdx: block table unreadable or unsupported variant");
    let mut current: Option<(vhdx_layout::LogHeader, [u8; 16])> = None;
    let mut header = [0; 4096];
    for position in [64 << 10, 128 << 10] {
        raw.read_at(position, &mut header)?;
        if header.starts_with(b"head") && vhdx_checksum(&header) {
            let sequence = le_u64(&header, 8);
            if current
                .as_ref()
                .is_none_or(|(prior, _)| sequence > prior.sequence)
            {
                current = Some((
                    vhdx_layout::LogHeader {
                        position,
                        sequence,
                        start: le_u64(&header, 72),
                        length: u64::from(le_u32(&header, 68)),
                        guid: header[48..64].try_into().expect("fixed log GUID range"),
                    },
                    header[32..48].try_into().expect("data write GUID"),
                ));
            }
        }
    }
    let log = current
        .as_ref()
        .map(|(header, _)| *header)
        .filter(|header| header.guid != [0; 16]);
    let mut info = vhdx_parse(&mut raw, current.is_some(), log.is_some())?;
    if info.block_size == 0 {
        return Err(unreadable());
    }
    if let Some(header) = log {
        match crate::vhdx_log::replay(&mut raw, header)? {
            crate::vhdx_log::RecoveryLog::Active(replay) => {
                // The tables are read again through the replayed log; warnings the first
                // reading earned stay.
                let mut warnings: Vec<String> = info
                    .warnings
                    .into_iter()
                    .filter(|note| !note.starts_with("log is not empty"))
                    .collect();
                let earlier = warnings.len();
                warnings.push(replay.note.clone());
                raw.overlay = Some(*replay);
                info = vhdx_parse(&mut raw, true, false)?;
                for note in std::mem::take(&mut info.warnings) {
                    if !warnings[..earlier].contains(&note) {
                        warnings.push(note);
                    }
                }
                info.warnings = warnings;
                if info.block_size == 0 {
                    // The replayed metadata names no block size: only an empty disk is left.
                    if info.size != 0 {
                        return Err(unreadable());
                    }
                    if info.has_parent && parent.is_none() {
                        info.warnings.push(DIFFERENCING_NOTE.into());
                    }
                    let mut image =
                        Image::from_source(path, "vhdx (as input disk)", FixedDisk { raw, len: 0 });
                    image.block_size = Some(0);
                    image.stored_blocks = Some(0);
                    image.notes = info.warnings;
                    image.layer_id = current.map(|(_, guid)| LayerId::Vhdx(guid));
                    return Ok(image);
                }
            }
            crate::vhdx_log::RecoveryLog::Empty(details) => info.warnings.extend(details.notes),
        }
    }
    let mut notes = std::mem::take(&mut info.warnings);
    let (size, block_size, logical_sector) = (info.size, info.block_size, info.logical_sector);
    if let Some(parent) = &parent {
        if !info.has_parent
            || parent.len() != size
            || !matches!(parent.layer_id, Some(LayerId::Vhdx(guid)) if locator_matches(&info.locator, guid))
        {
            return Err(invalid(
                "vhdx: supplied parent does not match the recorded DataWriteGuid and size",
            ));
        }
    }
    let mut backing = parent.map(Backing::new);

    // Table entries past the end of the file read as zeros: nothing is stored there.
    let (bat_start, bat_len) = info.bat;
    let stored_end = raw
        .len
        .max(raw.overlay.as_ref().map_or(0, |log| log.patch_end()));
    let present = stored_end
        .saturating_sub(bat_start)
        .div_ceil(8)
        .saturating_mul(8)
        .min(bat_len);
    if present > 128 << 20 {
        return Err(invalid(
            "vhdx: block allocation table exceeds the supported size",
        ));
    }
    let mut bat = vec![0; present as usize];
    raw.read_at(bat_start, &mut bat)?;
    let entries = (bat.len() / 8) as u64;
    let entry = |index: u64| {
        if index < entries {
            le_u64(&bat, index as usize * 8)
        } else {
            0
        }
    };
    let ratio = ((1 << 23) * logical_sector) / block_size;
    let sectors = block_size / logical_sector;
    let mut blocks = BTreeMap::new();
    let mut partial = BTreeMap::new();
    let mut unknown = BTreeSet::new();
    let mut cached_chunk = None;
    let mut bitmap: Option<Vec<u8>> = None;
    for block in 0..size.div_ceil(block_size) {
        let index = block + block / ratio;
        if index >= entries {
            break;
        }
        let slot = entry(index);
        let physical = slot & !((1 << 20) - 1);
        match slot & 7 {
            6 => {
                blocks.insert(block, physical);
            }
            7 => {
                blocks.insert(block, physical);
                if info.has_parent {
                    let chunk = block / ratio;
                    if cached_chunk != Some(chunk) {
                        let slot = entry((chunk + 1) * (ratio + 1) - 1);
                        bitmap = if slot & 7 == 6 {
                            let mut bits = bitmap.take().unwrap_or_default();
                            bits.resize(1 << 20, 0);
                            raw.read_at(slot & !((1 << 20) - 1), &mut bits)?;
                            Some(bits)
                        } else {
                            None
                        };
                        cached_chunk = Some(chunk);
                    }
                    let start = ((block % ratio) * sectors / 8) as usize;
                    let ranges = bitmap
                        .as_ref()
                        .map(|bits| &bits[start..start + (sectors / 8) as usize])
                        .filter(|bits| bits.iter().any(|&byte| byte != 0))
                        .map(|bits| bitmap_ranges(bits, sectors, logical_sector, false));
                    if let Some(ranges) = ranges {
                        if let Some(backing) = &mut backing {
                            backing.mask_stored(block, &ranges, block_size);
                        }
                        partial.insert(block, ranges);
                    } else {
                        unknown.insert(block);
                    }
                }
            }
            2 => {
                if let Some(backing) = &mut backing {
                    backing.inherited.insert(block, Vec::new());
                }
            }
            _ => {}
        }
    }
    if !unknown.is_empty() {
        notes.push(format!(
            "{} partially present block(s) whose sector bitmap is not readable: taken whole, and reported unconfirmed",
            unknown.len()
        ));
    }
    if info.has_parent && backing.is_none() {
        notes.push(DIFFERENCING_NOTE.into());
    }
    let disk = BlockDisk {
        raw,
        blocks,
        partial,
        compressed: None,
        backing,
        len: size,
        block_size,
    };
    let mut image = if unknown.is_empty() || disk.backing.is_none() {
        disk.into_image(path, "vhdx (as input disk)", notes)
    } else {
        let files = backing_files(&disk.backing);
        let stored = disk.blocks.len();
        let source = UnknownBitmaps { disk, unknown };
        let mut image = Image::from_source(path, "vhdx (as input disk)", source);
        image.additional_files = files;
        image.block_size = Some(block_size);
        image.stored_blocks = Some(stored);
        image.notes = notes;
        image
    };
    image.layer_id = current.map(|(_, guid)| LayerId::Vhdx(guid));
    Ok(image)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        vhdx_repair::rebuild::{self, Metadata},
        Format,
    };
    use std::{
        fs,
        io::Write,
        sync::atomic::{AtomicU32, Ordering},
    };

    const GRAIN: usize = 64 << 10;
    const MIB: usize = 1 << 20;

    struct Scratch(PathBuf);

    impl Scratch {
        fn new() -> Self {
            static NEXT: AtomicU32 = AtomicU32::new(0);
            let directory = std::env::temp_dir().join(format!(
                "amanecer-io-disks-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&directory).unwrap();
            Self(directory)
        }

        fn file(&self, name: &str, bytes: &[u8]) -> PathBuf {
            let path = self.0.join(name);
            fs::write(&path, bytes).unwrap();
            path
        }

        fn open(&self, name: &str, bytes: &[u8]) -> io::Result<Image> {
            Image::open(&self.file(name, bytes), Format::VirtualDisk)
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn guest(image: &mut Image) -> Vec<u8> {
        let mut out = vec![0; image.len() as usize];
        image.read_at(0, &mut out).unwrap();
        out
    }

    fn put(bytes: &mut [u8], offset: usize, data: &[u8]) {
        bytes[offset..offset + data.len()].copy_from_slice(data);
    }

    /// Four 64 KiB grains behind a primary directory at sector 2 and a redundant one at
    /// sector 5, two entries to a table.
    fn sparse(grains: [Option<u8>; 4]) -> Vec<u8> {
        let mut bytes = vec![0; GRAIN];
        put(&mut bytes, 0, b"KDMV");
        put(&mut bytes, 4, &1u32.to_le_bytes());
        put(&mut bytes, 8, &3u32.to_le_bytes());
        put(&mut bytes, 12, &(4 * GRAIN as u64 / 512).to_le_bytes());
        put(&mut bytes, 20, &(GRAIN as u64 / 512).to_le_bytes());
        put(&mut bytes, 44, &2u32.to_le_bytes());
        put(&mut bytes, 48, &5u64.to_le_bytes());
        put(&mut bytes, 56, &2u64.to_le_bytes());
        put(&mut bytes, 64, &(GRAIN as u64 / 512).to_le_bytes());
        put(&mut bytes, 73, b"\n \r\n");
        for directory in [2, 5] {
            put(
                &mut bytes,
                directory * 512,
                &(directory as u32 + 1).to_le_bytes(),
            );
            put(
                &mut bytes,
                directory * 512 + 4,
                &(directory as u32 + 2).to_le_bytes(),
            );
        }
        for (index, fill) in grains.into_iter().enumerate() {
            let Some(fill) = fill else { continue };
            let sector = (bytes.len() / 512) as u32;
            for directory in [2, 5] {
                let table = (directory + 1 + index / 2) * 512 + index % 2 * 4;
                put(&mut bytes, table, &sector.to_le_bytes());
            }
            bytes.resize(bytes.len() + GRAIN, fill);
        }
        bytes
    }

    #[test]
    fn vmdk_grain_past_the_end_of_the_file_reads_as_zeros() {
        let scratch = Scratch::new();
        let mut bytes = sparse([Some(1), None, Some(3), None]);
        bytes.truncate(2 * GRAIN + 512);
        let mut image = scratch.open("cut.vmdk", &bytes).unwrap();
        assert_eq!(image.stored_blocks, Some(2));
        assert!(image.notes.is_empty());
        let mut expected = vec![0; 4 * GRAIN];
        expected[..GRAIN].fill(1);
        expected[2 * GRAIN..2 * GRAIN + 512].fill(3);
        assert_eq!(guest(&mut image), expected);
    }

    #[test]
    fn vmdk_falls_back_to_the_redundant_directory() {
        let scratch = Scratch::new();
        let mut bytes = sparse([Some(1), None, Some(3), None]);
        // The primary directory names one table twice and that table lists nothing.
        put(&mut bytes, 2 * 512, &9u32.to_le_bytes());
        put(&mut bytes, 2 * 512 + 4, &9u32.to_le_bytes());
        let mut image = scratch.open("redundant.vmdk", &bytes).unwrap();
        assert_eq!(
            image.notes,
            [
                "primary grain directory names grain table 9 twice",
                "primary grain directory unusable; redundant copy used"
            ]
        );
        let mut expected = vec![0; 4 * GRAIN];
        expected[..GRAIN].fill(1);
        expected[2 * GRAIN..3 * GRAIN].fill(3);
        assert_eq!(guest(&mut image), expected);
    }

    #[test]
    fn vmdk_directory_past_the_end_is_refused_and_bad_geometry_too() {
        let scratch = Scratch::new();
        let mut bytes = sparse([Some(1), None, None, None]);
        put(&mut bytes, 56, &(1u64 << 40).to_le_bytes());
        assert!(scratch.open("far.vmdk", &bytes).is_err());
        let mut bytes = sparse([Some(1), None, None, None]);
        put(&mut bytes, 20, &0u64.to_le_bytes());
        assert!(scratch.open("grain.vmdk", &bytes).is_err());
        // A grain size that is no power of two and an unknown version are read.
        let mut bytes = sparse([Some(1), None, None, None]);
        put(&mut bytes, 4, &9u32.to_le_bytes());
        put(&mut bytes, 20, &96u64.to_le_bytes());
        let image = scratch.open("odd.vmdk", &bytes).unwrap();
        assert_eq!(image.block_size, Some(96 * 512));
    }

    fn stream(grains: &[(u64, u8)]) -> Vec<u8> {
        let mut bytes = vec![0; 512];
        put(&mut bytes, 0, b"KDMV");
        put(&mut bytes, 4, &3u32.to_le_bytes());
        put(&mut bytes, 8, &0x3_0001u32.to_le_bytes());
        put(&mut bytes, 12, &(4 * GRAIN as u64 / 512).to_le_bytes());
        put(&mut bytes, 20, &(GRAIN as u64 / 512).to_le_bytes());
        put(&mut bytes, 44, &512u32.to_le_bytes());
        put(&mut bytes, 56, &u64::MAX.to_le_bytes());
        put(&mut bytes, 64, &1u64.to_le_bytes());
        put(&mut bytes, 73, b"\n \r\n");
        for &(index, fill) in grains {
            let mut encoder =
                flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
            encoder.write_all(&vec![fill; GRAIN]).unwrap();
            let data = encoder.finish().unwrap();
            bytes.extend((index * GRAIN as u64 / 512).to_le_bytes());
            bytes.extend((data.len() as u32).to_le_bytes());
            bytes.extend(data);
            bytes.resize(bytes.len().div_ceil(512) * 512, 0);
        }
        bytes.resize(bytes.len() + 512, 0);
        bytes
    }

    #[test]
    fn vmdk_stream_is_followed_as_far_as_its_grains_inflate() {
        let scratch = Scratch::new();
        let whole = stream(&[(0, 7), (2, 9)]);
        // The compression method field is not consulted.
        let mut image = scratch.open("whole.vmdk", &whole).unwrap();
        assert!(image.notes.is_empty());
        assert_eq!(image.stored_blocks, Some(0));
        let mut expected = vec![0; 4 * GRAIN];
        expected[..GRAIN].fill(7);
        expected[2 * GRAIN..3 * GRAIN].fill(9);
        assert_eq!(guest(&mut image), expected);

        // The second grain's stream is damaged: the walk stops there and says so.
        let mut cut = whole.clone();
        let second = 512
            + (12 + u32::from_le_bytes(cut[520..524].try_into().unwrap()) as usize).div_ceil(512)
                * 512;
        cut[second + 14] ^= 0xff;
        let mut image = scratch.open("cut.vmdk", &cut).unwrap();
        assert_eq!(
            image.notes,
            [format!(
                "stream walk stopped at file offset {second:#x} (end of the mapped part or a damaged grain)"
            )]
        );
        expected[2 * GRAIN..].fill(0);
        assert_eq!(guest(&mut image), expected);

        // Without a grain directory the markers are followed just the same.
        let mut bare = whole;
        put(&mut bare, 56, &0u64.to_le_bytes());
        let mut image = scratch.open("bare.vmdk", &bare).unwrap();
        assert_eq!(image.notes, ["no readable grain directory"]);
        expected[2 * GRAIN..3 * GRAIN].fill(9);
        assert_eq!(guest(&mut image), expected);
    }

    fn vhd_sum(bytes: &mut [u8], field: usize) {
        bytes[field..field + 4].fill(0);
        let sum: u32 = bytes.iter().map(|&byte| u32::from(byte)).sum();
        put(bytes, field, &(!sum).to_be_bytes());
    }

    /// Two 4 KiB blocks: the first stored at sector 4, the second where `second` says.
    fn dynamic_vhd(second: u32) -> Vec<u8> {
        let mut bytes = vec![0; 2048 + 512 + 4096];
        put(&mut bytes, 0, b"conectix");
        put(&mut bytes, 16, &512u64.to_be_bytes());
        put(&mut bytes, 48, &8192u64.to_be_bytes());
        put(&mut bytes, 60, &3u32.to_be_bytes());
        vhd_sum(&mut bytes[..512], 64);
        put(&mut bytes, 512, b"cxsparse");
        put(&mut bytes, 512 + 16, &1536u64.to_be_bytes());
        put(&mut bytes, 512 + 28, &2u32.to_be_bytes());
        put(&mut bytes, 512 + 32, &4096u32.to_be_bytes());
        vhd_sum(&mut bytes[512..1536], 36);
        put(&mut bytes, 1536, &4u32.to_be_bytes());
        put(&mut bytes, 1540, &second.to_be_bytes());
        bytes[2048..2560].fill(0xff);
        bytes[2560..].fill(0x41);
        bytes
    }

    #[test]
    fn vhd_blocks_and_tables_past_the_end_read_as_zeros() {
        let scratch = Scratch::new();
        let mut image = scratch.open("far.vhd", &dynamic_vhd(1 << 20)).unwrap();
        assert_eq!(image.stored_blocks, Some(2));
        assert!(image.notes.is_empty());
        let mut expected = vec![0x41; 8192];
        expected[4096..].fill(0);
        assert_eq!(guest(&mut image), expected);

        // The table claims more entries than the file holds; a damaged checksum is a note.
        let mut bytes = dynamic_vhd(u32::MAX);
        put(&mut bytes, 512 + 28, &0x10_0000u32.to_be_bytes());
        bytes.truncate(2560 + 100);
        let mut image = scratch.open("cut.vhd", &bytes).unwrap();
        assert_eq!(image.notes, ["dynamic disk header checksum is wrong"]);
        // The bitmap sector reads as unused entries.
        assert_eq!(image.stored_blocks, Some(0x10_0000 - 129));
        expected[100..].fill(0);
        assert_eq!(guest(&mut image), expected);

        // Without its cookie the header is no dynamic header at all.
        let mut bytes = dynamic_vhd(u32::MAX);
        bytes[512] = b'x';
        assert!(scratch.open("none.vhd", &bytes).is_err());
    }

    #[test]
    fn vdi_block_map_past_the_end_reads_as_zeros() {
        let scratch = Scratch::new();
        let mut bytes = vec![0; 1024 + 512];
        put(&mut bytes, 0x40, &0xBEDA_107Fu32.to_le_bytes());
        put(&mut bytes, 0x44, &0x1_0001u32.to_le_bytes());
        put(&mut bytes, 0x4c, &1u32.to_le_bytes());
        put(&mut bytes, 0x154, &1020u32.to_le_bytes());
        put(&mut bytes, 0x158, &1024u32.to_le_bytes());
        put(&mut bytes, 0x170, &1536u64.to_le_bytes());
        put(&mut bytes, 0x178, &512u32.to_le_bytes());
        put(&mut bytes, 0x180, &3u32.to_le_bytes());
        put(&mut bytes, 0x184, &1u32.to_le_bytes());
        bytes[1024..].fill(0x42);
        // Only the first map entry lies inside the file.
        bytes.truncate(1024);
        let mut image = scratch.open("cut.vdi", &bytes).unwrap();
        assert_eq!(image.stored_blocks, Some(1));
        assert_eq!(
            image.notes,
            [
                "block map entry 1 points to stored block 0, implausible; skipped",
                "block map entry 2 points to stored block 0, implausible; skipped"
            ]
        );
        assert_eq!(guest(&mut image), vec![0; 1536]);
    }

    fn vhdx(header: Option<Vec<u8>>) -> Vec<u8> {
        let mut bytes = vec![0; 5 * MIB];
        put(&mut bytes, 0, &rebuild::identifier("test"));
        if let Some(header) = header {
            put(&mut bytes, 64 << 10, &header);
        }
        put(
            &mut bytes,
            256 << 10,
            &rebuild::region_table((3 * MIB as u64, MIB as u32), (2 * MIB as u64, MIB as u32)),
        );
        let metadata = rebuild::metadata_region(Metadata {
            block_size: MIB as u32,
            leave_allocated: false,
            has_parent: false,
            virtual_size: 3 * MIB as u64,
            logical_sector: 512,
            physical_sector: 4096,
            page83: &[0; 16],
            locator: None,
        })
        .unwrap();
        put(&mut bytes, 2 * MIB, &metadata);
        put(&mut bytes, 3 * MIB, &((4 * MIB as u64) | 6).to_le_bytes());
        put(
            &mut bytes,
            3 * MIB + 8,
            &((64 * MIB as u64) | 6).to_le_bytes(),
        );
        put(
            &mut bytes,
            3 * MIB + 16,
            &((4 * MIB as u64) | 7).to_le_bytes(),
        );
        bytes[4 * MIB..].fill(0x58);
        bytes
    }

    #[test]
    fn vhdx_without_a_valid_header_is_read_with_a_warning() {
        let scratch = Scratch::new();
        let mut image = scratch.open("headless.vhdx", &vhdx(None)).unwrap();
        assert_eq!(image.notes, ["no header passed its CRC-32C check"]);
        // A block past the end of the file is zeros; a partly present block of a disk
        // without a parent is taken whole.
        assert_eq!(image.stored_blocks, Some(3));
        let mut expected = vec![0x58; 3 * MIB];
        expected[MIB..2 * MIB].fill(0);
        assert_eq!(guest(&mut image), expected);
    }

    #[test]
    fn vhdx_log_that_cannot_be_replayed_is_reported() {
        let scratch = Scratch::new();
        let mut header = rebuild::header(1, [1; 16], [2; 16], MIB as u64, MIB as u32);
        header[48..64].fill(7);
        header[4..8].fill(0);
        let checksum = kernels::crc32c(&header[..4096], 0);
        put(&mut header, 4, &checksum.to_le_bytes());
        let mut image = scratch
            .open("dirty.vhdx", &vhdx(Some(header.clone())))
            .unwrap();
        assert_eq!(
            image.notes,
            [
                "log is not empty (unreplayed writes may be missing)",
                "log GUID set but no complete active sequence (0 valid entries): nothing replayed"
            ]
        );
        assert_eq!(guest(&mut image)[..MIB], vec![0x58; MIB][..]);

        // A log the header places at no megabyte boundary is not looked for.
        put(&mut header, 72, &(MIB as u64 + 4096).to_le_bytes());
        header[4..8].fill(0);
        let checksum = kernels::crc32c(&header[..4096], 0);
        put(&mut header, 4, &checksum.to_le_bytes());
        let image = scratch.open("odd.vhdx", &vhdx(Some(header))).unwrap();
        assert_eq!(
            image.notes[1],
            "header names a log with an invalid offset or length"
        );

        // Without usable metadata there is no disk to read.
        let mut bytes = vhdx(None);
        bytes[2 * MIB] = b'x';
        assert!(scratch.open("meta.vhdx", &bytes).is_err());
    }

    #[test]
    fn vmdk_set_reads_what_it_can_and_names_the_rest() {
        let scratch = Scratch::new();
        scratch.file("d-s001.vmdk", &sparse([Some(1), None, Some(3), None]));
        let mut flat = vec![0x46; GRAIN];
        flat.truncate(1000);
        scratch.file("d-f002.vmdk", &flat);
        let sectors = GRAIN / 512;
        let text = format!(
            "# Disk DescriptorFile\nCID=0123abcd\nparentCID=ffffffff\ncreateType=\"custom\"\n\
             RW {} SPARSE \"d-s001.vmdk\"\nRW {sectors} VMFSSPARSE \"d-s003.vmdk\"\n\
             RW {sectors} FLAT \"d-f002.vmdk\" 0\nRW {sectors} FLAT \"gone.vmdk\" 0\n\
             RW {sectors} SPARSE \"d-f002.vmdk\"\nRW 12 junk\n",
            2 * sectors
        );
        let mut image = scratch.open("d.vmdk", text.as_bytes()).unwrap();
        assert_eq!(image.kind, "vmdk custom (as input disk)");
        assert_eq!(image.block_size, Some(GRAIN as u64));
        assert_eq!(image.stored_blocks, Some(4));
        assert_eq!(
            image.notes,
            [
                "extent 0 (d-s001.vmdk): header capacity 512 sectors, descriptor 256",
                "extent 1 (d-s003.vmdk): type VMFSSPARSE is not supported; reads as absent",
                "extent 4 (d-f002.vmdk): sparse header not located (yet); its grains read as absent",
                "extent files not found next to the descriptor: ['d-s003.vmdk', 'gone.vmdk']"
            ]
        );
        // The first extent's table lists a grain past the extent's two; it lies over the
        // unreadable extent that follows.
        let mut expected = vec![0; 6 * GRAIN];
        expected[..GRAIN].fill(1);
        expected[2 * GRAIN..3 * GRAIN].fill(3);
        expected[3 * GRAIN..3 * GRAIN + 1000].fill(0x46);
        assert_eq!(guest(&mut image), expected);
    }
}
