// SPDX-License-Identifier: GPL-3.0-or-later
use super::{file_mapped, overflow, Extent, ParentGuest, PlainLayout};
use crate::{
    ext, fat, guest_content,
    ntfs::{anchors, volume},
    placement::{self, Offset},
    recovered::GuestFile,
    xfs,
};
use amanecer_io::{
    compression, qcow2_l2_check, qcow2_snapshot_l1_check, ByteSource, Qcow2RecoveryCipher,
    Qcow2SnapshotDirectory,
};
use std::{
    cell::RefCell,
    collections::{HashMap, HashSet},
    io,
    ops::Range,
};

#[derive(Clone, Copy, Eq, Hash, PartialEq)]
struct CompressedCluster {
    codec: &'static str,
    cluster: usize,
    required: usize,
}

enum Predicate {
    Boot(Box<[u8; 80]>),
    Mft {
        number: u64,
        mirror: bool,
    },
    Index(u64),
    Content(guest_content::Anchor),
    Fat(fat::evidence::Anchor),
    Ext(ext::evidence::Anchor),
    Xfs(xfs::evidence::Anchor),
    SectorBitmap,
    Qcow2Compressed(CompressedCluster),
    Qcow2Snapshots(Qcow2SnapshotDirectory),
    Qcow2SnapshotL1(u64),
    Qcow2L2 {
        extended: bool,
    },
    VhdxBitmap {
        bytes_per_block: usize,
        partial: Vec<usize>,
        absent: Vec<usize>,
    },
}

enum GuestEvent {
    Metadata(u64, usize, f64, Predicate),
    File(GuestFile),
}

fn guest_events(
    kind: &str,
    base: u64,
    read: &mut crate::recovered::Reader<'_>,
    mapped: &mut dyn FnMut(u64, usize) -> bool,
) -> io::Result<(u64, Vec<GuestEvent>)> {
    match kind {
        "ext4" => {
            let volume = ext::Volume::open(read, base)?;
            let (anchors, files) = volume.guest_evidence(read, mapped)?;
            let events = anchors
                .into_iter()
                .map(|anchor| {
                    GuestEvent::Metadata(
                        anchor.offset,
                        anchor.length,
                        anchor.weight,
                        Predicate::Ext(anchor),
                    )
                })
                .chain(files.into_iter().map(GuestEvent::File))
                .collect();
            Ok((volume.block_size, events))
        }
        "xfs" => {
            let volume = xfs::Volume::open(read, base)?;
            let events = volume
                .guest_evidence(read, 400_000)?
                .into_iter()
                .map(|event| match event {
                    xfs::evidence::Evidence::Metadata(anchor) => GuestEvent::Metadata(
                        anchor.offset,
                        anchor.length,
                        anchor.weight,
                        Predicate::Xfs(anchor),
                    ),
                    xfs::evidence::Evidence::File(file) => GuestEvent::File(file),
                })
                .collect();
            Ok((volume.unit, events))
        }
        _ => {
            let volume = fat::Volume::open(read, base)?;
            let (anchors, files) = volume.guest_evidence(read, mapped)?;
            let events = anchors
                .into_iter()
                .map(|anchor| {
                    GuestEvent::Metadata(
                        anchor.offset,
                        anchor.length,
                        anchor.weight,
                        Predicate::Fat(anchor),
                    )
                })
                .chain(files.into_iter().map(GuestEvent::File))
                .collect();
            Ok((volume.unit, events))
        }
    }
}

pub(super) struct Anchor {
    pub file: u64,
    pub(super) length: usize,
    pub weight: f64,
    ambiguous: bool,
    encryption: Option<(Qcow2RecoveryCipher, u64)>,
    predicate: Predicate,
}

pub(super) struct AnchorSet {
    pub volumes: Vec<u64>,
    pub anchors: Vec<Anchor>,
    pub model: placement::Evidence,
}

struct Guest<'a, 'b, T: ByteSource, L: PlainLayout> {
    source: &'a mut T,
    layout: &'a L,
    map: &'a [Extent],
    parent: Option<&'a (dyn ParentGuest + 'b)>,
}

impl<T: ByteSource, L: PlainLayout> ByteSource for Guest<'_, '_, T, L> {
    fn len(&self) -> u64 {
        self.layout.virtual_size()
    }

    fn read_at(&mut self, offset: u64, bytes: &mut [u8]) -> io::Result<()> {
        self.layout
            .read_guest(self.source, self.map, self.parent, offset, bytes)
    }
}

pub(super) fn data_volume_missing<L: PlainLayout>(
    source: &mut impl ByteSource,
    layout: &L,
    map: &[Extent],
    parent: Option<&dyn ParentGuest>,
    volumes: &[u64],
) -> io::Result<bool> {
    if volumes.is_empty() || volumes.contains(&0) {
        return Ok(false);
    }
    let mut guest = Guest {
        source,
        layout,
        map,
        parent,
    };
    let data = partition_starts(&mut guest, layout.virtual_size(), true)?;
    Ok(!data.is_empty() && !data.iter().any(|start| volumes.contains(start)))
}

/// Where the partition table says volumes start. Only an entry's type and first sector count: a
/// damaged length does not hide the volume. With `data_only`, the partitions whose type says
/// they hold a guest's files.
fn partition_starts(
    guest: &mut impl ByteSource,
    virtual_size: u64,
    data_only: bool,
) -> io::Result<Vec<u64>> {
    const BASIC_DATA: [u8; 16] = [
        0xa2, 0xa0, 0xd0, 0xeb, 0xe5, 0xb9, 0x33, 0x44, 0x87, 0xc0, 0x68, 0xb6, 0xb7, 0x26, 0x99,
        0xc7,
    ];
    const LINUX: [[u8; 16]; 3] = [
        [
            0xaf, 0x3d, 0xc6, 0x0f, 0x83, 0x84, 0x72, 0x47, 0x8e, 0x79, 0x3d, 0x69, 0xd8, 0x47,
            0x7d, 0xe4,
        ],
        [
            0xe3, 0xbc, 0x68, 0x4f, 0xcd, 0xe8, 0xb1, 0x4d, 0x96, 0xe7, 0xfb, 0xca, 0xf9, 0x84,
            0xb7, 0x09,
        ],
        [
            0xe1, 0xc7, 0x3a, 0x93, 0xb4, 0x2e, 0x13, 0x4f, 0xb8, 0x44, 0x0e, 0x14, 0xe2, 0xae,
            0xf9, 0x15,
        ],
    ];
    let mut sectors = [0; 1024];
    guest.read_at(0, &mut sectors)?;
    let (first, header) = sectors.split_at(512);
    let mut starts = Vec::new();
    if first[510..] != *b"\x55\xaa" {
        return Ok(starts);
    }
    if header.starts_with(b"EFI PART") {
        let word = |at: usize| u32::from_le_bytes(header[at..at + 4].try_into().expect("word"));
        let (count, width) = (u64::from(word(80)), u64::from(word(84)));
        let table = u64::from_le_bytes(header[72..80].try_into().expect("table sector"));
        let length = (count * width).min(128 * 1024);
        if width < 40 {
            return Ok(starts);
        }
        let mut entries = vec![0; length as usize];
        if let Some(offset) = table
            .checked_mul(512)
            .filter(|offset| offset.checked_add(length).is_some())
        {
            guest.read_at(offset, &mut entries)?;
        }
        for entry in entries.chunks_exact(width as usize).take(count as usize) {
            let kind: [u8; 16] = entry[..16].try_into().expect("type identifier");
            let wanted = kind == BASIC_DATA
                || if data_only {
                    LINUX.contains(&kind)
                } else {
                    kind != [0; 16]
                };
            if wanted {
                let lba = u64::from_le_bytes(entry[32..40].try_into().expect("first sector"));
                starts.extend(lba.checked_mul(512));
            }
        }
    } else {
        for entry in first[446..510].as_chunks::<16>().0 {
            let kind = entry[4];
            let wanted = matches!(kind, 0x07 | 0x27)
                || if data_only {
                    matches!(kind, 0x83 | 0x0b | 0x0c | 0x01 | 0x04 | 0x06 | 0x0e)
                } else {
                    !matches!(kind, 0 | 0x05 | 0x0f | 0x85 | 0xee)
                };
            if wanted {
                let lba = u32::from_le_bytes(entry[8..12].try_into().expect("first sector"));
                starts.push(u64::from(lba) * 512);
            }
        }
    }
    starts.retain(|&start| start < virtual_size);
    Ok(starts)
}

/// A file or volume whose damaged metadata is outside what can be read supplies no evidence.
/// The rest of the recovery goes on.
fn beyond_bounds<T: Default>(result: io::Result<T>) -> io::Result<T> {
    match result {
        Err(error) if super::uninterpretable(&error) => Ok(T::default()),
        other => other,
    }
}

impl AnchorSet {
    pub fn gather<L: PlainLayout>(
        source: &mut impl ByteSource,
        layout: &L,
        map: &[Extent],
        parent: Option<&dyn ParentGuest>,
    ) -> io::Result<Self> {
        layout.begin_guest_evidence();
        let mut guest = Guest {
            source,
            layout,
            map,
            parent,
        };
        let mut boot = [0; 4096];
        guest.read_at(0, &mut boot)?;
        let mut starts = if crate::probe(&boot).is_some() {
            vec![0]
        } else {
            partition_starts(&mut guest, layout.virtual_size(), false)?
        };
        if let Some(extra) = layout
            .extra_volume()
            .filter(|offset| !starts.contains(offset))
        {
            starts.push(extra);
        }
        let guest = RefCell::new(guest);
        let mut out = layout.structural_anchors();
        let cipher = layout.guest_anchor_cipher();
        let mut volumes = Vec::new();
        for base in starts {
            guest.borrow_mut().read_at(base, &mut boot)?;
            let mut read = |offset, data: &mut [u8]| guest.borrow_mut().read_at(offset, data);
            let mut is_mapped = |offset, length: usize| {
                layout.file_offset(offset).is_some_and(|file| {
                    file_mapped(map, file)
                        && file
                            .checked_add(length.saturating_sub(1) as u64)
                            .is_some_and(|end| file_mapped(map, end))
                })
            };
            match crate::probe(&boot) {
                Some("ntfs") => {}
                Some(kind @ ("fat12" | "fat16" | "fat32" | "exfat" | "ext4" | "xfs")) => {
                    let (unit, events) = match guest_events(kind, base, &mut read, &mut is_mapped) {
                        Ok(visit) => visit,
                        Err(error) if super::uninterpretable(&error) => continue,
                        Err(error) => return Err(error),
                    };
                    volumes.push(base);
                    let mut emit = |offset, length: usize, weight, predicate| {
                        if let Some(file) = layout.file_offset(offset).filter(|&file| {
                            !layout.patch_intersects(&(file..file.saturating_add(length as u64)))
                        }) {
                            out.push(Anchor {
                                file,
                                length,
                                weight,
                                ambiguous: layout.ambiguous_anchor(offset),
                                encryption: cipher.as_ref().map(|key| (key.clone(), offset)),
                                predicate,
                            });
                        }
                    };
                    for event in events {
                        let file = match event {
                            GuestEvent::Metadata(offset, length, weight, predicate) => {
                                emit(offset, length, weight, predicate);
                                continue;
                            }
                            GuestEvent::File(file) => file,
                        };
                        let mut mapped = |offset, length| {
                            Ok(usize::try_from(length)
                                .is_ok_and(|length| is_mapped(offset, length)))
                        };
                        for anchor in beyond_bounds(guest_content::plan(
                            &file.path,
                            file.size,
                            &file.extents,
                            unit,
                            &mut read,
                            Some(&mut mapped),
                        ))? {
                            emit(
                                anchor.offset,
                                usize::try_from(anchor.length).map_err(|_| overflow())?,
                                anchor.weight,
                                Predicate::Content(anchor),
                            );
                        }
                    }
                    continue;
                }
                Some(_) if layout.extra_volume().is_some() => continue,
                Some(_) => {
                    return Err(io::Error::new(
                        io::ErrorKind::Unsupported,
                        format!(
                            "{} assembly does not support this guest filesystem",
                            L::FORMAT
                        ),
                    ));
                }
                None => continue,
            }
            // A volume that cannot be opened supplies no evidence; the others still do.
            let volume = match volume::Volume::open(&mut read, base) {
                Ok(volume) => volume,
                Err(error) if super::uninterpretable(&error) => continue,
                Err(error) => return Err(error),
            };
            volumes.push(base);
            let mapped = &mut |offset, length: usize| Ok(is_mapped(offset, length));
            let prefix: [u8; 80] = boot[..80].try_into().expect("boot anchor prefix");
            for anchor in beyond_bounds(volume.guest_anchors(
                &mut read,
                &mut |offset, data| guest.borrow_mut().read_at(offset, data),
                400_000,
                mapped,
            ))? {
                match anchor {
                    anchors::Evidence::Metadata(offset, kind) => {
                        let Some(file) = layout.file_offset(offset) else {
                            continue;
                        };
                        let (length, weight, predicate) = match kind {
                            anchors::Metadata::Boot | anchors::Metadata::BackupBoot => {
                                (512, 5., Predicate::Boot(Box::new(prefix)))
                            }
                            anchors::Metadata::Mft(number) => (
                                48,
                                1.,
                                Predicate::Mft {
                                    number,
                                    mirror: false,
                                },
                            ),
                            anchors::Metadata::MftMirror(number) => (
                                48,
                                2.,
                                Predicate::Mft {
                                    number,
                                    mirror: true,
                                },
                            ),
                            anchors::Metadata::Index(number) => (32, 2., Predicate::Index(number)),
                        };
                        if layout.patch_intersects(&(file..file.saturating_add(length as u64))) {
                            continue;
                        }
                        out.push(Anchor {
                            file,
                            length,
                            weight,
                            ambiguous: layout.ambiguous_anchor(offset),
                            encryption: cipher.as_ref().map(|key| (key.clone(), offset)),
                            predicate,
                        });
                    }
                    anchors::Evidence::File {
                        name,
                        size,
                        extents,
                    } => {
                        let mut content_mapped = |offset, length: u64| {
                            let length = usize::try_from(length).map_err(|_| overflow())?;
                            mapped(offset, length)
                        };
                        for content in beyond_bounds(guest_content::plan(
                            &name,
                            size,
                            &extents,
                            volume.layout.cluster,
                            &mut read,
                            Some(&mut content_mapped),
                        ))? {
                            if let Some(file) = layout.file_offset(content.offset).filter(|&file| {
                                !layout
                                    .patch_intersects(&(file..file.saturating_add(content.length)))
                            }) {
                                out.push(Anchor {
                                    file,
                                    length: usize::try_from(content.length)
                                        .map_err(|_| overflow())?,
                                    weight: content.weight,
                                    ambiguous: layout.ambiguous_anchor(content.offset),
                                    encryption: cipher
                                        .as_ref()
                                        .map(|key| (key.clone(), content.offset)),
                                    predicate: Predicate::Content(content),
                                });
                            }
                        }
                    }
                }
            }
        }
        out.sort_by_key(|anchor| anchor.file);
        Ok(Self::of(volumes, out))
    }

    fn of(volumes: Vec<u64>, anchors: Vec<Anchor>) -> Self {
        let model = placement::Evidence::new(
            anchors
                .iter()
                .map(|anchor| placement::Anchor {
                    offset: anchor.file.into(),
                    length: anchor.length as Offset,
                    weight: anchor.weight,
                    specific: anchor.is_specific(),
                    weak: anchor.weak(),
                })
                .collect(),
        )
        .expect("file offsets are sorted");
        Self {
            volumes,
            anchors,
            model,
        }
    }

    /// Whether any anchor lies in a block whose sector bitmap is not read yet.
    pub(super) fn has_ambiguous(&self) -> bool {
        self.anchors.iter().any(|anchor| anchor.ambiguous)
    }

    /// The evidence without the anchors of blocks whose sector bitmap is not read yet.
    pub(super) fn settled(self) -> Self {
        let mut anchors = self.anchors;
        anchors.retain(|anchor| !anchor.ambiguous);
        Self::of(self.volumes, anchors)
    }

    pub(super) fn specific<'a>(
        &'a self,
        range: &'a Range<u64>,
    ) -> impl Iterator<Item = &'a Anchor> {
        self.anchors
            .iter()
            .filter(move |anchor| range.contains(&anchor.file) && anchor.is_specific())
    }

    pub fn has_support(
        &self,
        source: &mut impl ByteSource,
        range: &Range<u64>,
        base: Offset,
    ) -> io::Result<bool> {
        for anchor in self.specific(range).filter(|anchor| !anchor.weak()) {
            if anchor.check(source, Offset::from(anchor.file) + base)? == Some(true) {
                return Ok(true);
            }
        }
        Ok(false)
    }

    pub fn net_support(
        &self,
        source: &mut impl ByteSource,
        range: &Range<u64>,
        base: Offset,
    ) -> io::Result<f64> {
        let mut weight = 0.;
        for anchor in self.specific(range) {
            weight += match anchor.check(source, Offset::from(anchor.file) + base)? {
                Some(true) => anchor.weight,
                Some(false) => -anchor.weight,
                None => 0.,
            };
        }
        Ok(weight)
    }

    pub fn confirmed_tail(
        &self,
        source: &mut impl ByteSource,
        range: &Range<u64>,
        base: Offset,
        cluster: u64,
    ) -> io::Result<Option<u64>> {
        let mut last_bad = None;
        let mut first_good = 0;
        let mut good = 0;
        for anchor in self.specific(range).filter(|anchor| !anchor.weak()) {
            match anchor.check(source, Offset::from(anchor.file) + base)? {
                Some(false) => {
                    last_bad = Some(anchor.file);
                    good = 0;
                }
                Some(true) if last_bad.is_some_and(|last| last < anchor.file) => {
                    if good == 0 {
                        first_good = anchor.file;
                    }
                    good += 1;
                }
                _ => {}
            }
        }
        let Some(last) = last_bad.filter(|_| good >= 3) else {
            return Ok(None);
        };
        let start =
            (first_good / cluster * cluster).max((last / cluster + 1).saturating_mul(cluster));
        Ok((start < range.end).then_some(start))
    }
}

impl Anchor {
    pub(super) fn sector_bitmap(file: u64) -> Self {
        Self {
            file,
            length: 512,
            weight: 0.5,
            ambiguous: false,
            encryption: None,
            predicate: Predicate::SectorBitmap,
        }
    }

    pub(super) fn vhdx_bitmap(
        file: u64,
        bytes_per_block: usize,
        partial: Vec<usize>,
        absent: Vec<usize>,
    ) -> Self {
        Self {
            file,
            length: 1 << 20,
            weight: 3.,
            ambiguous: false,
            encryption: None,
            predicate: Predicate::VhdxBitmap {
                bytes_per_block,
                partial,
                absent,
            },
        }
    }

    pub(super) fn qcow2_l2(file: u64, length: u64, extended: bool) -> Self {
        Self {
            file,
            length: length as usize,
            weight: 2.,
            ambiguous: false,
            encryption: None,
            predicate: Predicate::Qcow2L2 { extended },
        }
    }

    pub(super) fn qcow2_snapshots(directory: Qcow2SnapshotDirectory) -> Self {
        Self {
            file: directory.offset,
            length: Qcow2SnapshotDirectory::ANCHOR_LENGTH as usize,
            weight: 2.,
            ambiguous: false,
            encryption: None,
            predicate: Predicate::Qcow2Snapshots(directory),
        }
    }

    pub(super) fn qcow2_snapshot_l1(file: u64, count: u64, cluster: u64) -> Self {
        Self {
            file,
            length: (count * 8) as usize,
            weight: 2.,
            ambiguous: false,
            encryption: None,
            predicate: Predicate::Qcow2SnapshotL1(cluster),
        }
    }

    pub(super) fn qcow2_compressed(
        file: u64,
        length: u64,
        codec: &'static str,
        cluster: u64,
        required: u64,
    ) -> Self {
        Self {
            file,
            length: length as usize,
            weight: 2.,
            ambiguous: false,
            encryption: None,
            predicate: Predicate::Qcow2Compressed(CompressedCluster {
                codec,
                cluster: cluster as usize,
                required: required as usize,
            }),
        }
    }

    pub(super) fn is_compressed(&self) -> bool {
        matches!(self.predicate, Predicate::Qcow2Compressed(_))
    }

    pub(super) fn is_encrypted(&self) -> bool {
        self.encryption.is_some()
    }

    pub(super) fn search_encrypted(&self) -> bool {
        self.is_specific()
            && !self.weak()
            && match &self.predicate {
                Predicate::Boot(_) => false,
                Predicate::Fat(anchor) => anchor.prefix().is_none(),
                Predicate::Ext(anchor) => anchor.prefix().is_none() && anchor.index().is_none(),
                Predicate::Xfs(anchor) => anchor.index().is_none(),
                Predicate::Content(anchor) => anchor.search_prefix.is_none(),
                _ => true,
            }
    }

    fn is_specific(&self) -> bool {
        !matches!(&self.predicate, Predicate::Content(content) if content.kind == "text")
    }

    pub(super) fn weak(&self) -> bool {
        match &self.predicate {
            Predicate::Fat(anchor) => anchor.weak,
            Predicate::Ext(anchor) => anchor.weak,
            Predicate::Xfs(anchor) => anchor.weak,
            _ => false,
        }
    }

    pub fn check(&self, source: &mut impl ByteSource, offset: Offset) -> io::Result<Option<bool>> {
        let Ok(offset) = u64::try_from(offset) else {
            return Ok(None);
        };
        if self.length as u64 > source.evidence_end().saturating_sub(offset) {
            return Ok(None);
        }
        let mut data = [0; 512];
        let mut large;
        let bytes = if self.length <= data.len() {
            &mut data[..self.length]
        } else {
            large = vec![0; self.length];
            large.as_mut_slice()
        };
        if let Some((cipher, guest)) = &self.encryption {
            if !cipher.read_anchor(source, offset, self.file, *guest, bytes)? {
                return Ok(None);
            }
        } else {
            source.read_at(offset, bytes)?;
        }
        if self.ambiguous && bytes.iter().all(|&byte| byte == 0) {
            return Ok(None);
        }
        use Predicate::*;
        Ok(Some(match &self.predicate {
            Boot(prefix) => bytes[..80] == **prefix,
            Mft { number, mirror } => {
                let value = u64::from(u32::from_le_bytes(
                    bytes[44..48].try_into().expect("MFT anchor number"),
                ));
                bytes[..4] == *b"FILE"
                    && (value == *number || (!mirror && *number >= 16 && value == 0))
            }
            Index(number) => {
                bytes[..4] == *b"INDX"
                    && *number
                        == u64::from_le_bytes(bytes[16..24].try_into().expect("INDX anchor number"))
            }
            Qcow2Compressed(cluster) => {
                compression::inflate(bytes, cluster.codec, cluster.cluster, false)
                    .is_some_and(|data| data.len() >= cluster.required)
            }
            Content(anchor) => return Ok(anchor.check.matches(bytes)),
            Fat(anchor) => return Ok(anchor.matches(bytes)),
            Ext(anchor) => return Ok(anchor.matches(bytes)),
            Xfs(anchor) => return Ok(Some(anchor.matches(bytes))),
            Qcow2Snapshots(directory) => return Ok(directory.check(bytes)),
            Qcow2SnapshotL1(cluster) => return Ok(qcow2_snapshot_l1_check(bytes, *cluster)),
            Qcow2L2 { extended } => {
                return Ok(qcow2_l2_check(bytes, self.length as u64, *extended))
            }
            SectorBitmap => return Ok(super::headerless::is_sector_bitmap(bytes).then_some(true)),
            VhdxBitmap {
                bytes_per_block,
                partial,
                absent,
            } => {
                let has_data = |index: &usize| {
                    let start = index * bytes_per_block;
                    bytes[start..start + bytes_per_block]
                        .iter()
                        .any(|&byte| byte != 0)
                };
                partial.iter().all(has_data) && !absent.iter().any(has_data)
            }
        }))
    }
}

#[derive(Clone, Copy, Eq, Hash, PartialEq)]
struct StructureIndex {
    magic: &'static [u8],
    offset: usize,
    align: u64,
    key: Option<(usize, usize, bool)>,
}

impl Anchor {
    fn structure_index(&self) -> Option<(StructureIndex, Option<u64>)> {
        match &self.predicate {
            Predicate::Ext(anchor) => {
                let ext::evidence::Index {
                    magic,
                    offset,
                    align,
                } = anchor.index()?;
                let key = anchor.index_key();
                Some((
                    StructureIndex {
                        magic,
                        offset,
                        align,
                        key: key.map(|_| (90, 2, false)),
                    },
                    key,
                ))
            }
            Predicate::Xfs(anchor) => {
                let xfs::evidence::Index {
                    magic,
                    offset,
                    align,
                    key_offset,
                    key_width,
                    key,
                } = anchor.index()?;
                Some((
                    StructureIndex {
                        magic,
                        offset,
                        align,
                        key: Some((key_offset, key_width, true)),
                    },
                    Some(key),
                ))
            }
            _ => None,
        }
    }
}

#[derive(Default)]
pub(super) struct HostIndex {
    mft: Option<HashMap<u64, Vec<u64>>>,
    sig: HashMap<Vec<u8>, Vec<u64>>,
    qcow2_l2: HashMap<(usize, bool), Vec<u64>>,
    structures: HashMap<StructureIndex, HashMap<u64, Vec<u64>>>,
    qcow2_streams: HashMap<(u64, usize, CompressedCluster), Vec<u64>>,
    cluster: u64,
}

impl HostIndex {
    pub fn new(cluster: u64) -> Self {
        Self {
            cluster,
            ..Self::default()
        }
    }

    pub fn positions(
        &mut self,
        anchor: &Anchor,
        source: &mut impl ByteSource,
        free: &[(u64, u64)],
    ) -> io::Result<Vec<u64>> {
        if anchor.is_encrypted() {
            return search_qcow2_stream(source, free, self.cluster, anchor);
        }
        if let Some((index, key)) = anchor.structure_index() {
            return self.indexed_hits(anchor, source, index, key.unwrap_or(0), 50);
        }
        match &anchor.predicate {
            Predicate::Mft { number, .. } => {
                let records = self
                    .mft(source)?
                    .get(number)
                    .map(Vec::as_slice)
                    .unwrap_or_default();
                let mut out = Vec::new();
                for &offset in records {
                    if anchor.check(source, offset.into())? == Some(true) {
                        out.push(offset);
                        if out.len() == 50 {
                            break;
                        }
                    }
                }
                Ok(out)
            }
            Predicate::Boot(prefix) => Ok(self
                .signature(source, prefix.as_slice(), &[], 0)?
                .iter()
                .copied()
                .take(50)
                .collect()),
            Predicate::Ext(anchor) => match anchor.prefix() {
                Some(prefix) => Ok(self
                    .signature(source, prefix, &[], 0)?
                    .iter()
                    .copied()
                    .take(50)
                    .collect()),
                None => Ok(Vec::new()),
            },
            Predicate::Fat(anchor) => match anchor.prefix() {
                Some(prefix) => Ok(self
                    .signature(source, prefix, &[], 0)?
                    .iter()
                    .copied()
                    .take(50)
                    .collect()),
                None => Ok(Vec::new()),
            },
            Predicate::Content(anchor) if anchor.search_prefix.is_some() => Ok(self
                .signature(
                    source,
                    anchor.search_prefix.expect("selected signature"),
                    free,
                    200001,
                )?
                .to_vec()),
            Predicate::Qcow2Compressed(cluster) => {
                let key = (anchor.file, anchor.length, *cluster);
                if let Some(hits) = self.qcow2_streams.get(&key) {
                    return Ok(hits.clone());
                }
                let hits = search_qcow2_stream(source, free, self.cluster, anchor)?;
                self.qcow2_streams.insert(key, hits.clone());
                Ok(hits)
            }
            Predicate::Qcow2L2 { extended } => {
                let key = (anchor.length, *extended);
                if let Some(hits) = self.qcow2_l2.get(&key) {
                    return Ok(hits.clone());
                }
                let hits = search_qcow2_l2(source, free, self.cluster, anchor.length, *extended)?;
                self.qcow2_l2.insert(key, hits.clone());
                Ok(hits)
            }
            _ => Ok(Vec::new()),
        }
    }

    fn indexed_hits(
        &mut self,
        anchor: &Anchor,
        source: &mut impl ByteSource,
        index: StructureIndex,
        key: u64,
        limit: usize,
    ) -> io::Result<Vec<u64>> {
        if let std::collections::hash_map::Entry::Vacant(slot) = self.structures.entry(index) {
            slot.insert(scan_structures(source, index)?);
        }
        let mut hits = Vec::new();
        if let Some(positions) = self.structures[&index].get(&key) {
            for &offset in positions {
                if anchor.check(source, offset.into())? == Some(true) {
                    hits.push(offset);
                    if hits.len() == limit {
                        break;
                    }
                }
            }
        }
        Ok(hits)
    }

    pub fn multiplicity(
        &mut self,
        anchor: &Anchor,
        source: &mut impl ByteSource,
    ) -> io::Result<f64> {
        if anchor.is_encrypted() {
            return Ok(1.);
        }
        if let Some((index, Some(key))) = anchor.structure_index() {
            return Ok(self
                .indexed_hits(anchor, source, index, key, usize::MAX)?
                .len()
                .max(1) as f64);
        }
        let count = match &anchor.predicate {
            Predicate::Mft { number, .. } => self.mft(source)?.get(number).map_or(0, Vec::len),
            Predicate::Boot(prefix) => self.signature(source, prefix.as_slice(), &[], 0)?.len(),
            Predicate::Fat(anchor) => match anchor.prefix() {
                Some(prefix) => self.signature(source, prefix, &[], 0)?.len(),
                None => 1,
            },
            _ => 1,
        };
        Ok(count.max(1) as f64)
    }

    fn mft(&mut self, source: &mut impl ByteSource) -> io::Result<&HashMap<u64, Vec<u64>>> {
        if self.mft.is_none() {
            let mut map: HashMap<u64, Vec<u64>> = HashMap::new();
            let mut field = [0; 4];
            for offset in scan(source, b"FILE", &[], 0)? {
                source.read_at(offset + 44, &mut field)?;
                map.entry(u64::from(u32::from_le_bytes(field)))
                    .or_default()
                    .push(offset);
            }
            self.mft = Some(map);
        }
        Ok(self.mft.as_ref().expect("host file index initialized"))
    }

    fn signature(
        &mut self,
        source: &mut impl ByteSource,
        prefix: &[u8],
        free: &[(u64, u64)],
        limit: usize,
    ) -> io::Result<&[u64]> {
        if !self.sig.contains_key(prefix) {
            let positions = scan(source, prefix, free, limit)?;
            self.sig.insert(prefix.to_vec(), positions);
        }
        Ok(&self.sig[prefix])
    }
}

fn search_qcow2_stream(
    source: &mut impl ByteSource,
    free: &[(u64, u64)],
    alignment: u64,
    anchor: &Anchor,
) -> io::Result<Vec<u64>> {
    let size = source.evidence_end();
    let ranges = if free.is_empty() {
        &[(0, size)][..]
    } else {
        free
    };
    let phase = anchor.file % alignment;
    let mut hits = Vec::new();
    for &(start, room) in ranges {
        let end = start.saturating_add(room).min(size);
        let shift = (u128::from(phase) + u128::from(alignment) - u128::from(start % alignment))
            % u128::from(alignment);
        let Some(mut offset) = start.checked_add(shift as u64) else {
            continue;
        };
        while end.saturating_sub(offset) >= anchor.length as u64 {
            if anchor.check(source, offset.into())? == Some(true) {
                hits.push(offset);
                if hits.len() == 50 {
                    return Ok(hits);
                }
            }
            offset = offset.saturating_add(alignment);
        }
    }
    Ok(hits)
}

fn search_qcow2_l2(
    source: &mut impl ByteSource,
    free: &[(u64, u64)],
    alignment: u64,
    length: usize,
    extended: bool,
) -> io::Result<Vec<u64>> {
    const SCAN_LIMIT: u64 = 1 << 31;
    let size = source.evidence_end();
    let ranges = if free.is_empty() {
        &[(0, size)][..]
    } else {
        free
    };
    let mut prefix = [0; 64];
    let mut table = vec![0; length];
    let mut hits = Vec::new();
    let mut scanned = 0u64;
    for &(start, room) in ranges {
        let end = start.saturating_add(room).min(size);
        let Some(mut offset) = start.checked_next_multiple_of(alignment) else {
            continue;
        };
        while end.saturating_sub(offset) >= length as u64 && scanned < SCAN_LIMIT {
            source.read_at(offset, &mut prefix)?;
            if prefix.iter().any(|&byte| byte != 0)
                && qcow2_l2_check(&prefix, length as u64, extended) != Some(false)
            {
                source.read_at(offset, &mut table)?;
                if qcow2_l2_check(&table, length as u64, extended) == Some(true) {
                    hits.push(offset);
                    if hits.len() == 50 {
                        return Ok(hits);
                    }
                }
            }
            offset = offset.saturating_add(alignment);
            scanned = scanned.saturating_add(alignment);
        }
    }
    Ok(hits)
}

fn scan(
    source: &mut impl ByteSource,
    signature: &[u8],
    ranges: &[(u64, u64)],
    limit: usize,
) -> io::Result<Vec<u64>> {
    let size = source.len();
    let ranges = if ranges.is_empty() {
        &[(0, size)][..]
    } else {
        ranges
    };
    let mut buffer = vec![0; 1 << 20];
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for &(start, length) in ranges {
        let end = start.saturating_add(length).min(size);
        let mut offset = start.saturating_add(511) / 512 * 512;
        while offset < end {
            let n = (end - offset).min(buffer.len() as u64) as usize;
            source.read_at(offset, &mut buffer[..n])?;
            for rel in (0..=n.saturating_sub(signature.len())).step_by(512) {
                if buffer[..n]
                    .get(rel..)
                    .is_some_and(|rest| rest.starts_with(signature))
                    && seen.insert(offset + rel as u64)
                {
                    out.push(offset + rel as u64);
                    if limit > 0 && out.len() >= limit {
                        return Ok(out);
                    }
                }
            }
            offset += n as u64;
        }
    }
    Ok(out)
}

fn scan_structures(
    source: &mut impl ByteSource,
    index: StructureIndex,
) -> io::Result<HashMap<u64, Vec<u64>>> {
    const WINDOW: usize = 1 << 20;
    let end = source.evidence_end();
    let mut bytes = vec![0; WINDOW];
    let mut result = HashMap::<u64, Vec<u64>>::new();
    let signature_end = index.offset + index.magic.len();
    let length = index.key.map_or(signature_end, |(offset, width, _)| {
        signature_end.max(offset + width)
    });
    let mut start = 0;
    while start < end {
        let count = (end - start).min(WINDOW as u64) as usize;
        source.read_at(start, &mut bytes[..count])?;
        if count >= length {
            for at in (0..=count - length).step_by(index.align as usize) {
                if bytes[at + index.offset..at + signature_end] == *index.magic {
                    let key = index.key.map_or(0, |(offset, width, big_endian)| {
                        let raw = &bytes[at + offset..at + offset + width];
                        let mut key = [0; 8];
                        if big_endian {
                            key[8 - width..].copy_from_slice(raw);
                            u64::from_be_bytes(key)
                        } else {
                            key[..width].copy_from_slice(raw);
                            u64::from_le_bytes(key)
                        }
                    });
                    let positions = result.entry(key).or_default();
                    positions.push(start + at as u64);
                    if index.key.is_none() && positions.len() == 20_000 {
                        return Ok(result);
                    }
                }
            }
        }
        start += count as u64;
    }
    Ok(result)
}
