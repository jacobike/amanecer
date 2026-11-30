// SPDX-License-Identifier: GPL-3.0-or-later
use super::{
    failed, guest_report,
    recovery_output::{
        self, ArtifactLayout, ArtifactOptions, ArtifactSummary, Fragment, StoredBlock, Stream,
    },
    Output, VERSION,
};
use crate::scan::vmdk::{self as descriptor, Descriptor};
use crate::shadows::StoreReport;
use amanecer_fs::recovery_vdi::{
    vmdk::chain::Chain,
    vmdk::set::{self, Kind, Part, Placement, SetRecovery, SparseCandidate},
    vmdk::Links,
    HostOptions,
};
use amanecer_io::{ByteSource, Image};
use amanecer_model::Error;
use serde::Serialize;
use std::{io, path::Path};

pub(super) struct Disk {
    descriptor: Descriptor,
    pub(super) spec: set::Descriptor,
    pub(super) recovery: SetRecovery,
    placements: Vec<Placement>,
    descriptor_offset: u64,
}

pub(super) fn prepare(
    image: &mut impl ByteSource,
    offset: u64,
    candidates: &[SparseCandidate],
    host: HostOptions<'_>,
) -> io::Result<Disk> {
    let invalid = |message: String| io::Error::new(io::ErrorKind::InvalidData, message);
    let desc = descriptor::read_descriptor(image, offset, &mut vec![0; descriptor::MAX_TEXT])?
        .ok_or_else(|| invalid("invalid VMDK set descriptor".into()))?;
    let spec = specification(&desc).map_err(|error| invalid(error.message))?;
    let (recovery, placements) = set::reconstruct(image, offset, &spec, candidates, host, score)?;
    let mut disk = Disk {
        descriptor: desc,
        spec,
        recovery,
        placements,
        descriptor_offset: offset,
    };
    disk.note_origin();
    Ok(disk)
}

fn score(image: &mut impl ByteSource, recovery: &SetRecovery) -> usize {
    let mut guest = View { image, recovery };
    recovery
        .guest_volumes
        .iter()
        .filter_map(|&offset| guest_report::count_intact(offset, &mut guest).ok())
        .sum()
}

pub(super) fn specification(desc: &Descriptor) -> Result<set::Descriptor, Error> {
    let mut spec = set::Descriptor {
        parts: Vec::new(),
        capacity: 0,
        warnings: desc.warnings.clone(),
        links: Links::from_fields(
            desc.cid.clone(),
            desc.parent_cid.clone(),
            desc.parent_hint.clone(),
        ),
    };
    for extent in &desc.extents {
        let kind = match extent.kind.as_str() {
            "SPARSE" => Kind::Sparse,
            "FLAT" | "VMFS" => Kind::Flat,
            "ZERO" => Kind::Zero,
            _ => Kind::Other,
        };
        let size = bytes(extent.sectors)?;
        let offset = bytes(extent.offset)?;
        let start = spec.capacity;
        spec.capacity = start.checked_add(size).ok_or_else(geometry)?;
        spec.parts.push(Part {
            kind,
            name: extent.name.clone(),
            format: extent.kind.clone(),
            size,
            offset,
            start,
        });
    }
    Ok(spec)
}

fn bytes(sectors: u128) -> Result<u64, Error> {
    u64::try_from(sectors)
        .ok()
        .and_then(|sectors| sectors.checked_mul(512))
        .ok_or_else(geometry)
}

fn geometry() -> Error {
    Error::usage("descriptor extent geometry overflows")
}

#[derive(Serialize)]
struct Details<'a> {
    extent_set: bool,
    descriptor: &'a str,
    stride: u64,
    pending: usize,
    extent_files: Vec<ExtentFile<'a>>,
    create_type: &'a str,
    cid: Option<&'a str>,
    parent_cid: Option<&'a str>,
    parent_hint: Option<&'a str>,
    thin: bool,
    extents: Vec<ExtentDescription<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    sparse_headers: Option<Vec<SparseHeader<'a>>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    descriptor_host: Option<u64>,
}

#[derive(Serialize)]
struct ExtentFile<'a> {
    index: usize,
    file: &'a str,
    composite_base: u64,
    size: u64,
}

#[derive(Serialize)]
struct ExtentDescription<'a> {
    access: &'a str,
    sectors: u64,
    #[serde(rename = "type")]
    kind: &'a str,
    file: &'a str,
    offset: u64,
    virtual_start: u64,
}

#[derive(Serialize)]
struct SparseHeader<'a> {
    extent: usize,
    file: &'a str,
    header_host: Option<u64>,
    how: &'a str,
}

fn nonempty(value: &str) -> Option<&str> {
    (!value.is_empty()).then_some(value)
}

impl Disk {
    fn note_origin(&mut self) {
        if !self.recovery.fragments.is_empty() {
            self.recovery.notes.insert(
                0,
                format!(
                    "VMDK set ({}, {} extent(s)) from the descriptor at host {:.3} MiB",
                    self.descriptor.create_type,
                    self.descriptor.extents.len(),
                    self.descriptor_offset as f64 / super::MIB,
                ),
            );
        }
    }

    pub(super) fn retry(
        &self,
        image: &mut Image,
        chain: &Chain<'_>,
        candidates: &[SparseCandidate],
        host: HostOptions<'_>,
    ) -> Result<Option<(SetRecovery, Vec<Placement>)>, Error> {
        chain
            .rebuild_set(
                image,
                (self.descriptor_offset, &self.spec),
                candidates,
                &self.recovery,
                host,
                score,
            )
            .map_err(failed)
    }

    pub(super) fn replace(&mut self, rebuilt: (SetRecovery, Vec<Placement>)) {
        (self.recovery, self.placements) = rebuilt;
        self.note_origin();
    }

    pub(super) fn write(
        &self,
        image: &mut impl ByteSource,
        output: &Path,
        options: &Output<'_>,
        shadow_copy: Option<&StoreReport<'_>>,
    ) -> io::Result<ArtifactSummary> {
        let disk = &self.recovery;
        let blocks: Vec<_> = disk
            .layout
            .blocks
            .iter()
            .map(|(&index, &file_offset)| StoredBlock {
                index,
                file_offset,
                length: disk.layout.block_size,
            })
            .collect();
        let fragments: Vec<_> = disk
            .fragments
            .iter()
            .map(|part| Fragment {
                file_offset: part.file_offset,
                length: part.length,
                host_offset: part.host_offset,
                source: &part.source,
                anchors_match: part.anchors_match,
                anchors_mismatch: part.anchors_mismatch,
            })
            .collect();
        let descriptor = &self.descriptor;
        let descriptor_text: String = descriptor.text.chars().take(4000).collect();
        let names: Vec<_> = disk
            .layout
            .files
            .iter()
            .map(|file| {
                let orig = &descriptor.extents[file.index].name;
                let basename = orig.rsplit(['/', '\\']).next().unwrap_or_default();
                let safe: String = basename
                    .chars()
                    .map(|ch| {
                        if ch.is_ascii_alphanumeric() || matches!(ch, '.' | '-' | '_') {
                            ch
                        } else {
                            '_'
                        }
                    })
                    .collect();
                if safe.is_empty() {
                    format!("recovered-extent{}", file.index)
                } else {
                    format!("recovered-{safe}")
                }
            })
            .collect();
        let mut rewritten = descriptor_text.clone();
        for (file, name) in disk.layout.files.iter().zip(&names) {
            let orig = &descriptor.extents[file.index].name;
            if !orig.is_empty() {
                rewritten = rewritten.replace(&format!("\"{orig}\""), &format!("\"{name}\""));
            }
        }
        let files: Vec<_> = disk
            .layout
            .files
            .iter()
            .zip(&names)
            .map(|(file, name)| recovery_output::SetArtifact {
                name,
                offset: file.base,
                size: file.size,
            })
            .collect();
        let found = !disk.fragments.is_empty();
        let layout = ArtifactLayout {
            kind: "vmdk",
            header_host_offset: disk.header,
            creator: &descriptor.create_type,
            virtual_size: disk.layout.size,
            block_size: disk.layout.block_size,
            file_size: disk.layout.file_size,
            stored_blocks: &blocks,
            guest_volumes: &disk.guest_volumes,
            fragments: &fragments,
            unconfirmed: &disk.unconfirmed,
            notes: &disk.notes,
            warnings: &disk.layout.warnings,
            format_details: Details {
                extent_set: true,
                descriptor: &descriptor_text,
                stride: disk.layout.stride,
                pending: disk.layout.pending,
                extent_files: disk
                    .layout
                    .files
                    .iter()
                    .map(|file| ExtentFile {
                        index: file.index,
                        file: &descriptor.extents[file.index].name,
                        composite_base: file.base,
                        size: file.size,
                    })
                    .collect(),
                create_type: &descriptor.create_type,
                cid: nonempty(&descriptor.cid),
                parent_cid: nonempty(&descriptor.parent_cid),
                parent_hint: nonempty(&descriptor.parent_hint),
                thin: descriptor.thin,
                extents: descriptor
                    .extents
                    .iter()
                    .zip(&self.spec.parts)
                    .map(|(extent, part)| ExtentDescription {
                        access: &extent.access,
                        sectors: part.size / 512,
                        kind: &extent.kind,
                        file: &extent.name,
                        offset: part.offset / 512,
                        virtual_start: part.start,
                    })
                    .collect(),
                sparse_headers: found.then(|| {
                    self.placements
                        .iter()
                        .map(|placement| SparseHeader {
                            extent: placement.index,
                            file: &descriptor.extents[placement.index].name,
                            header_host: placement.offset,
                            how: &placement.method,
                        })
                        .collect()
                }),
                descriptor_host: found.then_some(self.descriptor_offset),
            },
        };
        recovery_output::write_set_artifacts(
            output,
            &layout,
            ArtifactOptions {
                guest_raw: options.guest_raw,
                write_container: true,
                replayed_size: None,
                source_image: Some(options.source),
                amanecer_version: Some(VERSION),
                shadow_copy,
            },
            &rewritten,
            &files,
            |stream, offset, out| match stream {
                Stream::Container => disk.read_file(image, offset, out),
                Stream::Guest => disk.read_guest(image, offset, out),
                Stream::ReplayedContainer => {
                    Err(io::Error::other("VMDK has no replayed container"))
                }
            },
        )
    }
}

struct View<'a, S> {
    image: &'a mut S,
    recovery: &'a SetRecovery,
}

impl<S: ByteSource> ByteSource for View<'_, S> {
    fn capacity_view(&self) -> Option<amanecer_io::CapacityView> {
        self.image.capacity_view()
    }

    fn len(&self) -> u64 {
        self.recovery.layout.size
    }

    fn read_at(&mut self, offset: u64, out: &mut [u8]) -> io::Result<()> {
        self.recovery.read_guest(self.image, offset, out)
    }
}

impl<S: ByteSource> guest_report::GuestView for View<'_, S> {
    fn host_ranges(&self, offset: u64, length: u64) -> io::Result<Vec<guest_report::HostRange>> {
        Ok(self
            .recovery
            .host_ranges(offset, length)?
            .into_iter()
            .map(|(length, host)| guest_report::HostRange { length, host })
            .collect())
    }

    fn unconfirmed_bytes(&self, offset: u64, length: u64) -> io::Result<u64> {
        self.recovery.unconfirmed_bytes(offset, length)
    }
}
