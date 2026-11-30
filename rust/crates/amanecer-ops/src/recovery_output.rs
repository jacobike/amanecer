// SPDX-License-Identifier: GPL-3.0-or-later
//! Sparse media and reports shared by container reconstructions.

pub use super::shadows::StoreReport;
use serde::{ser::SerializeMap, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs::{self, File},
    io::{self, Seek, SeekFrom, Write},
    path::Path,
};

const CHUNK: usize = 8 << 20;
const FREE_MARGIN: u64 = 256 << 20;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stream {
    Container,
    ReplayedContainer,
    Guest,
}

#[derive(Clone, Copy, Debug, Serialize)]
pub struct Fragment<'a> {
    pub file_offset: u64,
    pub length: u64,
    pub host_offset: u64,
    pub source: &'a str,
    pub anchors_match: usize,
    pub anchors_mismatch: usize,
}

#[derive(Clone, Copy, Debug)]
pub struct StoredBlock {
    pub index: u64,
    pub file_offset: u64,
    pub length: u64,
}

// Field order matters for report.json byte parity.
#[derive(Debug, Serialize)]
pub struct VdiDetails<'a> {
    pub image_type: u32,
    pub block_size: u64,
    pub uuid_create: &'a str,
    pub uuid_linkage: Option<&'a str>,
    pub blocks_allocated: u32,
}

pub struct ArtifactLayout<'a, D> {
    pub kind: &'a str,
    pub header_host_offset: u64,
    pub creator: &'a str,
    pub virtual_size: u64,
    pub block_size: u64,
    pub file_size: u64,
    pub stored_blocks: &'a [StoredBlock],
    pub guest_volumes: &'a [u64],
    pub fragments: &'a [Fragment<'a>],
    pub unconfirmed: &'a [(u64, u64)],
    pub notes: &'a [String],
    pub warnings: &'a [String],
    pub format_details: D,
}

pub struct ArtifactOptions<'a> {
    pub guest_raw: bool,
    pub write_container: bool,
    pub replayed_size: Option<u64>,
    pub source_image: Option<&'a Path>,
    pub amanecer_version: Option<&'a str>,
    pub shadow_copy: Option<&'a StoreReport<'a>>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct ArtifactSummary {
    pub payload_blocks_present: usize,
    pub payload_blocks_fully_mapped: usize,
    pub payload_blocks_incomplete: Vec<u64>,
    pub sha256_recovered_container: Option<String>,
    pub sha256_guest_raw: Option<String>,
    pub sha256_recovered_container_replayed: Option<String>,
}

#[derive(Serialize)]
struct FileRange {
    file_offset: u64,
    length: u64,
}

#[derive(Serialize)]
struct FragmentReport<'a> {
    file_offset: u64,
    length: u64,
    host_offset: u64,
    source: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    anchors_match: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    anchors_mismatch: Option<usize>,
}

#[derive(Serialize)]
struct Report<'a, D> {
    tool: &'static str,
    container: &'a str,
    header_host_offset: u64,
    creator: &'a str,
    virtual_size: u64,
    block_size: u64,
    file_size: u64,
    payload_blocks_present: usize,
    payload_blocks_fully_mapped: usize,
    payload_blocks_incomplete: &'a [u64],
    guest_ntfs_volumes: &'a [u64],
    fragments: Vec<FragmentReport<'a>>,
    unconfirmed_file_ranges: Vec<FileRange>,
    notes: &'a [String],
    warnings: &'a [String],
    format_details: &'a D,
    #[serde(skip_serializing_if = "Option::is_none")]
    sha256_recovered_container: Option<Option<&'a str>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    sha256_recovered_extents: Option<ExtentHashes<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    sha256_guest_raw: Option<Option<&'a str>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    source: Option<&'a Path>,
    #[serde(skip_serializing_if = "Option::is_none")]
    source_image: Option<&'a Path>,
    #[serde(skip_serializing_if = "Option::is_none")]
    amanecer_version: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    mode: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    shadow_copy: Option<&'a StoreReport<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    sha256_recovered_container_replayed: Option<&'a str>,
}

/// Write one reconstruction into an exclusively created output subdirectory.
/// The callback fills the entire requested range, using zeroes for unmapped bytes.
pub fn write_artifacts<D: Serialize>(
    output: &Path,
    layout: &ArtifactLayout<'_, D>,
    options: ArtifactOptions<'_>,
    read: impl FnMut(Stream, u64, &mut [u8]) -> io::Result<()>,
) -> io::Result<ArtifactSummary> {
    write_artifacts_inner(output, layout, options, ArtifactMode::Standard, read)
}

pub(crate) fn write_headerless_artifacts<D: Serialize>(
    output: &Path,
    layout: &ArtifactLayout<'_, D>,
    options: ArtifactOptions<'_>,
    read: impl FnMut(Stream, u64, &mut [u8]) -> io::Result<()>,
) -> io::Result<ArtifactSummary> {
    write_artifacts_inner(output, layout, options, ArtifactMode::Headerless, read)
}

pub(crate) fn write_repair_artifacts<D: Serialize>(
    output: &Path,
    layout: &ArtifactLayout<'_, D>,
    options: ArtifactOptions<'_>,
    source: &Path,
    read: impl FnMut(Stream, u64, &mut [u8]) -> io::Result<()>,
) -> io::Result<ArtifactSummary> {
    write_artifacts_inner(output, layout, options, ArtifactMode::Repair(source), read)
}

/// Write a stream reconstruction, whose fragment records carry no anchor statistics.
pub fn write_stream_artifacts<D: Serialize>(
    output: &Path,
    layout: &ArtifactLayout<'_, D>,
    options: ArtifactOptions<'_>,
    read: impl FnMut(Stream, u64, &mut [u8]) -> io::Result<()>,
) -> io::Result<ArtifactSummary> {
    write_artifacts_inner(output, layout, options, ArtifactMode::Stream, read)
}

pub(crate) struct SetArtifact<'a> {
    pub name: &'a str,
    pub offset: u64,
    pub size: u64,
}

pub(crate) fn write_set_artifacts<D: Serialize>(
    output: &Path,
    layout: &ArtifactLayout<'_, D>,
    options: ArtifactOptions<'_>,
    descriptor: &str,
    extents: &[SetArtifact<'_>],
    read: impl FnMut(Stream, u64, &mut [u8]) -> io::Result<()>,
) -> io::Result<ArtifactSummary> {
    write_artifacts_inner(
        output,
        layout,
        options,
        ArtifactMode::Set {
            descriptor,
            extents,
        },
        read,
    )
}

enum ArtifactMode<'a> {
    Standard,
    Headerless,
    Repair(&'a Path),
    Stream,
    Set {
        descriptor: &'a str,
        extents: &'a [SetArtifact<'a>],
    },
}

struct ExtentHashes<'a>(&'a [(String, String)]);

impl Serialize for ExtentHashes<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(Some(self.0.len()))?;
        for (name, hash) in self.0 {
            map.serialize_entry(name, hash)?;
        }
        map.end()
    }
}

fn write_artifacts_inner<D: Serialize>(
    output: &Path,
    layout: &ArtifactLayout<'_, D>,
    options: ArtifactOptions<'_>,
    mode: ArtifactMode<'_>,
    mut read: impl FnMut(Stream, u64, &mut [u8]) -> io::Result<()>,
) -> io::Result<ArtifactSummary> {
    if options.write_container
        && (layout.kind.is_empty()
            || (layout.kind != "?"
                && !layout
                    .kind
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')))
    {
        return Err(invalid("invalid container output extension"));
    }
    let (payload_blocks_present, payload_blocks_fully_mapped, payload_blocks_incomplete) =
        block_summary(layout.fragments, layout.stored_blocks)?;
    let unconfirmed_file_ranges = layout
        .unconfirmed
        .iter()
        .map(|&(start, end)| {
            Ok(FileRange {
                file_offset: start,
                length: end
                    .checked_sub(start)
                    .ok_or_else(|| invalid("reversed unconfirmed range"))?,
            })
        })
        .collect::<io::Result<_>>()?;
    if let ArtifactMode::Set { extents, .. } = &mode {
        let mut names = std::collections::BTreeSet::new();
        for extent in *extents {
            if extent.offset.checked_add(extent.size).is_none()
                || !extent.name.starts_with("recovered-")
                || !extent
                    .name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_'))
                || !names.insert(extent.name.to_ascii_lowercase())
            {
                return Err(invalid(
                    "invalid or duplicate recovered VMDK extent filename",
                ));
            }
        }
    }
    fs::create_dir(output)?;

    let mut buffer = Vec::new();
    let extent_hashes = if let ArtifactMode::Set {
        descriptor,
        extents,
    } = mode
    {
        let mut hashes = Vec::with_capacity(extents.len());
        for extent in extents {
            let hash = write_sparse(
                output,
                extent.name,
                extent.size,
                &mut buffer,
                |offset, bytes| read(Stream::Container, extent.offset + offset, bytes),
            )?;
            hashes.push((extent.name.to_string(), hash));
        }
        let mut file = File::create_new(output.join("recovered.vmdk"))?;
        if cfg!(windows) {
            file.write_all(descriptor.replace('\n', "\r\n").as_bytes())?;
        } else {
            file.write_all(descriptor.as_bytes())?;
        }
        Some(hashes)
    } else {
        None
    };
    let mut write = |stream, filename: String, size| {
        write_sparse(output, &filename, size, &mut buffer, |offset, bytes| {
            read(stream, offset, bytes)
        })
    };
    let sha256_recovered_container = (options.write_container && extent_hashes.is_none())
        .then(|| {
            write(
                Stream::Container,
                format!("recovered.{}", layout.kind),
                layout.file_size,
            )
        })
        .transpose()?;
    let sha256_recovered_container_replayed = options
        .replayed_size
        .filter(|_| options.write_container)
        .map(|size| {
            write(
                Stream::ReplayedContainer,
                format!("recovered-replayed.{}", layout.kind),
                size.max(layout.file_size),
            )
        })
        .transpose()?;
    let sha256_guest_raw = options
        .guest_raw
        .then(|| write(Stream::Guest, "guest.raw".into(), layout.virtual_size))
        .transpose()?;
    let summary = ArtifactSummary {
        payload_blocks_present,
        payload_blocks_fully_mapped,
        payload_blocks_incomplete,
        sha256_recovered_container,
        sha256_guest_raw,
        sha256_recovered_container_replayed,
    };
    let anchor_statistics = !matches!(mode, ArtifactMode::Stream);
    let repair = match mode {
        ArtifactMode::Repair(source) => Some(source),
        _ => None,
    };
    let report = Report {
        tool: "amanecer",
        container: layout.kind,
        header_host_offset: layout.header_host_offset,
        creator: layout.creator,
        virtual_size: layout.virtual_size,
        block_size: layout.block_size,
        file_size: layout.file_size,
        payload_blocks_present: summary.payload_blocks_present,
        payload_blocks_fully_mapped: summary.payload_blocks_fully_mapped,
        payload_blocks_incomplete: &summary.payload_blocks_incomplete,
        guest_ntfs_volumes: layout.guest_volumes,
        fragments: layout
            .fragments
            .iter()
            .map(|fragment| FragmentReport {
                file_offset: fragment.file_offset,
                length: fragment.length,
                host_offset: fragment.host_offset,
                source: fragment.source,
                anchors_match: anchor_statistics.then_some(fragment.anchors_match),
                anchors_mismatch: anchor_statistics.then_some(fragment.anchors_mismatch),
            })
            .collect(),
        unconfirmed_file_ranges,
        notes: layout.notes,
        warnings: layout.warnings,
        format_details: &layout.format_details,
        sha256_recovered_container: (extent_hashes.is_none() && repair.is_none())
            .then_some(summary.sha256_recovered_container.as_deref()),
        sha256_recovered_extents: extent_hashes.as_deref().map(ExtentHashes),
        sha256_guest_raw: repair
            .is_none()
            .then_some(summary.sha256_guest_raw.as_deref()),
        source: repair,
        source_image: options.source_image,
        amanecer_version: options.amanecer_version,
        mode: matches!(mode, ArtifactMode::Headerless).then_some("headerless"),
        sha256_recovered_container_replayed: summary.sha256_recovered_container_replayed.as_deref(),
        shadow_copy: options.shadow_copy,
    };
    let mut text =
        super::case::ascii_json(&serde_json::to_string_pretty(&report).map_err(io::Error::other)?);
    if cfg!(windows) {
        text = text.replace('\n', "\r\n");
    }
    File::create_new(output.join("report.json"))?.write_all(text.as_bytes())?;
    Ok(summary)
}

/// The report for a candidate whose header or block table cannot be interpreted. Nothing was
/// assembled, so no container or guest file is written.
pub(super) fn write_unreadable(
    output: &Path,
    header_host_offset: u64,
    reason: &str,
    notes: &[String],
    source_image: &Path,
    shadow_copy: Option<&StoreReport<'_>>,
) -> io::Result<()> {
    fs::create_dir(output)?;
    let details = BTreeMap::<String, u64>::new();
    let report = Report {
        tool: "amanecer",
        container: "?",
        header_host_offset,
        creator: "",
        virtual_size: 0,
        block_size: 0,
        file_size: 0,
        payload_blocks_present: 0,
        payload_blocks_fully_mapped: 0,
        payload_blocks_incomplete: &[],
        guest_ntfs_volumes: &[],
        fragments: Vec::new(),
        unconfirmed_file_ranges: Default::default(),
        notes,
        warnings: &[reason.to_owned()],
        format_details: &details,
        sha256_recovered_container: Some(None),
        sha256_recovered_extents: None,
        sha256_guest_raw: Some(None),
        source: None,
        source_image: Some(source_image),
        amanecer_version: Some(super::VERSION),
        mode: None,
        sha256_recovered_container_replayed: None,
        shadow_copy,
    };
    let mut text =
        super::case::ascii_json(&serde_json::to_string_pretty(&report).map_err(io::Error::other)?);
    if cfg!(windows) {
        text = text.replace('\n', "\r\n");
    }
    File::create_new(output.join("report.json"))?.write_all(text.as_bytes())
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

pub(super) fn block_summary(
    fragments: &[Fragment<'_>],
    blocks: &[StoredBlock],
) -> io::Result<(usize, usize, Vec<u64>)> {
    let mut mapped = Vec::with_capacity(fragments.len());
    for fragment in fragments {
        let end = fragment
            .file_offset
            .checked_add(fragment.length)
            .ok_or_else(|| invalid("fragment file range overflows"))?;
        if let Some(&(_, previous_end)) = mapped.last() {
            if previous_end > fragment.file_offset {
                return Err(invalid("unordered or overlapping file fragments"));
            }
        }
        mapped.push((fragment.file_offset, end));
    }
    let mut status = BTreeMap::new();
    for block in blocks {
        if block.length == 0 {
            return Err(invalid("empty stored payload block"));
        }
        let end = block
            .file_offset
            .checked_add(block.length)
            .ok_or_else(|| invalid("stored block range overflows"))?;
        let first = mapped.partition_point(|&(_, stop)| stop <= block.file_offset);
        let mut next = block.file_offset;
        for &(start, stop) in &mapped[first..] {
            if next >= end || start > next {
                break;
            }
            next = stop;
        }
        status.insert(block.index, next >= end);
    }
    let present = status.len();
    let fully_mapped = status.values().filter(|&&full| full).count();
    let incomplete = status
        .into_iter()
        .filter(|(_, full)| !full)
        .map(|(index, _)| index)
        .take(10_000)
        .collect();
    Ok((present, fully_mapped, incomplete))
}

pub(crate) fn write_sparse(
    directory: &Path,
    filename: &str,
    size: u64,
    buffer: &mut Vec<u8>,
    mut read: impl FnMut(u64, &mut [u8]) -> io::Result<()>,
) -> io::Result<String> {
    let mut file = File::create_new(directory.join(filename))?;
    let mut hash = Sha256::new();
    let mut written = 0u64;
    let mut offset = 0u64;
    buffer.resize(size.min(CHUNK as u64) as usize, 0);
    while offset < size {
        let length = (size - offset).min(CHUNK as u64) as usize;
        let bytes = &mut buffer[..length];
        read(offset, bytes)?;
        hash.update(&*bytes);
        if bytes.iter().any(|&b| b != 0) {
            if written.is_multiple_of(64 * CHUNK as u64) {
                let free = fs4::available_space(directory)?;
                if free < FREE_MARGIN + length as u64 {
                    return Err(io::Error::other(format!(
                        "output volume nearly full ({} MiB free) after writing {} MiB of {} MiB; free space or choose another output",
                        free >> 20, offset >> 20, size >> 20
                    )));
                }
            }
            file.seek(SeekFrom::Start(offset))?;
            file.write_all(bytes)?;
            written += length as u64;
        }
        offset += length as u64;
    }
    file.set_len(size)?;
    Ok(amanecer_manifest::hex(&hash.finalize()))
}
