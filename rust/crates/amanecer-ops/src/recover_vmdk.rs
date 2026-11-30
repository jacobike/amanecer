// SPDX-License-Identifier: GPL-3.0-or-later
//! Standalone recovery for hosted sparse and stream-optimized VMDK extents.

mod chain;
mod set;

pub(crate) use chain::open_parent as open_backing_parent;

use super::{
    guest_report,
    recover::{RecoverOptions, SummaryEntry},
    recovery_output::{
        self, ArtifactLayout, ArtifactOptions, ArtifactSummary, Fragment, StoredBlock, Stream,
    },
    scan,
    shadow_recovery::{self, ShadowCandidate, ShadowViews},
    shadows::StoreReport,
    VERSION,
};
use amanecer_fs::{
    ntfs::host::Candidates,
    placement::HostHint,
    recovery_host::RecoveryHost,
    recovery_vdi::{
        vmdk::{self, set::SparseCandidate, Header, SparseRecovery, StreamRecovery},
        HostOptions,
    },
};
use amanecer_io::{ByteSource, Image};
use amanecer_model::Error;
use serde::Serialize;
use std::{
    collections::BTreeMap,
    fmt::Write,
    io,
    path::{Path, PathBuf},
};

const MIB: f64 = (1 << 20) as f64;

pub(crate) struct Options<'a> {
    pub recover: &'a RecoverOptions,
    pub only: Option<u64>,
    pub host: Option<&'a RecoveryHost>,
    pub cluster: u64,
    pub include_live: bool,
    pub no_mft_hint: bool,
}

pub(crate) struct Output<'a> {
    pub root: &'a Path,
    pub argument_dir: &'a Path,
    pub source: &'a Path,
    pub guest_raw: bool,
    pub extract: bool,
    pub deleted: bool,
    pub carve: bool,
}

pub(crate) struct Plan {
    recovered: Vec<Disk>,
    parents: Vec<chain::Parent>,
    no_chain: bool,
    pub(super) stdout: String,
    pub(super) chain_messages: String,
}

struct Disk {
    label: String,
    offset: u64,
    hints: Vec<HostHint>,
    recovery: Recovery,
}

enum Recovery {
    Sparse(SparseRecovery),
    Stream(StreamRecovery),
    Set(Box<set::Disk>),
}

fn sparse_headers(
    image: &mut impl ByteSource,
    anchors: &[scan::ScanHit],
) -> Result<Vec<SparseCandidate>, Error> {
    anchors
        .iter()
        .filter(|hit| hit.summary.starts_with("sparse "))
        .map(|hit| {
            let header = Header::read(image, hit.offset).map_err(failed)?;
            Ok(SparseCandidate {
                offset: hit.offset,
                capacity: header.virtual_size(),
                names: Vec::new(),
            })
        })
        .collect()
}

fn name_sparse_headers(headers: &mut [SparseCandidate], records: &BTreeMap<u64, Candidates>) {
    for header in headers {
        if let Some(record) = records.get(&header.offset) {
            header
                .names
                .extend(record.hints.iter().map(|hint| hint.name.clone()));
        }
    }
}

fn reconstruct(
    image: &mut impl ByteSource,
    offset: u64,
    descriptor: bool,
    sparse: &[SparseCandidate],
    host: HostOptions<'_>,
) -> io::Result<Recovery> {
    if descriptor {
        set::prepare(image, offset, sparse, host).map(|disk| Recovery::Set(Box::new(disk)))
    } else if Header::read(image, offset)?.stream() {
        vmdk::reconstruct_stream(image, offset, host).map(Recovery::Stream)
    } else {
        vmdk::reconstruct_sparse(image, offset, host).map(Recovery::Sparse)
    }
}

pub(super) fn write_shadow(
    options: &RecoverOptions,
    image: &mut impl ByteSource,
    item: ShadowCandidate<'_>,
    root: &Path,
    source: &Path,
    stdout: &mut String,
) -> Result<SummaryEntry, Error> {
    writeln!(stdout, "{}", item.heading()).unwrap();
    let mut sparse = Vec::new();
    if item.descriptor {
        let anchors = scan::scan_hits(image, Some("vmdk")).map_err(failed)?;
        sparse = sparse_headers(image, &anchors)?;
        let records = item
            .historical_host
            .candidates(image, sparse.iter().map(|row| row.offset), true)
            .map_err(failed)?;
        name_sparse_headers(&mut sparse, &records);
    }
    let recovery = reconstruct(
        image,
        item.offset,
        item.descriptor,
        &sparse,
        item.host_options(),
    );
    let mut recovery = options.require_readable(recovery, &item.label(), item.offset)?;
    for message in recovery.messages() {
        writeln!(stdout, "{message}").unwrap();
    }
    recovery.notes_mut().push(item.note());
    let label = item.label();
    let dir = options.output.join(&label);
    let mut disk = Disk {
        label,
        offset: item.offset,
        hints: Vec::new(),
        recovery,
    };
    let output = Output {
        root,
        argument_dir: &options.output,
        source,
        guest_raw: !options.no_guest,
        extract: options.extract,
        deleted: options.deleted,
        carve: options.carve,
    };
    let summary = disk
        .write(image, &root.join(&disk.label), &output, Some(&item.store))
        .map_err(failed)?;
    writeln!(
        stdout,
        "   guest volumes at {:?}; output {}",
        disk.recovery.volumes(),
        dir.display()
    )
    .unwrap();
    for note in disk.recovery.notes() {
        writeln!(stdout, "   note: {note}").unwrap();
    }
    let volumes = disk.recovery.volumes().to_vec();
    let mut guest = View {
        image,
        recovery: &mut disk.recovery,
    };
    options.guest_outputs(&dir, &volumes, &mut guest, stdout)?;
    Ok(SummaryEntry {
        format: "vmdk",
        header: item.offset,
        report: dir.join("report.json"),
        dir,
        log_replay: None,
        chain: None,
        shadow_copy: Some(item.shadow_index),
        shadow_created: Some(item.store.creation),
        payload_blocks_present: summary.payload_blocks_present,
        payload_blocks_fully_mapped: summary.payload_blocks_fully_mapped,
    })
}

pub(crate) fn prepare_with_parents(
    image: &mut Image,
    options: Options<'_>,
    paths: &[PathBuf],
    no_chain: bool,
    shadows: &ShadowViews,
) -> Result<Plan, Error> {
    let anchors = scan::scan_hits(image, Some("vmdk")).map_err(failed)?;
    let selected = |offset| options.only.is_none_or(|wanted| wanted == offset);
    let descriptors = anchors
        .iter()
        .any(|hit| selected(hit.offset) && hit.summary.starts_with("descriptor "));
    let sparse = if descriptors {
        let mut sparse = sparse_headers(image, &anchors)?;
        if let Some(host) = options.host {
            let records = host
                .candidates(image, sparse.iter().map(|row| row.offset), true)
                .map_err(failed)?;
            name_sparse_headers(&mut sparse, &records);
        }
        sparse
    } else {
        Vec::new()
    };
    let mut candidates = options
        .host
        .map(|host| {
            host.candidates(
                image,
                anchors
                    .iter()
                    .map(|hit| hit.offset)
                    .filter(|&offset| selected(offset)),
                !options.no_mft_hint,
            )
        })
        .transpose()
        .map_err(failed)?
        .unwrap_or_default();
    let mut stdout = String::new();
    let parents = chain::open_parents(paths, &mut stdout)?;
    if !paths.is_empty() {
        shadow_recovery::write_count(shadows, &mut stdout);
    }
    let mut older = if options.no_mft_hint || shadows.is_empty() {
        Vec::new()
    } else {
        let offsets: Vec<_> = anchors
            .iter()
            .map(|hit| hit.offset)
            .filter(|&offset| selected(offset))
            .collect();
        shadows.older_hints(image, &offsets)?
    };
    let cluster = options.host.map_or(options.cluster, RecoveryHost::cluster);
    let mut recovered = Vec::new();
    let mut footer_headers = std::collections::BTreeSet::new();
    for (index, hit) in anchors.into_iter().enumerate() {
        let offset = hit.offset;
        if !selected(offset) || footer_headers.contains(&offset) {
            continue;
        }
        let mut candidate = candidates.remove(&offset).unwrap_or_default();
        write!(
            stdout,
            "\n== vmdk #{index} at host {:.3} MiB",
            offset as f64 / MIB
        )
        .unwrap();
        if candidate.live && !options.include_live {
            stdout.push_str(": a live (allocated) file; skipped (--include-live to process it)\n");
            continue;
        }
        stdout.push('\n');
        shadow_recovery::append_hints(&mut older, offset, &mut candidate.hints, &mut stdout);
        let host = HostOptions {
            free: options.host.map_or(&[], RecoveryHost::free),
            limit: options.host.and_then(RecoveryHost::limit),
            hints: &candidate.hints,
            cluster,
        };
        let recovery = reconstruct(
            image,
            offset,
            hit.summary.starts_with("descriptor "),
            &sparse,
            host,
        );
        let label = format!("vmdk{index:02}_{offset:x}");
        let Some(recovery) = options.recover.readable(recovery, &label, offset)? else {
            continue;
        };
        if let Recovery::Stream(disk) = &recovery {
            footer_headers.extend(disk.footer_headers.iter().copied());
        }
        for message in recovery.messages() {
            writeln!(stdout, "{message}").unwrap();
        }
        recovered.push(Disk {
            label: format!("vmdk{index:02}_{offset:x}"),
            offset,
            recovery,
            hints: candidate.hints,
        });
    }
    let mut chain_messages = String::new();
    if !no_chain {
        for i in 0..recovered.len() {
            let old = &recovered[i];
            let Some(chain) =
                chain::build(old, &recovered, &parents).filter(|chain| chain.layers.len() > 1)
            else {
                continue;
            };
            writeln!(chain_messages, "\n== {}: differencing disk; parent {} (matched by vmdk_cid); reassembling again with the guest read through the parent, excluding the host ranges the parent occupies", old.label, chain.layers[1].label).unwrap();
            let host = HostOptions {
                free: options.host.map_or(&[], RecoveryHost::free),
                limit: options.host.and_then(RecoveryHost::limit),
                hints: &old.hints,
                cluster,
            };
            match &old.recovery {
                Recovery::Sparse(disk) => {
                    if let Some(rebuilt) =
                        chain.rebuild_sparse(image, disk, host).map_err(failed)?
                    {
                        recovered[i].recovery = Recovery::Sparse(rebuilt);
                    }
                }
                Recovery::Set(disk) => {
                    if let Some(rebuilt) = disk.retry(image, &chain, &sparse, host)? {
                        if let Recovery::Set(disk) = &mut recovered[i].recovery {
                            disk.replace(rebuilt);
                        }
                    }
                }
                Recovery::Stream(disk) => {
                    if let Some(rebuilt) =
                        chain.rebuild_stream(image, disk, host).map_err(failed)?
                    {
                        recovered[i].recovery = Recovery::Stream(rebuilt);
                    }
                }
            }
        }
    }
    Ok(Plan {
        recovered,
        stdout,
        chain_messages,
        parents,
        no_chain,
    })
}

impl Plan {
    pub(super) fn append_acquired<'a>(
        &'a self,
        entries: &mut Vec<super::recover_qcow2::Acquired<'a>>,
    ) {
        entries.extend(
            self.recovered
                .iter()
                .map(|entry| super::recover_qcow2::Acquired {
                    label: &entry.label,
                    offset: entry.offset,
                    hints: &entry.hints,
                    layer: amanecer_fs::recovery_vdi::backing::Layer::Vmdk(chain::layer(entry)),
                }),
        );
    }

    pub(crate) fn write(
        &mut self,
        image: &mut Image,
        options: Output<'_>,
    ) -> Result<(Vec<SummaryEntry>, String), Error> {
        let mut stdout = std::mem::take(&mut self.stdout);
        let recovered = &mut self.recovered;
        let mut entries = Vec::new();
        for index in 0..recovered.len() {
            let disk = &mut recovered[index];
            let dst = options.root.join(&disk.label);
            let dir = options.argument_dir.join(&disk.label);
            let summary = disk.write(image, &dst, &options, None).map_err(failed)?;
            writeln!(
                stdout,
                "\n== {}: guest volumes at {:?}; output {}",
                disk.label,
                disk.recovery.volumes(),
                dir.display()
            )
            .unwrap();
            for note in disk.recovery.notes() {
                writeln!(stdout, "   note: {note}").unwrap();
            }
            let detached = self.no_chain
                || chain::build(&recovered[index], recovered, &self.parents)
                    .is_none_or(|chain| chain.layers.len() == 1);
            if !detached {
                stdout.push_str(
                    "   (a differencing disk: guest files are listed for the merged chain below)\n",
                );
            }
            if detached {
                let disk = &mut recovered[index];
                let volumes = disk.recovery.volumes().to_vec();
                let mut guest = View {
                    recovery: &mut disk.recovery,
                    image,
                };
                for offset in volumes {
                    let policy = guest_report::Policy {
                        extract: options.extract,
                        ..Default::default()
                    };
                    for line in
                        guest_report::write(&dir, offset, &mut guest, policy).map_err(failed)?
                    {
                        writeln!(stdout, "{line}").unwrap();
                    }
                    if options.deleted {
                        for line in
                            guest_report::write_deleted(&dir, offset, &mut guest, options.extract)
                                .map_err(failed)?
                        {
                            writeln!(stdout, "{line}").unwrap();
                        }
                    }
                    if options.carve {
                        for line in
                            guest_report::write_carved(&dir, offset, &mut guest).map_err(failed)?
                        {
                            writeln!(stdout, "{line}").unwrap();
                        }
                    }
                }
            }
            let chain_summary = (!self.no_chain)
                .then(|| chain::build(&recovered[index], recovered, &self.parents))
                .flatten()
                .map(|chain| {
                    chain::write(
                        &chain,
                        image,
                        &recovered[index].label,
                        &options,
                        &mut stdout,
                    )
                })
                .transpose()?;
            let disk = &recovered[index];
            entries.push(SummaryEntry {
                format: "vmdk",
                header: disk.offset,
                report: dir.join("report.json"),
                dir,
                shadow_copy: None,
                shadow_created: None,
                log_replay: None,
                chain: chain_summary,
                payload_blocks_present: summary.payload_blocks_present,
                payload_blocks_fully_mapped: summary.payload_blocks_fully_mapped,
            });
        }
        Ok((entries, stdout))
    }
}

#[derive(Serialize)]
struct Details {
    version: u32,
    flags: u32,
    grain_size: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    stream_optimized: Option<bool>,
    descriptor: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    tables: Option<&'static str>,
}

impl Details {
    fn new(header: &Header, descriptor: &str, tables: Option<&'static str>) -> Self {
        Self {
            version: header.version,
            flags: header.flags,
            grain_size: header.block_size(),
            stream_optimized: tables.map(|_| true),
            descriptor: descriptor.chars().take(2000).collect(),
            tables,
        }
    }
}

impl Disk {
    fn write(
        &mut self,
        image: &mut impl ByteSource,
        dst: &Path,
        options: &Output<'_>,
        shadow_copy: Option<&StoreReport<'_>>,
    ) -> io::Result<ArtifactSummary> {
        let artifact_options = ArtifactOptions {
            guest_raw: options.guest_raw,
            write_container: true,
            replayed_size: None,
            source_image: Some(options.source),
            amanecer_version: Some(VERSION),
            shadow_copy,
        };
        match &mut self.recovery {
            Recovery::Set(set) => set.write(image, dst, options, shadow_copy),
            Recovery::Sparse(sparse) => {
                let header = &sparse.layout.header;
                let blocks = sparse
                    .layout
                    .blocks
                    .iter()
                    .map(|(&index, &file_offset)| StoredBlock {
                        index,
                        file_offset,
                        length: header.block_size(),
                    })
                    .collect::<Vec<_>>();
                let fragments = sparse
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
                    .collect::<Vec<_>>();
                let layout = ArtifactLayout {
                    kind: "vmdk",
                    // On a wrapping medium, the alias the header was placed at.
                    header_host_offset: sparse.header,
                    creator: "",
                    virtual_size: header.virtual_size(),
                    block_size: header.block_size(),
                    file_size: sparse.layout.file_size,
                    stored_blocks: &blocks,
                    guest_volumes: &sparse.guest_volumes,
                    fragments: &fragments,
                    unconfirmed: &sparse.unconfirmed,
                    notes: &sparse.notes,
                    warnings: &sparse.layout.warnings,
                    format_details: Details::new(header, &sparse.layout.descriptor, None),
                };
                recovery_output::write_artifacts(
                    dst,
                    &layout,
                    artifact_options,
                    |stream, offset, out| match stream {
                        Stream::Container => sparse.read_file(image, offset, out),
                        Stream::Guest => sparse.read_guest(image, offset, out),
                        Stream::ReplayedContainer => {
                            Err(io::Error::other("VMDK has no replayed container"))
                        }
                    },
                )
            }
            Recovery::Stream(stream) => {
                let header = &stream.header;
                let blocks = stream
                    .blocks()
                    .map(|(index, file_offset, length)| StoredBlock {
                        index,
                        file_offset,
                        length,
                    })
                    .collect::<Vec<_>>();
                let fragments = stream
                    .fragments()
                    .map(|(file_offset, length, host_offset, source)| Fragment {
                        file_offset,
                        length,
                        host_offset,
                        source,
                        anchors_match: 0,
                        anchors_mismatch: 0,
                    })
                    .collect::<Vec<_>>();
                let volumes = stream.guest_volumes.clone();
                let notes = stream.notes.clone();
                let warnings = stream.warnings.clone();
                let layout = ArtifactLayout {
                    kind: "vmdk",
                    header_host_offset: self.offset,
                    creator: "",
                    virtual_size: header.virtual_size(),
                    block_size: header.block_size(),
                    file_size: stream.file_size,
                    stored_blocks: &blocks,
                    guest_volumes: &volumes,
                    fragments: &fragments,
                    unconfirmed: &stream.unconfirmed,
                    notes: &notes,
                    warnings: &warnings,
                    format_details: Details::new(header, "", Some(stream.table_source)),
                };
                recovery_output::write_stream_artifacts(
                    dst,
                    &layout,
                    artifact_options,
                    |kind, offset, out| match kind {
                        Stream::Container => stream.read_file(image, offset, out),
                        Stream::Guest => stream.read_guest(image, offset, out),
                        Stream::ReplayedContainer => {
                            Err(io::Error::other("VMDK has no replayed container"))
                        }
                    },
                )
            }
        }
    }
}

impl Recovery {
    fn messages(&self) -> &[String] {
        match self {
            Self::Sparse(disk) => &disk.messages,
            Self::Stream(disk) => &disk.messages,
            Self::Set(disk) => &disk.recovery.messages,
        }
    }

    fn notes_mut(&mut self) -> &mut Vec<String> {
        match self {
            Self::Sparse(disk) => &mut disk.notes,
            Self::Stream(disk) => &mut disk.notes,
            Self::Set(disk) => &mut disk.recovery.notes,
        }
    }
    fn volumes(&self) -> &[u64] {
        match self {
            Self::Sparse(disk) => &disk.guest_volumes,
            Self::Stream(disk) => &disk.guest_volumes,
            Self::Set(disk) => &disk.recovery.guest_volumes,
        }
    }
    fn notes(&self) -> &[String] {
        match self {
            Self::Sparse(disk) => &disk.notes,
            Self::Stream(disk) => &disk.notes,
            Self::Set(disk) => &disk.recovery.notes,
        }
    }
}

struct View<'a, S> {
    recovery: &'a mut Recovery,
    image: &'a mut S,
}

impl<S: ByteSource> ByteSource for View<'_, S> {
    fn capacity_view(&self) -> Option<amanecer_io::CapacityView> {
        self.image.capacity_view()
    }

    fn len(&self) -> u64 {
        match &*self.recovery {
            Recovery::Sparse(disk) => disk.layout.header.virtual_size(),
            Recovery::Stream(disk) => disk.header.virtual_size(),
            Recovery::Set(disk) => disk.recovery.layout.size,
        }
    }

    fn read_at(&mut self, offset: u64, out: &mut [u8]) -> io::Result<()> {
        match &mut *self.recovery {
            Recovery::Sparse(disk) => disk.read_guest(self.image, offset, out),
            Recovery::Stream(disk) => disk.read_guest(self.image, offset, out),
            Recovery::Set(disk) => disk.recovery.read_guest(self.image, offset, out),
        }
    }
}

impl<S: ByteSource> guest_report::GuestView for View<'_, S> {
    fn host_ranges(&self, offset: u64, length: u64) -> io::Result<Vec<guest_report::HostRange>> {
        let ranges = match &*self.recovery {
            Recovery::Sparse(disk) => disk.host_ranges(offset, length)?,
            Recovery::Stream(disk) => disk.host_ranges(offset, length)?,
            Recovery::Set(disk) => disk.recovery.host_ranges(offset, length)?,
        };
        Ok(ranges
            .into_iter()
            .map(|(length, host)| guest_report::HostRange { length, host })
            .collect())
    }

    fn unconfirmed_bytes(&self, offset: u64, length: u64) -> io::Result<u64> {
        match &*self.recovery {
            Recovery::Sparse(disk) => disk.unconfirmed_bytes(offset, length),
            Recovery::Stream(_) => Ok(0),
            Recovery::Set(disk) => disk.recovery.unconfirmed_bytes(offset, length),
        }
    }
}

fn failed(error: io::Error) -> Error {
    if error.kind() == io::ErrorKind::Unsupported {
        Error::usage(error.to_string())
    } else {
        Error::failed(error.to_string())
    }
}
