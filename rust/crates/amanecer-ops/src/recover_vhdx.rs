// SPDX-License-Identifier: GPL-3.0-or-later
//! Standalone VHDX recovery and format-specific reports.

use super::{
    guest_report,
    recover::{RecoverOptions, SummaryChain, SummaryEntry},
    recover_chain,
    recovery_output::{
        self, ArtifactLayout, ArtifactOptions, ArtifactSummary, Fragment, StoreReport, StoredBlock,
        Stream,
    },
    scan,
    shadow_recovery::{self, ShadowCandidate, ShadowViews},
    VERSION,
};
use amanecer_fs::{
    placement::HostHint,
    recovery_host::RecoveryHost,
    recovery_vdi::{
        vhdx::{
            self,
            chain::{Chain, Given, Layer},
            Locator,
        },
        HostOptions,
    },
};
use amanecer_io::{vhdx_layout, ByteSource, Image, VhdxReplayDetails};
use amanecer_model::Error;
use serde::Serialize;
use std::{collections::BTreeSet, fmt::Write as _, io, path};

pub(super) struct Assembly {
    recovered: Vec<Recovered>,
    parents: Vec<(String, Given)>,
    pub(super) stdout: String,
    pub(super) chain_messages: String,
}

struct Recovered {
    label: String,
    anchor: u64,
    recovery: vhdx::VhdxRecovery,
    hints: Vec<HostHint>,
}

impl Assembly {
    pub(super) fn append_acquired<'a>(
        &'a self,
        entries: &mut Vec<super::recover_qcow2::Acquired<'a>>,
    ) {
        entries.extend(
            self.recovered
                .iter()
                .map(|entry| super::recover_qcow2::Acquired {
                    label: &entry.label,
                    offset: entry.recovery.header,
                    hints: &entry.hints,
                    layer: amanecer_fs::recovery_vdi::backing::Layer::Vhdx(&entry.recovery),
                }),
        );
    }
}

pub(super) fn reassemble_with_shadows(
    options: &RecoverOptions,
    image: &mut Image,
    host: Option<&RecoveryHost>,
    shadows: &ShadowViews,
) -> Result<Assembly, Error> {
    let anchors = scan::vhdx_anchors(image).map_err(failed)?;
    let selected: Vec<_> = anchors
        .iter()
        .copied()
        .filter(|&offset| options.only.is_none_or(|n| n == offset))
        .collect();
    let mut candidates = host
        .map(|host| host.candidates(image, selected.iter().copied(), !options.no_mft_hint))
        .transpose()
        .map_err(failed)?
        .unwrap_or_default();
    let cluster = host.map_or(options.cluster, RecoveryHost::cluster);
    let mut stdout = String::new();
    let mut parents = Vec::new();
    for path in options.parent.iter().flatten() {
        if let Some(given) = Given::open(path).map_err(failed)? {
            let id = given.identifier().map_or_else(
                || "{}".into(),
                |id| format!("{{'vhdx_data_write_guid': '{id}'}}"),
            );
            writeln!(
                &mut stdout,
                "parent file {}: vhdx, ids {id}",
                path.display()
            )
            .expect("writing to a string");
            parents.push((format!("given:{}", path.display()), given));
        } else {
            writeln!(
                &mut stdout,
                "--parent {}: not a container file amanecer can read; ignored",
                path.display()
            )
            .expect("writing to a string");
        }
    }
    if options.parent.is_some() {
        shadow_recovery::write_count(shadows, &mut stdout);
    }
    let mut older = if options.no_mft_hint {
        Vec::new()
    } else {
        shadows.older_hints(image, &selected)?
    };
    let mut recovered = Vec::new();
    for (index, offset) in anchors.into_iter().enumerate() {
        if options.only.is_some_and(|selected| selected != offset) {
            continue;
        }
        let mut candidate = candidates.remove(&offset).unwrap_or_default();
        write!(
            &mut stdout,
            "\n== vhdx #{index} at host {:.3} MiB",
            offset as f64 / (1 << 20) as f64
        )
        .expect("writing to a string");
        if candidate.live && !options.include_live {
            stdout.push_str(": a live (allocated) file; skipped (--include-live to process it)\n");
            continue;
        }
        stdout.push('\n');
        shadow_recovery::append_hints(&mut older, offset, &mut candidate.hints, &mut stdout);
        let result = vhdx::reconstruct(
            image,
            offset,
            HostOptions {
                free: host.map_or(&[], RecoveryHost::free),
                limit: host.and_then(RecoveryHost::limit),
                hints: &candidate.hints,
                cluster,
            },
            !options.no_log_replay,
        );
        let label = format!("vhdx{index:02}_{offset:x}");
        let Some(result) = options.readable(result, &label, offset)? else {
            continue;
        };
        for message in &result.messages {
            writeln!(&mut stdout, "{message}").expect("writing to a string");
        }
        recovered.push(Recovered {
            anchor: offset,
            label: format!("vhdx{index:02}_{offset:x}"),
            recovery: result,
            hints: candidate.hints,
        });
    }
    let mut chain_messages = String::new();
    if !options.no_chain {
        for index in 0..recovered.len() {
            let item = &recovered[index];
            if !item.recovery.layout.info.has_parent {
                continue;
            }
            let chain = Chain::build(
                Layer::recovered(&item.recovery, &item.label, &item.hints),
                &chain_pool(&recovered, &parents),
            );
            if let Some(parent) = chain.layers.get(1) {
                writeln!(&mut chain_messages,
                    "\n== {}: differencing disk; parent {} (matched by {}); reassembling again with the guest read through the parent, excluding the host ranges the parent occupies",
                    item.label, parent.label, parent.matched_by).expect("writing to a string");
                let rebuilt = chain
                    .reassemble_child(
                        image,
                        HostOptions {
                            free: host.map_or(&[], RecoveryHost::free),
                            limit: host.and_then(RecoveryHost::limit),
                            hints: &item.hints,
                            cluster,
                        },
                        !options.no_log_replay,
                    )
                    .map_err(failed)?;
                if let Some(rebuilt) = rebuilt {
                    recovered[index].recovery = rebuilt;
                }
            }
        }
    }
    Ok(Assembly {
        recovered,
        parents,
        stdout,
        chain_messages,
    })
}

fn chain_pool<'a>(recovered: &'a [Recovered], parents: &'a [(String, Given)]) -> Vec<Layer<'a>> {
    recovered
        .iter()
        .map(|item| Layer::recovered(&item.recovery, &item.label, &item.hints))
        .chain(
            parents
                .iter()
                .map(|(label, given)| Layer::given(given, label)),
        )
        .collect()
}

#[derive(Serialize)]
struct FormatDetails<'a> {
    logical_sector: u64,
    physical_sector: u64,
    has_parent: bool,
    log_dirty: bool,
    parent_locator: Option<Locator<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    log_replay: Option<LogDetails>,
    #[serde(skip_serializing_if = "Option::is_none")]
    newer_version_may_exist: Option<&'a str>,
    #[serde(skip_serializing_if = "BTreeSet::is_empty")]
    bitmap_unknown: &'a BTreeSet<u64>,
}

#[derive(Clone, Serialize)]
pub(super) struct LogDetails {
    log_guid: String,
    entries_replayed: usize,
    sequence: Vec<u64>,
    sectors_written: usize,
    bytes_zeroed: u128,
    file_offsets: Vec<u64>,
    last_file_offset: u64,
    log_offset: u64,
    notes: Vec<String>,
}

impl From<&VhdxReplayDetails> for LogDetails {
    fn from(log: &VhdxReplayDetails) -> Self {
        Self {
            log_guid: vhdx_layout::guid_text(log.log_guid),
            entries_replayed: log.entries_replayed,
            sequence: log.sequence.clone(),
            sectors_written: log.sectors_written,
            bytes_zeroed: log.bytes_zeroed,
            file_offsets: log.file_offsets.clone(),
            last_file_offset: log.last_file_offset,
            log_offset: log.log_offset,
            notes: log.notes.clone(),
        }
    }
}

pub(super) fn write_results(
    options: &RecoverOptions,
    image: &mut Image,
    root: &path::Path,
    assembly: &mut Assembly,
) -> Result<(Vec<SummaryEntry>, String), Error> {
    let source = path::absolute(&options.image).map_err(failed)?;
    let Assembly {
        recovered,
        parents,
        stdout,
        ..
    } = assembly;
    let mut entries = Vec::new();
    let mut stdout = std::mem::take(stdout);
    let pool = chain_pool(recovered, parents);
    for item in recovered.iter() {
        let (label, recovery) = (&item.label, &item.recovery);
        let log_replay = recovery.layout.log_details().map(LogDetails::from);
        let summary = write_media(
            image,
            recovery,
            &root.join(label),
            &source,
            !options.no_guest,
            None,
        )?;
        let argument_dir = options.output.join(label);
        writeln!(
            &mut stdout,
            "\n== {label}: guest volumes at {:?}; output {}",
            recovery.guest_volumes,
            argument_dir.display()
        )
        .expect("writing to a string");
        for note in &recovery.notes {
            writeln!(&mut stdout, "   note: {note}").expect("writing to a string");
        }
        let chain = (!options.no_chain && recovery.layout.info.has_parent)
            .then(|| Chain::build(Layer::recovered(recovery, label, &item.hints), &pool));
        if chain.as_ref().is_some_and(|chain| chain.layers.len() > 1) {
            stdout.push_str(
                "   (a differencing disk: guest files are listed for the merged chain below)\n",
            );
        } else {
            write_guest_reports(image, recovery, &argument_dir, options, &mut stdout)?;
        }
        let chain = chain
            .map(|chain| -> Result<SummaryChain, Error> {
                let dir = options.output.join(format!("chain-{label}"));
                let report = chain.report(image).map_err(failed)?;
                let mut view = View {
                    guest: Guest::Chained(&chain),
                    image,
                };
                for line in recover_chain::write_view(
                    report,
                    &mut view,
                    recover_chain::Options {
                        output: &root.join(format!("chain-{label}")),
                        argument_dir: &dir,
                        source_image: &source,
                        guest_raw: !options.no_guest,
                        extract: options.extract,
                        deleted: options.deleted,
                        carve: options.carve,
                    },
                    chain.stale(),
                )
                .map_err(failed)?
                {
                    writeln!(&mut stdout, "{line}").expect("writing to a string");
                }
                Ok(SummaryChain {
                    dir,
                    layers: chain
                        .layers
                        .iter()
                        .map(|layer| layer.label.into())
                        .collect(),
                })
            })
            .transpose()?;
        entries.push(SummaryEntry {
            format: "vhdx",
            dir: argument_dir.clone(),
            header: item.anchor,
            report: argument_dir.join("report.json"),
            payload_blocks_present: summary.payload_blocks_present,
            payload_blocks_fully_mapped: summary.payload_blocks_fully_mapped,
            log_replay,
            chain,
            shadow_copy: None,
            shadow_created: None,
        });
    }
    Ok((entries, stdout))
}

enum Guest<'a, 'b> {
    Single(&'a vhdx::VhdxRecovery),
    Chained(&'a Chain<'b>),
}

struct View<'a, 'b, S> {
    guest: Guest<'a, 'b>,
    image: &'a mut S,
}

impl<S: ByteSource> ByteSource for View<'_, '_, S> {
    fn capacity_view(&self) -> Option<amanecer_io::CapacityView> {
        self.image.capacity_view()
    }

    fn len(&self) -> u64 {
        match self.guest {
            Guest::Single(recovery) => recovery.layout.info.virtual_size,
            Guest::Chained(chain) => chain.len_bytes(),
        }
    }

    fn read_at(&mut self, offset: u64, out: &mut [u8]) -> io::Result<()> {
        match self.guest {
            Guest::Single(recovery) => recovery.read_guest(self.image, offset, out),
            Guest::Chained(chain) => chain.read_guest(self.image, offset, out),
        }
    }
}

impl<S: ByteSource> guest_report::GuestView for View<'_, '_, S> {
    fn host_ranges(&self, offset: u64, length: u64) -> io::Result<Vec<guest_report::HostRange>> {
        let ranges = match self.guest {
            Guest::Single(recovery) => recovery.host_ranges(offset, length),
            Guest::Chained(chain) => chain.host_ranges(offset, length),
        }?;
        Ok(ranges
            .into_iter()
            .map(|(length, host)| guest_report::HostRange { length, host })
            .collect())
    }

    fn unconfirmed_bytes(&self, offset: u64, length: u64) -> io::Result<u64> {
        match self.guest {
            Guest::Single(recovery) => recovery.unconfirmed_bytes(offset, length),
            Guest::Chained(chain) => chain.unconfirmed_bytes(offset, length),
        }
    }
}

pub(super) fn write_shadow(
    options: &RecoverOptions,
    image: &mut impl ByteSource,
    item: ShadowCandidate<'_>,
    root: &path::Path,
    source: &path::Path,
    stdout: &mut String,
) -> Result<SummaryEntry, Error> {
    writeln!(stdout, "{}", item.heading()).expect("writing to a string");
    let recovery = vhdx::reconstruct(
        image,
        item.offset,
        item.host_options(),
        !options.no_log_replay,
    );
    let mut recovery = options.require_readable(recovery, &item.label(), item.offset)?;
    for message in &recovery.messages {
        writeln!(stdout, "{message}").expect("writing to a string");
    }
    recovery.notes.push(item.note());
    let label = item.label();
    let dir = options.output.join(&label);
    let summary = write_media(
        image,
        &recovery,
        &root.join(label),
        source,
        !options.no_guest,
        Some(&item.store),
    )?;
    writeln!(
        stdout,
        "   guest volumes at {:?}; output {}",
        recovery.guest_volumes,
        dir.display()
    )
    .expect("writing to a string");
    for note in &recovery.notes {
        writeln!(stdout, "   note: {note}").expect("writing to a string");
    }
    write_guest_reports(image, &recovery, &dir, options, stdout)?;
    Ok(SummaryEntry {
        format: "vhdx",
        dir: dir.clone(),
        header: item.offset,
        report: dir.join("report.json"),
        payload_blocks_present: summary.payload_blocks_present,
        payload_blocks_fully_mapped: summary.payload_blocks_fully_mapped,
        log_replay: None,
        chain: None,
        shadow_copy: Some(item.shadow_index),
        shadow_created: Some(item.store.creation),
    })
}

fn write_media(
    image: &mut impl ByteSource,
    recovery: &vhdx::VhdxRecovery,
    output: &path::Path,
    source: &path::Path,
    guest_raw: bool,
    shadow_copy: Option<&StoreReport<'_>>,
) -> Result<ArtifactSummary, Error> {
    let info = &recovery.layout.info;
    let log_replay = recovery.layout.log_details().map(LogDetails::from);
    let fragments: Vec<_> = recovery
        .fragments
        .iter()
        .map(|fragment| Fragment {
            file_offset: fragment.file_offset,
            length: fragment.length,
            host_offset: fragment.host_offset,
            source: &fragment.source,
            anchors_match: fragment.anchors_match,
            anchors_mismatch: fragment.anchors_mismatch,
        })
        .collect();
    let blocks: Vec<_> = info
        .blocks
        .iter()
        .map(|(&index, &file_offset)| StoredBlock {
            index,
            file_offset,
            length: info.block_size,
        })
        .collect();
    let layout = ArtifactLayout {
        kind: "vhdx",
        header_host_offset: recovery.header,
        creator: &info.creator,
        virtual_size: info.virtual_size,
        block_size: info.block_size,
        file_size: info.file_size,
        stored_blocks: &blocks,
        guest_volumes: &recovery.guest_volumes,
        fragments: &fragments,
        unconfirmed: &recovery.unconfirmed,
        notes: &recovery.notes,
        warnings: &info.warnings,
        format_details: FormatDetails {
            logical_sector: info.logical_sector,
            physical_sector: info.physical_sector,
            has_parent: info.has_parent,
            log_dirty: info.log_dirty,
            parent_locator: (!info.parent_locator.is_empty())
                .then_some(Locator(&info.parent_locator)),
            log_replay: log_replay.clone(),
            newer_version_may_exist: recovery.layout.stale,
            bitmap_unknown: &info.missing_bitmaps,
        },
    };
    let artifact_options = ArtifactOptions {
        guest_raw,
        write_container: true,
        replayed_size: recovery
            .layout
            .replay()
            .map(|_| recovery.replayed_file_size()),
        source_image: Some(source),
        amanecer_version: Some(VERSION),
        shadow_copy,
    };
    recovery_output::write_artifacts(output, &layout, artifact_options, |stream, offset, out| {
        match stream {
            Stream::Container => recovery.read_file(image, offset, out),
            Stream::ReplayedContainer => recovery.read_replayed(image, offset, out),
            Stream::Guest => recovery.read_guest(image, offset, out),
        }
    })
    .map_err(failed)
}

fn write_guest_reports(
    image: &mut impl ByteSource,
    recovery: &vhdx::VhdxRecovery,
    argument_dir: &path::Path,
    options: &RecoverOptions,
    stdout: &mut String,
) -> Result<(), Error> {
    let mut view = View {
        guest: Guest::Single(recovery),
        image,
    };
    for &offset in &recovery.guest_volumes {
        let policy = guest_report::Policy {
            stale: recovery.layout.stale,
            extract: options.extract,
            ..Default::default()
        };
        let lines = guest_report::write(argument_dir, offset, &mut view, policy).map_err(failed)?;
        for line in lines {
            writeln!(stdout, "{line}").expect("writing to a string");
        }
        if options.deleted {
            let lines =
                guest_report::write_deleted(argument_dir, offset, &mut view, options.extract)
                    .map_err(failed)?;
            for line in lines {
                writeln!(stdout, "{line}").expect("writing to a string");
            }
        }
        if options.carve {
            let lines =
                guest_report::write_carved(argument_dir, offset, &mut view).map_err(failed)?;
            for line in lines {
                writeln!(stdout, "{line}").expect("writing to a string");
            }
        }
    }
    Ok(())
}

fn failed(error: impl std::fmt::Display) -> Error {
    Error::failed(error.to_string())
}
