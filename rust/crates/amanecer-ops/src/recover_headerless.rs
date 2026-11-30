// SPDX-License-Identifier: GPL-3.0-or-later
//! Write a guest recovered directly from file-system allocation and placement evidence.

use super::{guest_report, recover::RecoverOptions, recovery_output, VERSION};
use amanecer_fs::{
    recovery_host::RecoveryHost,
    recovery_vdi::headerless::{self, Headerless},
};
use amanecer_io::ByteSource;
use amanecer_model::Error;
use serde::Serialize;
use std::{
    fmt::Write as _,
    io,
    path::{self, Path, PathBuf},
};

#[derive(Serialize)]
pub(super) struct HeaderlessSummary {
    format: &'static str,
    dir: PathBuf,
    header: u64,
    report: PathBuf,
}

#[derive(Serialize)]
#[serde(untagged)]
pub(super) enum Details {
    Identity {
        block_size_known: bool,
        absent_blocks: String,
        no_container: bool,
        mft0_host: Option<u64>,
        guest_fs: &'static str,
        anchor_host: Option<u64>,
        block_size_used: Option<u64>,
        sector_bitmaps: bool,
        dense: bool,
    },
    Dense {
        block_size_known: bool,
        no_container: bool,
        dense: bool,
        sector_bitmaps: bool,
        mft0_host: Option<u64>,
        guest_fs: &'static str,
        anchor_host: Option<u64>,
        block_size_used: Option<u64>,
    },
}

pub(super) fn append(
    options: &RecoverOptions,
    image: &mut impl ByteSource,
    host: Option<&RecoveryHost>,
    output: &Path,
    stdout: &mut String,
) -> Result<Vec<HeaderlessSummary>, Error> {
    let source = path::absolute(&options.image).map_err(failed)?;
    let excluded = host
        .and_then(RecoveryHost::bounds)
        .map_or_else(Vec::new, |(start, end)| vec![start, end]);
    let free = host.map_or(&[][..], RecoveryHost::free);
    let cluster = host.map_or(options.cluster, RecoveryHost::cluster);
    stdout.push_str("\n== guest volumes assembled directly from host free space (container block table unknown)\n");
    let mut messages = Vec::new();
    let results = headerless::recover(
        image,
        headerless::Options {
            free,
            excluded: &excluded,
            cluster,
            host_limit: host.and_then(RecoveryHost::limit),
        },
        &mut messages,
    )
    .map_err(failed)?;
    let mut summary = Vec::new();
    if options.verbose {
        for message in messages {
            writeln!(stdout, "{message}").expect("writing to a string");
        }
    }
    for (index, result) in results.iter().enumerate() {
        let label = format!("guest{index:02}_{:x}", result.header);
        let argument = options.output.join(&label);
        let directory = output.join(label);
        write_result(image, result, &directory, &source, !options.no_guest, false)
            .map_err(failed)?;
        writeln!(
            stdout,
            "   guest {index}: volumes at {:?}; output {}",
            result.guest_volumes,
            argument.display()
        )
        .expect("writing to a string");
        for note in &result.notes {
            writeln!(stdout, "   note: {note}").expect("writing to a string");
        }
        let mut view = GuestView {
            guest: result,
            source: image,
        };
        options.guest_outputs(&argument, &result.guest_volumes, &mut view, stdout)?;
        summary.push(HeaderlessSummary {
            format: "guest",
            header: result.header,
            report: argument.join("report.json"),
            dir: argument,
        });
    }
    Ok(summary)
}

pub(super) fn details(result: &Headerless, absent_blocks: String) -> Details {
    let layout = &result.layout;
    let used = layout.block_used;
    if layout.dense {
        Details::Dense {
            block_size_known: true,
            no_container: true,
            dense: true,
            sector_bitmaps: layout.bitmaps,
            mft0_host: layout.mft_host,
            guest_fs: layout.fs,
            anchor_host: if layout.fs == "ntfs" {
                layout.mft_host
            } else {
                Some(result.header)
            },
            block_size_used: used,
        }
    } else {
        Details::Identity {
            block_size_known: used.is_some(),
            absent_blocks,
            no_container: true,
            mft0_host: layout.mft_host,
            guest_fs: layout.fs,
            anchor_host: if layout.fs == "ntfs" {
                layout.mft_host
            } else {
                Some(result.header)
            },
            block_size_used: used,
            sector_bitmaps: layout.bitmaps,
            dense: false,
        }
    }
}

pub(super) fn write_result(
    image: &mut impl ByteSource,
    result: &Headerless,
    directory: &Path,
    source: &Path,
    guest_raw: bool,
    repair: bool,
) -> io::Result<()> {
    use recovery_output::{ArtifactLayout, ArtifactOptions, Fragment, StoredBlock, Stream};
    let fragments: Vec<_> = result
        .fragments
        .iter()
        .map(|f| Fragment {
            file_offset: f.file_offset,
            length: f.length,
            host_offset: f.host_offset,
            source: &f.source,
            anchors_match: f.anchors_match,
            anchors_mismatch: f.anchors_mismatch,
        })
        .collect();
    let layout = &result.layout;
    let blocks: Vec<_> = layout
        .stored_blocks()
        .map(|(index, file_offset)| StoredBlock {
            index,
            file_offset,
            length: layout.block_size,
        })
        .collect();
    let details = details(result, "set()".into());
    let details = ArtifactLayout {
        kind: if repair && !layout.dense {
            "repair"
        } else {
            layout.kind()
        },
        header_host_offset: result.header,
        creator: "",
        virtual_size: layout.virtual_size,
        block_size: layout.block_size,
        file_size: layout.file_size,
        stored_blocks: &blocks,
        guest_volumes: &result.guest_volumes,
        fragments: &fragments,
        unconfirmed: &result.unconfirmed,
        notes: &result.notes,
        warnings: &[],
        format_details: details,
    };
    let options = ArtifactOptions {
        guest_raw,
        write_container: false,
        replayed_size: None,
        source_image: (!repair).then_some(source),
        amanecer_version: (!repair).then_some(VERSION),
        shadow_copy: None,
    };
    let read = |stream, offset, bytes: &mut [u8]| match stream {
        Stream::Guest => result.read_guest(image, offset, bytes),
        _ => Err(io::Error::other(
            "headerless recovery has no container media",
        )),
    };
    if repair {
        recovery_output::write_repair_artifacts(directory, &details, options, source, read)?;
    } else {
        recovery_output::write_headerless_artifacts(directory, &details, options, read)?;
    }
    Ok(())
}

pub(super) struct GuestView<'a, S> {
    pub guest: &'a Headerless,
    pub source: &'a mut S,
}

impl<S: ByteSource> ByteSource for GuestView<'_, S> {
    fn capacity_view(&self) -> Option<amanecer_io::CapacityView> {
        self.source.capacity_view()
    }

    fn len(&self) -> u64 {
        self.guest.layout.virtual_size
    }
    fn read_at(&mut self, offset: u64, bytes: &mut [u8]) -> io::Result<()> {
        self.guest.read_guest(self.source, offset, bytes)
    }
}

impl<S: ByteSource> guest_report::GuestView for GuestView<'_, S> {
    fn host_ranges(&self, offset: u64, length: u64) -> io::Result<Vec<guest_report::HostRange>> {
        self.guest.host_ranges(offset, length).map(|ranges| {
            ranges
                .into_iter()
                .map(|(length, host)| guest_report::HostRange { length, host })
                .collect()
        })
    }
    fn unconfirmed_bytes(&self, offset: u64, length: u64) -> io::Result<u64> {
        self.guest.unconfirmed_bytes(offset, length)
    }
}

fn failed(error: impl std::fmt::Display) -> Error {
    Error::failed(error.to_string())
}
