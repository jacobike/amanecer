// SPDX-License-Identifier: GPL-3.0-or-later
//! Emit recovered chain media and guest evidence using the shared report writers.

use crate::{
    case,
    guest_report::{self, GuestView, HostRange},
    recovery_output, VERSION,
};
use amanecer_fs::recovery_vdi::chain::{Chain, ChainReport};
use amanecer_io::{ByteSource, Image};
use serde::Serialize;
use std::{
    fs::{self, File},
    io::{self, Write},
    path::Path,
};

pub(crate) struct Options<'a> {
    pub output: &'a Path,
    pub argument_dir: &'a Path,
    pub source_image: &'a Path,
    pub guest_raw: bool,
    pub extract: bool,
    pub deleted: bool,
    pub carve: bool,
}

#[derive(Serialize)]
struct Report<'a, P> {
    #[serde(flatten)]
    chain: ChainReport<'a, P>,
    #[serde(skip_serializing_if = "Option::is_none")]
    sha256_guest_raw: Option<String>,
    source_image: &'a Path,
    amanecer_version: &'static str,
}

pub(crate) fn write(
    chain: &Chain<'_>,
    image: &mut Image,
    options: Options<'_>,
) -> io::Result<Vec<String>> {
    let report = chain.report(image)?;
    write_view(report, &mut View { chain, image }, options, None)
}

pub(crate) fn write_view<P: Serialize>(
    report: ChainReport<'_, P>,
    view: &mut impl GuestView,
    options: Options<'_>,
    stale: Option<&str>,
) -> io::Result<Vec<String>> {
    fs::create_dir(options.output)?;
    let sha256_guest_raw = options
        .guest_raw
        .then(|| {
            recovery_output::write_sparse(
                options.output,
                "guest.raw",
                report.virtual_size,
                &mut Vec::new(),
                |offset, bytes| view.read_at(offset, bytes),
            )
        })
        .transpose()?;
    let report = Report {
        chain: report,
        sha256_guest_raw,
        source_image: options.source_image,
        amanecer_version: VERSION,
    };
    let mut encoded =
        case::ascii_json(&serde_json::to_string_pretty(&report).map_err(io::Error::other)?);
    if cfg!(windows) {
        encoded = encoded.replace('\n', "\r\n");
    }
    File::create_new(options.output.join("chain.json"))?.write_all(encoded.as_bytes())?;

    let top_to_parent = report
        .chain
        .layers
        .iter()
        .map(|layer| format!("{} ({})", layer.label, layer.matched_by))
        .collect::<Vec<_>>()
        .join(" -> ");
    let mut lines = vec![format!(
        "   chain: {top_to_parent}; merged guest in {}",
        options.argument_dir.display()
    )];
    for layer in &report.chain.layers {
        lines.push(format!(
            "     {}: {:.1} MiB of the guest",
            layer.label,
            layer.bytes_served as f64 / (1 << 20) as f64
        ));
    }
    lines.extend(
        report
            .chain
            .notes
            .iter()
            .map(|note| format!("   note: {note}")),
    );

    let policy = guest_report::Policy {
        extract: options.extract,
        stale,
        ..Default::default()
    };
    for offset in report.chain.guest_ntfs_volumes {
        lines.extend(guest_report::write(
            options.argument_dir,
            offset,
            view,
            policy,
        )?);
        if options.deleted {
            lines.extend(guest_report::write_deleted(
                options.argument_dir,
                offset,
                view,
                options.extract,
            )?);
        }
        if options.carve {
            lines.extend(guest_report::write_carved(
                options.argument_dir,
                offset,
                view,
            )?);
        }
    }
    Ok(lines)
}

struct View<'a, 'b> {
    chain: &'a Chain<'b>,
    image: &'a mut Image,
}

impl ByteSource for View<'_, '_> {
    fn capacity_view(&self) -> Option<amanecer_io::CapacityView> {
        self.image.capacity_view()
    }

    fn len(&self) -> u64 {
        self.chain.len_bytes()
    }

    fn read_at(&mut self, offset: u64, out: &mut [u8]) -> io::Result<()> {
        self.chain.read_guest(self.image, offset, out)
    }
}

impl GuestView for View<'_, '_> {
    fn host_ranges(&self, offset: u64, length: u64) -> io::Result<Vec<HostRange>> {
        Ok(self
            .chain
            .host_ranges(offset, length)?
            .into_iter()
            .map(|(length, host)| HostRange { length, host })
            .collect())
    }

    fn unconfirmed_bytes(&self, offset: u64, length: u64) -> io::Result<u64> {
        self.chain.unconfirmed_bytes(offset, length)
    }
}
