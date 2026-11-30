// SPDX-License-Identifier: GPL-3.0-or-later
//! Recover a recognized VHDX: valid BAT entries stay fixed, guest evidence places the rest.

use super::{
    examination, failure, guest_lines, save_report, structures, ExamRecord, RepairOptions, Report,
    Unconfirmed, MIB,
};
use crate::{evidence, recover_headerless, recovery_output};
use amanecer_fs::recovery_vdi::headerless::{self, Headerless};
use amanecer_io::{vhdx_repair::Examination, Image};
use amanecer_model::Error;
use serde::Serialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs, io,
    path::Path,
};

pub(super) struct Recovered {
    guest: Headerless,
    bat: BTreeMap<u64, u64>,
    /// The structures to write back, or why no container can be written.
    plan: Option<Result<structures::Plan, String>>,
}

pub(super) fn assemble(
    options: &RepairOptions,
    source: &mut Image,
    ex: &Examination,
    lines: &mut Vec<String>,
) -> io::Result<Vec<Recovered>> {
    let mut results = Vec::new();
    for mut guest in headerless::repair_vhdx(source, ex)? {
        lines.append(&mut guest.messages);
        let bat = recovered_bat(&guest, ex)?;
        let plan = if !options.write_container {
            None
        } else if ex.bat_offset.is_none() || ex.block_size.is_none() {
            Some(Err("no BAT or block size found".into()))
        } else {
            let prepared = structures::Plan::prepare(source, ex, &bat, |source, offset, bytes| {
                guest.read_guest(source, offset, bytes)
            });
            match prepared {
                Ok(plan) => Some(Ok(plan)),
                // What survives contradicts itself: the guest is still written, the container is not.
                Err(error) if error.kind() == io::ErrorKind::Unsupported => {
                    Some(Err(error.to_string()))
                }
                Err(error) => return Err(error),
            }
        };
        results.push(Recovered { guest, bat, plan });
    }
    Ok(results)
}

fn recovered_bat(result: &Headerless, ex: &Examination) -> io::Result<BTreeMap<u64, u64>> {
    let Some(block) = ex.block_size else {
        return Ok(BTreeMap::new());
    };
    let mut bat = BTreeMap::new();
    for &index in &ex.unknown {
        let Some(file) = index
            .checked_mul(block)
            .filter(|file| file.checked_add(block).is_some())
        else {
            continue;
        };
        let ranges = result.host_ranges(file, block)?;
        let Some((_, Some(start))) = ranges.first().copied() else {
            continue;
        };
        if !start.is_multiple_of(MIB) {
            continue;
        }
        let mut expected = start;
        let contiguous = ranges.into_iter().all(|(length, host)| {
            if host != Some(expected) {
                return false;
            }
            expected = expected.saturating_add(length);
            true
        });
        if contiguous && expected.checked_sub(start) == Some(block) {
            bat.insert(index, start);
        }
    }
    Ok(bat)
}

impl Recovered {
    pub(super) fn write(
        &self,
        options: &RepairOptions,
        source: &mut Image,
        ex: &Examination,
        index: usize,
        lines: &mut Vec<String>,
    ) -> Result<(), Error> {
        let directory = options.output.join(format!("guest{index:02}"));
        fs::create_dir(&directory).map_err(failure)?;
        let mut view = recover_headerless::GuestView {
            guest: &self.guest,
            source,
        };
        if !options.no_guest {
            use amanecer_io::ByteSource;
            recovery_output::write_sparse(
                &directory,
                "guest.raw",
                self.guest.layout.virtual_size,
                &mut Vec::new(),
                |offset, bytes| view.read_at(offset, bytes),
            )
            .map_err(failure)?;
        }
        match &self.plan {
            Some(Ok(plan)) => {
                super::write_rebuilt(plan, view.source, &directory, &self.bat, ex, lines)?;
            }
            Some(Err(reason)) => lines.push(format!("   repaired.vhdx not written: {reason}")),
            None => {}
        }
        let path = evidence::normalize(&options.container).map_err(failure)?;
        self.report(&directory, &path, ex).map_err(failure)?;
        lines.push(format!(
            "== guest {index}: volumes at {:?}; output {}",
            self.guest.guest_volumes,
            directory.display()
        ));
        lines.extend(
            self.guest
                .notes
                .iter()
                .map(|line| format!("   note: {line}")),
        );
        for &volume in &self.guest.guest_volumes {
            lines.extend(guest_lines(&directory, volume, &mut view, options.extract)?);
        }
        Ok(())
    }

    fn report(&self, directory: &Path, source: &Path, ex: &Examination) -> io::Result<()> {
        let layout = &self.guest.layout;
        let fragments: Vec<_> = self
            .guest
            .fragments
            .iter()
            .map(|row| recovery_output::Fragment {
                file_offset: row.file_offset,
                length: row.length,
                host_offset: row.host_offset,
                source: &row.source,
                anchors_match: row.anchors_match,
                anchors_mismatch: row.anchors_mismatch,
            })
            .collect();
        let blocks: Vec<_> = layout
            .stored_blocks()
            .map(|(index, file_offset)| recovery_output::StoredBlock {
                index,
                file_offset,
                length: layout.block_size,
            })
            .collect();
        let (present, full, incomplete) = recovery_output::block_summary(&fragments, &blocks)?;
        let report = Report {
            tool: "amanecer",
            container: if layout.dense {
                "guest-dense"
            } else {
                "vhdx-repair"
            },
            header_host_offset: self.guest.header,
            creator: "",
            virtual_size: layout.virtual_size,
            block_size: layout.block_size,
            file_size: layout.file_size,
            payload_blocks_present: present as u64,
            payload_blocks_fully_mapped: full,
            payload_blocks_incomplete: incomplete,
            guest_ntfs_volumes: &self.guest.guest_volumes,
            fragments,
            unconfirmed_file_ranges: self
                .guest
                .unconfirmed
                .iter()
                .map(|&(start, end)| Unconfirmed {
                    file_offset: start,
                    length: end - start,
                })
                .collect(),
            notes: &self.guest.notes,
            warnings: Vec::new(),
            format_details: Details {
                guest: recover_headerless::details(&self.guest, format_absent(&ex.absent)),
                examination: examination(ex, headerless::repair_slot_grid(ex)),
            },
            source,
            bat_entries_recovered: &self.bat,
            container_rebuild: self.plan.as_ref().and_then(|plan| plan.as_ref().ok()),
        };
        save_report(&directory.join("report.json"), &report)
    }
}

fn format_absent(blocks: &BTreeSet<u64>) -> String {
    if blocks.is_empty() {
        return "set()".into();
    }
    let values = blocks
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ");
    format!("{{{values}}}")
}

#[derive(Serialize)]
struct Details<'a> {
    #[serde(flatten)]
    guest: recover_headerless::Details,
    examination: ExamRecord<'a>,
}
