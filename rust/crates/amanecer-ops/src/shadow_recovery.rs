// SPDX-License-Identifier: GPL-3.0-or-later
//! NTFS host views and deleted-container reconstruction through VSS snapshots.

use super::{
    scan,
    shadows::{self, StoreReport},
};
use amanecer_fs::{
    ntfs::host::{Candidates, NtfsHost},
    placement::HostHint,
    recovery_vdi::HostOptions,
    vss::{Snapshot, Volume, MAX_STORE_BLOCKS},
};
use amanecer_io::{ByteSource, Image};
use amanecer_model::Error;
use std::{collections::BTreeMap, fmt::Write, io};

#[derive(Default)]
pub(crate) struct ShadowViews {
    volume: Option<Volume>,
    hosts: Vec<ShadowHost>,
}

struct ShadowHost {
    store_index: usize,
    file_system: NtfsHost,
}

pub(crate) struct ShadowCandidate<'a> {
    pub format: &'static str,
    pub offset: u64,
    pub shadow_index: usize,
    pub anchor_index: usize,
    pub store: StoreReport<'a>,
    pub historical_host: &'a NtfsHost,
    pub descriptor: bool,
    hints: Vec<HostHint>,
    cluster: u64,
    limit: u64,
}

impl ShadowCandidate<'_> {
    pub fn host_options(&self) -> HostOptions<'_> {
        HostOptions {
            free: &[],
            limit: Some(self.limit),
            hints: &self.hints,
            cluster: self.cluster,
        }
    }

    pub fn label(&self) -> String {
        format!(
            "shadow{:02}_{}{:02}_{:x}",
            self.shadow_index, self.format, self.anchor_index, self.offset
        )
    }

    pub fn heading(&self) -> String {
        let when = self.store.creation.as_deref().unwrap_or("None");
        format!("\n== {} at host {:.3} MiB: a live file in shadow copy {} ({when}), deleted since; rebuilding that older copy",
            self.format, self.offset as f64 / (1 << 20) as f64, self.shadow_index)
    }

    pub fn note(&self) -> String {
        let when = self.store.creation.as_deref().unwrap_or("None");
        format!(
            "content as of shadow copy {}, created {when}",
            self.shadow_index
        )
    }
}

pub(crate) fn append_hints(
    histories: &mut [BTreeMap<u64, Candidates>],
    offset: u64,
    hints: &mut Vec<HostHint>,
    stdout: &mut String,
) {
    for (index, rows) in histories.iter_mut().enumerate() {
        if let Some(mut older) = rows
            .remove(&offset)
            .filter(|record| !record.hints.is_empty())
        {
            writeln!(stdout, "   shadow copy {index}: an older host file-system record of this file starts at the header")
                .expect("writing to a string");
            hints.append(&mut older.hints);
        }
    }
}

pub(crate) fn write_count(shadows: &ShadowViews, stdout: &mut String) {
    if !shadows.is_empty() {
        writeln!(stdout, "host volume has {} shadow copies; searching them for older copies of deleted containers", shadows.len())
            .expect("writing to a string");
    }
}

/// Keep host coordinates intact while substituting this one volume's bytes.
pub(crate) struct ShadowImage<'a> {
    raw: &'a mut Image,
    volume: &'a Volume,
    snapshot: &'a mut Snapshot,
}

impl ByteSource for ShadowImage<'_> {
    fn len(&self) -> u64 {
        self.raw.len()
    }

    fn read_at(&mut self, offset: u64, out: &mut [u8]) -> io::Result<()> {
        let end = offset.checked_add(out.len() as u64).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "shadow image read exceeds byte range",
            )
        })?;
        let base = self.volume.base;
        let first = base.clamp(offset, end);
        let last = base.saturating_add(self.snapshot.size).clamp(offset, end);
        let (prefix, rest) = out.split_at_mut((first - offset) as usize);
        let (snapshot, suffix) = rest.split_at_mut((last - first) as usize);
        if !prefix.is_empty() {
            self.raw.read_unmapped_at(offset, prefix)?;
        }
        if !snapshot.is_empty() {
            let mut read = |position, bytes: &mut [u8]| self.raw.read_unmapped_at(position, bytes);
            self.snapshot
                .read(self.volume, &mut read, first - base, snapshot)?;
        }
        if !suffix.is_empty() {
            self.raw.read_unmapped_at(last, suffix)?;
        }
        Ok(())
    }
}

impl ShadowViews {
    pub(crate) fn open(image: &mut Image, host: &NtfsHost) -> Result<Self, Error> {
        let mut read = |position, bytes: &mut [u8]| image.read_unmapped_at(position, bytes);
        let volume = match Volume::open(
            &mut read,
            host.base(),
            Some(host.volume_size()),
            MAX_STORE_BLOCKS,
        ) {
            Ok(volume) => volume,
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::InvalidData | io::ErrorKind::Unsupported
                ) =>
            {
                return Ok(Self::default());
            }
            Err(error) => return Err(failed(error)),
        };
        let mut hosts = Vec::new();
        for store_index in 0..volume.stores.len() {
            let mut snapshot = volume.snapshot(store_index).map_err(failed)?;
            let mut view = ShadowImage {
                raw: image,
                volume: &volume,
                snapshot: &mut snapshot,
            };
            // A shadow copy whose file system does not open is passed over.
            let opened = match NtfsHost::open_shadow(&mut view, host.base()) {
                Ok(opened) => opened,
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::InvalidData
                            | io::ErrorKind::UnexpectedEof
                            | io::ErrorKind::Unsupported
                    ) =>
                {
                    None
                }
                Err(error) => return Err(failed(error)),
            };
            if let Some(file_system) = opened {
                hosts.push(ShadowHost {
                    store_index,
                    file_system,
                });
            }
        }
        Ok(Self {
            volume: Some(volume),
            hosts,
        })
    }

    pub(crate) fn len(&self) -> usize {
        self.hosts.len()
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.hosts.is_empty()
    }

    pub(crate) fn older_hints(
        &self,
        image: &mut Image,
        offsets: &[u64],
    ) -> Result<Vec<BTreeMap<u64, Candidates>>, Error> {
        let Some(volume) = &self.volume else {
            return Ok(Vec::new());
        };
        self.hosts
            .iter()
            .map(|host| {
                let mut snapshot = volume.snapshot(host.store_index).map_err(failed)?;
                let mut view = ShadowImage {
                    raw: image,
                    volume,
                    snapshot: &mut snapshot,
                };
                host.file_system
                    .candidates(&mut view, offsets.iter().copied(), true)
                    .map_err(failed)
            })
            .collect()
    }

    pub(crate) fn visit(
        &self,
        image: &mut Image,
        current: &NtfsHost,
        kinds: &[&'static str],
        only: Option<u64>,
        mut emit: impl FnMut(ShadowCandidate<'_>, &mut ShadowImage<'_>) -> Result<(), Error>,
    ) -> Result<(), Error> {
        let Some(volume) = &self.volume else {
            return Ok(());
        };
        for (shadow_index, host) in self.hosts.iter().enumerate() {
            // Keep the block cache local to one historical NTFS view.
            let mut snapshot = volume.snapshot(host.store_index).map_err(failed)?;
            for &format in kinds {
                let (anchors, mut older) = {
                    let mut view = ShadowImage {
                        raw: image,
                        volume,
                        snapshot: &mut snapshot,
                    };
                    let offsets = if format == "vdi" {
                        scan::vdi_anchors(&mut view).map(|offsets| {
                            offsets.into_iter().map(|offset| (offset, false)).collect()
                        })
                    } else {
                        scan::scan_hits(&mut view, Some(format)).map(|hits| {
                            hits.into_iter()
                                .map(|hit| (hit.offset, hit.summary.starts_with("descriptor ")))
                                .collect::<Vec<_>>()
                        })
                    }
                    .map_err(failed)?;
                    let anchors: Vec<_> = offsets
                        .into_iter()
                        .enumerate()
                        .filter(|&(_, (offset, _))| only.is_none_or(|selected| selected == offset))
                        .collect();
                    let files = host
                        .file_system
                        .candidates(
                            &mut view,
                            anchors.iter().map(|&(_, (offset, _))| offset),
                            true,
                        )
                        .map_err(failed)?;
                    (anchors, files)
                };
                let live = current
                    .candidates(
                        image,
                        anchors.iter().filter_map(|&(_, (offset, _))| {
                            older
                                .get(&offset)
                                .is_some_and(|record| record.live)
                                .then_some(offset)
                        }),
                        false,
                    )
                    .map_err(failed)?;
                let mut view = ShadowImage {
                    raw: image,
                    volume,
                    snapshot: &mut snapshot,
                };
                for (anchor_index, (offset, descriptor)) in anchors {
                    let candidate = older.remove(&offset).unwrap_or_default();
                    if !candidate.live || live.get(&offset).is_some_and(|record| record.live) {
                        continue;
                    }
                    emit(
                        ShadowCandidate {
                            format,
                            offset,
                            shadow_index,
                            anchor_index,
                            store: shadows::store_report(
                                host.store_index,
                                &volume.stores[host.store_index],
                            )?,
                            historical_host: &host.file_system,
                            descriptor,
                            hints: candidate.hints,
                            cluster: host.file_system.cluster,
                            limit: host.file_system.limit,
                        },
                        &mut view,
                    )?;
                }
            }
        }
        Ok(())
    }
}

fn failed(error: impl std::fmt::Display) -> Error {
    Error::failed(error.to_string())
}
