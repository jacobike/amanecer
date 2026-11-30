// SPDX-License-Identifier: GPL-3.0-or-later
//! File-system metadata shared by container recovery commands.

use crate::{
    ntfs::host::{Candidates, NtfsHost},
    refs::host::{RefsBoot, RefsHost},
};
use amanecer_io::ByteSource;
use std::{collections::BTreeMap, fmt::Write, io};

pub enum RecoveryHost {
    Ntfs(NtfsHost),
    Refs(RefsHost),
    UnreadableRefs {
        boot: RefsBoot,
        diagnostic: Option<String>,
    },
}

impl RecoveryHost {
    pub fn open(image: &mut impl ByteSource, selected: Option<u64>) -> io::Result<Option<Self>> {
        if let Some(host) = NtfsHost::open(image, selected)? {
            return Ok(Some(Self::Ntfs(host)));
        }
        let attempted = RefsBoot::find(image, selected)?;
        let mut diagnostic = None;
        if let Some(boot) = attempted {
            match RefsHost::open(image, boot) {
                Ok(host) => return Ok(Some(Self::Refs(host))),
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::InvalidData | io::ErrorKind::Unsupported
                    ) =>
                {
                    diagnostic = Some(format!(
                        "ReFS {} at {:#x}: metadata not readable ({error})",
                        boot.version(),
                        boot.base
                    ));
                }
                Err(error) => return Err(error),
            }
        }
        // The reference's fallback banner uses auto-detected boot geometry
        // even if an explicit offset did not name a readable ReFS volume.
        let boot = if selected.is_none() {
            attempted
        } else {
            RefsBoot::find(image, None)?
        };
        Ok(boot.map(|boot| Self::UnreadableRefs { boot, diagnostic }))
    }

    pub fn cluster(&self) -> u64 {
        match self {
            Self::Ntfs(host) => host.cluster,
            Self::Refs(host) => host.boot.cluster,
            Self::UnreadableRefs { boot, .. } => boot.cluster,
        }
    }

    pub fn limit(&self) -> Option<u64> {
        match self {
            Self::Ntfs(host) => Some(host.limit),
            Self::Refs(host) => Some(host.limit()),
            Self::UnreadableRefs { .. } => None,
        }
    }

    pub fn bounds(&self) -> Option<(u64, u64)> {
        match self {
            Self::Ntfs(host) => Some((host.base(), host.base().saturating_add(host.volume_size()))),
            Self::Refs(host) => Some((host.boot.base, host.limit())),
            Self::UnreadableRefs { .. } => None,
        }
    }

    pub fn free(&self) -> &[(u64, u64)] {
        match self {
            Self::Ntfs(host) => &host.free,
            Self::Refs(host) => &host.free,
            Self::UnreadableRefs { .. } => &[],
        }
    }

    pub fn description(&self) -> String {
        match self {
            Self::Ntfs(host) => format!("NTFS, {} free extents", host.free.len()),
            Self::Refs(host) => format!(
                "ReFS {}, {} free extents",
                host.boot.version(),
                host.free.len()
            ),
            Self::UnreadableRefs { .. } => "no file system used".into(),
        }
    }

    pub fn banner(host: Option<&Self>, default_cluster: u64) -> String {
        let Some(host) = host else {
            return format!("host: no file system used; cluster {default_cluster}\n");
        };
        let mut text = String::new();
        if let Self::UnreadableRefs { boot, diagnostic } = host {
            let reason = diagnostic
                .as_deref()
                .unwrap_or("ReFS metadata not readable");
            writeln!(text, "host: ReFS {} at {:#x}, cluster {}. {reason}; recovery runs without a free-space map, live-file check or runlist hint (see fs/refs.py)", boot.version(), boot.base, boot.cluster).expect("writing to a string");
        } else if host.free().is_empty() {
            text.push_str("host free-space map fails its consistency check (metadata marked free); working without a free-space map\n");
        }
        writeln!(
            text,
            "host: {}; cluster {}",
            host.description(),
            host.cluster()
        )
        .expect("writing to a string");
        text
    }

    pub fn as_ntfs(&self) -> Option<&NtfsHost> {
        match self {
            Self::Ntfs(host) => Some(host),
            _ => None,
        }
    }

    pub fn candidates(
        &self,
        image: &mut impl ByteSource,
        headers: impl Iterator<Item = u64>,
        hints: bool,
    ) -> io::Result<BTreeMap<u64, Candidates>> {
        match self {
            Self::Ntfs(host) => host.candidates(image, headers, hints),
            Self::Refs(host) => host.candidates(image, headers, hints),
            Self::UnreadableRefs { .. } => Ok(BTreeMap::new()),
        }
    }
}
