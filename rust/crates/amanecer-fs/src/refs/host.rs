// SPDX-License-Identifier: GPL-3.0-or-later
//! ReFS host geometry, allocation, and file records used during container recovery.

use super::{cluster, Volume};
use crate::{le32, ntfs::host::Candidates, placement::HostHint};
use amanecer_io::ByteSource;
use std::{collections::BTreeMap, io};

#[derive(Clone, Copy)]
pub struct RefsBoot {
    pub base: u64,
    pub cluster: u64,
    major: u8,
    minor: u8,
}

impl RefsBoot {
    fn parse(bytes: &[u8], base: u64) -> Option<Self> {
        Some(Self {
            base,
            cluster: cluster(bytes)?,
            major: bytes[40],
            minor: bytes[41],
        })
    }

    pub fn version(self) -> String {
        format!("{}.{}", self.major, self.minor)
    }

    pub fn find(image: &mut impl ByteSource, selected: Option<u64>) -> io::Result<Option<Self>> {
        let mut sector = [0; 512];
        if let Some(base) = selected {
            image.read_at(base, &mut sector)?;
            return Ok(Self::parse(&sector, base));
        }
        image.read_at(0, &mut sector)?;
        if let Some(boot) = Self::parse(&sector, 0) {
            return Ok(Some(boot));
        }
        if sector[510..512] != *b"\x55\xaa" {
            return Ok(None);
        }
        let mut header = [0; 8];
        image.read_at(512, &mut header)?;
        let offsets: Vec<_> = if &header == b"EFI PART" {
            crate::partitions(image)?
                .partitions
                .into_iter()
                .map(|partition| partition.offset)
                .collect()
        } else {
            sector[446..510]
                .as_chunks::<16>()
                .0
                .iter()
                .map(|entry| u64::from(le32(entry, 8)) * 512)
                .collect()
        };
        let length = image.len();
        for base in offsets
            .into_iter()
            .filter(|&base| base != 0 && base < length)
        {
            image.read_at(base, &mut sector)?;
            if let Some(boot) = Self::parse(&sector, base) {
                return Ok(Some(boot));
            }
        }
        Ok(None)
    }
}

pub struct RefsHost {
    pub boot: RefsBoot,
    pub free: Vec<(u64, u64)>,
    volume: Volume,
}

impl RefsHost {
    pub(crate) fn open(image: &mut impl ByteSource, boot: RefsBoot) -> io::Result<Self> {
        let size = image.len();
        let mut read = |offset, bytes: &mut [u8]| image.read_at(offset, bytes);
        let volume = Volume::open(&mut read, boot.base, size)?;
        let free = match volume.free_space(&mut read) {
            Ok(Some((true, ranges))) => ranges,
            Ok(_) => Vec::new(),
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::InvalidData | io::ErrorKind::Unsupported
                ) =>
            {
                Vec::new()
            }
            Err(error) => return Err(error),
        };
        Ok(Self { boot, free, volume })
    }

    pub fn limit(&self) -> u64 {
        self.volume.base + self.volume.units * self.volume.unit
    }

    pub fn candidates(
        &self,
        image: &mut impl ByteSource,
        headers: impl Iterator<Item = u64>,
        hints: bool,
    ) -> io::Result<BTreeMap<u64, Candidates>> {
        let mut candidates: BTreeMap<_, _> = headers
            .map(|offset| (offset, Candidates::default()))
            .collect();
        if candidates.is_empty() {
            return Ok(candidates);
        }
        let mut read = |offset, bytes: &mut [u8]| image.read_unmapped_at(offset, bytes);
        let current = self.volume.current_files(&mut read)?;
        let history = hints
            .then(|| self.volume.file_history(&mut read, &current))
            .transpose()?;
        for (&offset, candidate) in &mut candidates {
            candidate.live = current.is_live(offset);
            if let Some(history) = &history {
                candidate.hints = history
                    .runlist_hint(&current, offset)
                    .into_iter()
                    .map(|(name, size, extents)| HostHint {
                        name,
                        size: Some(size),
                        extents: extents
                            .into_iter()
                            .filter_map(|(file, length, host)| Some((file, length, host?)))
                            .collect(),
                    })
                    .collect();
            }
        }
        Ok(candidates)
    }
}
