// SPDX-License-Identifier: GPL-3.0-or-later
//! Host NTFS allocation, live containment and surviving deleted file records.

use super::{
    deleted,
    volume::{self, Boot, Volume},
};
use crate::placement::HostHint;
use amanecer_io::ByteSource;
use std::{collections::BTreeMap, io};

pub struct NtfsHost {
    volume: Volume,
    pub cluster: u64,
    pub limit: u64,
    pub free: Vec<(u64, u64)>,
}

#[derive(Default)]
pub struct Candidates {
    pub live: bool,
    pub hints: Vec<HostHint>,
}

impl NtfsHost {
    pub fn base(&self) -> u64 {
        self.volume.layout.volume_offset
    }

    pub fn volume_size(&self) -> u64 {
        self.volume
            .boot
            .total_sectors
            .saturating_mul(self.volume.boot.sector as u64)
    }

    pub fn open(image: &mut impl ByteSource, selected: Option<u64>) -> io::Result<Option<Self>> {
        let Some(volume) = locate(image, selected)? else {
            return Ok(None);
        };
        let mut host = Self::with_geometry(volume);
        let cluster = host.cluster;
        let base = host.base();
        let clusters = host.volume.boot.clusters();
        if let Some(allocation) = host
            .volume
            .allocation(&mut |offset, bytes| image.read_at(offset, bytes))?
        {
            // A damaged boot sector can claim more clusters than offsets reach: free space
            // ends where they do.
            let mut free = |start: u64, end: u64| {
                let from = base.saturating_add(start.saturating_mul(cluster));
                let length = (end - start).saturating_mul(cluster).min(u64::MAX - from);
                if length != 0 {
                    host.free.push((from, length));
                }
            };
            let known = clusters.min(allocation.bits.len() as u64 * 8);
            let mut first = None;
            for i in 0..known {
                if !volume::bit(&allocation.bits, i) {
                    first.get_or_insert(i);
                } else if let Some(start) = first.take() {
                    free(start, i);
                }
            }
            if let Some(start) = first.or((known < clusters).then_some(known)) {
                free(start, clusters);
            }
        }
        Ok(Some(host))
    }

    /// Open a historical view from its own primary NTFS boot. Shadow recovery
    /// only needs the historical MFT and geometry, so it does not read $Bitmap.
    pub fn open_shadow(image: &mut impl ByteSource, base: u64) -> io::Result<Option<Self>> {
        let volume = match Volume::open(&mut |offset, bytes| image.read_at(offset, bytes), base) {
            Ok(volume) => volume,
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::InvalidData | io::ErrorKind::Unsupported
                ) =>
            {
                return Ok(None)
            }
            Err(error) => return Err(error),
        };
        Ok(Some(Self::with_geometry(volume)))
    }

    fn with_geometry(volume: Volume) -> Self {
        let cluster = volume.layout.cluster;
        let clusters = volume.boot.clusters();
        // A damaged boot sector can claim a volume that ends past what offsets reach: it
        // then sets no limit short of that.
        let limit = volume
            .layout
            .volume_offset
            .saturating_add(clusters.saturating_mul(cluster));
        Self {
            volume,
            cluster,
            limit,
            free: Vec::new(),
        }
    }

    /// Report matching records in MFT order, indexed by their container header.
    pub fn candidates(
        &self,
        image: &mut impl ByteSource,
        headers: impl Iterator<Item = u64>,
        hints: bool,
    ) -> io::Result<BTreeMap<u64, Candidates>> {
        let mut requested: BTreeMap<_, _> = headers
            .map(|offset| (offset, Candidates::default()))
            .collect();
        if requested.is_empty() {
            return Ok(requested);
        }
        let mut read = |offset, bytes: &mut [u8]| image.read_unmapped_at(offset, bytes);
        let mut pending = requested.len();
        for number in 0..self.volume.layout.record_count.min(2_000_000) {
            let Some(record) = self
                .volume
                .record(&mut read, number)?
                .filter(|record| record.flags & 2 == 0)
            else {
                continue;
            };
            if !hints && record.flags & 1 == 0 {
                continue;
            }
            let Some(data) = record
                .attributes
                .iter()
                .find(|attr| attr.kind == 0x80 && attr.name.is_empty())
            else {
                continue;
            };
            if data.resident || data.runs.is_empty() {
                continue;
            }
            let mut extents = deleted::extents(&data.runs, &self.volume.layout);
            let Some((_, _, Some(header))) = extents.first().copied() else {
                continue;
            };
            let Some(cases) = requested.get_mut(&header) else {
                continue;
            };
            if record.flags & 1 != 0 && !cases.live {
                cases.live = true;
                pending -= 1;
                if !hints && pending == 0 {
                    break;
                }
            }
            if hints {
                let name = volume::best_guest_name(&deleted::names(&record)).to_owned();
                let size = data.data_size;
                let extents = extents
                    .drain(..)
                    .filter_map(|(file, len, host)| {
                        let host = host?;
                        (file < size).then(|| (file, len.min(size - file), host))
                    })
                    .collect();
                cases.hints.push(HostHint {
                    name,
                    size: Some(size),
                    extents,
                });
            }
        }
        Ok(requested)
    }
}

pub(crate) fn locate(
    image: &mut impl ByteSource,
    selected: Option<u64>,
) -> io::Result<Option<Volume>> {
    let size = image.len();
    let mut bytes = [0; 512];
    let bases = if let Some(base) = selected {
        vec![base]
    } else {
        image.read_at(0, &mut bytes)?;
        if bytes[510..512] == *b"\x55\xaa" && Boot::parse(&bytes).is_none() {
            let parts = crate::partitions(image)?.partitions;
            let starts: Vec<_> = parts
                .into_iter()
                .filter(|part| {
                    matches!(part.kind.as_str(), "0x07" | "0x27" | "basic data")
                        && part.offset < size
                })
                .map(|part| part.offset)
                .collect();
            if starts.is_empty() {
                vec![0]
            } else {
                starts
            }
        } else {
            vec![0]
        }
    };
    let mut read = |offset, bytes: &mut [u8]| image.read_at(offset, bytes);
    for base in bases {
        if let Ok(volume) = Volume::open(&mut read, base) {
            return Ok(Some(volume));
        }
    }
    if let Some(last) = size.checked_sub(512) {
        read(last, &mut bytes)?;
        if let Some(boot) = Boot::parse(&bytes) {
            if let Some(base) = boot
                .total_sectors
                .checked_mul(boot.sector as u64)
                .and_then(|length| last.checked_sub(length))
            {
                return Ok(Volume::open_with_boot(&mut read, base, boot).ok());
            }
        }
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::super::fixture::*;
    use super::*;

    struct Disk(Vec<u8>);

    impl ByteSource for Disk {
        fn len(&self) -> u64 {
            self.0.len() as u64
        }

        fn read_at(&mut self, offset: u64, out: &mut [u8]) -> io::Result<()> {
            let mut reader = read(&self.0);
            reader(offset, out)
        }
    }

    fn file(number: u32, flags: u16, text: &str, pairs: &[u8]) -> (u32, Vec<u8>) {
        let data = nonresident(AT_DATA, "", 0, 3 * CLUSTER, pairs, 0, 0);
        (number, record(number, flags, 0, &[name(text), data]))
    }

    #[test]
    fn a_volume_claimed_past_all_offsets_is_still_the_host() {
        // Every cluster but the last of the first 256 is marked in use.
        let mut bitmap = vec![0xff; 32];
        bitmap[31] = 0x7f;
        let records = [(6, record(6, 1, 0, &[resident(AT_DATA, "", &bitmap)]))];
        let mut image = Disk(volume(&boot(u64::MAX, 4, 2), &records));
        let host = NtfsHost::open(&mut image, None).unwrap().unwrap();
        assert_eq!(host.limit, u64::MAX);
        assert_eq!(host.volume_size(), u64::MAX);
        let start = 255 * CLUSTER;
        assert_eq!(host.free, vec![(start, u64::MAX - start)]);
    }

    #[test]
    fn stale_runs_do_not_end_the_search_for_candidates() {
        let header = 40 * CLUSTER;
        let gone = [
            pair(1, 1, Some((40, 1))),
            pair(1, 1, Some((-80, 1))),
            pair(1 << 70, 9, Some((90, 1))),
        ]
        .concat();
        let records = [
            file(16, 0, "gone.vhd", &gone),
            file(17, 1, "astray.vhd", &pair(1, 1, Some((-3, 1)))),
            file(18, 1, "wide.vhd", &pair(3, 9, Some((40, 9)))),
            file(19, 0, "far.vhd", &pair(1, 1, Some((1 << 62, 8)))),
        ];
        let mut image = Disk(volume(&boot(2048, 4, 2), &records));
        let host = NtfsHost::open(&mut image, None).unwrap().unwrap();
        let found = host
            .candidates(&mut image, [header].into_iter(), true)
            .unwrap();
        let cases = &found[&header];
        assert!(cases.live);
        let hints: Vec<_> = cases
            .hints
            .iter()
            .map(|hint| (hint.name.as_str(), hint.extents.clone()))
            .collect();
        assert_eq!(
            hints,
            vec![
                (
                    "gone.vhd",
                    vec![(0, 4096, header), (8192, 4096, 50 * CLUSTER)]
                ),
                ("wide.vhd", vec![(0, 3 * 4096, header)]),
            ],
        );
    }
}
