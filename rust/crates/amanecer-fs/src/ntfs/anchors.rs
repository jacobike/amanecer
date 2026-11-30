// SPDX-License-Identifier: GPL-3.0-or-later
//! Ordered NTFS guest evidence from a partially reconstructed volume.

use super::{deleted, volume, Record};
use crate::recovered::Reader;
use std::io;

const DATA: u32 = 0x80;
const INDEX_ALLOCATION: u32 = 0xa0;
const BITMAP: u32 = 0xb0;

#[derive(Clone, Copy)]
pub enum Metadata {
    Boot,
    BackupBoot,
    Mft(u64),
    MftMirror(u64),
    Index(u64),
}

impl Metadata {
    pub fn kind(self) -> &'static str {
        match self {
            Self::Boot => "boot",
            Self::BackupBoot => "boot-backup",
            Self::Mft(_) => "mft",
            Self::MftMirror(_) => "mftmirr",
            Self::Index(_) => "indx",
        }
    }

    pub fn read_len(self) -> usize {
        match self {
            Self::Boot | Self::BackupBoot => 512,
            Self::Mft(_) | Self::MftMirror(_) => 48,
            Self::Index(_) => 32,
        }
    }

    pub fn weight(self) -> f64 {
        match self {
            Self::Boot | Self::BackupBoot => 5.0,
            Self::Mft(_) => 1.0,
            Self::MftMirror(_) | Self::Index(_) => 2.0,
        }
    }

    pub fn search_key(self) -> Option<u64> {
        match self {
            Self::Mft(number) | Self::MftMirror(number) => Some(number),
            _ => None,
        }
    }

    /// A missing field after a matching marker cannot supply a verdict.
    pub fn matches(self, bytes: &[u8], boot_prefix: &[u8]) -> Option<bool> {
        match self {
            Self::Boot | Self::BackupBoot => Some(bytes[..bytes.len().min(80)] == *boot_prefix),
            Self::Mft(number) | Self::MftMirror(number) => {
                if !bytes.starts_with(b"FILE") {
                    return Some(false);
                }
                let field = u32::from_le_bytes(bytes.get(44..48)?.try_into().ok()?);
                Some(
                    u64::from(field) == number
                        || matches!(self, Self::Mft(n) if n >= 16 && field == 0),
                )
            }
            Self::Index(vcn) => {
                if !bytes.starts_with(b"INDX") {
                    return Some(false);
                }
                let field = u64::from_le_bytes(bytes.get(16..24)?.try_into().ok()?);
                Some(field == vcn)
            }
        }
    }
}

pub enum Evidence {
    Metadata(u64, Metadata),
    File {
        name: String,
        size: u64,
        extents: Vec<deleted::Extent>,
    },
}

/// File records use the metadata reader. Index bitmaps use the caller's guest reader.
impl volume::Volume {
    pub(crate) fn recorded_allocation(
        &self,
        mut read: &mut Reader<'_>,
    ) -> io::Result<Option<Vec<u8>>> {
        let clusters = self.boot.clusters();
        // NTFS has at most 2^32 clusters, 512 MiB of bitmap. A boot sector that claims more
        // is damaged, and no map is built for it.
        let Some(length) = usize::try_from(clusters.div_ceil(8))
            .ok()
            .filter(|&length| length <= 512 << 20)
        else {
            return Ok(None);
        };
        let mut bits = vec![0u8; length];
        let mut seen = 0;
        for number in 0..self.layout.record_count {
            let Some(record) = self
                .record(&mut read, number)?
                .filter(|record| record.flags & 1 != 0)
            else {
                continue;
            };
            seen += 1;
            for attr in record.attributes.iter().filter(|attr| !attr.resident) {
                for &(length, lcn) in &attr.runs {
                    // Clusters are counted from the volume's start, whatever its offset.
                    let Some(first) = lcn
                        .and_then(|lcn| deleted::run_start(0, lcn, self.layout.cluster))
                        .map(|start| start / self.layout.cluster)
                    else {
                        continue;
                    };
                    for c in first..clusters.min(first.saturating_add(length)) {
                        bits[c as usize / 8] |= 1 << (c % 8);
                    }
                }
            }
        }
        for c in 0..clusters.min(16) {
            bits[c as usize / 8] |= 1 << (c % 8);
        }
        Ok((seen > 16).then_some(bits))
    }

    pub fn guest_anchors(
        &self,
        mut read: &mut Reader<'_>,
        guest: &mut Reader<'_>,
        max_records: u64,
        mapped: &mut impl FnMut(u64, usize) -> io::Result<bool>,
    ) -> io::Result<Vec<Evidence>> {
        let base = self.layout.volume_offset;
        let cluster = self.layout.cluster;
        let boot = &self.boot;
        // A place the boot sector puts past what an offset reaches is on no disk, and gives
        // no anchor.
        let mut out = vec![Evidence::Metadata(base, Metadata::Boot)];
        if let Some(backup) = disk_offset(base, boot.total_sectors, boot.sector as u64) {
            out.push(Evidence::Metadata(backup, Metadata::BackupBoot));
        }
        let bitmap = self
            .mft_in_use(&mut read)?
            .filter(|bits| bits.iter().any(|&byte| byte != 0));
        let end = self.layout.record_count.min(max_records);
        for number in 0..end {
            if bitmap
                .as_ref()
                .is_some_and(|bits| !volume::bit(bits, number))
            {
                continue;
            }
            let Some(offset) = self.mft_offset(number) else {
                continue;
            };
            if number >= 16 && bitmap.is_none() && mapped(offset, 48)? {
                let mut signature = [0; 4];
                read(offset, &mut signature)?;
                if signature != *b"FILE" {
                    continue;
                }
            }
            out.push(Evidence::Metadata(offset, Metadata::Mft(number)));
        }
        let mirror = disk_offset(base, boot.mft_mirror_lcn, cluster);
        for number in 0..4 {
            if let Some(offset) =
                mirror.and_then(|mirror| disk_offset(mirror, number, boot.record_size as u64))
            {
                out.push(Evidence::Metadata(offset, Metadata::MftMirror(number)));
            }
        }

        for number in 0..end {
            let Some(record) = self
                .record(&mut read, number)?
                .filter(|record| record.flags & 1 != 0 && !record.torn)
            else {
                continue;
            };
            for attr in record.attributes.iter().filter(|attr| !attr.resident) {
                if attr.kind == INDEX_ALLOCATION && attr.name == "$I30" {
                    let extents = deleted::extents(&attr.runs, &self.layout);
                    // One bit for each index buffer the allocation can hold.
                    let buffers = extents
                        .last()
                        .map_or(0, |&(file, length, _)| file + length)
                        .min(attr.data_size)
                        .div_ceil(boot.index_size as u64);
                    let Some(used) = index_bitmap(self, &record, guest, buffers.div_ceil(8))?
                    else {
                        // More bits than are held in memory: this directory gives no anchors.
                        continue;
                    };
                    let bitmap = used.as_deref();
                    let divisor = cluster.min(boot.index_size as u64);
                    for (file, length, host) in extents {
                        let Some(host) = host else { continue };
                        let length = length.min(attr.data_size.saturating_sub(file));
                        for relative in (0..length).step_by(boot.index_size) {
                            let logical = file + relative;
                            if bitmap.is_none_or(|bits| {
                                volume::bit(bits, logical / boot.index_size as u64)
                            }) {
                                out.push(Evidence::Metadata(
                                    host + relative,
                                    Metadata::Index(logical / divisor),
                                ));
                            }
                        }
                    }
                } else if number >= 16
                    && attr.kind == DATA
                    && attr.name.is_empty()
                    && attr.flags & 0x4001 == 0
                {
                    let extents = deleted::extents(&attr.runs, &self.layout);
                    if extents
                        .iter()
                        .any(|&(offset, _, host)| offset == 0 && host.is_some())
                    {
                        let names = deleted::names(&record);
                        out.push(Evidence::File {
                            name: volume::best_guest_name(&names).to_owned(),
                            size: attr.data_size,
                            extents,
                        });
                    }
                }
            }
        }
        Ok(out)
    }
}

/// The first `needed` bytes of the directory's $I30 bitmap. `Some(None)` when it is absent,
/// empty or has a hole: every buffer is then taken as in use. `None` when more bytes are
/// needed than are held in memory.
fn index_bitmap(
    volume: &volume::Volume,
    record: &Record,
    guest: &mut Reader<'_>,
    needed: u64,
) -> io::Result<Option<Option<Vec<u8>>>> {
    let Some(attr) = record
        .attributes
        .iter()
        .find(|attr| attr.kind == BITMAP && attr.name == "$I30")
    else {
        return Ok(Some(None));
    };
    if attr.resident {
        return Ok(Some((!attr.value.is_empty()).then(|| attr.value.clone())));
    }
    let extents = deleted::extents(&attr.runs, &volume.layout);
    if extents.iter().any(|(_, _, host)| host.is_none()) {
        return Ok(Some(None));
    }
    let mut bits = Vec::new();
    let mut empty = true;
    for (file, length, host) in extents {
        let length = length.min(attr.data_size.saturating_sub(file));
        empty &= length == 0;
        // Bits past the last index buffer are never looked at.
        let length = length.min(needed.saturating_sub(file));
        if length == 0 {
            continue;
        }
        if file + length > 64 << 20 {
            return Ok(None);
        }
        bits.resize((file + length) as usize, 0);
        guest(
            host.expect("sparse bitmaps were excluded"),
            &mut bits[file as usize..],
        )?;
    }
    Ok(Some((!empty).then_some(bits)))
}

fn disk_offset(base: u64, units: u64, size: u64) -> Option<u64> {
    units
        .checked_mul(size)
        .and_then(|value| base.checked_add(value))
}

#[cfg(test)]
mod tests {
    use super::super::fixture::*;
    use super::{volume::Volume, Evidence, Metadata};

    fn metadata(disk: &[u8]) -> Vec<(u64, Metadata)> {
        let opened = Volume::open(&mut read(disk), 0).unwrap();
        opened
            .guest_anchors(&mut read(disk), &mut read(disk), 100, &mut |_, _| Ok(false))
            .unwrap()
            .into_iter()
            .filter_map(|evidence| match evidence {
                Evidence::Metadata(offset, kind) => Some((offset, kind)),
                Evidence::File { .. } => None,
            })
            .collect()
    }

    #[test]
    fn places_past_all_offsets_give_no_anchor() {
        let found = metadata(&volume(&boot(u64::MAX, 4, u64::MAX), &[]));
        let count = |kind| found.iter().filter(|(_, at)| at.kind() == kind).count();
        assert_eq!(
            ["boot", "boot-backup", "mft", "mftmirr"].map(count),
            [1, 0, 64, 0]
        );
        let found = metadata(&volume(&boot(2048, 4, 2), &[]));
        let count = |kind| found.iter().filter(|(_, at)| at.kind() == kind).count();
        assert_eq!(
            ["boot", "boot-backup", "mft", "mftmirr"].map(count),
            [1, 1, 64, 4]
        );
    }

    #[test]
    fn index_bitmap_is_read_as_far_as_the_index_goes() {
        let directory = |number, index: &[u8], size, bitmap: &[u8]| {
            let attrs = [
                name("dir"),
                nonresident(AT_INDEX, "$I30", 0, size, index, 0, 0),
                nonresident(AT_BITMAP, "$I30", 0, u64::MAX, bitmap, 0, 0),
            ];
            (number, record(number, 3, 0, &attrs))
        };
        // Two index buffers, and a bitmap whose stale runs and size claim four gigabytes.
        let small = directory(16, &[0x11, 2, 20], 8192, &pair(1 << 20, 4, Some((30, 1))));
        // An index that claims more buffers than a bitmap held in memory can mark.
        let vast = directory(
            17,
            &pair(1 << 40, 6, Some((40, 1))),
            u64::MAX,
            &pair(1 << 40, 6, Some((30, 1))),
        );
        let mut disk = volume(&boot(2048, 4, 2), &[small, vast]);
        disk[30 * 4096] = 0b10;
        let indexes: Vec<_> = metadata(&disk)
            .into_iter()
            .filter_map(|(offset, kind)| match kind {
                Metadata::Index(vcn) => Some((offset, vcn)),
                _ => None,
            })
            .collect();
        assert_eq!(indexes, vec![(21 * 4096, 1)]);
    }

    #[test]
    fn records_mark_a_volume_larger_than_two_terabytes() {
        let mut records: Vec<_> = (16..36)
            .map(|number| {
                let pairs = pair(1, 1, Some((i128::from(number) + 100, 2)));
                let data = nonresident(AT_DATA, "", 0, 4096, &pairs, 0, 0);
                (number, record(number, 1, 0, &[data]))
            })
            .collect();
        for (number, lcn) in [(40, -3), (41, 1 << 60)] {
            let pairs = pair(4, 1, Some((lcn, 8)));
            let data = nonresident(AT_DATA, "", 0, 4096, &pairs, 0, 0);
            records.push((number, record(number, 1, 0, &[data])));
        }
        let disk = volume(&boot(8 << 30, 4, 2), &records);
        let opened = Volume::open(&mut read(&disk), 0).unwrap();
        let bits = opened
            .recorded_allocation(&mut read(&disk))
            .unwrap()
            .unwrap();
        assert_eq!(bits.len(), 128 << 20);
        let marked: Vec<_> = (0..200)
            .filter(|&cluster| super::volume::bit(&bits, cluster))
            .collect();
        assert_eq!(marked, (0..20).chain(116..136).collect::<Vec<_>>());
        // More clusters than NTFS has: no map.
        let disk = volume(&boot(u64::MAX, 4, 2), &records);
        let opened = Volume::open(&mut read(&disk), 0).unwrap();
        assert!(opened
            .recorded_allocation(&mut read(&disk))
            .unwrap()
            .is_none());
    }

    #[test]
    fn record_and_index_match_only_reference_identifiers() {
        let mut file = [0; 48];
        file[..4].copy_from_slice(b"FILE");
        assert_eq!(Metadata::Mft(16).matches(&file, b""), Some(true));
        assert_eq!(Metadata::Mft(7).matches(&file, b""), Some(false));
        assert_eq!(Metadata::MftMirror(16).matches(&file, b""), Some(false));
        assert_eq!(Metadata::Mft(0).matches(b"FILE", b""), None);
        file[44..].copy_from_slice(&72u32.to_le_bytes());
        assert_eq!(Metadata::Mft(72).matches(&file, b""), Some(true));
        assert_eq!(Metadata::Mft(71).matches(&file, b""), Some(false));
        let mut index = [0; 32];
        index[..4].copy_from_slice(b"INDX");
        index[16..24].copy_from_slice(&u64::MAX.to_le_bytes());
        assert_eq!(Metadata::Index(u64::MAX).matches(&index, b""), Some(true));
        assert_eq!(Metadata::Index(35).matches(&index, b""), Some(false));
        assert_eq!(Metadata::Index(0).matches(&index[..23], b""), None);
    }
}
