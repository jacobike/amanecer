// SPDX-License-Identifier: GPL-3.0-or-later
//! Locate the MFT and read metadata that may span extension records.

use super::{
    deleted::{self, Extent, Geometry},
    parse_record, u16_at, u32_at, u64_at, utf16_lossy, Attribute, Record,
};
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    io,
};

const MFT_REF_MASK: u64 = 0x0000_ffff_ffff_ffff;
const ATTRIBUTE_LIST: u32 = 0x20;
const DATA: u32 = 0x80;
const BITMAP: u32 = 0xb0;

pub struct Boot {
    pub sector: usize,
    pub sectors_per_cluster: u64,
    pub total_sectors: u64,
    pub mft_lcn: u64,
    pub mft_mirror_lcn: u64,
    pub record_size: usize,
    pub index_size: usize,
}

impl Boot {
    pub fn parse(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < 512 || bytes[3..11] != *b"NTFS    " || bytes[510..512] != *b"\x55\xaa" {
            return None;
        }
        let sector = usize::from(u16_at(bytes, 11));
        if !matches!(sector, 512 | 1024 | 2048 | 4096) {
            return None;
        }
        let sectors_per_cluster = match bytes[13] {
            0 => return None,
            n @ 1..=128 => u64::from(n),
            n => 1u64.checked_shl(256 - u32::from(n))?,
        };
        let cluster = sectors_per_cluster.checked_mul(sector as u64)?;
        let length = |n: u8| match n {
            0 => 1,
            n @ 1..=127 => cluster.saturating_mul(u64::from(n)),
            n => 1u64.checked_shl(256 - u32::from(n)).unwrap_or(0),
        };
        let (record_size, index_size) = (length(bytes[64]), length(bytes[68]));
        if cluster > 1 << 24
            || !(256..=65536).contains(&record_size)
            || !record_size.is_power_of_two()
            || !(256..=1 << 20).contains(&index_size)
        {
            return None;
        }
        Some(Self {
            sector,
            sectors_per_cluster,
            total_sectors: u64_at(bytes, 40),
            mft_lcn: u64_at(bytes, 48),
            mft_mirror_lcn: u64_at(bytes, 56),
            record_size: record_size as usize,
            index_size: index_size as usize,
        })
    }

    pub fn clusters(&self) -> u64 {
        self.total_sectors / self.sectors_per_cluster
    }
}

pub struct Volume {
    pub boot: Boot,
    pub layout: Geometry,
    mft: Vec<(u64, Option<i64>)>,
    extents: Vec<Extent>,
    max_records: u64,
}

pub struct Allocation {
    pub clusters: u64,
    pub unit: u64,
    pub bits: Vec<u8>,
}

pub use crate::recovered::GuestFile;

impl Volume {
    pub fn open(
        read: &mut (impl FnMut(u64, &mut [u8]) -> io::Result<()> + ?Sized),
        offset: u64,
    ) -> io::Result<Self> {
        let mut bytes = [0; 512];
        read(offset, &mut bytes)?;
        let boot = Boot::parse(&bytes).ok_or_else(unsupported)?;
        Self::open_with_boot(read, offset, boot)
    }

    pub(crate) fn open_with_boot(
        read: &mut (impl FnMut(u64, &mut [u8]) -> io::Result<()> + ?Sized),
        offset: u64,
        boot: Boot,
    ) -> io::Result<Self> {
        // A damaged boot sector can claim any size and any place for the MFT. The counts are
        // held at what 64 bits express; a first record that no offset reaches is not there.
        let cluster = boot.sector as u64 * boot.sectors_per_cluster;
        let records = |bytes: u128| u64::try_from(bytes / boot.record_size as u128);
        let max_records = records(u128::from(boot.total_sectors) * boot.sector as u128)
            .unwrap_or(u64::MAX)
            .max(16);
        let mft_lcn = i64::try_from(boot.mft_lcn).unwrap_or(i64::MAX);
        let record = match deleted::run_start(offset, mft_lcn, cluster) {
            Some(first) => {
                let mut record = vec![0; boot.record_size];
                read(first, &mut record)?;
                parse_record(&record, boot.sector).ok().flatten()
            }
            None => None,
        };
        let mft = if let Some(data) = record.as_ref().and_then(|record| data(record)) {
            data.runs.clone()
        } else {
            vec![(16, Some(mft_lcn))]
        };
        let clusters = mft.iter().fold(0u128, |sum, &(n, _)| sum + u128::from(n));
        let record_count = records(clusters.saturating_mul(cluster.into()))
            .unwrap_or(u64::MAX)
            .min(max_records);
        let layout = Geometry {
            volume_offset: offset,
            cluster,
            record_size: boot.record_size,
            index_size: boot.index_size,
            sector: boot.sector,
            record_count,
        };
        let extents = deleted::extents(&mft, &layout);
        Ok(Self {
            boot,
            layout,
            mft,
            extents,
            max_records,
        })
    }

    pub fn discover_deleted(
        &self,
        read: &mut impl FnMut(u64, &mut [u8]) -> io::Result<()>,
    ) -> io::Result<Vec<deleted::Deleted>> {
        let used = self.mft_in_use(read)?;
        deleted::discover(read, &self.layout, &self.mft, used.as_deref())
    }

    pub fn guest_files(
        &self,
        read: &mut impl FnMut(u64, &mut [u8]) -> io::Result<()>,
    ) -> io::Result<Vec<GuestFile>> {
        let bitmap = self
            .mft_in_use(read)?
            .filter(|bits| bits.iter().any(|&byte| byte != 0));
        let mut names = BTreeMap::new();
        for number in (0..16).filter(|&number| number != 5) {
            if let Some(record) = self
                .record(read, number)?
                .filter(|record| record.flags & 3 == 3)
            {
                insert_name(&mut names, number, &record);
            }
        }
        let mut records = BTreeMap::new();
        let end = bitmap
            .as_ref()
            .map_or(self.layout.record_count, |bytes| bytes.len() as u64 * 8);
        for number in
            (16..end).filter(|&number| bitmap.as_ref().is_none_or(|bytes| bit(bytes, number)))
        {
            let Some(record) = self.record(read, number)?.filter(|record| {
                record.flags & 1 == 1 && !record.torn && record.base_reference == 0
            }) else {
                continue;
            };
            let fallback = insert_name(&mut names, number, &record);
            if record.flags & 2 == 0 {
                records.insert(number, (record, fallback));
            }
        }
        let mut paths = HashMap::new();
        let mut out = Vec::new();
        for (number, (record, fallback)) in records {
            let Some(attr) = data(&record) else { continue };
            let path = guest_path(&names, &mut paths, number, 0);
            let path = if path.is_empty() { fallback } else { path };
            let (resident, extents, codec) = if attr.resident {
                let bytes = attr.value[..attr.value.len().min(attr.data_size as usize)].to_vec();
                (Some(bytes), Vec::new(), None)
            } else {
                let codec = if attr.flags & 1 != 0 && attr.unit != 0 {
                    // The unit field of a damaged record can ask for a unit past 64 bits:
                    // `u64::MAX` stands for one larger than any file.
                    let unit = 1u64
                        .checked_shl(u32::from(attr.unit))
                        .and_then(|count| self.layout.cluster.checked_mul(count))
                        .unwrap_or(u64::MAX);
                    Some(("lznt1", unit))
                } else if attr.flags & 0x4000 != 0 {
                    Some(("efs", 0))
                } else {
                    None
                };
                (None, deleted::extents(&attr.runs, &self.layout), codec)
            };
            out.push(GuestFile {
                path,
                size: attr.data_size,
                extents,
                resident,
                codec,
            });
        }
        Ok(out)
    }

    pub fn allocation(
        &self,
        read: &mut impl FnMut(u64, &mut [u8]) -> io::Result<()>,
    ) -> io::Result<Option<Allocation>> {
        let Some(bits) = self.allocation_bitmap(read)? else {
            return Ok(None);
        };
        let clusters = self.boot.clusters();
        let mut checked = false;
        for number in 0..12 {
            let Some(record) = self.record(read, number)? else {
                continue;
            };
            for attr in record.attributes.iter().filter(|attr| !attr.resident) {
                for &(length, lcn) in &attr.runs {
                    let Some(lcn) = lcn else { continue };
                    // A system file placed before the volume, or reaching past any bitmap,
                    // is not one this bitmap marks.
                    let Some(end) = u64::try_from(lcn)
                        .ok()
                        .and_then(|first| first.checked_add(length))
                    else {
                        return Ok(None);
                    };
                    let first = end - length;
                    for cluster in (first..end).step_by((length / 16).max(1) as usize) {
                        checked = true;
                        if !bit(&bits, cluster) {
                            return Ok(None);
                        }
                    }
                }
            }
        }
        Ok(checked.then_some(Allocation {
            clusters,
            unit: self.layout.cluster,
            bits,
        }))
    }

    pub(crate) fn allocation_bitmap(
        &self,
        read: &mut impl FnMut(u64, &mut [u8]) -> io::Result<()>,
    ) -> io::Result<Option<Vec<u8>>> {
        let rec = self.record(read, 6)?;
        let Some(attr) = rec.as_ref().and_then(data) else {
            return Ok(None);
        };
        // A final on-disk cluster may include padding bits, which system records
        // can reference. Preserve the allocated data length of the bitmap.
        let length = if attr.resident {
            attr.value.len() as u64
        } else {
            let stored = attr
                .runs
                .iter()
                .fold(0u128, |sum, &(n, _)| sum + u128::from(n))
                .saturating_mul(self.layout.cluster.into());
            let (limit, complete) = bitmap_limit(self.boot.clusters(), self.layout.cluster);
            if stored > u128::from(limit) && !complete {
                // More than is held in memory, for a volume that needs more: clusters past
                // the part read would pass for free.
                return Ok(None);
            }
            stored.min(limit.into()) as u64
        };
        self.read_attribute(read, attr, length).map(Some)
    }

    pub(super) fn mft_in_use(
        &self,
        read: &mut impl FnMut(u64, &mut [u8]) -> io::Result<()>,
    ) -> io::Result<Option<Vec<u8>>> {
        let rec = self.record(read, 0)?;
        let Some(attr) = rec
            .as_ref()
            .and_then(|rec| rec.attributes.iter().find(|attr| attr.kind == BITMAP))
        else {
            return Ok(None);
        };
        // The size field and the boot sector can both be stale: no more is read than the
        // runs hold. Past the limit the bitmap counts as unreadable, and the records' own
        // flags decide.
        let held = attr
            .runs
            .iter()
            .fold(0u128, |sum, &(n, _)| sum + u128::from(n))
            .saturating_mul(self.layout.cluster.into());
        let cap = attr.data_size.min(self.max_records / 8 + 1);
        let cap = u128::from(cap).min(held) as u64;
        if !attr.resident && cap > 64 << 20 {
            return Ok(None);
        }
        self.read_attribute(read, attr, cap).map(Some)
    }

    /// Where record `number` lies on the disk, if the MFT's runs reach it.
    pub(super) fn mft_offset(&self, number: u64) -> Option<u64> {
        let byte = number.checked_mul(self.layout.record_size as u64)?;
        self.extents.iter().find_map(|&(logical, length, source)| {
            let within = byte.checked_sub(logical)?;
            (within < length)
                .then(|| source.and_then(|source| source.checked_add(within)))
                .flatten()
        })
    }

    fn raw_record(
        &self,
        read: &mut impl FnMut(u64, &mut [u8]) -> io::Result<()>,
        number: u64,
    ) -> io::Result<Option<Record>> {
        let Some(offset) = self.mft_offset(number) else {
            return Ok(None);
        };
        let mut bytes = vec![0; self.layout.record_size];
        read(offset, &mut bytes)?;
        Ok(parse_record(&bytes, self.layout.sector).ok().flatten())
    }

    pub(super) fn record(
        &self,
        read: &mut impl FnMut(u64, &mut [u8]) -> io::Result<()>,
        number: u64,
    ) -> io::Result<Option<Record>> {
        let Some(mut record) = self.raw_record(read, number)? else {
            return Ok(None);
        };
        let Some(attr) = record
            .attributes
            .iter()
            .find(|attr| attr.kind == ATTRIBUTE_LIST)
            .filter(|_| record.base_reference == 0)
        else {
            return Ok(Some(record));
        };
        let raw = self.read_attribute(read, attr, attr.data_size.min(1 << 20))?;
        let mut offset = 0;
        let mut lookup = HashMap::new();
        let mut groups = Vec::<BTreeMap<u64, Option<Attribute>>>::new();
        let mut group_indices = HashMap::new();
        while raw.len().saturating_sub(offset) >= 26 {
            let n = usize::from(u16_at(&raw, offset + 4));
            if n < 26 || n > raw.len() - offset {
                break;
            }
            let kind = u32_at(&raw, offset);
            let vcn = u64_at(&raw, offset + 8);
            let reference = u64_at(&raw, offset + 16) & MFT_REF_MASK;
            let at = offset + usize::from(raw[offset + 7]);
            let end = at + 2 * usize::from(raw[offset + 6]);
            let name = utf16_lossy(raw.get(at..end.min(raw.len())).unwrap_or_default());
            offset += n;
            let target = if reference == number {
                Some(&record)
            } else {
                if let std::collections::hash_map::Entry::Vacant(entry) = lookup.entry(reference) {
                    let value = self
                        .raw_record(read, reference)?
                        .filter(|item| item.base_reference == number && !item.torn);
                    entry.insert(value);
                }
                lookup[&reference].as_ref()
            };
            let segment = target.and_then(|target| {
                target.attributes.iter().find(|a| {
                    a.kind == kind && a.name == name && (a.resident || a.start_vcn == vcn)
                })
            });
            if segment.is_none() && target.is_some() {
                continue;
            }
            let group = group_indices.entry((kind, name)).or_insert_with(|| {
                groups.push(BTreeMap::new());
                groups.len() - 1
            });
            groups[*group].insert(vcn, segment.cloned());
        }
        let mut resolved = record
            .attributes
            .iter()
            .filter(|attr| attr.kind == ATTRIBUTE_LIST)
            .cloned()
            .collect::<Vec<_>>();
        for group in groups {
            let Some(first) = group.get(&0).and_then(Option::as_ref) else {
                continue;
            };
            let mut full = first.clone();
            if !full.resident {
                full.runs.clear();
                // Stale run lengths can add up past 64 bits.
                let mut at = 0u128;
                for (&vcn, attr) in &group {
                    let Some(attr) = attr.as_ref().filter(|attr| !attr.resident) else {
                        continue;
                    };
                    if u128::from(vcn) > at {
                        full.runs.push(((u128::from(vcn) - at) as u64, None));
                        at = vcn.into();
                    }
                    at = attr
                        .runs
                        .iter()
                        .fold(at, |sum, &(n, _)| sum + u128::from(n));
                    full.runs.extend_from_slice(&attr.runs);
                }
            }
            resolved.push(full);
        }
        let named: HashSet<_> = resolved
            .iter()
            .map(|attr| (attr.kind, attr.name.as_str()))
            .collect();
        let unlisted = record
            .attributes
            .into_iter()
            .filter(|attr| !named.contains(&(attr.kind, attr.name.as_str())))
            .collect::<Vec<_>>();
        resolved.extend(unlisted);
        record.attributes = resolved;
        Ok(Some(record))
    }

    fn read_attribute(
        &self,
        read: &mut impl FnMut(u64, &mut [u8]) -> io::Result<()>,
        attr: &Attribute,
        limit: u64,
    ) -> io::Result<Vec<u8>> {
        if attr.resident {
            return Ok(attr.value.clone());
        }
        let mut out = Vec::new();
        let limit = usize::try_from(limit).unwrap_or(usize::MAX);
        for (_, length, source) in deleted::extents(&attr.runs, &self.layout) {
            let mut need = (length.min((limit - out.len()) as u64)) as usize;
            let mut source = source;
            while need != 0 {
                let step = need.min(4 << 20);
                let at = out.len();
                out.resize(at + step, 0);
                if let Some(offset) = source {
                    read(offset, &mut out[at..])?;
                    // An extent ends at or before `u64::MAX` on the disk.
                    source = Some(offset + step as u64);
                }
                need -= step;
            }
        }
        Ok(out)
    }
}

/// How many bytes of $Bitmap are held in memory, and whether that covers every cluster of
/// the volume. NTFS has at most 2^32 clusters, 512 MiB of bitmap; a boot sector or runs that
/// claim more are damaged.
fn bitmap_limit(clusters: u64, cluster: u64) -> (u64, bool) {
    let needed = clusters.div_ceil(8);
    let limit = needed
        .min(512 << 20)
        .next_multiple_of(cluster)
        .max(256 << 20);
    (limit, needed <= limit)
}

fn data(record: &Record) -> Option<&Attribute> {
    record
        .attributes
        .iter()
        .find(|attr| attr.kind == DATA && attr.name.is_empty())
}

fn insert_name(names: &mut BTreeMap<u64, (u64, String)>, number: u64, record: &Record) -> String {
    let attrs = deleted::names(record);
    if let Some(name) = attrs
        .iter()
        .find(|name| !dos_alias(&name.text))
        .or_else(|| attrs.first())
    {
        names.insert(number, (name.parent, name.text.clone()));
    }
    best_guest_name(&attrs).to_owned()
}

pub(super) fn best_guest_name(attrs: &[deleted::Name]) -> &str {
    attrs
        .iter()
        .rev()
        .max_by_key(|name| (!dos_alias(&name.text), name.text.chars().count()))
        .map_or("", |name| name.text.as_str())
}

fn dos_alias(text: &str) -> bool {
    text.contains('~') && text.chars().count() <= 12
}

fn guest_path(
    names: &BTreeMap<u64, (u64, String)>,
    paths: &mut HashMap<u64, String>,
    number: u64,
    depth: u8,
) -> String {
    if let Some(path) = paths.get(&number) {
        return path.clone();
    }
    let Some((parent, name)) = names.get(&number).filter(|_| number != 5 && depth <= 64) else {
        return String::new();
    };
    let path = if *parent == number {
        name.clone()
    } else {
        format!("{}/{name}", guest_path(names, paths, *parent, depth + 1))
    };
    paths.insert(number, path.clone());
    path
}

pub(super) fn bit(bytes: &[u8], index: u64) -> bool {
    usize::try_from(index / 8)
        .ok()
        .and_then(|at| bytes.get(at))
        .is_some_and(|value| value & (1 << (index % 8)) != 0)
}

fn unsupported() -> io::Error {
    io::Error::new(
        io::ErrorKind::Unsupported,
        "NTFS volume exceeds native compatibility bounds",
    )
}

#[cfg(test)]
mod tests {
    use super::super::fixture::*;
    use super::*;

    #[test]
    fn boot_fields_past_64_bits_of_bytes_open_the_volume() {
        let disk = volume(&boot(u64::MAX, u64::MAX, u64::MAX), &[]);
        let mut reader = read(&disk);
        let opened = Volume::open(&mut reader, 0).unwrap();
        // The first record is nowhere, so the MFT is taken as sixteen clusters, also nowhere.
        assert_eq!(opened.layout.record_count, 64);
        assert_eq!(opened.mft_offset(0), None);
        assert!(opened.discover_deleted(&mut reader).unwrap().is_empty());
        assert!(opened.guest_files(&mut reader).unwrap().is_empty());
        assert!(opened.allocation(&mut reader).unwrap().is_none());

        let disk = volume(&boot(u64::MAX, 4, 2), &[]);
        let opened = Volume::open(&mut read(&disk), 0).unwrap();
        assert_eq!(opened.layout.record_count, 64);
        assert_eq!(opened.max_records, u64::MAX / 2);
        assert_eq!(opened.mft_offset(3), Some(MFT + 3 * RECORD as u64));
        assert_eq!(opened.mft_offset(64), None);
        assert_eq!(opened.mft_offset(u64::MAX), None);
    }

    #[test]
    fn bitmap_is_held_as_far_as_a_volume_can_need() {
        assert_eq!(bitmap_limit(1 << 20, 4096), (256 << 20, true));
        assert_eq!(bitmap_limit(1 << 32, 4096), (512 << 20, true));
        assert_eq!(bitmap_limit((1 << 32) - 1, 65536), (512 << 20, true));
        assert_eq!(bitmap_limit((1 << 32) + 1, 4096), (512 << 20, false));
        assert_eq!(bitmap_limit(u64::MAX, 1 << 24), (512 << 20, false));
    }

    /// A volume whose `$Bitmap` has the runs given, with cluster 30 holding set bits.
    fn with_bitmap(boot: &[u8], pairs: &[u8], extra: &[(u32, Vec<u8>)]) -> Vec<u8> {
        let bitmap = nonresident(AT_DATA, "", 0, 4096, pairs, 0, 0);
        let mut records = vec![(6, record(6, 1, 0, &[bitmap]))];
        records.extend_from_slice(extra);
        let mut disk = volume(boot, &records);
        disk[30 * 4096..31 * 4096].fill(0xff);
        disk
    }

    #[test]
    fn system_file_outside_the_volume_makes_the_bitmap_untrusted() {
        let disk = with_bitmap(&boot(2048, 4, 2), &[0x11, 1, 30], &[]);
        let mut reader = read(&disk);
        let opened = Volume::open(&mut reader, 0).unwrap();
        let allocation = opened.allocation(&mut reader).unwrap().unwrap();
        assert_eq!((allocation.clusters, allocation.bits.len()), (256, 4096));
        for pairs in [
            pair(4, 1, Some((-5, 1))),
            pair(4, 1, Some((-(1 << 40), 6))),
            pair(u64::MAX.into(), 8, Some((9, 1))),
            pair(1 << 64, 9, Some((9, 1))),
        ] {
            let stray = nonresident(AT_DATA, "", 0, 4096, &pairs, 0, 0);
            let extra = [(9, record(9, 1, 0, &[stray]))];
            let disk = with_bitmap(&boot(2048, 4, 2), &[0x11, 1, 30], &extra);
            let mut reader = read(&disk);
            let opened = Volume::open(&mut reader, 0).unwrap();
            assert!(opened.allocation(&mut reader).unwrap().is_none());
        }
    }

    #[test]
    fn bitmap_runs_longer_than_the_volume_needs_are_cut() {
        // Runs for more than 256 MiB of bitmap on a volume of 256 clusters.
        let pairs = [pair(1, 1, Some((30, 1))), pair(1 << 20, 4, None)].concat();
        let disk = with_bitmap(&boot(2048, 4, 2), &pairs, &[]);
        let mut reader = read(&disk);
        let opened = Volume::open(&mut reader, 0).unwrap();
        let allocation = opened.allocation(&mut reader).unwrap().unwrap();
        assert_eq!(allocation.bits.len(), 256 << 20);
        assert!(bit(&allocation.bits, 4) && !bit(&allocation.bits, 4096 * 8));
        // The same runs where the boot sector claims more clusters than they could mark.
        let disk = with_bitmap(&boot(1 << 50, 4, 2), &pairs, &[]);
        let mut reader = read(&disk);
        let opened = Volume::open(&mut reader, 0).unwrap();
        assert!(opened.allocation_bitmap(&mut reader).unwrap().is_none());
    }

    #[test]
    fn mft_bitmap_is_read_as_far_as_its_runs_go() {
        // The size field is stale, and the boot sector claims room for 2^49 records.
        let stale = nonresident(AT_BITMAP, "", 0, u64::MAX, &[0x11, 1, 30], 0, 0);
        let records = [(0, record(0, 1, 0, &[mft_data(), stale]))];
        let mut disk = volume(&boot(1 << 50, 4, 2), &records);
        disk[30 * 4096] = 0x81;
        let mut reader = read(&disk);
        let opened = Volume::open(&mut reader, 0).unwrap();
        let used = opened.mft_in_use(&mut reader).unwrap().unwrap();
        assert_eq!(used.len(), 4096);
        assert!(bit(&used, 0) && bit(&used, 7) && !bit(&used, 8));
        // Runs past the limit: the bitmap counts as unreadable.
        let pairs = pair(1 << 20, 4, Some((30, 1)));
        let huge = nonresident(AT_BITMAP, "", 0, u64::MAX, &pairs, 0, 0);
        let records = [(0, record(0, 1, 0, &[mft_data(), huge]))];
        let disk = volume(&boot(1 << 50, 4, 2), &records);
        let mut reader = read(&disk);
        let opened = Volume::open(&mut reader, 0).unwrap();
        assert!(opened.mft_in_use(&mut reader).unwrap().is_none());
    }

    #[test]
    fn compression_unit_past_64_bits_is_listed() {
        let data = nonresident(AT_DATA, "", 0, 8192, &[0x11, 1, 20], 1, 200);
        let records = [(16, record(16, 1, 0, &[name("packed.bin"), data]))];
        let disk = volume(&boot(2048, 4, 2), &records);
        let mut reader = read(&disk);
        let opened = Volume::open(&mut reader, 0).unwrap();
        let files = opened.guest_files(&mut reader).unwrap();
        assert_eq!(files.len(), 1);
        assert_eq!(files[0].path, "/packed.bin");
        assert_eq!(files[0].codec, Some(("lznt1", u64::MAX)));
        assert_eq!(files[0].extents, vec![(0, 4096, Some(20 * 4096))]);
    }

    #[test]
    fn listed_segments_whose_lengths_pass_64_bits_are_joined() {
        let entry = |vcn: u64, number: u64| {
            let mut entry = vec![0; 32];
            entry[..4].copy_from_slice(&AT_DATA.to_le_bytes());
            entry[4..6].copy_from_slice(&32u16.to_le_bytes());
            entry[8..16].copy_from_slice(&vcn.to_le_bytes());
            entry[16..24].copy_from_slice(&number.to_le_bytes());
            entry
        };
        let list = [entry(0, 16), entry(5, 17), entry(u64::MAX, 18)].concat();
        let first = [pair(1 << 63, 8, None), pair(1 << 63, 8, None)].concat();
        let base = [
            resident(AT_LIST, "", &list),
            name("split.bin"),
            nonresident(AT_DATA, "", 0, 8192, &first, 0, 0),
        ];
        let second = nonresident(AT_DATA, "", 5, 0, &[0x11, 1, 20], 0, 0);
        let third = nonresident(AT_DATA, "", u64::MAX, 0, &[0x11, 1, 21], 0, 0);
        let records = [
            (16, record(16, 1, 0, &base)),
            (17, record(17, 1, 16, &[second])),
            (18, record(18, 1, 16, &[third])),
        ];
        let disk = volume(&boot(2048, 4, 2), &records);
        let mut reader = read(&disk);
        let opened = Volume::open(&mut reader, 0).unwrap();
        let merged = opened.record(&mut reader, 16).unwrap().unwrap();
        assert_eq!(
            data(&merged).unwrap().runs,
            vec![
                (1 << 63, None),
                (1 << 63, None),
                (1, Some(20)),
                (1, Some(21)),
            ],
        );
    }
}
