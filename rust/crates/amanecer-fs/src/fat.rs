// SPDX-License-Identifier: GPL-3.0-or-later
//! FAT12, FAT16, FAT32 and exFAT directory evidence and allocation.
//!
//! The FAT type follows from the cluster count alone (under 4085 clusters FAT12, under 65525
//! FAT16, else FAT32), never from a label or the partition type. FAT12 and FAT16 keep their root
//! directory in a fixed region between the FATs and cluster 2; it has no cluster number, and is
//! represented here as cluster 0, the number ".." entries give it.
pub(crate) mod evidence;
#[cfg(test)]
mod tests;
use crate::recovered::{times, times::Stamp, Extent, GuestFile, Reader};
use std::{collections::HashSet, io};

const META_LIMIT: u64 = 256 << 20;
const MASK: u32 = 0x0fff_ffff;

pub struct Deleted {
    pub path: String,
    pub size: u64,
    pub first: u32,
    pub extents: Vec<Extent>,
    pub notes: Vec<String>,
    pub assumed: bool,
    pub name_only: bool,
    pub times: Vec<Stamp>,
}

pub struct Volume {
    base: u64,
    pub heap: u64,
    size: u64,
    pub unit: u64,
    pub units: u32,
    root: u32,
    exfat: bool,
    bits: u64,
    root_region: Option<(u64, u64)>,
    pub sector: u64,
    fat_offset: u64,
    fat_length: u64,
    fat_copies: u8,
    fat: Vec<u8>,
}

/// The geometry of a FAT12 or FAT16 boot sector, in sectors.
pub(crate) struct Small {
    pub kind: &'static str,
    bits: u64,
    sector: u64,
    per_cluster: u64,
    reserved: u64,
    copies: u8,
    root_entries: u64,
    fat_sectors: u64,
    total: u64,
    clusters: u64,
}

impl Small {
    /// Every BPB field must hold a value the specification allows (jump instruction, sector size,
    /// power-of-two cluster size, media descriptor, a non-empty root directory and FAT), the
    /// regions must fit in the volume, and each FAT must be large enough for the cluster count.
    pub(crate) fn parse(boot: &[u8]) -> Option<Self> {
        if boot.len() < 512 || boot[510..512] != [0x55, 0xaa] || !matches!(boot[0], 0xeb | 0xe9) {
            return None;
        }
        let sector = u64::from(le16(boot, 11));
        let per_cluster = u64::from(boot[13]);
        let reserved = u64::from(le16(boot, 14));
        let copies = boot[16];
        let root_entries = u64::from(le16(boot, 17));
        let short = u64::from(le16(boot, 19));
        let fat_sectors = u64::from(le16(boot, 22));
        let total = if short != 0 {
            short
        } else {
            u64::from(le32(boot, 32))
        };
        if !matches!(sector, 512 | 1024 | 2048 | 4096)
            || !per_cluster.is_power_of_two()
            || sector * per_cluster > 65536
            || reserved == 0
            || !matches!(copies, 1 | 2)
            || root_entries == 0
            || fat_sectors == 0
            || total == 0
            || !matches!(boot[21], 0xf0 | 0xf8..=0xff)
        {
            return None;
        }
        let data =
            reserved + u64::from(copies) * fat_sectors + (root_entries * 32).div_ceil(sector);
        if data >= total {
            return None;
        }
        let clusters = (total - data) / per_cluster;
        let (kind, bits) = match clusters {
            1..4085 => ("fat12", 12),
            4085..65525 => ("fat16", 16),
            _ => return None,
        };
        if fat_sectors * sector * 8 < (clusters + 2) * bits {
            return None;
        }
        Some(Self {
            kind,
            bits,
            sector,
            per_cluster,
            reserved,
            copies,
            root_entries,
            fat_sectors,
            total,
            clusters,
        })
    }
}

struct Entry {
    name: String,
    directory: bool,
    first: u32,
    size: u64,
    contiguous: bool,
    verified: bool,
    /// Timestamps of a deleted entry (FAT32 short entry, exFAT file entry).
    times: Vec<Stamp>,
}

#[derive(Clone)]
struct Directory {
    path: String,
    first: u32,
    size: Option<u64>,
    contiguous: bool,
    deleted: bool,
}

fn invalid(reason: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, reason)
}

pub(crate) struct Geometry {
    exfat: bool,
    bits: u64,
    root_region: Option<(u64, u64)>,
    sector: u64,
    pub unit: u64,
    pub first: u64,
    length: u64,
    heap: u64,
    pub units: u64,
    root: u32,
    copies: u8,
    pub size: u64,
}

impl Geometry {
    pub(crate) fn parse(boot: &[u8; 4096]) -> io::Result<Self> {
        let exfat = match crate::probe(boot) {
            Some("exfat") => true,
            Some("fat32") => false,
            Some("fat12" | "fat16") => {
                let small = Small::parse(boot).expect("FAT12/16 boot sector");
                let sector = small.sector;
                let tables = small.reserved + u64::from(small.copies) * small.fat_sectors;
                let heap = tables + (small.root_entries * 32).div_ceil(sector);
                return Ok(Self {
                    exfat: false,
                    bits: small.bits,
                    root_region: Some((tables * sector, small.root_entries * 32)),
                    sector,
                    unit: sector * small.per_cluster,
                    first: small.reserved * sector,
                    length: small.fat_sectors * sector,
                    heap: heap * sector,
                    units: small.clusters,
                    root: 0,
                    copies: small.copies,
                    size: small.total * sector,
                });
            }
            _ => return Err(invalid("no FAT32/exFAT boot sector")),
        };
        let (sector, unit, first, length, heap, units, root, copies, size) = if exfat {
            let sector = 1u64 << boot[108];
            let unit = sector << boot[109];
            // A damaged length field can state any size; the clusters are what is read.
            let size = le64(boot, 72).saturating_mul(sector);
            (
                sector,
                unit,
                le32(boot, 80) as u64,
                le32(boot, 84) as u64,
                le32(boot, 88) as u64,
                le32(boot, 92) as u64,
                le32(boot, 96),
                boot[110],
                size,
            )
        } else {
            let sector = le16(boot, 11) as u64;
            let unit = sector * boot[13] as u64;
            let first = le16(boot, 14) as u64;
            let length = le32(boot, 36) as u64;
            let heap = first + length * boot[16] as u64;
            let short = le16(boot, 19) as u64;
            let size = (if short != 0 {
                short
            } else {
                le32(boot, 32) as u64
            }) * sector;
            (
                sector,
                unit,
                first,
                length,
                heap,
                size.saturating_sub(heap * sector) / unit,
                le32(boot, 44),
                boot[16],
                size,
            )
        };
        let (first, length, heap) = (first * sector, length * sector, heap * sector);
        if length == 0
            || heap >= size
            || !(1..(1 << 28)).contains(&units)
            || !(2..units as u32 + 2).contains(&root)
            || first + length * copies as u64 > heap
        {
            return Err(invalid("implausible FAT geometry"));
        }
        Ok(Self {
            exfat,
            bits: 32,
            root_region: None,
            sector,
            unit,
            first,
            length,
            heap,
            units,
            root,
            copies,
            size,
        })
    }

    pub(crate) fn root_offset(&self) -> u64 {
        match self.root_region {
            Some((offset, _)) => offset,
            None => self.heap + u64::from(self.root - 2) * self.unit,
        }
    }
}

impl Volume {
    pub fn open(read: &mut Reader<'_>, base: u64) -> io::Result<Self> {
        let mut boot = [0; 4096];
        read(base, &mut boot)?;
        let Geometry {
            exfat,
            bits,
            root_region,
            sector,
            unit,
            first,
            length,
            heap,
            units,
            root,
            copies,
            size,
        } = Geometry::parse(&boot)?;
        if (units * unit)
            .checked_add(heap)
            .and_then(|end| end.checked_add(base))
            .is_none()
        {
            return Err(invalid("implausible FAT geometry"));
        }
        // At most 2^28 clusters, so at most 1 GiB of table.
        let count = length.min(((units + 2) * bits).div_ceil(8));
        let mut fat = vec![0; count as usize];
        read(base + first, &mut fat)?;
        if copies == 2 {
            for (i, block) in fat.chunks_mut(4096).enumerate() {
                if block.iter().all(|byte| *byte == 0) {
                    read(base + first + length + i as u64 * 4096, block)?;
                }
            }
        }
        Ok(Self {
            base,
            heap,
            size,
            unit,
            units: units as u32,
            root,
            exfat,
            bits,
            root_region,
            sector,
            fat_offset: first,
            fat_length: length,
            fat_copies: copies,
            fat,
        })
    }

    fn address(&self, cluster: u32) -> io::Result<u64> {
        let heap = self.base + self.heap;
        if cluster < 2 {
            heap.checked_sub((2 - cluster) as u64 * self.unit)
        } else {
            heap.checked_add((cluster - 2) as u64 * self.unit)
        }
        .ok_or_else(|| invalid("invalid FAT cluster address"))
    }

    /// The FAT entry of `cluster` (end-of-chain and bad-cluster marks keep their width), or
    /// `None` past the end of the table read.
    fn entry(&self, cluster: u32) -> Option<u32> {
        let at = cluster as usize;
        match self.bits {
            12 => {
                let pair = u32::from(le16(self.fat.get(at + at / 2..at + at / 2 + 2)?, 0));
                Some(if at & 1 == 1 { pair >> 4 } else { pair & 0xfff })
            }
            16 => Some(u32::from(le16(self.fat.get(2 * at..2 * at + 2)?, 0))),
            _ => Some(le32(self.fat.get(4 * at..4 * at + 4)?, 0) & MASK),
        }
    }

    fn chain(&self, mut cluster: u32, limit: u64) -> Vec<u32> {
        let mut seen = HashSet::new();
        let mut chain = Vec::new();
        while (2..self.units + 2).contains(&cluster) {
            let Some(next) = self.entry(cluster) else {
                break;
            };
            if !seen.insert(cluster) {
                break;
            }
            chain.push(cluster);
            if chain.len() as u64 >= limit {
                break;
            }
            cluster = next;
        }
        chain
    }

    /// FAT12/16: the cluster number that stands for the fixed root directory region.
    fn fixed_root(&self, first: u32) -> Option<(u64, u64)> {
        self.root_region.filter(|_| first == 0)
    }

    pub(crate) fn allocation(&self, read: &mut Reader<'_>) -> io::Result<Vec<u8>> {
        let mut bitmap = vec![0; (self.units as usize).div_ceil(8)];
        if self.exfat {
            let root = Directory {
                path: String::new(),
                first: self.root,
                size: None,
                contiguous: false,
                deleted: false,
            };
            let data = self.read_directory(read, &root, true)?;
            if let Some((cluster, len)) = exfat_entries(&data, false).1 {
                let size = len.min(bitmap.len() as u64) as usize;
                // A bitmap entry that names no place leaves every cluster free.
                if let Ok(address) = self.address(cluster) {
                    read(address, &mut bitmap[..size])?;
                }
            }
        } else {
            for i in 0..self.units as usize {
                match self.entry(i as u32 + 2) {
                    None => break,
                    Some(0) => {}
                    Some(_) => bitmap[i >> 3] |= 1 << (i & 7),
                }
            }
        }
        Ok(bitmap)
    }

    fn read_directory(
        &self,
        read: &mut Reader<'_>,
        dir: &Directory,
        live_walk: bool,
    ) -> io::Result<Vec<u8>> {
        if let Some((offset, length)) = self.fixed_root(dir.first) {
            let mut data = vec![0; length as usize];
            read(self.base + offset, &mut data)?;
            return Ok(data);
        }
        let mut runs = self.directory_runs(dir, live_walk);
        // A directory that claims more than any directory holds is read up to the budget.
        let mut room = META_LIMIT / self.unit;
        for (_, count) in &mut runs {
            *count = (*count).min(room);
            room -= *count;
        }
        let len: u64 = runs.iter().map(|(_, n)| *n * self.unit).sum();
        let mut data = vec![0; len as usize];
        let mut start = 0;
        for (cluster, count) in runs {
            if count == 0 {
                continue;
            }
            let end = start + (count * self.unit) as usize;
            read(self.address(cluster)?, &mut data[start..end])?;
            start = end;
        }
        Ok(data)
    }

    fn directory_runs(&self, dir: &Directory, live_walk: bool) -> Vec<(u32, u64)> {
        let limit = if dir.deleted { 64 } else { 1 << 16 };
        if dir.contiguous {
            let count = if live_walk {
                dir.size.unwrap_or(0).div_ceil(self.unit)
            } else {
                dir.size
                    .filter(|size| *size != 0)
                    .map_or(64, |size| size.div_ceil(self.unit))
            };
            vec![(
                dir.first,
                count
                    .min(limit)
                    .min(u64::from((self.units + 2).saturating_sub(dir.first))),
            )]
        } else {
            let count = if live_walk && self.exfat {
                dir.size
                    .map_or(limit, |size| size.div_ceil(self.unit).min(limit))
            } else {
                limit
            };
            if count == 0 {
                Vec::new()
            } else {
                runs(self.chain(dir.first, count))
            }
        }
    }

    fn directories(&self, read: &mut Reader<'_>) -> io::Result<(Vec<Directory>, HashSet<u32>)> {
        let mut directories = Vec::new();
        self.walk(read, 2_000_000, |dir, entry, _| {
            if entry.is_none() {
                directories.push(dir.clone());
            }
            Ok(())
        })?;
        let seen = directories.iter().map(|dir| dir.first).collect();
        Ok((directories, seen))
    }

    fn walk(
        &self,
        read: &mut Reader<'_>,
        limit: usize,
        mut visit: impl FnMut(&Directory, Option<Entry>, &[u8]) -> io::Result<()>,
    ) -> io::Result<()> {
        let mut stack = vec![Directory {
            path: String::new(),
            first: self.root,
            size: None,
            contiguous: false,
            deleted: false,
        }];
        let mut seen = HashSet::from([self.root]);
        let mut visited = 0;
        while let Some(dir) = stack.pop() {
            if visited >= limit {
                break;
            }
            let data = self.read_directory(read, &dir, true)?;
            visit(&dir, None, &data)?;
            for entry in self.entries(&data, false) {
                visited += 1;
                if entry.directory
                    && (2..self.units + 2).contains(&entry.first)
                    && seen.insert(entry.first)
                {
                    stack.push(Directory {
                        path: format!("{}/{}", dir.path, entry.name),
                        first: entry.first,
                        size: self.exfat.then_some(entry.size),
                        contiguous: entry.contiguous,
                        deleted: false,
                    });
                } else if !entry.directory {
                    visit(&dir, Some(entry), &[])?;
                }
            }
        }
        Ok(())
    }

    fn file_runs(&self, entry: &Entry) -> Vec<(u32, u64)> {
        let count = entry.size.div_ceil(self.unit);
        if entry.first == 0 || count == 0 {
            Vec::new()
        } else if entry.contiguous {
            vec![(
                entry.first,
                count.min(u64::from((self.units + 2).saturating_sub(entry.first))),
            )]
        } else {
            runs(self.chain(entry.first, count))
        }
    }

    fn extents(&self, runs: Vec<(u32, u64)>, size: u64) -> io::Result<Vec<Extent>> {
        let mut at = 0;
        let mut out = Vec::new();
        for (cluster, count) in runs {
            let length = (count * self.unit).min(size - at);
            if length != 0 {
                out.push((at, length, Some(self.address(cluster)?)));
                at += length;
            }
        }
        if at < size {
            out.push((at, size - at, None));
        }
        Ok(out)
    }

    fn guest_file(&self, directory: &Directory, entry: Entry) -> io::Result<GuestFile> {
        Ok(GuestFile {
            path: format!("{}/{}", directory.path, entry.name),
            size: entry.size,
            extents: self.extents(self.file_runs(&entry), entry.size)?,
            resident: None,
            codec: None,
        })
    }

    pub fn guest_files(&self, read: &mut Reader<'_>) -> io::Result<Vec<GuestFile>> {
        let mut result = Vec::new();
        self.walk(read, 2_000_000, |directory, entry, _| {
            if let Some(entry) = entry {
                // An entry whose first cluster has no address is passed over.
                if let Some(file) = addressable(self.guest_file(directory, entry))? {
                    result.push(file);
                }
            }
            Ok(())
        })?;
        Ok(result)
    }

    fn entries(&self, data: &[u8], deleted: bool) -> Vec<Entry> {
        if self.exfat {
            exfat_entries(data, deleted).0
        } else {
            fat_entries(data, deleted, self.root_region.is_none())
        }
    }

    pub fn discover_deleted(&self, read: &mut Reader<'_>) -> io::Result<(Vec<Deleted>, Vec<u8>)> {
        let bitmap = self.allocation(read)?;
        let (mut directories, mut seen) = self.directories(read)?;
        let mut files = Vec::new();
        while let Some(dir) = directories.pop() {
            let data = self.read_directory(read, &dir, false)?;
            for entry in self.entries(&data, true) {
                let path = format!("{}/{}", dir.path, entry.name);
                if entry.directory {
                    if (2..self.units + 2).contains(&entry.first) && seen.insert(entry.first) {
                        directories.push(Directory {
                            path,
                            first: entry.first,
                            size: self.exfat.then_some(entry.size),
                            contiguous: true,
                            deleted: true,
                        });
                    }
                    continue;
                }
                if let Some(file) = addressable(self.deleted_file(path, entry))? {
                    files.push(file);
                }
            }
        }
        Ok((files, bitmap))
    }

    fn deleted_file(&self, path: String, entry: Entry) -> io::Result<Deleted> {
        let mut file = Deleted {
            path,
            size: entry.size,
            first: entry.first,
            extents: Vec::new(),
            notes: Vec::new(),
            assumed: false,
            name_only: false,
            times: entry.times,
        };
        if !self.exfat && !entry.verified {
            file.notes
                .push("first character of the name lost (0xE5)".into());
        }
        if entry.first == 0 || entry.size == 0 {
            file.name_only = entry.size != 0;
            return Ok(file);
        }
        let count = entry.size.div_ceil(self.unit);
        let contiguous = || {
            vec![(
                entry.first,
                count.min(u64::from((self.units + 2).saturating_sub(entry.first))),
            )]
        };
        let clusters = if entry.contiguous {
            contiguous()
        } else {
            let chain = if self.exfat && count > 1 {
                self.chain(entry.first, count)
            } else {
                Vec::new()
            };
            if chain.len() as u64 == count && count > 1 {
                file.notes.push("FAT chain still present".into());
                runs(chain)
            } else {
                if count > 1 {
                    file.assumed = true;
                    file.notes
                        .push("clusters assumed contiguous (FAT chain freed)".into());
                }
                contiguous()
            }
        };
        let mut start = 0;
        for (first, count) in clusters {
            if count == 0 {
                continue;
            }
            let length = (count * self.unit).min(entry.size - start);
            file.extents
                .push((start, length, Some(self.address(first)?)));
            start += length;
        }
        if start != entry.size {
            file.extents.push((start, entry.size - start, None));
        }
        Ok(file)
    }
}

/// `None` for the one entry whose clusters lie outside the address space.
fn addressable<T>(result: io::Result<T>) -> io::Result<Option<T>> {
    match result {
        Err(error) if error.kind() == io::ErrorKind::InvalidData => Ok(None),
        other => other.map(Some),
    }
}

fn runs(clusters: Vec<u32>) -> Vec<(u32, u64)> {
    let mut runs: Vec<(u32, u64)> = Vec::new();
    for cluster in clusters {
        if let Some((_, count)) = runs
            .last_mut()
            .filter(|(base, count)| u64::from(*base) + *count == u64::from(cluster))
        {
            *count += 1;
        } else {
            runs.push((cluster, 1));
        }
    }
    runs
}

/// `high`: the first cluster's high word at offset 20 counts (FAT32). FAT12/16 have none: the field
/// holds 0, or an OS/2 extended-attribute handle.
fn fat_entries(data: &[u8], deleted: bool, high: bool) -> Vec<Entry> {
    let mut long = Vec::new();
    let mut checksum = None;
    let mut entries = Vec::new();
    for row in data
        .as_chunks::<32>()
        .0
        .iter()
        .take_while(|row| row[0] != 0)
    {
        let gone = row[0] == 0xe5;
        if row[11] == 0x0f {
            if deleted {
                long.push(row);
            } else if gone {
                long.clear();
            } else {
                if row[0] & 0x40 != 0 {
                    long.clear();
                    checksum = Some(row[13]);
                }
                if checksum == Some(row[13]) {
                    long.push(row);
                } else {
                    long.clear();
                }
            }
            continue;
        }
        let valid = gone == deleted
            && row[11] & 0x08 == 0
            && (!deleted || row[11] & 0xc0 == 0 && row[1..11].iter().all(|byte| *byte >= 0x20));
        if valid {
            let verified = if deleted {
                long.last().is_some_and(|last| {
                    let check = last[13];
                    long.iter().all(|entry| entry[13] == check)
                        && (0x21..0x7f)
                            .chain(0x80..=0xff)
                            .any(|first| lfn_checksum(first, &row[1..11]) == check)
                })
            } else {
                checksum == Some(lfn_checksum(row[0], &row[1..11]))
            };
            let mut name = if verified {
                let units = long
                    .iter()
                    .rev()
                    .flat_map(|entry| {
                        [&entry[1..11], &entry[14..26], &entry[28..32]]
                            .into_iter()
                            .flat_map(|part| part.as_chunks::<2>().0.iter().map(|x| le16(x, 0)))
                    })
                    .take_while(|unit| *unit != 0)
                    .collect::<Vec<_>>();
                String::from_utf16_lossy(&units)
            } else {
                String::new()
            };
            let verified = !name.is_empty();
            if !verified {
                let mut short = [0; 11];
                short.copy_from_slice(&row[..11]);
                if deleted {
                    short[0] = b'_';
                }
                name = latin_name(&short[..8], row[12] & 8 != 0);
                let suffix = latin_name(&short[8..], row[12] & 16 != 0);
                if !suffix.is_empty() {
                    name.push('.');
                    name.push_str(&suffix);
                }
            }
            if deleted || !matches!(name.as_str(), "." | "..") {
                entries.push(Entry {
                    name,
                    directory: row[11] & 16 != 0,
                    first: if high {
                        (le16(row, 20) as u32) << 16
                    } else {
                        0
                    } | le16(row, 26) as u32,
                    size: le32(row, 28) as u64,
                    contiguous: false,
                    verified,
                    times: if deleted {
                        times::fat32(row)
                    } else {
                        Vec::new()
                    },
                });
            }
        }
        long.clear();
    }
    entries
}

fn latin_name(bytes: &[u8], lower: bool) -> String {
    let n = bytes
        .iter()
        .rposition(|byte| *byte != b' ')
        .map_or(0, |index| index + 1);
    bytes[..n]
        .iter()
        .map(|byte| {
            char::from(if lower {
                byte.to_ascii_lowercase()
            } else {
                *byte
            })
        })
        .collect()
}

fn lfn_checksum(first: u8, tail: &[u8]) -> u8 {
    tail.iter()
        .fold(first, |sum, byte| sum.rotate_right(1).wrapping_add(*byte))
}

type BitmapEntry = Option<(u32, u64)>;

fn exfat_entries(data: &[u8], deleted: bool) -> (Vec<Entry>, BitmapEntry) {
    let mut pos = 0;
    let mut entries = Vec::new();
    let mut bitmap = None;
    let target = if deleted { 0x05 } else { 0x85 };
    while pos + 32 <= data.len() {
        let row = &data[pos..pos + 32];
        if row[0] == 0 {
            break;
        }
        let count = row[1] as usize;
        let end = pos + (count + 1) * 32;
        if row[0] == 0x81 && !deleted {
            bitmap = Some((le32(row, 20), le64(row, 24)));
        }
        if row[0] == target && (2..=18).contains(&count) && end <= data.len() {
            let set = &data[pos..end];
            let flags = if deleted { 0x80 } else { 0 };
            let checksum = set
                .iter()
                .enumerate()
                .filter(|(i, _)| !matches!(i, 2 | 3))
                .fold(0u16, |sum, (i, byte)| {
                    sum.rotate_right(1).wrapping_add(u16::from(if i % 32 == 0 {
                        *byte | flags
                    } else {
                        *byte
                    }))
                });
            if checksum == le16(row, 2) && set[32] | flags == 0xc0 {
                let stream = &set[32..64];
                let chars = set[64..]
                    .as_chunks::<32>()
                    .0
                    .iter()
                    .filter(|name| name[0] | flags == 0xc1)
                    .flat_map(|name| {
                        name[2..]
                            .as_chunks::<2>()
                            .0
                            .iter()
                            .map(|unit| le16(unit, 0))
                    })
                    .collect::<Vec<_>>();
                // NameLength counts UTF-16 code units, not characters.
                let name = String::from_utf16_lossy(&chars[..chars.len().min(stream[3].into())]);
                entries.push(Entry {
                    name,
                    directory: le16(row, 4) & 16 != 0,
                    first: le32(stream, 20),
                    size: le64(stream, 24),
                    contiguous: stream[1] & 2 != 0,
                    verified: true,
                    times: if deleted {
                        times::exfat(&set[..32])
                    } else {
                        Vec::new()
                    },
                });
                pos = end;
                continue;
            } else if !deleted {
                pos = end;
                continue;
            }
        }
        pos += 32;
    }
    (entries, bitmap)
}

fn le16(bytes: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes(bytes[offset..offset + 2].try_into().expect("bounded field"))
}
fn le32(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(bytes[offset..offset + 4].try_into().expect("bounded field"))
}
fn le64(bytes: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(bytes[offset..offset + 8].try_into().expect("bounded field"))
}
