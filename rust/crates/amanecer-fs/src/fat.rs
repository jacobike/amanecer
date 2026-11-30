// SPDX-License-Identifier: GPL-3.0-or-later
//! FAT32 and exFAT directory evidence and allocation.
pub(crate) mod evidence;
#[cfg(test)]
mod tests;
use crate::recovered::{Extent, GuestFile, Reader};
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
}

pub struct Volume {
    base: u64,
    pub heap: u64,
    size: u64,
    pub unit: u64,
    pub units: u32,
    root: u32,
    exfat: bool,
    sector: u64,
    fat_offset: u64,
    fat_length: u64,
    fat_copies: u8,
    fat: Vec<u8>,
}

struct Entry {
    name: String,
    directory: bool,
    first: u32,
    size: u64,
    contiguous: bool,
    verified: bool,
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
        self.heap + u64::from(self.root - 2) * self.unit
    }
}

impl Volume {
    pub fn open(read: &mut Reader<'_>, base: u64) -> io::Result<Self> {
        let mut boot = [0; 4096];
        read(base, &mut boot)?;
        let Geometry {
            exfat,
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
        let count = length.min((units + 2) * 4);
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

    fn chain(&self, mut cluster: u32, limit: u64) -> Vec<u32> {
        let mut seen = HashSet::new();
        let mut chain = Vec::new();
        while (2..self.units + 2).contains(&cluster)
            && (cluster as usize) * 4 + 4 <= self.fat.len()
            && seen.insert(cluster)
        {
            chain.push(cluster);
            if chain.len() as u64 >= limit {
                break;
            }
            cluster = le32(&self.fat, cluster as usize * 4) & MASK;
        }
        chain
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
            for (i, word) in self
                .fat
                .as_chunks::<4>()
                .0
                .iter()
                .skip(2)
                .take(self.units as usize)
                .enumerate()
            {
                if le32(word, 0) & MASK != 0 {
                    bitmap[i >> 3] |= 1 << (i & 7);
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
            fat_entries(data, deleted)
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

fn fat_entries(data: &[u8], deleted: bool) -> Vec<Entry> {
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
                    first: (le16(row, 20) as u32) << 16 | le16(row, 26) as u32,
                    size: le32(row, 28) as u64,
                    contiguous: false,
                    verified,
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
                let name = String::from_utf16_lossy(&chars)
                    .chars()
                    .take(stream[3] as usize)
                    .collect();
                entries.push(Entry {
                    name,
                    directory: le16(row, 4) & 16 != 0,
                    first: le32(stream, 20),
                    size: le64(stream, 24),
                    contiguous: stream[1] & 2 != 0,
                    verified: true,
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
