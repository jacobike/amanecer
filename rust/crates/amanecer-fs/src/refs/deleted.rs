// SPDX-License-Identifier: GPL-3.0-or-later
//! Recover files from older copies of ReFS directory tables.
use super::{invalid, reference, slice, Node, Volume, MAX_DEPTH, MAX_PAGES, NODE_OFFSET};
use crate::{
    le16, le32, le64,
    recovered::{Extent, Reader},
};
use std::{
    collections::{BTreeMap, BTreeSet, HashSet},
    io,
};

const ROOT_DIRECTORY: u64 = 0x600;
const MAX_SCAN_BLOCKS: u64 = 1 << 20;
type Directory = (u64, String);
pub type FileRunlist = (String, u64, Vec<Extent>);
/// Allocation consistency and free host byte ranges.
pub type FreeSpace = (bool, Vec<(u64, u64)>);

pub struct Deleted {
    pub path: String,
    pub size: u64,
    pub extents: Vec<Extent>,
    pub ident: String,
    pub notes: Vec<String>,
}

struct OlderFile {
    table: u64,
    runlist: FileRunlist,
    block: u64,
    clock: u64,
}

pub struct CurrentFiles {
    files: Vec<(u64, FileRunlist)>,
    directories: BTreeMap<u64, Directory>,
    pages: BTreeSet<u64>,
}

impl CurrentFiles {
    pub fn is_live(&self, host: u64) -> bool {
        self.files.iter().any(|(_, (_, _, extents))| {
            extents.first().is_some_and(|extent| extent.2 == Some(host))
        })
    }
}

pub struct FileHistory {
    files: Vec<OlderFile>,
    directories: BTreeMap<u64, Directory>,
}

impl FileHistory {
    pub fn runlist_hint(&self, current: &CurrentFiles, host: u64) -> Vec<FileRunlist> {
        let mut seen = HashSet::new();
        current
            .files
            .iter()
            .map(|(_, file)| file)
            .chain(self.files.iter().map(|file| &file.runlist))
            .filter(|file| {
                let (_, size, extents) = file;
                let header = extents
                    .first()
                    .is_some_and(|extent| extent.0 == 0 && extent.2 == Some(host));
                let footer = size.checked_sub(512).is_some_and(|footer| {
                    extents.iter().any(|&(start, len, source)| {
                        footer
                            .checked_sub(start)
                            .filter(|&relative| relative < len)
                            .is_some_and(|relative| {
                                source.and_then(|source| source.checked_add(relative)) == Some(host)
                            })
                    })
                });
                (header || footer) && seen.insert(*file)
            })
            .cloned()
            .collect()
    }
}

impl Volume {
    pub fn current_files(&self, read: &mut Reader<'_>) -> io::Result<CurrentFiles> {
        let mut objects = BTreeMap::new();
        self.walk(read, self.refs[0], |key, value| {
            if key.len() >= 16 && value.len() >= 80 {
                objects.insert(le64(key, 8), reference(&value[32..])?);
            }
            Ok(())
        })?;
        let mut pages = BTreeSet::new();
        let mut directories = BTreeMap::new();
        let mut files = Vec::new();
        for (object, root) in objects {
            let mut rows = Vec::new();
            let Ok(tree_pages) = self.walk(read, root, |key, value| {
                if object >= ROOT_DIRECTORY && (entry(key, 1) || entry(key, 2)) {
                    rows.push((key.to_vec(), value.to_vec()));
                }
                Ok(())
            }) else {
                continue;
            };
            pages.extend(tree_pages);
            for (key, value) in rows {
                if let Some(id) = directory_id(&key, &value) {
                    directories.insert(id, (object, name(&key)));
                } else if let Ok(Some(file)) = self.file_record(read, &key, &value) {
                    files.push((object, file));
                }
            }
        }
        Ok(CurrentFiles {
            files,
            directories,
            pages,
        })
    }

    pub fn file_history(
        &self,
        read: &mut Reader<'_>,
        current: &CurrentFiles,
    ) -> io::Result<FileHistory> {
        let mut ranges = BTreeSet::new();
        for index in [2, 12] {
            let _ = self.walk(read, self.refs[index], |key, value| {
                if key.len() >= 16 && value.len() >= 24 {
                    ranges.insert((le64(key, 0), le64(key, 8)));
                }
                Ok(())
            });
        }
        for &root in &self.refs {
            if let Ok(pages) = self.walk(read, root, |_, _| Ok(())) {
                self.add_containers(&mut ranges, pages);
            }
        }
        self.add_containers(&mut ranges, current.pages.iter().copied());
        let live: HashSet<_> = current.files.iter().map(|(_, file)| file).collect();
        let mut signatures = HashSet::new();
        let mut files = Vec::new();
        let mut older_directories = BTreeMap::new();
        let mut scanned = 0;
        let step = self.page_blocks as u64;
        'scan: for (start, end) in merged_ranges(ranges, self.units) {
            for block in (start - start % step..end).step_by(self.page_blocks) {
                scanned += step;
                if scanned > MAX_SCAN_BLOCKS {
                    break 'scan;
                }
                if current.pages.contains(&block) {
                    continue;
                }
                let mut head = [0; NODE_OFFSET];
                read(self.host(block)?, &mut head)?;
                let table = le64(&head, 0x48);
                if &head[..4] != b"MSB+" || table < ROOT_DIRECTORY {
                    continue;
                }
                let blocks = reference(&head[32..])?;
                if self.physical(blocks[0]).ok() != Some(block) {
                    continue;
                }
                let Ok(page) = self.page(read, blocks) else {
                    continue;
                };
                let node = match Node::new(&page, NODE_OFFSET) {
                    Ok(node) if !node.branch() => node,
                    _ => continue,
                };
                let Ok(records) = node.records() else {
                    continue;
                };
                for (key, value) in records {
                    if let Some(id) = directory_id(key, value) {
                        older_directories
                            .entry(id)
                            .or_insert_with(|| (table, name(key)));
                        continue;
                    }
                    let Ok(Some(runlist)) = self.file_record(read, key, value) else {
                        continue;
                    };
                    if !live.contains(&runlist) && signatures.insert(runlist.clone()) {
                        files.push(OlderFile {
                            table,
                            runlist,
                            block,
                            clock: le64(&head, 0x10),
                        });
                    }
                }
            }
        }
        Ok(FileHistory {
            files,
            directories: older_directories,
        })
    }

    pub fn discover_deleted(
        &self,
        read: &mut Reader<'_>,
    ) -> io::Result<(Vec<Deleted>, Option<Vec<u8>>)> {
        let allocation = self.allocation(read)?;
        let current = self.current_files(read)?;
        let FileHistory {
            files,
            mut directories,
        } = self.file_history(read, &current)?;
        let live_names: HashSet<_> = current
            .files
            .iter()
            .map(|(table, file)| (*table, file.0.as_str()))
            .collect();
        let mut versions = BTreeMap::<(u64, String), Vec<OlderFile>>::new();
        for file in files {
            if !live_names.contains(&(file.table, file.runlist.0.as_str())) {
                versions
                    .entry((file.table, file.runlist.0.clone()))
                    .or_default()
                    .push(file);
            }
        }
        directories.extend(current.directories);
        let files = versions
            .into_iter()
            .map(|((parent, name), mut files)| {
                files.sort_by_key(|f| std::cmp::Reverse(f.clock));
                let file = files.remove(0);
                let block = file.block;
                let mut notes = vec![format!(
                    "older copy of directory table {parent:#x} at block {block:#x}"
                )];
                if !files.is_empty() {
                    let sizes = files
                        .iter()
                        .take(5)
                        .map(|f| f.runlist.1.to_string())
                        .collect::<Vec<_>>()
                        .join(", ");
                    notes.push(format!(
                        "{} older version(s) in other pages (sizes {sizes})",
                        files.len()
                    ));
                }
                Deleted {
                    path: path_of(&directories, parent, name),
                    size: file.runlist.1,
                    extents: file.runlist.2,
                    ident: format!("refs:dir{parent:#x}:page{block:#x}"),
                    notes,
                }
            })
            .collect();
        Ok((files, allocation))
    }

    fn add_containers(
        &self,
        ranges: &mut BTreeSet<(u64, u64)>,
        pages: impl IntoIterator<Item = u64>,
    ) {
        let size = self.container_blocks;
        ranges.extend(pages.into_iter().map(|page| (page / size * size, size)));
    }

    fn file_record(
        &self,
        read: &mut Reader<'_>,
        key: &[u8],
        value: &[u8],
    ) -> io::Result<Option<FileRunlist>> {
        if key.len() < 6 || !entry(key, 1) || value.len() < 0x68 {
            return Ok(None);
        }
        let size = le64(value, 0x58);
        let node = Node::new(value, 0)?;
        for (attribute, stream) in node.records()? {
            if attribute.len() < 16 || le16(attribute, 12) != 0x80 || stream.len() < 8 {
                continue;
            }
            let Ok(node) = Node::new(stream, 0) else {
                continue;
            };
            if node.flags & 5 == 0 {
                continue;
            }
            let mut runs = Vec::new();
            self.stream_runs(read, &node, 0, &mut BTreeSet::new(), &mut runs)?;
            runs.sort_unstable();
            let mut extents = Vec::new();
            for (file_block, mut virtual_block, mut count) in runs {
                let mut start = file_block
                    .checked_mul(self.unit)
                    .ok_or_else(|| invalid("ReFS file offset overflows"))?;
                let mut physical_runs: Vec<(u64, u64)> = Vec::new();
                while count > 0 {
                    let slot = virtual_block >> self.shift;
                    let slot_size = 1 << self.shift;
                    let limit = if slot < 2 {
                        slot_size
                    } else {
                        self.container_blocks
                    };
                    let offset = virtual_block % slot_size;
                    let physical = self.physical(virtual_block)?;
                    let blocks = count.min(limit - offset);
                    if let Some(last) = physical_runs
                        .last_mut()
                        .filter(|last| last.0 + last.1 == physical)
                    {
                        last.1 += blocks;
                    } else {
                        physical_runs.push((physical, blocks));
                    }
                    virtual_block += blocks;
                    count -= blocks;
                }
                for (physical, blocks) in physical_runs {
                    let length = blocks * self.unit;
                    if start < size {
                        let bytes = length.min(size - start);
                        let host = self.host(physical)?;
                        extents.push((start, bytes, Some(host)));
                    }
                    start = start
                        .checked_add(length)
                        .ok_or_else(|| invalid("ReFS run end overflows"))?;
                }
            }
            return Ok(Some((name(key), size, extents)));
        }
        Ok(None)
    }

    fn stream_runs(
        &self,
        read: &mut Reader<'_>,
        node: &Node<'_>,
        depth: usize,
        seen: &mut BTreeSet<u64>,
        out: &mut Vec<(u64, u64, u64)>,
    ) -> io::Result<()> {
        if depth > MAX_DEPTH {
            return Err(invalid("ReFS stream tree too deep"));
        }
        if node.branch() {
            for (_, value) in node.records()? {
                let blocks = reference(value)?;
                if seen.len() >= MAX_PAGES || !seen.insert(blocks[0]) {
                    return Err(invalid("ReFS stream tree cycle or traversal limit"));
                }
                let page = self.page(read, blocks)?;
                self.stream_runs(read, &Node::new(&page, NODE_OFFSET)?, depth + 1, seen, out)?;
            }
        } else {
            for offset in node.offsets()? {
                let row = slice(node.bytes, offset, 24)?;
                let block = le64(row, 0);
                let count = le32(row, 20);
                if block != 0 && count != 0 && le16(row, 8) & 0x20 == 0 {
                    out.push((le64(row, 12), block, count.into()));
                }
            }
        }
        Ok(())
    }

    fn allocation(&self, read: &mut Reader<'_>) -> io::Result<Option<Vec<u8>>> {
        let Ok(bits) = self.allocator(read) else {
            return Ok(None);
        };
        Ok(self.bitmap_consistent(&bits)?.then_some(bits))
    }

    pub fn free_space(&self, read: &mut Reader<'_>) -> io::Result<Option<FreeSpace>> {
        let Ok(bits) = self.allocator(read) else {
            return Ok(None);
        };
        let consistent = self.bitmap_consistent(&bits)?;
        self.free_ranges(&bits)
            .map(|ranges| Some((consistent, ranges)))
    }

    pub(crate) fn allocation_free_extents(
        &self,
        read: &mut Reader<'_>,
    ) -> io::Result<Vec<(u64, u64)>> {
        self.free_ranges(&self.allocator(read)?)
    }

    fn free_ranges(&self, bits: &[u8]) -> io::Result<Vec<(u64, u64)>> {
        let mut ranges = Vec::<(u64, u64)>::new();
        for (i, &byte) in bits.iter().enumerate().filter(|(_, byte)| **byte != 0xFF) {
            let mut block = i as u64 * 8;
            let end = (block + 8).min(self.units);
            let mut mask = u16::from(byte) | 0xFF00;
            while block < end {
                let used = u64::from(mask.trailing_ones());
                block += used;
                mask >>= used;
                if block >= end {
                    break;
                }
                let free = u64::from(mask.trailing_zeros()).min(end - block);
                let start = self.host(block)?;
                let bytes = free * self.unit;
                if let Some(prev) = ranges.last_mut().filter(|prev| prev.0 + prev.1 == start) {
                    prev.1 += bytes;
                } else {
                    ranges.push((start, bytes));
                }
                block += free;
                mask >>= free;
            }
        }
        Ok(ranges)
    }

    fn allocator(&self, read: &mut Reader<'_>) -> io::Result<Vec<u8>> {
        let bytes = self.units.div_ceil(8) as usize;
        let mut bits = vec![0; bytes];
        let mut covered = vec![0; bytes];
        self.walk(read, self.refs[1], |key, value| {
            if key.len() < 16 || value.len() < 24 {
                return Ok(());
            }
            let start = le64(key, 0);
            let count = le64(key, 8);
            if count == 0 || start.checked_add(count).is_none_or(|end| end > self.units) {
                return Err(invalid(&format!(
                    "allocator row out of range ({start:#x}, {count:#x})"
                )));
            }
            let free = le16(value, 16) as u64;
            if le16(value, 18) & 0xC != 0 {
                set_range(&mut bits, start, count, true);
            } else if value.len() > 24 {
                let offset = value[20] as usize;
                let row = value
                    .get(offset..offset + count.div_ceil(8) as usize)
                    .filter(|_| offset >= 24)
                    .ok_or_else(|| invalid("allocator bitmap shorter than its range"))?;
                let full_bytes = (count / 8) as usize;
                let mut used = row[..full_bytes]
                    .iter()
                    .map(|byte| byte.count_ones() as u64)
                    .sum::<u64>();
                if !count.is_multiple_of(8) {
                    used += (row[full_bytes] & ((1 << (count % 8)) - 1)).count_ones() as u64;
                }
                if free != (count - used).min(0xFFFF) {
                    return Err(invalid(&format!(
                        "allocator row {start:#x}: bitmap has {} free, row says {free}",
                        count - used
                    )));
                }
                if start.is_multiple_of(8) && count.is_multiple_of(8) {
                    bits[start as usize / 8..(start + count) as usize / 8].copy_from_slice(row);
                } else {
                    for bit in 0..count {
                        set_range(&mut bits, start + bit, 1, is_set(row, bit));
                    }
                }
            } else if free == 0 || free == count.min(0xFFFF) {
                set_range(&mut bits, start, count, free == 0);
            } else {
                return Err(invalid(&format!(
                    "allocator row {start:#x}: no bitmap and {free} of {count} free"
                )));
            }
            set_range(&mut covered, start, count, true);
            Ok(())
        })?;
        if covered[..self.units as usize / 8]
            .iter()
            .any(|&byte| byte != 0xFF)
        {
            return Err(invalid("allocators leave blocks undescribed"));
        }
        Ok(bits)
    }

    fn bitmap_consistent(&self, bits: &[u8]) -> io::Result<bool> {
        let mut metadata = vec![30, self.checkpoint];
        for index in [0, 1, 2, 7, 12] {
            for &block in &self.refs[index][..self.page_blocks] {
                metadata.push(self.physical(block)?);
            }
        }
        Ok(metadata
            .into_iter()
            .all(|block| block < self.units && is_set(bits, block)))
    }
}

fn is_set(bits: &[u8], at: u64) -> bool {
    bits[(at / 8) as usize] & (1 << (at % 8)) != 0
}

fn set_range(bits: &mut [u8], mut start: u64, count: u64, used: bool) {
    let end = start + count;
    while start < end {
        if start.is_multiple_of(8) && end - start >= 8 {
            let whole_end = end / 8;
            bits[start as usize / 8..whole_end as usize].fill(if used { 0xFF } else { 0 });
            start = whole_end * 8;
        } else {
            let mask = 1 << (start % 8);
            let byte = &mut bits[(start / 8) as usize];
            if used {
                *byte |= mask;
            } else {
                *byte &= !mask;
            }
            start += 1;
        }
    }
}

fn merged_ranges(ranges: BTreeSet<(u64, u64)>, limit: u64) -> Vec<(u64, u64)> {
    let mut merged: Vec<(u64, u64)> = Vec::new();
    for (start, count) in ranges {
        let end = start.saturating_add(count).min(limit);
        if start >= end {
            continue;
        }
        if let Some(last) = merged.last_mut().filter(|last| start <= last.1) {
            last.1 = last.1.max(end);
        } else {
            merged.push((start, end));
        }
    }
    merged
}

fn entry(key: &[u8], kind: u16) -> bool {
    key.len() > 4 && le16(key, 0) == 0x30 && le16(key, 2) == kind
}

fn directory_id(key: &[u8], value: &[u8]) -> Option<u64> {
    (entry(key, 2) && value.len() >= 16).then(|| le64(value, 8))
}

fn name(key: &[u8]) -> String {
    let (units, remainder) = key[4..].as_chunks::<2>();
    let mut name = String::from_utf16_lossy(
        &units
            .iter()
            .copied()
            .map(u16::from_le_bytes)
            .collect::<Vec<_>>(),
    );
    if !remainder.is_empty() {
        name.push(char::REPLACEMENT_CHARACTER);
    }
    name
}

fn path_of(dirs: &BTreeMap<u64, Directory>, mut parent: u64, name: String) -> String {
    let mut parts = vec![name];
    for _ in 0..64 {
        if parent == ROOT_DIRECTORY {
            break;
        }
        let Some((above, component)) = dirs.get(&parent) else {
            parts.push(format!("$Orphan/dir-{parent:#x}"));
            break;
        };
        parts.push(component.clone());
        parent = *above;
    }
    parts.reverse();
    parts.join("/")
}
