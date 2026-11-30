// SPDX-License-Identifier: GPL-3.0-or-later
use super::{
    bit, inode_checksum, le16, le32, mode, raw_crc, size, Volume, DIRECTORY, EXTENTS, INLINE,
    REGULAR,
};
use crate::recovered::{within_budget, GuestFile, Reader};
use std::{
    collections::{BTreeMap, HashMap},
    io,
};

struct Node {
    inode: u64,
    bytes: Vec<u8>,
    path: String,
    kind: u8,
}

type Links = HashMap<u64, Vec<String>>;
const MAX_ANCHORS: usize = 400_000;

pub(crate) struct Anchor {
    pub offset: u64,
    pub length: usize,
    pub weight: f64,
    pub weak: bool,
    check: Check,
}

enum Check {
    Superblock {
        uuid: [u8; 16],
        group: u16,
    },
    Descriptors {
        size: usize,
        starts: Vec<[u8; 12]>,
    },
    Bitmap {
        seed: u32,
        expected: u32,
        full: bool,
    },
    Inode {
        seed: u32,
        number: u32,
    },
    InodeWeak {
        blocks: u64,
        kind: u8,
    },
    Journal(u32),
    Dot([u8; 12]),
    Directory {
        seed: u32,
        indexed: bool,
    },
    DirectoryWeak {
        inodes: u64,
        types: bool,
    },
    Extent {
        depth: u16,
        seed: Option<u32>,
    },
    Indirect(u64),
}

pub(super) enum Table {
    Extent { offset: u64, depth: u16 },
    Indirect(u64),
}

#[derive(Clone, Copy, Eq, Hash, PartialEq)]
pub(crate) struct Index {
    pub magic: &'static [u8],
    pub offset: usize,
    pub align: u64,
}

impl Anchor {
    fn new(offset: u64, length: usize, weight: f64, check: Check) -> Self {
        let weak = matches!(
            check,
            Check::InodeWeak { .. }
                | Check::DirectoryWeak { .. }
                | Check::Extent { seed: None, .. }
                | Check::Indirect(_)
        );
        Self {
            offset,
            length,
            weight,
            check,
            weak,
        }
    }

    pub fn prefix(&self) -> Option<&[u8]> {
        if let Check::Dot(prefix) = &self.check {
            Some(prefix)
        } else {
            None
        }
    }

    pub fn index(&self) -> Option<Index> {
        match self.check {
            Check::Superblock { .. } => Some(Index {
                magic: b"\x53\xef",
                offset: 56,
                align: 512,
            }),
            Check::Directory { .. } => Some(Index {
                magic: b"\x0c\0\0\xde",
                offset: self.length - 8,
                align: self.length as u64,
            }),
            Check::Extent { seed: Some(_), .. } => Some(Index {
                magic: b"\x0a\xf3",
                offset: 0,
                align: self.length as u64,
            }),
            _ => None,
        }
    }

    pub fn index_key(&self) -> Option<u64> {
        if let Check::Superblock { group, .. } = self.check {
            Some(u64::from(group))
        } else {
            None
        }
    }

    pub fn matches(&self, bytes: &[u8]) -> Option<bool> {
        Some(match &self.check {
            Check::Superblock { uuid, group } => {
                le16(bytes, 56) == 0xef53 && bytes[104..120] == *uuid && le16(bytes, 90) == *group
            }
            Check::Descriptors { size, starts } => bytes
                .chunks_exact(*size)
                .zip(starts)
                .all(|(chunk, start)| chunk[..12] == *start),
            Check::Bitmap {
                seed,
                expected,
                full,
            } => {
                let sum = raw_crc(*seed, bytes);
                *expected == if *full { sum } else { sum & 0xffff }
            }
            Check::Inode { seed, number } => inode_checksum(
                raw_crc(raw_crc(*seed, &number.to_le_bytes()), &bytes[100..104]),
                bytes,
            ),
            Check::InodeWeak { blocks, kind } => inode_sane(bytes, *kind, *blocks),
            Check::Journal(block) => {
                bytes[..4] == *b"\xc0\x3b\x39\x98"
                    && matches!(
                        u32::from_be_bytes(bytes[4..8].try_into().expect("journal type")),
                        3 | 4
                    )
                    && bytes[12..16] == block.to_be_bytes()
            }
            Check::Dot(prefix) => bytes[..4] == prefix[..4] && bytes[6] == 1 && bytes[8] == b'.',
            Check::Directory { seed, indexed } => {
                let end = bytes.len();
                if bytes[end - 12..end - 4] == *b"\0\0\0\0\x0c\0\0\xde" {
                    le32(bytes, end - 4) == raw_crc(*seed, &bytes[..end - 12])
                } else if *indexed && le32(bytes, 0) == 0 && usize::from(le16(bytes, 4)) == end {
                    return None;
                } else {
                    false
                }
            }
            Check::DirectoryWeak { inodes, types } => directory_tiles(bytes, *inodes, *types),
            Check::Extent { depth, seed } => {
                let end = 12 + 12 * usize::from(le16(bytes, 4));
                le16(bytes, 0) == 0xf30a
                    && le16(bytes, 6) == *depth
                    && le16(bytes, 2) <= le16(bytes, 4)
                    && end + 4 <= bytes.len()
                    && seed.is_none_or(|seed| le32(bytes, end) == raw_crc(seed, &bytes[..end]))
            }
            Check::Indirect(blocks) => {
                let mut ended = false;
                le32(bytes, 0) != 0
                    && bytes.as_chunks::<4>().0.iter().all(|word| {
                        let block = u64::from(le32(word, 0));
                        ended |= block == 0;
                        block < *blocks && (!ended || block == 0)
                    })
            }
        })
    }
}

impl Volume {
    pub(crate) fn written_allocation(
        &self,
        read: &mut Reader<'_>,
    ) -> io::Result<Option<(Vec<u8>, u64)>> {
        let bytes = self.blocks.div_ceil(8);
        if bytes > super::LIMIT {
            return Err(super::budget());
        }
        let mut bits = vec![0; bytes as usize];
        let mut raw = vec![0; (self.bpg / 8) as usize];
        let table_blocks = (self.ipg * self.inode_size as u64).div_ceil(self.block_size);
        for group in 0..self.groups {
            let desc = self.descriptor(group);
            let block = self.pointer(desc, 0, 32);
            if le16(desc, 18) & 2 != 0 || !(1..self.blocks).contains(&block) {
                continue;
            }
            read(self.address(block), &mut raw)?;
            let full = self.descriptor_size >= 64;
            let expected = u32::from(le16(desc, 24))
                | if full {
                    u32::from(le16(desc, 56)) << 16
                } else {
                    0
                };
            let crc = raw_crc(self.seed, &raw);
            if self.checksum && expected != if full { crc } else { crc & 0xffff } {
                continue;
            }
            let start = group * self.bpg + self.first;
            let count = (raw.len() as u64 * 8).min(self.blocks - start);
            for i in (0..count).filter(|&i| bit(&raw, i)) {
                super::set(&mut bits, start + i);
            }
        }
        for group in 0..self.groups {
            let table = self.table(group);
            for block in table..table.saturating_add(table_blocks).min(self.blocks) {
                bits[(block / 8) as usize] &= !(1 << (block & 7));
            }
        }
        let mut mark = |offset: u64, length: u64| {
            if length == 0 {
                return;
            }
            let end = offset
                .saturating_add(length)
                .saturating_sub(self.base)
                .div_ceil(self.block_size)
                .min(self.blocks);
            for block in offset.saturating_sub(self.base) / self.block_size..end {
                super::set(&mut bits, block);
            }
        };
        for group in 0..self.groups {
            let desc = self.descriptor(group);
            if le16(desc, 18) & 1 == 0 {
                let (bitmap, count) = self.inode_bitmap(read, group)?;
                if bitmap.is_some() || self.ro & 0x410 != 0 {
                    for i in 0..count {
                        if bitmap
                            .as_ref()
                            .is_some_and(|bits| i / 8 >= bits.len() as u64 || !bit(bits, i))
                        {
                            continue;
                        }
                        if let Some(at) = self.inode_offset(group * self.ipg + i + 1) {
                            mark(at, self.inode_size as u64);
                        }
                    }
                }
            }
            for block in [self.pointer(desc, 0, 32), self.pointer(desc, 4, 36)] {
                if (1..self.blocks).contains(&block) {
                    mark(self.address(block), self.block_size);
                }
            }
        }
        let gdt = (self.groups * self.descriptor_size as u64).div_ceil(self.block_size);
        let reserved = u64::from(le16(&self.superblock, 206));
        let len = (1 + gdt + reserved) * self.block_size;
        mark(self.base, len);
        for group in self.backup_groups() {
            mark(self.address(group * self.bpg + self.first), len);
        }
        let (anchors, _) = self.guest_evidence(read, &mut |_, _| true)?;
        for anchor in anchors {
            mark(anchor.offset, anchor.length as u64);
        }
        for file in self.guest_files(read)? {
            for (_, length, host) in file.extents {
                if let Some(host) = host {
                    mark(host, length);
                }
            }
        }
        if let Some(inode) = self.inode(read, self.journal_inode)? {
            let map = within_budget(self.blocks_of(read, self.journal_inode, &inode, None))?
                .unwrap_or_default();
            for (_, length, host) in self.extents(map, size(&inode)) {
                if let Some(host) = host {
                    mark(host, length);
                }
            }
        }
        Ok(Some((bits, self.blocks * self.block_size)))
    }

    fn walk(&self, read: &mut Reader<'_>, limit: usize) -> io::Result<(Vec<Node>, Links)> {
        let mut nodes = Vec::new();
        let mut links = HashMap::<u64, Vec<String>>::new();
        let mut named = BTreeMap::from([(2, 2)]);
        let mut stack = vec![(2, String::new())];
        let mut block = vec![0; self.block_size as usize];
        while let Some((inode, path)) = stack.pop().filter(|_| named.len() < limit) {
            let Some(bytes) = self.inode(read, inode)? else {
                continue;
            };
            if mode(&bytes) == DIRECTORY {
                for at in self.directory_blocks(read, inode, &bytes)? {
                    read(at, &mut block)?;
                    for (child, name, kind) in directory_entries(&block, self.incompat & 2 != 0) {
                        if child > self.inodes || name == b"." || name == b".." {
                            continue;
                        }
                        let path = format!("{path}/{}", String::from_utf8_lossy(name));
                        if let std::collections::btree_map::Entry::Vacant(slot) = named.entry(child)
                        {
                            slot.insert(kind);
                            stack.push((child, path));
                        } else if kind != 2 && child != 2 {
                            links.entry(child).or_default().push(path);
                        }
                    }
                }
            }
            nodes.push(Node {
                inode,
                bytes,
                path,
                kind: named[&inode],
            });
        }
        Ok((nodes, links))
    }

    pub fn guest_files(&self, read: &mut Reader<'_>) -> io::Result<Vec<GuestFile>> {
        let (nodes, links) = self.walk(read, 2_000_000)?;
        let mut files = Vec::new();
        for Node {
            inode, bytes, path, ..
        } in nodes
        {
            if mode(&bytes) != REGULAR
                || path.is_empty()
                || (self.checksum && !self.inode_checked(inode, &bytes))
            {
                continue;
            }
            let size = size(&bytes);
            let (extents, resident) = if le32(&bytes, 32) & INLINE != 0 {
                if size > 60 {
                    continue;
                }
                (Vec::new(), Some(bytes[40..40 + size as usize].to_vec()))
            } else {
                // A file whose own block map is over budget is passed over.
                let Some(map) = within_budget(self.blocks_of(read, inode, &bytes, None))? else {
                    continue;
                };
                (self.extents(map, size), None)
            };
            for path in
                std::iter::once(path).chain(links.get(&inode).into_iter().flatten().cloned())
            {
                files.push(GuestFile {
                    path,
                    size,
                    extents: extents.clone(),
                    resident: resident.clone(),
                    codec: None,
                });
            }
        }
        Ok(files)
    }

    pub(crate) fn guest_evidence(
        &self,
        read: &mut Reader<'_>,
        mapped: &mut dyn FnMut(u64, usize) -> bool,
    ) -> io::Result<(Vec<Anchor>, Vec<GuestFile>)> {
        let mut anchors = self.superblock_anchors();
        let (nodes, _) = self.walk(read, MAX_ANCHORS)?;
        let mut inode_types = BTreeMap::new();
        if !self.checksum {
            inode_types.extend(nodes.iter().map(|node| (node.inode, node.kind)));
        }
        let first_inode = if le32(&self.superblock, 76) == 0 {
            11
        } else {
            u64::from(le32(&self.superblock, 84))
        };
        let mut seen = 0;
        for group in 0..self.groups {
            let desc = self.descriptor(group);
            let flags = le16(desc, 18);
            if self.checksum {
                for (mask, block, size, low, high) in [
                    (
                        2,
                        self.pointer(desc, 0, 32),
                        u64::from(le32(&self.superblock, 36)) / 8,
                        24,
                        56,
                    ),
                    (1, self.pointer(desc, 4, 36), self.ipg / 8, 26, 58),
                ] {
                    if flags & mask == 0
                        && block > 0
                        && block < self.blocks
                        && size <= self.block_size
                    {
                        let full = self.descriptor_size >= 64;
                        let expected = u32::from(le16(desc, low))
                            | if full {
                                u32::from(le16(desc, high)) << 16
                            } else {
                                0
                            };
                        anchors.push(Anchor::new(
                            self.address(block),
                            size as usize,
                            1.5,
                            Check::Bitmap {
                                seed: self.seed,
                                expected,
                                full,
                            },
                        ));
                    }
                }
            }
            if flags & 1 != 0 || seen >= MAX_ANCHORS {
                continue;
            }
            let ib = self.pointer(desc, 4, 36);
            let (bits, count) = if (1..self.blocks).contains(&ib)
                && mapped(self.address(ib), self.block_size as usize)
            {
                self.inode_bitmap(read, group)?
            } else {
                let unused = u64::from(le16(desc, 28))
                    | if self.descriptor_size >= 64 {
                        u64::from(le16(desc, 50)) << 16
                    } else {
                        0
                    };
                (None, self.ipg.saturating_sub(unused))
            };
            if bits.is_none() && self.ro & 0x410 == 0 {
                continue;
            }
            for i in 0..count {
                if bits
                    .as_ref()
                    .is_some_and(|bits| i / 8 >= bits.len() as u64 || !bit(bits, i))
                {
                    continue;
                }
                if seen >= MAX_ANCHORS {
                    break;
                }
                seen += 1;
                let n = group * self.ipg + i + 1;
                if self.checksum || n >= first_inode {
                    inode_types.entry(n).or_insert(0);
                }
            }
        }
        for (number, kind) in inode_types.into_iter().take(MAX_ANCHORS) {
            if let Some(at) = self.inode_offset(number) {
                let (weight, check) = if self.checksum {
                    (
                        1.,
                        Check::Inode {
                            seed: self.seed,
                            number: number as u32,
                        },
                    )
                } else {
                    (
                        0.25,
                        Check::InodeWeak {
                            blocks: self.blocks,
                            kind,
                        },
                    )
                };
                anchors.push(Anchor::new(at, self.inode_size, weight, check));
            }
        }
        if !self.checksum && self.compat & 4 != 0 {
            if let Some(inode) = self
                .inode(read, self.journal_inode)?
                .filter(|inode| inode_sane(inode, 0, self.blocks))
            {
                if let Some((_, _, Some(at))) = self
                    .extents(
                        within_budget(self.blocks_of(read, self.journal_inode, &inode, None))?
                            .unwrap_or_default(),
                        self.block_size,
                    )
                    .first()
                {
                    anchors.push(Anchor::new(
                        *at,
                        16,
                        1.5,
                        Check::Journal(self.block_size as u32),
                    ));
                }
            }
        }
        let mut files = Vec::new();
        for Node {
            inode,
            bytes,
            kind,
            path,
        } in nodes
        {
            let flags = le32(&bytes, 32);
            let valid = if self.checksum {
                self.inode_checked(inode, &bytes)
            } else {
                inode_sane(&bytes, kind, self.blocks)
            };
            if !valid || flags & INLINE != 0 {
                continue;
            }
            let mut tables = Vec::new();
            let seed = self
                .checksum
                .then(|| self.inode_seed(inode, le32(&bytes, 100)));
            let Some(map) = within_budget(self.blocks_with_tables(
                read,
                inode,
                &bytes,
                None,
                Some(&mut tables),
            ))?
            else {
                continue;
            };
            for table in tables {
                let (at, weight, check) = match table {
                    Table::Extent { offset, depth } => (
                        offset,
                        if seed.is_some() { 2. } else { 0.5 },
                        Check::Extent { depth, seed },
                    ),
                    Table::Indirect(offset) => (offset, 0.5, Check::Indirect(self.blocks)),
                };
                anchors.push(Anchor::new(at, self.block_size as usize, weight, check));
            }
            let size = size(&bytes);
            let extents = self.extents(map, size);
            if mode(&bytes) == DIRECTORY {
                for (start, len, source) in extents {
                    let Some(source) = source else {
                        continue;
                    };
                    for i in (0..len).step_by(self.block_size as usize) {
                        if start == 0 && i == 0 {
                            let mut dot = [0; 12];
                            dot[..4].copy_from_slice(&(inode as u32).to_le_bytes());
                            dot[4..9].copy_from_slice(&[
                                12,
                                0,
                                1,
                                if self.incompat & 2 != 0 { 2 } else { 0 },
                                b'.',
                            ]);
                            anchors.push(Anchor::new(source, 12, 2., Check::Dot(dot)));
                        } else if let Some(seed) = seed {
                            anchors.push(Anchor::new(
                                source + i,
                                self.block_size as usize,
                                2.,
                                Check::Directory {
                                    seed,
                                    indexed: flags & 0x1000 != 0,
                                },
                            ));
                        } else {
                            anchors.push(Anchor::new(
                                source + i,
                                self.block_size as usize,
                                0.5,
                                Check::DirectoryWeak {
                                    inodes: self.inodes,
                                    types: self.incompat & 2 != 0,
                                },
                            ));
                        }
                    }
                }
            } else if mode(&bytes) == REGULAR && !path.is_empty() {
                files.push(GuestFile {
                    path,
                    size,
                    extents,
                    resident: None,
                    codec: None,
                });
            }
        }
        Ok((anchors, files))
    }

    fn superblock_anchors(&self) -> Vec<Anchor> {
        let uuid = self.superblock[104..120].try_into().expect("ext UUID");
        let mut anchors = vec![Anchor::new(
            self.base + 1024,
            1024,
            5.,
            Check::Superblock { uuid, group: 0 },
        )];
        for group in self.backup_groups() {
            let at = group * self.bpg + self.first;
            anchors.push(Anchor::new(
                self.address(at),
                1024,
                5.,
                Check::Superblock {
                    uuid,
                    group: group as u16,
                },
            ));
            let size = self.descriptor_size;
            let count = self.groups.min(self.block_size / size as u64);
            let starts = (0..count)
                .map(|i| {
                    self.descriptor(i)[..12]
                        .try_into()
                        .expect("descriptor addresses")
                })
                .collect();
            anchors.push(Anchor::new(
                self.address(at + 1),
                count as usize * size,
                2.,
                Check::Descriptors { size, starts },
            ));
        }
        anchors
    }

    fn backup_groups(&self) -> impl Iterator<Item = u64> + '_ {
        let recorded = [
            u64::from(le32(&self.superblock, 588)),
            u64::from(le32(&self.superblock, 592)),
        ];
        (1..self.groups).filter(move |&group| {
            if self.compat & 0x200 != 0 {
                recorded.contains(&group)
            } else {
                self.ro & 1 == 0 || backup_group(group)
            }
        })
    }
}

fn backup_group(group: u64) -> bool {
    [3, 5, 7].into_iter().any(|base| {
        let mut n = group;
        while n.is_multiple_of(base) {
            n /= base;
        }
        n == 1
    })
}

fn inode_sane(bytes: &[u8], kind: u8, blocks: u64) -> bool {
    const MODES: [u16; 8] = [
        0, REGULAR, DIRECTORY, 0x2000, 0x6000, 0x1000, 0xc000, 0xa000,
    ];
    let mode = mode(bytes);
    if !MODES[1..].contains(&mode)
        || le16(bytes, 26) == 0
        || le32(bytes, 20) != 0
        || MODES
            .get(kind as usize)
            .is_some_and(|&expected| expected != 0 && expected != mode)
    {
        return false;
    }
    let flags = le32(bytes, 32);
    if flags & INLINE != 0 {
        return true;
    }
    if flags & EXTENTS != 0 {
        return le16(bytes, 40) == 0xf30a
            && le16(bytes, 42) <= 4
            && le16(bytes, 44) == 4
            && le16(bytes, 46) <= 5;
    }
    (mode == 0xa000 && size(bytes) < 60)
        || bytes[40..100]
            .as_chunks::<4>()
            .0
            .iter()
            .all(|word| u64::from(le32(word, 0)) < blocks)
}

fn directory_entries(mut bytes: &[u8], types: bool) -> impl Iterator<Item = (u64, &[u8], u8)> {
    std::iter::from_fn(move || loop {
        if bytes.len() < 8 {
            return None;
        }
        let inode = le32(bytes, 0);
        let length = usize::from(le16(bytes, 4));
        let name = if types {
            usize::from(bytes[6])
        } else {
            usize::from(le16(bytes, 6))
        };
        if length < 8 || length > bytes.len() || name + 8 > length {
            return None;
        }
        let (row, next) = bytes.split_at(length);
        bytes = next;
        if inode != 0 && name != 0 {
            return Some((
                u64::from(inode),
                &row[8..8 + name],
                if types { row[7] } else { 0 },
            ));
        }
    })
}

fn directory_tiles(mut bytes: &[u8], inodes: u64, types: bool) -> bool {
    while !bytes.is_empty() {
        if bytes.len() < 8 {
            return false;
        }
        let length = usize::from(le16(bytes, 4));
        if length < 8
            || !length.is_multiple_of(4)
            || length > bytes.len()
            || usize::from(bytes[6]) + 8 > length
            || u64::from(le32(bytes, 0)) > inodes
            || (types && bytes[7] > 7)
        {
            return false;
        }
        bytes = &bytes[length..];
    }
    true
}
