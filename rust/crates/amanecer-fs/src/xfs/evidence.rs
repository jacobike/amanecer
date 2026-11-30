// SPDX-License-Identifier: GPL-3.0-or-later
//! Live guest paths and structural placement evidence from XFS metadata.

use super::{be16, be32, be64, invalid, mode, BlockMap, Volume, DIR_LEAF, HELD_LIMIT};
use crate::recovered::{within_budget, GuestFile, Reader};
use std::{
    collections::{HashMap, HashSet},
    io,
};

const MAX_PATHS: usize = 2_000_000;
const MAX_METADATA: usize = 1 << 21;

pub enum Evidence {
    Metadata(Anchor),
    File(GuestFile),
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct Index {
    pub magic: &'static [u8],
    pub offset: usize,
    pub align: u64,
    pub key_offset: usize,
    pub key_width: usize,
    pub key: u64,
}

pub struct Anchor {
    pub offset: u64,
    pub length: usize,
    pub weight: f64,
    pub weak: bool,
    check: Check,
}

enum Check {
    Super([u8; 16]),
    Ag {
        magic: &'static [u8; 4],
        number: u64,
        uuid: Option<([u8; 16], usize)>,
    },
    Tree {
        magic: &'static [u8; 4],
        address: u64,
        number: u64,
        uuid: [u8; 16],
    },
    WeakTree {
        inode_limit: u64,
    },
    Inode(u64),
    WeakInode,
    Map {
        level: u16,
        identity: Option<(u64, u64, [u8; 16])>,
    },
    Directory {
        address: u64,
        owner: u64,
    },
    Dot(u64),
    WeakDataDirectory {
        ftype: bool,
        inode_shift: u8,
        groups: u64,
    },
    WeakLeafDirectory,
}

impl Anchor {
    fn new(offset: u64, length: usize, weight: f64, check: Check) -> Self {
        let weak = matches!(
            check,
            Check::WeakTree { .. }
                | Check::WeakInode
                | Check::Map { identity: None, .. }
                | Check::WeakDataDirectory { .. }
                | Check::WeakLeafDirectory
        );
        Self {
            offset,
            length,
            weight,
            weak,
            check,
        }
    }

    pub fn index(&self) -> Option<Index> {
        let (magic, key_offset, key_width, key): (&[u8], _, _, _) = match self.check {
            Check::Ag { magic, number, .. } => (magic, 8, 4, number),
            Check::Tree { magic, address, .. } => (magic, 16, 8, address),
            Check::Inode(number) => (b"IN", 152, 8, number),
            Check::Map {
                identity: Some((address, _, _)),
                ..
            } => (b"BMA3", 24, 8, address),
            _ => return None,
        };
        Some(Index {
            magic,
            offset: 0,
            align: 512,
            key_offset,
            key_width,
            key,
        })
    }

    /// XFS metadata predicates return a Boolean. Unmapped bytes are handled by the caller.
    pub fn matches(&self, bytes: &[u8]) -> bool {
        if bytes.len() < self.length {
            return false;
        }
        let bytes = &bytes[..self.length];
        match self.check {
            Check::Super(uuid) => bytes.starts_with(b"XFSB") && bytes[32..48] == uuid,
            Check::Ag {
                magic,
                number,
                uuid,
            } => {
                bytes.starts_with(magic)
                    && u64::from(be32(bytes, 8)) == number
                    && uuid.is_none_or(|(uuid, offset)| bytes[offset..offset + 16] == uuid)
            }
            Check::Tree {
                magic,
                address,
                number,
                uuid,
            } => {
                bytes.starts_with(magic)
                    && be64(bytes, 16) == address
                    && bytes[32..48] == uuid
                    && u64::from(be32(bytes, 48)) == number
            }
            Check::WeakTree { inode_limit } => weak_tree(bytes, inode_limit),
            Check::Inode(number) => bytes.starts_with(b"IN") && be64(bytes, 152) == number,
            Check::WeakInode => weak_inode(bytes),
            Check::Map { level, identity } => {
                be16(bytes, 4) == level
                    && match identity {
                        Some((address, owner, uuid)) => {
                            bytes.starts_with(b"BMA3")
                                && be64(bytes, 24) == address
                                && bytes[40..56] == uuid
                                && be64(bytes, 56) == owner
                        }
                        None => bytes.starts_with(b"BMAP"),
                    }
            }
            Check::Directory { address, owner } => {
                (matches!(&bytes[..4], b"XDB3" | b"XDD3" | b"XDF3")
                    && be64(bytes, 8) == address
                    && be64(bytes, 40) == owner)
                    || (matches!(&bytes[8..10], b"\x3d\xf1" | b"\x3d\xff" | b"\x3e\xbe")
                        && be64(bytes, 16) == address
                        && be64(bytes, 48) == owner)
            }
            Check::Dot(owner) => {
                matches!(&bytes[..4], b"XD2B" | b"XD2D")
                    && be64(bytes, 16) == owner
                    && bytes[24] == 1
                    && bytes[25] == b'.'
            }
            Check::WeakDataDirectory {
                ftype,
                inode_shift,
                groups,
            } => weak_directory(bytes, ftype, inode_shift, groups),
            Check::WeakLeafDirectory => {
                matches!(&bytes[8..10], b"\xd2\xf1" | b"\xd2\xff" | b"\xfe\xbe")
            }
        }
    }
}

#[derive(Default)]
struct Links {
    by_id: HashMap<u64, usize>,
    ordered: Vec<(u64, Vec<String>)>,
}

impl Links {
    fn push(&mut self, id: u64, path: String) {
        let index = *self.by_id.entry(id).or_insert_with(|| {
            self.ordered.push((id, Vec::new()));
            self.ordered.len() - 1
        });
        self.ordered[index].1.push(path);
    }
}

impl Volume {
    pub fn guest_files(&self, read: &mut Reader<'_>) -> io::Result<Vec<GuestFile>> {
        let mut files = Vec::new();
        let mut by_id = HashMap::new();
        let links = self.guest_walk(read, MAX_PATHS, true, |read, id, inode, path| {
            if mode(inode) != 0x8000 || path.is_empty() {
                return Ok(());
            }
            let size = be64(inode, 56);
            let (extents, resident) = match inode[5] {
                1 => {
                    let fork = self.fork(inode);
                    (
                        Vec::new(),
                        Some(fork[..size.min(fork.len() as u64) as usize].to_vec()),
                    )
                }
                2 | 3 => {
                    // A file whose own extent tree is over budget is passed over.
                    let Some(map) = within_budget(self.map(read, id, inode))? else {
                        return Ok(());
                    };
                    (self.extents(map, size), None)
                }
                _ => return Ok(()),
            };
            by_id.insert(id, files.len());
            files.push(GuestFile {
                path: path.to_owned(),
                size,
                extents,
                resident,
                codec: None,
            });
            Ok(())
        })?;
        for (id, paths) in links.ordered {
            let Some(&index) = by_id.get(&id) else {
                continue;
            };
            for path in paths {
                let file = &files[index];
                files.push(GuestFile {
                    path,
                    size: file.size,
                    extents: file.extents.clone(),
                    resident: file.resident.clone(),
                    codec: file.codec,
                });
            }
        }
        Ok(files)
    }

    fn guest_walk(
        &self,
        read: &mut Reader<'_>,
        maximum: usize,
        collect_links: bool,
        mut visit: impl FnMut(&mut Reader<'_>, u64, &[u8], &str) -> io::Result<()>,
    ) -> io::Result<Links> {
        let mut stack = vec![(self.root, String::new())];
        let mut seen = HashSet::from([self.root]);
        let mut links = Links::default();
        let mut block = vec![0; self.dir_size as usize];
        let mut bytes = 0usize;
        while let Some((id, path)) = stack.pop() {
            if seen.len() >= maximum {
                break;
            }
            let Some(inode) = self.inode(read, id)? else {
                continue;
            };
            visit(read, id, &inode, &path)?;
            if mode(&inode) != 0x4000 {
                continue;
            }
            let mut add = |entries: Vec<(u64, String)>| -> io::Result<()> {
                for (child, name) in entries {
                    if matches!(name.as_str(), "." | "..") {
                        continue;
                    }
                    let first = seen.insert(child);
                    if first || collect_links {
                        bytes += path.len() + name.len() + 1;
                        if bytes as u64 > HELD_LIMIT {
                            return Err(invalid("XFS paths exceed their walk budget"));
                        }
                        let name = format!("{path}/{name}");
                        if first {
                            stack.push((child, name));
                        } else {
                            links.push(child, name);
                        }
                    }
                }
                Ok(())
            };
            if inode[5] == 1 {
                add(self.shortform(self.fork(&inode)))?;
            } else {
                for offset in self.directory_blocks(read, id, &inode)? {
                    read(offset, &mut block)?;
                    add(self.data_entries(&block))?;
                }
            }
        }
        Ok(links)
    }

    pub fn guest_evidence(
        &self,
        read: &mut Reader<'_>,
        max_records: usize,
    ) -> io::Result<Vec<Evidence>> {
        let mut result = Vec::new();
        let mut group_header = vec![0; self.sector as usize];
        for group in 0..self.agcount {
            let start = self.ag_offset(group);
            let agf = start + self.sector;
            let agi = agf + self.sector;
            push(&mut result, start, 64, 5., Check::Super(self.uuid));
            push(
                &mut result,
                agf,
                96,
                3.,
                Check::Ag {
                    magic: b"XAGF",
                    number: group,
                    uuid: self.v5.then_some((self.uuid, 64)),
                },
            );
            push(
                &mut result,
                agi,
                312,
                3.,
                Check::Ag {
                    magic: b"XAGI",
                    number: group,
                    uuid: self.v5.then_some((self.uuid, 296)),
                },
            );
            read(agf, &mut group_header)?;
            if self.v5
                && group_header.starts_with(b"XAGF")
                && u64::from(be32(&group_header, 8)) == group
            {
                for (field, magic) in [(16, b"AB3B"), (20, b"AB3C")] {
                    let block = u64::from(be32(&group_header, field));
                    if (1..self.agblocks).contains(&block) {
                        let offset = start + block * self.unit;
                        push(
                            &mut result,
                            offset,
                            56,
                            2.,
                            self.tree_check(magic, offset, group),
                        );
                    }
                }
            }
        }
        self.inode_evidence(read, max_records, &mut result)?;
        self.guest_walk(read, max_records, false, |read, id, inode, path| {
            if !matches!(inode[5], 2 | 3) {
                return Ok(());
            }
            let map = within_budget(self.map_observed(read, id, inode, |offset, level| {
                let identity = self
                    .v5
                    .then_some(((offset - self.base) / 512, id, self.uuid));
                push(
                    &mut result,
                    offset,
                    72,
                    if self.v5 { 2. } else { 0.5 },
                    Check::Map { level, identity },
                );
            }))?;
            let Some(map) = map else {
                return Ok(());
            };
            match mode(inode) {
                0x4000 => self.directory_evidence(id, &map, &mut result),
                0x8000 if !path.is_empty() => {
                    let size = be64(inode, 56);
                    result.push(Evidence::File(GuestFile {
                        path: path.to_owned(),
                        size,
                        extents: self.extents(map, size),
                        resident: None,
                        codec: None,
                    }));
                }
                _ => {}
            }
            Ok(())
        })?;
        Ok(result)
    }

    fn tree_check(&self, magic: &'static [u8; 4], offset: u64, number: u64) -> Check {
        Check::Tree {
            magic,
            address: (offset - self.base) / 512,
            number,
            uuid: self.uuid,
        }
    }

    fn inode_evidence(
        &self,
        read: &mut Reader<'_>,
        max: usize,
        result: &mut Vec<Evidence>,
    ) -> io::Result<()> {
        let mut slots = Vec::new();
        let mut have_chunk = false;
        self.tree_observed(
            read,
            true,
            |group, row| {
                let first = (group << (self.aglog + self.inodelog)) | u64::from(be32(row, 0));
                let holes = if self.sparse { be16(row, 4) } else { 0 };
                for i in 0..64u64 {
                    if holes >> (i / 4) & 1 != 0 {
                        continue;
                    }
                    have_chunk = true;
                    if slots.len() >= max {
                        break;
                    }
                    if let Some(id) = first.checked_add(i) {
                        slots.push(id);
                    }
                }
                Ok(())
            },
            |group, offset| {
                if self.v5 {
                    push(
                        result,
                        offset,
                        56,
                        2.,
                        self.tree_check(b"IAB3", offset, group),
                    );
                } else {
                    push(
                        result,
                        offset,
                        self.unit as usize,
                        0.5,
                        Check::WeakTree {
                            inode_limit: self.agblocks << self.inodelog,
                        },
                    );
                }
            },
        )?;
        if self.v5 && !have_chunk {
            slots.extend((0..64).take(max).filter_map(|id| self.root.checked_add(id)));
        }
        for id in slots {
            if let Some(offset) = self.inode_offset(id) {
                if self.v5 {
                    push(result, offset, 176, 1., Check::Inode(id));
                } else {
                    push(result, offset, 100, 0.25, Check::WeakInode);
                }
            }
        }
        Ok(())
    }

    fn directory_evidence(&self, id: u64, map: &BlockMap, result: &mut Vec<Evidence>) {
        for &(logical, count, source) in map {
            let Some(source) = source else {
                continue;
            };
            for delta in (0..count * self.unit).step_by(self.dir_size as usize) {
                // A block past the end of the address space is no evidence, nor is one more
                // than the evidence held.
                let Some(offset) = source.checked_add(delta).filter(|_| !full(result)) else {
                    break;
                };
                if self.v5 {
                    push(
                        result,
                        offset,
                        64,
                        2.,
                        Check::Directory {
                            address: (offset - self.base) / 512,
                            owner: id,
                        },
                    );
                } else {
                    let logical = logical + delta / self.unit;
                    if logical == 0 {
                        push(result, offset, 32, 1.5, Check::Dot(id));
                    } else if logical < DIR_LEAF / self.unit {
                        push(
                            result,
                            offset,
                            self.dir_size as usize,
                            0.5,
                            Check::WeakDataDirectory {
                                ftype: self.ftype,
                                inode_shift: self.aglog + self.inodelog,
                                groups: self.agcount,
                            },
                        );
                    } else {
                        push(result, offset, 16, 0.5, Check::WeakLeafDirectory);
                    }
                }
            }
        }
    }
}

/// Add one piece of evidence. Past the most that is held, damaged metadata adds no more;
/// the recovery goes on with what there is.
fn push(out: &mut Vec<Evidence>, offset: u64, length: usize, weight: f64, check: Check) {
    if !full(out) {
        out.push(Evidence::Metadata(Anchor::new(
            offset, length, weight, check,
        )));
    }
}

fn full(out: &[Evidence]) -> bool {
    out.len() >= MAX_METADATA
}

fn weak_inode(bytes: &[u8]) -> bool {
    if !bytes.starts_with(b"IN") || !(1..=3).contains(&bytes[4]) {
        return false;
    }
    let format = bytes[5];
    match mode(bytes) {
        0 => true,
        0x8000 => matches!(format, 2 | 3),
        0x4000 => (1..=3).contains(&format),
        0x1000 | 0x2000 | 0x6000 | 0xa000 | 0xc000 => format <= 4,
        _ => false,
    }
}

fn weak_tree(bytes: &[u8], inode_limit: u64) -> bool {
    let level = be16(bytes, 4);
    let count = usize::from(be16(bytes, 6));
    if !bytes.starts_with(b"IABT")
        || level > 8
        || count == 0
        || count > (bytes.len() - 16) / if level == 0 { 16 } else { 8 }
    {
        return false;
    }
    if level != 0 {
        return true;
    }
    let mut last = None;
    for row in bytes[16..].as_chunks::<16>().0.iter().take(count) {
        let first = u64::from(be32(row, 0));
        if !first.is_multiple_of(64) || first >= inode_limit || last.is_some_and(|id| id >= first) {
            return false;
        }
        last = Some(first);
    }
    true
}

fn weak_directory(bytes: &[u8], ftype: bool, inode_shift: u8, groups: u64) -> bool {
    if !matches!(&bytes[..4], b"XD2B" | b"XD2D") {
        return false;
    }
    let end = if bytes.starts_with(b"XD2B") {
        bytes
            .len()
            .saturating_sub(8 + 8 * be32(bytes, bytes.len() - 8) as usize)
    } else {
        bytes.len()
    };
    let mut entries = 0;
    let mut pos = 16;
    while pos + 8 < end {
        if be16(bytes, pos) == 0xffff {
            let count = usize::from(be16(bytes, pos + 2));
            if count < 8 || !count.is_multiple_of(8) {
                break;
            }
            pos += count;
        } else {
            let length = usize::from(bytes[pos + 8]);
            if length == 0 {
                break;
            }
            if be64(bytes, pos) >> inode_shift >= groups {
                return false;
            }
            entries += 1;
            pos += (11 + length + usize::from(ftype)).next_multiple_of(8);
        }
    }
    entries > 0
}
