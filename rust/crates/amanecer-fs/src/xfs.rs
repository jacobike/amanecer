// SPDX-License-Identifier: GPL-3.0-or-later
//! XFS inode and allocation trees and directory file mappings.
mod deleted;
pub mod evidence;
mod log;
#[cfg(test)]
mod tests;
mod written;

use crate::recovered::{over_budget, within_budget, Extent, Reader};
pub use deleted::Deleted;
use std::io;

const LIMIT: u64 = 256 << 20;
/// Paths and log copies held at once. The log is up to 2 GiB and is full on a volume in use.
const HELD_LIMIT: u64 = 4 << 30;
const DIR_LEAF: u64 = 32 << 30;
type BlockMap = Vec<(u64, u64, Option<u64>)>;

struct MapWalk<'a> {
    owner: u64,
    extents: BlockMap,
    visited: usize,
    observe: &'a mut dyn FnMut(u64, u16),
}

pub struct Volume {
    pub base: u64,
    pub unit: u64,
    pub units: u64,
    data_blocks: u64,
    agblocks: u64,
    agcount: u64,
    aglog: u8,
    inodelog: u8,
    inodes_per_block: u64,
    sector: u64,
    inode_size: usize,
    dir_size: u64,
    root: u64,
    v5: bool,
    ftype: bool,
    sparse: bool,
    uuid: [u8; 16],
    log_start: u64,
    log_blocks: u64,
}

impl Volume {
    pub fn open(read: &mut Reader<'_>, base: u64) -> io::Result<Self> {
        let mut head = [0; 512];
        read(base, &mut head)?;
        let unit = be32(&head, 4) as u64;
        let agblocks = be32(&head, 84) as u64;
        let agcount = be32(&head, 88) as u64;
        let sector = be16(&head, 102) as u64;
        let inode_size = be16(&head, 104) as usize;
        let inodes_per_block = be16(&head, 106) as u64;
        let (blocklog, inodelog, aglog, dirlog) = (head[120], head[123], head[124], head[192]);
        if &head[..4] != b"XFSB"
            || !(512..=65536).contains(&unit)
            || 1u64.checked_shl(blocklog.into()) != Some(unit)
            || agblocks == 0
            || !(1..1 << 20).contains(&agcount)
            || aglog >= 32
            || agblocks > 1u64 << aglog
            || !(512..=unit).contains(&sector)
            || !(256..=unit as usize).contains(&inode_size)
            || 1u64.checked_shl(inodelog.into()) != Some(inodes_per_block)
            || inodes_per_block * inode_size as u64 > unit
            || dirlog >= 8
            || (aglog as u32 + inodelog as u32) >= 64
        {
            return Err(invalid("implausible XFS geometry"));
        }
        let units = agblocks * agcount;
        if units
            .checked_mul(unit)
            .and_then(|size| base.checked_add(size))
            .is_none()
        {
            return Err(invalid("implausible XFS geometry"));
        }
        let v5 = be16(&head, 100) & 0xf == 5;
        let features = be32(&head, 216);
        Ok(Self {
            base,
            unit,
            units,
            data_blocks: be64(&head, 8),
            agblocks,
            agcount,
            aglog,
            inodelog,
            inodes_per_block,
            sector,
            inode_size,
            dir_size: unit << dirlog,
            root: be64(&head, 56),
            v5,
            ftype: features & 1 != 0 || (!v5 && be32(&head, 200) & 0x200 != 0),
            sparse: features & 2 != 0,
            uuid: head[32..48].try_into().expect("UUID"),
            log_start: be64(&head, 48),
            log_blocks: be32(&head, 96) as u64,
        })
    }

    fn ag_offset(&self, group: u64) -> u64 {
        self.base + group * self.agblocks * self.unit
    }

    fn fsb(&self, block: u64) -> Option<u64> {
        let group = block >> self.aglog;
        let within = block & ((1u64 << self.aglog) - 1);
        (group < self.agcount && within < self.agblocks)
            .then(|| self.ag_offset(group) + within * self.unit)
    }

    fn inode_offset(&self, id: u64) -> Option<u64> {
        let inum_shift = self.aglog + self.inodelog;
        let group = id >> inum_shift;
        let block = (id & ((1u64 << inum_shift) - 1)) >> self.inodelog;
        if group >= self.agcount || block >= self.agblocks {
            return None;
        }
        let slot = id & (self.inodes_per_block - 1);
        Some(self.ag_offset(group) + block * self.unit + slot * self.inode_size as u64)
    }

    fn inode(&self, read: &mut Reader<'_>, id: u64) -> io::Result<Option<Vec<u8>>> {
        let Some(offset) = self.inode_offset(id) else {
            return Ok(None);
        };
        let mut inode = vec![0; self.inode_size];
        read(offset, &mut inode)?;
        Ok((&inode[..2] == b"IN" && (!self.v5 || be64(&inode, 152) == id)).then_some(inode))
    }

    fn tree(
        &self,
        read: &mut Reader<'_>,
        inode_tree: bool,
        leaf: impl FnMut(u64, &[u8]) -> io::Result<()>,
    ) -> io::Result<()> {
        self.tree_observed(read, inode_tree, leaf, |_, _| {})
    }

    fn tree_observed(
        &self,
        read: &mut Reader<'_>,
        inode_tree: bool,
        mut leaf: impl FnMut(u64, &[u8]) -> io::Result<()>,
        mut visit: impl FnMut(u64, u64),
    ) -> io::Result<()> {
        let mut header = vec![0; self.sector as usize];
        let mut node = vec![0; self.unit as usize];
        let head = if self.v5 { 56 } else { 16 };
        let (magic, slot, level, leaf_size, index_size) = if inode_tree {
            (b"XAGI", 20, 24, 16, 8)
        } else {
            (b"XAGF", 16, 28, 8, 12)
        };
        for ag in 0..self.agcount {
            read(
                self.ag_offset(ag) + self.sector * if inode_tree { 2 } else { 1 },
                &mut header,
            )?;
            if &header[..4] != magic || be32(&header, 8) as u64 != ag {
                continue;
            }
            let height = be32(&header, level);
            if height == 0 || height > 64 {
                continue;
            }
            let mut stack = vec![(be32(&header, slot) as u64, height - 1)];
            let mut visited = 0;
            while let Some((block, level)) = stack.pop() {
                if visited == 100_000 {
                    break;
                }
                visited += 1;
                if block == 0 || block >= self.agblocks {
                    continue;
                }
                let offset = self.ag_offset(ag) + block * self.unit;
                visit(ag, offset);
                read(offset, &mut node)?;
                let correct = if inode_tree {
                    &node[..4] == if self.v5 { b"IAB3" } else { b"IABT" }
                        && (!self.v5
                            || (be64(&node, 16) == (offset - self.base) / 512
                                && node[32..48] == self.uuid
                                && be32(&node, 48) as u64 == ag))
                } else {
                    matches!(&node[..4], b"ABTB" | b"AB3B")
                };
                if !correct || be16(&node, 4) as u32 != level {
                    continue;
                }
                let count = be16(&node, 6) as usize;
                if level == 0 {
                    for row in node[head..].chunks_exact(leaf_size).take(count) {
                        leaf(ag, row)?;
                    }
                } else {
                    let max = (node.len() - head) / index_size;
                    let ptr = head + max * (index_size - 4);
                    for i in 0..max.min(count) {
                        stack.push((be32(&node, ptr + 4 * i) as u64, level - 1));
                    }
                    // Not reached: a tree has at most 64 levels of at most 8190 entries each.
                    if stack.len() > 1 << 20 {
                        return Err(invalid("XFS tree exceeds its walk budget"));
                    }
                }
            }
        }
        Ok(())
    }

    pub(crate) fn allocation(&self, read: &mut Reader<'_>) -> io::Result<Vec<u8>> {
        if self.units.div_ceil(8) > LIMIT {
            return Err(invalid("XFS allocation geometry exceeds its read budget"));
        }
        let mut bitmap = vec![0xff; self.units.div_ceil(8) as usize + 1];
        self.tree(read, false, |ag, row| {
            let first = be32(row, 0) as u64;
            let end = (first + be32(row, 4) as u64).min(self.agblocks);
            if end > first {
                clear(
                    &mut bitmap,
                    ag * self.agblocks + first,
                    ag * self.agblocks + end,
                );
            }
            Ok(())
        })?;
        Ok(bitmap)
    }

    fn fork<'a>(&self, inode: &'a [u8]) -> &'a [u8] {
        let start = if self.v5 { 176 } else { 100 };
        let end = if inode[82] == 0 {
            inode.len()
        } else {
            inode.len().min(start + inode[82] as usize * 8)
        };
        &inode[start..end]
    }

    fn map(&self, read: &mut Reader<'_>, id: u64, inode: &[u8]) -> io::Result<BlockMap> {
        self.map_observed(read, id, inode, |_, _| {})
    }

    fn map_observed(
        &self,
        read: &mut Reader<'_>,
        id: u64,
        inode: &[u8],
        mut observe: impl FnMut(u64, u16),
    ) -> io::Result<BlockMap> {
        let fork = self.fork(inode);
        let mut walk = MapWalk {
            owner: id,
            extents: Vec::new(),
            visited: 0,
            observe: &mut observe,
        };
        if inode[5] == 2 {
            self.records(fork, be32(inode, 76) as usize, &mut walk.extents, false);
        } else if inode[5] == 3 && fork.len() >= 4 {
            let slots = (fork.len() - 4) / 16;
            let count = (be16(fork, 2) as usize).min(slots);
            let level = be16(fork, 0);
            if (1..=9).contains(&level) {
                let pointers = &fork[4 + slots * 8..4 + slots * 8 + count * 8];
                self.map_tree(read, level - 1, pointers, &mut walk)?;
            }
        }
        Ok(walk.extents)
    }

    fn map_tree(
        &self,
        read: &mut Reader<'_>,
        level: u16,
        pointers: &[u8],
        walk: &mut MapWalk<'_>,
    ) -> io::Result<()> {
        let header = if self.v5 { 72 } else { 24 };
        let mut bytes = vec![0; self.unit as usize];
        for pointer in pointers.as_chunks::<8>().0 {
            walk.visited += 1;
            if walk.visited > 1 << 20 || walk.extents.len() > 1 << 22 {
                return Err(over_budget("XFS extent tree exceeds its walk budget"));
            }
            let Some(offset) = self.fsb(u64::from_be_bytes(*pointer)) else {
                continue;
            };
            (walk.observe)(offset, level);
            read(offset, &mut bytes)?;
            if &bytes[..4] != if self.v5 { b"BMA3" } else { b"BMAP" }
                || be16(&bytes, 4) != level
                || (self.v5
                    && (be64(&bytes, 24) != (offset - self.base) / 512
                        || bytes[40..56] != self.uuid
                        || be64(&bytes, 56) != walk.owner))
            {
                continue;
            }
            let count = be16(&bytes, 6) as usize;
            if level == 0 {
                self.records(&bytes[header..], count, &mut walk.extents, false);
            } else {
                let slots = (bytes.len() - header) / 16;
                let start = header + slots * 8;
                self.map_tree(
                    read,
                    level - 1,
                    &bytes[start..start + count.min(slots) * 8],
                    walk,
                )?;
            }
        }
        Ok(())
    }

    fn records(&self, bytes: &[u8], max: usize, map: &mut BlockMap, stale: bool) {
        let mut end = 0;
        for row in bytes.as_chunks::<16>().0.iter().take(max) {
            let (low, high) = (be64(row, 0), be64(row, 8));
            let logical = (low & ((1 << 63) - 1)) >> 9;
            let physical = self.fsb(((low & 0x1ff) << 43) | (high >> 21));
            let count = high & 0x1fffff;
            let unwritten = low >> 63 != 0;
            if stale
                && (unwritten
                    || physical.is_none()
                    || count == 0
                    || count > self.agblocks
                    || logical < end)
            {
                break;
            }
            end = logical + count;
            map.push((logical, count, if unwritten { None } else { physical }));
        }
    }

    fn extents(&self, mut blocks: BlockMap, size: u64) -> Vec<Extent> {
        blocks.sort_by_key(|(logical, _, _)| *logical);
        let mut out: Vec<Extent> = Vec::new();
        let mut pos = 0;
        for (block, count, source) in blocks {
            let offset = block.saturating_mul(self.unit);
            if offset >= size {
                break;
            }
            if offset > pos {
                out.push((pos, offset - pos, None));
            }
            let len = (count * self.unit).min(size - offset);
            if let Some((last, n, Some(physical))) = out.last_mut().filter(|(last, n, physical)| {
                *last + *n == offset
                    && physical
                        .and_then(|p| p.checked_add(*n))
                        .is_some_and(|p| Some(p) == source)
            }) {
                let _ = (last, physical);
                *n += len;
            } else {
                out.push((offset, len, source));
            }
            pos = offset + len;
        }
        if pos < size {
            out.push((pos, size - pos, None));
        }
        out
    }

    fn directory_blocks(
        &self,
        read: &mut Reader<'_>,
        id: u64,
        inode: &[u8],
    ) -> io::Result<Vec<u64>> {
        let mut blocks = Vec::new();
        if inode[5] == 1 {
            return Ok(blocks);
        }
        // A directory whose own map is over budget is passed over; one that claims more
        // blocks than any directory holds is read up to the budget.
        let Some(map) = within_budget(self.map(read, id, inode))? else {
            return Ok(blocks);
        };
        for (logical, len, source) in self.extents(map, be64(inode, 56).min(DIR_LEAF)) {
            if let Some(source) = source {
                let remainder = (self.dir_size - logical % self.dir_size) % self.dir_size;
                let room = (1usize << 20) - blocks.len();
                blocks.extend(
                    (remainder..len)
                        .step_by(self.dir_size as usize)
                        .take(room)
                        .filter_map(|n| source.checked_add(n)),
                );
            }
        }
        Ok(blocks)
    }

    fn shortform(&self, bytes: &[u8]) -> Vec<(u64, String)> {
        let mut entries = Vec::new();
        if bytes.len() < 6 {
            return entries;
        }
        let wide = bytes[1] != 0;
        let word = if wide { 8 } else { 4 };
        let mut pos = 2 + word;
        for _ in 0..if bytes[0] > 0 { bytes[0] } else { bytes[1] } {
            if pos + 3 > bytes.len() {
                break;
            }
            let count = bytes[pos] as usize;
            let name = pos + 3;
            let inode = name + count + usize::from(self.ftype);
            if inode + word > bytes.len() {
                break;
            }
            let id = if wide {
                be64(bytes, inode)
            } else {
                be32(bytes, inode) as u64
            };
            entries.push((
                id,
                String::from_utf8_lossy(&bytes[name..name + count]).into_owned(),
            ));
            pos = inode + word;
        }
        entries
    }

    fn data_entries(&self, bytes: &[u8]) -> Vec<(u64, String)> {
        let mut out = Vec::new();
        self.directory_entries(
            bytes,
            |id, name, _| out.push((id, String::from_utf8_lossy(name).into_owned())),
            |_| {},
        );
        out
    }

    fn directory_entries(
        &self,
        bytes: &[u8],
        mut live: impl FnMut(u64, &[u8], usize),
        mut free: impl FnMut(&[u8]),
    ) {
        let header = if self.v5 { 64 } else { 16 };
        if bytes.len() < header || !matches!(&bytes[..4], b"XDB3" | b"XDD3" | b"XD2B" | b"XD2D") {
            return;
        }
        let end = if matches!(&bytes[..4], b"XDB3" | b"XD2B") {
            bytes
                .len()
                .saturating_sub(8 + 8 * be32(bytes, bytes.len() - 8) as usize)
        } else {
            bytes.len()
        };
        let mut pos = header;
        while pos + 8 < end {
            if be16(bytes, pos) == 0xffff {
                let count = be16(bytes, pos + 2) as usize;
                if count < 8 || !count.is_multiple_of(8) || pos + count > end {
                    break;
                }
                free(&bytes[pos..pos + count]);
                pos += count;
            } else {
                let count = bytes[pos + 8] as usize;
                if count == 0 || pos + 9 + count > end {
                    break;
                }
                live(be64(bytes, pos), &bytes[pos + 9..pos + 9 + count], pos);
                pos += self.entry_size(count);
            }
        }
    }

    fn entry_size(&self, count: usize) -> usize {
        (9 + count + usize::from(self.ftype) + 2).next_multiple_of(8)
    }
}

fn clear(bytes: &mut [u8], mut start: u64, end: u64) {
    while start < end && !start.is_multiple_of(8) {
        bytes[(start / 8) as usize] &= !(1 << (start % 8));
        start += 1;
    }
    if end - start >= 8 {
        bytes[(start / 8) as usize..(end / 8) as usize].fill(0);
        start = end & !7;
    }
    while start < end {
        bytes[(start / 8) as usize] &= !(1 << (start % 8));
        start += 1;
    }
}
fn mode(bytes: &[u8]) -> u16 {
    be16(bytes, 2) & 0xf000
}
fn be16(bytes: &[u8], i: usize) -> u16 {
    u16::from_be_bytes(bytes[i..i + 2].try_into().expect("bounded field"))
}
fn be32(bytes: &[u8], i: usize) -> u32 {
    u32::from_be_bytes(bytes[i..i + 4].try_into().expect("bounded field"))
}
fn be64(bytes: &[u8], i: usize) -> u64 {
    u64::from_be_bytes(bytes[i..i + 8].try_into().expect("bounded field"))
}
fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
