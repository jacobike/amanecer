// SPDX-License-Identifier: GPL-3.0-or-later
//! Read-only ext2/3/4 geometry, inode and block maps.
mod deleted;
pub(crate) mod evidence;
mod journal;
#[cfg(test)]
mod tests;

use crate::recovered::{over_budget, within_budget, Extent, Reader};
use amanecer_native::kernels::crc32c;
pub use deleted::Deleted;
use std::{collections::HashSet, io};

const EXTENTS: u32 = 0x80000;
const INLINE: u32 = 0x10000000;
const DIRECTORY: u16 = 0x4000;
const REGULAR: u16 = 0x8000;
const LIMIT: u64 = 256 << 20;
/// Journal copies, deleted inodes and paths held at once. A default journal is up to 1 GiB and
/// is full on a volume in use, and one mass deletion leaves millions of inodes.
const HELD_LIMIT: u64 = 2 << 30;
type BlockMap = Vec<(u64, u64, Option<u64>)>;

pub struct Volume {
    pub base: u64,
    pub block_size: u64,
    pub blocks: u64,
    first: u64,
    bpg: u64,
    ipg: u64,
    inodes: u64,
    inode_size: usize,
    descriptor_size: usize,
    groups: u64,
    compat: u32,
    incompat: u32,
    ro: u32,
    checksum: bool,
    seed: u32,
    journal_inode: u64,
    descriptors: Vec<u8>,
    superblock: [u8; 1024],
}

impl Volume {
    pub fn open(read: &mut Reader<'_>, base: u64) -> io::Result<Self> {
        let mut sb = [0; 1024];
        read(base.checked_add(1024).ok_or_else(geometry)?, &mut sb)?;
        if le16(&sb, 56) != 0xef53 || le32(&sb, 24) > 6 {
            return Err(geometry());
        }
        let block_size = 1024u64 << le32(&sb, 24);
        let inodes = le32(&sb, 0) as u64;
        let first = le32(&sb, 20) as u64;
        let bpg = le32(&sb, 32) as u64;
        let ipg = le32(&sb, 40) as u64;
        let inode_size = if le32(&sb, 76) == 0 {
            128
        } else {
            le16(&sb, 88) as usize
        };
        let compat = le32(&sb, 92);
        let incompat = le32(&sb, 96);
        let ro = le32(&sb, 100);
        let blocks = if incompat & 0x80 != 0 {
            le32(&sb, 4) as u64 | (le32(&sb, 336) as u64) << 32
        } else {
            le32(&sb, 4) as u64
        };
        let descriptor_size = if incompat & 0x80 != 0 {
            le16(&sb, 254) as usize
        } else {
            32
        };
        if bpg == 0
            || ipg == 0
            || bpg > 8 * block_size
            || ipg > 8 * block_size
            || !(128..=block_size as usize).contains(&inode_size)
            || !(32..=1024).contains(&descriptor_size)
            || !descriptor_size.is_power_of_two()
            || blocks
                .checked_mul(block_size)
                .and_then(|n| base.checked_add(n))
                .is_none()
            || first > 1
        {
            return Err(geometry());
        }
        if blocks <= first {
            return Err(group_count());
        }
        let groups = (blocks - first).div_ceil(bpg);
        if groups >= 1 << 24 || groups * descriptor_size as u64 > 64 << 20 {
            return Err(group_count());
        }
        let seed = if incompat & 0x2000 != 0 {
            le32(&sb, 624)
        } else {
            raw_crc(u32::MAX, &sb[104..120])
        };
        let mut descriptors = vec![0; groups as usize * descriptor_size];
        let gdt = base
            .checked_add((first + 1) * block_size)
            .ok_or_else(geometry)?;
        read(gdt, &mut descriptors)?;
        Ok(Self {
            base,
            block_size,
            blocks,
            first,
            bpg,
            ipg,
            inodes,
            inode_size,
            descriptor_size,
            groups,
            compat,
            incompat,
            ro,
            checksum: ro & 0x400 != 0,
            seed,
            journal_inode: le32(&sb, 224) as u64,
            descriptors,
            superblock: sb,
        })
    }

    fn descriptor(&self, group: u64) -> &[u8] {
        let start = group as usize * self.descriptor_size;
        &self.descriptors[start..start + self.descriptor_size]
    }

    fn pointer(&self, desc: &[u8], low: usize, high: usize) -> u64 {
        let low = le32(desc, low) as u64;
        if self.descriptor_size >= 64 {
            low | (le32(desc, high) as u64) << 32
        } else {
            low
        }
    }

    fn table(&self, group: u64) -> u64 {
        self.pointer(self.descriptor(group), 8, 40)
    }

    fn address(&self, block: u64) -> u64 {
        self.base + block * self.block_size
    }

    fn inode(&self, read: &mut Reader<'_>, number: u64) -> io::Result<Option<Vec<u8>>> {
        let Some(start) = self.inode_offset(number) else {
            return Ok(None);
        };
        let mut bytes = vec![0; self.inode_size];
        read(start, &mut bytes)?;
        Ok(Some(bytes))
    }

    fn inode_offset(&self, number: u64) -> Option<u64> {
        if number == 0 || number > self.inodes {
            return None;
        }
        let (group, slot) = ((number - 1) / self.ipg, (number - 1) % self.ipg);
        if group >= self.groups {
            return None;
        }
        let block = self.table(group);
        if block == 0 || block >= self.blocks {
            return None;
        }
        self.address(block)
            .checked_add(slot * self.inode_size as u64)
    }

    fn inode_seed(&self, number: u64, generation: u32) -> u32 {
        raw_crc(
            raw_crc(self.seed, &(number as u32).to_le_bytes()),
            &generation.to_le_bytes(),
        )
    }

    fn inode_checked(&self, number: u64, inode: &[u8]) -> bool {
        inode_checksum(self.inode_seed(number, le32(inode, 100)), inode)
    }

    pub(crate) fn allocation(&self, read: &mut Reader<'_>) -> io::Result<Vec<u8>> {
        let len = self.blocks.div_ceil(8);
        if len > LIMIT {
            return Err(budget());
        }
        let mut bitmap = vec![0; len as usize];
        let mut raw = vec![0; (self.bpg / 8) as usize];
        for group in 0..self.groups {
            let desc = self.descriptor(group);
            let block = self.pointer(desc, 0, 32);
            if le16(desc, 18) & 2 != 0 || block == 0 || block >= self.blocks {
                continue;
            }
            let start = group * self.bpg + self.first;
            read(self.address(block), &mut raw)?;
            let count = self.bpg.min(self.blocks - start).min(raw.len() as u64 * 8);
            if start.is_multiple_of(8) && count.is_multiple_of(8) {
                bitmap[(start / 8) as usize..((start + count) / 8) as usize]
                    .copy_from_slice(&raw[..(count / 8) as usize]);
            } else {
                for i in (0..count).filter(|i| bit(&raw, *i)) {
                    set(&mut bitmap, start + i);
                }
            }
        }
        for i in 0..self.first {
            set(&mut bitmap, i)
        }
        Ok(bitmap)
    }

    fn inode_bitmap(
        &self,
        read: &mut Reader<'_>,
        group: u64,
    ) -> io::Result<(Option<Vec<u8>>, u64)> {
        let desc = self.descriptor(group);
        let block = self.pointer(desc, 4, 36);
        if block != 0 && block < self.blocks {
            let mut bits = vec![0; (self.ipg / 8) as usize];
            read(self.address(block), &mut bits)?;
            let crc = raw_crc(self.seed, &bits);
            let mut stored = le16(desc, 26) as u32;
            if self.descriptor_size >= 64 {
                stored |= (le16(desc, 58) as u32) << 16;
            }
            if !self.checksum
                || stored
                    == if self.descriptor_size >= 64 {
                        crc
                    } else {
                        crc & 0xffff
                    }
            {
                return Ok((Some(bits), self.ipg));
            }
        }
        let mut unused = 0;
        if self.ro & 0x410 != 0 {
            unused = le16(desc, 28) as u64;
            if self.descriptor_size >= 64 {
                unused |= (le16(desc, 50) as u64) << 16;
            }
        }
        Ok((None, self.ipg.saturating_sub(unused)))
    }

    fn blocks_of(
        &self,
        read: &mut Reader<'_>,
        n: u64,
        inode: &[u8],
        journal: Option<&journal::Journal>,
    ) -> io::Result<BlockMap> {
        self.blocks_with_tables(read, n, inode, journal, None)
    }

    fn blocks_with_tables(
        &self,
        read: &mut Reader<'_>,
        n: u64,
        inode: &[u8],
        journal: Option<&journal::Journal>,
        tables: Option<&mut Vec<evidence::Table>>,
    ) -> io::Result<BlockMap> {
        let mut map = Vec::new();
        if le32(inode, 32) & EXTENTS != 0 {
            let seed = self.inode_seed(n, le32(inode, 100));
            let mut walk = ExtentWalk {
                volume: self,
                journal,
                seed,
                tables,
            };
            walk.node(read, &inode[40..100], None, 0, &mut map)?;
        } else {
            let end = size(inode).div_ceil(self.block_size);
            for n in 0..12.min(end) {
                let ptr = le32(inode, 40 + n as usize * 4) as u64;
                if ptr != 0 {
                    map.push((n, 1, (ptr < self.blocks).then_some(ptr)));
                }
            }
            let per = self.block_size / 4;
            let mut walk = IndirectWalk {
                volume: self,
                end,
                seen: HashSet::new(),
                tables,
            };
            for (level, logical) in [12, 12 + per, 12 + per + per * per].into_iter().enumerate() {
                let ptr = le32(inode, 88 + 4 * level) as u64;
                walk.node(read, ptr, level as u32, logical, &mut map)?;
            }
        }
        Ok(map)
    }

    fn extents(&self, mut map: BlockMap, size: u64) -> Vec<Extent> {
        map.sort_by_key(|(start, len, _)| (*start, *len));
        let mut merged: BlockMap = Vec::new();
        for (start, len, block) in map {
            if let Some((last, n, Some(physical))) = merged.last_mut() {
                if *last + *n == start && block == Some(*physical + *n) {
                    *n += len;
                    continue;
                }
            }
            merged.push((start, len, block));
        }
        let mut extents = Vec::new();
        let mut pos = 0;
        for (block, n, source) in merged {
            let offset = block.saturating_mul(self.block_size);
            if offset >= size {
                break;
            }
            if offset > pos {
                extents.push((pos, offset - pos, None));
            }
            let n = (n * self.block_size).min(size - offset);
            extents.push((offset, n, source.map(|block| self.address(block))));
            pos = offset + n;
        }
        if pos < size {
            extents.push((pos, size - pos, None));
        }
        extents
    }

    fn directory_blocks(
        &self,
        read: &mut Reader<'_>,
        n: u64,
        inode: &[u8],
    ) -> io::Result<Vec<u64>> {
        let mut blocks = Vec::new();
        if le32(inode, 32) & INLINE != 0 {
            return Ok(blocks);
        }
        // A directory whose own map is over budget is passed over; one that claims more
        // blocks than any directory holds is read up to the budget.
        let Some(map) = within_budget(self.blocks_of(read, n, inode, None))? else {
            return Ok(blocks);
        };
        for (_, len, source) in self.extents(map, size(inode)) {
            if let Some(source) = source {
                let room = (1usize << 20) - blocks.len();
                blocks.extend(
                    (0..len)
                        .step_by(self.block_size as usize)
                        .take(room)
                        .filter_map(|i| source.checked_add(i)),
                );
            }
        }
        Ok(blocks)
    }
}

fn inode_checksum(seed: u32, inode: &[u8]) -> bool {
    let high = inode.len() >= 132 && le16(inode, 128) >= 4;
    let mut stored = u32::from(le16(inode, 124));
    let mut sum = raw_crc(raw_crc(seed, &inode[..124]), &[0; 2]);
    if high {
        stored |= u32::from(le16(inode, 130)) << 16;
        sum = raw_crc(raw_crc(sum, &inode[126..130]), &[0; 2]);
        stored == raw_crc(sum, &inode[132..])
    } else {
        stored == raw_crc(sum, &inode[126..]) & 0xffff
    }
}

struct ExtentWalk<'a> {
    volume: &'a Volume,
    journal: Option<&'a journal::Journal>,
    seed: u32,
    tables: Option<&'a mut Vec<evidence::Table>>,
}

impl ExtentWalk<'_> {
    fn node(
        &mut self,
        read: &mut Reader<'_>,
        bytes: &[u8],
        expected: Option<u16>,
        level: u8,
        map: &mut BlockMap,
    ) -> io::Result<()> {
        if level > 6 || bytes.len() < 12 {
            return Ok(());
        }
        let (count, max, depth) = (
            le16(bytes, 2) as usize,
            le16(bytes, 4) as usize,
            le16(bytes, 6),
        );
        if le16(bytes, 0) != 0xf30a
            || count > max
            || 12 + count * 12 > bytes.len()
            || expected.is_some_and(|value| value != depth)
            || (self.journal.is_some() && depth > 5)
        {
            return Ok(());
        }
        for i in 0..count {
            if map.len() >= 1 << 22 {
                return Err(budget());
            }
            let at = 12 + i * 12;
            if depth == 0 {
                let len = le16(bytes, at + 4) as u64;
                let block = le32(bytes, at + 8) as u64 | (le16(bytes, at + 6) as u64) << 32;
                map.push((
                    le32(bytes, at) as u64,
                    if len > 32768 { len - 32768 } else { len },
                    (len <= 32768 && block > 0 && block < self.volume.blocks).then_some(block),
                ));
            } else {
                let block = le32(bytes, at + 4) as u64 | (le16(bytes, at + 8) as u64) << 32;
                if block == 0 || block >= self.volume.blocks {
                    continue;
                }
                if let Some(tables) = &mut self.tables {
                    tables.push(evidence::Table::Extent {
                        offset: self.volume.address(block),
                        depth: depth - 1,
                    });
                }
                let mut child = vec![0; self.volume.block_size as usize];
                read(self.volume.address(block), &mut child)?;
                let looks_valid = |bytes: &[u8]| {
                    le16(bytes, 0) == 0xf30a && le16(bytes, 2) != 0 && le16(bytes, 6) == depth - 1
                };
                if let Some(journal) = self.journal {
                    let found = if looks_valid(&child) {
                        Some(child.as_slice())
                    } else {
                        journal.latest_matching(block, looks_valid)
                    };
                    if let Some(found) = found {
                        self.node(read, found, Some(depth - 1), level + 1, map)?;
                    }
                } else {
                    let tail = 12 + 12 * le16(&child, 4) as usize;
                    if tail + 4 <= child.len()
                        && (!self.volume.checksum
                            || le32(&child, tail) == raw_crc(self.seed, &child[..tail]))
                    {
                        self.node(read, &child, Some(depth - 1), level + 1, map)?;
                    }
                }
            }
        }
        Ok(())
    }
}

struct IndirectWalk<'a> {
    volume: &'a Volume,
    end: u64,
    seen: HashSet<u64>,
    tables: Option<&'a mut Vec<evidence::Table>>,
}

impl IndirectWalk<'_> {
    fn node(
        &mut self,
        read: &mut Reader<'_>,
        block: u64,
        level: u32,
        start: u64,
        map: &mut BlockMap,
    ) -> io::Result<()> {
        if start >= self.end
            || block == 0
            || block >= self.volume.blocks
            || self.seen.len() == 1 << 20
            || !self.seen.insert(block)
        {
            return Ok(());
        }
        let per = self.volume.block_size / 4;
        let span = per.pow(level);
        let count = per.min((self.end - start).div_ceil(span));
        let mut bytes = vec![0; self.volume.block_size as usize];
        if let Some(tables) = &mut self.tables {
            tables.push(evidence::Table::Indirect(self.volume.address(block)));
        }
        read(self.volume.address(block), &mut bytes)?;
        for i in 0..count {
            let ptr = le32(&bytes, i as usize * 4) as u64;
            if ptr == 0 || ptr >= self.volume.blocks {
                continue;
            }
            if level == 0 {
                // Blocks that follow one another make one run, as they do when the map is
                // turned into extents; the budget counts fragments, not blocks.
                if let Some((first, count, Some(physical))) = map.last_mut() {
                    if *first + *count == start + i && *physical + *count == ptr {
                        *count += 1;
                        continue;
                    }
                }
                if map.len() >= 1 << 22 {
                    return Err(budget());
                }
                map.push((start + i, 1, Some(ptr)));
            } else {
                self.node(read, ptr, level - 1, start + i * span, map)?;
            }
        }
        Ok(())
    }
}

fn mode(bytes: &[u8]) -> u16 {
    le16(bytes, 0) & 0xf000
}
fn size(bytes: &[u8]) -> u64 {
    le32(bytes, 4) as u64 | (le32(bytes, 108) as u64) << 32
}
fn raw_crc(seed: u32, bytes: &[u8]) -> u32 {
    !crc32c(bytes, !seed)
}
fn bit(bytes: &[u8], index: u64) -> bool {
    bytes
        .get((index / 8) as usize)
        .is_some_and(|b| b >> (index % 8) & 1 != 0)
}
fn set(bytes: &mut [u8], index: u64) {
    bytes[(index / 8) as usize] |= 1 << (index % 8);
}
fn le16(bytes: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes(bytes[offset..offset + 2].try_into().expect("bounded field"))
}
fn le32(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(bytes[offset..offset + 4].try_into().expect("bounded field"))
}
fn geometry() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "implausible ext geometry")
}
fn group_count() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "implausible group count")
}
fn budget() -> io::Error {
    over_budget("ext metadata exceeds scan budget")
}
