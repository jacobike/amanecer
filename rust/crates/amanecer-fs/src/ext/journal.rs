// SPDX-License-Identifier: GPL-3.0-or-later
use super::{budget, size, Volume, HELD_LIMIT};
use crate::recovered::{within_budget, Reader};
use std::{collections::HashMap, io};

const MAGIC: u32 = 0xc03b3998;
type Copies = Vec<(u32, Vec<u8>)>;

#[derive(Default)]
pub(super) struct Journal {
    pub(super) blocks: Vec<(u64, Copies)>,
    index: HashMap<u64, usize>,
}

impl Journal {
    pub(super) fn read(volume: &Volume, read: &mut Reader<'_>) -> io::Result<Self> {
        let mut journal = Self::default();
        let inode = volume.journal_inode;
        if volume.compat & 4 == 0 || inode == 0 {
            return Ok(journal);
        }
        let Some(raw) = volume.inode(read, inode)? else {
            return Ok(journal);
        };
        let Some(map) = within_budget(volume.blocks_of(read, inode, &raw, None))? else {
            return Ok(journal);
        };
        let map = volume.extents(map, size(&raw));
        let block_size = volume.block_size;
        let mut blocks = Vec::new();
        for (_, len, source) in map {
            if let Some(source) = source {
                if blocks.len() as u64 + len.div_ceil(block_size) > 1 << 22 {
                    return Err(budget());
                }
                blocks.extend(
                    (0..len)
                        .step_by(block_size as usize)
                        .filter_map(|i| source.checked_add(i)),
                );
            }
        }
        let Some(&start) = blocks.first() else {
            return Ok(journal);
        };
        let mut superblock = [0; 1024];
        read(start, &mut superblock)?;
        let version = be32(&superblock, 4);
        if be32(&superblock, 0) != MAGIC
            || !matches!(version, 3 | 4)
            || be32(&superblock, 12) as u64 != block_size
        {
            return Ok(journal);
        }
        let claimed = be32(&superblock, 16) as usize;
        let first = be32(&superblock, 20) as usize;
        let features = if version == 4 {
            be32(&superblock, 40)
        } else {
            0
        };
        let wide = features & 2 != 0;
        let csum2 = features & 8 != 0;
        let csum3 = features & 16 != 0;
        let tag_size = if csum3 {
            16
        } else {
            8 + usize::from(wide) * 4 + usize::from(csum2) * 2
        };
        let n = if claimed == 0 {
            blocks.len()
        } else {
            claimed.min(blocks.len())
        };
        let mut header = vec![0; block_size as usize];
        let limit = header.len() - if csum2 || csum3 { 4 } else { 0 };
        let mut at = first.max(1);
        let mut used = 0;
        while at < n {
            read(blocks[at], &mut header)?;
            if be32(&header, 0) != MAGIC || be32(&header, 4) != 1 {
                at += 1;
                continue;
            }
            let seq = be32(&header, 8);
            let mut tag = 12;
            let mut next = at + 1;
            while tag + tag_size <= limit {
                let low = be32(&header, tag) as u64;
                let flags = if csum3 {
                    be32(&header, tag + 4)
                } else {
                    u16::from_be_bytes([header[tag + 6], header[tag + 7]]) as u32
                };
                let block = low
                    | if wide {
                        (be32(&header, tag + 8) as u64) << 32
                    } else {
                        0
                    };
                tag += tag_size + if flags & 2 == 0 { 16 } else { 0 };
                let pos = if next < n { next } else { first + (next - n) };
                if pos < n && block < volume.blocks {
                    used += block_size;
                    if used > HELD_LIMIT {
                        return Err(budget());
                    }
                    let mut bytes = vec![0; block_size as usize];
                    read(blocks[pos], &mut bytes)?;
                    if flags & 1 != 0 {
                        bytes[..4].copy_from_slice(&MAGIC.to_be_bytes());
                    }
                    let entry = *journal.index.entry(block).or_insert_with(|| {
                        journal.blocks.push((block, Vec::new()));
                        journal.blocks.len() - 1
                    });
                    journal.blocks[entry].1.push((seq, bytes));
                }
                next += 1;
                if flags & 8 != 0 {
                    break;
                }
            }
            at = next;
        }
        Ok(journal)
    }

    pub(super) fn latest_matching(
        &self,
        block: u64,
        test: impl Fn(&[u8]) -> bool,
    ) -> Option<&[u8]> {
        let index = *self.index.get(&block)?;
        self.blocks[index]
            .1
            .iter()
            .filter(|(_, bytes)| test(bytes))
            .max()
            .map(|(_, bytes)| bytes.as_slice())
    }
}

fn be32(bytes: &[u8], at: usize) -> u32 {
    u32::from_be_bytes(bytes[at..at + 4].try_into().expect("bounded field"))
}
