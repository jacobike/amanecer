// SPDX-License-Identifier: GPL-3.0-or-later
//! ReFS 3.x checkpoints, container addressing and ministore trees.
mod deleted;
pub mod host;

use crate::{le16, le32, le64, recovered::Reader};
pub use deleted::{CurrentFiles, Deleted, FileHistory, FileRunlist, FreeSpace};
use std::{
    collections::{BTreeMap, BTreeSet},
    io,
};

const NODE_OFFSET: usize = 0x50;
const MAX_DEPTH: usize = 12;
const MAX_PAGES: usize = 200_000;
type Reference = [u64; 4];

pub struct Volume {
    pub base: u64,
    pub unit: u64,
    pub units: u64,
    page_blocks: usize,
    container_blocks: u64,
    shift: u32,
    containers: BTreeMap<u64, u64>,
    checkpoint: u64,
    refs: Vec<Reference>,
}

struct Node<'a> {
    bytes: &'a [u8],
    header: usize,
    flags: u8,
}

impl<'a> Node<'a> {
    fn new(bytes: &'a [u8], start: usize) -> io::Result<Self> {
        let relative = le32(slice(bytes, start, 4)?, 0) as usize;
        let header = start + relative;
        if relative < 4 {
            return Err(invalid("ReFS node header offset out of range"));
        }
        let flags = slice(bytes, header, 32)?[13];
        Ok(Self {
            bytes,
            header,
            flags,
        })
    }

    fn branch(&self) -> bool {
        self.flags & 1 != 0
    }

    fn offsets(&self) -> io::Result<impl Iterator<Item = usize> + '_> {
        let offset = le32(self.bytes, self.header + 16) as usize;
        let count = le32(self.bytes, self.header + 20) as usize;
        if count > 65_536 {
            return Err(invalid("too many ReFS node records"));
        }
        Ok(slice(self.bytes, self.header + offset, count * 4)?
            .as_chunks::<4>()
            .0
            .iter()
            .map(|entry| self.header + le16(entry, 0) as usize))
    }

    fn records(&self) -> io::Result<Vec<(&'a [u8], &'a [u8])>> {
        self.offsets()?
            .map(|offset| {
                let row = slice(self.bytes, offset, 14)?;
                let field = |pos| {
                    slice(
                        self.bytes,
                        offset + le16(row, pos) as usize,
                        le16(row, pos + 2) as usize,
                    )
                };
                Ok((field(4)?, field(10)?))
            })
            .collect()
    }
}

fn slice(data: &[u8], from: usize, len: usize) -> io::Result<&[u8]> {
    data.get(from..from + len)
        .ok_or_else(|| invalid("ReFS metadata field out of range"))
}

fn reference(bytes: &[u8]) -> io::Result<Reference> {
    let bytes = slice(bytes, 0, 32)?;
    Ok(std::array::from_fn(|i| le64(bytes, i * 8)))
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn cluster(boot: &[u8]) -> Option<u64> {
    if boot.len() < 512 || &boot[3..11] != b"ReFS\0\0\0\0" || &boot[16..20] != b"FSRS" {
        return None;
    }
    let sector = le32(boot, 32) as u64;
    let unit = sector * le32(boot, 36) as u64;
    (matches!(sector, 512 | 1024 | 2048 | 4096) && matches!(unit, 4096 | 65536)).then_some(unit)
}

pub fn probe(boot: &[u8]) -> bool {
    cluster(boot).is_some()
}

impl Volume {
    pub fn open(read: &mut Reader<'_>, base: u64, image_len: u64) -> io::Result<Self> {
        let mut boot = [0; 512];
        read(base, &mut boot)?;
        let unit = cluster(&boot).ok_or_else(|| invalid("no ReFS volume header"))?;
        let volume_size = le64(&boot, 24)
            .checked_mul(le32(&boot, 32) as u64)
            .ok_or_else(|| invalid("ReFS volume size overflows"))?;
        let units = volume_size / unit;
        if units > 1 << 32
            || volume_size > image_len.saturating_mul(4).max(1 << 30)
            || base.checked_add(volume_size).is_none()
        {
            return Err(invalid(&format!(
                "ReFS volume size {volume_size} implausible for this image"
            )));
        }
        if boot[40] < 3 {
            return Err(invalid(&format!(
                "ReFS {}.{}: only 3.x metadata is read",
                boot[40], boot[41]
            )));
        }
        let container_blocks = le64(&boot, 64) / unit;
        if !container_blocks.is_power_of_two() {
            return Err(invalid("ReFS container size missing or not a power of two"));
        }
        let mut volume = Self {
            base,
            unit,
            units,
            page_blocks: (16_384 / unit).max(1) as usize,
            container_blocks,
            shift: container_blocks.trailing_zeros() + 1,
            containers: BTreeMap::new(),
            checkpoint: 0,
            refs: Vec::new(),
        };
        (volume.checkpoint, volume.refs) = volume.checkpoint(read)?;
        if volume.refs.len() < 13 {
            return Err(invalid("ReFS checkpoint lists fewer than 13 tables"));
        }
        let mut containers = BTreeMap::new();
        volume.walk(read, volume.refs[7], |key, value| {
            if key.len() >= 8 && value.len() >= 16 {
                let start = le64(value, value.len() - 16);
                let count = le64(value, value.len() - 8);
                if count != container_blocks || start > units.saturating_sub(count) || count > units
                {
                    return Err(invalid(&format!(
                        "container {}: implausible row ({start:#x}, {count:#x})",
                        le64(key, 0)
                    )));
                }
                containers.insert(le64(key, 0), start);
            }
            Ok(())
        })?;
        if containers.is_empty() {
            return Err(invalid("ReFS container table empty"));
        }
        volume.containers = containers;
        Ok(volume)
    }

    fn host(&self, physical: u64) -> io::Result<u64> {
        physical
            .checked_mul(self.unit)
            .and_then(|offset| self.base.checked_add(offset))
            .ok_or_else(|| invalid("ReFS block address overflows"))
    }

    fn physical(&self, block: u64) -> io::Result<u64> {
        let slot = block >> self.shift;
        if slot < 2 {
            return Ok(block);
        }
        let offset = block % (1 << self.shift);
        self.containers
            .get(&slot)
            .filter(|_| offset < self.container_blocks)
            .map(|start| start + offset)
            .ok_or_else(|| invalid("ReFS virtual block has no container"))
    }

    fn checkpoint(&self, read: &mut Reader<'_>) -> io::Result<(u64, Vec<Reference>)> {
        let mut buf = vec![0; self.unit as usize];
        let mut seen = BTreeSet::new();
        let mut newest = None;
        for block in [
            30,
            self.units.saturating_sub(3),
            self.units.saturating_sub(2),
        ] {
            if block == 0 || block >= self.units {
                continue;
            }
            read(self.host(block)?, &mut buf)?;
            if &buf[..4] != b"SUPB" || le64(&buf, 32) != block {
                continue;
            }
            let start = le32(&buf, 0x70) as usize;
            let count = le32(&buf, 0x74) as usize;
            if count > 8 || start + 8 * count > buf.len() {
                continue;
            }
            let blocks: Vec<_> = (0..count).map(|i| le64(&buf, start + i * 8)).collect();
            for block in blocks {
                if block == 0 || block >= self.units || !seen.insert(block) {
                    continue;
                }
                read(self.host(block)?, &mut buf)?;
                if &buf[..4] == b"CHKP" && le64(&buf, 32) == block {
                    let clock = le64(&buf, 0x60);
                    if newest
                        .as_ref()
                        .is_none_or(|(c, b, _)| (clock, block) > (*c, *b))
                    {
                        newest = Some((clock, block, buf.clone()));
                    }
                }
            }
        }
        let (_, block, bytes) = newest.ok_or_else(|| invalid("no ReFS checkpoint"))?;
        let count = le32(&bytes, 0x90) as usize;
        let start = le32(&bytes, 0x94) as usize;
        if count > 64 {
            return Err(invalid("too many ReFS checkpoint tables"));
        }
        let refs = slice(&bytes, start, count * 4)?
            .as_chunks::<4>()
            .0
            .iter()
            .map(|entry| reference(slice(&bytes, le32(entry, 0) as usize, 48)?))
            .collect::<io::Result<_>>()?;
        Ok((block, refs))
    }

    fn page(&self, read: &mut Reader<'_>, blocks: Reference) -> io::Result<Vec<u8>> {
        let blocks = &blocks[..self.page_blocks];
        let unit = self.unit as usize;
        let mut page = vec![0; blocks.len() * unit];
        for (&block, out) in blocks.iter().zip(page.chunks_exact_mut(unit)) {
            if blocks.len() > 1 && block == 0 {
                return Err(invalid("ReFS page reference with missing blocks"));
            }
            read(self.host(self.physical(block)?)?, out)?;
        }
        if &page[..4] != b"MSB+"
            || blocks
                .iter()
                .enumerate()
                .any(|(i, &b)| le64(&page, 32 + i * 8) != b)
        {
            return Err(invalid("ReFS page header does not name its address"));
        }
        Ok(page)
    }

    fn walk(
        &self,
        read: &mut Reader<'_>,
        root: Reference,
        mut leaf: impl FnMut(&[u8], &[u8]) -> io::Result<()>,
    ) -> io::Result<Vec<u64>> {
        let mut stack = vec![(root, 0)];
        let mut seen = BTreeSet::new();
        let mut physical = Vec::new();
        while let Some((blocks, depth)) = stack.pop() {
            if depth > MAX_DEPTH || seen.len() >= MAX_PAGES || !seen.insert(blocks[0]) {
                return Err(invalid("ReFS tree cycle or traversal limit"));
            }
            physical.push(self.physical(blocks[0])?);
            let page = self.page(read, blocks)?;
            let node = Node::new(&page, NODE_OFFSET)?;
            let records = node.records()?;
            if node.branch() {
                for (_, value) in records.into_iter().rev() {
                    stack.push((reference(value)?, depth + 1));
                }
            } else {
                for (key, value) in records {
                    leaf(key, value)?;
                }
            }
        }
        Ok(physical)
    }
}
