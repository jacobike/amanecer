// SPDX-License-Identifier: GPL-3.0-or-later
//! Unicode PST/OST node database and logical tables.
mod crypt;
pub mod export;
mod infer;
mod rebuild;
mod rtf;
mod rtf_text;
mod scan;
mod tables;
pub use rebuild::{
    rebuild_archive, rebuild_header, rebuild_tree, HeaderRoot, RebuiltArchive, TreeResult,
};
pub use rtf::decompress_rtf;
pub use rtf_text::{extract_rtf, RtfKind};
pub use scan::{finish_scan, scan_reader, ScanResult, ScannedBlocks};
pub use tables::{Properties, Value};

use flate2::{Decompress, FlushDecompress, Status};
use std::{
    collections::{HashMap, HashSet},
    io,
};

pub type ReadAt<'a> = dyn FnMut(u64, usize) -> io::Result<Vec<u8>> + 'a;

const INFERRED_MARK: u32 = 0x464e_4941;
const MAX_INFLATED_BLOCK: usize = 1 << 20;
const MAX_DATA_BYTES: usize = 512 << 20;
const MAX_DATA_BLOCKS: usize = 1 << 18;

#[derive(Clone, Copy)]
enum Layout {
    Unicode,
    Unicode4k,
}

impl Layout {
    fn from_page(page: usize) -> io::Result<Self> {
        match page {
            512 => Ok(Self::Unicode),
            4096 => Ok(Self::Unicode4k),
            _ => Err(invalid("unknown PST page size")),
        }
    }
    fn page(self) -> usize {
        match self {
            Self::Unicode => 512,
            Self::Unicode4k => 4096,
        }
    }

    fn page_geometry(self, page: &[u8]) -> io::Result<(usize, usize, usize, u8)> {
        Ok(match self {
            Self::Unicode => (
                488,
                usize::from(page[488]),
                usize::from(page[490]),
                page[491],
            ),
            Self::Unicode4k => (
                4056,
                usize::from(u16_at(page, 4056)?),
                usize::from(page[4060]),
                page[4061],
            ),
        })
    }

    fn hid_shift(self) -> u32 {
        match self {
            Self::Unicode => 16,
            Self::Unicode4k => 19,
        }
    }
}

pub type Node = (u64, u64, u32);
pub type NodeIndex = Vec<(u32, Node)>;
pub type Subnodes = HashMap<u32, (u64, u64)>;

pub struct Index {
    layout: Layout,
    size: u64,
    pub encoding: u8,
    pub blocks: HashMap<u64, (u64, u16)>,
    pub nodes: NodeIndex,
    pub inferred: HashSet<u32>,
}

impl Index {
    pub fn open(size: u64, read: &mut ReadAt<'_>) -> io::Result<Self> {
        let header = read(0, usize::try_from(size.min(564)).expect("bounded header"))?;
        let layout = match (header.starts_with(b"!BDN"), u16_at(&header, 10)?) {
            (true, 21 | 23) => Layout::Unicode,
            (true, 36 | 37) => Layout::Unicode4k,
            _ => return Err(invalid("not a Unicode PST/OST header")),
        };
        let mut index = Self {
            layout,
            size,
            encoding: *header.get(513).ok_or_else(|| invalid("short PST header"))?,
            blocks: HashMap::new(),
            nodes: Vec::new(),
            inferred: HashSet::new(),
        };
        walk_pages(layout, size, u64_at(&header, 240)?, read, |entry| {
            index
                .blocks
                .insert(u64_at(entry, 0)?, (u64_at(entry, 8)?, u16_at(entry, 16)?));
            Ok(())
        })?;
        let mut positions = HashMap::new();
        walk_pages(layout, size, u64_at(&header, 224)?, read, |entry| {
            let nid = u64_at(entry, 0)? as u32;
            let node = (u64_at(entry, 8)?, u64_at(entry, 16)?, u32_at(entry, 24)?);
            if let Some(&pos) = positions.get(&nid) {
                index.nodes[pos] = (nid, node);
            } else {
                positions.insert(nid, index.nodes.len());
                index.nodes.push((nid, node));
            }
            if u32_at(entry, 28)? == INFERRED_MARK {
                index.inferred.insert(nid);
            }
            Ok(())
        })?;
        Ok(index)
    }

    pub fn raw(&self, bid: u64, read: &mut ReadAt<'_>) -> io::Result<Vec<u8>> {
        let &(start, stored) = self
            .blocks
            .get(&bid)
            .or_else(|| self.blocks.get(&(bid & !1)))
            .ok_or_else(|| invalid("PST block lost"))?;
        let length = usize::from(stored);
        let available = self.size.saturating_sub(start);
        if matches!(self.layout, Layout::Unicode4k) {
            let total = (length + 24).next_multiple_of(512);
            if available >= total as u64 {
                let mut block = read(start, total)?;
                let inflated = usize::from(u16_at(&block, total - 6)?);
                block.truncate(length);
                if inflated != 0 && inflated != block.len() {
                    return inflate(&block, inflated);
                }
                return Ok(block);
            }
        }
        if available == 0 {
            return Ok(Vec::new());
        }
        read(start, length.min(available as usize))
    }

    pub fn data_blocks(
        &self,
        bid: u64,
        depth: usize,
        read: &mut ReadAt<'_>,
    ) -> io::Result<Vec<Vec<u8>>> {
        let mut out = Vec::new();
        let mut bytes = 0;
        self.collect_blocks(bid, depth, false, read, &mut bytes, &mut out)?;
        Ok(out)
    }

    fn collect_blocks(
        &self,
        bid: u64,
        depth: usize,
        leaf: bool,
        read: &mut ReadAt<'_>,
        bytes: &mut usize,
        out: &mut Vec<Vec<u8>>,
    ) -> io::Result<()> {
        let mut raw = self.raw(bid, read)?;
        if !leaf && bid & 2 != 0 {
            let kind = field::<1>(&raw, 0)?[0];
            let level = field::<1>(&raw, 1)?[0];
            let count = usize::from(u16_at(&raw, 2)?);
            if kind != 1 || depth > 2 {
                return Err(invalid("bad data tree"));
            }
            for row in bytes_at(&raw, 8, count * 8)?.as_chunks::<8>().0.iter() {
                self.collect_blocks(u64_at(row, 0)?, depth + 1, level != 2, read, bytes, out)?;
            }
        } else {
            *bytes += raw.len();
            if *bytes > MAX_DATA_BYTES || out.len() >= MAX_DATA_BLOCKS {
                return Err(invalid("PST data tree exceeds read bounds"));
            }
            crypt::decode(&mut raw, self.encoding, bid);
            out.push(raw);
        }
        Ok(())
    }

    pub fn subnodes(&self, bid: u64, depth: usize, read: &mut ReadAt<'_>) -> io::Result<Subnodes> {
        let mut out = HashMap::new();
        self.collect_subnodes(bid, depth, read, &mut HashSet::new(), &mut out)?;
        Ok(out)
    }

    fn collect_subnodes(
        &self,
        bid: u64,
        depth: usize,
        read: &mut ReadAt<'_>,
        seen: &mut HashSet<u64>,
        out: &mut Subnodes,
    ) -> io::Result<()> {
        if bid == 0 || !seen.insert(bid) {
            return Ok(());
        }
        let raw = self.raw(bid, read)?;
        let kind = field::<1>(&raw, 0)?[0];
        let level = field::<1>(&raw, 1)?[0];
        let count = usize::from(u16_at(&raw, 2)?);
        if kind != 2 {
            return Err(invalid("bad subnode tree"));
        }
        if level == 0 {
            for row in bytes_at(&raw, 8, count * 24)?.as_chunks::<24>().0.iter() {
                out.insert(u64_at(row, 0)? as u32, (u64_at(row, 8)?, u64_at(row, 16)?));
            }
        } else if depth < 4 {
            for row in bytes_at(&raw, 8, count * 16)?.as_chunks::<16>().0.iter() {
                self.collect_subnodes(u64_at(row, 8)?, depth + 1, read, seen, out)?;
            }
        }
        Ok(())
    }
}

fn walk_pages(
    layout: Layout,
    size: u64,
    root: u64,
    read: &mut ReadAt<'_>,
    mut leaf: impl FnMut(&[u8]) -> io::Result<()>,
) -> io::Result<()> {
    let mut seen = HashSet::new();
    let mut pending = vec![(root, 0)];
    while let Some((offset, depth)) = pending.pop() {
        let page_size = layout.page();
        if size.saturating_sub(offset) < page_size as u64 || !seen.insert(offset) {
            continue;
        }
        let page = read(offset, page_size)?;
        if page.len() != page_size {
            return Err(invalid("short PST tree page"));
        }
        let (room, count, width, level) = layout.page_geometry(&page)?;
        if width == 0 {
            continue;
        }
        let entries = page[..room].chunks_exact(width).take(count);
        if level == 0 {
            for row in entries {
                leaf(row)?;
            }
        } else if depth < 8 && width >= 24 {
            for row in entries.rev() {
                pending.push((u64_at(row, 16)?, depth + 1));
            }
        }
    }
    Ok(())
}

fn inflate(stored: &[u8], estimate: usize) -> io::Result<Vec<u8>> {
    let attempt = |wrapped| {
        let mut out = Vec::with_capacity(estimate + 1);
        let mut inflater = Decompress::new(wrapped);
        loop {
            let input = inflater.total_in() as usize;
            let status = inflater
                .decompress_vec(&stored[input..], &mut out, FlushDecompress::None)
                .map_err(|_| invalid("bad compressed PST block"))?;
            if status == Status::StreamEnd
                || (!wrapped
                    && inflater.total_in() as usize == stored.len()
                    && out.len() < out.capacity())
            {
                return Ok(out);
            }
            if out.len() < out.capacity() || out.capacity() >= MAX_INFLATED_BLOCK {
                return Err(invalid("truncated or oversized compressed PST block"));
            }
            out.reserve(out.capacity().min(MAX_INFLATED_BLOCK - out.capacity()));
        }
    };
    attempt(true).or_else(|_| attempt(false))
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn bytes_at(data: &[u8], offset: usize, size: usize) -> io::Result<&[u8]> {
    offset
        .checked_add(size)
        .and_then(|end| data.get(offset..end))
        .ok_or_else(|| invalid("short PST structure"))
}

fn field<const N: usize>(data: &[u8], offset: usize) -> io::Result<[u8; N]> {
    Ok(bytes_at(data, offset, N)?
        .try_into()
        .expect("fixed field width"))
}

fn u16_at(data: &[u8], offset: usize) -> io::Result<u16> {
    Ok(u16::from_le_bytes(field(data, offset)?))
}

fn u32_at(data: &[u8], offset: usize) -> io::Result<u32> {
    Ok(u32::from_le_bytes(field(data, offset)?))
}

fn u64_at(data: &[u8], offset: usize) -> io::Result<u64> {
    Ok(u64::from_le_bytes(field(data, offset)?))
}
pub use infer::{InferenceReport, InferredNodes};
