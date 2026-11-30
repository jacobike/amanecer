// SPDX-License-Identifier: GPL-3.0-or-later
//! Validate surviving PST index pages and resolve duplicate block locations.
use super::{invalid, rebuild::crc, u16_at, u32_at, u64_at, Layout, ReadAt};
use amanecer_native::kernels::{pst_scan_window, PstLayout};
use std::{collections::BTreeMap, io};

pub type ScannedBlocks = Vec<(u64, u32, u64)>;
pub type ScannedNodes = BTreeMap<u64, (u64, [u8; 32])>;
pub type NamedBlocks = BTreeMap<u64, (u64, u16, u16)>;
pub type ResolvedBlocks = BTreeMap<u64, (u64, u32)>;
type ScanCheckpoint = (u64, usize, usize, Vec<(u8, usize)>);

#[derive(Default)]
pub struct ScanResult {
    pub blocks: ResolvedBlocks,
    pub nodes: ScannedNodes,
    pub named_blocks: NamedBlocks,
    pub page_counts: Vec<(u8, usize)>,
    pub bad_crc: u64,
    pub max_bid: u64,
    pub checkpoints: Vec<ScanCheckpoint>,
}

impl ScanResult {
    fn page(&mut self, layout: Layout, offset: u64, page: &[u8]) -> io::Result<()> {
        if page.len() != layout.page() {
            return Err(invalid("short PST scan page"));
        }
        let trailer = if matches!(layout, Layout::Unicode) {
            496
        } else {
            4072
        };
        let tail = &page[trailer..];
        let kind = tail[0];
        let bid = u64_at(tail, 8)?;
        if !matches!(kind, 0x80..=0x86)
            || kind != tail[1]
            || crc(&page[..trailer]) != u32_at(tail, 4)?
        {
            return Ok(());
        }
        if matches!(kind, 0x80 | 0x81) {
            let mixed = offset ^ bid;
            if u16_at(tail, 2)? != ((mixed >> 16) ^ mixed) as u16 {
                return Ok(());
            }
        }
        if let Some((_, count)) = self
            .page_counts
            .iter_mut()
            .find(|(page_type, _)| *page_type == kind)
        {
            *count += 1;
        } else {
            self.page_counts.push((kind, 1));
        }
        self.max_bid = self.max_bid.max(bid);
        if !matches!(kind, 0x80 | 0x81) {
            return Ok(());
        }
        let (entry_bytes, count, width, level) = layout.page_geometry(page)?;
        if level != 0 {
            return Ok(());
        }
        match (kind, width) {
            (0x81, 32) => {
                for row in page[..entry_bytes].as_chunks::<32>().0.iter().take(count) {
                    let nid = u64_at(row, 0)?;
                    if self
                        .nodes
                        .get(&nid)
                        .is_none_or(|&(previous, _)| bid > previous)
                    {
                        self.nodes.insert(nid, (bid, *row));
                    }
                }
            }
            (0x80, 24) => {
                for row in page[..entry_bytes].as_chunks::<24>().0.iter().take(count) {
                    self.named_blocks.insert(
                        u64_at(row, 0)?,
                        (u64_at(row, 8)?, u16_at(row, 16)?, u16_at(row, 18)?),
                    );
                }
            }
            _ => (),
        }
        Ok(())
    }
}

pub fn finish_scan(
    page_size: usize,
    pages: Vec<u64>,
    blocks: ScannedBlocks,
    bad_crc: u64,
    read: &mut ReadAt<'_>,
) -> io::Result<ScanResult> {
    finish_with_checkpoints(page_size, pages, blocks, bad_crc, &[], read)
}

fn finish_with_checkpoints(
    page_size: usize,
    pages: Vec<u64>,
    blocks: ScannedBlocks,
    bad_crc: u64,
    checkpoints: &[(u64, u64)],
    read: &mut ReadAt<'_>,
) -> io::Result<ScanResult> {
    let layout = Layout::from_page(page_size)?;
    let mut result = ScanResult {
        bad_crc,
        ..Default::default()
    };
    let mut pages = pages.into_iter().peekable();
    for &(reported, covered) in checkpoints {
        while let Some(offset) = pages.next_if(|&offset| offset < covered) {
            result.page(layout, offset, &read(offset, layout.page())?)?;
        }
        result
            .checkpoints
            .push((reported, 0, result.nodes.len(), result.page_counts.clone()));
    }
    for offset in pages {
        result.page(layout, offset, &read(offset, layout.page())?)?;
    }
    let (align, trailer) = match layout {
        Layout::Unicode => (64, 16),
        Layout::Unicode4k => (512, 24),
    };
    let mut progress = checkpoints.iter().zip(&mut result.checkpoints).peekable();
    for (offset, count, bid) in blocks {
        let end = offset.saturating_add((u64::from(count) + trailer).next_multiple_of(align));
        while let Some((_, checkpoint)) = progress.next_if(|&(&(_, covered), _)| end > covered) {
            checkpoint.1 = result.blocks.len();
        }
        let item = (offset, count);
        if result
            .named_blocks
            .get(&bid)
            .is_some_and(|&(named, _, _)| named == offset)
        {
            if result
                .blocks
                .get(&bid)
                .is_none_or(|&(chosen, _)| chosen != offset)
            {
                result.blocks.insert(bid, item);
            }
        } else {
            result.blocks.entry(bid).or_insert(item);
        }
        result.max_bid = result.max_bid.max(bid);
    }
    for (_, checkpoint) in progress {
        checkpoint.1 = result.blocks.len();
    }
    Ok(result)
}

pub fn scan_reader(
    page: usize,
    size: u64,
    progress_chunk: Option<u64>,
    read: &mut ReadAt<'_>,
) -> io::Result<ScanResult> {
    let layout = Layout::from_page(page)?;
    let (trailer, align, block_trailer, max_cb) = match layout {
        Layout::Unicode => (496, 64, 16, 8176),
        Layout::Unicode4k => (4072, 512, 24, 65536 - 24),
    };
    let geometry = PstLayout {
        page,
        trailer,
        align,
        block_trailer,
        max_cb,
    };
    const CHUNK: u64 = 8 << 20;
    const OVERLAP: u64 = 64 << 10;
    let mut pages = Vec::new();
    let mut blocks = Vec::new();
    let mut bad_crc = 0;
    let mut next = 0u64;
    while next < size {
        let start = next.saturating_sub(OVERLAP);
        let end = next.saturating_add(CHUNK).min(size);
        let count = (end - start) as usize;
        let data = read(start, count)?;
        if data.len() != count {
            return Err(invalid("short PST scan window"));
        }
        let found = pst_scan_window(&data, &geometry, start, (next - start) as usize);
        pages.extend(found.pages);
        blocks.extend(found.blocks);
        bad_crc += found.bad_crc;
        next = end;
    }
    let mut checkpoints = Vec::new();
    if let Some(chunk) = progress_chunk.filter(|chunk| *chunk > 0) {
        let mut base = 0;
        while base < size {
            let end = base.saturating_add(chunk).min(size);
            let covered = (end - base) / page as u64 * page as u64;
            if covered == 0 {
                break;
            }
            checkpoints.push((end, base + covered));
            base = end;
        }
    }
    finish_with_checkpoints(page, pages, blocks, bad_crc, &checkpoints, read)
}
