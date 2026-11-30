// SPDX-License-Identifier: GPL-3.0-or-later
//! Encode replacement PST B-trees and Unicode headers.
use super::{infer::InferenceReport, invalid, scan_reader, Index, Layout, ScanResult};
use serde::{ser::SerializeMap, Serialize, Serializer};
use std::{
    fs::File,
    io::{self, Read, Seek, SeekFrom, Write},
};

pub type HeaderRoot = (u64, u64);
pub type TreeResult = (u64, u64, u64, u64);

#[derive(Serialize)]
pub struct RebuiltArchive {
    blocks: usize,
    nodes: usize,
    nodes_with_data: usize,
    #[serde(serialize_with = "page_counts")]
    pages: Vec<(u8, usize)>,
    bad_crc_blocks: u64,
    size: u64,
    layout: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    inferred_nodes: Option<Inference>,
}

#[derive(Serialize)]
#[serde(untagged)]
enum Inference {
    Report(InferenceReport),
    Error { inferred: bool, error: String },
}

fn page_counts<S: Serializer>(counts: &[(u8, usize)], serializer: S) -> Result<S::Ok, S::Error> {
    let mut map = serializer.serialize_map(Some(counts.len()))?;
    for (kind, count) in counts {
        map.serialize_entry(kind, count)?;
    }
    map.end()
}

fn read_file(file: &mut File, offset: u64, count: usize) -> io::Result<Vec<u8>> {
    file.seek(SeekFrom::Start(offset))?;
    let mut bytes = vec![0; count];
    file.read_exact(&mut bytes)?;
    Ok(bytes)
}

fn write_file(file: &mut File, offset: u64, data: &[u8]) -> io::Result<()> {
    file.seek(SeekFrom::Start(offset))?;
    file.write_all(data)
}

fn layout_name(page: usize) -> &'static str {
    if page == 512 {
        "unicode"
    } else {
        "unicode-4k"
    }
}

fn layout_score(scan: &ScanResult) -> usize {
    scan.blocks.len()
        + scan
            .page_counts
            .iter()
            .map(|(_, count)| count)
            .sum::<usize>()
}

/// Rebuild an exclusively opened output copy, extending it with replacement indexes.
pub fn rebuild_archive(
    file: &mut File,
    size: u64,
    page: Option<usize>,
    encoding: u8,
    mut log: impl FnMut(String),
) -> io::Result<RebuiltArchive> {
    let mut read = |offset, count| read_file(file, offset, count);
    let (page, scan) = if let Some(page) = page {
        (page, scan_reader(page, size, None, &mut read)?)
    } else {
        let first = scan_reader(512, size, None, &mut read)?;
        let second = scan_reader(4096, size, None, &mut read)?;
        let (score512, score4k) = (layout_score(&first), layout_score(&second));
        let selected = if score4k > score512 {
            (4096, second)
        } else {
            (512, first)
        };
        log(format!(
            "layout: {} (unicode {score512}, unicode-4k {score4k})",
            layout_name(selected.0)
        ));
        selected
    };
    let ids_exhausted = || invalid("PST page offset or block ID overflow");
    let offset = size
        .checked_next_multiple_of(page as u64)
        .ok_or_else(ids_exhausted)?;
    let bid = scan.max_bid.checked_add(0x1000).ok_or_else(ids_exhausted)? & !3;
    let mut nodes = scan
        .nodes
        .iter()
        .map(|(&nid, (_, data))| (nid, *data))
        .collect::<Vec<_>>();
    let blocks = scan
        .blocks
        .iter()
        .map(|(&bid, &(offset, count))| {
            let mut refs = scan.named_blocks.get(&bid).map_or(2, |&(_, _, refs)| refs);
            if refs == 0 {
                refs = 2;
            }
            let mut data = vec![0; 24];
            data[..8].copy_from_slice(&bid.to_le_bytes());
            data[8..16].copy_from_slice(&offset.to_le_bytes());
            data[16..18].copy_from_slice(&(count as u16).to_le_bytes());
            data[18..20].copy_from_slice(&refs.to_le_bytes());
            (bid, data)
        })
        .collect();
    let (node_bid, node_offset, offset, bid) = rebuild_tree(
        page,
        nodes
            .iter()
            .map(|&(nid, data)| (nid, data.to_vec()))
            .collect(),
        0x81,
        32,
        offset,
        bid,
        |at, data| write_file(file, at, data),
    )?;
    let (block_bid, block_offset, mut end, mut bid) =
        rebuild_tree(page, blocks, 0x80, 24, offset, bid, |at, data| {
            write_file(file, at, data)
        })?;
    let client = if page == 512 { b"SM" } else { b"SO" };
    let write_header = |file: &mut File, nbt, eof, bid: u64| {
        let next = bid.checked_add(4).ok_or_else(ids_exhausted)?;
        let header = rebuild_header(
            page,
            client,
            nbt,
            (block_bid, block_offset),
            eof,
            (bid, next),
            encoding,
        )?;
        write_file(file, 0, &header)
    };
    write_header(file, (node_bid, node_offset), end, bid)?;
    let mut inferred_nodes = None;
    if !scan.blocks.is_empty() && !nodes.iter().any(|&(nid, _)| matches!(nid & 31, 4 | 8)) {
        let mut read = |offset, count| read_file(file, offset, count);
        match Index::open(end, &mut read).and_then(|index| index.infer(&mut read)) {
            Ok((extra, report)) => {
                log(report.log_line(extra.len()));
                inferred_nodes = Some(Inference::Report(report));
                if !extra.is_empty() {
                    nodes.extend(extra.into_iter().filter_map(|(nid, data)| {
                        let nid = u64::from(nid);
                        (!scan.nodes.contains_key(&nid)).then_some((nid, data))
                    }));
                    nodes.sort_unstable_by_key(|&(nid, _)| nid);
                    let (node_bid, node_offset, next_end, next_bid) = rebuild_tree(
                        page,
                        nodes
                            .iter()
                            .map(|&(nid, data)| (nid, data.to_vec()))
                            .collect(),
                        0x81,
                        32,
                        end,
                        bid,
                        |at, data| write_file(file, at, data),
                    )?;
                    (end, bid) = (next_end, next_bid);
                    write_header(file, (node_bid, node_offset), end, bid)?;
                }
            }
            Err(error) => {
                inferred_nodes = Some(Inference::Error {
                    inferred: false,
                    error: format!("PstError: {error}"),
                });
            }
        }
    }
    file.set_len(end)?;
    Ok(RebuiltArchive {
        blocks: scan.blocks.len(),
        nodes: nodes.len(),
        nodes_with_data: nodes
            .iter()
            .filter(|(_, data)| {
                let bid = u64::from_le_bytes(data[8..16].try_into().expect("eight bytes"));
                scan.blocks.contains_key(&bid)
            })
            .count(),
        pages: scan.page_counts,
        bad_crc_blocks: scan.bad_crc,
        size: end,
        layout: layout_name(page),
        inferred_nodes,
    })
}

pub fn rebuild_tree(
    layout_page: usize,
    mut entries: Vec<(u64, Vec<u8>)>,
    page_type: u8,
    leaf_width: usize,
    mut offset: u64,
    mut bid: u64,
    mut emit: impl FnMut(u64, &[u8]) -> io::Result<()>,
) -> io::Result<TreeResult> {
    let layout = Layout::from_page(layout_page)?;
    let (entry_bytes, trailer) = match layout {
        Layout::Unicode => (488, 496),
        Layout::Unicode4k => (4056, 4072),
    };
    if !matches!(leaf_width, 24 | 32)
        || entries
            .iter()
            .any(|(_, contents)| contents.len() != leaf_width)
    {
        return Err(invalid("invalid PST B-tree entry width"));
    }
    // Check offsets for the whole tree before writing the first page.
    let mut count = entries.len().max(1).div_ceil(entry_bytes / leaf_width);
    let mut pages = count as u64;
    while count > 1 {
        count = count.div_ceil(entry_bytes / 24);
        pages += count as u64;
    }
    if offset
        .checked_add(pages.saturating_mul(layout_page as u64))
        .is_none()
        || bid.checked_add(pages.saturating_mul(4)).is_none()
    {
        return Err(invalid("PST B-tree offset or ID overflow"));
    }

    let mut page = vec![0; layout_page];
    for level in 0u8.. {
        let width = if level == 0 { leaf_width } else { 24 };
        let per = entry_bytes / width;
        let mut next = Vec::with_capacity(entries.len().max(1).div_ceil(per));
        let mut root = (bid, offset);
        for first in (0..entries.len().max(1)).step_by(per) {
            let group = &entries[first..(first + per).min(entries.len())];
            page.fill(0);
            for (index, (_, entry)) in group.iter().enumerate() {
                page[index * width..(index + 1) * width].copy_from_slice(entry);
            }
            let meta = &mut page[entry_bytes..trailer];
            if layout_page == 512 {
                meta[..4].copy_from_slice(&[group.len() as u8, per as u8, width as u8, level]);
            } else {
                meta[..2].copy_from_slice(&(group.len() as u16).to_le_bytes());
                meta[2..4].copy_from_slice(&(per as u16).to_le_bytes());
                meta[4..6].copy_from_slice(&[width as u8, level]);
            }
            let checksum = crc(&page[..trailer]);
            let id = offset ^ bid;
            let signature = ((id >> 16) ^ id) as u16;
            let tail = &mut page[trailer..];
            tail[..2].fill(page_type);
            tail[2..4].copy_from_slice(&signature.to_le_bytes());
            tail[4..8].copy_from_slice(&checksum.to_le_bytes());
            tail[8..16].copy_from_slice(&bid.to_le_bytes());
            emit(offset, &page)?;
            let key = group.first().map_or(0, |(key, _)| *key);
            let pointer = [key, bid, offset]
                .into_iter()
                .flat_map(u64::to_le_bytes)
                .collect();
            next.push((key, pointer));
            root = (bid, offset);
            offset += layout_page as u64;
            bid += 4;
        }
        if next.len() == 1 {
            return Ok((root.0, root.1, offset, bid));
        }
        entries = next;
    }
    unreachable!("PST tree levels fit in one byte")
}

pub fn rebuild_header(
    layout_page: usize,
    client: &[u8],
    nbt: HeaderRoot,
    bbt: HeaderRoot,
    eof: u64,
    next: (u64, u64),
    encoding: u8,
) -> io::Result<[u8; 564]> {
    let layout = Layout::from_page(layout_page)?;
    if client.len() != 2 {
        return Err(invalid("invalid PST client signature"));
    }
    let (version, amap): (u16, u64) = match layout {
        Layout::Unicode => (23, 0x4400),
        Layout::Unicode4k => (36, 0x22000),
    };
    let mut header = [0; 564];
    header[..4].copy_from_slice(b"!BDN");
    header[8..10].copy_from_slice(client);
    header[10..12].copy_from_slice(&version.to_le_bytes());
    header[12..16].copy_from_slice(&[19, 0, 1, 1]);
    header[32..40].copy_from_slice(&next.0.to_le_bytes());
    header[40..44].copy_from_slice(&1u32.to_le_bytes());
    for i in 0..32 {
        let nid = (0x40000u32 << 5) | i as u32;
        header[44 + 4 * i..48 + 4 * i].copy_from_slice(&nid.to_le_bytes());
    }
    header[184..192].copy_from_slice(&eof.to_le_bytes());
    header[192..200].copy_from_slice(&amap.to_le_bytes());
    for (field, value) in header[216..248]
        .as_chunks_mut::<8>()
        .0
        .iter_mut()
        .zip([nbt.0, nbt.1, bbt.0, bbt.1])
    {
        *field = value.to_le_bytes();
    }
    header[512] = 0x80;
    header[513] = encoding;
    header[516..524].copy_from_slice(&next.1.to_le_bytes());
    let partial = crc(&header[8..479]);
    let full = crc(&header[8..524]);
    header[4..8].copy_from_slice(&partial.to_le_bytes());
    header[524..528].copy_from_slice(&full.to_le_bytes());
    Ok(header)
}

pub(super) fn crc(data: &[u8]) -> u32 {
    let mut crc = crc32fast::Hasher::new_with_initial(u32::MAX);
    crc.update(data);
    crc.finalize() ^ u32::MAX
}
