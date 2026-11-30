// SPDX-License-Identifier: GPL-3.0-or-later
//! Infer blocks XFS has written for headerless dense-container reconstruction.

use super::{be16, be32, be64, clear, Volume, LIMIT};
use crate::{recovered::Reader, xfs::evidence::Evidence};
use std::io;

impl Volume {
    pub fn written_allocation(&self, read: &mut Reader<'_>) -> io::Result<Option<(Vec<u8>, u64)>> {
        let clusters = self.data_blocks;
        if clusters == 0 || clusters > self.units || clusters.div_ceil(8) > LIMIT {
            return Ok(None);
        }
        let files = self.guest_files(read)?;
        let evidence = self.guest_evidence(read, 200_000)?;
        if files.is_empty() && evidence.is_empty() {
            return Ok(None);
        }
        let mut bitmap = vec![0; clusters.div_ceil(8) as usize];
        for group in 0..self.agcount {
            let first = group * self.agblocks;
            let end = (first + self.agblocks).min(clusters);
            if first >= end {
                break;
            }
            if let Some(free) = self.group_free(read, group)? {
                set(&mut bitmap, first, end);
                for (start, count) in free {
                    let start = first + start;
                    if start < end {
                        clear(&mut bitmap, start, (start + count).min(end));
                    }
                }
            }
        }
        if let Some(log) = (self.log_start != 0)
            .then(|| self.fsb(self.log_start))
            .flatten()
        {
            let first = (log - self.base) / self.unit;
            let blocks = clusters.saturating_sub(first).min(self.log_blocks);
            let mut last = 0;
            let mut stripe = [0; 1 << 16];
            for offset in (0..blocks * self.unit).step_by(stripe.len()) {
                let count = (blocks * self.unit - offset).min(stripe.len() as u64) as usize;
                read(log + offset, &mut stripe[..count])?;
                if stripe[..count]
                    .as_chunks::<512>()
                    .0
                    .iter()
                    .any(|sector| sector.starts_with(b"\xfe\xed\xba\xbe"))
                {
                    last = offset + stripe.len() as u64;
                }
            }
            clear(
                &mut bitmap,
                (first + last / self.unit).min(first + blocks),
                first + blocks,
            );
        }
        let mut mark = |offset: u64, length: u64| {
            if length != 0 {
                let start = offset.saturating_sub(self.base) / self.unit;
                let end = offset
                    .saturating_add(length)
                    .saturating_sub(self.base)
                    .div_ceil(self.unit)
                    .min(clusters);
                set(&mut bitmap, start, end);
            }
        };
        for file in files {
            for (_, length, host) in file.extents {
                if let Some(host) = host {
                    mark(host, length);
                }
            }
        }
        for anchor in evidence {
            if let Evidence::Metadata(anchor) = anchor {
                mark(anchor.offset, anchor.length as u64);
            }
        }
        // The first eight blocks of each group cover creation-time structures.
        for group in 0..self.agcount {
            mark(self.ag_offset(group), 8 * self.unit);
        }
        Ok(Some((bitmap, clusters * self.unit)))
    }

    fn group_free(&self, read: &mut Reader<'_>, group: u64) -> io::Result<Option<Vec<(u64, u64)>>> {
        let mut header = vec![0; self.sector as usize];
        let start = self.ag_offset(group);
        read(start + self.sector, &mut header)?;
        if !header.starts_with(b"XAGF") || u64::from(be32(&header, 8)) != group {
            return Ok(None);
        }
        let Some(level) = be32(&header, 28).checked_sub(1) else {
            return Ok(None);
        };
        let mut todo = vec![(u64::from(be32(&header, 16)), level)];
        let mut free = Vec::new();
        let mut visited = 0;
        let mut node = vec![0; self.unit as usize];
        let head = if self.v5 { 56 } else { 16 };
        while let Some((block, level)) = todo.pop() {
            if visited == 100_000 {
                break;
            }
            visited += 1;
            if !(1..self.agblocks).contains(&block) {
                return Ok(None);
            }
            let offset = start + block * self.unit;
            read(offset, &mut node)?;
            if !node.starts_with(if self.v5 { b"AB3B" } else { b"ABTB" })
                || u32::from(be16(&node, 4)) != level
                || (self.v5
                    && (be64(&node, 16) != (offset - self.base) / 512
                        || node[32..48] != self.uuid
                        || u64::from(be32(&node, 48)) != group))
            {
                return Ok(None);
            }
            let count = usize::from(be16(&node, 6));
            if level == 0 {
                free.extend(
                    node[head..]
                        .as_chunks::<8>()
                        .0
                        .iter()
                        .take(count)
                        .map(|row| (u64::from(be32(row, 0)), u64::from(be32(row, 4)))),
                );
            } else {
                let maximum = (node.len() - head) / 12;
                let base = head + 8 * maximum;
                for i in 0..count.min(maximum) {
                    todo.push((u64::from(be32(&node, base + 4 * i)), level - 1));
                }
            }
            // A free-space tree over budget is treated as one that cannot be read.
            if free.len() as u64 * 16 > LIMIT || todo.len() as u64 * 16 > LIMIT {
                return Ok(None);
            }
        }
        Ok(Some(free))
    }
}

fn set(bitmap: &mut [u8], mut first: u64, end: u64) {
    while first < end && !first.is_multiple_of(8) {
        bitmap[(first / 8) as usize] |= 1 << (first % 8);
        first += 1;
    }
    if first < end {
        bitmap[(first / 8) as usize..(end / 8) as usize].fill(0xff);
        first = end / 8 * 8;
        while first < end {
            bitmap[(first / 8) as usize] |= 1 << (first % 8);
            first += 1;
        }
    }
}
