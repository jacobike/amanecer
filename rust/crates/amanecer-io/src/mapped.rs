// SPDX-License-Identifier: GPL-3.0-or-later
//! Read a reconstructed virtual disk through a container file map.
use crate::invalid;
use std::{collections::BTreeMap, io};

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Source {
    Container(u64),
    Compressed(u64, u64),
    Parent(u64),
}

#[derive(Clone, Copy)]
struct Span {
    start: u64,
    end: u64,
    source: Option<Source>,
}

pub type PartialBlocks = BTreeMap<u64, Vec<(u64, u64)>>;

pub struct MappedDisk {
    spans: Vec<Span>,
}

impl MappedDisk {
    /// Return the end and source of the segment containing this guest offset.
    /// Absent bytes use Source::Parent, while explicit zeroes have no source.
    pub(crate) fn span_at(&self, offset: u64, end: u64) -> (u64, Option<Source>) {
        let index = self.spans.partition_point(|span| span.end <= offset);
        match self.spans.get(index) {
            Some(span) if span.start <= offset => {
                let within = offset - span.start;
                let source = span.source.map(|source| match source {
                    Source::Container(physical) => Source::Container(physical + within),
                    Source::Compressed(block, start) => Source::Compressed(block, start + within),
                    Source::Parent(_) => unreachable!("parents are only used for holes"),
                });
                (end.min(span.end), source)
            }
            span => (
                span.map_or(end, |span| end.min(span.start)),
                Some(Source::Parent(offset)),
            ),
        }
    }

    pub fn new(
        size: u64,
        block_size: u64,
        identity: bool,
        blocks: BTreeMap<u64, u64>,
        compressed: Vec<u64>,
        partial: PartialBlocks,
        zeros: (Vec<u64>, PartialBlocks),
    ) -> io::Result<Self> {
        if identity {
            return Ok(Self {
                spans: if size == 0 {
                    Vec::new()
                } else {
                    vec![Span {
                        start: 0,
                        end: size,
                        source: Some(Source::Container(0)),
                    }]
                },
            });
        }
        if block_size == 0 {
            return Err(invalid("zero map block size"));
        }
        let mut spans = Vec::new();
        let mut add = |block: u64, from: u64, to: u64, source: Option<Source>| {
            let start = block
                .checked_mul(block_size)
                .filter(|&start| start.checked_add(to).is_some())
                .filter(|_| from < to && to <= block_size)
                .ok_or_else(|| invalid("invalid mapped block range"))?;
            let source = match source {
                Some(Source::Container(physical)) => {
                    physical
                        .checked_add(to)
                        .ok_or_else(|| invalid("mapped file offset overflows"))?;
                    Some(Source::Container(physical + from))
                }
                Some(Source::Compressed(block, _)) => Some(Source::Compressed(block, from)),
                _ => None,
            };
            spans.push(Span {
                start: start + from,
                end: start + to,
                source,
            });
            Ok::<(), io::Error>(())
        };
        let compressed: std::collections::BTreeSet<_> = compressed.into_iter().collect();
        let stored = blocks
            .iter()
            .map(|(&block, &offset)| (block, Source::Container(offset)))
            .chain(
                compressed
                    .iter()
                    .filter(|block| !blocks.contains_key(block))
                    .map(|&block| (block, Source::Compressed(block, 0))),
            );
        for (block, source) in stored {
            if let Some(ranges) = partial.get(&block) {
                if ranges.windows(2).any(|pair| pair[0].1 > pair[1].0) {
                    return Err(invalid("unsorted partial block ranges"));
                }
                for &(from, to) in ranges {
                    add(block, from, to, Some(source))?;
                }
            } else {
                add(block, 0, block_size, Some(source))?;
            }
        }
        let (zero, zero_partial) = zeros;
        for block in zero {
            if !blocks.contains_key(&block) && !compressed.contains(&block) {
                add(block, 0, block_size, None)?;
            }
        }
        for (block, ranges) in zero_partial {
            if ranges.windows(2).any(|pair| pair[0].1 > pair[1].0) {
                return Err(invalid("unsorted explicit zero ranges"));
            }
            for (from, to) in ranges {
                add(block, from, to, None)?;
            }
        }
        spans.sort_unstable_by_key(|span| span.start);
        let mut merged: Vec<Span> = Vec::new();
        for span in spans {
            if let Some(prev) = merged.last_mut() {
                if prev.end > span.start {
                    return Err(invalid("overlapping guest block ranges"));
                }
                let contiguous = match (prev.source, span.source) {
                    (None, None) => true,
                    (Some(Source::Container(a)), Some(Source::Container(b))) => {
                        a + (prev.end - prev.start) == b
                    }
                    _ => false,
                };
                if prev.end == span.start && contiguous {
                    prev.end = span.end;
                    continue;
                }
            }
            merged.push(span);
        }
        Ok(Self { spans: merged })
    }

    pub fn read(
        &self,
        mut offset: u64,
        out: &mut [u8],
        has_parent: bool,
        mut read: impl FnMut(Source, u64, &mut [u8]) -> io::Result<()>,
    ) -> io::Result<()> {
        let end = offset
            .checked_add(out.len() as u64)
            .ok_or_else(|| invalid("guest read range overflows"))?;
        let mut remaining = out;
        let mut index = self.spans.partition_point(|span| span.end <= offset);
        while offset < end {
            let (next, source) = match self.spans.get(index) {
                Some(span) if span.start <= offset => {
                    index += 1;
                    (
                        end.min(span.end),
                        span.source.map(|source| {
                            let within = offset - span.start;
                            match source {
                                Source::Container(p) => Source::Container(p + within),
                                Source::Compressed(block, start) => {
                                    Source::Compressed(block, start + within)
                                }
                                Source::Parent(_) => {
                                    unreachable!("parents are only used for holes")
                                }
                            }
                        }),
                    )
                }
                span => {
                    let next = span.map_or(end, |span| end.min(span.start));
                    (next, has_parent.then_some(Source::Parent(offset)))
                }
            };
            let (here, rest) = remaining.split_at_mut((next - offset) as usize);
            if let Some(source) = source {
                read(source, offset, here)?;
            } else {
                here.fill(0);
            }
            remaining = rest;
            offset = next;
        }
        Ok(())
    }
}
