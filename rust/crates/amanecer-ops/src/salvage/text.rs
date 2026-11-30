// SPDX-License-Identifier: GPL-3.0-or-later
//! Text damage geometry and catalogued shape evidence.
use super::metadata::Identification;
use serde::Serialize;
use std::{cmp::Reverse, collections::HashMap};

#[derive(Serialize)]
pub struct Pattern {
    #[serde(flatten)]
    shape: Shape,
    #[serde(flatten, skip_serializing_if = "Option::is_none")]
    counts: Option<Counts>,
}

#[derive(Serialize)]
struct Counts {
    encrypted_bytes: usize,
    encrypted_fraction: f64,
    runs: usize,
}

#[derive(Serialize)]
#[serde(tag = "pattern", rename_all = "kebab-case")]
enum Shape {
    #[serde(rename = "not inferable from randomness (compressed content looks random)")]
    Compressed,
    None,
    Full,
    HeadPercent {
        head: usize,
    },
    HeadOnly {
        head: usize,
    },
    SingleRegion {
        start: usize,
        length: usize,
    },
    GrowingGap {
        chunk: usize,
        first_gap: usize,
        gap_step: usize,
        head: usize,
    },
    FixedCount {
        chunks: usize,
        chunk: usize,
        divisor: usize,
        head: usize,
    },
    PercentSpread {
        blocks: usize,
        block: usize,
        percent: f64,
    },
    FixedStripe {
        chunk: usize,
        skip: usize,
        head: usize,
    },
    #[serde(rename = "head+stripe")]
    HeadStripe {
        chunk: usize,
        skip: usize,
        head: usize,
    },
    SizeTieredSkip {
        chunk: usize,
        skip: usize,
        head: usize,
    },
    #[serde(rename = "head+size-tiered-skip")]
    HeadSizeTieredSkip {
        chunk: usize,
        skip: usize,
        head: usize,
    },
    Irregular {
        head: usize,
    },
}

impl Pattern {
    pub fn compressed() -> Self {
        Self {
            shape: Shape::Compressed,
            counts: None,
        }
    }

    pub fn name(&self) -> &'static str {
        match self.shape {
            Shape::Compressed => "not inferable from randomness (compressed content looks random)",
            Shape::None => "none",
            Shape::Full => "full",
            Shape::HeadPercent { .. } => "head-percent",
            Shape::HeadOnly { .. } => "head-only",
            Shape::SingleRegion { .. } => "single-region",
            Shape::GrowingGap { .. } => "growing-gap",
            Shape::FixedCount { .. } => "fixed-count",
            Shape::PercentSpread { .. } => "percent-spread",
            Shape::FixedStripe { .. } => "fixed-stripe",
            Shape::HeadStripe { .. } => "head+stripe",
            Shape::SizeTieredSkip { .. } => "size-tiered-skip",
            Shape::HeadSizeTieredSkip { .. } => "head+size-tiered-skip",
            Shape::Irregular { .. } => "irregular",
        }
    }

    pub fn families(&self) -> Vec<Identification> {
        let mut families = Vec::new();
        let mut add = |family_row, evidence| {
            families.push(Identification::new(
                family_row,
                "low",
                format!("damage shape: {evidence}"),
            ));
        };
        let shape = self.name();
        match self.shape {
            Shape::FixedStripe { chunk, skip, head } | Shape::HeadStripe { chunk, skip, head } => {
                if chunk == 64 && matches!(skip, 128 | 192 | 6336) {
                    let suffix = if head != 0 {
                        format!(", head {head}")
                    } else {
                        String::new()
                    };
                    add(
                        "Black Basta",
                        format!("64-byte chunks, skip {skip}{suffix}"),
                    );
                }
                if shape == "fixed-stripe" && chunk == 16 && skip == 16 {
                    add("LockFile", "every other 16 bytes".into());
                }
                if chunk == 0x100000 && skip == 0x200000 {
                    add("RansomHub", "1 MiB encrypted, 2 MiB skipped".into());
                }
                if shape == "fixed-stripe" && chunk == 0x100000 && skip == chunk {
                    add("Play", "alternating 1 MiB chunks".into());
                }
                if shape == "fixed-stripe" && chunk == 4096 {
                    add("Hive (Go)", "4 KiB encrypted blocks with skips".into());
                }
                if shape == "fixed-stripe" && chunk == 1_000_000 {
                    add("Lynx", "1,000,000-byte blocks".into());
                }
                if skip != 0 && chunk >= 2 * skip && chunk >= 1 << 16 {
                    let exact = chunk.abs_diff(750_016) <= 64 && skip.abs_diff(250_048) <= 64;
                    add(
                        if exact {
                            "MedusaLocker v3 (default config)"
                        } else {
                            "MedusaLocker (config-dependent stripe)"
                        },
                        format!("{chunk}-byte encrypted blocks with {skip}-byte skips (encrypted blocks longer than the skips)"),
                    );
                }
            }
            Shape::SizeTieredSkip {
                chunk: 1_000_000, ..
            } => {
                add("Lynx", "1,000,000-byte blocks".into());
            }
            Shape::SizeTieredSkip {
                chunk: 0x100000, ..
            }
            | Shape::HeadSizeTieredSkip {
                chunk: 0x100000, ..
            } => {
                add("Cuba", "1 MiB encrypted then a size-tiered skip".into());
            }
            Shape::GrowingGap { .. } => add("Interlock", "linearly growing gaps".into()),
            Shape::FixedCount {
                chunks, divisor, ..
            } => {
                add(
                    "Rhysida",
                    format!("{chunks} chunks at size/{divisor} offsets"),
                );
            }
            Shape::PercentSpread {
                percent, blocks, ..
            } => {
                add(
                    "BlackCat/ALPHV, Mallox v1, Royal",
                    format!("{percent:?}% of each of {blocks} blocks"),
                );
            }
            Shape::HeadOnly { head } if matches!(head, 4096 | 0x80000 | 0x100000 | 0x200000) => {
                add(
                    "LockBit 2.0 / DarkSide / BlackMatter / REvil / Qilin",
                    format!("head of {head} bytes"),
                );
            }
            _ => {}
        }
        families
    }
}

pub fn round_fraction(value: f64) -> f64 {
    format!("{value:.4}").parse().expect("formatted fraction")
}

pub fn classify(runs: &[(usize, usize)], size: usize) -> Pattern {
    let encrypted_bytes = runs.iter().map(|&(_, length)| length).sum();
    let fraction = ratio(encrypted_bytes, size);
    Pattern {
        shape: classify_shape(runs, size, fraction),
        counts: Some(Counts {
            encrypted_bytes,
            encrypted_fraction: round_fraction(fraction),
            runs: runs.len(),
        }),
    }
}

pub fn ratio(count: usize, total: usize) -> f64 {
    if total == 0 {
        0.0
    } else {
        count as f64 / total as f64
    }
}

pub fn merge_adjacent(known: &[(usize, usize)]) -> Vec<(usize, usize)> {
    let mut merged: Vec<(usize, usize)> = Vec::new();
    for &(start, length) in known {
        if let Some((previous, total)) = merged.last_mut() {
            if *previous + *total == start {
                *total += length;
                continue;
            }
        }
        merged.push((start, length));
    }
    merged
}

// Like Counter.most_common, resolve equally frequent values by first occurrence.
fn mode(values: &[usize]) -> usize {
    let mut counts: HashMap<usize, (usize, usize)> = HashMap::new();
    for (index, &value) in values.iter().enumerate() {
        counts.entry(value).or_insert((0, index)).0 += 1;
    }
    counts
        .into_iter()
        .max_by_key(|&(_, (count, index))| (count, Reverse(index)))
        .expect("pattern sample is nonempty")
        .0
}

fn classify_shape(runs: &[(usize, usize)], size: usize, fraction: f64) -> Shape {
    if runs.is_empty() {
        return Shape::None;
    }
    if fraction >= 0.98 {
        return Shape::Full;
    }
    let tolerance = 64.max(size / 500);
    if let [(start, length)] = runs {
        return if *start > tolerance {
            Shape::SingleRegion {
                start: *start,
                length: *length,
            }
        } else if fraction >= 0.05
            && ((fraction * 20.0).round_ties_even() / 20.0 - fraction).abs() <= 0.02
        {
            Shape::HeadPercent { head: *length }
        } else {
            Shape::HeadOnly { head: *length }
        };
    }
    let lengths: Vec<_> = runs.iter().map(|&(_, length)| length).collect();
    let head = if runs.len() > 2
        && runs[0].0 <= tolerance
        && runs[0].1 > mode(&lengths[1..]) + tolerance
    {
        runs[0].1
    } else {
        0
    };
    let first = usize::from(head != 0);
    let runs = &runs[first..];
    let lengths = &lengths[first..];
    let chunk = mode(lengths);
    let close = |values: &[usize], typical| {
        values
            .iter()
            .filter(|&&value| value.abs_diff(typical) <= tolerance)
            .count()
    };
    if close(lengths, chunk) < 2.max((0.8 * lengths.len() as f64) as usize) {
        return Shape::Irregular { head };
    }
    let gaps: Vec<_> = runs
        .windows(2)
        .map(|pair| pair[1].0 - (pair[0].0 + pair[0].1))
        .collect();
    let skip = mode(&gaps);
    if close(&gaps, skip) < 1.max((0.8 * gaps.len() as f64) as usize) {
        if gaps.len() >= 3 && gaps.windows(2).all(|pair| pair[1] > pair[0]) {
            let steps: Vec<_> = gaps.windows(2).map(|pair| pair[1] - pair[0]).collect();
            let gap_step = mode(&steps);
            if close(&steps, gap_step) as f64 >= 0.7 * steps.len() as f64 {
                return Shape::GrowingGap {
                    chunk,
                    first_gap: gaps[0],
                    gap_step,
                    head,
                };
            }
        }
        return Shape::Irregular { head };
    }
    let divisor = runs.len();
    if divisor <= 6
        && runs
            .iter()
            .enumerate()
            .all(|(index, &(start, _))| start.abs_diff((size / divisor) * index) <= tolerance)
    {
        return Shape::FixedCount {
            chunks: divisor,
            chunk,
            divisor,
            head,
        };
    }
    let block = chunk + skip;
    let approximate = ratio(size, block);
    let blocks = approximate.round_ties_even() as usize;
    if head == 0
        && (5.0..=200.0).contains(&approximate)
        && (blocks * block).abs_diff(size) <= tolerance
    {
        let share = 100.0 * chunk as f64 / block as f64;
        let percent = format!("{share:.1}").parse().expect("formatted percentage");
        return Shape::PercentSpread {
            blocks,
            block,
            percent,
        };
    }
    match (head, skip >= 8 * chunk && skip >= (1 << 20) / 4) {
        (0, true) => Shape::SizeTieredSkip { chunk, skip, head },
        (_, true) => Shape::HeadSizeTieredSkip { chunk, skip, head },
        (0, false) => Shape::FixedStripe { chunk, skip, head },
        (_, false) => Shape::HeadStripe { chunk, skip, head },
    }
}
