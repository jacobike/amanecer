// SPDX-License-Identifier: GPL-3.0-or-later
//! Generate candidates for the CRC-checked recovery of repeated damage masks.

use super::random_text_sample;
use amanecer_native::kernels::random_flags;
use std::{cmp::Reverse, collections::HashMap};

const WINDOW: usize = 64;
const ALIGN: usize = 16;
const LIMIT: usize = 64 << 20;

struct Occurrences {
    first: usize,
    later: Vec<usize>,
}

fn repeats(data: &[u8]) -> Vec<Vec<usize>> {
    let size = data.len().min(LIMIT);
    if size < WINDOW * 3 {
        return Vec::new();
    }
    let mut windows = HashMap::new();
    for offset in (0..=size - WINDOW).step_by(ALIGN) {
        let window: &[u8; WINDOW] = data[offset..].first_chunk().expect("bounded window");
        let entry = windows.entry(window).or_insert_with(|| Occurrences {
            first: offset,
            later: Vec::new(),
        });
        let last = entry.later.last().copied().unwrap_or(entry.first);
        if offset >= last + WINDOW {
            entry.later.push(offset);
        }
    }
    let mut matches: Vec<_> = windows
        .into_iter()
        .filter(|(window, entry)| entry.later.len() >= 2 && random_text_sample(window))
        .map(|(_, entry)| entry)
        .collect();
    // The reference sorts by frequency, breaking ties by the first occurrence.
    matches.sort_unstable_by_key(|entry| (Reverse(entry.later.len()), entry.first));
    matches
        .into_iter()
        .take(4)
        .map(|entry| std::iter::once(entry.first).chain(entry.later).collect())
        .collect()
}

fn extend(data: &[u8], occurrences: &[usize]) -> (usize, usize) {
    let first = occurrences[0];
    let mut left = 0;
    while left < first
        && occurrences
            .iter()
            .all(|&offset| data[offset - left - 1] == data[first - left - 1])
    {
        left += 1;
    }
    let mut right = WINDOW;
    while occurrences.iter().all(|&offset| {
        data.get(offset + right)
            .is_some_and(|&byte| byte == data[first + right])
    }) {
        right += 1;
    }
    (left, right)
}

fn random_runs(data: &[u8]) -> Vec<(usize, usize)> {
    let threshold = (
        0.8 * (256.0 * (1.0 - (255.0_f64 / 256.0).powi(16))),
        0.85 * 4.0,
    );
    let flags = random_flags(data, ALIGN, threshold, threshold);
    let mut start = None;
    let mut runs = Vec::new();
    for (index, flag) in flags.into_iter().enumerate() {
        let offset = index * ALIGN;
        if flag != 0 {
            start.get_or_insert(offset);
        } else if let Some(begin) = start.take() {
            runs.push((begin, offset - begin));
        }
    }
    if let Some(begin) = start {
        runs.push((begin, data.len() - begin));
    }
    runs
}

fn mode(values: &[usize]) -> Option<usize> {
    let mut counts = HashMap::new();
    for (index, &value) in values.iter().enumerate() {
        counts.entry(value).or_insert((0, index)).0 += 1;
    }
    counts
        .into_iter()
        .max_by_key(|&(_, (count, index))| (count, Reverse(index)))
        .map(|(value, _)| value)
}

fn gcd(mut left: usize, mut right: usize) -> usize {
    while right != 0 {
        (left, right) = (right, left % right);
    }
    left
}

fn xor_at(data: &mut [u8], start: usize, key: &[u8]) {
    for (byte, mask) in data[start..].iter_mut().zip(key) {
        *byte ^= mask;
    }
}

pub fn candidates<E>(
    data: &[u8],
    mut visit: impl FnMut(String, &[u8]) -> Result<(), E>,
) -> Result<(), E> {
    let matches = repeats(data);
    if matches.is_empty() {
        return Ok(());
    }
    let runs = random_runs(data);
    for offsets in matches {
        let (left, right) = extend(data, &offsets);
        let first = offsets[0];
        let key = &data[first - left..first + right];
        let deltas: Vec<_> = offsets
            .iter()
            .filter_map(|&offset| {
                let start = offset - left;
                let position = runs.partition_point(|&(begin, _)| begin <= start);
                let (begin, _) = runs.get(position.checked_sub(1)?)?;
                Some(start - begin)
            })
            .collect();
        if let Some(delta) = mode(&deltas) {
            let mut candidate = data.to_vec();
            for &(begin, size) in &runs {
                if delta < size {
                    xor_at(&mut candidate, begin + delta, key);
                }
            }
            visit(
                format!(
                    "keystream of {} bytes seen {} times, applied at {} random runs",
                    key.len(),
                    offsets.len(),
                    runs.len()
                ),
                &candidate,
            )?;
        }
        let period = offsets
            .windows(2)
            .map(|pair| pair[1] - pair[0])
            .fold(0, gcd);
        if period >= key.len() {
            let mut candidate = data.to_vec();
            for offset in ((first - left) % period..data.len()).step_by(period) {
                xor_at(&mut candidate, offset, key);
            }
            visit(
                format!(
                    "keystream of {} bytes seen {} times, applied every {period} bytes",
                    key.len(),
                    offsets.len()
                ),
                &candidate,
            )?;
        }
    }
    Ok(())
}
