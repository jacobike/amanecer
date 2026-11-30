// SPDX-License-Identifier: GPL-3.0-or-later
//! Detect incompressible or mixed windows that warrant a conservative recovery verdict.

use super::Reader;
use amanecer_native::{kernels, salvage_zlib};
use std::io;

pub const CHUNK: usize = 4096;

pub fn flagged(read: &mut Reader<'_>, lo: u64, hi: u64) -> io::Result<Vec<(u64, u64)>> {
    if lo >= hi {
        return Ok(Vec::new());
    }
    let mut ranges = Vec::<(u64, u64)>::new();
    let mut chunk = [0; CHUNK];
    let first = lo - lo % CHUNK as u64;
    for offset in (first..hi).step_by(CHUNK) {
        read(offset, &mut chunk)?;
        if chunk.iter().all(|&byte| byte == 0) {
            continue;
        }
        if (salvage_zlib::compress_at_level(&chunk, 1)?.len() as f64) < chunk.len() as f64 * 0.97
            && !kernels::cipher_mixed(&chunk)
        {
            continue;
        }
        let start = offset.max(lo);
        let end = offset.saturating_add(CHUNK as u64).min(hi);
        if let Some((previous, length)) = ranges
            .last_mut()
            .filter(|(previous, length)| *previous + *length == start)
        {
            *length = end - *previous;
        } else {
            ranges.push((start, end - start));
        }
    }
    Ok(ranges)
}
