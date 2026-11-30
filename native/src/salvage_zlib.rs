// SPDX-License-Identifier: GPL-3.0-or-later
//! Stock zlib encoder for byte-identical recovery of PNG row prefixes.

use libz_sys::{compress2, compressBound, uLong, Z_DEFAULT_COMPRESSION, Z_OK};
use std::io;

pub fn compress(data: &[u8]) -> io::Result<Vec<u8>> {
    compress_at_level(data, Z_DEFAULT_COMPRESSION)
}

pub fn compress_at_level(data: &[u8], level: i32) -> io::Result<Vec<u8>> {
    let input = uLong::try_from(data.len())
        .map_err(|_| io::Error::other("PNG row data exceeds the zlib input limit"))?;
    // SAFETY: compressBound accepts an integer and does not borrow memory.
    let mut written = unsafe { compressBound(input) };
    let capacity = usize::try_from(written)
        .ok()
        .filter(|&bound| bound >= data.len())
        .ok_or_else(|| io::Error::other("PNG zlib output bound exceeds the platform limit"))?;
    let mut output = Vec::new();
    output
        .try_reserve_exact(capacity)
        .map_err(io::Error::other)?;
    output.resize(capacity, 0);
    // SAFETY: input and output are disjoint initialized buffers of the lengths
    // given to zlib. The output pointer and the size stay valid for this call.
    let status = unsafe {
        compress2(
            output.as_mut_ptr(),
            &mut written,
            data.as_ptr(),
            input,
            level,
        )
    };
    if status != Z_OK {
        return Err(io::Error::other(format!(
            "PNG zlib compression failed ({status})"
        )));
    }
    let written = usize::try_from(written)
        .ok()
        .filter(|&size| size <= capacity)
        .ok_or_else(|| io::Error::other("PNG zlib returned an invalid output size"))?;
    output.truncate(written);
    Ok(output)
}
