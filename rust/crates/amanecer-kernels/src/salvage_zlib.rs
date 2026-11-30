// SPDX-License-Identifier: GPL-3.0-or-later
//! Stock-compatible zlib encoder for recovery and ciphertext scoring.

use std::io;

#[path = "stock_deflate/mod.rs"]
mod stock_deflate;

pub fn compress(data: &[u8]) -> io::Result<Vec<u8>> {
    compress_at_level(data, 6)
}

/// Encode at the stock zlib levels used for repair scoring and salvage.
pub fn compress_at_level(data: &[u8], level: i32) -> io::Result<Vec<u8>> {
    let flag = match level {
        1 => 0x01,
        6 => 0x9c,
        _ => return Err(io::Error::other("unsupported zlib compression level")),
    };
    let length = data.len();
    let overhead = (length >> 12) + (length >> 14) + (length >> 25) + 13;
    let capacity = length
        .checked_add(overhead)
        .ok_or_else(|| io::Error::other("compressed stream size is out of range"))?;
    let mut stream = Vec::new();
    stream
        .try_reserve_exact(capacity)
        .map_err(io::Error::other)?;
    stream.extend_from_slice(&[0x78, flag]);
    Ok(stock_deflate::encode(data, level, stream))
}

#[cfg(test)]
mod tests {
    use super::{compress, compress_at_level};

    #[test]
    fn stock_zlib_bytes_at_fast_and_default_levels() {
        let data = b"license independent deflate fixture\n".repeat(24);
        assert_eq!(
            compress_at_level(&data, 1).unwrap(),
            b"x\x01\xcb\xc9LN\xcd+NU\xc8\xccKI-H\x05\x12y%\n)\xa9i9\x89%\xa9\ni\x99\x15%\xa5E\xa9\\9\xa3jF\xc3g4m\x90\x95/\x00\xae,I8"
        );
        assert_eq!(
            compress(&data).unwrap(),
            b"x\x9c\xcb\xc9LN\xcd+NU\xc8\xccKI-H\x05\x12y%\n)\xa9i9\x89%\xa9\ni\x99\x15%\xa5E\xa9\\9\xa3jF\xd5\x8c\xaa!K\r\x00\xae,I8"
        );
    }
}
