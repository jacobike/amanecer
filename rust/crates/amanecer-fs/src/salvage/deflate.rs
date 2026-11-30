// SPDX-License-Identifier: GPL-3.0-or-later
use flate2::{Decompress, FlushDecompress, Status};
use std::io;

pub(super) struct Inflated {
    pub bytes: Vec<u8>,
    pub consumed: usize,
    pub ended: bool,
}

/// When `stop` is false, discard output beyond the limit and verify the rest of the stream.
pub(super) fn prefix(
    stream: &[u8],
    zlib: bool,
    limit: usize,
    stop: bool,
) -> io::Result<Option<Inflated>> {
    let mut decoder = Decompress::new(zlib);
    let mut buffer = [0u8; 32 * 1024];
    let mut bytes = Vec::new();
    loop {
        let consumed = decoder.total_in() as usize;
        let produced = decoder.total_out();
        let available = limit - bytes.len();
        let count = if stop {
            buffer.len().min(available)
        } else {
            buffer.len()
        };
        if count == 0 {
            return Ok(Some(Inflated {
                bytes,
                consumed,
                ended: false,
            }));
        }
        let Ok(status) = decoder.decompress(
            &stream[consumed..],
            &mut buffer[..count],
            FlushDecompress::None,
        ) else {
            return Ok(None);
        };
        let count = (decoder.total_out() - produced) as usize;
        let retain = count.min(available);
        bytes.try_reserve(retain).map_err(io::Error::other)?;
        bytes.extend_from_slice(&buffer[..retain]);
        let next = decoder.total_in() as usize;
        let ended = status == Status::StreamEnd;
        if ended || (count == 0 && next == consumed) {
            return Ok(Some(Inflated {
                bytes,
                consumed: next,
                ended,
            }));
        }
    }
}
