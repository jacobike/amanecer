// SPDX-License-Identifier: GPL-3.0-or-later
//! Bounded decompression of virtual disk clusters.
use crate::invalid;
use flate2::{Decompress, FlushDecompress, Status};
use std::io;
use zstd_rs::{Decompressor, FrameHeader};

#[derive(Default)]
pub(crate) enum Compression {
    #[default]
    Deflate,
    Zlib,
    Zstd(Box<ZstdDecoder>),
}

impl Compression {
    pub(crate) fn zstd() -> Self {
        Self::Zstd(Box::default())
    }

    /// The output buffer has one extra byte to detect expansion past the limit.
    pub(crate) fn decode(
        &mut self,
        input: &[u8],
        output: &mut [u8],
        limit: usize,
    ) -> io::Result<usize> {
        let malformed = || invalid("compressed stream is incomplete or exceeds the declared size");
        match self {
            Self::Zstd(decoder) => decoder.decode(input, output, limit),
            Self::Deflate | Self::Zlib => {
                let mut inflate = Decompress::new(matches!(self, Self::Zlib));
                let status = inflate
                    .decompress(input, output, FlushDecompress::Finish)
                    .map_err(io::Error::other)?;
                let written = inflate.total_out() as usize;
                if status == Status::StreamEnd && written <= limit {
                    Ok(written)
                } else {
                    Err(malformed())
                }
            }
        }
    }
}

#[derive(Default)]
pub(crate) struct ZstdDecoder {
    decoder: Decompressor,
    decoded: Vec<u8>,
}

impl ZstdDecoder {
    fn decode(&mut self, mut input: &[u8], output: &mut [u8], limit: usize) -> io::Result<usize> {
        let malformed = || invalid("compressed stream is incomplete or exceeds the declared size");
        let zstd_error = |error| io::Error::new(io::ErrorKind::InvalidData, error);
        self.decoded.clear();
        loop {
            let magic = u32::from_le_bytes(*input.first_chunk().ok_or_else(malformed)?);
            if !skippable(magic) {
                let header = FrameHeader::parse(input).map_err(zstd_error)?;
                // A qcow2 cluster is at most 2 MiB.
                if header.window_size > 1 << 21 {
                    return Err(malformed());
                }
            }
            let consumed = self
                .decoder
                .decompress_frame(input, None, limit, &mut self.decoded)
                .map_err(zstd_error)?;
            if consumed == 0 {
                return Err(malformed());
            }
            input = input.get(consumed..).ok_or_else(malformed)?;
            // A sector can contain padding or another cluster after the last frame.
            if self.decoded.len() == limit || !zstd_magic(input) {
                output[..self.decoded.len()].copy_from_slice(&self.decoded);
                return Ok(self.decoded.len());
            }
        }
    }
}

fn zstd_magic(bytes: &[u8]) -> bool {
    let Some(head) = bytes.first_chunk() else {
        return false;
    };
    let magic = u32::from_le_bytes(*head);
    magic == 0xfd2f_b528 || skippable(magic)
}

fn skippable(magic: u32) -> bool {
    magic & 0xffff_fff0 == 0x184d_2a50
}

/// Inflate a complete compressed stream. Short valid streams return the bytes
/// they produced when `exact` is false.
pub fn inflate(mut input: &[u8], codec: &str, limit: usize, exact: bool) -> Option<Vec<u8>> {
    if limit > 32 << 20 {
        return None;
    }
    let mut codec = match codec {
        "vmdk-grain" => {
            let length = u32::from_le_bytes(*input.first_chunk()?) as usize;
            if length == 0 || input.len() < 6 {
                return None;
            }
            input = input.get(4..4usize.checked_add(length)?)?;
            Compression::Zlib
        }
        "zlib" => Compression::Zlib,
        "deflate" => Compression::Deflate,
        "zstd" => Compression::zstd(),
        _ => return None,
    };
    let mut out = vec![0; limit.checked_add(1)?];
    let bytes = codec.decode(input, &mut out, limit).ok()?;
    if exact && bytes != limit {
        return None;
    }
    out.truncate(bytes);
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::{inflate, Compression};

    #[test]
    fn zstd_checks_frame_integrity_and_output_bounds() {
        let frame = b"(\xb5/\xfd$\x0bY\x00\x00known bytes\xaa\x86\x81n";
        let mut padded = frame.to_vec();
        padded.extend_from_slice(b"sector padding");
        assert_eq!(
            inflate(&padded, "zstd", 16, false).as_deref(),
            Some(b"known bytes".as_slice())
        );
        assert_eq!(inflate(frame, "zstd", 10, false), None);
        assert_eq!(inflate(&frame[..frame.len() - 1], "zstd", 16, false), None);

        let mut joined = b"\x50\x2a\x4d\x18\x04\x00\x00\x00skip".to_vec();
        joined.extend_from_slice(frame);
        joined.extend_from_slice(frame);
        assert_eq!(
            inflate(&joined, "zstd", 22, true).as_deref(),
            Some(b"known bytesknown bytes".as_slice())
        );
        *joined.last_mut().unwrap() ^= 1;
        assert_eq!(inflate(&joined, "zstd", 22, true), None);

        // This empty stream declares a 4 MiB window.
        let large_window = b"(\xb5/\xfd\x00\x60\x01\x00\x00";
        assert_eq!(inflate(large_window, "zstd", 16, false), None);
    }

    #[test]
    fn zstd_context_recovers_after_an_invalid_frame() {
        let frame = *b"(\xb5/\xfd$\x10E\x00\x00\x10xx\x01\x002\xc0\x02\x11Z\x1c\xed";
        let mut bad = frame;
        bad[13] |= 2;
        let mut output = [0; 17];
        let mut codec = Compression::zstd();
        assert!(codec.decode(&bad, &mut output, 16).is_err());
        assert_eq!(codec.decode(&frame, &mut output, 16).unwrap(), 16);
        assert_eq!(&output[..16], b"xxxxxxxxxxxxxxxx");
    }
}
