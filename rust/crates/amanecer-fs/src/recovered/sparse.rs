// SPDX-License-Identifier: GPL-3.0-or-later
//! A disk that is zeros but for a few written pieces, for tests of damaged metadata that
//! describes far more than a fixture can hold.
use std::{collections::BTreeMap, io};

const PIECE: usize = 1 << 16;

#[derive(Default)]
pub(crate) struct Sparse {
    pieces: BTreeMap<u64, Vec<u8>>,
}

impl Sparse {
    pub(crate) fn put(&mut self, offset: u64, bytes: &[u8]) {
        assert!(bytes.len() <= PIECE);
        self.pieces.insert(offset, bytes.to_vec());
    }

    pub(crate) fn read(&self, offset: u64, out: &mut [u8]) -> io::Result<()> {
        out.fill(0);
        let end = u128::from(offset) + out.len() as u128;
        for (&at, bytes) in self.pieces.range(offset.saturating_sub(PIECE as u64)..) {
            if u128::from(at) >= end {
                break;
            }
            let from = offset.max(at);
            let to = end.min(u128::from(at) + bytes.len() as u128) as u64;
            if from < to {
                out[(from - offset) as usize..(to - offset) as usize]
                    .copy_from_slice(&bytes[(from - at) as usize..(to - at) as usize]);
            }
        }
        Ok(())
    }
}

pub(crate) fn be16(bytes: &mut [u8], at: usize, value: u16) {
    bytes[at..at + 2].copy_from_slice(&value.to_be_bytes());
}
pub(crate) fn be32(bytes: &mut [u8], at: usize, value: u32) {
    bytes[at..at + 4].copy_from_slice(&value.to_be_bytes());
}
pub(crate) fn be64(bytes: &mut [u8], at: usize, value: u64) {
    bytes[at..at + 8].copy_from_slice(&value.to_be_bytes());
}
pub(crate) fn le16(bytes: &mut [u8], at: usize, value: u16) {
    bytes[at..at + 2].copy_from_slice(&value.to_le_bytes());
}
pub(crate) fn le32(bytes: &mut [u8], at: usize, value: u32) {
    bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
}
pub(crate) fn le64(bytes: &mut [u8], at: usize, value: u64) {
    bytes[at..at + 8].copy_from_slice(&value.to_le_bytes());
}
