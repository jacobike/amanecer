// SPDX-License-Identifier: GPL-3.0-or-later
use super::invalid;
use crate::sector_crypto::{AesKey, SectorCipher};
use std::io;
use zeroize::Zeroize;

enum Mode {
    Cbc(Box<Cbc>),
    Xts(SectorCipher),
}

struct Cbc {
    data: AesKey,
    diffuser: Option<AesKey>,
}

pub(super) fn method_info(method: u32) -> Option<(&'static str, usize)> {
    Some(match method {
        0x8000 => ("aes-cbc-diffuser", 16),
        0x8001 => ("aes-cbc-diffuser", 32),
        0x8002 => ("aes-cbc", 16),
        0x8003 => ("aes-cbc", 32),
        0x8004 => ("aes-xts", 16),
        0x8005 => ("aes-xts", 32),
        _ => return None,
    })
}

pub(super) struct Cipher {
    mode: Mode,
    sector_size: usize,
}

impl Cipher {
    pub(super) fn new(method: u32, fvek: &[u8], sector_size: usize) -> io::Result<Self> {
        let (name, key_len) = method_info(method).ok_or_else(|| {
            invalid(format!(
                "unsupported BitLocker encryption method {method:#06x}"
            ))
        })?;
        let mode = if name == "aes-xts" {
            let key = fvek
                .get(..key_len * 2)
                .ok_or_else(|| invalid("the FVEK is too short for AES-XTS"))?;
            Mode::Xts(SectorCipher::new("xts", "plain64", key, None)?)
        } else {
            let data = AesKey::new(
                fvek.get(..key_len)
                    .ok_or_else(|| invalid("the FVEK is too short"))?,
            )?;
            let diffuser = if name == "aes-cbc-diffuser" {
                let key = fvek.get(32..32 + key_len).ok_or_else(|| {
                    invalid("the FVEK is too short for AES-CBC with the diffuser (no tweak key)")
                })?;
                Some(AesKey::new(key)?)
            } else {
                None
            };
            Mode::Cbc(Box::new(Cbc { data, diffuser }))
        };
        Ok(Self { mode, sector_size })
    }

    pub(super) fn decrypt(&self, offset: u64, bytes: &mut [u8]) {
        match &self.mode {
            Mode::Xts(key) => {
                key.decrypt_units(bytes, offset / self.sector_size as u64, self.sector_size)
            }
            Mode::Cbc(keys) => {
                let Cbc { data, diffuser } = keys.as_ref();
                let offset_word = u128::from(offset).to_le_bytes();
                data.decrypt_cbc(bytes, data.encrypt(offset_word));
                if let Some(key) = diffuser {
                    let mut word_high = offset_word;
                    word_high[15] = 0x80;
                    let mut key_low = key.encrypt(offset_word);
                    let mut key_high = key.encrypt(word_high);
                    let mut words = [0; 1024];
                    let n = bytes.len() / 4;
                    let data_words = &mut words[..n];
                    for (word, block) in data_words.iter_mut().zip(bytes.as_chunks::<4>().0) {
                        *word = u32::from_le_bytes(*block);
                    }
                    diffuse(data_words, 3, [0, 10, 0, 25], 2, 5);
                    diffuse(data_words, 5, [9, 0, 13, 0], n - 2, n - 5);
                    for (word, block) in data_words.iter().zip(bytes.as_chunks_mut::<4>().0) {
                        *block = word.to_le_bytes();
                    }
                    for chunk in bytes.as_chunks_mut::<32>().0 {
                        for (byte, key) in
                            chunk.iter_mut().zip(key_low.iter().chain(key_high.iter()))
                        {
                            *byte ^= key;
                        }
                    }
                    key_low.zeroize();
                    key_high.zeroize();
                    words.zeroize();
                }
            }
        }
    }
}

fn diffuse(data: &mut [u32], cycles: usize, rotation: [u32; 4], a: usize, b: usize) {
    for _ in 0..cycles {
        for i in 0..data.len() {
            let addend = data[(i + a) % data.len()]
                ^ data[(i + b) % data.len()].rotate_left(rotation[i % 4]);
            data[i] = data[i].wrapping_add(addend);
        }
    }
}
