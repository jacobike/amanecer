// SPDX-License-Identifier: GPL-3.0-or-later
//! AES sector decryption for qcow2 legacy AES and LUKS1.
use crate::invalid;
use aes::{
    cipher::{
        block_padding::NoPadding, consts::U16, BlockCipherDecrypt, BlockCipherEncrypt,
        BlockModeDecrypt, BlockSizeUser, InnerIvInit, KeyInit,
    },
    Aes128, Aes192, Aes256,
};
use std::io;
use xts_mode::Xts128;
use zeroize::Zeroizing;

const SECTOR: usize = 512;

/// Merge LUKS1 anti-forensic stripes. The reference implementation handles
/// the Python hashlib algorithms outside this set.
pub fn af_merge(
    material: &[u8],
    key_bytes: usize,
    stripes: usize,
    hash: &str,
) -> Option<Zeroizing<Vec<u8>>> {
    if !(16..=64).contains(&key_bytes)
        || !(1..=65_536).contains(&stripes)
        || material.len() < key_bytes.checked_mul(stripes)?
    {
        return None;
    }
    use sha2::{Sha224, Sha256, Sha384, Sha512};
    match hash {
        "sha1" => Some(merge::<sha1::Sha1>(material, key_bytes, stripes)),
        "sha224" => Some(merge::<Sha224>(material, key_bytes, stripes)),
        "sha256" => Some(merge::<Sha256>(material, key_bytes, stripes)),
        "sha384" => Some(merge::<Sha384>(material, key_bytes, stripes)),
        "sha512" => Some(merge::<Sha512>(material, key_bytes, stripes)),
        "sha3_256" => Some(merge::<sha3::Sha3_256>(material, key_bytes, stripes)),
        "sha3_512" => Some(merge::<sha3::Sha3_512>(material, key_bytes, stripes)),
        "ripemd160" => Some(merge::<ripemd::Ripemd160>(material, key_bytes, stripes)),
        _ => None,
    }
}

fn merge<D: sha2::Digest>(material: &[u8], key_bytes: usize, stripes: usize) -> Zeroizing<Vec<u8>> {
    let mut key = Zeroizing::new(vec![0; key_bytes]);
    for (index, stripe) in material.chunks_exact(key_bytes).take(stripes).enumerate() {
        for (acc, byte) in key.iter_mut().zip(stripe) {
            *acc ^= byte;
        }
        if index + 1 < stripes {
            for (counter, chunk) in key
                .chunks_mut(<D as sha2::Digest>::output_size())
                .enumerate()
            {
                let mut hash = D::new();
                hash.update((counter as u32).to_be_bytes());
                hash.update(&*chunk);
                chunk.copy_from_slice(&hash.finalize()[..chunk.len()]);
            }
        }
    }
    key
}

pub(crate) enum AesKey {
    Bits128(Aes128),
    Bits192(Aes192),
    Bits256(Aes256),
}

impl AesKey {
    pub(crate) fn new(key: &[u8]) -> io::Result<Self> {
        match key.len() {
            16 => Ok(Self::Bits128(
                Aes128::new_from_slice(key).expect("AES-128 key length"),
            )),
            24 => Ok(Self::Bits192(
                Aes192::new_from_slice(key).expect("AES-192 key length"),
            )),
            32 => Ok(Self::Bits256(
                Aes256::new_from_slice(key).expect("AES-256 key length"),
            )),
            _ => Err(invalid("unsupported AES key size")),
        }
    }

    pub(crate) fn encrypt(&self, bytes: [u8; 16]) -> [u8; 16] {
        let mut block = bytes.into();
        match self {
            Self::Bits128(cipher) => cipher.encrypt_block(&mut block),
            Self::Bits192(cipher) => cipher.encrypt_block(&mut block),
            Self::Bits256(cipher) => cipher.encrypt_block(&mut block),
        }
        block.into()
    }

    pub(crate) fn decrypt_cbc(&self, sector: &mut [u8], iv: [u8; 16]) {
        match self {
            Self::Bits128(cipher) => decrypt_cbc(cipher, sector, iv),
            Self::Bits192(cipher) => decrypt_cbc(cipher, sector, iv),
            Self::Bits256(cipher) => decrypt_cbc(cipher, sector, iv),
        }
    }

    fn decrypt_ecb(&self, sector: &mut [u8]) {
        for block in sector.as_chunks_mut::<16>().0 {
            let mut bytes = (*block).into();
            match self {
                Self::Bits128(cipher) => cipher.decrypt_block(&mut bytes),
                Self::Bits192(cipher) => cipher.decrypt_block(&mut bytes),
                Self::Bits256(cipher) => cipher.decrypt_block(&mut bytes),
            }
            *block = bytes.into();
        }
    }
}

fn decrypt_cbc<C: BlockCipherDecrypt + BlockSizeUser<BlockSize = U16> + Clone>(
    cipher: &C,
    sector: &mut [u8],
    iv: [u8; 16],
) {
    cbc::Decryptor::<C>::inner_iv_init(cipher.clone(), &iv.into())
        .decrypt_padded::<NoPadding>(sector)
        .expect("whole AES blocks");
}

enum Mode {
    Cbc(Box<AesKey>),
    Ecb(Box<AesKey>),
    Xts128(Box<Xts128<Aes128>>),
    Xts256(Box<Xts128<Aes256>>),
}

enum Iv {
    Plain,
    Plain64,
    Essiv(Box<AesKey>),
}

pub struct SectorCipher {
    mode: Mode,
    iv: Iv,
}

impl SectorCipher {
    pub fn new(chain: &str, iv: &str, key: &[u8], essiv: Option<&[u8]>) -> io::Result<Self> {
        let iv = match iv {
            "plain" => Iv::Plain,
            "plain64" => Iv::Plain64,
            "essiv" => Iv::Essiv(Box::new(AesKey::new(
                essiv.ok_or_else(|| invalid("missing ESSIV key"))?,
            )?)),
            _ => return Err(invalid("unsupported AES sector IV")),
        };
        let mode = match chain {
            "cbc" => Mode::Cbc(Box::new(AesKey::new(key)?)),
            "ecb" => Mode::Ecb(Box::new(AesKey::new(key)?)),
            "xts" if key.len() == 32 => {
                let (data, tweak) = key.split_at(16);
                Mode::Xts128(Box::new(Xts128::new(
                    Aes128::new_from_slice(data).expect("AES-128 key length"),
                    Aes128::new_from_slice(tweak).expect("AES-128 key length"),
                )))
            }
            "xts" if key.len() == 64 => {
                let (data, tweak) = key.split_at(32);
                Mode::Xts256(Box::new(Xts128::new(
                    Aes256::new_from_slice(data).expect("AES-256 key length"),
                    Aes256::new_from_slice(tweak).expect("AES-256 key length"),
                )))
            }
            "xts" => return Err(invalid("unsupported XTS key size")),
            _ => return Err(invalid("unsupported AES sector mode")),
        };
        Ok(Self { mode, iv })
    }

    pub fn decrypt(&self, data: &mut [u8], first_sector: u64) {
        self.decrypt_units(data, first_sector, SECTOR);
    }

    pub(crate) fn decrypt_units(&self, data: &mut [u8], first_sector: u64, unit: usize) {
        let mut sectors = data.chunks_exact_mut(unit);
        let stride = (unit / SECTOR) as u64;
        for (index, sector) in (&mut sectors).enumerate() {
            let mut number = first_sector.wrapping_add((index as u64).wrapping_mul(stride));
            if matches!(self.iv, Iv::Plain) {
                number &= u64::from(u32::MAX);
            }
            let mut iv = [0; 16];
            iv[..8].copy_from_slice(&number.to_le_bytes());
            if let Iv::Essiv(key) = &self.iv {
                iv = key.encrypt(iv);
            }
            match &self.mode {
                Mode::Cbc(key) => key.decrypt_cbc(sector, iv),
                Mode::Ecb(key) => key.decrypt_ecb(sector),
                Mode::Xts128(key) => key.decrypt_sector(sector, iv.into()),
                Mode::Xts256(key) => key.decrypt_sector(sector, iv.into()),
            }
        }
        sectors.into_remainder().fill(0);
    }
}
