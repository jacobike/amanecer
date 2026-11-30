// SPDX-License-Identifier: GPL-3.0-or-later
//! Read-only LUKS volume keys and sector access.

mod luks2;
pub use luks2::open_luks2;

use crate::{sector_crypto, ByteSource};
use serde_json::{json, Value};
use sha2::{Digest, Sha224, Sha256, Sha384, Sha512};
use std::{
    fs,
    io::{self, Read},
    path::Path,
};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

const MAGIC: &[u8] = b"LUKS\xba\xbe";
const SECTOR: u64 = 512;
const ACTIVE: u32 = 0x00ac_71f3;
const MAX_ITER: u32 = 1 << 26;
const MAX_STRIPES: usize = 1 << 16;

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Scheme {
    Auto,
    Luks,
    Bitlocker,
}

impl Scheme {
    pub fn parse(name: &str) -> Option<Self> {
        Some(match name {
            "auto" => Self::Auto,
            "luks" => Self::Luks,
            "bitlocker" => Self::Bitlocker,
            _ => return None,
        })
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Luks => "luks",
            Self::Bitlocker => "bitlocker",
        }
    }
}

#[derive(Clone, Copy)]
pub enum KeyKind {
    Passphrase,
    Keyfile,
    MasterKey,
    RecoveryPassword,
    Password,
    Bek,
    Fvek,
    Vmk,
}

impl KeyKind {
    pub fn parse(name: &str) -> Option<Self> {
        Some(match name {
            "passphrase" => Self::Passphrase,
            "keyfile" => Self::Keyfile,
            "master-key" => Self::MasterKey,
            "recovery-password" => Self::RecoveryPassword,
            "password" => Self::Password,
            "bek" => Self::Bek,
            "fvek" => Self::Fvek,
            "vmk" => Self::Vmk,
            _ => return None,
        })
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Passphrase => "passphrase",
            Self::Keyfile => "keyfile",
            Self::MasterKey => "master-key",
            Self::RecoveryPassword => "recovery-password",
            Self::Password => "password",
            Self::Bek => "bek",
            Self::Fvek => "fvek",
            Self::Vmk => "vmk",
        }
    }

    pub fn removes_one_newline(self) -> bool {
        matches!(
            self,
            Self::Passphrase | Self::Password | Self::RecoveryPassword
        )
    }
}

pub struct Secret {
    pub(crate) kind: KeyKind,
    pub(crate) bytes: Zeroizing<Vec<u8>>,
}

impl Secret {
    pub fn new(kind: KeyKind, bytes: Vec<u8>) -> Self {
        Self {
            kind,
            bytes: Zeroizing::new(bytes),
        }
    }

    /// Read a bounded key without passing key material through CLI arguments.
    pub fn read(kind: KeyKind, mut reader: impl Read, from_stdin: bool) -> io::Result<Self> {
        const LIMIT: usize = 1 << 20;
        let mut bytes = Zeroizing::new(vec![0; LIMIT + 1]);
        let mut length = 0;
        while length <= LIMIT {
            match reader.read(&mut bytes[length..]) {
                Ok(0) => break,
                Ok(n) => length += n,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(error),
            }
        }
        if length > LIMIT {
            return Err(invalid("key input is larger than 1 MiB; that is not a key"));
        }
        bytes.truncate(length);
        if kind.removes_one_newline() && bytes.ends_with(b"\n") {
            let n = bytes.len() - if bytes.ends_with(b"\r\n") { 2 } else { 1 };
            bytes[n..].zeroize();
            bytes.truncate(n);
        }
        if bytes.is_empty() {
            let source = if from_stdin { "stdin" } else { "the key file" };
            return Err(invalid(format!(
                "the {} read from {source} is empty",
                kind.name()
            )));
        }
        Ok(Self { kind, bytes })
    }

    pub fn read_file(kind: KeyKind, path: &Path) -> io::Result<Self> {
        if !fs::metadata(path).is_ok_and(|meta| meta.is_file()) {
            return Err(invalid(format!(
                "key file '{}' is not a readable file",
                path.display()
            )));
        }
        let file = fs::File::open(path)?;
        if !file.metadata()?.is_file() {
            return Err(invalid(format!(
                "key file '{}' is not a readable file",
                path.display()
            )));
        }
        Self::read(kind, file, false)
    }

    pub(crate) fn binary_key(&self, sizes: &[usize]) -> io::Result<Zeroizing<Vec<u8>>> {
        if self.bytes.is_ascii() {
            let mut text = Zeroizing::new(Vec::with_capacity(self.bytes.len()));
            text.extend(
                self.bytes
                    .iter()
                    .copied()
                    .filter(|b| !b.is_ascii_whitespace() && !matches!(b, b':' | b'-')),
            );
            let hex = if text.starts_with(b"0x") || text.starts_with(b"0X") {
                &text[2..]
            } else {
                &text
            };
            if hex.len().is_multiple_of(2) && sizes.contains(&(hex.len() / 2)) {
                let mut decoded = Zeroizing::new(Vec::with_capacity(hex.len() / 2));
                for pair in hex.as_chunks::<2>().0 {
                    let hi = char::from(pair[0]).to_digit(16);
                    let lo = char::from(pair[1]).to_digit(16);
                    if let (Some(hi), Some(lo)) = (hi, lo) {
                        decoded.push((16 * hi + lo) as u8);
                    } else {
                        break;
                    }
                }
                if decoded.len() * 2 == hex.len() {
                    return Ok(decoded);
                }
            }
        }
        if sizes.contains(&self.bytes.len()) {
            return Ok(self.bytes.clone());
        }
        Err(invalid(format!(
            "the {} must be {} bits, as hex or raw bytes",
            self.kind.name(),
            sizes
                .iter()
                .map(|size| (size * 8).to_string())
                .collect::<Vec<_>>()
                .join(" / ")
        )))
    }
}

fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}

fn cstr(bytes: &[u8]) -> String {
    bytes
        .iter()
        .take_while(|&&byte| byte != 0)
        .map(|&byte| {
            if byte.is_ascii() {
                char::from(byte)
            } else {
                char::REPLACEMENT_CHARACTER
            }
        })
        .collect()
}

fn hash_name(hspec: &str) -> io::Result<String> {
    let name = hspec.to_ascii_lowercase().replace('-', "");
    match name.as_str() {
        "sha1" | "sha224" | "sha256" | "sha384" | "sha512" | "ripemd160" | "sha3_256"
        | "sha3_512" => Ok(name),
        _ => Err(invalid(format!("unsupported LUKS hash {name:?}"))),
    }
}

fn derive(
    hash: &str,
    password: &[u8],
    salt: &[u8],
    iterations: u32,
    bytes: usize,
) -> io::Result<Zeroizing<Vec<u8>>> {
    if !(1..=MAX_ITER).contains(&iterations) || !(1..=512).contains(&bytes) {
        return Err(invalid("PBKDF2 parameters out of range"));
    }
    let mut result = Zeroizing::new(vec![0; bytes]);
    use pbkdf2::pbkdf2_hmac;
    match hash {
        "sha1" => pbkdf2_hmac::<sha1::Sha1>(password, salt, iterations, &mut result),
        "sha224" => pbkdf2_hmac::<Sha224>(password, salt, iterations, &mut result),
        "sha256" => pbkdf2_hmac::<Sha256>(password, salt, iterations, &mut result),
        "sha384" => pbkdf2_hmac::<Sha384>(password, salt, iterations, &mut result),
        "sha512" => pbkdf2_hmac::<Sha512>(password, salt, iterations, &mut result),
        "ripemd160" => pbkdf2_hmac::<ripemd::Ripemd160>(password, salt, iterations, &mut result),
        "sha3_256" => pbkdf2_hmac::<sha3::Sha3_256>(password, salt, iterations, &mut result),
        "sha3_512" => pbkdf2_hmac::<sha3::Sha3_512>(password, salt, iterations, &mut result),
        _ => return Err(invalid("unsupported LUKS hash")),
    }
    Ok(result)
}

fn cipher(name: &str, mode: &str, key: &[u8]) -> io::Result<sector_crypto::SectorCipher> {
    if !name.eq_ignore_ascii_case("aes") {
        return Err(invalid(format!(
            "cipher {name:?} is not supported (only aes)"
        )));
    }
    let (chain, iv) = match mode.to_ascii_lowercase().as_str() {
        "xts-plain64" => ("xts", "plain64"),
        "xts-plain" => ("xts", "plain"),
        "cbc-plain64" => ("cbc", "plain64"),
        "cbc-plain" => ("cbc", "plain"),
        "cbc-essiv:sha256" => {
            let essiv = Zeroizing::new(<[u8; 32]>::from(Sha256::digest(key)));
            return sector_crypto::SectorCipher::new("cbc", "essiv", key, Some(&*essiv));
        }
        "ecb" => ("ecb", "plain64"),
        _ => return Err(invalid(format!("cipher mode {mode:?} is not supported"))),
    };
    sector_crypto::SectorCipher::new(chain, iv, key, None)
}

fn be32(bytes: &[u8], offset: usize) -> u32 {
    u32::from_be_bytes(
        bytes[offset..offset + 4]
            .try_into()
            .expect("validated header"),
    )
}

fn le32(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(
        bytes[offset..offset + 4]
            .try_into()
            .expect("validated header"),
    )
}

fn le64(bytes: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(
        bytes[offset..offset + 8]
            .try_into()
            .expect("validated header"),
    )
}

struct Header<'a> {
    name: String,
    mode: String,
    hash: String,
    digest: &'a [u8],
    salt: &'a [u8],
    iterations: u32,
    bytes: usize,
    data_offset: u64,
    uuid: String,
    slots: &'a [u8],
}

impl<'a> Header<'a> {
    fn parse(header: &'a [u8]) -> io::Result<Self> {
        if header.len() < 592 || !header.starts_with(b"LUKS\xba\xbe\x00\x01") {
            return Err(invalid("not a LUKS1 header"));
        }
        let bytes = be32(header, 108) as usize;
        if !matches!(bytes, 16 | 24 | 32 | 48 | 64) {
            return Err(invalid(format!("LUKS1 key size {bytes} is not valid")));
        }
        Ok(Self {
            name: cstr(&header[8..40]),
            mode: cstr(&header[40..72]),
            hash: hash_name(&cstr(&header[72..104]))?,
            digest: &header[112..132],
            salt: &header[132..164],
            iterations: be32(header, 164),
            bytes,
            data_offset: u64::from(be32(header, 104)) * SECTOR,
            uuid: cstr(&header[168..208]),
            slots: &header[208..592],
        })
    }

    fn matches(&self, key: &[u8]) -> io::Result<bool> {
        let candidate = derive(&self.hash, key, self.salt, self.iterations, 20)?;
        Ok(bool::from(self.digest.ct_eq(&candidate)))
    }

    fn unlock(
        &self,
        secret: &Secret,
        mut read: impl FnMut(u64, &mut [u8]) -> io::Result<()>,
    ) -> io::Result<(Zeroizing<Vec<u8>>, String)> {
        match secret.kind {
            KeyKind::MasterKey => {
                let key = secret.binary_key(&[self.bytes])?;
                if !self.matches(&key)? {
                    return Err(invalid(
                        "the volume key does not match this LUKS1 header's digest",
                    ));
                }
                return Ok((key, "volume key".to_owned()));
            }
            KeyKind::Passphrase | KeyKind::Keyfile => {}
            kind => {
                return Err(invalid(format!(
                    "a {} cannot unlock LUKS; use passphrase, keyfile or master-key",
                    kind.name()
                )))
            }
        }
        for (index, slot) in self.slots.as_chunks::<48>().0.iter().enumerate() {
            let stripes = be32(slot, 44) as usize;
            if be32(slot, 0) != ACTIVE || !(1..=MAX_STRIPES).contains(&stripes) {
                continue;
            }
            let slot_key = derive(
                &self.hash,
                &secret.bytes,
                &slot[8..40],
                be32(slot, 4),
                self.bytes,
            )?;
            let offset = u64::from(be32(slot, 40)) * SECTOR;
            let material_bytes = (self.bytes * stripes).next_multiple_of(SECTOR as usize);
            let mut material = Zeroizing::new(vec![0; material_bytes]);
            read(offset, &mut material)?;
            cipher(&self.name, &self.mode, &slot_key)?.decrypt(&mut material, 0);
            let key = sector_crypto::af_merge(&material, self.bytes, stripes, &self.hash)
                .ok_or_else(|| invalid("key material area is too short"))?;
            if self.matches(&key)? {
                return Ok((key, format!("key slot {index}")));
            }
        }
        Err(invalid(
            "the passphrase / key file does not open any active LUKS1 key slot",
        ))
    }
}

/// An authenticated volume key and the location of its data segment.
/// Keeping this independent of an Image permits qcow2 LUKS headers to reuse the key-slot reader.
pub struct LuksKey {
    pub cipher: sector_crypto::SectorCipher,
    pub data_offset: u64,
    pub info: Value,
    pub message: String,
    sector_size: usize,
    iv_tweak: u64,
    payload_length: Option<u64>,
    notes: Vec<String>,
}

pub fn open_luks1(
    mut read: impl FnMut(u64, &mut [u8]) -> io::Result<()>,
    secret: &Secret,
) -> io::Result<LuksKey> {
    let mut bytes = [0; 592];
    read(0, &mut bytes)?;
    let header = Header::parse(&bytes)?;
    let (key, how) = header.unlock(secret, read)?;
    let cipher = cipher(&header.name, &header.mode, &key)?;
    let cipher_name = format!("{}-{}", header.name, header.mode);
    let key_bits = key.len() * 8;
    let info = json!({"encryption":"luks1","unlocked_with":how,"data_offset":header.data_offset,
        "cipher":cipher_name,"key_bits":key_bits,"uuid":header.uuid});
    Ok(LuksKey {
        cipher,
        data_offset: header.data_offset,
        info,
        message: format!("LUKS1 volume unlocked with {how}; {cipher_name} {key_bits}-bit"),
        sector_size: SECTOR as usize,
        iv_tweak: 0,
        payload_length: None,
        notes: Vec::new(),
    })
}

pub(crate) struct Volume {
    source: Box<dyn ByteSource>,
    data_offset: u64,
    size: u64,
    cipher: sector_crypto::SectorCipher,
    sector_size: usize,
    iv_tweak: u64,
}

impl Volume {
    pub(crate) fn new(
        source: Box<dyn ByteSource>,
        offset: u64,
        length: u64,
        key: LuksKey,
    ) -> io::Result<Self> {
        let data_offset = offset
            .checked_add(key.data_offset)
            .ok_or_else(|| invalid("LUKS payload offset overflow"))?;
        let available = length.saturating_sub(key.data_offset);
        Ok(Self {
            source,
            data_offset,
            size: key
                .payload_length
                .map_or(available, |limit| limit.min(available)),
            cipher: key.cipher,
            sector_size: key.sector_size,
            iv_tweak: key.iv_tweak,
        })
    }
}

impl ByteSource for Volume {
    fn len(&self) -> u64 {
        self.size
    }

    fn read_at(&mut self, mut offset: u64, out: &mut [u8]) -> io::Result<()> {
        let len = self.size.saturating_sub(offset).min(out.len() as u64) as usize;
        let (mut available, beyond) = out.split_at_mut(len);
        beyond.fill(0);
        let unit = self.sector_size;
        if !offset.is_multiple_of(unit as u64) && !available.is_empty() {
            let skip = (offset % unit as u64) as usize;
            let take = available.len().min(unit - skip);
            let aligned = offset - skip as u64;
            let mut buffer = [0; 4096];
            let sector = &mut buffer[..unit];
            self.source.read_at(self.data_offset + aligned, sector)?;
            self.cipher
                .decrypt_units(sector, (aligned / SECTOR).wrapping_add(self.iv_tweak), unit);
            available[..take].copy_from_slice(&sector[skip..skip + take]);
            offset += take as u64;
            available = &mut available[take..];
        }
        let full = available.len() / unit * unit;
        let (sectors, tail) = available.split_at_mut(full);
        if !sectors.is_empty() {
            self.source.read_at(self.data_offset + offset, sectors)?;
            self.cipher
                .decrypt_units(sectors, (offset / SECTOR).wrapping_add(self.iv_tweak), unit);
        }
        if !tail.is_empty() {
            offset += full as u64;
            let mut buffer = [0; 4096];
            let sector = &mut buffer[..unit];
            self.source.read_at(self.data_offset + offset, sector)?;
            self.cipher
                .decrypt_units(sector, (offset / SECTOR).wrapping_add(self.iv_tweak), unit);
            tail.copy_from_slice(&sector[..tail.len()]);
        }
        Ok(())
    }

    fn verify_stored_hashes(&mut self) -> io::Result<Option<Value>> {
        self.source.verify_stored_hashes()
    }
}

struct Candidate {
    offset: u64,
    length: u64,
    scheme: Scheme,
}

fn bitlocker(header: &[u8]) -> bool {
    &header[3..11] == b"-FVE-FS-"
}

fn signature(header: &[u8]) -> Option<Scheme> {
    if bitlocker(header) {
        Some(Scheme::Bitlocker)
    } else if header.starts_with(MAGIC) && matches!(&header[6..8], b"\0\x01" | b"\0\x02") {
        Some(Scheme::Luks)
    } else {
        None
    }
}

fn candidates(source: &mut dyn ByteSource) -> io::Result<Vec<Candidate>> {
    let size = source.len();
    let mut positions = vec![(0, size)];
    let mut mbr = [0; SECTOR as usize];
    source.read_at(0, &mut mbr)?;
    if mbr[510..512] == [0x55, 0xaa] && !bitlocker(&mbr) {
        let mut header = [0; SECTOR as usize];
        source.read_at(SECTOR, &mut header)?;
        if &header[..8] == b"EFI PART" {
            let lba = le64(&header, 72);
            let count = le32(&header, 80) as usize;
            let width = le32(&header, 84) as usize;
            if let Some(off) = lba
                .checked_mul(SECTOR)
                .filter(|_| (128..=4096).contains(&width))
            {
                let length = count.saturating_mul(width).min(128 << 10);
                let mut table = vec![0; length];
                source.read_at(off, &mut table)?;
                for entry in table
                    .chunks_exact(width)
                    .filter(|entry| entry[..16].iter().any(|&b| b != 0))
                {
                    let first = le64(entry, 32);
                    let last = le64(entry, 40);
                    if first != 0 && last >= first {
                        if let Some(offset) = first.checked_mul(SECTOR) {
                            positions.push((offset, (last - first + 1).saturating_mul(SECTOR)));
                        }
                    }
                }
            }
        } else {
            for entry in mbr[446..510].as_chunks::<16>().0 {
                let start = le32(entry, 8);
                let count = le32(entry, 12);
                if entry[4] != 0 && start != 0 && count != 0 {
                    positions.push((u64::from(start) * SECTOR, u64::from(count) * SECTOR));
                }
            }
        }
    }
    let mut volumes = Vec::new();
    let mut sample = [0; SECTOR as usize];
    for (offset, length) in positions.into_iter().filter(|&(offset, _)| offset < size) {
        source.read_at(offset, &mut sample)?;
        if let Some(scheme) = signature(&sample) {
            volumes.push(Candidate {
                offset,
                length: length.min(size - offset),
                scheme,
            });
        }
    }
    Ok(volumes)
}

pub(crate) struct Opened {
    pub(crate) offset: u64,
    pub(crate) length: u64,
    pub(crate) notes: Vec<String>,
    pub(crate) key: OpenedKey,
}

pub(crate) enum OpenedKey {
    Luks(LuksKey),
    Bitlocker(crate::bitlocker::Opened),
}

pub(crate) fn open(
    source: &mut dyn ByteSource,
    path: &Path,
    scheme: Scheme,
    offset: Option<u64>,
    secret: Option<&Secret>,
) -> io::Result<Opened> {
    let mut volumes = candidates(source)?;
    if let Some(offset) = offset {
        volumes.retain(|v| v.offset == offset);
        if volumes.is_empty() {
            let mut header = [0; SECTOR as usize];
            let scheme = if scheme == Scheme::Auto {
                source.read_at(offset, &mut header)?;
                signature(&header).unwrap_or(Scheme::Bitlocker)
            } else {
                scheme
            };
            volumes.push(Candidate {
                offset,
                length: source.len().saturating_sub(offset),
                scheme,
            });
        }
    } else if scheme != Scheme::Auto {
        volumes.retain(|v| v.scheme == scheme);
    }
    let volume = volumes.first().ok_or_else(|| {
        let scheme = if scheme == Scheme::Auto { String::new() } else { format!("{} ", scheme.name()) };
        invalid(format!("{}: no {scheme}encrypted volume found (whole image, MBR or GPT partitions); give --unlock-offset if it is elsewhere", path.display()))
    })?;
    let mut notes = Vec::new();
    if volumes.len() > 1 {
        let offsets = volumes[1..]
            .iter()
            .map(|v| format!("{:#x}", v.offset))
            .collect::<Vec<_>>()
            .join(", ");
        notes.push(format!("several encrypted volumes: opening the one at {:#x}; others at {offsets} (choose with --unlock-offset)", volume.offset));
    }
    let offset = volume.offset;
    let mut read = |relative: u64, out: &mut [u8]| {
        let start = offset
            .checked_add(relative)
            .ok_or_else(|| invalid("LUKS offset overflow"))?;
        source.read_at(start, out)
    };
    if volume.scheme == Scheme::Bitlocker {
        let mut key = crate::bitlocker::open(&mut read, volume.length, secret)?;
        notes.append(&mut key.notes);
        return Ok(Opened {
            offset,
            length: volume.length,
            notes,
            key: OpenedKey::Bitlocker(key),
        });
    }
    let secret = secret.ok_or_else(|| invalid("this LUKS volume needs a key (--key-type passphrase|keyfile|master-key and --key-file/--key-stdin)"))?;
    let mut header = [0; 8];
    read(0, &mut header)?;
    let mut key = if &header == b"LUKS\xba\xbe\x00\x01" {
        open_luks1(read, secret)?
    } else {
        open_luks2(read, secret)?
    };
    notes.append(&mut key.notes);
    Ok(Opened {
        offset,
        length: volume.length,
        notes,
        key: OpenedKey::Luks(key),
    })
}
