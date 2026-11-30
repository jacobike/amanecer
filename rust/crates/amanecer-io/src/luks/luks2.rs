// SPDX-License-Identifier: GPL-3.0-or-later
//! LUKS2 redundant headers, slot KDFs and the decrypted data segment.

use super::{
    cipher, cstr, derive, hash_name, invalid, KeyKind, LuksKey, Secret, MAX_ITER, MAX_STRIPES,
    SECTOR,
};
use crate::sector_crypto::af_merge;
use argon2::{Algorithm, Argon2, Block, Params, Version};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use serde_json::{json, Value};
use sha2::{Digest, Sha224, Sha256, Sha384, Sha512};
use std::{collections::BTreeSet, io};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

const HEADER_MIN: u64 = 0x4000;
const HEADER_MAX: u64 = 0x400000;
const HEADER_COPIES: [u64; 9] = [
    0x4000, 0x8000, 0x10000, 0x20000, 0x40000, 0x80000, 0x100000, 0x200000, 0x400000,
];

type VolumeKey = (Zeroizing<Vec<u8>>, String);

struct Header {
    position: u64,
    sequence: u64,
    uuid: String,
    label: String,
    json: Value,
}

fn be64(bytes: &[u8], offset: usize) -> u64 {
    u64::from_be_bytes(bytes[offset..offset + 8].try_into().expect("header field"))
}

fn repr(text: &str) -> String {
    if text.contains('\'') {
        format!("{text:?}")
    } else {
        format!("'{text}'")
    }
}

fn number(field: &Value, minimum: u64, maximum: u64) -> io::Result<u64> {
    let n = match field {
        Value::Number(number) => number
            .as_i64()
            .map(i128::from)
            .or_else(|| number.as_u64().map(i128::from)),
        Value::String(text) => text.trim().parse::<i128>().ok(),
        Value::Bool(value) => Some(i128::from(*value)),
        _ => None,
    }
    .ok_or_else(|| {
        let value = match field {
            Value::Null => "None".to_owned(),
            Value::String(text) => repr(text),
            _ => field.to_string(),
        };
        invalid(format!("bad number {value} in LUKS2 metadata"))
    })?;
    if !(i128::from(minimum)..=i128::from(maximum)).contains(&n) {
        return Err(invalid(format!(
            "number {n} out of range in LUKS2 metadata"
        )));
    }
    Ok(n as u64)
}

fn numeric_default(item: &Value, field: &str, default: u64, min: u64, max: u64) -> io::Result<u64> {
    item.get(field)
        .map_or(Ok(default), |value| number(value, min, max))
}

fn text<'a>(item: &'a Value, field: &str, default: &'a str) -> &'a str {
    item[field].as_str().unwrap_or(default)
}

fn cipher_spec(value: &Value) -> (&str, &str) {
    let name = value.as_str().unwrap_or_default();
    name.split_once('-').unwrap_or((name, "cbc-plain"))
}

fn decode(value: &Value) -> io::Result<Vec<u8>> {
    let Some(text) = value.as_str() else {
        return Ok(Vec::new());
    };
    let clean = text
        .bytes()
        .filter(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/' | b'='))
        .collect::<Vec<_>>();
    STANDARD
        .decode(clean)
        .map_err(|_| invalid("bad base64 in LUKS2 metadata"))
}

fn checksum(name: &str, raw: &[u8]) -> Option<Vec<u8>> {
    Some(match name {
        "sha1" => sha1::Sha1::digest(raw).to_vec(),
        "sha224" => Sha224::digest(raw).to_vec(),
        "sha256" => Sha256::digest(raw).to_vec(),
        "sha384" => Sha384::digest(raw).to_vec(),
        "sha512" => Sha512::digest(raw).to_vec(),
        "ripemd160" => ripemd::Ripemd160::digest(raw).to_vec(),
        "sha3_256" => sha3::Sha3_256::digest(raw).to_vec(),
        "sha3_512" => sha3::Sha3_512::digest(raw).to_vec(),
        "blake2b" => blake2::Blake2b512::digest(raw).to_vec(),
        "blake2s" => blake2::Blake2s256::digest(raw).to_vec(),
        "md5" => md5::Md5::digest(raw).to_vec(),
        _ => return None,
    })
}

fn parse_at(
    read: &mut impl FnMut(u64, &mut [u8]) -> io::Result<()>,
    position: u64,
) -> io::Result<Header> {
    let mut first = [0; 4096];
    read(position, &mut first)?;
    if !matches!(&first[..8], b"LUKS\xba\xbe\0\x02" | b"SKUL\xba\xbe\0\x02") {
        return Err(invalid(format!("no LUKS2 header at {position:#x}")));
    }
    let size = be64(&first, 8);
    if !(HEADER_MIN..=HEADER_MAX).contains(&size) || !size.is_multiple_of(4096) {
        return Err(invalid(format!(
            "LUKS2 header at {position:#x} has an invalid size"
        )));
    }
    let sequence = be64(&first, 16);
    let label = cstr(&first[24..72]);
    let hash = cstr(&first[72..104]);
    let uuid = cstr(&first[168..208]);
    let mut raw = vec![0; size as usize];
    read(position, &mut raw)?;
    let stored = <[u8; 64]>::try_from(&raw[0x1c0..0x200]).expect("checksum field");
    raw[0x1c0..0x200].fill(0);
    let digest = checksum(&hash.to_ascii_lowercase().replace('-', ""), &raw)
        .ok_or_else(|| invalid(format!("LUKS2 checksum algorithm {} unknown", repr(&hash))))?;
    if digest.as_slice() != &stored[..digest.len()] {
        return Err(invalid(format!(
            "LUKS2 header at {position:#x}: checksum mismatch (damaged)"
        )));
    }
    let area = &raw[4096..];
    let until_zero = area
        .iter()
        .position(|&byte| byte == 0)
        .unwrap_or(area.len());
    let json: Value = serde_json::from_slice(&area[..until_zero]).map_err(|_| {
        invalid(format!(
            "LUKS2 header at {position:#x}: JSON area is not valid"
        ))
    })?;
    if !json.is_object() {
        return Err(invalid("LUKS2 JSON metadata is not an object"));
    }
    Ok(Header {
        position,
        sequence,
        uuid,
        label,
        json,
    })
}

fn parse(
    read: &mut impl FnMut(u64, &mut [u8]) -> io::Result<()>,
) -> io::Result<(Header, Vec<String>)> {
    let mut notes = Vec::new();
    let mut main = match parse_at(read, 0) {
        Ok(header) => Some(header),
        Err(error) if error.kind() == io::ErrorKind::InvalidData => {
            notes.push(error.to_string());
            None
        }
        Err(error) => return Err(error),
    };
    for position in HEADER_COPIES {
        match parse_at(read, position) {
            Ok(secondary) => {
                if main
                    .as_ref()
                    .is_none_or(|primary| secondary.sequence > primary.sequence)
                {
                    main = Some(secondary);
                }
                break;
            }
            Err(error) if error.kind() == io::ErrorKind::InvalidData => {}
            Err(error) => return Err(error),
        }
    }
    let header =
        main.ok_or_else(|| invalid(format!("no valid LUKS2 header copy ({})", notes.join("; "))))?;
    if !notes.is_empty() {
        notes.push(format!(
            "using the LUKS2 header copy at {:#x}",
            header.position
        ));
    }
    Ok((header, notes))
}

fn kdf(spec: &Value, password: &[u8], length: usize) -> io::Result<Zeroizing<Vec<u8>>> {
    let salt = decode(&spec["salt"])?;
    match spec["type"].as_str() {
        Some("pbkdf2") => {
            let hash = hash_name(text(spec, "hash", "sha256"))?;
            let it = number(&spec["iterations"], 1, u64::from(MAX_ITER))? as u32;
            derive(&hash, password, &salt, it, length)
        }
        Some("argon2id") => {
            let mem = number(&spec["memory"], 8, 4 << 20)? as u32;
            let time = number(&spec["time"], 1, 1 << 16)? as u32;
            let cpus = number(&spec["cpus"], 1, 64)? as u32;
            let params = Params::new(mem, time, cpus, Some(length))
                .map_err(|error| invalid(error.to_string()))?;
            let mut key = Zeroizing::new(vec![0; length]);
            let mut scratch = Zeroizing::new(Vec::new());
            scratch
                .try_reserve_exact(params.block_count())
                .map_err(|_| invalid("unable to allocate Argon2id key-slot memory"))?;
            scratch.resize(params.block_count(), Block::default());
            Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
                .hash_password_into_with_memory(password, &salt, &mut key, &mut scratch[..])
                .map_err(|error| invalid(error.to_string()))?;
            Ok(key)
        }
        Some(kind) => Err(invalid(format!(
            "key-slot KDF {} is not supported",
            repr(kind)
        ))),
        None => Err(invalid("key-slot KDF None is not supported")),
    }
}

fn digest_matches(digests: &[&Value], key: &[u8]) -> io::Result<bool> {
    for spec in digests.iter().filter(|spec| spec["type"] == "pbkdf2") {
        let digest = decode(&spec["digest"])?;
        let hash = hash_name(text(spec, "hash", "sha256"))?;
        let it = number(&spec["iterations"], 1, u64::from(MAX_ITER))? as u32;
        let salt = decode(&spec["salt"])?;
        let length = if digest.is_empty() { 32 } else { digest.len() };
        let candidate = derive(&hash, key, &salt, it, length)?;
        if bool::from(digest.ct_eq(&candidate)) {
            return Ok(true);
        }
    }
    Ok(false)
}

fn slot_key(
    slot: &Value,
    secret: &Secret,
    read: &mut impl FnMut(u64, &mut [u8]) -> io::Result<()>,
) -> io::Result<Zeroizing<Vec<u8>>> {
    let key_size = number(&slot["key_size"], 16, 64)? as usize;
    let af = &slot["af"];
    let area = &slot["area"];
    if af["type"] != "luks1" || area["type"] != "raw" {
        return Err(invalid("unsupported area / AF type"));
    }
    let stripes = number(&af["stripes"], 1, MAX_STRIPES as u64)? as usize;
    let dk = kdf(
        &slot["kdf"],
        &secret.bytes,
        number(&area["key_size"], 16, 64)? as usize,
    )?;
    let offset = number(&area["offset"], 0, 1 << 62)?;
    let length = (key_size * stripes).next_multiple_of(SECTOR as usize);
    let mut material = Zeroizing::new(vec![0; length]);
    read(offset, &mut material)?;
    let (name, mode) = cipher_spec(&area["encryption"]);
    cipher(name, mode, &dk)?.decrypt(&mut material, 0);
    let hash = hash_name(text(af, "hash", "sha256"))?;
    af_merge(&material, key_size, stripes, &hash)
        .ok_or_else(|| invalid("key material area is too short"))
}

fn unlock(
    metadata: &Value,
    secret: &Secret,
    read: &mut impl FnMut(u64, &mut [u8]) -> io::Result<()>,
) -> io::Result<VolumeKey> {
    let digests: Vec<_> = metadata["digests"]
        .as_object()
        .into_iter()
        .flat_map(|obj| obj.values())
        .filter(|entry| {
            entry["segments"]
                .as_array()
                .is_some_and(|values| values.iter().any(|v| v == "0" || v == 0))
        })
        .collect();
    if digests.is_empty() {
        return Err(invalid("LUKS2 volume has no digest for segment 0"));
    }
    match secret.kind {
        KeyKind::MasterKey => {
            let key = secret.binary_key(&[16, 32, 64])?;
            if !digest_matches(&digests, &key)? {
                return Err(invalid(
                    "the volume key does not match this LUKS2 header's digest",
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
    let allowed: BTreeSet<_> = digests
        .iter()
        .flat_map(|digest| digest["keyslots"].as_array().into_iter().flatten())
        .map(|v| v.as_str().map_or_else(|| v.to_string(), str::to_owned))
        .collect();
    let mut skipped = Vec::new();
    for (id, slot) in metadata["keyslots"].as_object().into_iter().flatten() {
        if !allowed.contains(id) || slot["type"] != "luks2" {
            continue;
        }
        let key = match slot_key(slot, secret, read) {
            Ok(key) => key,
            Err(error) if error.kind() == io::ErrorKind::InvalidData => {
                skipped.push(format!("key slot {id}: {error}"));
                continue;
            }
            Err(error) => return Err(error),
        };
        if digest_matches(&digests, &key)? {
            return Ok((key, format!("key slot {id}")));
        }
    }
    let details = if skipped.is_empty() {
        String::new()
    } else {
        format!(" ({})", skipped.join("; "))
    };
    Err(invalid(format!(
        "the passphrase / key file does not open any LUKS2 key slot{details}"
    )))
}

pub fn open_luks2(
    mut read: impl FnMut(u64, &mut [u8]) -> io::Result<()>,
    secret: &Secret,
) -> io::Result<LuksKey> {
    let (header, notes) = parse(&mut read)?;
    let seg = &header.json["segments"]["0"];
    if seg["type"] != "crypt" {
        return Err(invalid(
            "LUKS2 volume has no crypt segment 0 (reencryption in progress or unsupported)",
        ));
    }
    let (key, how) = unlock(&header.json, secret, &mut read)?;
    let (name, mode) = cipher_spec(&seg["encryption"]);
    let sector_size = numeric_default(seg, "sector_size", 512, 512, 4096)? as usize;
    if !sector_size.is_power_of_two() {
        return Err(invalid("LUKS2 sector size is not a power of two"));
    }
    let data_offset = number(&seg["offset"], 0, 1 << 62)?;
    let iv_tweak = numeric_default(seg, "iv_tweak", 0, 0, 1 << 62)?;
    let payload_length = match seg.get("size") {
        None => None,
        Some(size) if size == "dynamic" => None,
        Some(size) => Some(number(size, 0, 1 << 62)?),
    };
    let cipher = cipher(name, mode, &key)?;
    let cipher_name = format!("{name}-{mode}");
    let key_bits = key.len() * 8;
    let info = json!({"encryption":"luks2","unlocked_with":how,"data_offset":data_offset,
        "cipher":cipher_name,"key_bits":key_bits,"uuid":header.uuid,"label":header.label,"sector_size":sector_size});
    Ok(LuksKey {
        cipher,
        data_offset,
        info,
        message: format!("LUKS2 volume unlocked with {how}; {cipher_name} {key_bits}-bit"),
        sector_size,
        iv_tweak,
        payload_length,
        notes,
    })
}
