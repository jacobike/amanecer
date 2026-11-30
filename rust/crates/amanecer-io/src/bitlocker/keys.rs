// SPDX-License-Identifier: GPL-3.0-or-later
use super::{guid, invalid, le16, le32, protection, Entry, Metadata};
use crate::luks::{KeyKind, Secret};
use aes_ccm_key::Aes256;
use ccm::{
    aead::{generic_array::GenericArray, AeadInPlace, KeyInit},
    consts::{U12, U16},
    Ccm,
};
use sha2::{Digest, Sha256};
use std::{collections::BTreeSet, io};
use zeroize::Zeroizing;

const V_KEY: u16 = 1;
const V_STRETCH: u16 = 3;
const V_CCM: u16 = 5;
const V_EXTERNAL: u16 = 9;
const E_FVEK: u16 = 3;

type VolumeKey = Zeroizing<Vec<u8>>;
type KeyValue = (u32, VolumeKey);
type StartupKey = ([u8; 16], VolumeKey);

pub(super) struct Selected {
    pub(super) method: u32,
    pub(super) key: VolumeKey,
    pub(super) description: String,
    pub(super) notes: Vec<String>,
}

fn stretch(initial: &[u8; 32], salt: &[u8]) -> VolumeKey {
    let mut input = Zeroizing::new([0u8; 88]);
    input[32..64].copy_from_slice(initial);
    input[64..80].copy_from_slice(salt);
    for round in 0..0x10_0000u64 {
        input[80..88].copy_from_slice(&round.to_le_bytes());
        let hash = Zeroizing::new(<[u8; 32]>::from(Sha256::digest(&input[..])));
        input[..32].copy_from_slice(&*hash);
    }
    Zeroizing::new(input[..32].to_vec())
}

fn recovery_initial(password: &[u8]) -> io::Result<Zeroizing<[u8; 32]>> {
    if password
        .iter()
        .any(|b| !b.is_ascii_digit() && !matches!(b, b'-' | b' ' | b'\t' | b'\r' | b'\n'))
    {
        return Err(invalid("a recovery password is 48 digits in 8 groups of 6"));
    }
    let digits = Zeroizing::new(
        password
            .iter()
            .copied()
            .filter(u8::is_ascii_digit)
            .collect::<Vec<_>>(),
    );
    if digits.len() != 48 {
        return Err(invalid("a recovery password is 48 digits in 8 groups of 6"));
    }
    let mut key = Zeroizing::new([0u8; 16]);
    for (index, group) in digits.as_chunks::<6>().0.iter().enumerate() {
        let value = group
            .iter()
            .fold(0, |number, &digit| number * 10 + u32::from(digit - b'0'));
        if !value.is_multiple_of(11) || value / 11 >= 1 << 16 {
            return Err(invalid(format!(
                "group {} of the recovery password is not valid (mistyped?)",
                index + 1
            )));
        }
        key[index * 2..index * 2 + 2].copy_from_slice(&((value / 11) as u16).to_le_bytes());
    }
    Ok(Zeroizing::new(Sha256::digest(&key[..]).into()))
}

fn password_initial(password: &[u8]) -> io::Result<Zeroizing<[u8; 32]>> {
    let text = std::str::from_utf8(password)
        .map_err(|_| invalid("the BitLocker password is not valid UTF-8"))?;
    let mut hash = Sha256::new();
    for unit in text.encode_utf16() {
        hash.update(unit.to_le_bytes());
    }
    let first = Zeroizing::new(<[u8; 32]>::from(hash.finalize()));
    Ok(Zeroizing::new(Sha256::digest(&first[..]).into()))
}

fn parse_bek(raw: &[u8]) -> io::Result<Vec<StartupKey>> {
    if raw.len() < 48 {
        return Err(invalid("the .BEK file is too short"));
    }
    let length = le32(raw, 0) as usize;
    if le32(raw, 8) != 48 || !(48..=raw.len()).contains(&length) {
        return Err(invalid(
            "the .BEK file does not have a BitLocker metadata header",
        ));
    }
    let mut keys = Vec::new();
    for entry in Entry::parse(&raw[48..length], 0)
        .into_iter()
        .filter(|e| e.value_type == V_EXTERNAL && e.data.len() >= 24)
    {
        let id = entry.data[..16].try_into().expect("checked entry data");
        for item in entry
            .children
            .into_iter()
            .filter(|e| e.value_type == V_KEY && e.data.len() >= 36)
        {
            keys.push((id, Zeroizing::new(item.data[4..36].to_vec())));
        }
    }
    if keys.is_empty() {
        return Err(invalid("no startup key in the .BEK file"));
    }
    Ok(keys)
}

fn decrypt(entry: &Entry, key: &[u8]) -> Option<KeyValue> {
    if entry.value_type != V_CCM || entry.data.len() < 36 {
        return None;
    }
    let cipher = Ccm::<Aes256, U16, U12>::new_from_slice(key.get(..32)?).ok()?;
    let nonce = GenericArray::from_slice(&entry.data[..12]);
    let tag = GenericArray::from_slice(&entry.data[12..28]);
    let mut plaintext = Zeroizing::new(entry.data[28..].to_vec());
    cipher
        .decrypt_in_place_detached(nonce, b"", &mut plaintext, tag)
        .ok()?;
    let item = Entry::parse(&plaintext, 0).into_iter().next()?;
    if item.value_type != V_KEY || item.data.len() < 20 {
        return None;
    }
    Some((le32(&item.data, 0), Zeroizing::new(item.data[4..].to_vec())))
}

enum Protections {
    Clear,
    Vmk(VolumeKey),
    Stretch {
        id: u16,
        initial: Zeroizing<[u8; 32]>,
    },
    Startup(Vec<StartupKey>),
}

fn fvek(metadata: &Metadata, vmk: &[u8]) -> Option<KeyValue> {
    metadata
        .entries
        .iter()
        .filter(|e| e.entry_type == E_FVEK)
        .find_map(|item| decrypt(item, vmk))
}

fn protector_keys<'a>(entry: &'a Entry, credentials: &'a Protections) -> Vec<VolumeKey> {
    let prot = le16(&entry.data, 26);
    match credentials {
        Protections::Clear if prot == 0 => entry
            .children
            .iter()
            .filter(|child| child.value_type == V_KEY && child.data.len() >= 36)
            .map(|child| Zeroizing::new(child.data[4..36].to_vec()))
            .collect(),
        Protections::Stretch { id, initial } if prot == *id => entry
            .children
            .iter()
            .filter(|child| child.value_type == V_STRETCH && child.data.len() >= 20)
            .map(|child| stretch(initial, &child.data[4..20]))
            .collect(),
        Protections::Startup(startup) if prot == 0x0200 => {
            let matching = startup.iter().any(|(id, _)| id[..] == entry.data[..16]);
            startup
                .iter()
                .filter(|(id, _)| !matching || id[..] == entry.data[..16])
                .map(|(_, key)| key.clone())
                .collect()
        }
        _ => Vec::new(),
    }
}

fn try_copy(metadata: &Metadata, credentials: &Protections) -> Option<(u32, VolumeKey, String)> {
    if let Protections::Vmk(key) = credentials {
        return fvek(metadata, key)
            .map(|(method, fvek)| (method, fvek, "volume master key".to_owned()));
    }
    for item in metadata.vmks() {
        for key in protector_keys(item, credentials) {
            for (_, vmk) in item
                .children
                .iter()
                .filter_map(|child| decrypt(child, &key))
            {
                if let Some((method, fvek)) = vmk.get(..32).and_then(|vmk| fvek(metadata, vmk)) {
                    let description = format!(
                        "{} protector {}",
                        protection(le16(&item.data, 26)),
                        guid(&item.data[..16])
                    );
                    return Some((method, fvek, description));
                }
            }
        }
    }
    None
}

pub(super) fn unlock(metadata: &[Metadata], secret: Option<&Secret>) -> io::Result<Selected> {
    if let Some(secret) = secret.filter(|secret| matches!(secret.kind, KeyKind::Fvek)) {
        return Ok(Selected {
            method: metadata[0].method,
            key: secret.binary_key(&[16, 32, 64])?,
            description: "full-volume encryption key".to_owned(),
            notes: Vec::new(),
        });
    }
    let credentials = match secret {
        None => Protections::Clear,
        Some(secret) => match secret.kind {
            KeyKind::Vmk => Protections::Vmk(secret.binary_key(&[32])?),
            KeyKind::RecoveryPassword => Protections::Stretch {
                id: 0x0800,
                initial: recovery_initial(&secret.bytes)?,
            },
            KeyKind::Password => Protections::Stretch {
                id: 0x2000,
                initial: password_initial(&secret.bytes)?,
            },
            KeyKind::Bek => Protections::Startup(parse_bek(&secret.bytes)?),
            kind => {
                return Err(invalid(format!(
                "a {} cannot unlock BitLocker; use recovery-password, password, bek, fvek or vmk",
                kind.name()
            )))
            }
        },
    };
    let mut failed = Vec::new();
    for block in metadata {
        if let Some((method, key, description)) = try_copy(block, &credentials) {
            let notes = if failed.is_empty() {
                Vec::new()
            } else {
                vec![format!(
                    "metadata copy(ies) at {} did not unlock; another copy did",
                    failed.join(", ")
                )]
            };
            return Ok(Selected {
                method,
                key,
                description: format!("{description} (metadata copy at {:#x})", block.offset),
                notes,
            });
        }
        failed.push(format!("{:#x}", block.offset));
    }
    let protections = metadata
        .iter()
        .flat_map(|m| m.vmks())
        .map(|e| protection(le16(&e.data, 26)))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect::<Vec<_>>()
        .join(", ");
    match secret {
        None => {
            let protections = if protections.is_empty() {
                "none readable"
            } else {
                &protections
            };
            Err(invalid(format!("this BitLocker volume needs a key (--key-type and --key-file/--key-stdin); its protectors: {protections}")))
        }
        Some(secret) => {
            let protections = if protections.is_empty() {
                "none"
            } else {
                &protections
            };
            Err(invalid(format!("the {} does not open any key protector in {} metadata copy(ies); protectors: {protections}",
                secret.kind.name(), metadata.len())))
        }
    }
}
