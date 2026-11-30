// SPDX-License-Identifier: GPL-3.0-or-later
//! Windows 7+ BitLocker metadata copies and read-only sector mapping.
mod keys;
mod sectors;

use crate::{kernels, luks::Secret, ByteSource};
use serde_json::{json, Value};
use std::{collections::BTreeSet, io};
use zeroize::Zeroizing;

const SIGNATURE: &[u8] = b"-FVE-FS-";
const METADATA_MAX: usize = 64 * 1024;
const RELOCATED_MAX: u64 = 1 << 20;
type ReadAt<'a> = dyn FnMut(u64, &mut [u8]) -> io::Result<()> + 'a;

fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}

fn le16(bytes: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes(
        bytes[offset..offset + 2]
            .try_into()
            .expect("validated field"),
    )
}

fn le32(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(
        bytes[offset..offset + 4]
            .try_into()
            .expect("validated field"),
    )
}

fn le64(bytes: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(
        bytes[offset..offset + 8]
            .try_into()
            .expect("validated field"),
    )
}

fn guid(raw: &[u8]) -> String {
    format!(
        "{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        le32(raw, 0),
        le16(raw, 4),
        le16(raw, 6),
        raw[8],
        raw[9],
        raw[10],
        raw[11],
        raw[12],
        raw[13],
        raw[14],
        raw[15]
    )
}

fn protection(id: u16) -> String {
    match id {
        0x0000 => "clear key",
        0x0100 => "TPM",
        0x0200 => "startup key",
        0x0500 => "TPM and PIN",
        0x0800 => "recovery password",
        0x2000 => "password",
        _ => return format!("{id:#06x}"),
    }
    .to_owned()
}

struct Entry {
    entry_type: u16,
    value_type: u16,
    data: Zeroizing<Vec<u8>>,
    children: Vec<Entry>,
}

impl Entry {
    fn parse(mut data: &[u8], depth: usize) -> Vec<Self> {
        let mut entries = Vec::new();
        while data.len() >= 8 && entries.len() < 4096 {
            let size = le16(data, 0) as usize;
            if !(8..=data.len()).contains(&size) {
                break;
            }
            let entry_type = le16(data, 2);
            let value_type = le16(data, 4);
            let bytes = &data[8..size];
            let children = if depth < 4 {
                match value_type {
                    3 => bytes.get(20..),
                    8 => bytes.get(28..),
                    9 => bytes.get(24..),
                    _ => None,
                }
                .map_or_else(Vec::new, |nested| Self::parse(nested, depth + 1))
            } else {
                Vec::new()
            };
            entries.push(Self {
                entry_type,
                value_type,
                data: Zeroizing::new(bytes.to_vec()),
                children,
            });
            data = &data[size..];
        }
        entries
    }
}

struct Metadata {
    offset: u64,
    encrypted_size: u64,
    header_sectors: u32,
    copies: [u64; 3],
    relocated_at: u64,
    relocated_size: u64,
    guid: String,
    method: u32,
    entries: Vec<Entry>,
}

impl Metadata {
    fn parse(data: &[u8], offset: u64) -> io::Result<Self> {
        if data.len() < 112 || !data.starts_with(SIGNATURE) {
            return Err(invalid(format!(
                "no FVE metadata block signature at {offset:#x}"
            )));
        }
        let version = le16(data, 10);
        if version != 2 {
            return Err(invalid(format!("FVE metadata block at {offset:#x} has version {version} (only Windows 7+ volumes, version 2, are supported)")));
        }
        let size = le32(data, 64) as usize;
        if le32(data, 72) != 48
            || !(48..=METADATA_MAX).contains(&size)
            || size + 64 > data.len()
            || le32(data, 76) as usize != size
        {
            return Err(invalid(format!(
                "FVE metadata header at {offset:#x} has inconsistent sizes"
            )));
        }
        let entries = Entry::parse(&data[112..64 + size], 0);
        let relocated = entries
            .iter()
            .rfind(|e| e.entry_type == 0x000f && e.value_type == 0x000f && e.data.len() >= 16);
        let (relocated_at, relocated_size) = relocated.map_or((le64(data, 56), 0), |e| {
            (le64(&e.data, 0), le64(&e.data, 8))
        });
        Ok(Self {
            offset,
            encrypted_size: le64(data, 16),
            header_sectors: le32(data, 28),
            copies: [le64(data, 32), le64(data, 40), le64(data, 48)],
            relocated_at,
            relocated_size,
            guid: guid(&data[80..96]),
            method: le32(data, 100),
            entries,
        })
    }

    fn vmks(&self) -> impl Iterator<Item = &Entry> {
        self.entries.iter().filter(|entry| {
            entry.entry_type == 2 && entry.value_type == 8 && entry.data.len() >= 28
        })
    }

    fn description(&self) -> Option<String> {
        self.entries
            .iter()
            .find(|entry| entry.entry_type == 7 && entry.value_type == 2)
            .map(|entry| {
                let (pairs, remainder) = entry.data.as_chunks::<2>();
                let units = pairs.iter().map(|&b| u16::from_le_bytes(b));
                let suffix = (!remainder.is_empty()).then_some(0xfffd);
                char::decode_utf16(units.chain(suffix))
                    .map(|ch| ch.unwrap_or(char::REPLACEMENT_CHARACTER))
                    .collect::<String>()
                    .trim_end_matches('\0')
                    .to_owned()
            })
    }
}

struct Discovery {
    seen: BTreeSet<u64>,
    blocks: Vec<Metadata>,
    errors: Vec<String>,
}

impl Discovery {
    fn collect(
        &mut self,
        offset: u64,
        size: u64,
        read: &mut ReadAt<'_>,
        buffer: &mut [u8],
    ) -> io::Result<()> {
        if offset == 0 || offset >= size || self.seen.len() > 64 || !self.seen.insert(offset) {
            return Ok(());
        }
        read(offset, buffer)?;
        let block = match Metadata::parse(buffer, offset) {
            Ok(block) => block,
            Err(error) => {
                self.errors.push(error.to_string());
                return Ok(());
            }
        };
        let copies = block.copies;
        self.blocks.push(block);
        for candidate in copies {
            self.collect(candidate, size, read, buffer)?;
        }
        Ok(())
    }
}

struct Sectors {
    cipher: sectors::Cipher,
    sector_size: usize,
    encrypted_size: u64,
    relocated_at: u64,
    relocated_size: u64,
    reserved: BTreeSet<(u64, u64)>,
}

impl Sectors {
    fn read(&self, logical: u64, out: &mut [u8], read: &mut ReadAt<'_>) -> io::Result<()> {
        if logical < self.relocated_size {
            let physical = self.relocated_at + logical;
            read(physical, out)?;
            self.cipher.decrypt(physical, out);
        } else if self
            .reserved
            .range(..=(logical, u64::MAX))
            .rev()
            .take_while(|(start, _)| logical - start < RELOCATED_MAX)
            .any(|(start, n)| logical - start < *n)
        {
            out.fill(0);
        } else {
            read(logical, out)?;
            if self.encrypted_size == 0 || logical < self.encrypted_size {
                self.cipher.decrypt(logical, out);
            }
        }
        Ok(())
    }
}

pub(crate) struct Opened {
    sectors: Sectors,
    pub(crate) info: Value,
    pub(crate) message: String,
    pub(crate) notes: Vec<String>,
}

pub(crate) fn open(
    read: &mut ReadAt<'_>,
    size: u64,
    secret: Option<&Secret>,
) -> io::Result<Opened> {
    let mut header = [0; 512];
    read(0, &mut header)?;
    let mut notes = Vec::new();
    let bps = le16(&header, 11) as usize;
    let mut discovery = Discovery {
        seen: BTreeSet::new(),
        blocks: Vec::new(),
        errors: Vec::new(),
    };
    let mut metadata = Zeroizing::new(vec![0; METADATA_MAX + 64]);
    let has_header = &header[3..11] == SIGNATURE;
    let sector_size = if has_header && matches!(bps, 512 | 1024 | 2048 | 4096) {
        bps
    } else {
        512
    };
    if has_header {
        for field in [176, 184, 192] {
            discovery.collect(le64(&header, field), size, read, &mut metadata)?;
        }
    } else {
        notes.push(
            "the BitLocker volume header is damaged; scanning the volume for metadata blocks"
                .to_owned(),
        );
    }
    if discovery.blocks.is_empty() {
        const WINDOW: usize = 4 << 20;
        let mut buffer = vec![0; WINDOW];
        for offset in (0..size.min(1 << 30)).step_by(WINDOW) {
            read(offset, &mut buffer)?;
            for position in kernels::find_all(&buffer, SIGNATURE, sector_size, 0, buffer.len()) {
                discovery.collect(offset + position, size, read, &mut metadata)?;
            }
        }
    }
    let Discovery {
        mut blocks, errors, ..
    } = discovery;
    if blocks.is_empty() {
        if errors.is_empty() {
            return Err(invalid(
                "no FVE metadata block found: not a BitLocker volume?",
            ));
        }
        return Err(invalid(format!(
            "no readable FVE metadata block ({})",
            errors[..errors.len().min(3)].join("; ")
        )));
    }
    blocks.sort_unstable_by_key(|block| block.offset);
    if !errors.is_empty() {
        notes.push(format!(
            "{} metadata copy(ies) unreadable: {}",
            errors.len(),
            errors[..errors.len().min(3)].join("; ")
        ));
    }
    let keys::Selected {
        mut method,
        key,
        description,
        notes: key_notes,
    } = keys::unlock(&blocks, secret)?;
    notes.extend(key_notes);
    let first = &blocks[0];
    if sectors::method_info(method).is_none() {
        method = first.method;
    }
    let cipher = sectors::Cipher::new(method, &key, sector_size)?;
    let (name, key_len) = sectors::method_info(method).expect("cipher method accepted");
    let relocated_at = first.relocated_at;
    let fallback = u64::from(first.header_sectors) * sector_size as u64;
    let want = if first.relocated_size == 0 {
        fallback
    } else {
        first.relocated_size
    };
    let valid = |n| {
        n > 0 && n <= RELOCATED_MAX && relocated_at > 0 && n <= size.saturating_sub(relocated_at)
    };
    let relocated_size = if valid(want) && want.is_multiple_of(sector_size as u64) {
        want
    } else if valid(fallback) {
        fallback
    } else {
        notes.push("the relocated volume header's offset or size is invalid; the first sectors are read in place".to_owned());
        0
    };
    let mut reserved: BTreeSet<_> = blocks
        .iter()
        .flat_map(|block| std::iter::once(block.offset).chain(block.copies))
        .filter(|&o| o != 0)
        .map(|o| (o, METADATA_MAX as u64))
        .collect();
    if relocated_size != 0 {
        reserved.insert((relocated_at, relocated_size));
    }
    let sectors = Sectors {
        cipher,
        sector_size,
        encrypted_size: first.encrypted_size,
        relocated_at,
        relocated_size,
        reserved,
    };
    let mut boot = [0; 4096];
    if size >= 512 {
        sectors.read(0, &mut boot[..sector_size], read)?;
    }
    if boot[510..512] != [0x55, 0xaa]
        && !matches!(&boot[3..11], b"NTFS    " | b"MSDOS5.0" | b"EXFAT   ")
    {
        notes.push("the decrypted volume header is not a known file-system boot sector: wrong raw key, or the volume is damaged".to_owned());
    }
    let bits = key_len * 8;
    let protectors: Vec<_> = first.vmks().map(|item| json!({"id":guid(&item.data[..16]), "protection":protection(le16(&item.data,26))})).collect();
    let copies: Vec<_> = blocks.iter().map(|block| block.offset).collect();
    let info = json!({"encryption":"bitlocker", "method":name, "key_bits":bits, "volume_guid":first.guid,
        "description":first.description(), "unlocked_with":description, "metadata_copies":copies, "protectors":protectors,
        "sector_size":sector_size, "encrypted_size":first.encrypted_size});
    Ok(Opened {
        sectors,
        info,
        message: format!("BitLocker volume unlocked with the {description}; {name} {bits}-bit"),
        notes,
    })
}

pub(crate) struct Volume {
    source: Box<dyn ByteSource>,
    origin: u64,
    size: u64,
    sectors: Sectors,
}

impl Volume {
    pub(crate) fn new(source: Box<dyn ByteSource>, origin: u64, size: u64, opened: Opened) -> Self {
        Self {
            source,
            origin,
            size,
            sectors: opened.sectors,
        }
    }
}

impl ByteSource for Volume {
    fn len(&self) -> u64 {
        self.size
    }

    fn read_at(&mut self, mut offset: u64, out: &mut [u8]) -> io::Result<()> {
        let usable = self.size.saturating_sub(offset).min(out.len() as u64) as usize;
        let (mut remaining, beyond) = out.split_at_mut(usable);
        beyond.fill(0);
        let sector_size = self.sectors.sector_size as u64;
        let mut buffer = [0; 4096];
        while !remaining.is_empty() {
            let skip = offset % sector_size;
            let take = remaining.len().min((sector_size - skip) as usize);
            let (target, tail) = remaining.split_at_mut(take);
            let mut read = |physical: u64, output: &mut [u8]| {
                let position = self
                    .origin
                    .checked_add(physical)
                    .ok_or_else(|| invalid("BitLocker offset overflow"))?;
                self.source.read_at(position, output)
            };
            if skip == 0 && take as u64 == sector_size {
                self.sectors.read(offset, target, &mut read)?;
            } else {
                self.sectors.read(
                    offset - skip,
                    &mut buffer[..sector_size as usize],
                    &mut read,
                )?;
                let start = skip as usize;
                target.copy_from_slice(&buffer[start..start + take]);
            }
            offset += take as u64;
            remaining = tail;
        }
        Ok(())
    }

    fn verify_stored_hashes(&mut self) -> io::Result<Option<Value>> {
        self.source.verify_stored_hashes()
    }
}
