// SPDX-License-Identifier: GPL-3.0-or-later
//! Parse an NTFS Volume Shadow Copy catalog and read snapshots through a source.

use crate::{le16, le32, le64, recovered::Reader};
use std::{
    collections::{HashMap, HashSet},
    io,
};

pub const BLOCK: usize = 0x4000;
const BLOCK_BYTES: u64 = BLOCK as u64;
const SECTOR: usize = 512;
const HEADER_OFFSET: u64 = 0x1e00;
const HEADER_SIZE: usize = 128;
const VSS_ID: [u8; 16] = [
    0x6b, 0x87, 0x08, 0x38, 0x76, 0xc1, 0x48, 0x4e, 0xb7, 0xae, 0x04, 0x04, 0x6e, 0x6c, 0xc7, 0x52,
];
const F_FORWARDER: u32 = 1;
const F_OVERLAY: u32 = 2;
const F_NOT_USED: u32 = 4;
const MAX_CATALOG_BLOCKS: usize = 4096;
pub const MAX_STORE_BLOCKS: usize = 1 << 20;
const MAX_CACHED_BLOCKS: usize = 1024;

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn guid(data: &[u8]) -> String {
    format!(
        "{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        le32(data, 0),
        le16(data, 4),
        le16(data, 6),
        data[8],
        data[9],
        data[10],
        data[11],
        data[12],
        data[13],
        data[14],
        data[15]
    )
}

fn utf16le(data: &[u8]) -> String {
    let (units, tail) = data.as_chunks::<2>();
    let mut text: String = char::decode_utf16(units.iter().copied().map(u16::from_le_bytes))
        .map(|c| c.unwrap_or(char::REPLACEMENT_CHARACTER))
        .collect();
    if !tail.is_empty() {
        text.push(char::REPLACEMENT_CHARACTER);
    }
    text
}

fn read_at(read: &mut Reader<'_>, base: u64, offset: u64, data: &mut [u8]) -> io::Result<()> {
    let start = base
        .checked_add(offset)
        .filter(|start| start.checked_add(data.len() as u64).is_some())
        .ok_or_else(|| invalid("VSS source range exceeds the supported byte range"))?;
    read(start, data)
}

fn has_type(data: &[u8], kind: u32) -> bool {
    data.starts_with(&VSS_ID) && le32(data, 20) == kind
}

/// Visit a linked list of VSS metadata blocks. A wrong record type ends the usable chain.
fn chain(
    read: &mut Reader<'_>,
    base: u64,
    mut offset: u64,
    kind: u32,
    limit: usize,
    mut visit: impl FnMut(&[u8]),
) -> io::Result<Option<u64>> {
    let mut seen = HashSet::new();
    let mut block = [0; BLOCK];
    while offset != 0 && seen.len() < limit && seen.insert(offset) {
        read_at(read, base, offset, &mut block)?;
        if !has_type(&block, kind) {
            return Ok(Some(offset));
        }
        visit(&block[HEADER_SIZE..]);
        offset = le64(&block, 40);
    }
    Ok(None)
}

enum BlockDescriptor {
    Preserved(u64),
    Forwarder(u64),
}

#[derive(Default)]
pub struct Store {
    pub store_id: String,
    pub volume_size: u64,
    pub creation: u64,
    pub sequence: u64,
    pub flags: u64,
    pub block_list: u64,
    pub header_offset: u64,
    pub range_list: u64,
    pub bitmap_offset: u64,
    pub prev_bitmap_offset: u64,
    pub shadow_id: String,
    pub set_id: String,
    pub attributes: u32,
    pub machine: String,
    pub notes: Vec<String>,
    blocks: HashMap<u64, BlockDescriptor>,
    overlays: HashMap<u64, Vec<(u64, u32)>>,
}

impl Store {
    pub fn stored_blocks(&self) -> usize {
        self.blocks.len()
    }

    pub fn overlay_blocks(&self) -> usize {
        self.overlays.len()
    }

    fn load(&mut self, read: &mut Reader<'_>, base: u64, limit: usize) -> io::Result<()> {
        if self.header_offset != 0 {
            let mut block = [0; BLOCK];
            read_at(read, base, self.header_offset, &mut block)?;
            if has_type(&block, 4) {
                let info = &block[HEADER_SIZE..];
                self.shadow_id = guid(&info[16..32]);
                self.set_id = guid(&info[32..48]);
                self.attributes = le32(info, 56);
                let len = usize::from(le16(info, 64)).min(info.len() - 66);
                self.machine = utf16le(&info[66..66 + len]);
            } else {
                self.notes.push("store header block missing".into());
            }
        }
        if let Some(offset) = chain(read, base, self.block_list, 3, limit, |body| {
            for row in body.as_chunks::<32>().0 {
                let original = le64(row, 0);
                let relative = le64(row, 8);
                let physical = le64(row, 16);
                let flags = le32(row, 24);
                if original == 0 && relative == 0 && physical == 0 && flags == 0
                    || flags & F_NOT_USED != 0
                {
                    continue;
                }
                if flags & F_OVERLAY != 0 {
                    self.overlays
                        .entry(original)
                        .or_default()
                        .push((physical, le32(row, 28)));
                } else {
                    self.blocks.entry(original).or_insert_with(|| {
                        if flags & F_FORWARDER != 0 {
                            BlockDescriptor::Forwarder(relative)
                        } else {
                            BlockDescriptor::Preserved(physical)
                        }
                    });
                }
            }
        })? {
            self.notes
                .push(format!("store block list breaks at {offset:#x}"));
        }
        Ok(())
    }
}

pub struct Volume {
    pub base: u64,
    pub volume_size: Option<u64>,
    pub version: u32,
    pub catalog_offset: u64,
    pub max_size: u64,
    pub volume_id: String,
    pub storage_volume_id: String,
    pub stores: Vec<Store>,
    pub notes: Vec<String>,
    newest_bitmap: Vec<u8>,
}

impl Volume {
    pub fn open(
        read: &mut Reader<'_>,
        base: u64,
        volume_size: Option<u64>,
        max_blocks: usize,
    ) -> io::Result<Self> {
        let mut header = [0; 512];
        read_at(read, base, HEADER_OFFSET, &mut header)?;
        if !has_type(&header, 1) {
            return Err(invalid("no VSS volume header at 0x1e00"));
        }
        let mut volume = Self {
            base,
            volume_size,
            version: le32(&header, 16),
            catalog_offset: le64(&header, 48),
            max_size: le64(&header, 56),
            volume_id: guid(&header[64..80]),
            storage_volume_id: guid(&header[80..96]),
            stores: Vec::new(),
            notes: Vec::new(),
            newest_bitmap: Vec::new(),
        };
        let mut by_id: HashMap<[u8; 16], usize> = HashMap::new();
        if let Some(offset) = chain(
            read,
            base,
            volume.catalog_offset,
            2,
            MAX_CATALOG_BLOCKS,
            |body| {
                for row in body.as_chunks::<128>().0 {
                    let id: [u8; 16] = row[16..32].try_into().expect("bounded GUID");
                    match le64(row, 0) {
                        2 => {
                            by_id.insert(id, volume.stores.len());
                            volume.stores.push(Store {
                                store_id: guid(&id),
                                volume_size: le64(row, 8),
                                sequence: le64(row, 32),
                                flags: le64(row, 40),
                                creation: le64(row, 48),
                                ..Store::default()
                            });
                        }
                        3 => {
                            if let Some(&index) = by_id.get(&id) {
                                let store = &mut volume.stores[index];
                                store.block_list = le64(row, 8);
                                store.header_offset = le64(row, 32);
                                store.range_list = le64(row, 40);
                                store.bitmap_offset = le64(row, 48);
                                store.prev_bitmap_offset = le64(row, 72);
                            }
                        }
                        _ => (),
                    }
                }
            },
        )? {
            volume.notes.push(format!(
                "catalog block at {offset:#x} is not a catalog block"
            ));
        }
        if volume.volume_size.is_none() {
            volume.volume_size = volume.stores.first().map(|store| store.volume_size);
        }
        let store_count = volume.stores.len();
        for (index, store) in volume.stores.iter_mut().enumerate() {
            store.load(read, base, max_blocks)?;
            // The reference only consults the latest store's current bitmap. Older
            // bitmap chains still need validation for their diagnostics.
            let bitmap_size = if index + 1 == store_count {
                snapshot_size(store, volume.volume_size)
                    .div_ceil(BLOCK_BYTES)
                    .div_ceil(8)
            } else {
                0
            };
            if let Some(offset) = chain(read, base, store.bitmap_offset, 6, max_blocks, |body| {
                let left = bitmap_size.saturating_sub(volume.newest_bitmap.len() as u64);
                let take = left.min(body.len() as u64) as usize;
                volume.newest_bitmap.extend_from_slice(&body[..take]);
            })? {
                store
                    .notes
                    .push(format!("store bitmap breaks at {offset:#x}"));
            }
        }
        Ok(volume)
    }

    fn physical(&self, index: usize, offset: u64) -> Option<u64> {
        let mut look = offset;
        for store in &self.stores[index..] {
            match store.blocks.get(&look) {
                Some(BlockDescriptor::Preserved(physical)) => return Some(*physical),
                Some(BlockDescriptor::Forwarder(relative)) => look = *relative,
                None => (),
            }
        }
        let block = offset / BLOCK_BYTES;
        let unused = index + 1 == self.stores.len()
            && usize::try_from(block / 8)
                .ok()
                .and_then(|byte| self.newest_bitmap.get(byte))
                .is_some_and(|byte| byte & (1 << (block % 8)) != 0);
        (!unused).then_some(look)
    }

    fn read_block(
        &self,
        index: usize,
        offset: u64,
        read: &mut Reader<'_>,
        out: &mut [u8; BLOCK],
    ) -> io::Result<()> {
        if let Some(physical) = self.physical(index, offset) {
            read_at(read, self.base, physical, out)?;
        } else {
            out.fill(0);
        }
        if let Some(overlays) = self.stores[index].overlays.get(&offset) {
            let mut overlay = [0; BLOCK];
            for &(physical, mask) in overlays {
                read_at(read, self.base, physical, &mut overlay)?;
                for sector in 0..(BLOCK / SECTOR) {
                    if mask & (1 << sector) != 0 {
                        let start = sector * SECTOR;
                        out[start..start + SECTOR].copy_from_slice(&overlay[start..start + SECTOR]);
                    }
                }
            }
        }
        Ok(())
    }

    pub fn snapshot(&self, index: usize) -> io::Result<Snapshot> {
        let store = self
            .stores
            .get(index)
            .ok_or_else(|| invalid("VSS snapshot index out of range"))?;
        Ok(Snapshot {
            index,
            size: snapshot_size(store, self.volume_size),
            cache: HashMap::new(),
        })
    }
}

fn snapshot_size(store: &Store, volume_size: Option<u64>) -> u64 {
    if store.volume_size != 0 {
        store.volume_size
    } else {
        volume_size.unwrap_or(0)
    }
}

pub struct Snapshot {
    index: usize,
    pub size: u64,
    cache: HashMap<u64, Box<[u8; BLOCK]>>,
}

impl Snapshot {
    pub fn read(
        &mut self,
        volume: &Volume,
        read: &mut Reader<'_>,
        mut offset: u64,
        mut out: &mut [u8],
    ) -> io::Result<()> {
        offset
            .checked_add(out.len() as u64)
            .ok_or_else(|| invalid("VSS snapshot range exceeds the supported byte range"))?;
        let store = volume
            .stores
            .get(self.index)
            .ok_or_else(|| invalid("VSS snapshot index out of range"))?;
        while !out.is_empty() {
            if offset >= self.size {
                out.fill(0);
                break;
            }
            let within = (offset % BLOCK_BYTES) as usize;
            let block_offset = offset - within as u64;
            let mut len = out.len().min(BLOCK - within);
            if within == 0 && len == BLOCK && !store.overlays.contains_key(&block_offset) {
                let physical = volume.physical(self.index, block_offset);
                // A run of unchanged live blocks or consecutive preserved blocks needs only
                // one source read. Partial blocks and overlays have a separate read path.
                while out.len() - len >= BLOCK {
                    let next = offset + len as u64;
                    if next >= self.size || store.overlays.contains_key(&next) {
                        break;
                    }
                    let follows = match (physical, volume.physical(self.index, next)) {
                        (Some(start), Some(next_physical)) => {
                            start.checked_add(len as u64) == Some(next_physical)
                        }
                        (None, None) => true,
                        _ => false,
                    };
                    if !follows {
                        break;
                    }
                    len += BLOCK;
                }
                if let Some(physical) = physical {
                    read_at(read, volume.base, physical, &mut out[..len])?;
                } else {
                    out[..len].fill(0);
                }
            } else {
                if !self.cache.contains_key(&block_offset) && self.cache.len() > MAX_CACHED_BLOCKS {
                    self.cache.clear();
                }
                let data = match self.cache.entry(block_offset) {
                    std::collections::hash_map::Entry::Occupied(entry) => entry.into_mut(),
                    std::collections::hash_map::Entry::Vacant(entry) => {
                        let mut data = Box::new([0; BLOCK]);
                        volume.read_block(self.index, block_offset, read, &mut data)?;
                        entry.insert(data)
                    }
                };
                out[..len].copy_from_slice(&data[within..within + len]);
            }
            offset += len as u64;
            out = &mut out[len..];
        }
        Ok(())
    }
}
