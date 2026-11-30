// SPDX-License-Identifier: GPL-3.0-or-later
use super::{be32, be64, invalid, BlockMap, Volume, HELD_LIMIT};
use crate::recovered::Reader;
use std::{
    collections::{BTreeMap, HashMap},
    io,
};

struct Item<'a> {
    count: usize,
    format: Format<'a>,
    regions: Vec<&'a [u8]>,
}

enum Format<'a> {
    Inode { id: u64, fields: u32 },
    Buffer { blocks: usize, bits: &'a [u8] },
}

#[derive(Default)]
pub(super) struct Log {
    pub inodes: BTreeMap<u64, (u64, u64, BlockMap)>,
    pub directories: Vec<(u64, Vec<LogCopy>)>,
    pub blocks: Vec<(u64, Vec<u8>)>,
    directory_index: HashMap<u64, usize>,
    bytes: u64,
}

type LogCopy = (u64, Vec<u8>);

impl Log {
    pub(super) fn read(volume: &Volume, read: &mut Reader<'_>) -> io::Result<Self> {
        let mut log = Self::default();
        let Some(start) = volume
            .fsb(volume.log_start)
            .filter(|_| volume.log_start != 0 && (1..1 << 22).contains(&volume.log_blocks))
        else {
            return Ok(log);
        };
        // What a damaged superblock places past the end of the address space is not there.
        let size = (volume.log_blocks * volume.unit).min(u64::MAX - start);
        let mut data = Vec::new();
        let mut pos = 0;
        while pos < size {
            data.resize((size - pos).min(8 << 20) as usize, 0);
            read(start + pos, &mut data)?;
            for (i, sector) in data.as_chunks::<512>().0.iter().enumerate() {
                if &sector[..4] == b"\xfe\xed\xba\xbe" {
                    log.record(volume, read, start + pos + i as u64 * 512, sector)?;
                }
            }
            pos += data.len() as u64;
        }
        Ok(log)
    }

    fn record(
        &mut self,
        volume: &Volume,
        read: &mut Reader<'_>,
        at: u64,
        head: &[u8],
    ) -> io::Result<()> {
        let (version, len) = (be32(head, 8), be32(head, 12));
        if !matches!(version, 1 | 2) || !(1..=1 << 21).contains(&len) {
            return Ok(());
        }
        let headers = if version == 2 {
            be32(head, 320).div_ceil(32768).max(1)
        } else {
            1
        };
        if headers > 64 {
            return Ok(());
        }
        let mut cycles = head[44..300].to_vec();
        let mut extra = [0; 512];
        // A record that runs past the end of the address space is no record.
        if at
            .checked_add(512 * u64::from(headers) + u64::from(len))
            .is_none()
        {
            return Ok(());
        }
        for i in 1..headers {
            read(at + 512 * u64::from(i), &mut extra)?;
            cycles.extend_from_slice(&extra[4..260]);
        }
        let mut body = vec![0; len as usize];
        read(at + 512 * u64::from(headers), &mut body)?;
        for (sector, cycle) in body
            .as_chunks_mut::<512>()
            .0
            .iter_mut()
            .zip(cycles.as_chunks::<4>().0)
        {
            sector[..4].copy_from_slice(cycle);
        }
        self.operations(volume, &body, be64(head, 16), be32(head, 40))?;
        Ok(())
    }

    fn operations(
        &mut self,
        volume: &Volume,
        bytes: &[u8],
        lsn: u64,
        count: u32,
    ) -> io::Result<()> {
        let mut pending = HashMap::<u32, Item<'_>>::new();
        let mut at = 0;
        for _ in 0..count.min(1 << 16) {
            if at + 12 > bytes.len() {
                break;
            }
            let tid = be32(bytes, at);
            let len = be32(bytes, at + 4) as usize;
            let flags = bytes[at + 9];
            at += 12;
            let Some(data) = bytes.get(at..at + len) else {
                break;
            };
            at += len;
            if flags & 0x0c != 0 {
                pending.remove(&tid);
                continue;
            }
            if let Some(item) = pending.get_mut(&tid) {
                item.regions.push(data);
                if item.regions.len() == item.count {
                    let item = pending.remove(&tid).expect("completed item");
                    self.item(volume, item, lsn)?;
                }
                continue;
            }
            if data.len() < 4 {
                continue;
            }
            let kind = le16(data, 0);
            let regions = le16(data, 2) as usize;
            let format =
                if kind == 0x123b && matches!(data.len(), 52 | 56) && (2..=4).contains(&regions) {
                    Format::Inode {
                        id: le64(data, if data.len() == 56 { 16 } else { 12 }),
                        fields: le32(data, 4),
                    }
                } else if kind == 0x123c && data.len() >= 24 && (2..=64).contains(&regions) {
                    let blocks = le16(data, 6) as usize;
                    let count = le32(data, 16) as usize;
                    if !(1..=128).contains(&blocks) || count > (data.len() - 20) / 4 {
                        continue;
                    }
                    Format::Buffer {
                        blocks,
                        bits: &data[20..20 + 4 * count],
                    }
                } else {
                    continue;
                };
            pending.insert(
                tid,
                Item {
                    count: regions - 1,
                    format,
                    regions: Vec::new(),
                },
            );
        }
        Ok(())
    }

    fn reserve(&mut self, bytes: usize) -> io::Result<()> {
        self.bytes += bytes as u64;
        if self.bytes > HELD_LIMIT {
            Err(invalid("XFS log copies exceed their read budget"))
        } else {
            Ok(())
        }
    }

    fn item(&mut self, volume: &Volume, item: Item<'_>, lsn: u64) -> io::Result<()> {
        match item.format {
            Format::Inode { id, fields } => {
                let core = item.regions[0];
                if core.len() < 100 || &core[..2] != b"NI" {
                    return Ok(());
                }
                let Some(fork) = item
                    .regions
                    .get(1)
                    .copied()
                    .filter(|bytes| !bytes.is_empty() && fields & 0x0e != 0)
                else {
                    return Ok(());
                };
                let kind = le16(core, 2) & 0xf000;
                let size = le64(core, 56);
                if kind == 0x8000 && core[5] == 2 && fields & 4 != 0 && size != 0 {
                    let mut map = Vec::new();
                    for row in fork.as_chunks::<16>().0 {
                        let (left, right) = (be64(row, 0), be64(row, 8));
                        let logical = (left & ((1 << 63) - 1)) >> 9;
                        let count = right & 0x1fffff;
                        let Some(address) = volume.fsb(((left & 0x1ff) << 43) | (right >> 21))
                        else {
                            break;
                        };
                        if count == 0 {
                            break;
                        }
                        map.push((logical, count, (left >> 63 == 0).then_some(address)));
                    }
                    if !map.is_empty() && self.inodes.get(&id).is_none_or(|old| old.0 < lsn) {
                        self.reserve(map.len() * std::mem::size_of::<(u64, u64, Option<u64>)>())?;
                        self.inodes.insert(id, (lsn, size, map));
                    }
                } else if kind == 0x4000 && core[5] == 1 && fields & 2 != 0 {
                    self.reserve(fork.len())?;
                    let index = *self.directory_index.entry(id).or_insert_with(|| {
                        self.directories.push((id, Vec::new()));
                        self.directories.len() - 1
                    });
                    self.directories[index].1.push((lsn, fork.to_vec()));
                }
            }
            Format::Buffer { blocks, bits } => {
                if !bit(bits, 0) {
                    return Ok(());
                }
                let mut buffer = vec![0; blocks * 512];
                let mut bit_at = 0;
                let end = blocks * 4;
                for region in item.regions {
                    while bit_at < end && !bit(bits, bit_at) {
                        bit_at += 1;
                    }
                    let start = bit_at;
                    while bit_at < end && bit(bits, bit_at) {
                        bit_at += 1;
                    }
                    if start == end {
                        break;
                    }
                    let len = region.len().min((bit_at - start) * 128);
                    buffer[start * 128..start * 128 + len].copy_from_slice(&region[..len]);
                }
                if matches!(&buffer[..4], b"XDB3" | b"XDD3" | b"XD2B" | b"XD2D") {
                    buffer.truncate(volume.dir_size as usize);
                    self.reserve(buffer.len())?;
                    self.blocks.push((lsn, buffer));
                }
            }
        }
        Ok(())
    }
}

fn bit(bits: &[u8], at: usize) -> bool {
    bits.get(at / 8)
        .is_some_and(|byte| byte & (1 << (at % 8)) != 0)
}
fn le16(bytes: &[u8], i: usize) -> u16 {
    u16::from_le_bytes(bytes[i..i + 2].try_into().expect("bounded field"))
}
fn le32(bytes: &[u8], i: usize) -> u32 {
    u32::from_le_bytes(bytes[i..i + 4].try_into().expect("bounded field"))
}
fn le64(bytes: &[u8], i: usize) -> u64 {
    u64::from_le_bytes(bytes[i..i + 8].try_into().expect("bounded field"))
}
