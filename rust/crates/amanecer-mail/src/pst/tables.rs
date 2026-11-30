// SPDX-License-Identifier: GPL-3.0-or-later
//! Heap-on-node, property contexts and recipient table contexts.
use super::{bytes_at, invalid, u16_at, u32_at, Index, ReadAt, Subnodes};
use std::{collections::HashSet, io};

const PT_SYSTIME: u16 = 0x40;

pub enum Value {
    Number(u64),
    Bytes(Vec<u8>),
    Missing,
}

pub type Properties = Vec<(u16, (u16, Value))>;

pub(super) struct Heap {
    blocks: Vec<Vec<u8>>,
    shift: u32,
    pub(super) client: u8,
    root: u32,
}

impl Heap {
    pub(super) fn new(blocks: Vec<Vec<u8>>, shift: u32) -> io::Result<Self> {
        let first = blocks
            .first()
            .filter(|block| block.len() >= 12)
            .ok_or_else(|| invalid("empty heap"))?;
        if first[2] != 0xec {
            return Err(invalid("not a heap-on-node"));
        }
        Ok(Self {
            shift,
            client: first[3],
            root: u32_at(first, 4)?,
            blocks,
        })
    }

    fn get(&self, hid: u32) -> io::Result<&[u8]> {
        if hid == 0 {
            return Ok(&[]);
        }
        let i = ((hid >> 5) & ((1 << (self.shift - 5)) - 1)) as usize;
        let block = self
            .blocks
            .get((hid >> self.shift) as usize)
            .ok_or_else(|| invalid("heap block missing"))?;
        let map = usize::from(u16_at(block, 0)?);
        let allocations = usize::from(u16_at(block, map)?);
        if i == 0 || i > allocations {
            return Err(invalid("bad heap index"));
        }
        let offsets = bytes_at(block, map + 4, 2 * (allocations + 1))?;
        let start = usize::from(u16_at(offsets, 2 * (i - 1))?);
        let end = usize::from(u16_at(offsets, 2 * i)?);
        Ok(python_slice(block, start, end))
    }

    pub(super) fn properties(
        &self,
        mut leaf: impl FnMut(&[u8], &[u8]) -> io::Result<()>,
    ) -> io::Result<()> {
        let tree = self.get(self.root)?;
        let header = bytes_at(tree, 0, 8)?;
        if header[0] != 0xb5 {
            return Err(invalid("not a BTH"));
        }
        let key = usize::from(header[1]);
        let width = usize::from(header[2]);
        let root = u32_at(header, 4)?;
        if root == 0 {
            return Ok(());
        }
        let mut seen = HashSet::new();
        let mut pending = vec![(root, header[3], 0)];
        while let Some((hid, level, depth)) = pending.pop() {
            if depth > 8 || !seen.insert(hid) {
                continue;
            }
            let step = key + if level == 0 { width } else { 4 };
            if step == 0 {
                return Err(invalid("zero-width BTH entry"));
            }
            let entries = self.get(hid)?.chunks_exact(step);
            if level == 0 {
                for row in entries {
                    leaf(&row[..key], &row[key..])?;
                }
            } else {
                for row in entries.rev() {
                    pending.push((u32_at(row, key)?, level - 1, depth + 1));
                }
            }
        }
        Ok(())
    }
}

impl Index {
    pub fn properties(&self, data: u64, sub: u64, read: &mut ReadAt<'_>) -> io::Result<Properties> {
        let heap = Heap::new(self.data_blocks(data, 0, read)?, self.layout.hid_shift())?;
        if heap.client != 0xbc {
            return Err(invalid("not a property context"));
        }
        let mut props = Vec::new();
        let mut subnodes = None;
        heap.properties(|key, row| {
            if key.len() != 2 || row.len() != 6 {
                return Err(invalid("bad property context entry"));
            }
            let pid = u16_at(key, 0)?;
            let kind = u16_at(row, 0)?;
            let id = u32_at(row, 2)?;
            let value = if matches!(kind, 2 | 3 | 4 | 11 | 10) {
                Value::Number(u64::from(id))
            } else if id & 31 == 0 {
                heap.get(id)
                    .map_or(Value::Missing, |bytes| Value::Bytes(bytes.to_vec()))
            } else {
                if subnodes.is_none() {
                    subnodes = self.subnodes(sub, 0, read).ok();
                }
                self.subnode_bytes(subnodes.as_ref(), id, read)
            };
            props.push((pid, (kind, value)));
            Ok(())
        })?;
        Ok(props)
    }

    pub fn table(&self, data: u64, sub: u64, read: &mut ReadAt<'_>) -> io::Result<Vec<Properties>> {
        let heap = Heap::new(self.data_blocks(data, 0, read)?, self.layout.hid_shift())?;
        if heap.client != 0x7c {
            return Err(invalid("not a table context"));
        }
        let table = heap.get(heap.root)?;
        let header = bytes_at(table, 0, 18)?;
        if header[0] != 0x7c {
            return Err(invalid("bad TCINFO"));
        }
        let bitmap = usize::from(u16_at(header, 6)?);
        let row_size = usize::from(u16_at(header, 8)?);
        let id = u32_at(header, 14)?;
        let count = usize::from(header[1]);
        let columns = if count == 0 {
            &[][..]
        } else {
            bytes_at(table, 22, 8 * count)?
        };
        if id == 0 || row_size == 0 {
            return Ok(Vec::new());
        }
        let subnodes = if sub == 0 {
            Subnodes::new()
        } else {
            self.subnodes(sub, 0, read)?
        };
        let external;
        let local;
        let row_blocks: Vec<&[u8]> = if id & 31 == 0 {
            local = heap.get(id)?;
            vec![local]
        } else {
            let block = subnodes
                .get(&id)
                .ok_or_else(|| invalid("row matrix lost"))?
                .0;
            external = self.data_blocks(block, 0, read)?;
            external.iter().map(Vec::as_slice).collect()
        };
        let mut out = Vec::new();
        for block in row_blocks {
            for row in block.chunks_exact(row_size) {
                let present = row.get(bitmap..).unwrap_or(&[]);
                let mut values = Vec::new();
                for col in columns.as_chunks::<8>().0.iter() {
                    let bit = usize::from(col[7]);
                    if !present
                        .get(bit / 8)
                        .is_some_and(|byte| byte & (0x80 >> (bit % 8)) != 0)
                    {
                        continue;
                    }
                    let kind = u16_at(col, 0)?;
                    let pid = u16_at(col, 2)?;
                    let start = usize::from(u16_at(col, 4)?);
                    let size = usize::from(col[6]);
                    let raw = python_slice(row, start, start + size);
                    let value = if fixed_size(kind) == Some(size) {
                        if size == 8 && kind != PT_SYSTIME {
                            Value::Bytes(raw.to_vec())
                        } else {
                            Value::Number(little(raw))
                        }
                    } else {
                        let id = little(&raw[..raw.len().min(4)]) as u32;
                        if id & 31 == 0 {
                            heap.get(id)
                                .map_or(Value::Missing, |bytes| Value::Bytes(bytes.to_vec()))
                        } else {
                            self.subnode_bytes(Some(&subnodes), id, read)
                        }
                    };
                    values.push((pid, (kind, value)));
                }
                out.push(values);
            }
        }
        Ok(out)
    }

    fn subnode_bytes(&self, subnodes: Option<&Subnodes>, id: u32, read: &mut ReadAt<'_>) -> Value {
        subnodes
            .and_then(|nodes| nodes.get(&id))
            .and_then(|&(data, _)| self.data_blocks(data, 0, read).ok())
            .map_or(Value::Missing, |blocks| Value::Bytes(blocks.concat()))
    }
}

fn fixed_size(kind: u16) -> Option<usize> {
    match kind {
        0x02 => Some(2),
        0x03 | 0x04 | 0x0a => Some(4),
        0x0b => Some(1),
        0x14 | 0x05 | 0x06 | PT_SYSTIME => Some(8),
        _ => None,
    }
}

fn python_slice(data: &[u8], start: usize, end: usize) -> &[u8] {
    data.get(start.min(data.len())..end.min(data.len()))
        .unwrap_or(&[])
}

fn little(data: &[u8]) -> u64 {
    let mut bytes = [0; 8];
    bytes[..data.len()].copy_from_slice(data);
    u64::from_le_bytes(bytes)
}
