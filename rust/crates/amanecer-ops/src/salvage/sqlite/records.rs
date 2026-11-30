// SPDX-License-Identifier: GPL-3.0-or-later
use amanecer_fs::salvage::{
    native_sqlite_page, native_sqlite_record, sqlite_random_window, SqliteCell, SqlitePage,
    SqliteValue,
};
use rusqlite::types::Value;
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    io,
};

pub type Row = (i64, Vec<Value>);

pub const HEADER: &[u8] = b"SQLite format 3\0";
pub const GUESSED: &str = "header unreadable; page size inferred from the pages that parse";
pub const LOST_SCHEMA: &str = "page 1 (sqlite_master) lost: rows go to amanecer_lost_and_found";

pub struct Schema {
    pub table: bool,
    pub name: String,
    pub destination: String,
    pub root: Option<usize>,
    pub sql: String,
}

pub struct Records<'a> {
    pub page_size: usize,
    pub page_count: usize,
    pub pages: BTreeMap<usize, SqlitePage<'a>>,
    pub bad: Vec<usize>,
    pub logical_end: Option<usize>,
    usable: usize,
    data: &'a [u8],
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn guess_size(data: &[u8]) -> Option<usize> {
    let mut best = None;
    for page_size in [4096, 1024, 2048, 8192, 16384, 32768, 65536, 512] {
        let pages = data.len() / page_size;
        if pages < 2 {
            continue;
        }
        let count = (2..=pages.min(400))
            .filter(|&page| native_sqlite_page(data, page, page_size, page_size).is_some())
            .count();
        if best.is_none_or(|(_, current)| count > current) {
            best = Some((page_size, count));
        }
    }
    best.map(|(page_size, _)| page_size)
}

fn big_endian32(data: &[u8]) -> u32 {
    u32::from_be_bytes(*data.first_chunk().expect("validated SQLite page header"))
}

fn owned(value: SqliteValue<'_>) -> Value {
    match value {
        SqliteValue::Null => Value::Null,
        SqliteValue::Integer(value) => Value::Integer(value),
        SqliteValue::Float(value) => Value::Real(value),
        SqliteValue::Text(text) => Value::Text(text.into()),
        SqliteValue::Blob(bytes) => Value::Blob(bytes.into()),
    }
}

impl<'a> Records<'a> {
    pub fn scan(data: &'a [u8]) -> io::Result<Option<Self>> {
        let header_ok = data.starts_with(HEADER);
        let (page_size, reserved) = if header_ok {
            let header = data
                .first_chunk::<32>()
                .ok_or_else(|| invalid("SQLite header is truncated"))?;
            let page_size = u16::from_be_bytes([header[16], header[17]]) as usize;
            (
                if page_size == 1 { 65536 } else { page_size },
                usize::from(header[20]),
            )
        } else {
            let Some(page_size) = guess_size(data) else {
                return Ok(None);
            };
            (page_size, 0)
        };
        if page_size == 0 {
            return Ok(None);
        }
        let usable = page_size
            .checked_sub(reserved)
            .filter(|&usable| usable >= 256)
            .ok_or_else(|| invalid("SQLite page geometry is invalid"))?;
        let mut pages = BTreeMap::new();
        let mut bad = Vec::new();
        for (index, raw) in data.chunks_exact(page_size).enumerate() {
            let page = index + 1;
            if let Some(parsed) = native_sqlite_page(data, page, page_size, usable) {
                pages.insert(page, parsed);
            } else if raw.iter().any(|&byte| byte != 0) {
                bad.push(page);
            }
        }
        let page_count = data.len() / page_size;
        let logical_end = header_ok.then(|| {
            let recorded = big_endian32(&data[28..]) as usize;
            recorded
                .checked_mul(page_size)
                .filter(|&size| recorded > 0 && size <= data.len())
                .unwrap_or(page_count * page_size)
        });
        Ok(Some(Self {
            page_size,
            page_count,
            pages,
            bad,
            logical_end,
            usable,
            data,
        }))
    }

    fn overflow(&self, first: u32, size: u64, prefix: &[u8]) -> Option<Vec<u8>> {
        let size = usize::try_from(size)
            .ok()
            .filter(|size| (prefix.len()..=self.data.len()).contains(size))?;
        let mut out = Vec::new();
        out.extend_from_slice(prefix);
        let mut page = first as usize;
        let mut seen = HashSet::new();
        while page != 0 && page <= self.page_count && out.len() < size && seen.insert(page) {
            let start = (page - 1) * self.page_size;
            let raw = &self.data[start..start + self.usable];
            let chunk = &raw[4..];
            let random = chunk
                .chunks(64)
                .filter(|window| sqlite_random_window(window))
                .count();
            if 2 * random > chunk.len().div_ceil(64) {
                return None;
            }
            out.extend_from_slice(&chunk[..chunk.len().min(size - out.len())]);
            page = big_endian32(raw) as usize;
        }
        (out.len() == size).then_some(out)
    }

    fn rows(&self, page: usize) -> (Vec<Row>, usize) {
        let mut rows = Vec::new();
        let mut dropped = 0;
        for cell in &self.pages[&page].cells {
            let SqliteCell::Row {
                rowid,
                size,
                payload,
                overflow,
                end,
            } = cell
            else {
                continue;
            };
            if self.bad.binary_search(&(page + 1)).is_ok() && *end > self.usable - 64 {
                dropped += 1;
                continue;
            }
            let spilled;
            let payload = if let Some(first) = overflow {
                let Some(full) = self.overflow(*first, *size, payload) else {
                    dropped += 1;
                    continue;
                };
                spilled = full;
                spilled.as_slice()
            } else {
                payload
            };
            if let Some(values) = native_sqlite_record(payload) {
                rows.push((*rowid as i64, values.into_iter().map(owned).collect()));
            } else {
                dropped += 1;
            }
        }
        (rows, dropped)
    }

    fn walk(&self, root: usize, reverse: bool, reached: &mut HashSet<usize>) -> Vec<usize> {
        let mut stack = vec![root];
        let mut seen = HashSet::new();
        let mut leaves = Vec::new();
        while let Some(page) = stack.pop() {
            let Some(node) = self.pages.get(&page) else {
                continue;
            };
            if !seen.insert(page) {
                continue;
            }
            match node.kind {
                13 => {
                    leaves.push(page);
                    reached.insert(page);
                }
                5 => {
                    reached.insert(page);
                    let children = node.cells.iter().filter_map(|cell| {
                        let SqliteCell::Child(child, _) = cell else {
                            return None;
                        };
                        Some(*child as usize)
                    });
                    let right = node.right.map(|right| right as usize);
                    if reverse {
                        stack.extend(children.chain(right));
                    } else {
                        stack.extend(right.into_iter().chain(children.rev()));
                    }
                }
                _ => {}
            }
        }
        leaves
    }

    pub fn schema(&self) -> Vec<Schema> {
        let mut schema = Vec::new();
        for leaf in self.walk(1, false, &mut HashSet::new()) {
            for (_, mut row) in self.rows(leaf).0 {
                if row.len() < 5 {
                    continue;
                }
                let root = match row[3] {
                    Value::Integer(root) => usize::try_from(root).ok(),
                    _ => None,
                };
                let Value::Text(sql) = row.swap_remove(4) else {
                    continue;
                };
                let Value::Text(destination) = row.swap_remove(2) else {
                    continue;
                };
                let Value::Text(name) = row.swap_remove(1) else {
                    continue;
                };
                let Value::Text(kind) = row.swap_remove(0) else {
                    continue;
                };
                if matches!(kind.as_str(), "table" | "index") {
                    schema.push(Schema {
                        table: kind == "table",
                        name,
                        destination,
                        root,
                        sql,
                    });
                }
            }
        }
        schema
    }

    pub fn gather(&self, schema: &[Schema]) -> Gathered {
        let mut tables = HashMap::new();
        let mut reached = HashSet::new();
        let mut dropped = 0;
        for entry in schema {
            let Some(root) = entry.root else { continue };
            if !entry.table || entry.sql.to_uppercase().contains("WITHOUT ROWID") {
                continue;
            }
            let mut rows = Vec::new();
            for page in self.walk(root, true, &mut reached) {
                let (found, missed) = self.rows(page);
                rows.extend(found);
                dropped += missed;
            }
            tables.insert(entry.name.clone(), rows);
        }
        let mut lost = Vec::new();
        for (&page, parsed) in &self.pages {
            if parsed.kind == 13 && page != 1 && !reached.contains(&page) {
                let (found, missed) = self.rows(page);
                dropped += missed;
                lost.extend(found.into_iter().map(|row| (page, row)));
            }
        }
        Gathered {
            tables,
            lost,
            dropped,
        }
    }
}

pub struct Gathered {
    pub tables: HashMap<String, Vec<Row>>,
    pub lost: Vec<(usize, Row)>,
    pub dropped: usize,
}
