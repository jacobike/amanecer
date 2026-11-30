// SPDX-License-Identifier: GPL-3.0-or-later
//! Parse surviving SQLite pages and records without executing recovered SQL.
use amanecer_native::kernels::random_flags;

pub enum SqliteValue<'a> {
    Null,
    Integer(i64),
    Float(f64),
    Blob(&'a [u8]),
    Text(&'a str),
}

pub enum SqliteCell<'a> {
    Child(u32, Option<u64>),
    Row {
        rowid: u64,
        size: u64,
        payload: &'a [u8],
        overflow: Option<u32>,
        end: usize,
    },
    Index,
}

pub struct SqlitePage<'a> {
    pub kind: u8,
    pub cells: Vec<SqliteCell<'a>>,
    pub right: Option<u32>,
}

fn be16(data: &[u8], offset: usize) -> Option<u16> {
    Some(u16::from_be_bytes(*data.get(offset..)?.first_chunk()?))
}

fn be32(data: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_be_bytes(*data.get(offset..)?.first_chunk()?))
}

fn varint(data: &[u8], offset: &mut usize) -> Option<u64> {
    let mut out = 0;
    for _ in 0..8 {
        let byte = *data.get(*offset)?;
        *offset += 1;
        out = out * 128 + u64::from(byte & 0x7f);
        if byte < 0x80 {
            return Some(out);
        }
    }
    let byte = *data.get(*offset)?;
    *offset += 1;
    Some(out * 256 + u64::from(byte))
}

fn record_material(payload: &[u8]) -> Option<Vec<SqliteValue<'_>>> {
    let mut cursor = 0;
    let header = usize::try_from(varint(payload, &mut cursor)?).ok()?;
    if header < 1 || header > payload.len() {
        return None;
    }
    let mut out = Vec::new();
    let mut body = header;
    while cursor < header {
        let serial = varint(payload, &mut cursor)?;
        let length = match serial {
            0 | 8 | 9 => 0,
            1..=4 => serial as usize,
            5 => 6,
            6 | 7 => 8,
            12.. => usize::try_from((serial - 12) / 2).ok()?,
            _ => return None,
        };
        let end = body.checked_add(length)?;
        let bytes = payload.get(body..end)?;
        out.push(match serial {
            0 => SqliteValue::Null,
            1..=6 => {
                let mut integer = [if bytes[0] & 0x80 == 0 { 0 } else { 0xff }; 8];
                integer[8 - length..].copy_from_slice(bytes);
                SqliteValue::Integer(i64::from_be_bytes(integer))
            }
            7 => SqliteValue::Float(f64::from_be_bytes(*bytes.first_chunk()?)),
            8 | 9 => SqliteValue::Integer((serial - 8) as i64),
            _ if serial % 2 == 0 => SqliteValue::Blob(bytes),
            _ => SqliteValue::Text(str::from_utf8(bytes).ok()?),
        });
        body = end;
    }
    (body == payload.len()).then_some(out)
}

pub fn sqlite_record<'a, E>(
    payload: &'a [u8],
    mut printable: impl FnMut(&str) -> Result<bool, E>,
) -> Result<Option<Vec<SqliteValue<'a>>>, E> {
    let Some(record) = record_material(payload) else {
        return Ok(None);
    };
    for value in &record {
        if let SqliteValue::Text(text) = value {
            let valid = if text.is_ascii() {
                text.bytes().all(|b| matches!(b, 9 | 10 | 13 | 32..=126))
            } else {
                printable(text)?
            };
            if !valid {
                return Ok(None);
            }
        }
    }
    Ok(Some(record))
}

fn row(page: &[u8], usable: usize, mut cursor: usize) -> Option<SqliteCell<'_>> {
    let size = varint(page, &mut cursor)?;
    let rowid = varint(page, &mut cursor)?;
    let capacity = usable.checked_sub(35)? as u64;
    let (local, overflow) = if size <= capacity {
        (size as usize, None)
    } else {
        let min = ((usable - 12) * 32 / 255).checked_sub(23)? as u64;
        let can_use = min + (size - min) % (usable - 4) as u64;
        let local = (if can_use <= capacity { can_use } else { min }) as usize;
        (local, Some(be32(page, cursor.checked_add(local)?)?))
    };
    // The reference slices a short non-overflow record without extending it.
    let end = page.len().min(cursor.checked_add(local)?);
    let payload = page.get(cursor..end)?;
    if overflow.is_some() && !payload.is_empty() && varint(payload, &mut 0)? > payload.len() as u64
    {
        return None;
    }
    Some(SqliteCell::Row {
        rowid,
        size,
        payload,
        overflow,
        end: end
            + if overflow.is_some_and(|p| p != 0) {
                4
            } else {
                0
            },
    })
}

fn parse_page(
    data: &[u8],
    no: usize,
    size: usize,
    usable: usize,
) -> Option<(SqlitePage<'_>, &[u8])> {
    let start = no.checked_sub(1)?.checked_mul(size)?;
    let page = data.get(start..start.checked_add(size)?)?;
    let header = if no == 1 { 100 } else { 0 };
    let kind = *page.get(header)?;
    if !matches!(kind, 2 | 5 | 10 | 13) {
        return None;
    }
    let count = be16(page, header + 3)? as usize;
    let content = be16(page, header + 5)? as usize;
    let content = if content == 0 { 65536 } else { content };
    let interior = matches!(kind, 2 | 5);
    let array = header + if interior { 12 } else { 8 };
    if array + 2 * count > size || content > size || (count != 0 && content < array + 2 * count) {
        return None;
    }
    let right = if interior {
        Some(be32(page, header + 8)?)
    } else {
        None
    };
    if right.is_some_and(|right| right as u64 * size as u64 > data.len() as u64 + size as u64) {
        return None;
    }
    let mut cells = Vec::with_capacity(count);
    for i in 0..count {
        let mut cursor = be16(page, array + 2 * i)? as usize;
        if cursor < content || cursor >= usable {
            return None;
        }
        cells.push(match kind {
            2 => SqliteCell::Child(be32(page, cursor)?, None),
            5 => {
                let child = be32(page, cursor)?;
                cursor += 4;
                SqliteCell::Child(child, Some(varint(page, &mut cursor)?))
            }
            13 => row(page, usable, cursor)?,
            _ => SqliteCell::Index,
        });
    }
    let body = if content >= usable {
        &[]
    } else {
        page.get(content..usable)?
    };
    Some((SqlitePage { kind, cells, right }, body))
}

pub fn sqlite_page<E>(
    data: &[u8],
    no: usize,
    size: usize,
    usable: usize,
    threshold: (f64, f64),
    mut printable: impl FnMut(&str) -> Result<bool, E>,
    mut random: impl FnMut(&[u8]) -> Result<bool, E>,
) -> Result<Option<SqlitePage<'_>>, E> {
    if usable < 256 || usable > size || size > 65536 {
        return Ok(None);
    }
    let Some((page, body)) = parse_page(data, no, size, usable) else {
        return Ok(None);
    };
    for cell in &page.cells {
        if let SqliteCell::Row {
            payload,
            overflow: None,
            ..
        } = cell
        {
            if sqlite_record(payload, &mut printable)?.is_none() {
                return Ok(None);
            }
        }
    }
    for start in (0..body.len().saturating_sub(63)).step_by(32) {
        let window = &body[start..start + 64];
        let flag = random_flags(window, 64, threshold, threshold)[0];
        if flag == 1 || (flag == 2 && random(window)?) {
            return Ok(None);
        }
    }
    Ok(Some(page))
}

pub fn native_sqlite_page(
    data: &[u8],
    page: usize,
    size: usize,
    usable: usize,
) -> Option<SqlitePage<'_>> {
    let threshold = (
        0.80 * (256.0 * (1.0 - (255.0_f64 / 256.0).powi(64))),
        0.85 * 6.0,
    );
    sqlite_page(
        data,
        page,
        size,
        usable,
        threshold,
        |text| Ok::<_, std::convert::Infallible>(super::text::printable(text.as_bytes())),
        |window| Ok(super::pdf::sqlite_random_window(window)),
    )
    .expect("SQLite page validation callbacks are infallible")
}

pub fn native_sqlite_record(payload: &[u8]) -> Option<Vec<SqliteValue<'_>>> {
    sqlite_record(payload, |text| {
        Ok::<_, std::convert::Infallible>(super::text::printable(text.as_bytes()))
    })
    .expect("SQLite record validation callback is infallible")
}
