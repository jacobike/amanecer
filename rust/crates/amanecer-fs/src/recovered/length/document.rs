// SPDX-License-Identifier: GPL-3.0-or-later
use super::{fetch, read_at, Endian, Length};
use regex::bytes::Regex;
use std::{
    io::{Read, Seek},
    sync::LazyLock,
};

static STARTXREF: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?-u:startxref\s+([0-9]{1,12})\s+%%EOF)").expect("constant pattern")
});
static OBJECT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?-u:^([0-9]+)\s+[0-9]+\s+obj)").expect("constant pattern"));
static XREF: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?-u:(?:^|[\r\n])xref\s+([0-9]+)\s+([0-9]+)\s+)").expect("constant pattern")
});

pub(super) fn pdf(file: &mut (impl Read + Seek), size: u64) -> Length {
    let head = read_at(file, 0, size, 1024)?;
    if !head.starts_with(b"%PDF-") {
        return Ok(None);
    }
    let linear = linearized_length(&head);
    if linear != 0 && linear <= size {
        let start = linear.saturating_sub(64);
        if trailer_closes(
            &read_at(file, start, size, (linear - start) as usize)?,
            linear,
        ) {
            return Ok(Some(linear));
        }
    }
    let mut pos = 0;
    let mut trailer = None;
    'chunks: while pos < size {
        let window = read_at(file, pos, size, 4 << 20)?;
        let next_pdf = window
            .windows(5)
            .enumerate()
            .find(|&(at, marker)| {
                let absolute = pos + at as u64;
                absolute > 0 && absolute.is_multiple_of(512) && marker == b"%PDF-"
            })
            .map(|(at, _)| at);
        let data = &window[..next_pdf.unwrap_or(window.len())];
        for entry in STARTXREF.captures_iter(data) {
            let field = entry.get(0).expect("match has whole group");
            let offset = decimal(&entry[1]).expect("bounded decimal digits");
            if offset >= pos + field.start() as u64 {
                continue;
            }
            let target = read_at(file, offset, size, 32)?;
            if !target.starts_with(b"xref") && !OBJECT.is_match(&target) {
                continue;
            }
            let mut end = pos + field.end() as u64;
            let tail = read_at(file, end, size, 2)?;
            end += if tail == b"\r\n" {
                2
            } else {
                u64::from(matches!(tail.first(), Some(b'\r' | b'\n')))
            };
            trailer = Some((end, offset));
            let next = read_at(file, end, size, 64)?;
            let start = next
                .iter()
                .position(|&byte| !matches!(byte, b'\r' | b'\n' | b'\t' | b' ' | 0))
                .unwrap_or(next.len());
            let next = &next[start..];
            if !next.starts_with(b"xref") && !next.starts_with(b"%") && !OBJECT.is_match(next) {
                break 'chunks;
            }
        }
        if next_pdf.is_some()
            || trailer.is_some_and(|(end, _)| end.saturating_add(64) < pos + data.len() as u64)
        {
            break;
        }
        pos += if data.len() > 64 {
            data.len() - 64
        } else {
            data.len()
        } as u64;
    }
    let Some((end, last_xref)) = trailer else {
        return Ok(None);
    };
    if linear != 0 && end > linear && (end - linear).is_multiple_of(512) {
        return Ok(None);
    }
    let indexes = if end <= 64 << 20 {
        read_at(file, 0, size, end as usize)?
    } else {
        read_at(file, last_xref, size, 1 << 16)?
    };
    let mut checked = 0;
    for entry in XREF.captures_iter(&indexes) {
        let count = decimal(&entry[2]).unwrap_or(u64::MAX).min(5000);
        let base = entry.get(0).expect("match has whole group").end();
        for i in 0..count {
            let pos = base + 20 * i as usize;
            let Some(row) = indexes.get(pos..pos + 18) else {
                break;
            };
            let Some(offset) = decimal(&row[..10]) else {
                break;
            };
            if row[17] != b'n' {
                continue;
            }
            let object = read_at(file, offset, size, 24)?;
            let expected = decimal(&entry[1])
                .and_then(|first| first.checked_add(i))
                .map(|n| n.to_string());
            if !expected.as_ref().is_some_and(|number| {
                OBJECT
                    .captures(&object)
                    .is_some_and(|matched| &matched[1] == number.as_bytes())
            }) {
                return Ok(None);
            }
            checked += 1;
            if checked > 20000 {
                break;
            }
        }
    }
    Ok(Some(end))
}

fn decimal(bytes: &[u8]) -> Option<u64> {
    if bytes.is_empty() {
        return None;
    }
    bytes.iter().try_fold(0u64, |value, &byte| {
        if !byte.is_ascii_digit() {
            return None;
        }
        value.checked_mul(10)?.checked_add(u64::from(byte - b'0'))
    })
}

/// ISO 32000-1 7.2.2, table 1: the white-space characters.
fn pdf_space(byte: u8) -> bool {
    matches!(byte, 0 | b'\t' | b'\n' | 0x0c | b'\r' | b' ')
}

/// The file length a linearized PDF states, or 0. ISO 32000-1 Annex F.
///
/// F.3.2 (and F.2): the linearization parameter dictionary is the first object after the header,
/// a direct dictionary inside an indirect object (7.3.10: `N G obj`), and lies wholly within the
/// first 1024 bytes; all its values are direct. Table F.1: `/Linearized` is a version number and
/// `/L` the length of the whole file in bytes.
///
/// The dictionary is read token by token (7.2: white space, comments, names, numbers, arrays). A
/// string, a nested dictionary, a dictionary that does not close within the 1024 bytes, or an
/// `/L` that is not 1 to 19 digits gives 0.
pub(crate) fn linearized_length(head: &[u8]) -> u64 {
    let b = &head[..head.len().min(1024)];
    if !b.starts_with(b"%PDF-") {
        return 0;
    }
    // White space and comments (7.2.2, 7.2.3).
    let skip = |mut i: usize| {
        while let Some(&byte) = b.get(i) {
            if pdf_space(byte) {
                i += 1;
            } else if byte == b'%' {
                while b.get(i).is_some_and(|byte| !matches!(byte, b'\r' | b'\n')) {
                    i += 1;
                }
            } else {
                break;
            }
        }
        i
    };
    // End of a run of regular characters (7.2.2, table 2 lists the delimiters).
    let word = |mut i: usize| {
        while b
            .get(i)
            .is_some_and(|&byte| !pdf_space(byte) && !b"()<>[]{}/%".contains(&byte))
        {
            i += 1;
        }
        i
    };
    let digits = |text: &[u8]| !text.is_empty() && text.iter().all(u8::is_ascii_digit);
    let mut i = skip(0);
    for _ in 0..2 {
        let j = word(i);
        if !digits(&b[i..j]) {
            return 0;
        }
        i = skip(j);
    }
    let j = word(i);
    if &b[i..j] != b"obj" {
        return 0;
    }
    i = skip(j);
    if !b[i..].starts_with(b"<<") {
        return 0;
    }
    i += 2;
    let mut key: &[u8] = b"";
    let (mut depth, mut length, mut linear) = (0u32, 0u64, false);
    loop {
        i = skip(i);
        let Some(&byte) = b.get(i) else {
            return 0;
        };
        if b[i..].starts_with(b">>") {
            return if linear && depth == 0 { length } else { 0 };
        }
        match byte {
            b'/' => {
                let j = word(i + 1);
                key = if depth == 0 { &b[i + 1..j] } else { b"" };
                i = j;
            }
            b'[' => {
                depth += 1;
                key = b"";
                i += 1;
            }
            b']' => {
                if depth == 0 {
                    return 0;
                }
                depth -= 1;
                i += 1;
            }
            _ => {
                let j = word(i);
                if j == i {
                    return 0;
                }
                if key == b"Linearized" {
                    linear = true;
                } else if key == b"L" && length == 0 {
                    if !digits(&b[i..j]) || j - i > 19 {
                        return 0;
                    }
                    length = decimal(&b[i..j]).expect("at most 19 digits");
                }
                key = b"";
                i = j;
            }
        }
    }
}

/// True when `tail`, the bytes that end at offset `length`, end a PDF file. ISO 32000-1 7.5.5:
/// the last line holds only `%%EOF` (one end-of-line marker may follow it), and the two lines
/// before it hold the keyword `startxref` and the byte offset of a cross-reference section. That
/// offset lies inside the file, so it is below `length`.
pub(crate) fn trailer_closes(tail: &[u8], length: u64) -> bool {
    let tail = tail
        .strip_suffix(b"\r\n")
        .or_else(|| tail.strip_suffix(b"\r"))
        .or_else(|| tail.strip_suffix(b"\n"))
        .unwrap_or(tail);
    let Some(rest) = tail.strip_suffix(b"%%EOF") else {
        return false;
    };
    let trim = |text: &[u8], keep: fn(u8) -> bool| {
        text.iter()
            .rposition(|&byte| !keep(byte))
            .map_or(0, |at| at + 1)
    };
    let number_end = trim(rest, pdf_space);
    let number_start = trim(&rest[..number_end], |byte| byte.is_ascii_digit());
    let keyword_end = trim(&rest[..number_start], pdf_space);
    if number_end == rest.len()
        || number_start == number_end
        || number_end - number_start > 19
        || keyword_end == number_start
    {
        return false;
    }
    rest[..keyword_end].ends_with(b"startxref")
        && decimal(&rest[number_start..number_end]).is_some_and(|offset| offset < length)
}

pub(super) fn ole(file: &mut (impl Read + Seek), size: u64) -> Length {
    const RESERVED: u32 = 0xffff_fffa;
    const FREE: u32 = 0xffff_ffff;
    const FAT: u32 = 0xffff_fffd;
    const ROOT: &[u8] = b"R\0o\0o\0t\0 \0E\0n\0t\0r\0y\0\0\0";
    let Some(head) = fetch::<512>(file, 0, size)? else {
        return Ok(None);
    };
    let order = Endian::Little;
    let shift = order.u16(&head, 30);
    if &head[..8] != b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
        || order.u16(&head, 28) != 0xfffe
        || !matches!(shift, 9 | 12)
    {
        return Ok(None);
    }
    let sector_size = 1u64 << shift;
    let sector = |id| (u64::from(id) + 1) * sector_size;
    let count = order.u32(&head, 44) as usize;
    if !(1..=1 << 20).contains(&count) {
        return Ok(None);
    }
    let mut difat: Vec<_> = head[76..]
        .as_chunks::<4>()
        .0
        .iter()
        .copied()
        .map(u32::from_le_bytes)
        .collect();
    let mut next = order.u32(&head, 68);
    for _ in 0..1 << 16 {
        if difat.len() >= count || next >= RESERVED {
            break;
        }
        let table = read_at(file, sector(next), size, sector_size as usize)?;
        if table.len() as u64 != sector_size {
            return Ok(None);
        }
        let end = table.len() - 4;
        difat.extend(
            table[..end]
                .as_chunks::<4>()
                .0
                .iter()
                .copied()
                .map(u32::from_le_bytes),
        );
        next = order.u32(&table, end);
    }
    if difat.len() < count || difat[..count].iter().any(|&id| id >= RESERVED) {
        return Ok(None);
    }
    let entries = sector_size as usize / 4;
    let mut end = sector_size;
    for (page, &id) in difat[..count].iter().enumerate() {
        let table = read_at(file, sector(id), size, sector_size as usize)?;
        if table.len() as u64 != sector_size {
            return Ok(None);
        }
        if let Some(last) = table
            .as_chunks::<4>()
            .0
            .iter()
            .rposition(|&row| u32::from_le_bytes(row) != FREE)
        {
            end = ((page * entries + last) as u64 + 2) * sector_size;
        }
        let index = id as usize;
        if index >= entries * count {
            return Ok(None);
        }
        let target = sector(difat[index / entries]) + (4 * (index % entries)) as u64;
        if fetch::<4>(file, target, size)?.map(u32::from_le_bytes) != Some(FAT) {
            return Ok(None);
        }
    }
    if end > size {
        return Ok(None);
    }
    let mut current = order.u32(&head, 48) as usize;
    for _ in 0..4096 {
        if current >= entries * count {
            break;
        }
        let data = read_at(file, sector(current as u32), size, sector_size as usize)?;
        for row in data.chunks(128) {
            if row.len() >= 66 {
                let len = usize::from(order.u16(row, 64));
                if (2..=64).contains(&len) {
                    return Ok((row[..len - 2] == ROOT[..ROOT.len() - 2]).then_some(end));
                }
            }
        }
        let target = sector(difat[current / entries]) + (4 * (current % entries)) as u64;
        let Some(raw) = fetch::<4>(file, target, size)? else {
            break;
        };
        current = u32::from_le_bytes(raw) as usize;
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn linearized_length_cases() {
        let lin = |dictionary: &str| {
            linearized_length(format!("%PDF-1.4\n%\u{e2}\u{e3}\n{dictionary}").as_bytes())
        };
        assert_eq!(lin("1 0 obj<</Linearized 1/L 0000012345>>endobj"), 12345);
        assert_eq!(
            lin("43 0 obj\r<< /Linearized 1.0 /O 45 /H [ 1 2 ] /L 987 /E 5 /N 1 /T 6 >>\rendobj"),
            987
        );
        assert_eq!(lin("% note\n7 0 obj <</L 55 % length\n/Linearized 1>>"), 55);
        assert_eq!(
            lin("1 0 obj<</Linearized 1/L 9999999999999999999>>"),
            9_999_999_999_999_999_999
        );
        // 40 digits, no /L, no /Linearized, /L inside an array, /Length, a sign, a fraction
        assert_eq!(
            lin(&format!("1 0 obj<</Linearized 1/L {}>>", "1".repeat(40))),
            0
        );
        assert_eq!(
            lin(&format!("1 0 obj<</Linearized 1/L {}>>", "0".repeat(20))),
            0
        );
        assert_eq!(lin("1 0 obj<</Linearized 1/N 3>>"), 0);
        assert_eq!(lin("1 0 obj<</L 500/N 3>>"), 0);
        assert_eq!(lin("1 0 obj<</Linearized 1/H [/L 500]>>"), 0);
        assert_eq!(lin("1 0 obj<</Linearized 1/Length 500>>"), 0);
        assert_eq!(lin("1 0 obj<</Linearized 1/L -500>>"), 0);
        assert_eq!(lin("1 0 obj<</Linearized 1/L 500.0>>"), 0);
        // not the first object, not closed, a string, a nested dictionary, a stray bracket
        assert_eq!(
            lin("1 0 obj<</Type/Catalog>>endobj 2 0 obj<</Linearized 1/L 500>>"),
            0
        );
        assert_eq!(lin("1 0 obj<</Linearized 1/L 500"), 0);
        assert_eq!(lin("1 0 obj<</Linearized 1/L 500/S (text)>>"), 0);
        assert_eq!(lin("1 0 obj<</Linearized 1/L 500/D <</A 1>> >>"), 0);
        assert_eq!(lin("1 0 obj<</Linearized 1/L 500 ] >>"), 0);
        assert_eq!(lin("1 0 obj[/Linearized 1/L 500]"), 0);
        assert_eq!(lin("1 0obj<</Linearized 1/L 500>>"), 0);
        assert_eq!(lin("x 0 obj<</Linearized 1/L 500>>"), 0);
        assert_eq!(linearized_length(b"1 0 obj<</Linearized 1/L 500>>"), 0);
        assert_eq!(linearized_length(b""), 0);
        // the dictionary closes past byte 1024
        let late = format!("1 0 obj<</Linearized 1/L 500{}>>", " ".repeat(1024));
        assert_eq!(lin(&late), 0);
    }

    #[test]
    fn trailer_closes_cases() {
        assert!(trailer_closes(b"startxref\n116\n%%EOF\n", 500));
        assert!(trailer_closes(b">>\r\nstartxref\r\n0\r\n%%EOF\r\n", 500));
        assert!(trailer_closes(b"startxref 499 %%EOF", 500));
        assert!(!trailer_closes(b"startxref\n500\n%%EOF\n", 500));
        assert!(!trailer_closes(b"startxref\n116\n%%EOF\n\n", 500));
        assert!(!trailer_closes(b"startxref\n116\n%%EOF \n", 500));
        assert!(!trailer_closes(b"startxref\n116%%EOF\n", 500));
        assert!(!trailer_closes(b"startxref116\n%%EOF\n", 500));
        assert!(!trailer_closes(b"startxref\n\n%%EOF\n", 500));
        assert!(!trailer_closes(b"xref\n116\n%%EOF\n", 500));
        assert!(!trailer_closes(b"116\n%%EOF\n", 500));
        assert!(!trailer_closes(b"%%EOF\n", 500));
        assert!(!trailer_closes(b"EOF", 500));
        assert!(!trailer_closes(b"", 500));
        assert!(!trailer_closes(
            b"startxref\n1111111111111111111111111111111111111111\n%%EOF\n",
            u64::MAX
        ));
    }
}
