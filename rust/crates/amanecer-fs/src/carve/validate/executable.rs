// SPDX-License-Identifier: GPL-3.0-or-later
use super::{be32, le16, le32, le64, Level, Reader, Verdict, MIB};
use std::io;

#[derive(Clone, Copy)]
enum Endian {
    Little,
    Big,
}
impl Endian {
    fn short(self, bytes: &[u8], at: usize) -> u16 {
        match self {
            Self::Little => le16(bytes, at),
            Self::Big => super::be16(bytes, at),
        }
    }
    fn word(self, bytes: &[u8], at: usize) -> u64 {
        u64::from(match self {
            Self::Little => le32(bytes, at),
            Self::Big => be32(bytes, at),
        })
    }
    fn long(self, bytes: &[u8], at: usize) -> u64 {
        match self {
            Self::Little => le64(bytes, at),
            Self::Big => u64::from_be_bytes(bytes[at..at + 8].try_into().expect("eight bytes")),
        }
    }
}

pub(super) fn pe(r: &mut impl Reader) -> io::Result<Option<Verdict>> {
    let h = r.bytes(0, 64)?;
    if h.len() < 64 || !h.starts_with(b"MZ") {
        return Ok(None);
    }
    let offset = u64::from(le32(&h, 60));
    if !(64..1 << 16).contains(&offset) {
        return Ok(None);
    }
    let header = r.bytes(offset, 24 + 240)?;
    if header.len() < 24 || !header.starts_with(b"PE\0\0") {
        return Ok(None);
    }
    let sections = usize::from(le16(&header, 6));
    let count = usize::from(le16(&header, 20));
    if !(1..=96).contains(&sections) || !(112..=240).contains(&count) || header.len() < 24 + count {
        return Ok(None);
    }
    let optional = &header[24..24 + count];
    let directory = match le16(optional, 0) {
        0x10b => 96,
        0x20b => 112,
        _ => return Ok(None),
    };
    let mut end = u64::from(le32(optional, 60));
    if le32(optional, directory - 4) > 4 && optional.len() >= directory + 40 {
        let (start, length) = (
            u64::from(le32(optional, directory + 32)),
            u64::from(le32(optional, directory + 36)),
        );
        if start > 0 && length > 0 {
            end = end.max(start + length);
        }
    }
    let data = r.bytes(offset + 24 + count as u64, sections * 40)?;
    if data.len() < sections * 40 {
        return Ok(Some(Verdict::partial(offset, offset, "exe")));
    }
    for row in data.as_chunks::<40>().0 {
        let length = u64::from(le32(row, 16));
        if length > 0 {
            end = end.max(u64::from(le32(row, 20)) + length);
        }
    }
    let kind = if le16(&header, 22) & 0x2000 != 0 {
        "dll"
    } else {
        "exe"
    };
    if end > r.limit() || end > 1 << 32 {
        return Ok(Some(Verdict::partial(offset, r.limit(), kind)));
    }
    let want = le32(optional, 64);
    if want == 0 || end > 64 * MIB {
        return Ok(Some(Verdict::structure(end, kind)));
    }
    let checksum_at = offset + 24 + 64;
    let mut sum = 0u32;
    let mut bytes = vec![0; MIB as usize];
    let mut pos = 0;
    while pos < end {
        let count = (end - pos).min(MIB) as usize;
        if r.read(pos, &mut bytes[..count])? != count {
            return Ok(Some(Verdict::partial(offset, end, kind)));
        }
        let (pairs, pad) = bytes[..count].as_chunks::<2>();
        for (index, &word) in pairs.iter().enumerate() {
            let at = pos + (index * 2) as u64;
            if at != checksum_at && at != checksum_at + 2 {
                sum += u32::from(u16::from_le_bytes(word));
                sum = (sum & 0xffff) + (sum >> 16);
            }
        }
        if let Some(&tail) = pad.first() {
            sum += u32::from(tail);
            sum = (sum & 0xffff) + (sum >> 16);
        }
        pos += count as u64;
    }
    sum = (sum & 0xffff) + (sum >> 16);
    Ok(Some(if sum + end as u32 == want {
        Verdict::new(end, Level::Checked, kind)
    } else {
        Verdict::partial(offset, end, kind)
    }))
}

pub(super) fn elf(r: &mut impl Reader) -> io::Result<Option<Verdict>> {
    let h = r.bytes(0, 64)?;
    if h.len() < 52 || !h.starts_with(b"\x7fELF") || h[6] != 1 {
        return Ok(None);
    }
    let order = match h[5] {
        1 => Endian::Little,
        2 => Endian::Big,
        _ => return Ok(None),
    };
    let (phoff, shoff, pointer, header) = match h[4] {
        1 => (order.word(&h, 28), order.word(&h, 32), 42, 52),
        2 if h.len() >= 64 => (order.long(&h, 32), order.long(&h, 40), 54, 64),
        _ => return Ok(None),
    };
    let phsize = usize::from(order.short(&h, pointer));
    let phn = usize::from(order.short(&h, pointer + 2));
    let shsize = usize::from(order.short(&h, pointer + 4));
    let shn = usize::from(order.short(&h, pointer + 6));
    if phn > 4096
        || shn > 65000
        || (phn != 0 && !matches!(phsize, 32 | 56))
        || (shn != 0 && !matches!(shsize, 40 | 64))
    {
        return Ok(None);
    }
    let mut end = (header as u64)
        .max(phoff.saturating_add((phn * phsize) as u64))
        .max(shoff.saturating_add((shn * shsize) as u64));
    if phn != 0 {
        let data = r.bytes(phoff, phn * phsize)?;
        if data.len() == phn * phsize {
            for row in data.chunks_exact(phsize) {
                let (offset, size) = if header == 52 {
                    (order.word(row, 4), order.word(row, 16))
                } else if phsize >= 40 {
                    (order.long(row, 8), order.long(row, 32))
                } else {
                    return Ok(None);
                };
                end = end.max(offset.saturating_add(size));
            }
        }
    }
    if shn != 0 {
        let data = r.bytes(shoff, shn * shsize)?;
        if data.len() == shn * shsize {
            for row in data.chunks_exact(shsize) {
                if order.word(row, 4) == 8 {
                    continue;
                }
                let (offset, length) = if header == 52 {
                    (order.word(row, 16), order.word(row, 20))
                } else {
                    (order.long(row, 24), order.long(row, 32))
                };
                end = end.max(offset.saturating_add(length));
            }
        }
    }
    Ok(Some(if end > r.limit().min(1 << 34) {
        Verdict::partial(64, r.limit(), "elf")
    } else {
        Verdict::structure(end, "elf")
    }))
}

pub(super) fn macho(r: &mut impl Reader) -> io::Result<Option<Verdict>> {
    let h = r.bytes(0, 32)?;
    if h.len() < 28 {
        return Ok(None);
    }
    let magic = &h[..4];
    if magic == b"\xca\xfe\xba\xbe" {
        let count = be32(&h, 4) as usize;
        if !(1..=16).contains(&count) {
            return Ok(None);
        }
        let data = r.bytes(8, count * 20)?;
        if data.len() != count * 20 {
            return Ok(None);
        }
        let end = data
            .as_chunks::<20>()
            .0
            .iter()
            .map(|row| u64::from(be32(row, 8)) + u64::from(be32(row, 12)))
            .fold((8 + 20 * count) as u64, u64::max);
        return Ok(Some(if end <= r.limit() {
            Verdict::structure(end, "macho")
        } else {
            Verdict::partial(8, r.limit(), "macho")
        }));
    }
    let order = match magic {
        b"\xcf\xfa\xed\xfe" | b"\xce\xfa\xed\xfe" => Endian::Little,
        b"\xfe\xed\xfa\xce" | b"\xfe\xed\xfa\xcf" => Endian::Big,
        _ => return Ok(None),
    };
    let is64 = matches!(magic, b"\xcf\xfa\xed\xfe" | b"\xfe\xed\xfa\xcf");
    let header = if is64 { 32 } else { 28 };
    let (count, size) = (order.word(&h, 16), order.word(&h, 20));
    if !(1..4096).contains(&count) || size > MIB {
        return Ok(None);
    }
    let data = r.bytes(header, size as usize)?;
    let mut end = header + size;
    let mut pos = 0u64;
    for _ in 0..count {
        let row = data.get(pos as usize..).unwrap_or_default();
        if row.len() < 8 {
            return Ok(Some(Verdict::partial(header, header + pos, "macho")));
        }
        let (command, width) = (order.word(row, 0), order.word(row, 4));
        if width < 8 {
            return Ok(Some(Verdict::partial(header, header + pos, "macho")));
        }
        match command {
            0x19 if row.len() >= 56 => {
                end = end.max(order.long(row, 40).saturating_add(order.long(row, 48)))
            }
            1 if row.len() >= 40 => end = end.max(order.word(row, 32) + order.word(row, 36)),
            2 if row.len() >= 24 => {
                let symbols = order.word(row, 8) + order.word(row, 12) * if is64 { 16 } else { 12 };
                end = end
                    .max(symbols)
                    .max(order.word(row, 16) + order.word(row, 20));
            }
            0x1d | 0x1e | 0x26 | 0x29 | 0x2b | 0x80000033 | 0x80000034 if row.len() >= 16 => {
                end = end.max(order.word(row, 8) + order.word(row, 12));
            }
            _ => {}
        }
        pos += width;
    }
    Ok(Some(if end <= r.limit() {
        Verdict::structure(end, "macho")
    } else {
        Verdict::partial(header, r.limit(), "macho")
    }))
}
