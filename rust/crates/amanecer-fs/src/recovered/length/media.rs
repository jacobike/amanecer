// SPDX-License-Identifier: GPL-3.0-or-later
use super::{fetch, read_at, Endian, Length};
use std::io::{Read, Seek};

pub(super) fn bmff(file: &mut (impl Read + Seek), size: u64) -> Length {
    let Some(head) = fetch::<16>(file, 0, size)? else {
        return Ok(None);
    };
    if &head[4..8] != b"ftyp" {
        return Ok(None);
    }
    let required = if matches!(
        &head[8..12],
        b"heic" | b"heix" | b"mif1" | b"msf1" | b"heim" | b"heis" | b"hevc" | b"avif"
    ) {
        b"meta"
    } else {
        b"moov"
    };
    let mut pos = 0;
    let mut seen = false;
    while let Some(header) = fetch::<8>(file, pos, size)? {
        let kind = &header[4..8];
        if !matches!(
            kind,
            b"ftyp"
                | b"moov"
                | b"mdat"
                | b"free"
                | b"skip"
                | b"wide"
                | b"uuid"
                | b"meta"
                | b"pnot"
                | b"pdin"
                | b"moof"
                | b"mfra"
                | b"sidx"
                | b"styp"
                | b"emsg"
                | b"prft"
                | b"PICT"
                | b"junk"
                | b"iinf"
                | b"jp2h"
                | b"idat"
                | b"iloc"
                | b"ssix"
                | b"beam"
        ) {
            break;
        }
        let length = match Endian::Big.u32(&header, 0) {
            0 => return Ok(None),
            1 => {
                let Some(raw) = fetch::<8>(file, pos + 8, size)? else {
                    return Ok(None);
                };
                u64::from_be_bytes(raw)
            }
            length => u64::from(length),
        };
        if length < 8 {
            break;
        }
        seen |= kind == required;
        if length > size - pos {
            return Ok(None);
        }
        pos += length;
    }
    Ok(seen.then_some(pos))
}

pub(super) fn ebml(file: &mut (impl Read + Seek), size: u64) -> Length {
    let head = read_at(file, 0, size, 64)?;
    if !head.starts_with(b"\x1a\x45\xdf\xa3") {
        return Ok(None);
    }
    let Some((header_size, n, _)) = vint(&head[4..]) else {
        return Ok(None);
    };
    if header_size > 4096 {
        return Ok(None);
    }
    let segment = 4 + n + header_size;
    let head = read_at(file, segment, size, 16)?;
    if !head.starts_with(b"\x18\x53\x80\x67") {
        return Ok(None);
    }
    let Some((segment_size, n, false)) = vint(&head[4..]) else {
        return Ok(None);
    };
    let end = segment + 4 + n + segment_size;
    Ok((end <= size).then_some(end))
}

fn vint(bytes: &[u8]) -> Option<(u64, u64, bool)> {
    let n = bytes.first()?.leading_zeros() + 1;
    if n > 8 || bytes.len() < n as usize {
        return None;
    }
    let mut value = u64::from(u16::from(bytes[0]) & (0xffu16 >> n));
    for &byte in &bytes[1..n as usize] {
        value = (value << 8) | u64::from(byte);
    }
    Some((value, u64::from(n), value == (1 << (7 * n)) - 1))
}

pub(super) fn mp3(file: &mut (impl Read + Seek), size: u64) -> Length {
    let head = read_at(file, 0, size, 10)?;
    let mut offset = 0;
    if head.starts_with(b"ID3") {
        if head.len() < 10 || head[6..10].iter().any(|byte| byte & 0x80 != 0) {
            return Ok(None);
        }
        let tag = head[6..10]
            .iter()
            .fold(0u64, |total, &byte| (total << 7) | u64::from(byte));
        offset = 10 + tag + if head[5] & 0x10 != 0 { 10 } else { 0 };
    }
    let mut frames = 0usize;
    while let Some(frame) = fetch::<4>(file, offset, size)? {
        let Some(len) = mpeg_frame(frame).filter(|&len| len >= 21) else {
            break;
        };
        if len > size - offset {
            return Ok(None);
        }
        offset += len;
        frames += 1;
    }
    if frames < 8 {
        return Ok(None);
    }
    if fetch::<3>(file, offset, size)? == Some(*b"TAG") {
        offset = offset.saturating_add(128);
    }
    Ok(Some(offset))
}

pub(crate) fn mpeg_frame(header: [u8; 4]) -> Option<u64> {
    const MPEG1_LAYER1: [u64; 14] = [
        32, 64, 96, 128, 160, 192, 224, 256, 288, 320, 352, 384, 416, 448,
    ];
    const MPEG1_LAYER2: [u64; 14] = [
        32, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320, 384,
    ];
    const MPEG1_LAYER3: [u64; 14] = [
        32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320,
    ];
    const MPEG2_LAYER1: [u64; 14] = [
        32, 48, 56, 64, 80, 96, 112, 128, 144, 160, 176, 192, 224, 256,
    ];
    const MPEG2_OTHER: [u64; 14] = [8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160];
    let [0xff, second, third, _] = header else {
        return None;
    };
    if second & 0xe0 != 0xe0 {
        return None;
    }
    let version = (second >> 3) & 3;
    let layer = (second >> 1) & 3;
    let bitrate = (third >> 4).checked_sub(1)? as usize;
    let rate = ((third >> 2) & 3) as usize;
    let pad = u64::from((third >> 1) & 1);
    let table = match (version, layer) {
        (1, _) | (_, 0) => return None,
        (3, 3) => MPEG1_LAYER1,
        (3, 2) => MPEG1_LAYER2,
        (3, 1) => MPEG1_LAYER3,
        (_, 3) => MPEG2_LAYER1,
        _ => MPEG2_OTHER,
    };
    let source_rate = match version {
        3 => [44100, 48000, 32000],
        2 => [22050, 24000, 16000],
        _ => [11025, 12000, 8000],
    };
    let br = table.get(bitrate)? * 1000;
    let sr = source_rate.get(rate)?;
    let size = match layer {
        3 => (12 * br / sr + pad) * 4,
        1 if version != 3 => 72 * br / sr + pad,
        _ => 144 * br / sr + pad,
    };
    Some(size)
}

pub(super) fn flac(file: &mut (impl Read + Seek), size: u64) -> Length {
    if fetch::<4>(file, 0, size)? != Some(*b"fLaC") {
        return Ok(None);
    }
    let mut offset = 4;
    let mut last = false;
    for _ in 0..1024 {
        let Some([kind, a, b, c]) = fetch::<4>(file, offset, size)? else {
            return Ok(None);
        };
        offset += 4 + u64::from(u32::from_be_bytes([0, a, b, c]));
        if kind & 128 != 0 {
            last = true;
            break;
        }
    }
    if !last {
        return Ok(None);
    }
    let mut cap = 256 << 20;
    if let Some(stream) = fetch::<34>(file, 8, size)? {
        let order = Endian::Big;
        let block = u64::from(order.u16(&stream, 0));
        let packed = order.u64(&stream, 10);
        let channels = (packed >> 41 & 7) + 1;
        let sample_bits = (packed >> 36 & 31) + 1;
        let samples = packed & ((1 << 36) - 1);
        if samples != 0 && block != 0 {
            let bound = samples * channels * (sample_bits + 7) / 8
                + (samples / block + 2) * (32 + channels * 4)
                + 4096;
            cap = cap.min(bound);
        }
    }
    let data = read_at(file, offset, size, cap as usize)?;
    if !flac_header(&data[..data.len().min(16)]) {
        return Ok(None);
    }
    let mut start = 0;
    let mut shortest = None::<usize>;
    let mut longest = None::<usize>;
    loop {
        let mut next = start + 2;
        let mut crc = 0;
        let mut checked = start;
        let mut boundary = None;
        while next < data.len() {
            let Some(delta) = data[next..].iter().position(|&byte| byte == 0xff) else {
                break;
            };
            next += delta;
            if next + 1 >= data.len() {
                break;
            }
            if data[next + 1] & 0xfe == 0xf8
                && next - 2 >= checked
                && flac_header(&data[next..(next + 16).min(data.len())])
            {
                crc = crc16(&data[checked..next - 2], crc);
                checked = next - 2;
                if crc == Endian::Big.u16(&data, next - 2) {
                    boundary = Some(next);
                    break;
                }
            }
            next += 1;
        }
        if let Some(next) = boundary {
            let frame = next - start;
            shortest = Some(shortest.map_or(frame, |size| size.min(frame)));
            longest = Some(longest.map_or(frame, |size| size.max(frame)));
            start = next;
        } else {
            let from = (start + shortest.map_or(8, |size| (size / 2).max(8))).min(data.len());
            let to = (start + longest.map_or(1 << 16, |size| 2 * size)).min(data.len());
            let mut crc = crc16(&data[start..from], 0);
            for (position, byte) in data.iter().enumerate().take(to).skip(from) {
                crc = crc16(std::slice::from_ref(byte), crc);
                if crc == 0 {
                    return Ok(Some(offset + position as u64 + 1));
                }
            }
            return Ok(None);
        }
    }
}

pub(crate) fn flac_header(data: &[u8]) -> bool {
    if data.len() < 6
        || data[0] != 0xff
        || data[1] & 0xfe != 0xf8
        || data[2] >> 4 == 0
        || data[2] & 0x0f == 15
        || data[3] & 1 != 0
        || data[3] >> 4 >= 11
        || data[3] >> 1 & 7 == 3
    {
        return false;
    }
    let number = data[4].leading_ones().min(7) as usize;
    if number == 1 {
        return false;
    }
    let block = match data[2] >> 4 {
        6 => 1,
        7 => 2,
        _ => 0,
    };
    let rate = match data[2] & 15 {
        12 => 1,
        13 | 14 => 2,
        _ => 0,
    };
    let fields = 4 + number.max(1) + block + rate;
    let Some(&expected) = data.get(fields) else {
        return false;
    };
    let crc = data[..fields].iter().fold(0u8, |crc, &byte| {
        (0..8).fold(crc ^ byte, |value, _| {
            (value << 1) ^ if value & 0x80 != 0 { 7 } else { 0 }
        })
    });
    crc == expected
}

pub(crate) fn crc16(bytes: &[u8], crc: u16) -> u16 {
    const TABLE: [u16; 256] = {
        let mut table = [0; 256];
        let mut i = 0;
        while i < table.len() {
            let mut value = (i as u16) << 8;
            let mut bit = 0;
            while bit < 8 {
                value = (value << 1) ^ if value & 0x8000 != 0 { 0x8005 } else { 0 };
                bit += 1;
            }
            table[i] = value;
            i += 1;
        }
        table
    };
    bytes.iter().fold(crc, |crc, &byte| {
        (crc << 8) ^ TABLE[usize::from((crc >> 8) as u8 ^ byte)]
    })
}
