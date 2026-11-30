// SPDX-License-Identifier: GPL-3.0-or-later
//! MS-OXRTFCP compressed RTF stream.
use super::{invalid, u32_at};
use std::io;

const LZFU: u32 = 0x7546_5a4c;
const MELA: u32 = 0x414c_454d;
const INITIAL: &[u8; 207] = b"{\\rtf1\\ansi\\mac\\deff0\\deftab720{\\fonttbl;}{\\f0\\fnil \\froman \\fswiss \\fmodern \\fscript \
    \\fdecor MS Sans SerifSymbolArialTimes New RomanCourier{\\colortbl\\red0\\green0\\blue0\r\n\
    \\par \\pard\\plain\\f0\\fs20\\b\\i\\u\\tab\\tx";

pub fn decompress_rtf(data: &[u8], check_crc: bool) -> io::Result<Vec<u8>> {
    if data.len() < 16 {
        return Err(invalid("short header"));
    }
    let compressed_size = u32_at(data, 0)? as usize;
    let raw_size = u32_at(data, 4)? as usize;
    match u32_at(data, 8)? {
        MELA => return Ok(data[16..16 + raw_size.min(data.len() - 16)].to_vec()),
        LZFU => (),
        _ => return Err(invalid("unknown RTF compression type")),
    }
    let body = &data[16..compressed_size.saturating_add(4).clamp(16, data.len())];
    if check_crc {
        let mut crc = crc32fast::Hasher::new_with_initial(u32::MAX);
        crc.update(body);
        if crc.finalize() ^ u32::MAX != u32_at(data, 12)? {
            return Err(invalid("CRC mismatch"));
        }
    }
    let mut dict = [0; 4096];
    dict[..INITIAL.len()].copy_from_slice(INITIAL);
    let mut write = INITIAL.len();
    let mut output = Vec::with_capacity(raw_size.min(body.len()));
    let mut stream = body.iter().copied();
    while let Some(flags) = stream.next() {
        for bit in 0..8 {
            let Some(first) = stream.next() else {
                return Ok(output);
            };
            let mut emit = |dict: &mut [u8; 4096], write: &mut usize, byte| {
                if output.len() < raw_size {
                    output.push(byte);
                }
                dict[*write] = byte;
                *write = (*write + 1) & 4095;
            };
            if flags & (1 << bit) == 0 {
                emit(&mut dict, &mut write, first);
            } else {
                let second = stream
                    .next()
                    .ok_or_else(|| invalid("truncated reference"))?;
                let reference = usize::from(u16::from_be_bytes([first, second]));
                let from = reference >> 4;
                if from == write {
                    return Ok(output);
                }
                for i in 0..(reference & 15) + 2 {
                    let byte = dict[(from + i) & 4095];
                    emit(&mut dict, &mut write, byte);
                }
            }
        }
    }
    Ok(output)
}
