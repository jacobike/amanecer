// SPDX-License-Identifier: GPL-3.0-or-later
use super::fraction;

const EOI: [u8; 2] = [0xff, 0xd9];
const MARGIN: usize = 8192;

#[derive(Default)]
pub struct JpegReport {
    pub fraction: f64,
    pub scan_bytes_kept: Option<usize>,
    pub logical_end: Option<usize>,
    pub reason: Option<String>,
    pub note: Option<&'static str>,
}

fn header(data: &[u8]) -> Result<(usize, bool), String> {
    if !data.starts_with(&[0xff, 0xd8, 0xff]) {
        return Err("SOI/first marker unreadable".into());
    }
    let mut pos = 2;
    let mut restart = false;
    while let Some(segment) = data.get(pos..).and_then(|tail| tail.first_chunk::<4>()) {
        let [prefix, marker, len_hi, len_lo] = *segment;
        if prefix != 0xff {
            return Err(format!("marker structure broken at {pos}"));
        }
        if marker == 0xff {
            pos += 1;
            continue;
        }
        let length = usize::from(u16::from_be_bytes([len_hi, len_lo]));
        if length < 2 {
            return Err(format!("bad segment length at {pos}"));
        }
        if !matches!(marker, 0xc0..=0xcf | 0xda | 0xdb | 0xdd | 0xe0..=0xef | 0xfe) {
            return Err(format!("unknown marker FF{marker:02X} at {pos}"));
        }
        restart |= marker == 0xdd;
        pos += 2 + length;
        if marker == 0xda {
            return Ok((pos, restart));
        }
    }
    Err("no start-of-scan segment".into())
}

pub fn jpeg(data: &[u8]) -> (Option<Vec<u8>>, JpegReport) {
    let (start, restart) = match header(data) {
        Ok(header) => header,
        Err(reason) => {
            return (
                None,
                JpegReport {
                    reason: Some(reason),
                    ..JpegReport::default()
                },
            );
        }
    };
    let mut next_restart = 0xd0;
    let mut restarts = Vec::new();
    let mut cursor = start;
    let mut damage = data.len();
    while let Some(slice) = data.get(cursor..) {
        let Some(index) = slice.iter().position(|&byte| byte == 0xff) else {
            break;
        };
        let marker = cursor + index;
        match data.get(marker + 1).copied() {
            None => break,
            Some(0x00) => cursor = marker + 2,
            Some(0xff) => cursor = marker + 1,
            Some(value) if value == next_restart => {
                next_restart = 0xd0 + (next_restart - 0xd0 + 1) % 8;
                cursor = marker + 2;
                if restart {
                    restarts.push(cursor);
                }
            }
            Some(0xd9) if marker + 2 >= data.len().saturating_sub(4096) => {
                return (
                    Some(data[..marker + 2].to_vec()),
                    JpegReport {
                        fraction: 1.0,
                        scan_bytes_kept: Some(marker - start),
                        logical_end: Some(marker + 2),
                        ..JpegReport::default()
                    },
                );
            }
            Some(_) => {
                damage = marker;
                break;
            }
        }
    }

    let stop = damage.saturating_sub(MARGIN);
    let end = if restart {
        restarts
            .into_iter()
            .rev()
            .find(|&offset| offset <= stop)
            .unwrap_or(start)
    } else {
        start.max(stop)
    };
    let mut output = data[..end.min(data.len())].to_vec();
    output.extend(EOI);
    let note = if restart {
        "scan cut before the first marker-rule violation at the last restart marker"
    } else {
        "scan cut before the first marker-rule violation"
    };
    (
        Some(output),
        JpegReport {
            fraction: fraction(end, data.len()),
            scan_bytes_kept: Some(end - start),
            note: Some(note),
            ..JpegReport::default()
        },
    )
}
