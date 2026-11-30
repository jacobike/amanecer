// SPDX-License-Identifier: GPL-3.0-or-later
//! Text damage windows and rendering shared by heuristic and exact salvage.
use amanecer_native::kernels::{random_flags, text_flags};
use regex::Regex;
use std::{convert::Infallible, io::Write, sync::LazyLock};

const WIDTH: usize = 8;
// Match the Python 3.12 reference. Python treats Other and Separator code
// points as nonprintable, except ordinary ASCII space.
static PRINTABLE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\A(?:[\t\r\n ]|[[^\p{C}\p{Z}]&&\p{Age=15.0}])*\z")
        .expect("valid Unicode printability pattern")
});

fn ascii_text(byte: u8) -> bool {
    matches!(byte, b'\t' | b'\r' | b'\n' | b' '..=b'~')
}

fn continuation(byte: u8) -> bool {
    matches!(byte, 0x80..=0xbf)
}

pub(super) fn printable(data: &[u8]) -> bool {
    data.iter().copied().all(ascii_text)
        || std::str::from_utf8(data).is_ok_and(|text| PRINTABLE.is_match(text))
}

/// Classify a detached head sample, allowing a codepoint cut at either edge.
pub fn is_text_window(data: &[u8]) -> bool {
    let lo = data
        .iter()
        .copied()
        .take(3)
        .take_while(|&byte| continuation(byte))
        .count();
    let mut hi = data.len();
    for (i, &byte) in data[lo..].iter().rev().take(4).enumerate() {
        if byte < 0x80 {
            break;
        }
        if byte >= 0xc0 {
            let width = if byte < 0xe0 {
                2
            } else if byte < 0xf0 {
                3
            } else {
                4
            };
            if i + 1 < width {
                hi -= i + 1;
            }
            break;
        }
    }
    printable(&data[lo..hi])
}

pub fn standalone_text_damage(data: &[u8]) -> Vec<(usize, usize)> {
    text_damage(data, WIDTH, WIDTH, |offset, length| {
        // The kernel returned valid non-ASCII UTF-8 in this window and its
        // overlapping codepoints. Recover those same UTF-8 boundaries.
        let mut lo = offset;
        while lo > offset.saturating_sub(3) && continuation(data[lo]) {
            lo -= 1;
        }
        let mut hi = (offset + length).min(data.len());
        while hi < (offset + length + 3).min(data.len()) && continuation(data[hi]) {
            hi += 1;
        }
        Ok::<_, Infallible>(printable(&data[lo..hi]))
    })
    .expect("text window checks are infallible")
}

/// Randomness test for the fixed 64-byte samples used in salvage.
pub fn random_text_sample(data: &[u8; 64]) -> bool {
    let threshold = (
        0.8 * (256.0 * (1.0 - (255.0_f64 / 256.0).powi(64))),
        0.85 * 6_f64,
    );
    random_flags(data, 64, threshold, threshold)[0] != 0
}

pub fn text_damage<E>(
    data: &[u8],
    granularity: usize,
    slack: usize,
    mut printable: impl FnMut(usize, usize) -> Result<bool, E>,
) -> Result<Vec<(usize, usize)>, E> {
    if granularity == 0 || granularity > isize::MAX as usize {
        return Ok(Vec::new());
    }
    let mut runs = Vec::new();
    let mut start = None;
    for (index, flag) in text_flags(data, granularity).into_iter().enumerate() {
        let offset = index * granularity;
        let damaged = flag == 0 || (flag == 2 && !printable(offset, granularity)?);
        if damaged {
            start.get_or_insert(offset);
        } else if let Some(begin) = start.take() {
            append_near(&mut runs, begin, offset, slack);
        }
    }
    if let Some(begin) = start {
        append_near(&mut runs, begin, data.len(), slack);
    }

    // A few random bytes can pass as text. Close short gaps only when both
    // adjacent damaged runs are at least sixteen times as long as the gap.
    let mut output: Vec<(usize, usize)> = Vec::new();
    for (begin, end) in runs {
        if let Some((left, right)) = output.last_mut() {
            let gap = begin - *right;
            if gap <= 64 && *right - *left >= 16 * gap && end - begin >= 16 * gap {
                *right = end;
                continue;
            }
        }
        output.push((begin, end));
    }
    Ok(output
        .into_iter()
        .map(|(begin, end)| (begin, end - begin))
        .collect())
}

fn append_near(runs: &mut Vec<(usize, usize)>, begin: usize, end: usize, slack: usize) {
    if let Some((_, right)) = runs.last_mut() {
        if begin - *right <= slack {
            *right = end;
            return;
        }
    }
    runs.push((begin, end));
}

pub fn render_text(
    data: &[u8],
    regions: &[(usize, usize)],
    fill: &str,
    exact: bool,
) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(data.len());
    let mut cursor = 0;
    let description = if exact { "encrypted" } else { "unreadable" };
    for &(offset, length) in regions {
        let end = offset.checked_add(length)?;
        if offset < cursor || end > data.len() {
            return None;
        }
        out.extend_from_slice(&data[cursor..offset]);
        match fill {
            "marker" => writeln!(
                out,
                "\n[amanecer: {length} {description} bytes at offset {offset}]"
            )
            .expect("writing to a byte buffer"),
            "zero" => out.resize(out.len().checked_add(length)?, 0),
            "drop" => (),
            _ => return None,
        }
        cursor = end;
    }
    out.extend_from_slice(&data[cursor..]);
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::is_text_window;

    #[test]
    fn text_printability_matches_python_312() {
        assert!(is_text_window("a\u{034f}漢\t\u{1fae8}".as_bytes()));
        assert!(!is_text_window("a\u{00a0}b".as_bytes()));
        assert!(!is_text_window("a\u{200d}b".as_bytes()));
        assert!(!is_text_window("a\u{1fae9}b".as_bytes()));
        assert!(is_text_window(b"ascii\xe2\x82"));
    }
}
