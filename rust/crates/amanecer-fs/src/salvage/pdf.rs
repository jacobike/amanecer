// SPDX-License-Identifier: GPL-3.0-or-later
//! Locate complete PDF objects and verify their syntax and stream framing.

use amanecer_native::kernels::random_flags;
use flate2::{Decompress, FlushDecompress, Status};
use regex::bytes::Regex;
use std::{collections::HashMap, sync::LazyLock};

const WINDOW: usize = 64;
const END_OBJECT: &[u8] = b"endobj";
const END_STREAM: &[u8] = b"endstream";

fn pattern(expression: &str) -> Regex {
    Regex::new(expression).expect("valid PDF salvage pattern")
}

// Python's bytes patterns use ASCII words and whitespace, including vertical tabs.
static OBJECT: LazyLock<Regex> =
    LazyLock::new(|| pattern(r"(?-u:([0-9]{1,10})[\x09-\x0d ]+([0-9]{1,5})[\x09-\x0d ]+obj\b)"));
static OBJECT_END: LazyLock<Regex> = LazyLock::new(|| pattern(r"endobj"));
static STREAM: LazyLock<Regex> = LazyLock::new(|| pattern(r"stream\r?\n"));
static LITERAL: LazyLock<Regex> = LazyLock::new(|| pattern(r"(?-u:\((?:[^()\\]|\\.)*\))"));
static LENGTH: LazyLock<Regex> =
    LazyLock::new(|| pattern(r"/Length[\x09-\x0d ]+([0-9]+)([\x09-\x0d ]+[0-9]+[\x09-\x0d ]+R)?"));
static INTEGER: LazyLock<Regex> =
    LazyLock::new(|| pattern(r"\A[\x09-\x0d ]*([0-9]+)[\x09-\x0d ]*\z"));
static FILTER: LazyLock<Regex> = LazyLock::new(|| pattern(r"(?-u:/(\w+Decode))"));

type Threshold = (f64, f64);
static THRESHOLDS: LazyLock<[Threshold; WINDOW + 1]> = LazyLock::new(|| {
    std::array::from_fn(|size| {
        let size = size as f64;
        (
            (0.80 * 256.0) * (1.0 - (255.0_f64 / 256.0).powf(size)),
            7.0_f64.min(0.85 * size.log2()),
        )
    })
});

pub struct PdfObject<'a> {
    pub number: u64,
    pub generation: u32,
    pub value: Result<PdfValue<'a>, &'static str>,
}

pub struct PdfValue<'a> {
    pub dictionary: &'a [u8],
    pub stream: Option<&'a [u8]>,
    pub framing_only: bool,
}

#[derive(Clone, Copy)]
struct ObjectParts<'a> {
    dictionary: &'a [u8],
    stream: Option<&'a [u8]>,
}

fn whitespace(byte: u8) -> bool {
    matches!(byte, b'\t'..=b'\r' | b' ')
}

fn trim_end(data: &[u8], predicate: impl Fn(u8) -> bool) -> &[u8] {
    data.iter()
        .rposition(|&byte| !predicate(byte))
        .map_or(&[], |last| &data[..=last])
}

fn newline(byte: u8) -> bool {
    matches!(byte, b'\r' | b'\n')
}

fn parse_number<T: std::str::FromStr>(digits: &[u8]) -> Option<T> {
    str::from_utf8(digits).ok()?.parse().ok()
}

fn locate_objects(data: &[u8]) -> impl Iterator<Item = (u64, u32, Option<ObjectParts<'_>>)> {
    let mut headers = OBJECT
        .captures_iter(data)
        .filter_map(|entry| {
            let header = entry.get(0)?;
            let start = header.start();
            if start > 0 && data[start - 1].is_ascii_digit() {
                return None;
            }
            let number = parse_number(entry.get(1)?.as_bytes())?;
            let generation = parse_number(entry.get(2)?.as_bytes())?;
            Some((start, header.end(), number, generation))
        })
        .peekable();
    std::iter::from_fn(move || {
        let (_, start, number, generation) = headers.next()?;
        let limit = headers.peek().map_or(data.len(), |next| {
            (next.0 + END_OBJECT.len()).min(data.len())
        });
        let parts = OBJECT_END.find(&data[start..limit]).map(|end| {
            let body = &data[start..start + end.start()];
            match STREAM.find(body) {
                Some(marker) if trim_end(body, whitespace).ends_with(END_STREAM) => ObjectParts {
                    dictionary: &body[..marker.start()],
                    stream: Some(&body[marker.end()..]),
                },
                _ => ObjectParts {
                    dictionary: body,
                    stream: None,
                },
            }
        });
        Some((number, generation, parts))
    })
}

fn has_random_window<E>(
    data: &[u8],
    random: &mut impl FnMut(&[u8]) -> Result<bool, E>,
) -> Result<bool, E> {
    let last = data.len() % WINDOW;
    let flags = random_flags(data, WINDOW, THRESHOLDS[WINDOW], THRESHOLDS[last]);
    for (flag, part) in flags.into_iter().zip(data.chunks(WINDOW)) {
        if flag == 1 || (flag == 2 && random(part)?) {
            return Ok(true);
        }
    }
    Ok(false)
}

fn syntax_ok<E>(data: &[u8], random: &mut impl FnMut(&[u8]) -> Result<bool, E>) -> Result<bool, E> {
    if data.iter().copied().all(whitespace) {
        return Ok(true);
    }
    let binary = data
        .iter()
        .filter(|&&byte| byte >= 0x80 || (byte < 32 && !matches!(byte, 0 | 9 | 10 | 12 | 13)))
        .count();
    if binary > 4.max(data.len() / 50) || has_random_window(data, random)? {
        return Ok(false);
    }
    let syntax = LITERAL.replace_all(data, &b"()"[..]);
    let pair_count = |token| {
        let mut run = 0usize;
        let mut pairs = 0;
        for &byte in syntax.as_ref() {
            run = if byte == token { run + 1 } else { 0 };
            pairs += usize::from(run != 0 && run.is_multiple_of(2));
        }
        pairs
    };
    let bracket_count = |token| syntax.iter().filter(|&&byte| byte == token).count();
    Ok(pair_count(b'<') == pair_count(b'>') && bracket_count(b'[') == bracket_count(b']'))
}

fn length_number<T: std::str::FromStr>(digits: &[u8], overflow: Option<T>) -> Option<T> {
    let max_digits = if overflow.is_some() { 4300 } else { 19 };
    if digits.len() > max_digits {
        return None;
    }
    parse_number(digits).or(overflow)
}

fn stream_length(
    dictionary: &[u8],
    plain: &HashMap<u64, &[u8]>,
    standalone: bool,
) -> Option<Option<usize>> {
    let Some(length) = LENGTH.captures(dictionary) else {
        return Some(None);
    };
    let digits = length.get(1)?.as_bytes();
    // A direct overflow will be longer than the actual stream. An indirect
    // overflow cannot refer to any object found in this file.
    let limit = standalone.then_some(usize::MAX);
    if length.get(2).is_none() {
        return length_number(digits, limit).map(Some);
    }
    let number = length_number(digits, standalone.then_some(u64::MAX))?;
    let Some(integer) = plain.get(&number).and_then(|body| INTEGER.captures(body)) else {
        return Some(None);
    };
    let digits = integer.get(1)?.as_bytes();
    length_number(digits, limit).map(Some)
}

fn stream_parts(stream: &[u8], length: Option<usize>) -> Option<&[u8]> {
    if let Some(length) = length {
        let (content, tail) = stream.split_at_checked(length)?;
        let end = tail.iter().position(|&byte| !newline(byte))?;
        return tail[end..].starts_with(END_STREAM).then_some(content);
    }
    Some(trim_end(
        &stream[..stream.len().saturating_sub(END_STREAM.len())],
        newline,
    ))
}

fn inflates(content: &[u8]) -> bool {
    let mut decoder = Decompress::new(true);
    let mut discarded = [0; 32 * 1024];
    loop {
        let offset = decoder.total_in() as usize;
        let produced = decoder.total_out();
        match decoder.decompress(&content[offset..], &mut discarded, FlushDecompress::None) {
            Ok(Status::StreamEnd) => return true,
            Err(_) => return false,
            Ok(_) if decoder.total_in() as usize == offset && decoder.total_out() == produced => {
                return false;
            }
            Ok(_) => {}
        }
    }
}

/// Return object occurrences in their original order so callers can reproduce incremental
/// update behavior and report which occurrences were checked solely by their framing.
pub fn collect_pdf<'a, E>(
    data: &'a [u8],
    random: impl FnMut(&[u8]) -> Result<bool, E>,
) -> Result<Option<Vec<PdfObject<'a>>>, E> {
    collect(data, false, random)
}

fn collect<'a, E>(
    data: &'a [u8],
    standalone: bool,
    mut random: impl FnMut(&[u8]) -> Result<bool, E>,
) -> Result<Option<Vec<PdfObject<'a>>>, E> {
    let raw: Vec<_> = locate_objects(data).collect();
    let plain: HashMap<_, _> = raw
        .iter()
        .filter_map(|(number, _, parts)| {
            let parts = (*parts)?;
            parts
                .stream
                .is_none()
                .then_some((*number, parts.dictionary))
        })
        .collect();
    let mut entries = Vec::with_capacity(raw.len());
    for (number, generation, parts) in raw {
        let mut validate = || {
            let Some(parts) = parts else {
                return Ok(Some(Err("no endobj")));
            };
            let dictionary = parts.dictionary;
            if !syntax_ok(dictionary, &mut random)? {
                return Ok(Some(Err("object syntax damaged")));
            }
            let mut framing_only = false;
            let stream = if let Some(stream) = parts.stream {
                let Some(length) = stream_length(dictionary, &plain, standalone) else {
                    return Ok(None);
                };
                let Some(content) = stream_parts(stream, length) else {
                    return Ok(Some(Err("stream length does not match")));
                };
                let mut filters = FILTER.captures_iter(dictionary);
                match filters.next() {
                    Some(filter) if &filter[1] == b"FlateDecode" && filters.next().is_none() => {
                        if !inflates(content) {
                            return Ok(Some(Err("stream does not inflate")));
                        }
                    }
                    Some(_) => framing_only = true,
                    None if has_random_window(content, &mut random)? => {
                        return Ok(Some(Err("unfiltered stream holds random bytes")));
                    }
                    None => {}
                }
                Some(content)
            } else {
                None
            };
            Ok(Some(Ok(PdfValue {
                dictionary,
                stream,
                framing_only,
            })))
        };
        let Some(value) = validate()? else {
            return Ok(None);
        };
        entries.push(PdfObject {
            number,
            generation,
            value,
        });
    }
    Ok(Some(entries))
}

fn borderline_random(window: &[u8]) -> bool {
    let mut frequency = [0u8; 256];
    let mut seen = Vec::new();
    for &byte in window {
        let count = &mut frequency[usize::from(byte)];
        if *count == 0 {
            seen.push(byte);
        }
        *count += 1;
    }
    let mut entropy: f64 = 0.0;
    let mut correction = 0.0;
    for byte in seen {
        let probability = f64::from(frequency[usize::from(byte)]) / window.len() as f64;
        let term = -probability * probability.log2();
        let next = entropy + term;
        correction += if entropy.abs() >= term.abs() {
            (entropy - next) + term
        } else {
            (term - next) + entropy
        };
        entropy = next;
    }
    entropy + correction >= THRESHOLDS[window.len()].1
}

pub(super) fn native_objects(data: &[u8]) -> Option<Vec<PdfObject<'_>>> {
    collect(data, true, |window| {
        Ok::<_, std::convert::Infallible>(borderline_random(window))
    })
    .expect("randomness test is infallible")
}

pub fn sqlite_random_window(window: &[u8]) -> bool {
    let Some(&threshold) = THRESHOLDS.get(window.len()) else {
        return false;
    };
    let flag = random_flags(window, WINDOW, threshold, threshold)
        .first()
        .copied()
        .unwrap_or(0);
    flag == 1 || (flag == 2 && borderline_random(window))
}

pub fn random_damage_runs(data: &[u8], minimum: usize) -> Vec<(usize, usize)> {
    let last = data.len() % WINDOW;
    let flags = random_flags(data, WINDOW, THRESHOLDS[WINDOW], THRESHOLDS[last]);
    let mut runs = Vec::new();
    let mut start = None;
    let mut finish = |start: Option<usize>, end| {
        if let Some(start) = start {
            let length = end - start;
            if length >= minimum {
                runs.push((start, length));
            }
        }
    };
    for (index, flag) in flags.into_iter().enumerate() {
        let offset = index * WINDOW;
        if flag == 1
            || (flag == 2 && borderline_random(&data[offset..data.len().min(offset + WINDOW)]))
        {
            start.get_or_insert(offset);
        } else {
            finish(start.take(), offset);
        }
    }
    finish(start, data.len());
    runs
}
