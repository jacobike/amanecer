// SPDX-License-Identifier: GPL-3.0-or-later
//! XML extent length when the reference interprets qualified names literally.

use super::{text_run, Reader};
use expat_rs::{Edition, Event, Located, StreamParser};
use std::io;

pub(in crate::carve) fn length(read: &mut impl Reader) -> io::Result<Option<u64>> {
    if read.bytes(0, 5)? != b"<?xml" {
        return Ok(None);
    }
    let size = text_run(read)?;
    let body = read.bytes(0, size as usize)?;
    if !body.contains(&b':') {
        return Ok(None);
    }
    Ok(boundary(&body).map(|end| end as u64))
}

fn boundary(body: &[u8]) -> Option<usize> {
    let mut parser = StreamParser::new()
        .with_edition(Edition::Fourth)
        .with_libexpat_leniency();
    let mut depth = 0;
    let mut end = None;
    let mut observe = |row: Located<'_>| {
        match row.event {
            Event::StartElement { .. } => depth += 1,
            Event::EndElement(_) => depth -= 1,
            Event::Comment(_) | Event::ProcessingInstruction { .. } if end.is_some() => {}
            _ => return,
        }
        if depth == 0 {
            // The "<?xml" prefix restricts this path to an ASCII-compatible
            // encoding. UTF-8 spans match in full; Latin-1 uses one byte per character.
            let input = body.get(row.input_start..).unwrap_or_default();
            let count = if input.starts_with(row.raw.as_bytes()) {
                row.raw.len()
            } else {
                row.raw.chars().count()
            };
            if count != 0 && count <= input.len() && input[count - 1] == b'>' {
                end = Some(row.input_start + count);
            }
        }
    };
    if parser.feed_located(body, &mut observe).is_ok() {
        let _ = parser.finish_located(&mut observe);
    }
    let end = end?;
    let trailing = &body[end..];
    // The reference retries earlier '>' positions only within the final 64 KiB.
    if trailing.len() >= 1 << 16 && trailing.contains(&b'>') {
        return None;
    }
    Some(
        end + trailing
            .iter()
            .take_while(|&&b| matches!(b, b'\n' | b'\r'))
            .count(),
    )
}
