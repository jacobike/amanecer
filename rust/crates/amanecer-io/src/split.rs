// SPDX-License-Identifier: GPL-3.0-or-later
use crate::{invalid, ByteSource, Image, Raw};
use std::{
    fs, io,
    path::{Path, PathBuf},
};

pub fn is_first(path: &Path) -> bool {
    path.extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| {
            ext == "aa"
                || (ext.len() >= 3
                    && ext.as_bytes()[..ext.len() - 1].iter().all(|&b| b == b'0')
                    && matches!(ext.as_bytes()[ext.len() - 1], b'0' | b'1'))
        })
}

pub fn segments(path: &Path) -> io::Result<Vec<PathBuf>> {
    let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");
    let mut files = Vec::new();
    if ext.len() >= 3 && ext.bytes().all(|ch| ch.is_ascii_digit()) {
        let mut index = ext
            .parse::<u64>()
            .map_err(|_| invalid("invalid split segment number"))?;
        loop {
            let next = path.with_extension(format!("{index:0width$}", width = ext.len()));
            let Some(incremented) = index.checked_add(1) else {
                if next.try_exists()? {
                    files.push(next);
                }
                break;
            };
            if next
                .extension()
                .is_none_or(|suffix| suffix.len() != ext.len())
                || !next.try_exists()?
            {
                break;
            }
            files.push(next);
            index = incremented;
        }
    } else if ext.len() == 2 && ext.bytes().all(|ch| ch.is_ascii_lowercase()) {
        for a in b'a'..=b'z' {
            for b in b'a'..=b'z' {
                let next = path.with_extension(format!("{}{}", char::from(a), char::from(b)));
                if !next.try_exists()? {
                    return Ok(files);
                }
                files.push(next);
            }
        }
    } else {
        fs::metadata(path)?;
        files.push(path.to_owned());
    }
    Ok(files)
}

pub fn open(path: &Path) -> io::Result<Image> {
    open_segments(path, segments(path)?)
}

pub fn open_segments(path: &Path, files: Vec<PathBuf>) -> io::Result<Image> {
    let mut parts = Vec::with_capacity(files.len());
    let mut len = 0u64;
    for file in &files {
        let raw = Raw::open(file)?;
        let start = len;
        len = len
            .checked_add(raw.len())
            .ok_or_else(|| invalid("split image is too large"))?;
        if !raw.is_empty() {
            parts.push((start, raw));
        }
    }
    let mut image = Image::from_source(
        path,
        format!("split raw ({} segments)", files.len()),
        Split { parts, len },
    );
    image.segments = Some(files);
    Ok(image)
}

struct Split {
    parts: Vec<(u64, Raw)>,
    len: u64,
}

impl ByteSource for Split {
    fn len(&self) -> u64 {
        self.len
    }

    fn read_at(&mut self, mut offset: u64, mut out: &mut [u8]) -> io::Result<()> {
        let first = self
            .parts
            .partition_point(|(start, part)| *start + part.len() <= offset);
        for (start, part) in &mut self.parts[first..] {
            if out.is_empty() {
                break;
            }
            let local = offset - *start;
            let n = (part.len() - local).min(out.len() as u64) as usize;
            let (here, rest) = out.split_at_mut(n);
            part.read_at(local, here)?;
            offset += n as u64;
            out = rest;
        }
        out.fill(0);
        Ok(())
    }
}
