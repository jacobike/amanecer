// SPDX-License-Identifier: GPL-3.0-or-later
use amanecer_fs::salvage::{is_text_window, random_text_sample};
use serde::Serialize;
use std::{collections::HashMap, path::Path};

const HEADER: &[u8] = b"FIDEL.CA";
const HEADER_LEN: usize = 1024;
const HEADER_MEANING: &str = "prepended 1024-byte header 'FIDEL.CA' (table row 'Cuba')";
const MARKERS: &[(&[u8], &str, &str)] = &[
    (
        b"~~!!~~!",
        "Cactus",
        "trailer magic '~~!!~~!' (percent-mode family, table row 'Cactus')",
    ),
    (
        b"LYNX",
        "Lynx",
        "trailer tag 'LYNX' in a 116-byte footer (table row 'Lynx')",
    ),
    (
        b"HERMES",
        "Ryuk",
        "footer marker 'HERMES' (table row 'Ryuk')",
    ),
    (
        &[1, 2, 1, 2],
        "Mallox v12",
        "footer marker 0x02010201 (table row 'Mallox v12')",
    ),
];

#[derive(Serialize)]
pub struct Header {
    length: usize,
    meaning: &'static str,
}

#[derive(Serialize)]
pub struct Marker {
    marker: String,
    offset: usize,
    meaning: &'static str,
}

#[derive(Serialize)]
pub struct Trailer {
    length: usize,
    meaning: String,
}

#[derive(Serialize)]
pub struct Identification {
    family_row: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    original_size: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    interval: Option<usize>,
    confidence: &'static str,
    evidence: String,
}

impl Identification {
    pub fn new(family_row: &'static str, confidence: &'static str, evidence: String) -> Self {
        Self {
            family_row,
            original_size: None,
            interval: None,
            confidence,
            evidence,
        }
    }

    pub fn line(&self) -> String {
        format!(
            "{} ({}: {})",
            self.family_row, self.confidence, self.evidence
        )
    }
}

pub struct Metadata {
    pub prefix: Option<Header>,
    pub markers: Vec<Marker>,
    pub trailer: Option<Trailer>,
    pub identified: Vec<Identification>,
}

pub fn strip_header(data: &[u8]) -> &[u8] {
    if data.len() > HEADER_LEN && data.starts_with(HEADER) {
        &data[HEADER_LEN..]
    } else {
        data
    }
}

pub fn detect(head: &[u8], path: &Path) -> &'static str {
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    let ext = name
        .rsplit_once('.')
        .map_or("", |(_, ext)| ext)
        .to_lowercase();
    if head.starts_with(b"PK\x03\x04")
        || matches!(
            ext.as_str(),
            "zip"
                | "docx"
                | "xlsx"
                | "pptx"
                | "docm"
                | "xlsm"
                | "pptm"
                | "odt"
                | "ods"
                | "odp"
                | "odg"
                | "epub"
                | "jar"
                | "apk"
        )
    {
        "zip"
    } else if head.starts_with(b"%PDF-") || ext == "pdf" {
        "pdf"
    } else if head.starts_with(b"\x89PNG\r\n\x1a\n") || ext == "png" {
        "png"
    } else if head.starts_with(b"\xff\xd8\xff") || matches!(ext.as_str(), "jpg" | "jpeg" | "jfif") {
        "jpeg"
    } else if head.starts_with(b"SQLite format 3\0")
        || matches!(ext.as_str(), "sqlite" | "sqlite3" | "db" | "db3")
    {
        "sqlite"
    } else if head.starts_with(b"!BDN") || matches!(ext.as_str(), "pst" | "ost") {
        "pst"
    } else if matches!(
        ext.as_str(),
        "txt"
            | "csv"
            | "log"
            | "md"
            | "xml"
            | "json"
            | "html"
            | "htm"
            | "ini"
            | "cfg"
            | "conf"
            | "tsv"
            | "sql"
            | "yaml"
            | "yml"
            | "eml"
            | "rtf"
            | "py"
            | "c"
            | "h"
            | "js"
            | "css"
            | "sh"
            | "bat"
            | "ps1"
    ) || (!head.is_empty() && is_text_window(&head[..head.len().min(256)]))
    {
        "text"
    } else {
        "unknown"
    }
}

fn find_markers(
    data: &[u8],
) -> impl Iterator<Item = ((&'static [u8], &'static str, &'static str), usize)> + '_ {
    let start = data.len().saturating_sub(4096);
    MARKERS
        .iter()
        .filter_map(move |&(marker, family, meaning)| {
            let offset = data[start..]
                .windows(marker.len())
                .rposition(|bytes| bytes == marker)?;
            Some(((marker, family, meaning), start + offset))
        })
}

pub fn metadata(
    raw: &[u8],
    body: &[u8],
    effective_size: usize,
    logical_end: Option<usize>,
    raw_footer: Option<&Footer>,
) -> Metadata {
    let prefix = (raw.len() != body.len()).then_some(Header {
        length: HEADER_LEN,
        meaning: HEADER_MEANING,
    });
    let mut identified = Vec::new();
    if prefix.is_some() {
        identified.push(Identification::new("Cuba", "high", HEADER_MEANING.into()));
    }
    for ((_, family_row, meaning), _) in find_markers(raw) {
        identified.push(Identification::new(family_row, "high", meaning.into()));
    }
    if let Some(footer) = raw_footer {
        identified.push(Identification {
            family_row: footer.family_row,
            original_size: Some(footer.original_size),
            interval: Some(footer.interval),
            confidence: footer.confidence,
            evidence: footer.evidence.clone(),
        });
    }
    let markers = find_markers(body)
        .map(|((bytes, _, meaning), offset)| Marker {
            marker: bytes.iter().map(|byte| format!("{byte:02x}")).collect(),
            offset,
            meaning,
        })
        .collect();
    let trailer = logical_end.filter(|&end| end < effective_size).map(|end| {
        let length = effective_size - end;
        let catalogued = match length {
            58 => Some("58-byte footer (table row 'RansomHub')"),
            0x40c => Some("0x40C-byte footer (table row 'Rhysida')"),
            0x86 => Some("0x86-byte key footer (table row 'LockBit 3.0')"),
            116 => Some("116-byte footer ('Lynx')"),
            144 => Some("144-byte footer ('DarkSide')"),
            132 => Some("132-byte footer ('BlackMatter')"),
            _ => None,
        };
        if let Some(meaning) = catalogued {
            identified.push(Identification::new(
                meaning,
                "medium",
                format!("{length} bytes after the format's own end"),
            ));
        }
        let meaning = catalogued.map_or_else(
            || format!("{length} bytes after the format's end"),
            str::to_owned,
        );
        Trailer { length, meaning }
    });
    Metadata {
        prefix,
        markers,
        trailer,
        identified,
    }
}

const MEDUSA_FOOTER: usize = 344;
const BLOCK: usize = 4096;

struct Candidate {
    original_size: usize,
    interval: usize,
    size_offset: usize,
    interval_offset: usize,
}

#[derive(Serialize)]
pub struct Footer {
    family_row: &'static str,
    length: usize,
    pub original_size: usize,
    interval: usize,
    confidence: &'static str,
    evidence: String,
}

impl Footer {
    pub fn regions(&self) -> Vec<(usize, usize)> {
        let blocks = self.original_size.div_ceil(BLOCK);
        (0..blocks)
            .filter(|&index| encrypted_block(index, self.original_size, self.interval.max(2)))
            .map(|index| {
                let start = index * BLOCK;
                (start, BLOCK.min(self.original_size - start))
            })
            .collect()
    }
}

fn encrypted_block(index: usize, size: usize, interval: usize) -> bool {
    size < 2 * BLOCK || index.is_multiple_of(interval) || index + 1 == size.div_ceil(BLOCK)
}

fn candidates(footer: &[u8], size: usize) -> Vec<Candidate> {
    let mut candidates = Vec::new();
    if size < MEDUSA_FOOTER + 16 || footer.len() != MEDUSA_FOOTER {
        return candidates;
    }
    let body = size - MEDUSA_FOOTER;
    for width in [8, 4] {
        for (offset, bytes) in footer.windows(width).enumerate() {
            let mut little = [0; 8];
            little[..width].copy_from_slice(bytes);
            let Ok(original) = usize::try_from(u64::from_le_bytes(little)) else {
                continue;
            };
            if original == 0 || original.abs_diff(body) > 16 || original > body {
                continue;
            }
            let last = original % BLOCK;
            let padding = if last == 0 { 0 } else { 16 - last % 16 };
            if body - original != padding {
                continue;
            }
            let offsets = [width, 2 * width, 4, 8];
            for distance in offsets {
                for neighbor in [offset.checked_sub(distance), offset.checked_add(distance)]
                    .into_iter()
                    .flatten()
                {
                    if let Some(bytes) = footer
                        .get(neighbor..)
                        .and_then(|tail| tail.first_chunk::<4>())
                    {
                        let interval = u32::from_le_bytes(*bytes);
                        if (2..=65536).contains(&interval) || (original < 2 * BLOCK && interval < 2)
                        {
                            candidates.push(Candidate {
                                original_size: original,
                                interval: interval as usize,
                                size_offset: offset,
                                interval_offset: neighbor,
                            });
                        }
                    }
                }
            }
        }
    }
    candidates
}

fn block_samples(data: &[u8]) -> Vec<bool> {
    data.chunks(BLOCK)
        .take(4096)
        .take_while(|block| block.len() >= 256)
        .map(|block| {
            let mut count = 0;
            let mut random = 0;
            for window in block
                .chunks(256)
                .filter_map(|chunk| chunk.first_chunk::<64>())
            {
                count += 1;
                random += usize::from(random_text_sample(window));
            }
            random * 10 >= count * 9
        })
        .collect()
}

fn fit(blocks: &[bool], size: usize, interval: usize) -> f64 {
    let correct: usize = blocks
        .iter()
        .enumerate()
        .map(
            |(index, &random)| match (encrypted_block(index, size, interval.max(2)), random) {
                (true, true) | (false, false) => 2,
                (false, true) => 1,
                (true, false) => 0,
            },
        )
        .sum();
    super::text::ratio(correct, blocks.len() * 2)
}

pub fn medusa(data: &[u8]) -> Option<Footer> {
    let tail = data.get(data.len().checked_sub(MEDUSA_FOOTER)?..)?;
    let mut samples = HashMap::new();
    let mut score = 0.0;
    let mut best = None;
    for candidate in candidates(tail, data.len()) {
        let samples = samples
            .entry(candidate.original_size)
            .or_insert_with(|| block_samples(&data[..candidate.original_size]));
        let fit = fit(samples, candidate.original_size, candidate.interval);
        if fit > score {
            score = fit;
            best = Some(candidate);
        }
    }
    if score < 0.6 {
        return None;
    }
    let Candidate {
        original_size,
        interval,
        size_offset,
        interval_offset,
    } = best?;
    let percent = score * 100.0;
    Some(Footer {
        family_row: "Medusa",
        length: MEDUSA_FOOTER,
        original_size,
        interval,
        confidence: if score >= 0.9 { "high" } else { "medium" },
        evidence: format!("344-byte footer: original size {original_size} at footer offset {size_offset}, interval {interval} at {interval_offset}; {percent:.0}% of predicted blocks fit (cipher blocks random, others not)"),
    })
}
