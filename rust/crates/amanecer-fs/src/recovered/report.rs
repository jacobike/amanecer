// SPDX-License-Identifier: GPL-3.0-or-later
//! Stable recovery report encodings.

use serde::{ser::SerializeMap, Serialize, Serializer};
use std::io::{self, Write};

pub fn write_csv(
    mut output: impl Write,
    rows: impl IntoIterator<Item = impl IntoIterator<Item = impl AsRef<str>>>,
) -> io::Result<()> {
    for row in rows {
        let mut row = row.into_iter().peekable();
        if let Some(field) = row.next() {
            let field = field.as_ref();
            if field.is_empty() && row.peek().is_none() {
                output.write_all(b"\"\"")?;
            } else {
                csv_field(&mut output, field)?;
            }
            for field in row {
                output.write_all(b",")?;
                csv_field(&mut output, field.as_ref())?;
            }
        }
        output.write_all(b"\r\n")?;
    }
    Ok(())
}

fn csv_field(output: &mut impl Write, field: &str) -> io::Result<()> {
    if !field.contains([',', '"', '\r', '\n']) {
        return output.write_all(field.as_bytes());
    }
    output.write_all(b"\"")?;
    let mut pieces = field.split('"');
    if let Some(piece) = pieces.next() {
        output.write_all(piece.as_bytes())?;
    }
    for piece in pieces {
        output.write_all(b"\"\"")?;
        output.write_all(piece.as_bytes())?;
    }
    output.write_all(b"\"")
}

#[derive(Serialize)]
pub struct DeletedRow {
    pub path: String,
    /// None when the file system records no size for the entry.
    pub size: Option<u64>,
    pub located: f64,
    pub overwritten: f64,
    pub checks_failed: Vec<String>,
    pub status: String,
    pub source: String,
    pub ident: String,
    pub assumed: bool,
    pub notes: Vec<String>,
    pub block_size: Option<u64>,
    pub extents: Vec<PlacedExtent>,
    pub times: Vec<super::times::Stamp>,
}

/// One range of a deleted file: where it lies on the volume (bytes from the volume start) and
/// in the file system's address unit. All four placement fields are null for a range with no
/// recorded location.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct PlacedExtent {
    pub file_offset: u64,
    pub length: u64,
    pub volume_offset: Option<i128>,
    pub first_block: Option<i128>,
    pub block_count: Option<i128>,
}

/// The located and unlocated ranges of a file's size, in file order as recorded.
pub fn placement(extents: &[super::Extent], size: u64, base: u64, unit: u64) -> Vec<PlacedExtent> {
    let unit = i128::from(unit.max(1));
    extents
        .iter()
        .filter_map(|&(start, length, source)| {
            let length = length.min(size.checked_sub(start)?);
            if length == 0 {
                return None;
            }
            let Some(source) = source else {
                return Some(PlacedExtent {
                    file_offset: start,
                    length,
                    volume_offset: None,
                    first_block: None,
                    block_count: None,
                });
            };
            let offset = i128::from(source) - i128::from(base);
            let first = offset.div_euclid(unit);
            Some(PlacedExtent {
                file_offset: start,
                length,
                volume_offset: Some(offset),
                first_block: Some(first),
                block_count: Some((offset + i128::from(length) - 1).div_euclid(unit) - first + 1),
            })
        })
        .collect()
}

/// The CSV's blocks and extents columns: block ranges "first-last" and "volume_offset:length"
/// pairs, space-separated; an unlocated range is "-:length" and has no blocks.
pub fn csv_placement(extents: &[PlacedExtent]) -> (String, String) {
    let mut blocks = Vec::new();
    let mut spans = Vec::new();
    for extent in extents {
        match (extent.volume_offset, extent.first_block, extent.block_count) {
            (Some(offset), Some(first), Some(count)) => {
                let last = first + count - 1;
                blocks.push(if last == first {
                    first.to_string()
                } else {
                    format!("{first}-{last}")
                });
                spans.push(format!("{offset}:{}", extent.length));
            }
            _ => spans.push(format!("-:{}", extent.length)),
        }
    }
    (blocks.join(" "), spans.join(" "))
}

/// The value of the first timestamp entry for `field`, or empty.
pub fn csv_time(times: &[super::times::Stamp], field: &str) -> String {
    times
        .iter()
        .find(|stamp| stamp.field == field)
        .and_then(|stamp| stamp.value.clone())
        .unwrap_or_default()
}

pub fn write_deleted_json(
    output: impl Write,
    volumes: &[(String, Vec<DeletedRow>)],
) -> Result<(), serde_json::Error> {
    let mut output = serde_json::Serializer::with_formatter(
        output,
        serde_json::ser::PrettyFormatter::with_indent(b" "),
    );
    let mut volumes_data = output.serialize_map(Some(volumes.len()))?;
    for (offset, rows) in volumes {
        volumes_data.serialize_entry(offset, rows)?;
    }
    volumes_data.end()
}
