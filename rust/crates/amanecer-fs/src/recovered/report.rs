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
    pub size: u64,
    pub located: f64,
    pub overwritten: f64,
    pub checks_failed: Vec<String>,
    pub status: String,
    pub source: String,
    pub ident: String,
    pub assumed: bool,
    pub notes: Vec<String>,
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
