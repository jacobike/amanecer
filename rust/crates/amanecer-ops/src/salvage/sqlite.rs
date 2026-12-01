// SPDX-License-Identifier: GPL-3.0-or-later
mod records;
pub mod rows;
mod writer;

use amanecer_model::Error;
use serde::Serialize;
use std::io;

#[derive(Serialize)]
#[serde(untagged)]
pub enum Findings {
    Empty {
        #[serde(skip_serializing_if = "Option::is_none")]
        note: Option<&'static str>,
        reason: &'static str,
        survived_fraction: f64,
    },
    Recovered {
        #[serde(skip_serializing_if = "Option::is_none")]
        note: Option<&'static str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        schema: Option<&'static str>,
        #[serde(skip_serializing_if = "Vec::is_empty")]
        schema_errors: Vec<String>,
        page_size: usize,
        pages: usize,
        pages_valid: usize,
        pages_failed: usize,
        failed_pages: Vec<usize>,
        tables: writer::TableCounts,
        lost_and_found_rows: usize,
        rows_dropped_overflow: usize,
        survived_fraction: f64,
        verified_by: &'static str,
        logical_end: Option<usize>,
    },
}

impl Findings {
    pub fn fraction(&self) -> f64 {
        match self {
            Self::Empty {
                survived_fraction, ..
            }
            | Self::Recovered {
                survived_fraction, ..
            } => *survived_fraction,
        }
    }

    pub fn logical_end(&self) -> Option<usize> {
        match self {
            Self::Empty { .. } => None,
            Self::Recovered { logical_end, .. } => *logical_end,
        }
    }
}

pub fn recover(data: &[u8], identify: bool) -> Result<(Findings, Option<Vec<u8>>), Error> {
    let note = (!data.starts_with(records::HEADER)).then_some(records::GUESSED);
    let Some(records) = records::Records::scan(data).map_err(|error| {
        if error.kind() == io::ErrorKind::InvalidData {
            Error::usage(error.to_string())
        } else {
            super::failed(error)
        }
    })?
    else {
        return Ok((
            Findings::Empty {
                note,
                reason: "no page parses",
                survived_fraction: 0.0,
            },
            None,
        ));
    };
    let schema = records.schema();
    let material = records.gather(&schema);
    let lost_and_found_rows = material.lost.len();
    let rows_dropped_overflow = material.dropped;
    let (bytes, tables, schema_errors) = writer::rebuild(&schema, material)?;
    let pages_failed = records.bad.len();
    let survived_fraction = if records.page_count == 0 {
        0.0
    } else {
        super::text::round_fraction(1.0 - super::text::ratio(pages_failed, records.page_count))
    };
    Ok((
        Findings::Recovered {
            note,
            schema: (!records.pages.contains_key(&1)).then_some(records::LOST_SCHEMA),
            schema_errors,
            page_size: records.page_size,
            pages: records.page_count,
            pages_valid: records.pages.len(),
            pages_failed,
            failed_pages: records.bad.into_iter().take(200).collect(),
            tables,
            lost_and_found_rows,
            rows_dropped_overflow,
            survived_fraction,
            verified_by: "b-tree page layout and record headers (SQLite pages carry no checksum)",
            logical_end: records.logical_end,
        },
        (!identify).then_some(bytes),
    ))
}
