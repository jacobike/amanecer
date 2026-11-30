// SPDX-License-Identifier: GPL-3.0-or-later
use amanecer_fs::salvage::{keystream_candidates, native_png, PngReport};
use amanecer_model::Error;
use serde::Serialize;

#[derive(Serialize)]
pub struct Findings {
    #[serde(skip_serializing_if = "Option::is_none")]
    chunks: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    chunks_crc_ok: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    chunks_bad: Option<Vec<String>>,
    verified_fraction: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    verified_by: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    logical_end: Option<Option<usize>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    rows_kept: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    rows_total: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub survived_fraction: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    note: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    recovered_by_keystream_reuse: Option<String>,
}

impl Findings {
    pub fn logical_end(&self) -> Option<usize> {
        self.logical_end.flatten()
    }
}

fn findings(report: PngReport, keystream: Option<String>) -> Findings {
    Findings {
        chunks: report.parsed.then_some(report.chunks),
        chunks_crc_ok: report.parsed.then_some(report.chunks_crc_ok),
        chunks_bad: report.parsed.then_some(report.chunks_bad),
        verified_fraction: report.verified_fraction,
        verified_by: report.parsed.then_some("chunk CRC-32"),
        logical_end: report.parsed.then_some(report.logical_end),
        reason: report.reason,
        rows_kept: report.rows_kept,
        rows_total: report.rows_total,
        survived_fraction: report.survived_fraction,
        note: report.note,
        recovered_by_keystream_reuse: keystream,
    }
}

pub fn recover(data: &[u8], try_keystream: bool) -> Result<(Findings, Option<Vec<u8>>), Error> {
    let (mut output, mut report) = native_png(data).map_err(super::failed)?.ok_or_else(|| {
        Error::usage("invalid PNG IHDR length or recovered data exceeds PNG chunk size")
    })?;
    let mut keystream = None;
    if try_keystream && report.survived_fraction != Some(1.0) {
        keystream_candidates(data, |description, candidate| {
            if let Some((new_output, new_report)) = native_png(candidate).map_err(super::failed)? {
                if new_report.chunks_crc_ok > report.chunks_crc_ok
                    && new_report.survived_fraction.unwrap_or(0.0)
                        >= report.survived_fraction.unwrap_or(0.0)
                {
                    output = new_output;
                    report = new_report;
                    keystream = Some(description);
                }
            }
            Ok::<(), Error>(())
        })?;
    }
    Ok((findings(report, keystream), output))
}
