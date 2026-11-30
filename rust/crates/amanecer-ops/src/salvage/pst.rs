// SPDX-License-Identifier: GPL-3.0-or-later
use amanecer_mail::pst::{rebuild_archive, RebuiltArchive};
use amanecer_model::Error;
use serde::Serialize;
use std::io::{Read, Seek, Write};

#[derive(Serialize)]
#[serde(untagged)]
pub enum Findings {
    Identify {},
    Recovered {
        trailer_stripped: usize,
        rebuild: Box<RebuiltArchive>,
        survived_fraction: Option<f64>,
        verified_by: &'static str,
        note: &'static str,
    },
}

pub fn recover(data: &[u8], identify: bool) -> Result<(Findings, Option<Vec<u8>>), Error> {
    if identify {
        return Ok((Findings::Identify {}, None));
    }
    let trailer_stripped = data.len() % 512;
    let kept = data.len() - trailer_stripped;
    if kept == 0 {
        return Err(Error::usage("cannot mmap an empty file"));
    }
    let mut scratch = tempfile::tempfile().map_err(super::failed)?;
    scratch.write_all(&data[..kept]).map_err(super::failed)?;
    let rebuild =
        rebuild_archive(&mut scratch, kept as u64, None, 1, |_| {}).map_err(super::failed)?;
    scratch.rewind().map_err(super::failed)?;
    let mut output = Vec::new();
    scratch.read_to_end(&mut output).map_err(super::failed)?;
    Ok((
        Findings::Recovered {
            trailer_stripped,
            rebuild: Box::new(rebuild),
            survived_fraction: None,
            verified_by: "block trailer and page CRCs ([MS-PST] 2.2.2.7-8)",
            note: "fraction of messages unknown without the original index; see `pst export`",
        },
        Some(output),
    ))
}
