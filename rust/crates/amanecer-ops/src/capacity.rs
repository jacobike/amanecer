// SPDX-License-Identifier: GPL-3.0-or-later
use super::read_only::{usage, ReadOnlyResult, ReadOnlyRun};
use super::{ImageReadOptions, UnlockOptions};
use amanecer_io::{ByteSource, Format, Image};
use amanecer_model::{Error, ErrorClass};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::path::PathBuf;

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapacityOptions {
    pub image: PathBuf,
    pub image_format: Option<String>,
    pub host_offset: Option<i64>,
    pub log: Option<PathBuf>,
    #[serde(default)]
    pub extra_hashes: bool,
    #[serde(default)]
    pub verify_stored_hash: bool,
    #[serde(default)]
    pub no_hash_inputs: bool,
    #[serde(default)]
    pub no_run_summary: bool,
    #[serde(skip)]
    pub unlock: UnlockOptions,
}

pub(crate) fn report(image: &mut Image, host_offset: Option<i64>) -> Result<Value, Error> {
    if image.is_empty() {
        return Err(Error {
            class: ErrorClass::NothingFound,
            message: format!("{}: the image is empty (0 bytes)", image.path.display()),
        });
    }
    let result = amanecer_fs::capacity::detect_host(image, host_offset).map_err(usage)?;
    Ok(
        json!({"reported_size":image.len(),"real_capacity":result.real_capacity,
        "mode":result.mode,"evidence":result.evidence}),
    )
}

pub fn capacity_stdout(value: &Value) -> serde_json::Result<String> {
    #[derive(Serialize)]
    struct Report<'a> {
        reported_size: &'a Value,
        real_capacity: &'a Value,
        mode: &'a Value,
        evidence: &'a Value,
    }
    let text = serde_json::to_string_pretty(&Report {
        reported_size: &value["reported_size"],
        real_capacity: &value["real_capacity"],
        mode: &value["mode"],
        evidence: &value["evidence"],
    })?;
    Ok(text + "\n")
}

impl CapacityOptions {
    pub fn new(read: ImageReadOptions, host_offset: Option<i64>) -> Self {
        Self {
            image: read.image,
            image_format: read.image_format,
            host_offset,
            log: read.log,
            extra_hashes: read.extra_hashes,
            verify_stored_hash: read.verify_stored_hash,
            no_hash_inputs: read.no_hash_inputs,
            no_run_summary: read.no_run_summary,
            unlock: read.unlock,
        }
    }

    fn open(&self) -> Result<Image, Error> {
        let format = self.image_format.as_deref().unwrap_or("auto");
        let format =
            Format::parse(format).ok_or_else(|| usage(format!("unknown image format {format}")))?;
        Image::open(&self.image, format).map_err(usage)
    }

    pub fn report(&self) -> Result<Value, Error> {
        let mut image = self
            .unlock
            .open_image(self.open()?, &mut json!({}), |_| {})?;
        report(&mut image, self.host_offset)
    }

    pub fn run(
        &self,
        argv: &[String],
        json_mode: bool,
        mut emit: impl FnMut(&str),
    ) -> Result<ReadOnlyResult, Error> {
        let image = self.open()?;
        let mut detect = |image: Image, stderr: &mut Vec<String>, facts: &mut Value| {
            let mut image = self.unlock.open_image(image, facts, |line| {
                emit(line);
                stderr.push(line.to_owned());
            })?;
            report(&mut image, self.host_offset)
        };
        let Some(log) = &self.log else {
            return Ok(ReadOnlyResult {
                report: detect(image, &mut Vec::new(), &mut json!({})),
                manifest: None,
            });
        };
        let mut options = json!({
            "cmd":"capacity","image":self.image,"host_offset":self.host_offset,
            "image_format":self.image_format.as_deref().unwrap_or("auto"),"log":log,"json":json_mode,
            "debug":false,"extra_hashes":self.extra_hashes,"verify_stored_hash":self.verify_stored_hash,
            "no_hash_inputs":self.no_hash_inputs,"no_run_summary":self.no_run_summary
        });
        options.as_object_mut().expect("capacity options").extend(
            self.unlock
                .options()
                .as_object()
                .expect("unlock options")
                .clone(),
        );
        ReadOnlyRun {
            command: "capacity",
            argv,
            options,
            log,
        }
        .run_with_details(image, detect, capacity_stdout)
    }
}
