// SPDX-License-Identifier: GPL-3.0-or-later
use amanecer_model::{CommandResult, Error, ErrorClass};
use amanecer_ops::{ImageReadOptions, Operation};
use serde_json::{json, Value};
use std::{path::PathBuf, process::ExitCode};

pub fn run_image(op: Operation, argv: &[String], args: &[String], json: bool) -> ExitCode {
    let result = super::unlock::extract(args).and_then(|(unlock, remaining)| {
        let options = Options::parse(&remaining, "--")?;
        options
            .with_unlock(unlock)
            .run(op, argv, json, |note| eprintln!("{note}"))
    });
    let (report, manifest, acquisition_header_keys) = match result {
        Ok((result, keys)) => (result.report, result.manifest, keys),
        Err(error) => (Err(error), None, Vec::new()),
    };
    if !json {
        if let Ok(report) = &report {
            return match amanecer_ops::case::report_stdout(op, report, &acquisition_header_keys) {
                Ok(text) => {
                    print!("{text}");
                    ExitCode::from(u8::from(
                        matches!(op, Operation::ImageVerify) && report["verified"] == false,
                    ))
                }
                Err(error) => {
                    super::finish(op, json, Err(Error::failed(error.to_string())), manifest)
                }
            };
        }
    }
    if json && super::unlock::requested(args) {
        if let Err(error) = report {
            if error.class == ErrorClass::Usage {
                eprintln!("amanecer: error: {}", error.message);
            }
            return super::finish_parts(
                op,
                json,
                Some(json!({"lines": []})),
                Some(error),
                manifest,
            );
        }
    }
    super::finish(op, json, report, manifest)
}

#[derive(Default)]
pub struct Options {
    pub image: PathBuf,
    pub image_format: Option<String>,
    pub log: Option<PathBuf>,
    pub extra_hashes: bool,
    pub verify_stored_hash: bool,
    pub no_hash_inputs: bool,
    pub no_run_summary: bool,
    pub selection: Option<String>,
}

impl Options {
    pub fn with_unlock(self, unlock: amanecer_ops::UnlockOptions) -> ImageReadOptions {
        ImageReadOptions {
            image: self.image,
            image_format: self.image_format,
            log: self.log,
            extra_hashes: self.extra_hashes,
            verify_stored_hash: self.verify_stored_hash,
            no_hash_inputs: self.no_hash_inputs,
            no_run_summary: self.no_run_summary,
            unlock,
        }
    }

    pub fn parse(args: &[String], selection_flag: &str) -> Result<Self, Error> {
        let mut options = Self::default();
        let mut image = None;
        let mut literal = false;
        let mut args = args.iter();
        while let Some(arg) = args.next() {
            if literal || !arg.starts_with('-') {
                if image.replace(arg).is_some() {
                    return Err(Error::usage("expected one image path"));
                }
                continue;
            }
            let (flag, inline) = arg
                .split_once('=')
                .map_or((arg.as_str(), None), |(key, val)| (key, Some(val)));
            let mut value = || {
                inline
                    .or_else(|| args.next().map(String::as_str))
                    .ok_or_else(|| Error::usage(format!("{flag} needs a value")))
            };
            match flag {
                "--" => literal = true,
                "--image-format" => options.image_format = Some(value()?.into()),
                "--log" => options.log = Some(value()?.into()),
                "--no-hash-inputs" => options.no_hash_inputs = true,
                "--no-run-summary" => options.no_run_summary = true,
                "--extra-hashes" => options.extra_hashes = true,
                "--verify-stored-hash" => options.verify_stored_hash = true,
                "--json" => {}
                flag if flag == selection_flag => options.selection = Some(value()?.into()),
                _ => return Err(Error::usage(format!("unsupported option {arg}"))),
            }
        }
        options.image = image
            .ok_or_else(|| Error::usage("image path is required"))?
            .into();
        Ok(options)
    }
}

pub fn emit(
    op: Operation,
    json: bool,
    result: Result<Value, Error>,
    manifest: Option<Value>,
    text_output: impl FnOnce(&Value),
) -> ExitCode {
    let (result, error) = match result {
        Ok(result) => {
            if !json {
                text_output(&result);
                return ExitCode::SUCCESS;
            }
            (Some(result), None)
        }
        Err(error) => {
            let prefix = if error.class == ErrorClass::NothingFound {
                "amanecer: "
            } else {
                "amanecer: error: "
            };
            eprintln!("{prefix}{}", error.message);
            (Some(json!({"lines":[]})), Some(error))
        }
    };
    let exit_code = error.as_ref().map_or(0, Error::exit_code);
    if json {
        let envelope = CommandResult {
            amanecer_version: super::VERSION,
            op: op.id(),
            ok: exit_code == 0,
            exit_code,
            error,
            result,
            manifest,
        };
        if let Err(error) = super::print_json(&envelope) {
            eprintln!("amanecer: could not write result: {error}");
            return ExitCode::FAILURE;
        }
    }
    ExitCode::from(exit_code)
}
