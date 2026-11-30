// SPDX-License-Identifier: GPL-3.0-or-later
use amanecer_model::Error;
use amanecer_ops::{Operation, UndeleteOptions};
use serde_json::json;
use std::process::ExitCode;

pub fn run(argv: &[String], args: &[String]) -> ExitCode {
    let json = args
        .iter()
        .take_while(|arg| *arg != "--")
        .any(|arg| arg == "--json");
    let op = Operation::Undelete;
    let options = super::unlock::extract(args).and_then(|(unlock, remaining)| {
        let mut options = parse(&remaining)?;
        options.unlock = unlock;
        Ok(options)
    });
    let options = match options {
        Ok(options) => options,
        Err(error) => return super::finish(op, json, Err(error), None),
    };
    let unlocked = options.unlock.is_requested();
    match options.run(argv, json, |message| eprintln!("{message}")) {
        Ok(run) => {
            let result = run
                .error
                .map_or_else(|| Ok(json!({"lines":run.lines})), Err);
            super::read_only::emit(op, json, result, Some(run.manifest), |value| {
                for line in value["lines"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(serde_json::Value::as_str)
                {
                    println!("{line}");
                }
            })
        }
        Err(error) if unlocked => super::read_only::emit(op, json, Err(error), None, |_| {}),
        Err(error) => super::finish(op, json, Err(error), None),
    }
}

fn parse(args: &[String]) -> Result<UndeleteOptions, Error> {
    let mut options = UndeleteOptions::default();
    let mut args = args.iter();
    let mut positional = None;
    let mut literal = false;
    while let Some(arg) = args.next() {
        if literal || !arg.starts_with('-') {
            if positional.replace(arg).is_some() {
                return Err(Error::usage("expected one image path"));
            }
            continue;
        }
        let (flag, inline) = if let Some(path) = arg
            .strip_prefix("-o")
            .filter(|path| !path.is_empty() && !path.starts_with('='))
        {
            ("-o", Some(path))
        } else {
            arg.split_once('=')
                .map_or((arg.as_str(), None), |(flag, value)| (flag, Some(value)))
        };
        let mut value = || {
            inline
                .or_else(|| args.next().map(String::as_str))
                .ok_or_else(|| Error::usage(format!("{flag} needs a value")))
        };
        match flag {
            "--" => literal = true,
            "--json" => {}
            "-o" | "--output" => options.output = value()?.into(),
            "--image-format" => options.image_format = Some(value()?.into()),
            "--volume-offset" => options.volume_offset = Some(offset(value()?)?),
            "--log" => options.log = Some(value()?.into()),
            "--list-only" => options.list_only = true,
            "--extra-hashes" => options.extra_hashes = true,
            "--no-hash-inputs" => options.no_hash_inputs = true,
            "--no-run-summary" => options.no_run_summary = true,
            "--verify-stored-hash" => options.verify_stored_hash = true,
            "--strict" => options.strict = true,
            "--scan" => options.scan = true,
            "--quarantine-archive" => options.quarantine_archive = true,
            "--read-only-outputs" => options.read_only_outputs = true,
            _ => return Err(Error::usage(format!("unsupported option {arg}"))),
        }
    }
    let image = positional.ok_or_else(|| Error::usage("image path is required"))?;
    if options.output.as_os_str().is_empty() {
        return Err(Error::usage("give --output DIR"));
    }
    options.image = image.into();
    Ok(options)
}

pub(super) fn offset(text: &str) -> Result<u64, Error> {
    let text = text.trim_start_matches('+').to_ascii_lowercase();
    let (radix, digits) = if let Some(digits) = text.strip_prefix("0x") {
        (16, digits)
    } else if let Some(digits) = text.strip_prefix("0o") {
        (8, digits)
    } else if let Some(digits) = text.strip_prefix("0b") {
        (2, digits)
    } else {
        (10, text.as_str())
    };
    u64::from_str_radix(&digits.replace('_', ""), radix)
        .map_err(|_| Error::usage("invalid volume offset"))
}
