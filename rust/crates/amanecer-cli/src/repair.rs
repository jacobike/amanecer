// SPDX-License-Identifier: GPL-3.0-or-later
use amanecer_model::{CommandResult, Error};
use amanecer_ops::{Operation, RepairOptions};
use serde_json::json;
use std::process::ExitCode;

pub fn run(argv: &[String], args: &[String]) -> ExitCode {
    let operation = Operation::Repair;
    let json = args
        .iter()
        .take_while(|arg| *arg != "--")
        .any(|arg| arg == "--json");
    let options = match parse(args) {
        Ok(options) => options,
        Err(error) => return super::finish(operation, json, Err(error), None),
    };
    let result = options.run(argv, json, |line| eprintln!("{line}"));
    let (lines, error, manifest) = match result {
        Ok(result) => (result.lines, result.error, result.manifest),
        Err(error) => {
            eprintln!("amanecer: error: {}", error.message);
            (Vec::new(), Some(error), None)
        }
    };
    let code = error.as_ref().map_or(0, Error::exit_code);
    if json {
        let envelope = CommandResult {
            amanecer_version: super::VERSION,
            op: operation.id(),
            ok: code == 0,
            exit_code: code,
            error,
            result: Some(json!({"lines":lines})),
            manifest,
        };
        if let Err(error) = super::print_json(&envelope) {
            eprintln!("amanecer: could not write result: {error}");
            return ExitCode::FAILURE;
        }
    } else {
        for line in lines {
            println!("{line}");
        }
    }
    ExitCode::from(code)
}

fn parse(args: &[String]) -> Result<RepairOptions, Error> {
    let mut options = RepairOptions::default();
    let mut args = args.iter();
    let mut literal = false;
    while let Some(arg) = args.next() {
        if literal || !arg.starts_with('-') || arg == "-" {
            if !options.container.as_os_str().is_empty() {
                return Err(Error::usage("repair requires one container"));
            }
            options.container = arg.into();
            continue;
        }
        let (flag, inline) = if let Some((flag, value)) = arg.split_once('=') {
            (flag, Some(value))
        } else if let Some(value) = arg.strip_prefix("-o").filter(|value| !value.is_empty()) {
            ("-o", Some(value))
        } else {
            (arg.as_str(), None)
        };
        let mut value = || {
            inline
                .or_else(|| args.next().map(String::as_str))
                .ok_or_else(|| Error::usage(format!("{flag} needs a value")))
        };
        match flag {
            "-o" | "--output" => options.output = value()?.into(),
            "--format" => {
                let format = value()?;
                if !matches!(format, "vhdx" | "other") {
                    return Err(Error::usage(format!("unknown repair format {format}")));
                }
                options.format = Some(format.into());
            }
            "--log" => options.log = Some(value()?.into()),
            _ if inline.is_some() => return Err(Error::usage(format!("unsupported option {arg}"))),
            "--" => literal = true,
            "--json" => {}
            "--extract" => options.extract = true,
            "--no-guest" => options.no_guest = true,
            "--write-container" => options.write_container = true,
            "--strict" => options.strict = true,
            "--extra-hashes" => options.extra_hashes = true,
            "--no-hash-inputs" => options.no_hash_inputs = true,
            "--no-run-summary" => options.no_run_summary = true,
            "--verify-stored-hash" => options.verify_stored_hash = true,
            "--scan" => options.scan = true,
            "--quarantine-archive" => options.quarantine_archive = true,
            "--read-only-outputs" => options.read_only_outputs = true,
            _ => return Err(Error::usage(format!("unsupported option {arg}"))),
        }
    }
    if options.container.as_os_str().is_empty() {
        return Err(Error::usage("repair requires a container"));
    }
    if options.output.as_os_str().is_empty() {
        return Err(Error::usage("give --output DIR"));
    }
    Ok(options)
}
