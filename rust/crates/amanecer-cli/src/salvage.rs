// SPDX-License-Identifier: GPL-3.0-or-later
use amanecer_model::{CommandResult, Error};
use amanecer_ops::{Operation, SalvageOptions};
use serde_json::json;
use std::process::ExitCode;

pub fn run(argv: &[String], args: &[String]) -> ExitCode {
    let op = Operation::Salvage;
    let json_mode = args
        .iter()
        .take_while(|arg| *arg != "--")
        .any(|arg| arg == "--json");
    let options = match parse(args) {
        Ok(options) => options,
        Err(error) => return super::finish(op, json_mode, Err(error), None),
    };
    let result = match options.run(argv, json_mode, |line| eprintln!("{line}")) {
        Ok(result) => result,
        Err(error) => {
            eprintln!("amanecer: error: {}", error.message);
            let code = error.exit_code();
            if json_mode {
                return print(CommandResult {
                    amanecer_version: super::VERSION,
                    op: op.id(),
                    ok: false,
                    exit_code: code,
                    error: Some(error),
                    result: Some(json!({"lines":[]})),
                    manifest: None,
                });
            }
            return ExitCode::from(code);
        }
    };
    let code = result.error.as_ref().map_or(0, Error::exit_code);
    if json_mode {
        return print(CommandResult {
            amanecer_version: super::VERSION,
            op: op.id(),
            ok: code == 0,
            exit_code: code,
            error: result.error,
            result: Some(json!({"lines":result.lines})),
            manifest: Some(result.manifest),
        });
    }
    for line in result.lines {
        println!("{line}");
    }
    ExitCode::from(code)
}

fn print(envelope: CommandResult<serde_json::Value, serde_json::Value>) -> ExitCode {
    if let Err(error) = super::print_json(&envelope) {
        eprintln!("amanecer: could not write result: {error}");
        ExitCode::FAILURE
    } else {
        ExitCode::from(envelope.exit_code)
    }
}

fn parse(args: &[String]) -> Result<SalvageOptions, Error> {
    let mut options = SalvageOptions::default();
    let mut args = args.iter();
    let mut literal = false;
    while let Some(arg) = args.next() {
        if literal || !arg.starts_with('-') || arg == "-" {
            options.inputs.push(arg.into());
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
                let kind = value()?;
                if !matches!(
                    kind,
                    "auto" | "zip" | "pdf" | "png" | "jpeg" | "sqlite" | "pst" | "text"
                ) {
                    return Err(Error::usage(format!("unknown salvage format {kind}")));
                }
                options.format = Some(kind.into());
            }
            "--fill" => {
                let fill = value()?;
                if !matches!(fill, "marker" | "zero" | "drop") {
                    return Err(Error::usage(format!("unknown salvage fill policy {fill}")));
                }
                options.fill = Some(fill.into());
            }
            "--log" => options.log = Some(value()?.into()),
            _ if inline.is_some() => return Err(Error::usage(format!("unsupported option {arg}"))),
            "--" => literal = true,
            "--json" => {}
            "--identify" => options.identify = true,
            "--no-keystream" => options.no_keystream = true,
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
    if options.inputs.is_empty() {
        return Err(Error::usage("give at least one input file or directory"));
    }
    if options.output.as_os_str().is_empty() {
        return Err(Error::usage("give --output DIR"));
    }
    Ok(options)
}
