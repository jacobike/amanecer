// SPDX-License-Identifier: GPL-3.0-or-later
use amanecer_model::{CommandResult, Error};
use amanecer_ops::{MatchAttachmentsOptions, Operation};
use serde_json::{json, Value};
use std::process::ExitCode;

pub fn dispatch(argv: &[String]) -> Option<ExitCode> {
    let mut start = 0;
    while let Some(arg) = argv.get(start) {
        match arg.as_str() {
            "--log" => start += 2,
            "--debug"
            | "--json"
            | "--extra-hashes"
            | "--no-hash-inputs"
            | "--no-run-summary"
            | "--verify-stored-hash" => start += 1,
            _ if arg.starts_with("--log=") => start += 1,
            _ => break,
        }
    }
    let [command, rest @ ..] = argv.get(start..)? else {
        return None;
    };
    if command != "match-attachments" {
        return None;
    }
    let json_mode = argv
        .iter()
        .take_while(|arg| *arg != "--")
        .any(|arg| arg == "--json");
    Some(run(argv, &argv[..start], rest, json_mode))
}

fn run(argv: &[String], prefix: &[String], args: &[String], json_mode: bool) -> ExitCode {
    let id = Operation::MatchAttachments.id();
    let options = match parse(prefix, args) {
        Ok(options) => options,
        Err(error) => {
            let message = format!("amanecer match-attachments: error: {}", error.message);
            return if json_mode {
                print_envelope("unknown", Some(Error::usage(message)), None, None)
            } else {
                eprintln!("{message}");
                ExitCode::from(2)
            };
        }
    };
    match options.run(argv, json_mode, |line| eprintln!("{line}")) {
        Ok(run) if json_mode => {
            let lines = run
                .stdout
                .lines()
                .filter(|line| !line.trim().is_empty())
                .collect::<Vec<_>>();
            print_envelope(id, run.error, Some(json!({"lines":lines})), run.manifest)
        }
        Ok(run) => {
            print!("{}", run.stdout);
            ExitCode::from(run.error.as_ref().map_or(0, Error::exit_code))
        }
        Err(error) => {
            eprintln!("amanecer: error: {}", error.message);
            if json_mode {
                print_envelope(id, Some(error), Some(json!({"lines":[]})), None)
            } else {
                ExitCode::from(error.exit_code())
            }
        }
    }
}

fn print_envelope(
    op: &'static str,
    error: Option<Error>,
    result: Option<Value>,
    manifest: Option<Value>,
) -> ExitCode {
    let exit_code = error.as_ref().map_or(0, Error::exit_code);
    let envelope = CommandResult {
        amanecer_version: super::VERSION,
        op,
        ok: exit_code == 0,
        exit_code,
        error,
        result,
        manifest,
    };
    if let Err(error) = super::print_json(&envelope) {
        eprintln!("amanecer: could not write result: {error}");
        ExitCode::FAILURE
    } else {
        ExitCode::from(exit_code)
    }
}

fn parse(prefix: &[String], args: &[String]) -> Result<MatchAttachmentsOptions, Error> {
    let mut options = MatchAttachmentsOptions::default();
    let mut words = prefix.iter().chain(args);
    let mut positionals = Vec::new();
    let mut literal = false;
    while let Some(arg) = words.next() {
        if literal || !arg.starts_with('-') || arg == "-" {
            positionals.push(arg);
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
                .or_else(|| words.next().map(String::as_str))
                .ok_or_else(|| Error::usage(format!("argument {flag}: expected one argument")))
        };
        match flag {
            "-o" | "--output" => options.output = value()?.into(),
            "--log" => options.log = Some(value()?.into()),
            "--strip" => options.strip.push(value()?.to_owned()),
            "--trailer" | "--max-candidates" => {
                let raw = value()?;
                let integer = raw.parse::<i64>().map_err(|_| {
                    Error::usage(format!("argument {flag}: invalid int value: {raw:?}"))
                })?;
                if flag == "--trailer" {
                    options.trailer = Some(integer);
                } else {
                    options.max_candidates = integer;
                }
            }
            _ if inline.is_some() => {
                return Err(Error::usage(format!("unrecognized arguments: {arg}")))
            }
            "--" => literal = true,
            "--json" => {}
            "--debug" => options.debug = true,
            "--extra-hashes" => options.extra_hashes = true,
            "--no-hash-inputs" => options.no_hash_inputs = true,
            "--no-run-summary" => options.no_run_summary = true,
            "--verify-stored-hash" => options.verify_stored_hash = true,
            "--strict" => options.strict = true,
            "--scan" => options.scan = true,
            "--quarantine-archive" => options.quarantine_archive = true,
            "--read-only-outputs" => options.read_only_outputs = true,
            _ => return Err(Error::usage(format!("unrecognized arguments: {arg}"))),
        }
    }
    let mut missing = Vec::new();
    if positionals.is_empty() {
        missing.push("encrypted");
    }
    if positionals.len() < 2 {
        missing.push("source");
    }
    if options.output.as_os_str().is_empty() {
        missing.push("-o/--output");
    }
    if !missing.is_empty() {
        return Err(Error::usage(format!(
            "the following arguments are required: {}",
            missing.join(", ")
        )));
    }
    options.encrypted = positionals[0].into();
    options.source = positionals[1..].iter().map(|path| (*path).into()).collect();
    Ok(options)
}
