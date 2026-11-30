// SPDX-License-Identifier: GPL-3.0-or-later
use amanecer_model::{CommandResult, Error};
use amanecer_ops::{Operation, PstOptions};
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
    let [group, command, tail @ ..] = argv.get(start..)? else {
        return None;
    };
    if group != "pst" || !matches!(command.as_str(), "rebuild" | "export") {
        return None;
    }
    let json = argv
        .iter()
        .take_while(|arg| *arg != "--")
        .any(|arg| arg == "--json");
    Some(run(command, argv, &argv[..start], tail, json))
}

fn run(command: &str, argv: &[String], prefix: &[String], args: &[String], json: bool) -> ExitCode {
    let rebuild = command == "rebuild";
    let options = match parse(prefix, args, rebuild) {
        Ok(options) => options,
        Err(error) => {
            let message = format!("amanecer pst {command}: error: {}", error.message);
            if json {
                return print_envelope("unknown", Err(Error::usage(message)), None, None);
            }
            eprintln!("{message}");
            return ExitCode::from(2);
        }
    };
    let emit = |line: &str| eprintln!("{line}");
    let (op, result) = if rebuild {
        (
            Operation::PstRebuild.id(),
            options.run_rebuild(argv, json, emit),
        )
    } else {
        (
            Operation::PstExport.id(),
            options.run_export(argv, json, emit),
        )
    };
    match result {
        Ok(run) if json => {
            let lines = run
                .stdout
                .lines()
                .filter(|line| !line.trim().is_empty())
                .collect::<Vec<_>>();
            let result = Some(json!({"lines":lines}));
            print_envelope(op, run.error.map_or(Ok(()), Err), result, run.manifest)
        }
        Ok(run) => {
            print!("{}", run.stdout);
            ExitCode::from(run.error.as_ref().map_or(0, Error::exit_code))
        }
        Err(error) => {
            eprintln!("amanecer: error: {}", error.message);
            if json {
                print_envelope(op, Err(error), Some(json!({"lines":[]})), None)
            } else {
                ExitCode::from(error.exit_code())
            }
        }
    }
}

fn print_envelope(
    op: &'static str,
    status: Result<(), Error>,
    result: Option<Value>,
    manifest: Option<Value>,
) -> ExitCode {
    let code = status.as_ref().err().map_or(0, |error| error.exit_code());
    let envelope = CommandResult {
        amanecer_version: super::VERSION,
        op,
        ok: code == 0,
        exit_code: code,
        error: status.err(),
        result,
        manifest,
    };
    if let Err(error) = super::print_json(&envelope) {
        eprintln!("amanecer: could not write result: {error}");
        return ExitCode::FAILURE;
    }
    ExitCode::from(code)
}

fn parse(prefix: &[String], args: &[String], rebuild: bool) -> Result<PstOptions, Error> {
    let mut options = PstOptions::default();
    let mut args = prefix.iter().chain(args);
    let mut paths = Vec::new();
    let mut literal = false;
    while let Some(arg) = args.next() {
        if literal || !arg.starts_with('-') || arg == "-" {
            paths.push(arg);
            continue;
        }
        let (flag, inline) = arg
            .split_once('=')
            .map_or((arg.as_str(), None), |(flag, value)| (flag, Some(value)));
        if let Some(value) = inline.filter(|_| {
            matches!(
                flag,
                "--debug"
                    | "--json"
                    | "--strict"
                    | "--scan"
                    | "--quarantine-archive"
                    | "--read-only-outputs"
                    | "--extra-hashes"
                    | "--no-hash-inputs"
                    | "--no-run-summary"
                    | "--verify-stored-hash"
            )
        }) {
            return Err(Error::usage(format!(
                "argument {flag}: ignored explicit argument '{value}'"
            )));
        }
        let mut value = || {
            inline
                .or_else(|| args.next().map(String::as_str))
                .ok_or_else(|| Error::usage(format!("argument {flag}: expected one argument")))
        };
        match flag {
            "--" => literal = true,
            "--debug" => options.debug = true,
            "--json" => (),
            "--crypt" if rebuild => {
                let value = value()?;
                let crypt = value.parse::<i64>().map_err(|_| {
                    Error::usage(format!("argument --crypt: invalid int value: '{value}'"))
                })?;
                if !(0..=2).contains(&crypt) {
                    return Err(Error::usage(format!(
                        "argument --crypt: invalid choice: '{value}' (choose from 0, 1, 2)"
                    )));
                }
                options.crypt = crypt as u8;
            }
            "--layout" if rebuild => {
                let value = value()?;
                if !matches!(value, "auto" | "512" | "4k") {
                    return Err(Error::usage(format!(
                        "argument --layout: invalid choice: '{value}' (choose from auto, 512, 4k)"
                    )));
                }
                options.layout = value.into();
            }
            "--strip-tail" if rebuild => {
                let value = value()?;
                options.strip_tail = value.parse().map_err(|_| {
                    Error::usage(format!(
                        "argument --strip-tail: invalid int value: '{value}'"
                    ))
                })?;
            }
            "--log" => options.log = Some(value()?.into()),
            "--strict" => options.strict = true,
            "--scan" => options.scan = true,
            "--quarantine-archive" => options.quarantine_archive = true,
            "--read-only-outputs" => options.read_only_outputs = true,
            "--extra-hashes" => options.extra_hashes = true,
            "--no-hash-inputs" => options.no_hash_inputs = true,
            "--no-run-summary" => options.no_run_summary = true,
            "--verify-stored-hash" => options.verify_stored_hash = true,
            _ => return Err(Error::usage(format!("unrecognized arguments: {arg}"))),
        }
    }
    match paths.as_slice() {
        [input, output] => {
            options.input = (*input).into();
            options.output = (*output).into();
        }
        [] => {
            return Err(Error::usage(
                "the following arguments are required: input, output",
            ))
        }
        [_] => return Err(Error::usage("the following arguments are required: output")),
        [_, _, extras @ ..] => {
            let extras = extras.iter().map(|arg| arg.as_str()).collect::<Vec<_>>();
            return Err(Error::usage(format!(
                "unrecognized arguments: {}",
                extras.join(" ")
            )));
        }
    }
    Ok(options)
}
