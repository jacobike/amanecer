// SPDX-License-Identifier: GPL-3.0-or-later
use amanecer_model::{CommandResult, Error, ErrorClass};
use amanecer_ops::case;
use std::{path::Path, process::ExitCode, time::Duration};

pub fn run(args: &[String]) -> ExitCode {
    let json = args
        .iter()
        .take_while(|arg| *arg != "--")
        .any(|arg| arg == "--json");
    let result = parse(args).and_then(|(log, output, timeout)| {
        case::replay(log, output, |case, step| {
            super::jobs::step_result(case, step, timeout)
        })
    });
    let (result, error) = match result {
        Ok(result) => {
            let error = (result["verified"] != true).then(|| Error {
                class: ErrorClass::CheckFailed,
                message: "exit code 1".into(),
            });
            (Some(result), error)
        }
        Err(error) => (None, Some(error)),
    };
    let code = error.as_ref().map_or(0, Error::exit_code);
    if json {
        let envelope = CommandResult {
            amanecer_version: super::VERSION,
            op: "replay",
            ok: code == 0,
            exit_code: code,
            error,
            result,
            manifest: None,
        };
        if let Err(error) = super::print_json(&envelope) {
            eprintln!("amanecer: could not write result: {error}");
            return ExitCode::FAILURE;
        }
    } else if let Some(result) = result {
        let chain = joined(&result["chain_errors"]);
        println!("chain: {}", if chain.is_empty() { "ok" } else { &chain });
        for step in result["steps"].as_array().into_iter().flatten() {
            let outcome = if step["match"] == true {
                "match".into()
            } else {
                format!("DIFFERS: {}", joined(&step["differences"]))
            };
            let seq = step["seq"].as_u64().unwrap_or_default();
            let op = step["op"].as_str().unwrap_or_default();
            println!("{seq:4} {op}: {outcome}");
        }
        println!(
            "{}",
            if code == 0 {
                "replay verified"
            } else {
                "replay found differences"
            }
        );
    } else if let Some(error) = error {
        eprintln!("amanecer: {}", error.message);
    }
    ExitCode::from(code)
}

fn joined(value: &serde_json::Value) -> String {
    value
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(serde_json::Value::as_str)
        .collect::<Vec<_>>()
        .join("; ")
}

fn parse(args: &[String]) -> Result<(&Path, &Path, Option<Duration>), Error> {
    let mut log = None;
    let mut output = None;
    let mut timeout = None;
    let mut literal = false;
    let mut args = args.iter().map(String::as_str);
    while let Some(arg) = args.next() {
        if literal || !arg.starts_with('-') {
            if log.replace(Path::new(arg)).is_some() {
                return Err(Error::usage("expected one case log path"));
            }
            continue;
        }
        let (flag, inline) = arg
            .split_once('=')
            .map_or((arg, None), |(flag, value)| (flag, Some(value)));
        let mut value = || {
            inline
                .or_else(|| args.next())
                .ok_or_else(|| Error::usage(format!("{flag} needs a value")))
        };
        match flag {
            "--" => literal = true,
            "--json" => {}
            "--into" => output = Some(Path::new(value()?)),
            "--timeout" => timeout = Some(super::deadline::seconds(value()?)?),
            _ => return Err(Error::usage(format!("unsupported option {arg}"))),
        }
    }
    Ok((
        log.ok_or_else(|| Error::usage("case log path is required"))?,
        output.ok_or_else(|| Error::usage("--into is required"))?,
        timeout,
    ))
}
