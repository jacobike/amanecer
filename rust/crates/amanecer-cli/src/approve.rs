// SPDX-License-Identifier: GPL-3.0-or-later
use amanecer_model::Error;
use amanecer_ops::approval;
use serde_json::Value;
use std::{
    env,
    io::{self, Write},
    path::PathBuf,
    process::ExitCode,
};

pub fn run(args: &[String]) -> ExitCode {
    let json = args
        .iter()
        .take_while(|arg| *arg != "--")
        .any(|arg| arg == "--json");
    let result = if json {
        Err(Error::usage("approve is interactive only (no --json)"))
    } else {
        parse(args).and_then(|(step_id, case)| {
            let stdin = io::stdin();
            let record = approval::approve(
                &case,
                step_id,
                |line| writeln!(io::stdout().lock(), "{line}"),
                |prompt| {
                    let mut stdout = io::stdout().lock();
                    write!(stdout, "{prompt}")?;
                    stdout.flush()?;
                    let mut typed = String::new();
                    stdin.read_line(&mut typed)?;
                    Ok(typed)
                },
            )?;
            let value =
                serde_json::to_value(record).map_err(|error| Error::failed(error.to_string()))?;
            Ok((value, 0))
        })
    };
    if json {
        if let Err(error) = &result {
            eprintln!("amanecer: error: {}", error.message);
        }
    }
    super::call::render("approve", args, result, |record| {
        let id = record["step_id"].as_str().unwrap_or_default();
        let reasons = record["approvals"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .collect::<Vec<_>>();
        format!("approved {id} ({})", reasons.join(", "))
    })
}

fn parse(args: &[String]) -> Result<(&str, PathBuf), Error> {
    let mut args = args.iter().map(String::as_str);
    let mut case = None;
    let mut step_id = None;
    let mut positional_only = false;
    while let Some(arg) = args.next() {
        if !positional_only {
            if arg == "--" {
                positional_only = true;
                continue;
            }
            if arg == "--case" {
                case = Some(
                    args.next()
                        .ok_or_else(|| Error::usage("--case needs a value"))?,
                );
                continue;
            }
            if let Some(path) = arg.strip_prefix("--case=") {
                case = Some(path);
                continue;
            }
            if arg.starts_with('-') {
                return Err(Error::usage(format!("unsupported option {arg}")));
            }
        }
        if step_id.replace(arg).is_some() {
            return Err(Error::usage("approve requires one step id"));
        }
    }
    let step_id = step_id.ok_or_else(|| Error::usage("approve requires one step id"))?;
    let case = case.filter(|path| !path.is_empty()).map(PathBuf::from)
        .or_else(|| env::var_os("AMANECER_CASE").filter(|path| !path.is_empty()).map(PathBuf::from))
        .ok_or_else(|| Error::usage("give --case DIR (or set AMANECER_CASE): the folder for the step log, approvals and jobs, outside the evidence"))?;
    Ok((step_id, case))
}
