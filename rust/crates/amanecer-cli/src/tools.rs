// SPDX-License-Identifier: GPL-3.0-or-later
use amanecer_model::Error;
use amanecer_ops::{InstallOptions, Operation, RefreshOptions, StaleOptions};
use serde_json::Value;
use std::process::ExitCode;

pub fn dispatch(args: &[String]) -> Option<ExitCode> {
    let [group, command, rest @ ..] = args else {
        return None;
    };
    if group != "tools" {
        return None;
    }
    Some(match command.as_str() {
        "install" => render(Operation::ToolsInstall, rest, install(rest), install_text),
        "stale" => render(Operation::ToolsStale, rest, stale(rest), stale_text),
        "refresh" => render(Operation::ToolsRefresh, rest, refresh(rest), |value| {
            refresh_text(value, rest.iter().any(|arg| arg == "--run"))
        }),
        _ => return None,
    })
}

fn render(
    operation: Operation,
    args: &[String],
    result: Result<Value, Error>,
    human: impl FnOnce(&Value) -> String,
) -> ExitCode {
    let json = args
        .iter()
        .take_while(|arg| *arg != "--")
        .any(|arg| arg == "--json");
    if !json {
        if let Ok(value) = &result {
            let text = human(value);
            if !text.is_empty() {
                println!("{text}");
            }
            return ExitCode::SUCCESS;
        }
    }
    super::call::render(operation.id(), args, result.map(|value| (value, 0)), |_| {
        String::new()
    })
}

fn install(args: &[String]) -> Result<Value, Error> {
    let mut id = None;
    let mut literal = false;
    for arg in args {
        if !literal {
            match arg.as_str() {
                "--json" => continue,
                "--" => {
                    literal = true;
                    continue;
                }
                _ if arg.starts_with('-') => return Err(unrecognized(arg)),
                _ => {}
            }
        }
        if id.replace(arg.clone()).is_some() {
            return Err(unrecognized(arg));
        }
    }
    InstallOptions {
        id: id.ok_or_else(|| Error::usage("the following arguments are required: id"))?,
    }
    .run()
}

fn stale(args: &[String]) -> Result<Value, Error> {
    let mut options = StaleOptions::default();
    let mut remaining = args.iter().map(String::as_str);
    while let Some(arg) = remaining.next() {
        let (flag, value) = arg
            .split_once('=')
            .map_or((arg, None), |(flag, value)| (flag, Some(value)));
        match flag {
            "--json" if value.is_none() => {}
            "--days" => {
                let value = value
                    .or_else(|| remaining.next())
                    .ok_or_else(|| Error::usage("argument --days: expected one argument"))?;
                options.days = value.parse().map_err(|_| {
                    Error::usage(format!("argument --days: invalid int value: {value:?}"))
                })?;
            }
            _ => return Err(unrecognized(arg)),
        }
    }
    Ok(options.run())
}

fn refresh(args: &[String]) -> Result<Value, Error> {
    let mut options = RefreshOptions::default();
    for arg in args {
        match arg.as_str() {
            "--json" => {}
            "--online" => options.online = true,
            "--run" => options.run = true,
            _ => return Err(unrecognized(arg)),
        }
    }
    options.run()
}

fn unrecognized(arg: &str) -> Error {
    Error::usage(format!("unrecognized arguments: {arg}"))
}

fn install_text(result: &Value) -> String {
    result["suggested"]
        .as_str()
        .unwrap_or("no install recipe in the catalogue")
        .to_owned()
}

fn stale_text(result: &Value) -> String {
    result["tools"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|tool| {
            let id = tool["id"].as_str().unwrap_or_default();
            let status = tool["status"].as_str().unwrap_or_default();
            let last = tool["last_commit"]
                .as_str()
                .filter(|s| !s.is_empty())
                .unwrap_or("unknown");
            format!("{id:40} {status:10} last commit {last}")
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn refresh_text(result: &Value, requested_run: bool) -> String {
    let mut text = result["commands"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect::<Vec<_>>()
        .join("\n");
    if !requested_run {
        text.push_str("\n(printed only; add --run to execute)");
    }
    text
}
