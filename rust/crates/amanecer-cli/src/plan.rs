// SPDX-License-Identifier: GPL-3.0-or-later
use amanecer_model::Error;
use amanecer_ops::plan::{self, PlanOptions};
use std::process::ExitCode;

pub fn run(args: &[String]) -> ExitCode {
    let result = match parse(args) {
        Ok(options) => options.run().map(|result| (result, 0)),
        Err(error) => return super::call::render("unknown", args, Err(error), plan::human),
    };
    if let Err(error) = &result {
        if args
            .iter()
            .take_while(|arg| *arg != "--")
            .any(|arg| arg == "--json")
        {
            eprintln!("amanecer: error: {}", error.message);
        }
    }
    super::call::render("plan", args, result, plan::human)
}

fn parse(args: &[String]) -> Result<PlanOptions, Error> {
    let mut options = PlanOptions::default();
    let mut literal = false;
    let mut args = args.iter().map(String::as_str).peekable();
    let mut unknown = Vec::new();
    while let Some(arg) = args.next() {
        if arg == "--" && !literal {
            literal = true;
            continue;
        }
        if literal || arg == "-" || !arg.starts_with('-') || negative_number(arg) {
            if options.goal.is_none() {
                options.goal = Some(arg.to_owned());
            } else {
                unknown.push(arg);
            }
            continue;
        }
        let (flag, inline) = arg
            .split_once('=')
            .map_or((arg, None), |(flag, value)| (flag, Some(value)));
        let canonical = ["--goal-file", "--from", "--into", "--json", "--debug"]
            .into_iter()
            .find(|candidate| flag.len() > 2 && candidate.starts_with(flag));
        let Some(canonical) = canonical else {
            unknown.push(arg);
            continue;
        };
        if matches!(canonical, "--json" | "--debug") {
            if let Some(value) = inline {
                return Err(Error::usage(format!("amanecer plan: error: argument {canonical}: ignored explicit argument '{value}'")));
            }
            continue;
        }
        let value = inline
            .or_else(|| {
                args.next_if(|arg| !arg.starts_with('-') || *arg == "-" || negative_number(arg))
            })
            .ok_or_else(|| {
                Error::usage(format!(
                    "amanecer plan: error: argument {canonical}: expected one argument"
                ))
            })?;
        match canonical {
            "--goal-file" => options.goal_file = Some(value.to_owned()),
            "--from" => options.source.push(value.to_owned()),
            "--into" => options.into = Some(value.to_owned()),
            _ => unreachable!("known option"),
        }
    }
    if !unknown.is_empty() {
        return Err(Error::usage(format!(
            "amanecer: error: unrecognized arguments: {}",
            unknown.join(" ")
        )));
    }
    Ok(options)
}

fn negative_number(value: &str) -> bool {
    let Some(text) = value.strip_prefix('-') else {
        return false;
    };
    let (whole, fraction) = text
        .split_once('.')
        .map_or((text, None), |(whole, fraction)| (whole, Some(fraction)));
    whole.bytes().all(|byte| byte.is_ascii_digit())
        && fraction.map_or(!whole.is_empty(), |fraction| {
            !fraction.is_empty() && fraction.bytes().all(|byte| byte.is_ascii_digit())
        })
}
