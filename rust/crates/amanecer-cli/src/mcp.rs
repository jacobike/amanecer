// SPDX-License-Identifier: GPL-3.0-or-later
use amanecer_model::Error;
use std::{env, io, path::PathBuf, process::ExitCode, time::Duration};

pub fn run(args: &[String]) -> ExitCode {
    let json = args
        .iter()
        .take_while(|arg| *arg != "--")
        .any(|arg| arg == "--json");
    let mut transcript = Vec::new();
    let result = if json {
        serve(args, &mut transcript)
    } else {
        serve(args, io::stdout().lock())
    };
    if let Err(error) = &result {
        eprintln!("amanecer: error: {}", error.message);
    }
    if json {
        let result = result.map(|()| {
            let text = String::from_utf8(transcript).expect("MCP emits UTF-8 JSON");
            let lines: Vec<_> = text.lines().collect();
            (serde_json::json!({"lines": lines}), 0)
        });
        super::call::render("mcp", args, result, |_| String::new())
    } else {
        ExitCode::from(result.err().as_ref().map_or(0, Error::exit_code))
    }
}

fn serve(args: &[String], output: impl io::Write) -> Result<(), Error> {
    let mut case = env::var_os("AMANECER_CASE").map(PathBuf::from);
    let mut limit = 65536;
    let mut timeout = Duration::from_secs(600);
    let mut allow_writes = false;
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        let (flag, inline) = arg
            .split_once('=')
            .map_or((arg.as_str(), None), |(key, value)| (key, Some(value)));
        let mut value = || {
            inline
                .or_else(|| args.next().map(String::as_str))
                .ok_or_else(|| Error::usage(format!("{flag} needs a value")))
        };
        match flag {
            "--json" if inline.is_none() => {}
            "--case" => case = Some(value()?.into()),
            "--allow-writes" if inline.is_none() => allow_writes = true,
            "--max-output-bytes" => {
                limit = value()?
                    .parse()
                    .map_err(|_| Error::usage("--max-output-bytes needs an integer"))?
            }
            "--timeout" => timeout = super::deadline::seconds(value()?)?,
            _ => return Err(Error::usage(format!("unsupported option {arg}"))),
        }
    }
    let case = case
        .filter(|path| !path.as_os_str().is_empty())
        .ok_or_else(|| Error::usage("give --case DIR (or set AMANECER_CASE): the folder for the step log, approvals and jobs, outside the evidence"))?;
    amanecer_mcp::serve(
        &case,
        limit,
        allow_writes,
        io::stdin().lock(),
        output,
        move |case, op, args| super::jobs::mcp_client(case, op, args, timeout, allow_writes),
    )
    .map_err(|error| Error::failed(error.to_string()))
}
