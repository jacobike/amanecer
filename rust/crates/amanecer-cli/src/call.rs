// SPDX-License-Identifier: GPL-3.0-or-later
use amanecer_model::{CommandResult, Error, ErrorClass};
use amanecer_ops::{
    case::{client_operation, execute},
    Operation,
};
use serde_json::{json, Value};
use std::{env, path::Path, process::ExitCode};

pub fn run(args: &[String]) -> ExitCode {
    render("call", args, call(args), |result| {
        serde_json::to_string_pretty(result).expect("JSON value")
    })
}

pub fn register(args: &[String]) -> ExitCode {
    let registration = parse(args).and_then(|parsed| {
        let [evidence] = parsed.positionals.as_slice() else {
            return Err(Error::usage("evidence register requires one path"));
        };
        let (reply, _) = parsed.run(Operation::EvidenceRegister, json!({"path":evidence}))?;
        let code = reply["exit_code"].as_u64().unwrap_or(1) as u8;
        Ok((reply["result"].clone(), code))
    });
    render("evidence.register", args, registration, |result| {
        format!(
            "{}  {}  sha256 {}",
            result["id"].as_str().unwrap_or_default(),
            result["path"].as_str().unwrap_or_default(),
            result["sha256"].as_str().unwrap_or_default()
        )
    })
}

pub(super) fn render(
    op: &'static str,
    args: &[String],
    result: Result<(Value, u8), Error>,
    human: impl FnOnce(&Value) -> String,
) -> ExitCode {
    let json_mode = args
        .iter()
        .take_while(|arg| *arg != "--")
        .any(|arg| arg == "--json");
    let (result, error, code) = match result {
        Ok((value, code)) => {
            let error = (code != 0).then(|| Error {
                class: if code == 2 {
                    ErrorClass::Usage
                } else {
                    ErrorClass::CheckFailed
                },
                message: format!("exit code {code}"),
            });
            (Some(value), error, code)
        }
        Err(error) => {
            let code = error.exit_code();
            (None, Some(error), code)
        }
    };
    if json_mode {
        let envelope = CommandResult::<Value, Value> {
            amanecer_version: super::VERSION,
            error,
            exit_code: code,
            manifest: None,
            ok: code == 0,
            op,
            result,
        };
        if let Err(error) = super::print_json(&envelope) {
            eprintln!("amanecer: could not write result: {error}");
            return ExitCode::FAILURE;
        }
    } else if let Some(error) = error {
        eprintln!("amanecer: error: {}", error.message);
    } else if let Some(result) = result {
        println!("{}", human(&result));
    }
    ExitCode::from(code)
}

struct CaseArgs<'a> {
    positionals: Vec<&'a str>,
    case: String,
    timeout: Option<std::time::Duration>,
}

impl CaseArgs<'_> {
    fn run(&self, op: Operation, params: Value) -> Result<(Value, Option<Value>), Error> {
        let case = Path::new(&self.case);
        match self.timeout {
            Some(timeout) => super::deadline::run(case, op, params, timeout),
            None => execute(case, op, params),
        }
    }
}

fn parse(args: &[String]) -> Result<CaseArgs<'_>, Error> {
    let mut args = args.iter();
    let mut positionals = Vec::new();
    let mut case = env::var("AMANECER_CASE").ok();
    let mut timeout = None;
    let mut literal = false;
    while let Some(arg) = args.next() {
        if !literal {
            if arg == "--json" {
                continue;
            }
            if arg == "--" {
                literal = true;
                continue;
            }
            if arg == "--case" {
                case = Some(
                    args.next()
                        .ok_or_else(|| Error::usage("--case needs a value"))?
                        .clone(),
                );
                continue;
            }
            if let Some(name) = arg.strip_prefix("--case=") {
                case = Some(name.into());
                continue;
            }
            if arg == "--timeout" {
                timeout = Some(super::deadline::seconds(
                    args.next()
                        .ok_or_else(|| Error::usage("--timeout needs a value"))?,
                )?);
                continue;
            }
            if let Some(seconds) = arg.strip_prefix("--timeout=") {
                timeout = Some(super::deadline::seconds(seconds)?);
                continue;
            }
            if arg.starts_with('-') {
                return Err(Error::usage(format!("unsupported option {arg}")));
            }
        }
        positionals.push(arg.as_str());
    }
    let case = case
        .filter(|value| !value.is_empty())
        .ok_or_else(|| Error::usage("give --case DIR (or set AMANECER_CASE)"))?;
    Ok(CaseArgs {
        positionals,
        case,
        timeout,
    })
}

fn call(args: &[String]) -> Result<(Value, u8), Error> {
    let parsed = parse(args)?;
    let [id, args] = parsed.positionals.as_slice() else {
        return Err(Error::usage(
            "call requires an operation and a parameter object",
        ));
    };
    let params = parse_params(args).ok_or_else(|| Error::usage("PARAMS must be a JSON object"))?;
    if let Some(response) =
        super::jobs::call_client(Path::new(&parsed.case), id, &params, parsed.timeout)
    {
        return response;
    }
    let op = client_operation(id)
        .ok_or_else(|| Error::usage(format!("{id} is unavailable in the Rust client runtime")))?;
    let (envelope, step) = parsed.run(op, params)?;
    let code = envelope["exit_code"].as_u64().unwrap_or(1) as u8;
    let result = envelope["result"].clone();
    let step = step.map(|mut step| {
        step["result"] = envelope;
        step
    });
    Ok((
        json!({"step":step,"result":result}),
        if step.is_some() {
            u8::from(code != 0)
        } else {
            code
        },
    ))
}

fn parse_params(input: &str) -> Option<Value> {
    if let Ok(value) = serde_json::from_str(input) {
        return Some(value);
    }
    // The UTCP CLI plugin passes Python's dictionary representation for object
    // arguments. Decode its string literals and boolean tokens without evaluation.
    let mut source = input.chars().peekable();
    let mut json = String::new();
    while let Some(ch) = source.next() {
        match ch {
            '\'' | '"' => {
                let mut value = String::new();
                loop {
                    match source.next()? {
                        end if end == ch => break,
                        '\\' => match source.next()? {
                            'x' => value.push(hex_char(&mut source, 2)?),
                            'u' => value.push(hex_char(&mut source, 4)?),
                            'U' => value.push(hex_char(&mut source, 8)?),
                            'n' => value.push('\n'),
                            't' => value.push('\t'),
                            'r' => value.push('\r'),
                            c @ ('\\' | '"' | '\'') => value.push(c),
                            _ => return None,
                        },
                        c => value.push(c),
                    }
                }
                json.push_str(&serde_json::to_string(&value).ok()?);
            }
            c if c.is_ascii_alphabetic() => {
                let mut token = c.to_string();
                while source
                    .peek()
                    .is_some_and(|next| next.is_ascii_alphanumeric() || *next == '_')
                {
                    token.push(source.next()?);
                }
                json.push_str(match token.as_str() {
                    "True" => "true",
                    "False" => "false",
                    "None" => "null",
                    _ => return None,
                });
            }
            c => json.push(c),
        }
    }
    serde_json::from_str(&json).ok()
}

fn hex_char(source: &mut impl Iterator<Item = char>, digits: usize) -> Option<char> {
    let mut code = 0;
    for _ in 0..digits {
        code = (code << 4) | source.next()?.to_digit(16)?;
    }
    char::from_u32(code)
}
