// SPDX-License-Identifier: GPL-3.0-or-later
use amanecer_model::{CommandResult, Error, ErrorClass};
use amanecer_ops::{CarveOptions, Operation};
use serde_json::json;
use std::process::ExitCode;

pub fn run(argv: &[String], args: &[String]) -> ExitCode {
    let json_mode = args
        .iter()
        .take_while(|arg| *arg != "--")
        .any(|arg| arg == "--json");
    let parsed = super::unlock::extract(args).and_then(|(unlock, args)| {
        let mut options = parse(&args)?;
        options.unlock = unlock;
        Ok(options)
    });
    match parsed.and_then(|options| options.run(argv, json_mode, |line| eprintln!("{line}"))) {
        Ok(result) => {
            let code = result.error.as_ref().map_or(0, Error::exit_code);
            if json_mode {
                print(CommandResult {
                    amanecer_version: super::VERSION,
                    op: Operation::Carve.id(),
                    ok: code == 0,
                    exit_code: code,
                    error: result.error,
                    result: Some(json!({"lines":result.lines})),
                    manifest: Some(result.manifest),
                })
            } else {
                for line in result.lines {
                    println!("{line}");
                }
                ExitCode::from(code)
            }
        }
        Err(error) => {
            let prefix = if error.class == ErrorClass::NothingFound {
                "amanecer: "
            } else {
                "amanecer: error: "
            };
            eprintln!("{prefix}{}", error.message);
            let code = error.exit_code();
            if json_mode {
                return print(CommandResult {
                    amanecer_version: super::VERSION,
                    op: Operation::Carve.id(),
                    ok: false,
                    exit_code: code,
                    error: Some(error),
                    result: Some(json!({"lines":[]})),
                    manifest: None,
                });
            }
            ExitCode::from(code)
        }
    }
}

fn print(envelope: CommandResult<serde_json::Value, serde_json::Value>) -> ExitCode {
    if let Err(error) = super::print_json(&envelope) {
        eprintln!("amanecer: could not write result: {error}");
        ExitCode::FAILURE
    } else {
        ExitCode::from(envelope.exit_code)
    }
}

fn parse(args: &[String]) -> Result<CarveOptions, Error> {
    let mut options = CarveOptions::default();
    let mut args = args.iter();
    let mut positional = None;
    let mut literal = false;
    while let Some(arg) = args.next() {
        if literal || !arg.starts_with('-') || arg == "-" {
            if positional.replace(arg).is_some() {
                return Err(Error::usage("expected one image path"));
            }
            continue;
        }
        let (flag, inline) = if let Some((flag, value)) = arg.split_once('=') {
            (flag, Some(value))
        } else if let Some(path) = arg.strip_prefix("-o").filter(|path| !path.is_empty()) {
            ("-o", Some(path))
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
            "--image-format" => options.image_format = Some(value()?.into()),
            "--types" => options.types = Some(value()?.into()),
            "--cluster" => {
                options.cluster = Some(
                    value()?
                        .parse()
                        .map_err(|_| Error::usage("invalid cluster"))?,
                )
            }
            "--max-gap" => {
                options.max_gap = Some(
                    value()?
                        .parse()
                        .map_err(|_| Error::usage("invalid max gap"))?,
                )
            }
            "--search-budget" => {
                options.search_budget = Some(
                    value()?
                        .parse()
                        .map_err(|_| Error::usage("invalid search budget"))?,
                )
            }
            "--engine" => options.engine = Some(value()?.into()),
            "--log" => options.log = Some(value()?.into()),
            _ if inline.is_some() => return Err(Error::usage(format!("unsupported option {arg}"))),
            "--" => literal = true,
            "--json" => {}
            "--all-space" => options.all_space = true,
            "--no-fragments" => options.no_fragments = true,
            "--aligned-only" => options.aligned_only = true,
            "--no-text" => options.no_text = true,
            "--keep-small-text" => options.keep_small_text = true,
            "--extra-hashes" => options.extra_hashes = true,
            "--no-hash-inputs" => options.no_hash_inputs = true,
            "--no-run-summary" => options.no_run_summary = true,
            "--verify-stored-hash" => options.verify_stored_hash = true,
            "--strict" => options.strict = true,
            "--scan" => options.scan = true,
            "--quarantine-archive" => options.quarantine_archive = true,
            "--read-only-outputs" => options.read_only_outputs = true,
            _ => return Err(Error::usage(format!("unsupported option {arg}"))),
        }
    }
    let image = positional.ok_or_else(|| Error::usage("image path is required"))?;
    if options.output.as_os_str().is_empty() {
        return Err(Error::usage("give --output DIR"));
    }
    options.image = image.into();
    Ok(options)
}
