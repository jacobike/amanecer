// SPDX-License-Identifier: GPL-3.0-or-later
use amanecer_model::Error;
use amanecer_ops::{Operation, ShadowsOptions};
use std::process::ExitCode;

pub fn run(op: Operation, argv: &[String], args: &[String]) -> ExitCode {
    let json = args
        .iter()
        .take_while(|arg| *arg != "--")
        .any(|arg| arg == "--json");
    let result = super::unlock::extract(args).and_then(|(unlock, remaining)| {
        let mut options = parse(op, &remaining)?;
        options.unlock = unlock;
        options.run(argv, json, |line| eprintln!("{line}"))
    });
    let result = match result {
        Ok(result) => result,
        Err(error) => return super::finish(op, json, Err(error), None),
    };
    let code = result.error.as_ref().map_or(0, Error::exit_code);
    if json {
        let envelope = result.into_reply(op);
        if let Err(error) = super::print_json(&envelope) {
            eprintln!("amanecer: could not write result: {error}");
            return ExitCode::FAILURE;
        }
    } else {
        for line in result.lines {
            println!("{line}");
        }
    }
    ExitCode::from(code)
}

fn parse(op: Operation, args: &[String]) -> Result<ShadowsOptions, Error> {
    let mut options = ShadowsOptions::default();
    let extracting = matches!(op, Operation::ShadowsExtract);
    let mut args = args.iter();
    let mut image = None;
    let mut literal = false;
    while let Some(arg) = args.next() {
        if literal || !arg.starts_with('-') {
            if image.replace(arg).is_some() {
                return Err(Error::usage("expected one image path"));
            }
            continue;
        }
        let (flag, inline) = arg
            .strip_prefix("-o")
            .filter(|str| !str.is_empty() && !str.starts_with('='))
            .map_or_else(
                || {
                    arg.split_once('=')
                        .map_or((arg.as_str(), None), |(key, val)| (key, Some(val)))
                },
                |val| ("-o", Some(val)),
            );
        let mut value = || {
            inline
                .or_else(|| args.next().map(String::as_str))
                .ok_or_else(|| Error::usage(format!("{flag} needs a value")))
        };
        match flag {
            "--" => literal = true,
            "--json" => {}
            "--image-format" => options.image_format = Some(value()?.into()),
            "--log" => options.log = Some(value()?.into()),
            "-o" | "--output" if extracting => options.output = Some(value()?.into()),
            "--index" if extracting => {
                options.index = Some(
                    value()?
                        .parse()
                        .map_err(|_| Error::usage("invalid shadow index"))?,
                )
            }
            "--volume-offset" if extracting => {
                options.volume_offset = Some(crate::undelete::offset(value()?)?)
            }
            "--whole-disk" if extracting => options.whole_disk = true,
            "--strict" if extracting => options.strict = true,
            "--scan" if extracting => options.scan = true,
            "--quarantine-archive" if extracting => options.quarantine_archive = true,
            "--read-only-outputs" if extracting => options.read_only_outputs = true,
            "--extra-hashes" => options.extra_hashes = true,
            "--no-hash-inputs" => options.no_hash_inputs = true,
            "--no-run-summary" => options.no_run_summary = true,
            "--verify-stored-hash" => options.verify_stored_hash = true,
            _ => return Err(Error::usage(format!("unsupported option {arg}"))),
        }
    }
    options.image = image
        .ok_or_else(|| Error::usage("image path is required"))?
        .into();
    if extracting
        && options
            .output
            .as_ref()
            .is_none_or(|path| path.as_os_str().is_empty())
    {
        return Err(Error::usage("give --output DIR"));
    }
    Ok(options)
}
