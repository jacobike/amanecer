// SPDX-License-Identifier: GPL-3.0-or-later
use amanecer_model::{CommandResult, Error};
use amanecer_ops::{Operation, RecoverOptions};
use serde_json::json;
use std::process::ExitCode;

pub fn run(argv: &[String], args: &[String]) -> ExitCode {
    let json = args
        .iter()
        .take_while(|arg| *arg != "--")
        .any(|arg| arg == "--json");
    let op = Operation::Recover;
    let result =
        parse(args).and_then(|options| options.run(argv, json, |line| eprintln!("{line}")));
    let result = match result {
        Ok(result) => result,
        Err(error) => return super::finish(op, json, Err(error), None),
    };
    let code = result.error.as_ref().map_or(0, Error::exit_code);
    if json {
        let envelope = CommandResult {
            amanecer_version: super::VERSION,
            op: op.id(),
            ok: code == 0,
            exit_code: code,
            error: result.error,
            result: Some(json!({"lines":result.lines})),
            manifest: Some(result.manifest),
        };
        if let Err(error) = super::print_json(&envelope) {
            eprintln!("amanecer: could not write result: {error}");
            return ExitCode::FAILURE;
        }
    } else {
        print!("{}", result.stdout);
    }
    ExitCode::from(code)
}

fn parse(args: &[String]) -> Result<RecoverOptions, Error> {
    let (unlock, args) = super::unlock::extract(args)?;
    let mut options = RecoverOptions {
        unlock,
        ..RecoverOptions::default()
    };
    let mut args = args.iter().map(String::as_str);
    let mut input = None;
    let mut literal = false;
    while let Some(arg) = args.next() {
        if literal || !arg.starts_with('-') {
            if input.replace(arg).is_some() {
                return Err(Error::usage("expected one image path"));
            }
            continue;
        }
        let (flag, inline) = if let Some(output) = arg
            .strip_prefix("-o")
            .filter(|v| !v.is_empty() && !v.starts_with('='))
        {
            ("-o", Some(output))
        } else {
            arg.split_once('=')
                .map_or((arg, None), |(flag, value)| (flag, Some(value)))
        };
        let mut value = || {
            inline
                .or_else(|| args.next())
                .ok_or_else(|| Error::usage(format!("{flag} needs a value")))
        };
        match flag {
            "--" => literal = true,
            "--json" => {}
            "-o" | "--output" => options.output = value()?.into(),
            "--format" => options.format = Some(value()?.into()),
            "--image-format" => options.image_format = Some(value()?.into()),
            "--capacity" => options.capacity = value()?.into(),
            "--shadows" => options.shadows = value()?.into(),
            "--parent" => options
                .parent
                .get_or_insert_with(Vec::new)
                .push(value()?.into()),
            "--snapshot" => options.snapshot = Some(value()?.into()),
            "--passphrase-file" => options.passphrase_file = Some(value()?.into()),
            "--cluster" => {
                options.cluster = value()?
                    .parse()
                    .map_err(|_| Error::usage("invalid cluster size"))?
            }
            "--only" => options.only = Some(super::undelete::offset(value()?)?),
            "--host-offset" => {
                options.host_offset = Some(
                    value()?
                        .parse()
                        .map_err(|_| Error::usage("invalid host offset"))?,
                )
            }
            "--log" => options.log = Some(value()?.into()),
            "--no-host-fs" => options.no_host_fs = true,
            "--headerless" => options.headerless = true,
            "--no-headerless" => options.no_headerless = true,
            "--no-chain" => options.no_chain = true,
            "--no-mft-hint" => options.no_mft_hint = true,
            "--no-log-replay" => options.no_log_replay = true,
            "--include-live" => options.include_live = true,
            "--no-guest" => options.no_guest = true,
            "--extract" => options.extract = true,
            "--deleted" => options.deleted = true,
            "--carve" => options.carve = true,
            "-v" | "--verbose" => options.verbose = true,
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
    options.image = input
        .ok_or_else(|| Error::usage("image path is required"))?
        .into();
    if options.output.as_os_str().is_empty() {
        return Err(Error::usage("give --output DIR"));
    }
    Ok(options)
}
