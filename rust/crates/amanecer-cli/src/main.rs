// SPDX-License-Identifier: GPL-3.0-or-later
#![forbid(unsafe_code)]

mod approve;
mod attachments;
mod call;
mod capabilities;
mod capacity;
mod carve;
mod deadline;
mod help;
mod jobs;
mod mcp;
mod plan;
mod probe;
mod pst;
mod read_only;
mod recover;
mod repair;
mod replay;
mod salvage;
mod scan;
mod shadows;
mod tools;
mod undelete;
mod unlock;

use amanecer_io::Format;
use amanecer_model::{CommandResult, Error, ErrorClass};
use amanecer_ops::{AdapterOptions, ConvertOptions, Operation, ToolsFilter};
use serde_json::{ser::Formatter, Serializer, Value};
use std::{env, io, path::Path, process::ExitCode};

const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Match the spacing of the reference CLI's JSON output.
struct PythonJson;

impl Formatter for PythonJson {
    fn begin_array_value<W: ?Sized + io::Write>(
        &mut self,
        writer: &mut W,
        first: bool,
    ) -> io::Result<()> {
        if first {
            Ok(())
        } else {
            writer.write_all(b", ")
        }
    }

    fn begin_object_key<W: ?Sized + io::Write>(
        &mut self,
        writer: &mut W,
        first: bool,
    ) -> io::Result<()> {
        self.begin_array_value(writer, first)
    }

    fn begin_object_value<W: ?Sized + io::Write>(&mut self, writer: &mut W) -> io::Result<()> {
        writer.write_all(b": ")
    }
}

fn print_json(value: &CommandResult<Value, Value>) -> Result<(), serde_json::Error> {
    use serde::Serialize;
    let mut bytes = Vec::new();
    value.serialize(&mut Serializer::with_formatter(&mut bytes, PythonJson))?;
    let line = String::from_utf8(bytes).expect("JSON serializer yields UTF-8");
    println!("{line}");
    Ok(())
}

fn parse_format(value: &str) -> Result<Format, Error> {
    Format::parse(value).ok_or_else(|| Error::usage(format!("unknown image format {value}")))
}

fn run(op: Operation, args: &[String]) -> Result<Value, Error> {
    if matches!(op, Operation::ToolsList) {
        return list_tools(args);
    }
    let mut format = Format::Auto;
    let mut path = None;
    let mut positionals_only = false;
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        if !positionals_only {
            match arg.as_str() {
                "--" => {
                    positionals_only = true;
                    continue;
                }
                "--json" | "--no-hash-inputs" | "--no-run-summary" => continue,
                "--image-format" => {
                    format = parse_format(
                        args.next()
                            .ok_or_else(|| Error::usage("--image-format needs a value"))?,
                    )?;
                    continue;
                }
                _ => {}
            }
            if let Some(value) = arg.strip_prefix("--image-format=") {
                format = parse_format(value)?;
                continue;
            }
            if arg.starts_with('-') {
                return Err(Error::usage(format!("unsupported option {arg}")));
            }
        }
        if path.replace(Path::new(arg)).is_some() {
            return Err(Error::usage("expected exactly one image path"));
        }
    }
    op.run(
        path.ok_or_else(|| Error::usage("image path is required"))?,
        format,
    )
}

fn list_tools(args: &[String]) -> Result<Value, Error> {
    let mut filter = ToolsFilter::default();
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        if arg == "--json" {
            continue;
        }
        let (option, inline) = arg
            .split_once('=')
            .map_or((arg.as_str(), None), |(key, value)| (key, Some(value)));
        let target = match option {
            "--tier" => &mut filter.tier,
            "--format" => &mut filter.format,
            "--operation" => &mut filter.operation,
            _ => return Err(Error::usage(format!("unsupported option {arg}"))),
        };
        let value = inline
            .or_else(|| args.next().map(String::as_str))
            .ok_or_else(|| Error::usage(format!("{option} needs a value")))?;
        *target = Some(value.to_owned());
    }
    filter.list()
}

fn finish(
    op: Operation,
    json: bool,
    result: Result<Value, Error>,
    manifest: Option<Value>,
) -> ExitCode {
    let (result, error) = match result {
        Ok(value) => (Some(value), None),
        Err(error) => (None, Some(error)),
    };
    finish_parts(op, json, result, error, manifest)
}

fn finish_parts(
    op: Operation,
    json: bool,
    result: Option<Value>,
    error: Option<Error>,
    manifest: Option<Value>,
) -> ExitCode {
    let check_failed = matches!(op, Operation::ImageVerify | Operation::VerifyOutput)
        && result
            .as_ref()
            .and_then(|value| value["verified"].as_bool())
            == Some(false);
    let code = error
        .as_ref()
        .map_or(u8::from(check_failed), Error::exit_code);
    let error = error.or_else(|| {
        check_failed.then(|| Error {
            class: ErrorClass::CheckFailed,
            message: "exit code 1".into(),
        })
    });
    if let Some(error) = error
        .as_ref()
        .filter(|error| error.class == ErrorClass::NothingFound)
    {
        eprintln!("amanecer: {}", error.message);
    }
    if json {
        let envelope = CommandResult::<Value, Value> {
            amanecer_version: VERSION,
            error,
            exit_code: code,
            manifest,
            ok: code == 0,
            op: op.id(),
            result,
        };
        if let Err(error) = print_json(&envelope) {
            eprintln!("amanecer: could not write result: {error}");
            return ExitCode::FAILURE;
        }
    } else if let Some(value) = result {
        if matches!(op, Operation::ImageConvert) {
            if let Some(line) = value["lines"][0].as_str() {
                println!("{line}");
            }
            return ExitCode::from(code);
        }
        println!(
            "{}",
            serde_json::to_string_pretty(&value).expect("valid JSON value")
        );
    } else if let Some(error) = error.filter(|error| error.class != ErrorClass::NothingFound) {
        eprintln!("amanecer: error: {}", error.message);
    }
    ExitCode::from(code)
}

fn parse_convert(args: &[String]) -> Result<ConvertOptions, Error> {
    let mut options = ConvertOptions::default();
    let mut positional = Vec::new();
    let mut arguments = args.iter();
    let mut literal = false;
    while let Some(arg) = arguments.next() {
        if literal || !arg.starts_with('-') {
            positional.push(arg.into());
            continue;
        }
        let (flag, inline) = arg
            .split_once('=')
            .map_or((arg.as_str(), None), |(flag, value)| (flag, Some(value)));
        let mut value = || {
            inline
                .or_else(|| arguments.next().map(String::as_str))
                .ok_or_else(|| Error::usage(format!("{flag} needs a value")))
        };
        match flag {
            "--" => literal = true,
            "--json" => {}
            "--extra-hashes" => options.extra_hashes = true,
            "--no-hash-inputs" => options.no_hash_inputs = true,
            "--no-run-summary" => options.no_run_summary = true,
            "--verify-stored-hash" => options.verify_stored_hash = true,
            "--log" => options.log = Some(value()?.into()),
            "--image-format" => options.image_format = Some(value()?.into()),
            _ => return Err(Error::usage(format!("unsupported option {arg}"))),
        }
    }
    let [image, output] = positional
        .try_into()
        .map_err(|_| Error::usage("image convert requires an image and an output path"))?;
    options.image = image;
    options.output = output;
    Ok(options)
}

fn run_adapter(op: Operation, args: &[String]) -> ExitCode {
    let result = (|| {
        let mut ids = Vec::new();
        let mut literal = false;
        for arg in args {
            if !literal {
                match arg.as_str() {
                    "--json" => continue,
                    "--" => {
                        literal = true;
                        continue;
                    }
                    arg if arg.starts_with('-') => {
                        return Err(Error::usage(format!("unsupported option {arg}")))
                    }
                    _ => {}
                }
            }
            ids.push(arg.clone());
        }
        op.adapter(&ids).map(|result| (result, 0))
    })();
    call::render(op.id(), args, result, |value| {
        if matches!(op, Operation::ToolsCheck) {
            return value["tools"]
                .as_array()
                .expect("tool status")
                .iter()
                .map(|tool| {
                    let id = tool["id"].as_str().expect("tool ID");
                    let adapter = tool["adapter"].as_str().unwrap_or("-");
                    let status = match tool["installed"].as_bool() {
                        None => "catalogued only",
                        Some(true) => "installed",
                        Some(false) => "missing",
                    };
                    format!("{id:20} {adapter:16} {status}")
                })
                .collect::<Vec<_>>()
                .join("\n");
        }
        value["adapters"]
            .as_array()
            .expect("adapter definitions")
            .iter()
            .map(|adapter| {
                let id = adapter["id"].as_str().expect("adapter id");
                if matches!(op, Operation::AdapterList) {
                    let ops = adapter["operations"]
                        .as_array()
                        .expect("adapter operations");
                    let ops = ops
                        .iter()
                        .filter_map(Value::as_str)
                        .collect::<Vec<_>>()
                        .join(", ");
                    let summary = adapter["summary"].as_str().unwrap_or("None");
                    format!("{id:16} {ops}  {summary}")
                } else {
                    let installed = if adapter["installed"] == true {
                        "installed"
                    } else {
                        "missing"
                    };
                    let sandbox = adapter["sandbox"].as_str().expect("adapter sandbox");
                    let binaries = adapter["binaries"]
                        .as_array()
                        .expect("adapter binaries")
                        .iter()
                        .map(|binary| {
                            format!(
                                "{} {} {}",
                                binary["name"].as_str().unwrap_or_default(),
                                binary["version"].as_str().unwrap_or_default(),
                                binary["pin"].as_str().unwrap_or_default()
                            )
                        })
                        .collect::<Vec<_>>()
                        .join(", ");
                    format!("{id:16} {installed}  sandbox: {sandbox}  {binaries}")
                }
            })
            .collect::<Vec<_>>()
            .join("\n")
    })
}

fn parse_adapter_run(args: &[String]) -> Result<AdapterOptions, Error> {
    let mut options = AdapterOptions::default();
    let mut positional = Vec::new();
    let mut args = args.iter();
    let mut literal = false;
    while let Some(arg) = args.next() {
        if literal || !arg.starts_with('-') {
            positional.push(arg);
            continue;
        }
        let (flag, inline) = arg
            .split_once('=')
            .map_or((arg.as_str(), None), |(k, v)| (k, Some(v)));
        let mut value = || {
            inline
                .or_else(|| args.next().map(String::as_str))
                .ok_or_else(|| Error::usage(format!("{flag} needs a value")))
        };
        match flag {
            "--" => literal = true,
            "--json" => {}
            "--param" => options.adapter.param.push(value()?.to_owned()),
            "--unsandboxed" => options.adapter.unsandboxed = true,
            "--timeout" => {
                options.adapter.timeout = Some(deadline::seconds(value()?)?.as_secs_f64())
            }
            "--log" => options.log = Some(value()?.into()),
            "--extra-hashes" => options.extra_hashes = true,
            "--no-hash-inputs" => options.no_hash_inputs = true,
            "--no-run-summary" => options.no_run_summary = true,
            "--verify-stored-hash" => options.verify_stored_hash = true,
            "--strict" => options.strict = true,
            "--read-only-outputs" => options.read_only_outputs = true,
            "--scan" => options.scan = true,
            "--quarantine-archive" => options.quarantine_archive = true,
            _ => return Err(Error::usage(format!("unsupported option {arg}"))),
        }
    }
    let [id, op, input, output] = positional.as_slice() else {
        return Err(Error::usage("adapter run requires ID OP INPUT OUTPUT"));
    };
    options.adapter.id = (*id).clone();
    options.adapter.operation = (*op).clone();
    options.adapter.input = input.as_str().into();
    options.adapter.output = output.as_str().into();
    Ok(options)
}

fn execute_adapter(argv: &[String], args: &[String]) -> ExitCode {
    let op = Operation::AdapterRun;
    let json = args
        .iter()
        .take_while(|arg| *arg != "--")
        .any(|arg| arg == "--json");
    match parse_adapter_run(args)
        .and_then(|options| options.run(argv, json, |line| eprintln!("{line}")))
    {
        Err(error) => finish(op, json, Err(error), None),
        Ok(report) if json => finish(
            op,
            true,
            report.error.map_or(Ok(report.result), Err),
            Some(report.manifest),
        ),
        Ok(report) => {
            println!("{}", report.message);
            ExitCode::from(report.error.as_ref().map_or(0, Error::exit_code))
        }
    }
}

/// Leaf parsers accept manifest options and JSON output after the command. Python
/// also accepts them before it. Keep the original argv for the evidence manifest.
fn command_arguments(argv: &[String]) -> std::borrow::Cow<'_, [String]> {
    use std::borrow::Cow;

    let mut start = 0;
    while let Some(flag) = argv.get(start) {
        match flag.as_str() {
            "--json"
            | "--extra-hashes"
            | "--no-hash-inputs"
            | "--no-run-summary"
            | "--verify-stored-hash" => start += 1,
            "--log"
                if argv
                    .get(start + 1)
                    .is_some_and(|value| !value.starts_with('-') || value == "-") =>
            {
                start += 2
            }
            _ if flag.starts_with("--log=") => start += 1,
            _ => break,
        }
    }
    if start == 0 || start == argv.len() {
        return Cow::Borrowed(argv);
    }
    let command = &argv[start..];
    if matches!(command[0].as_str(), "-h" | "--help" | "--version") {
        return Cow::Borrowed(command);
    }
    for op in amanecer_ops::schema::operations() {
        let path = op["cli"]["path"]
            .as_array()
            .expect("operation command path");
        if !command
            .iter()
            .take(path.len())
            .map(String::as_str)
            .eq(path.iter().filter_map(Value::as_str))
        {
            continue;
        }
        let mut args = command[..path.len()].to_vec();
        if op["cli"]["options"].get("log").is_some() {
            args.extend_from_slice(&argv[..start]);
        } else if argv[..start].iter().any(|arg| arg == "--json") {
            args.push("--json".into());
        }
        args.extend_from_slice(&command[path.len()..]);
        return Cow::Owned(args);
    }
    Cow::Borrowed(argv)
}

fn main() -> ExitCode {
    if let Ok(path) = env::current_exe() {
        amanecer_ops::register_executable(path);
    }
    let argv: Vec<_> = env::args().skip(1).collect();
    let command = command_arguments(&argv);
    let args = command.as_ref();
    if args == ["--case-read-worker"] {
        return deadline::worker();
    }
    if args == ["--version"] {
        println!("{VERSION}");
        return ExitCode::SUCCESS;
    }
    if let Some(exit) = help::maybe_show(args) {
        return exit;
    }
    if let Some(exit) = attachments::dispatch(&argv).or_else(|| pst::dispatch(&argv)) {
        return exit;
    }
    if let Some(exit) = tools::dispatch(args) {
        return exit;
    }
    let (op, rest) = match args {
        [command, rest @ ..] if command == "approve" => return approve::run(rest),
        [command, rest @ ..] if command == "replay" => return replay::run(rest),
        [command, rest @ ..] if command == "run" => return jobs::run(rest),
        [group, command, rest @ ..] if group == "job" && command == "status" => {
            return jobs::status(rest);
        }
        [command, rest @ ..] if command == "call" => return call::run(rest),
        [command, rest @ ..] if command == "capacity" => return capacity::run(&argv, rest),
        [command, rest @ ..] if command == "scan" => return scan::run(&argv, rest),
        [command, rest @ ..] if command == "capabilities" => return capabilities::run(rest),
        [command, rest @ ..] if command == "plan" => return plan::run(rest),
        [command, rest @ ..] if command == "mcp" => return mcp::run(rest),
        [command, rest @ ..] if command == "undelete" => return undelete::run(&argv, rest),
        [command, rest @ ..] if command == "salvage" => return salvage::run(&argv, rest),
        [command, rest @ ..] if command == "carve" => return carve::run(&argv, rest),
        [command, rest @ ..] if command == "repair" => return repair::run(&argv, rest),
        [command, rest @ ..] if command == "recover" => return recover::run(&argv, rest),
        [group, command, rest @ ..] if group == "shadows" && command == "list" => {
            return shadows::run(Operation::ShadowsList, &argv, rest);
        }
        [group, command, rest @ ..] if group == "shadows" && command == "extract" => {
            return shadows::run(Operation::ShadowsExtract, &argv, rest);
        }
        [group, command, rest @ ..] if group == "evidence" && command == "register" => {
            return call::register(rest)
        }
        [group, command, rest @ ..] if group == "adapter" && command == "list" => {
            return run_adapter(Operation::AdapterList, rest);
        }
        [group, command, rest @ ..] if group == "adapter" && command == "check" => {
            return run_adapter(Operation::AdapterCheck, rest);
        }
        [group, command, rest @ ..] if group == "adapter" && command == "run" => {
            return execute_adapter(&argv, rest);
        }
        [group, command, rest @ ..] if group == "image" => match command.as_str() {
            "info" => (Operation::ImageInfo, rest),
            "verify" => (Operation::ImageVerify, rest),
            "convert" => (Operation::ImageConvert, rest),
            _ => {
                eprintln!("{}", help::USAGE);
                return ExitCode::from(2);
            }
        },
        [command, rest @ ..] if command == "verify-output" => (Operation::VerifyOutput, rest),
        [command, rest @ ..] if command == "probe" => return probe::run(&argv, rest),
        [group, command, rest @ ..] if group == "tools" && command == "list" => {
            (Operation::ToolsList, rest)
        }
        [group, command, rest @ ..] if group == "tools" && command == "check" => {
            return run_adapter(Operation::ToolsCheck, rest);
        }
        _ => {
            eprintln!("{}", help::USAGE);
            return ExitCode::from(2);
        }
    };
    let json = rest
        .iter()
        .take_while(|arg| *arg != "--")
        .any(|arg| arg == "--json");
    if matches!(op, Operation::ImageConvert) {
        let converted = unlock::extract(rest).and_then(|(unlock, remaining)| {
            let mut options = parse_convert(&remaining)?;
            options.unlock = unlock;
            options.run(&argv, json, |message| eprintln!("{message}"))
        });
        return match converted {
            Ok(converted) => finish_parts(
                op,
                json,
                Some(converted.result),
                converted.error,
                Some(converted.manifest),
            ),
            Err(error) => finish(op, json, Err(error), None),
        };
    }
    if matches!(op, Operation::ImageInfo | Operation::ImageVerify) {
        return read_only::run_image(op, &argv, rest, json);
    }
    finish(op, json, run(op, rest), None)
}
