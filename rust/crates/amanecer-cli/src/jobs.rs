// SPDX-License-Identifier: GPL-3.0-or-later
use amanecer_model::{CommandResult, Error, ErrorClass};
use amanecer_ops::{
    approval::{self, CheckedStep},
    case, jobs,
};
use serde_json::Value;
use std::{
    env,
    io::{self, Read},
    path::{Path, PathBuf},
    process::{Command, ExitCode, Stdio},
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};

const RESULT_LIMIT: u64 = 64 << 20;

#[derive(Default)]
struct Arguments {
    case: Option<PathBuf>,
    step_id: Option<String>,
    job_id: Option<String>,
    background: bool,
    timeout: Option<Duration>,
    positional: Option<String>,
}

impl Arguments {
    fn parse(args: &[String], run: bool) -> Result<Self, Error> {
        let mut parsed = Self::default();
        let mut literal = false;
        let mut args = args.iter().map(String::as_str);
        while let Some(arg) = args.next() {
            if !literal && arg == "--" {
                literal = true;
                continue;
            }
            if literal || arg == "-" || !arg.starts_with('-') {
                if parsed.positional.replace(arg.into()).is_some() {
                    return Err(Error::usage("only one step or job id is accepted"));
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
                "--json" if inline.is_none() => {}
                "--case" => parsed.case = Some(value()?.into()),
                "--step-id" if run => parsed.step_id = Some(value()?.into()),
                "--job-id" if run => parsed.job_id = Some(value()?.into()),
                "--background" if run && inline.is_none() => parsed.background = true,
                "--timeout" if run => parsed.timeout = Some(super::deadline::seconds(value()?)?),
                _ => return Err(Error::usage(format!("unsupported option {arg}"))),
            }
        }
        Ok(parsed)
    }

    fn case(&self) -> Result<PathBuf, Error> {
        self.case
            .clone()
            .filter(|path| !path.as_os_str().is_empty())
            .or_else(|| {
                env::var_os("AMANECER_CASE")
                    .filter(|value| !value.is_empty())
                    .map(PathBuf::from)
            })
            .ok_or_else(|| Error::usage(jobs::CASE_REQUIRED))
    }
}

fn failed(error: impl std::fmt::Display) -> Error {
    Error::failed(error.to_string())
}

fn step_document(input: &str, selection: Option<&str>) -> Result<Value, Error> {
    jobs::step_document(input, selection, || Ok(io::stdin().lock()))
}

fn queue(case: &Path, step: &CheckedStep, timeout: Option<Duration>) -> Result<Value, Error> {
    let operation = amanecer_ops::schema::operation(&step.op)?;
    let document = serde_json::to_value(step).map_err(failed)?;
    let queued = jobs::queue(case, &document, &operation["evidence_params"])?;
    let id = queued.response["job_id"].as_str().expect("queued job ID");
    let mut worker = Command::new(env::current_exe().map_err(failed)?);
    worker
        .arg("run")
        .arg(&queued.request)
        .arg("--case")
        .arg(case)
        .arg("--job-id")
        .arg(id)
        .arg("--json")
        .env("AMANECER_CLIENT_CHANNEL", "1")
        .stdin(Stdio::null())
        .stdout(queued.output.try_clone().map_err(failed)?)
        .stderr(queued.output.try_clone().map_err(failed)?);
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        worker.process_group(0);
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        // CREATE_NEW_PROCESS_GROUP | DETACHED_PROCESS
        worker.creation_flags(0x0000_0208);
    }
    if let Some(timeout) = timeout {
        worker
            .arg("--timeout")
            .arg(timeout.as_secs_f64().to_string());
    }
    if let Err(error) = worker.spawn() {
        let error = failed(error);
        queued.spawn_failed(&error)?;
        return Err(error);
    }
    Ok(queued.response)
}

pub(super) fn step_result(
    case: &Path,
    step: CheckedStep,
    timeout: Option<Duration>,
) -> Result<Value, Error> {
    if step.params.get("key_stdin") == Some(&Value::Bool(true))
        || step.params.get("key_prompt") == Some(&Value::Bool(true))
    {
        return Err(Error::usage(
            "a client can't pass a key on stdin or a prompt: give key_file",
        ));
    }
    let Some(operation) = case::client_operation(&step.op) else {
        return jobs::execute_command(case, &step, |argv| run_child(argv, timeout));
    };
    if !amanecer_ops::plan::needs(&step.op, &step.params, None)?
        .0
        .is_empty()
    {
        return jobs::execute_command(case, &step, |argv| run_child(argv, timeout));
    }
    let params = Value::Object(step.params);
    let (envelope, response) = match timeout {
        Some(timeout) => super::deadline::run(case, operation, params, timeout)?,
        None => case::execute(case, operation, params)?,
    };
    let mut result =
        response.ok_or_else(|| Error::failed("step runtime did not record an executed step"))?;
    result["result"] = envelope;
    Ok(result)
}

fn run_child(argv: &[String], timeout: Option<Duration>) -> Result<Value, Error> {
    let mut args = argv.to_vec();
    let json_at = args
        .iter()
        .position(|arg| arg == "--")
        .unwrap_or(args.len());
    args.insert(json_at, "--json".into());
    let timeout_result = |timeout: Duration| {
        serde_json::json!({"ok":false,"exit_code":124,"manifest":null,
        "error":{"class":"timeout","message":format!("timed out after {:?} s", timeout.as_secs_f64())},"result":null})
    };
    if timeout == Some(Duration::ZERO) {
        return Ok(timeout_result(Duration::ZERO));
    }
    let start = Instant::now();
    let mut command = Command::new(env::current_exe().map_err(failed)?);
    command
        .args(args)
        .env(approval::CLIENT_ENV, "1")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        command.process_group(0);
    }
    let mut child = command.spawn().map_err(failed)?;
    let output = child.stdout.take().expect("step stdout is piped");
    let (send, receive) = mpsc::channel();
    thread::spawn(move || {
        let mut data = Vec::new();
        let result = output
            .take(RESULT_LIMIT + 1)
            .read_to_end(&mut data)
            .map(|_| data);
        let _ = send.send(result);
    });
    let status = if let Some(timeout) = timeout {
        loop {
            match child.try_wait() {
                Ok(Some(status)) => break status,
                Ok(None) if start.elapsed() < timeout => thread::sleep(Duration::from_millis(2)),
                other => {
                    #[cfg(unix)]
                    if let Some(group) = i32::try_from(child.id())
                        .ok()
                        .and_then(rustix::process::Pid::from_raw)
                    {
                        let _ = rustix::process::kill_process_group(
                            group,
                            rustix::process::Signal::KILL,
                        );
                    }
                    let _ = child.kill();
                    let _ = child.wait();
                    return match other {
                        Err(error) => Err(failed(error)),
                        _ => Ok(timeout_result(timeout)),
                    };
                }
            }
        }
    } else {
        child.wait().map_err(failed)?
    };
    let data = if let Some(timeout) = timeout {
        match receive.recv_timeout(timeout.saturating_sub(start.elapsed())) {
            Ok(data) => data,
            Err(mpsc::RecvTimeoutError::Timeout) => return Ok(timeout_result(timeout)),
            Err(error) => return Err(failed(error)),
        }
    } else {
        receive.recv().map_err(failed)?
    }
    .map_err(failed)?;
    let result = if data.len() as u64 <= RESULT_LIMIT {
        data.split(|byte| *byte == b'\n')
            .rev()
            .find(|line| !line.is_empty())
            .and_then(|line| serde_json::from_slice::<Value>(line).ok())
            .filter(|value| value.is_object())
    } else {
        None
    };
    Ok(result.unwrap_or_else(|| {
        serde_json::json!({"ok":false,"exit_code":status.code().unwrap_or(1).max(1),
        "error":{"class":"failed","message":"no JSON result"},"result":null,"manifest":null})
    }))
}

fn run_inner(args: &[String]) -> Result<Value, Error> {
    let arguments = Arguments::parse(args, true)?;
    let case = arguments.case()?;
    let input = arguments
        .positional
        .as_deref()
        .ok_or_else(|| Error::usage("the following arguments are required: step"))?;
    let step = approval::checked_step(&step_document(input, arguments.step_id.as_deref())?)?;
    if arguments.background {
        if arguments.job_id.is_some() {
            return Err(Error::usage("--background and --job-id cannot be combined"));
        }
        return queue(&case, &step, arguments.timeout);
    }
    let worker = if let Some(id) = &arguments.job_id {
        let document = serde_json::to_value(&step).map_err(failed)?;
        Some(jobs::claim(&case, id, &document)?)
    } else {
        None
    };
    let result = step_result(&case, step, arguments.timeout);
    if let Some(worker) = worker {
        worker.finish(&result)?;
    }
    result
}

pub fn run(args: &[String]) -> ExitCode {
    let json_mode = args
        .iter()
        .take_while(|arg| *arg != "--")
        .any(|arg| arg == "--json");
    let (result, error, code) = match run_inner(args) {
        Ok(result) => {
            let code = result_code(&result);
            let error = match code {
                0 => None,
                1 => Some(Error {
                    class: ErrorClass::CheckFailed,
                    message: "exit code 1".into(),
                }),
                _ => Some(Error::usage("exit code 2")),
            };
            (Some(result), error, code)
        }
        Err(error) => {
            let code = error.exit_code();
            (None, Some(error), code)
        }
    };
    if json_mode {
        let reply = CommandResult::<Value, Value> {
            amanecer_version: super::VERSION,
            error,
            exit_code: code,
            manifest: None,
            ok: code == 0,
            op: "run",
            result,
        };
        if let Err(error) = super::print_json(&reply) {
            eprintln!("amanecer: could not write result: {error}");
            return ExitCode::FAILURE;
        }
    } else if let Some(result) = result {
        println!("{}", human(&result));
    } else if let Some(error) = error {
        eprintln!("amanecer: error: {}", error.message);
    }
    ExitCode::from(code)
}

fn human(value: &Value) -> String {
    if let Some(message) = value["message"].as_str() {
        return message.into();
    }
    if let Some(job) = value["job_id"].as_str() {
        return format!(
            "job {job} started; poll: {}",
            value["poll"].as_str().unwrap_or_default()
        );
    }
    let id = value["step_id"].as_str().unwrap_or_default();
    let status = value["status"].as_str().unwrap_or_default();
    let mut text = format!("{id}: {status} (exit {})", value["exit_code"]);
    if let Some(seq) = value["seq"].as_u64() {
        text.push_str(&format!(
            "; step log entry {seq} {}",
            value["log_entry_sha256"].as_str().unwrap_or_default()
        ));
    }
    text
}

fn client_arguments(
    case: &Path,
    step: &Value,
    protocol: &str,
    allow_writes: bool,
) -> Result<CheckedStep, Error> {
    let mut step = step.clone();
    let id = step["op"].as_str().unwrap_or_default();
    let schema = amanecer_ops::schema::operation(id)?;
    if schema["expose"][protocol] != true || schema["steppable"] != true {
        return Err(Error::usage(format!("{id} can't be run by a client")));
    }
    if !allow_writes
        && !matches!(
            schema["effects"]["writes"].as_str(),
            Some("none" | "case_dir")
        )
    {
        return Err(Error::usage("this step writes output files; the server is read-only unless started with --allow-writes"));
    }
    if jobs::native_command(id).is_none() && case::client_operation(id).is_none() {
        return Err(Error::usage(format!(
            "{id} is unavailable in the Rust step runtime"
        )));
    }
    if let Some(params) = step["params"].as_object_mut() {
        case::resolve_step_params(case, params)?;
    }
    approval::checked_step(&step)
}

fn checked_client_input(input: &Value, id: &str) -> Result<(), Error> {
    let schema = amanecer_ops::schema::operation(id)?;
    let errors = amanecer_ops::schema::validate(input, &schema["input"]);
    if errors.is_empty() {
        Ok(())
    } else {
        Err(Error::usage(format!(
            "invalid arguments: {}",
            errors.into_iter().take(5).collect::<Vec<_>>().join("; ")
        )))
    }
}

pub(super) fn call_client(
    case: &Path,
    op: &str,
    input: &Value,
    default_timeout: Option<Duration>,
) -> Option<Result<(Value, u8), Error>> {
    let runtime = || match op {
        "job.status" => {
            checked_client_input(input, op)?;
            Ok((
                serde_json::json!({"step":null,"result":jobs::status(case, input["job_id"].as_str().expect("checked job ID"))?}),
                0,
            ))
        }
        "run" => {
            checked_client_input(input, op)?;
            if input.get("job_id").is_some() {
                return Err(Error::usage("job_id is managed by the background worker"));
            }
            let source = input["step"].as_str().expect("checked step");
            let raw = step_document(source, input["step_id"].as_str())?;
            let checked = client_arguments(case, &raw, "utcp", true)?;
            let timeout = input["timeout"]
                .as_f64()
                .map(|duration| super::deadline::seconds(&duration.to_string()))
                .transpose()?
                .or(default_timeout);
            let result = if input["background"] == true {
                queue(case, &checked, timeout)?
            } else {
                step_result(case, checked, timeout)?
            };
            let code = result_code(&result);
            Ok((serde_json::json!({"step":null,"result":result}), code))
        }
        _ => {
            let doc = serde_json::json!({"op":op,"params":input});
            let checked = client_arguments(case, &doc, "utcp", true)?;
            let result = step_result(case, checked, default_timeout)?;
            let code = u8::from(result_code(&result) != 0);
            Ok((
                serde_json::json!({"result":result["result"]["result"],"step":result}),
                code,
            ))
        }
    };
    (matches!(op, "job.status" | "run") || jobs::native_command(op).is_some()).then(runtime)
}

pub(super) fn mcp_client(
    case: &Path,
    op: &str,
    input: Value,
    timeout: Duration,
    allow_writes: bool,
) -> Result<amanecer_mcp::ToolOutcome, Error> {
    if op == "job.status" {
        checked_client_input(&input, op)?;
        let result = jobs::status(case, input["job_id"].as_str().expect("checked job ID"))?;
        return Ok((
            serde_json::json!({"amanecer_version":super::VERSION,"op":op,"ok":true,"exit_code":0,"result":result,"error":null,"manifest":null}),
            None,
            None,
        ));
    }
    let mut input = input;
    let background = input
        .as_object_mut()
        .and_then(|args| args.remove("background"))
        .map(|value| {
            value
                .as_bool()
                .ok_or_else(|| Error::usage("background needs a boolean"))
        })
        .transpose()?
        .unwrap_or(false);
    if !background {
        if let Some(operation) = case::client_operation(op)
            .filter(|operation| operation.definition()["steppable"] != true)
        {
            let (envelope, step) = super::deadline::run(case, operation, input, timeout)?;
            return Ok((envelope, step, None));
        }
    }
    let raw = if op == "run" {
        checked_client_input(&input, op)?;
        let value = input["step"].as_str().expect("checked run step");
        serde_json::from_str(value)
            .map_err(|_| Error::usage("step must be a JSON object (from plan)"))?
    } else {
        serde_json::json!({"op":op,"params":input})
    };
    let step = client_arguments(case, &raw, "mcp", allow_writes)?;
    if background {
        return Ok((Value::Null, None, Some(queue(case, &step, Some(timeout))?)));
    }
    let mut result = step_result(case, step, Some(timeout))?;
    let envelope = result
        .as_object_mut()
        .and_then(|result| result.remove("result"))
        .unwrap_or_default();
    Ok((envelope, Some(result), None))
}

fn result_code(result: &Value) -> u8 {
    match result["status"].as_str() {
        Some("failed") => 1,
        Some("approval_required") => 2,
        _ => 0,
    }
}

pub fn status(args: &[String]) -> ExitCode {
    let result = Arguments::parse(args, false).and_then(|parsed| {
        let id = parsed
            .positional
            .as_deref()
            .ok_or_else(|| Error::usage("the following arguments are required: job_id"))?;
        Ok((jobs::status(&parsed.case()?, id)?, 0))
    });
    super::call::render("job.status", args, result, |value| {
        format!(
            "{}: {}",
            value["job_id"].as_str().unwrap_or_default(),
            value["state"].as_str().unwrap_or_default()
        )
    })
}
