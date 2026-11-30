// SPDX-License-Identifier: GPL-3.0-or-later
use super::*;
use serde::de::DeserializeOwned;
use std::path::PathBuf;

fn usage(error: impl std::fmt::Display) -> Error {
    Error::usage(error.to_string())
}

fn options<T: DeserializeOwned>(params: Value) -> Result<T, Error> {
    serde_json::from_value(params).map_err(usage)
}

fn reply(op: Operation, result: Value, error: Option<Error>, manifest: Option<Value>) -> Value {
    let code = error.as_ref().map_or(0, Error::exit_code);
    json!(CommandResult {
        amanecer_version: VERSION,
        op: op.id(),
        ok: code == 0,
        exit_code: code,
        error,
        result: Some(result),
        manifest
    })
}

fn lines(text: &str) -> Value {
    json!({"lines":text.lines().filter(|line| !line.trim().is_empty()).collect::<Vec<_>>()})
}

fn run(op: Operation, mut params: Value, log: &Path, argv: &[String]) -> Result<Value, Error> {
    let mut argv = argv.to_vec();
    let at = argv
        .iter()
        .position(|word| word == "--")
        .unwrap_or(argv.len());
    argv.insert(at, "--json".into());
    if case::client_operation(op.id()).is_some() {
        params["log"] = json!(log);
        let (_, value) = image_read_json(op, params, &argv);
        return serde_json::from_str(&value).map_err(usage);
    }
    let warn = |_: &str| {};
    let mut unlock = UnlockOptions::default();
    if op.definition()["input"]["properties"]
        .get("unlock")
        .is_some()
    {
        unlock = ImageReadOptions::from_json(op, params.clone())?.unlock;
        let obj = params.as_object_mut().expect("checked step parameters");
        for key in [
            "unlock",
            "key_file",
            "key_prompt",
            "key_stdin",
            "key_type",
            "unlock_offset",
        ] {
            obj.remove(key);
        }
    }
    for key in ["only", "volume_offset"] {
        if let Some(text) = params[key].as_str() {
            let offset = match text.strip_prefix("0x") {
                Some(hex) => u64::from_str_radix(hex, 16),
                None => text.parse(),
            }
            .map_err(usage)?;
            params[key] = json!(offset);
        }
    }
    params["log"] = json!(log);
    let (value, error, manifest) = match op {
        Operation::ImageConvert => {
            // False boolean flags are omitted by the CLI renderer.
            for flag in ["strict", "scan", "quarantine_archive", "read_only_outputs"] {
                if params[flag] == false {
                    params.as_object_mut().unwrap().remove(flag);
                }
            }
            let mut cmd: ConvertOptions = options(params)?;
            cmd.unlock = unlock;
            let r = cmd.run(&argv, true, warn)?;
            (r.result, r.error, Some(r.manifest))
        }
        Operation::Recover => {
            let mut cmd: RecoverOptions = options(params)?;
            cmd.unlock = unlock;
            let r = cmd.run(&argv, true, warn)?;
            (json!({"lines":r.lines}), r.error, Some(r.manifest))
        }
        Operation::Undelete => {
            let mut cmd: UndeleteOptions = options(params)?;
            cmd.unlock = unlock;
            let r = cmd.run(&argv, true, warn)?;
            (json!({"lines":r.lines}), r.error, Some(r.manifest))
        }
        Operation::Carve => {
            let mut cmd: CarveOptions = options(params)?;
            cmd.unlock = unlock;
            let r = cmd.run(&argv, true, warn)?;
            (json!({"lines":r.lines}), r.error, Some(r.manifest))
        }
        Operation::ShadowsExtract => {
            let mut cmd: ShadowsOptions = options(params)?;
            cmd.unlock = unlock;
            return Ok(json!(cmd.run(&argv, true, warn)?.into_reply(op)));
        }
        Operation::Repair => {
            let r = options::<RepairOptions>(params)?.run(&argv, true, warn)?;
            (json!({"lines":r.lines}), r.error, r.manifest)
        }
        Operation::Salvage => {
            let r = options::<SalvageOptions>(params)?.run(&argv, true, warn)?;
            (json!({"lines":r.lines}), r.error, Some(r.manifest))
        }
        Operation::PstRebuild | Operation::PstExport => {
            let cmd: PstOptions = options(params)?;
            let r = if matches!(op, Operation::PstExport) {
                cmd.run_export(&argv, true, warn)?
            } else {
                cmd.run_rebuild(&argv, true, warn)?
            };
            (lines(&r.stdout), r.error, r.manifest)
        }
        Operation::MatchAttachments => {
            let r = options::<MatchAttachmentsOptions>(params)?.run(&argv, true, warn)?;
            (lines(&r.stdout), r.error, r.manifest)
        }
        Operation::AdapterRun => {
            let cmd: AdapterOptions = options(params)?;
            if cmd
                .adapter
                .timeout
                .is_some_and(|seconds| std::time::Duration::try_from_secs_f64(seconds).is_err())
            {
                return Err(usage(
                    "--timeout needs a finite nonnegative number of seconds",
                ));
            }
            let r = cmd.run(&argv, true, warn)?;
            (
                if r.error.is_some() {
                    Value::Null
                } else {
                    r.result
                },
                r.error,
                Some(r.manifest),
            )
        }
        _ => return Err(usage("expected a case output operation")),
    };
    Ok(reply(op, value, error, manifest))
}

fn case_dir(case: Option<PathBuf>) -> Result<PathBuf, Error> {
    case.or_else(|| std::env::var_os("AMANECER_CASE").map(PathBuf::from))
        .filter(|path| !path.as_os_str().is_empty())
        .ok_or_else(|| usage(jobs::CASE_REQUIRED))
}

fn execute_step(mut document: Value, case: &Path) -> Result<Value, Error> {
    if let Some(params) = document.get_mut("params").and_then(Value::as_object_mut) {
        case::resolve_step_params(case, params)?;
    }
    let step = approval::checked_step(&document)?;
    let op = Operation::from_id(&step.op)
        .ok_or_else(|| usage("operation unavailable in Rust engine"))?;
    if op.definition()["expose"]["utcp"] != true {
        return Err(usage("this operation cannot be run by a client"));
    }
    if case::client_operation(&step.op).is_some()
        && plan::needs(&step.op, &step.params, None)?.0.is_empty()
    {
        let (envelope, response) = case::execute(case, op, Value::Object(step.params))?;
        let mut response =
            response.ok_or_else(|| usage("the operation is not an executable step"))?;
        response["result"] = envelope;
        return Ok(response);
    }
    jobs::execute_with_manifest(case, &step, |argv, log| {
        Ok(
            match run(op, Value::Object(step.params.clone()), log, argv) {
                Ok(result) => result,
                Err(error) => {
                    let value = match op {
                        Operation::Repair
                        | Operation::PstExport
                        | Operation::PstRebuild
                        | Operation::MatchAttachments
                        | Operation::Carve
                        | Operation::Salvage => json!({"lines":[]}),
                        _ => Value::Null,
                    };
                    reply(op, value, Some(error), None)
                }
            },
        )
    })
}

fn direct(op: Operation, params: Value, case: Option<PathBuf>) -> Result<Value, Error> {
    let response = execute_step(json!({"op":op.id(),"params":params}), &case_dir(case)?)?;
    if response["status"] == "approval_required" {
        let error = usage(
            response["message"]
                .as_str()
                .unwrap_or("human approval required"),
        );
        return Ok(reply(op, response, Some(error), None));
    }
    Ok(response["result"].clone())
}

pub(super) fn execute(op: Operation, params: Value, case: Option<PathBuf>) -> (u8, String) {
    let result =
        direct(op, params, case).unwrap_or_else(|error| reply(op, Value::Null, Some(error), None));
    (
        result["exit_code"].as_u64().expect("command exit code") as u8,
        result.to_string(),
    )
}

pub(super) fn job_request(op: &'static str, params: Value, case: Option<PathBuf>) -> (u8, String) {
    let execute = || -> Result<Value, Error> {
        let definition = schema::operation(op)?;
        let errors = schema::validate(&params, &definition["input"]);
        if !errors.is_empty() {
            return Err(usage(errors.join("; ")));
        }
        let param_case = params["case"].as_str().map(PathBuf::from);
        if let (Some(a), Some(b)) = (&param_case, &case) {
            if a != b {
                return Err(usage("conflicting case directories"));
            }
        }
        let case = case_dir(param_case.or(case))?;
        if op == "job.status" {
            return jobs::status(&case, params["job_id"].as_str().expect("validated job ID"));
        }
        if params["background"] == true
            || params.get("job_id").is_some()
            || params.get("timeout").is_some()
        {
            return Err(usage(
                "background jobs and timeouts require the native CLI job worker",
            ));
        }
        let raw = jobs::step_document(
            params["step"].as_str().expect("validated step"),
            params["step_id"].as_str(),
            || -> Result<std::io::Empty, Error> {
                Err(usage(
                    "bindings require a step document or file; stdin is unavailable",
                ))
            },
        )?;
        execute_step(raw, &case)
    };
    let (result, error, code) = match execute() {
        Ok(job) if op == "job.status" => (Some(job), None, 0),
        Ok(step) => {
            let (error, code) = match step["status"].as_str() {
                Some("approval_required") => (Some(usage("exit code 2")), 2),
                Some("failed") => (
                    Some(Error {
                        class: ErrorClass::CheckFailed,
                        message: "exit code 1".into(),
                    }),
                    1,
                ),
                _ => (None, 0),
            };
            (Some(step), error, code)
        }
        Err(error) => {
            let code = error.exit_code();
            (None, Some(error), code)
        }
    };
    (code, envelope(op, result, error, code))
}
