// SPDX-License-Identifier: GPL-3.0-or-later
//! Persisted background job records and exclusive worker claims.

use crate::{
    approval::{self, storage::Directory, CheckedStep, Decision},
    case::{canonical_candidate, nonce},
    Operation, VERSION,
};
use amanecer_io::{Format, Image};
use amanecer_model::Error;
use serde_json::{json, Value};
use std::{
    fs::{self, File},
    io::{self, Read, Write},
    path::{self, Path, PathBuf},
    time::Instant,
};
use time::{format_description::well_known::Rfc3339, OffsetDateTime};

/// Read an inline step or plan file. The caller owns the stdin policy for "-".
pub fn step_document<R: Read>(
    input: &str,
    selection: Option<&str>,
    stdin: impl FnOnce() -> Result<R, Error>,
) -> Result<Value, Error> {
    const STEP_LIMIT: u64 = 4 << 20;
    fn read_json(input: impl Read) -> Result<Value, Error> {
        let mut data = Vec::new();
        input
            .take(STEP_LIMIT + 1)
            .read_to_end(&mut data)
            .map_err(failed)?;
        if data.len() as u64 > STEP_LIMIT {
            return Err(Error::usage("step document exceeds the 4 MiB input budget"));
        }
        serde_json::from_slice(&data).map_err(|error| Error::usage(error.to_string()))
    }
    let document = if input == "-" {
        read_json(stdin()?)?
    } else if Path::new(input).is_file() {
        read_json(File::open(input).map_err(failed)?)?
    } else {
        read_json(input.as_bytes())?
    };
    let step = if let Some(steps) = document.get("steps") {
        let id = selection.ok_or_else(|| {
            Error::usage("this is a plan: give --step-id to choose the step to run")
        })?;
        steps
            .as_array()
            .into_iter()
            .flatten()
            .find(|step| step["step_id"] == id)
            .ok_or_else(|| Error::usage(format!("no step {id} in the plan")))?
    } else {
        &document
    };
    Ok(step.clone())
}

pub const CASE_REQUIRED: &str = "give --case DIR (or set AMANECER_CASE): the folder for the step log, approvals and jobs, outside the evidence";

const RECORD_LIMIT: u64 = 64 * 1024 * 1024;

struct Location {
    case: PathBuf,
    directory: Directory,
    id: String,
}

pub struct Queued {
    location: Location,
    pub request: PathBuf,
    pub output: File,
    pub response: Value,
}

pub struct Worker {
    location: Location,
    record: Value,
    _lease: File,
}

fn failed(error: impl std::fmt::Display) -> Error {
    Error::failed(error.to_string())
}

fn validate_id(id: &str) -> Result<(), Error> {
    if id.strip_prefix("j-").is_some_and(|id| {
        id.len() == 16
            && id
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    }) {
        Ok(())
    } else {
        Err(Error::usage("job id must look like j-<16 hex digits>"))
    }
}

impl Location {
    fn open(case: &Path, id: &str, create: bool) -> Result<Self, Error> {
        validate_id(id)?;
        if create {
            fs::create_dir_all(case).map_err(failed)?;
        }
        let directory = Directory::open(case, "jobs", create).map_err(|error| {
            if error.kind() == io::ErrorKind::NotFound && !create {
                Error::usage(format!("no job {id} in {}", case.display()))
            } else {
                Error::usage(format!("case jobs must be a private directory ({error})"))
            }
        })?;
        Ok(Self {
            case: case.into(),
            directory,
            id: id.into(),
        })
    }

    fn name(&self, extension: &str) -> String {
        format!("{}.{}", self.id, extension)
    }

    fn read(&self, extension: &str) -> io::Result<Value> {
        read_value(self.directory.open_record(&self.name(extension))?)
    }

    fn state(&self, mut record: Value, state: &str, result: Option<Value>) -> Result<(), Error> {
        record["state"] = json!(state);
        record["updated_utc"] = json!(now()?);
        if let Some(result) = result {
            record["result"] = result;
        }
        let temporary = self.name(&format!("{}.tmp", nonce::<8>().map_err(failed)?));
        write_new(&self.directory, &temporary, &record).map_err(failed)?;
        if let Err(error) = self.directory.rename_record(&temporary, &self.name("json")) {
            self.directory.remove_record(&temporary);
            return Err(failed(error));
        }
        Ok(())
    }

    fn no_job(&self) -> Error {
        Error::usage(format!("no job {} in {}", self.id, self.case.display()))
    }
}

fn now() -> Result<String, Error> {
    OffsetDateTime::now_utc()
        .replace_nanosecond(0)
        .map_err(failed)?
        .format(&Rfc3339)
        .map_err(failed)
}

fn read_value(file: File) -> io::Result<Value> {
    if file.metadata()?.len() > RECORD_LIMIT {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "case record exceeds its read budget",
        ));
    }
    serde_json::from_reader(file.take(RECORD_LIMIT)).map_err(io::Error::other)
}

fn write_new(directory: &Directory, name: &str, value: &Value) -> io::Result<()> {
    let mut file = directory.create_record(name)?;
    let result = serde_json::to_writer_pretty(&mut file, value)
        .map_err(io::Error::other)
        .and_then(|()| file.write_all(b"\n"))
        .and_then(|()| file.sync_all());
    if result.is_err() {
        drop(file);
        directory.remove_record(name);
    }
    result
}

/// Check every evidence path before the parent creates any job files.
fn check_evidence(case: &Path, step: &Value, evidence_fields: &Value) -> Result<(), Error> {
    let safe_case = canonical_candidate(case).map_err(failed)?;
    let check = |source: &Path| {
        let source =
            canonical_candidate(&path::absolute(source).map_err(failed)?).map_err(failed)?;
        if source.starts_with(&safe_case) || safe_case.starts_with(&source) {
            return Err(Error::usage(format!(
                "output {} overlaps input {}; give a separate location",
                crate::schema::repr_string(&safe_case.to_string_lossy()),
                crate::schema::repr_string(&source.to_string_lossy())
            )));
        }
        Ok(())
    };
    for key in evidence_fields
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
    {
        let value = &step["params"][key];
        let values = value
            .as_array()
            .map_or(std::slice::from_ref(value), Vec::as_slice);
        for path in values.iter().filter_map(Value::as_str).map(Path::new) {
            check(path)?;
            if key == "image" {
                let format = step["params"]["image_format"].as_str().unwrap_or("auto");
                if let Some(format) = Format::parse(format) {
                    if let Ok(image) = Image::open(path, format) {
                        for source in image.source_paths() {
                            check(source)?;
                        }
                    }
                }
            }
        }
    }
    Ok(())
}

/// Build the CLI argv exactly as a checked step requests, without shell expansion.
fn command_words(definition: &Value, step: &CheckedStep) -> Result<Vec<String>, Error> {
    fn word(value: &Value) -> Result<String, Error> {
        let data = value
            .as_str()
            .map_or_else(|| value.to_string(), str::to_owned);
        if data.contains(['\0', '\n', '\r']) {
            return Err(Error::usage(
                "parameter values may not contain NUL or line breaks",
            ));
        }
        Ok(data)
    }
    let cli = &definition["cli"];
    let strings = |key| {
        cli[key]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
    };
    let mut argv: Vec<_> = strings("path").map(str::to_owned).collect();
    let positions: Vec<_> = strings("positional").collect();
    for (key, value) in &step.params {
        if positions.contains(&key.as_str()) {
            continue;
        }
        let spec = &cli["options"][key];
        let flag = spec["flag"].as_str().ok_or_else(|| {
            Error::usage(format!(
                "{}: parameter {key:?} has no command-line form",
                step.op
            ))
        })?;
        match spec["kind"].as_str() {
            Some("bool") if value == &Value::Bool(true) => argv.push(flag.into()),
            Some("bool") => {}
            Some("value") => argv.push(format!("{flag}={}", word(value)?)),
            Some("append" | "multi") => {
                let values = value
                    .as_array()
                    .ok_or_else(|| Error::usage(format!("{flag} needs a list")))?;
                if spec["kind"] == "multi" {
                    argv.push(flag.into());
                    for value in values {
                        let value = word(value)?;
                        if value.starts_with('-') {
                            return Err(Error::usage(format!(
                                "{flag} values may not begin with '-'"
                            )));
                        }
                        argv.push(value);
                    }
                } else {
                    for value in values {
                        argv.push(format!("{flag}={}", word(value)?));
                    }
                }
            }
            _ => {
                return Err(Error::failed(format!(
                    "invalid command-line specification for {flag}"
                )))
            }
        }
    }
    let mut values = Vec::new();
    for position in positions {
        if let Some(value) = step.params.get(position) {
            for value in value
                .as_array()
                .map_or(std::slice::from_ref(value), Vec::as_slice)
            {
                values.push(word(value)?);
            }
        }
    }
    if !values.is_empty() {
        argv.push("--".into());
        argv.extend(values);
    }
    Ok(argv)
}

/// Run a case step via its regular native command, after admission and with a reserved manifest.
pub fn native_command(id: &str) -> Option<Value> {
    let definition = Operation::from_id(id)?.definition();
    (definition["steppable"] == true
        && definition["manifest"] == true
        && definition["effects"]["destructive"] == false
        && definition["effects"]["network"] == false
        && matches!(
            definition["effects"]["writes"].as_str(),
            Some("none" | "output_file" | "output_dir")
        ))
    .then_some(definition)
}

pub fn execute_command(
    case_path: &Path,
    step: &CheckedStep,
    run: impl FnOnce(&[String]) -> Result<Value, Error>,
) -> Result<Value, Error> {
    execute_with_manifest(case_path, step, |argv, _| run(argv))
}

pub(crate) fn execute_with_manifest(
    case_path: &Path,
    step: &CheckedStep,
    run: impl FnOnce(&[String], &Path) -> Result<Value, Error>,
) -> Result<Value, Error> {
    let definition = native_command(&step.op).ok_or_else(|| {
        Error::usage(format!(
            "{} is unavailable in the Rust step runtime",
            step.op
        ))
    })?;
    if step.params.contains_key("log") {
        return Err(Error::usage(
            "case steps reserve their manifest path; omit log from the step",
        ));
    }
    let case_path = crate::evidence::normalize(case_path).map_err(failed)?;
    let case = canonical_candidate(&case_path).map_err(failed)?;
    let step_value = serde_json::to_value(step).map_err(failed)?;
    let evidence = &definition["evidence_params"];
    check_evidence(&case, &step_value, evidence)?;
    if let Some(output) = step.params.get("output").and_then(Value::as_str) {
        let absolute = path::absolute(Path::new(output)).map_err(failed)?;
        let output = canonical_candidate(&absolute).map_err(failed)?;
        if case.starts_with(&output)
            || [
                "approvals",
                "pending",
                "jobs",
                "manifests",
                "results",
                "evidence.json",
                "amanecer-steps.jsonl",
            ]
            .into_iter()
            .any(|reserved| output.starts_with(case.join(reserved)))
        {
            return Err(Error::usage("step output overlaps case records"));
        }
        // The child independently checks the input set and disallows overwrite before any write.
        for key in evidence
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
        {
            let value = &step_value["params"][key];
            for source in value
                .as_array()
                .map_or(std::slice::from_ref(value), Vec::as_slice)
                .iter()
                .filter_map(Value::as_str)
            {
                let source =
                    canonical_candidate(&path::absolute(Path::new(source)).map_err(failed)?)
                        .map_err(failed)?;
                if output.starts_with(&source) || source.starts_with(&output) {
                    return Err(Error::usage("step output overlaps evidence"));
                }
            }
        }
    }
    let mut argv = command_words(&definition, step)?;
    let approved = match approval::admit(&case_path, step)? {
        Decision::Required(result) => return serde_json::to_value(result).map_err(failed),
        Decision::Allowed(evidence) => evidence,
    };
    let mut log = crate::case::case_log(&case.join(crate::case::STEP_LOG)).map_err(failed)?;
    fs4::FileExt::lock(&log).map_err(failed)?;
    let (seq, previous) = crate::case::read_log_tail(&log).map_err(failed)?;
    let directory = Directory::open(&case, "manifests", true).map_err(|error| {
        Error::usage(format!(
            "case manifests must be a private directory ({error})"
        ))
    })?;
    let manifest_name = format!(
        "{seq:04}-{}-{}.json",
        step.step_id,
        nonce::<3>().map_err(failed)?
    );
    let relative = PathBuf::from("manifests").join(&manifest_name);
    let manifest_path = case_path.join(&relative);
    let command_length = definition["cli"]["path"].as_array().map_or(0, Vec::len);
    argv.insert(command_length, format!("--log={}", manifest_path.display()));
    let start = Instant::now();
    let mut result = run(&argv, &manifest_path)?;
    let elapsed = (start.elapsed().as_secs_f64() * 1000.0).round() / 1000.0;
    let manifest = match directory.open_record(&manifest_name) {
        Ok(file) => read_value(file).map_err(failed)?,
        Err(error) if error.kind() == io::ErrorKind::NotFound => Value::Null,
        Err(error) => return Err(failed(error)),
    };
    if result["ok"] == true
        && (manifest["deterministic_sha256"].is_null()
            || manifest["deterministic_sha256"] != result["manifest"]["deterministic_sha256"])
    {
        result = json!({"amanecer_version":VERSION,"op":step.op,"ok":false,"exit_code":1,
            "error":{"class":"failed","message":"step completed without a verifiable case manifest"},
            "result":null,"manifest":null});
    }
    let code = result["exit_code"].as_u64().unwrap_or(1);
    let deterministic = &manifest["deterministic"];
    let records = |key| {
        deterministic[key]
            .as_array()
            .into_iter()
            .flatten()
            .map(|file| json!({"path":file["path"],"size":file["size"],"sha256":file["sha256"]}))
            .collect::<Vec<_>>()
    };
    argv.insert(0, "amanecer".into());
    let mut entry = json!({"step":step_value,"argv":argv,"exit_code":code,"inputs":records("inputs"),
        "outputs":records("outputs"),"output_root":deterministic["output_root"],
        "manifest":(!manifest.is_null()).then_some(relative),"manifest_deterministic_sha256":manifest["deterministic_sha256"],
        "approval":approved,"result_sha256":amanecer_manifest::digest(result["result"].to_string().as_bytes()),
        "seq":seq,"prev_sha256":previous});
    let hash = amanecer_manifest::digest(entry.to_string().as_bytes());
    entry["entry_sha256"] = json!(hash);
    writeln!(&mut log, "{entry}").map_err(failed)?;
    log.sync_all().map_err(failed)?;
    Ok(
        json!({"step_id":step.step_id,"status":if code == 0 {"done"} else {"failed"},"exit_code":code,
        "result":result,"duration_seconds":elapsed,"seq":seq,"log_entry_sha256":hash}),
    )
}

pub fn queue(case: &Path, step: &Value, evidence_fields: &Value) -> Result<Queued, Error> {
    let id = format!("j-{}", nonce::<8>().map_err(failed)?);
    let case = crate::evidence::normalize(case).map_err(failed)?;
    check_evidence(&case, step, evidence_fields)?;
    let location = Location::open(&case, &id, true)?;
    let record =
        json!({"job_id":id,"state":"queued","step_id":step["step_id"],"updated_utc":now()?});
    let request = location.name("step.json");
    write_new(&location.directory, &request, step).map_err(failed)?;
    let mut created = vec![request.clone()];
    let output = (|| {
        let output = location
            .directory
            .create_record(&location.name("out"))
            .map_err(failed)?;
        created.push(location.name("out"));
        // The immutable lease file distinguishes native jobs from Python jobs.
        location
            .directory
            .create_record(&location.name("lease"))
            .map_err(failed)?;
        created.push(location.name("lease"));
        write_new(&location.directory, &location.name("json"), &record).map_err(failed)?;
        Ok(output)
    })();
    let output = match output {
        Ok(output) => output,
        Err(error) => {
            for name in created {
                location.directory.remove_record(&name);
            }
            return Err(error);
        }
    };
    let response = json!({"job_id":id,"state":"queued","step_id":step["step_id"],
        "poll":format!("amanecer job status {id} --case {}", case.display())});
    Ok(Queued {
        location,
        request: case.join("jobs").join(request),
        output,
        response,
    })
}

impl Queued {
    pub fn spawn_failed(&self, error: &Error) -> Result<(), Error> {
        let record = self.location.read("json").map_err(failed)?;
        let failure = job_failure(&record, error);
        self.location.state(record, "failed", Some(failure))
    }
}

fn job_failure(record: &Value, error: &Error) -> Value {
    json!({"step_id":record["step_id"],"status":"failed","exit_code":error.exit_code(),"message":error.message})
}

pub fn claim(case: &Path, id: &str, step: &Value) -> Result<Worker, Error> {
    let location = Location::open(case, id, false)?;
    let lease = location
        .directory
        .open_record_writable(&location.name("lease"))
        .map_err(|_| location.no_job())?;
    fs4::FileExt::try_lock(&lease)
        .map_err(|_| Error::usage(format!("job {id} is already running")))?;
    let mut record = location.read("json").map_err(|_| location.no_job())?;
    if record["state"] != "queued"
        || record["step_id"] != step["step_id"]
        || location.read("step.json").map_err(failed)? != *step
    {
        return Err(Error::usage(format!(
            "job {id} does not own this queued step"
        )));
    }
    record["pid"] = json!(std::process::id());
    location.state(record.clone(), "running", None)?;
    Ok(Worker {
        location,
        record,
        _lease: lease,
    })
}

impl Worker {
    pub fn finish(self, result: &Result<Value, Error>) -> Result<(), Error> {
        let value = match result {
            Ok(value) => value.clone(),
            Err(error) => job_failure(&self.record, error),
        };
        self.location.state(
            self.record,
            value["status"].as_str().unwrap_or("failed"),
            Some(value.clone()),
        )
    }
}

pub fn status(case: &Path, id: &str) -> Result<Value, Error> {
    let location = Location::open(case, id, false)?;
    let record = location.read("json").map_err(|error| {
        if error.kind() == io::ErrorKind::NotFound {
            location.no_job()
        } else {
            failed(error)
        }
    })?;
    if record["state"] == "running" {
        if let Ok(lease) = location
            .directory
            .open_record_writable(&location.name("lease"))
        {
            if fs4::FileExt::try_lock(&lease).is_ok() {
                // A finished worker may have published its final state immediately before releasing the lease.
                let mut latest = location.read("json").map_err(failed)?;
                if latest["state"] != "running" {
                    return Ok(latest);
                }
                let failure = job_failure(
                    &latest,
                    &Error::failed("job process exited before recording a result"),
                );
                latest["state"] = json!("failed");
                latest["result"] = failure;
                return Ok(latest);
            }
        }
    }
    Ok(record)
}
