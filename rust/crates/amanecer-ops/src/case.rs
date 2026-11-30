// SPDX-License-Identifier: GPL-3.0-or-later
//! Case execution for native read-only operations and replay of recorded steps.

use super::read_only::CapturedStdout;
use super::{call_json, evidence, Operation, VERSION};
use amanecer_io::{ByteSource, Format, Image};
use amanecer_manifest::{describe_file, digest, write_manifest};
use amanecer_model::Error;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, BufRead, BufReader, Write},
    path::{self, Path, PathBuf},
    time::Instant,
};
use time::{format_description::well_known::Rfc3339, OffsetDateTime};

pub(crate) const STEP_LOG: &str = "amanecer-steps.jsonl";
const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";

pub fn client_operation(id: &str) -> Option<Operation> {
    Operation::from_id(id).filter(|op| {
        !matches!(
            op,
            Operation::ImageConvert
                | Operation::AdapterRun
                | Operation::Undelete
                | Operation::ShadowsExtract
                | Operation::Salvage
                | Operation::Carve
                | Operation::Repair
                | Operation::Recover
                | Operation::PstRebuild
                | Operation::PstExport
                | Operation::MatchAttachments
                | Operation::ToolsRefresh
        )
    })
}

pub fn execute(
    case: &Path,
    operation: Operation,
    args: Value,
) -> Result<(Value, Option<Value>), Error> {
    execute_with(case, operation, args, prepare)
}

#[derive(Deserialize, Serialize)]
pub struct Prepared {
    envelope: Value,
    evidence_record: Option<(Value, Value)>,
    sources: Vec<PathBuf>,
    registration: Option<evidence::Entry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    scan_stdout: Option<CapturedStdout>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    acquisition_header_keys: Vec<String>,
}

impl Prepared {
    pub fn timeout(operation: Operation, seconds: f64) -> Self {
        Self {
            envelope: json!({"amanecer_version":VERSION,"op":operation.id(),"ok":false,"exit_code":124,
                            "error":{"class":"timeout","message":format!("timed out after {seconds:?} s")},
                            "result":null,"manifest":null}),
            evidence_record: None,
            sources: Vec::new(),
            registration: None,
            scan_stdout: None,
            acquisition_header_keys: Vec::new(),
        }
    }
}

pub fn execute_with(
    case: &Path,
    operation: Operation,
    args: Value,
    run: impl FnOnce(Operation, &Map<String, Value>) -> Result<Prepared, Error>,
) -> Result<(Value, Option<Value>), Error> {
    let definition = operation.definition();
    if !matches!(
        definition["effects"]["writes"].as_str(),
        Some("none" | "case_dir")
    ) {
        return Err(Error::usage(
            "this operation requires the native write-approval runtime",
        ));
    }
    let mut params = args
        .as_object()
        .cloned()
        .ok_or_else(|| Error::usage("PARAMS must be a JSON object"))?;
    let case = path::absolute(case).map_err(failed)?;
    let known_case = canonical_candidate(&case).map_err(failed)?;
    let registration = matches!(operation, Operation::EvidenceRegister);
    for (name, value) in &mut params {
        if registration && name == "case" {
            continue;
        }
        resolve_value(&case, value)?;
    }
    validate(&definition, &params)?;
    params.retain(|_, value| !value.is_null());
    if registration {
        let name = params["path"]
            .as_str()
            .expect("validated registration path");
        let path = evidence::normalize(Path::new(name)).map_err(failed)?;
        reject_overlap(&known_case, &path)?;
        if let Some(cached) = evidence::registered(&case, &path).map_err(failed)? {
            return Ok((registration_envelope(cached), None));
        }
        params.remove("case");
    }
    if let Some(name) = params.get("image").and_then(Value::as_str) {
        reject_overlap(&known_case, Path::new(name))?;
    }
    if operation.id() == "verify-output" {
        reject_overlap(
            &known_case,
            Path::new(params["target"].as_str().expect("validated target")),
        )?;
    }
    let started = OffsetDateTime::now_utc();
    let start = Instant::now();
    let Prepared {
        mut envelope,
        evidence_record,
        sources,
        registration,
        scan_stdout,
        acquisition_header_keys,
    } = run(operation, &params)?;
    for source in sources {
        reject_overlap(&known_case, &source)?;
    }
    if let Some(entry) = registration {
        fs::create_dir_all(&case).map_err(failed)?;
        let result = evidence::register(&known_case, entry).map_err(failed)?;
        return Ok((registration_envelope(result), None));
    }
    let hashes = hash_algorithms(&params);
    let code = envelope["exit_code"].as_u64().unwrap_or(1);
    if definition["steppable"] != true {
        return Ok((envelope, None));
    }
    fs::create_dir_all(&case).map_err(failed)?;

    let identity = json!({"op": operation.id(), "params": params});
    let step_id = format!(
        "s-{}",
        &digest(ascii_json(&identity.to_string()).as_bytes())[..16]
    );
    let step = json!({"step_id": step_id, "op": operation.id(), "params": params});
    let duration = (start.elapsed().as_secs_f64() * 1000.0).round() / 1000.0;
    let timing = json!({"started_utc": started.format(&Rfc3339).map_err(failed)?,
                        "ended_utc": OffsetDateTime::now_utc().format(&Rfc3339).map_err(failed)?,
                        "duration_seconds": duration});
    let mut logfile = case_log(&case.join(STEP_LOG)).map_err(failed)?;
    fs4::FileExt::lock(&logfile).map_err(failed)?;
    let (seq, previous) = read_log_tail(&logfile).map_err(failed)?;
    let mut argv = words(&definition, &params)?;
    let mut inputs = Vec::new();
    let mut manifest_rel = Value::Null;
    let mut manifest_hash = Value::Null;
    if let Some((record, compact_input)) = evidence_record {
        let relative = PathBuf::from("manifests").join(format!(
            "{seq:04}-{step_id}-{}.json",
            nonce::<3>().map_err(failed)?
        ));
        let destination = case.join(&relative);
        let parent = destination.parent().expect("case manifest folder");
        ensure_case_subdir(&known_case, parent)?;
        let argc = definition["cli"]["path"].as_array().map_or(0, Vec::len);
        argv.insert(argc, format!("--log={}", destination.display()));
        inputs.push(compact_input);
        let result = &envelope["result"];
        let stdout = match scan_stdout {
            Some(stdout) => stdout,
            None => CapturedStdout::new(
                &report_stdout(operation, result, &acquisition_header_keys).map_err(failed)?,
            ),
        };
        let mut options = json!({
            "cmd": definition["cli"]["path"][0], "json": true, "debug": false, "image": params["image"],
            "image_format": "auto", "extra_hashes": false, "no_hash_inputs": false,
            "no_run_summary": false, "verify_stored_hash": false, "key_file": null, "key_prompt": false,
            "key_stdin": false, "key_type": null, "unlock": null, "unlock_offset": null
        });
        match operation {
            Operation::ShadowsList => options["shadows_cmd"] = json!("list"),
            Operation::Capacity => options["host_offset"] = Value::Null,
            Operation::Scan => options["format"] = Value::Null,
            Operation::ProbeQuick => options["quick"] = json!(false),
            Operation::ImageInfo | Operation::ImageVerify => {
                options["image_cmd"] = definition["cli"]["path"][1].clone();
            }
            _ => {}
        }
        options
            .as_object_mut()
            .expect("options is an object")
            .extend(params.clone());
        options["log"] = json!(destination);
        let mut provenance_argv = argv.clone();
        provenance_argv.insert(
            provenance_argv
                .iter()
                .position(|word| word == "--")
                .unwrap_or(provenance_argv.len()),
            "--json".into(),
        );
        let facts = if operation.id() == "image.verify" && !result.is_null() {
            json!({"stored_hash_verification":result})
        } else {
            json!({})
        };
        let stderr_prefix = match envelope["error"]["class"].as_str() {
            Some("nothing_found") => Some("amanecer: "),
            Some("usage") if matches!(operation, Operation::Scan | Operation::ProbeQuick) => {
                Some("amanecer: error: ")
            }
            _ => None,
        };
        let stderr = if let Some(prefix) = stderr_prefix {
            envelope["error"]["message"]
                .as_str()
                .map(|message| format!("{prefix}{message}"))
                .into_iter()
                .collect::<Vec<_>>()
        } else {
            Vec::new()
        };
        let deterministic = json!({
            "software": {"amanecer_version":VERSION,"implementation":"rust","native":true,"git_commit":null,
                "platform":format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH),"python":null,"native_extension":null},
            "command": definition["cli"]["path"].as_array().expect("CLI path")
                .iter().filter_map(Value::as_str).collect::<Vec<_>>().join(" "),
            "argv":provenance_argv,"options":options,"inputs":[record],"output_kind":null,
            "output_root":null,"outputs":[],"hash_algorithms":hashes,"facts":facts,
            "stdout":{"bytes":stdout.bytes,"sha256":stdout.sha256},"stderr":stderr,"warnings":stdout.warnings,
            "errors":envelope["error"]["message"].as_str().into_iter().collect::<Vec<_>>(),"exit_code":code
        });
        let mut file = File::create_new(&destination).map_err(failed)?;
        let hash = write_manifest(&mut file, &deterministic, &timing).map_err(failed)?;
        file.sync_all().map_err(failed)?;
        if params.get("no_run_summary") != Some(&Value::Bool(true)) {
            let mut summary =
                File::create_new(destination.with_extension("txt")).map_err(failed)?;
            write_summary(&mut summary, &deterministic, &timing, &hash).map_err(failed)?;
            summary.sync_all().map_err(failed)?;
        }
        envelope["manifest"] =
            json!({"path":destination,"deterministic_sha256":hash,"output_root":null,"outputs":[]});
        manifest_hash = json!(hash);
        manifest_rel = json!(relative);
    }
    argv.insert(0, "amanecer".into());
    let mut entry = json!({
        "step":step,"argv":argv,"exit_code":code,"inputs":inputs,"outputs":[],"output_root":null,
        "manifest":manifest_rel,"manifest_deterministic_sha256":manifest_hash,"approval":null,
        "result_sha256":digest(envelope["result"].to_string().as_bytes()),"seq":seq,"prev_sha256":previous
    });
    let hash = digest(entry.to_string().as_bytes());
    entry["entry_sha256"] = json!(hash);
    let mut line = entry.to_string();
    line.push('\n');
    logfile.write_all(line.as_bytes()).map_err(failed)?;
    logfile.sync_all().map_err(failed)?;
    Ok((
        envelope,
        Some(
            json!({"step_id":step_id, "status":if code == 0 {"done"} else {"failed"},
        "exit_code":code,"duration_seconds":duration,"seq":seq,"log_entry_sha256":hash}),
        ),
    ))
}

fn hash_algorithms(params: &Map<String, Value>) -> &'static [&'static str] {
    if params.get("extra_hashes") == Some(&Value::Bool(true)) {
        &["sha256", "md5", "sha1"]
    } else {
        &["sha256"]
    }
}

pub fn replay(
    log: &Path,
    output: &Path,
    run: impl Fn(&Path, super::approval::CheckedStep) -> Result<Value, Error>,
) -> Result<Value, Error> {
    let log = path::absolute(log).map_err(failed)?;
    let entries = replay_entries(&log)?;
    let mut chain_errors = Vec::new();
    let mut previous = json!(GENESIS);
    for (index, entry) in entries.iter().enumerate() {
        if entry["prev_sha256"] != previous {
            chain_errors.push(format!(
                "entry {index}: prev_sha256 does not match the previous entry"
            ));
        }
        let mut body = entry.as_object().expect("case entries are objects").clone();
        let hash = body.remove("entry_sha256").unwrap_or(Value::Null);
        let body = Value::Object(body);
        let computed = digest(body.to_string().as_bytes());
        if hash.as_str() != Some(&computed)
            && hash.as_str()
                != Some(&digest(
                    super::plan::canonical_json(&body, false).as_bytes(),
                ))
        {
            chain_errors.push(format!(
                "entry {index}: entry_sha256 does not match its content"
            ));
        }
        let seq = entry.get("seq").unwrap_or(&Value::Null);
        if seq.as_u64() != Some(index as u64) {
            let seq = if seq.is_null() {
                "None".into()
            } else {
                seq.to_string()
            };
            chain_errors.push(format!("entry {index}: seq {seq} out of order"));
        }
        previous = hash;
    }
    let mut steps = Vec::new();
    if chain_errors.is_empty() {
        match fs::read_dir(output) {
            Ok(mut contents) => {
                if contents.next().transpose().map_err(failed)?.is_some() {
                    return Err(Error::usage(format!(
                        "output {} is not empty; give a new or empty directory",
                        super::adapter::quoted(output)
                    )));
                }
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                fs::create_dir_all(output).map_err(failed)?;
            }
            Err(error) if error.kind() == io::ErrorKind::NotADirectory && output.is_file() => {
                return Err(Error::usage(format!(
                    "output {} exists and is not a directory",
                    super::adapter::quoted(output)
                )));
            }
            Err(error) => return Err(failed(error)),
        }
        let case = output.join("case");
        for entry in &entries {
            let step = &entry["step"];
            let op = step["op"].as_str().unwrap_or_default();
            let differences = replay_step(entry, output, &case, &run)?;
            steps.push(json!({"seq":entry["seq"],"step_id":step["step_id"],"op":op,
                              "match":differences.is_empty(),"differences":differences}));
        }
    }
    let verified = chain_errors.is_empty() && steps.iter().all(|step| step["match"] == true);
    Ok(
        json!({"log":log,"entries":entries.len(),"chain_errors":chain_errors,
              "steps":steps,"verified":verified}),
    )
}

fn replay_step(
    entry: &Value,
    output: &Path,
    case: &Path,
    run: &impl Fn(&Path, super::approval::CheckedStep) -> Result<Value, Error>,
) -> Result<Vec<String>, Error> {
    let original = &entry["step"];
    let op = original["op"].as_str().unwrap_or_default();
    let Some(definition) = super::jobs::native_command(op) else {
        return Ok(vec![
            "step operation is unavailable for native replay".into()
        ]);
    };
    let mut params = original["params"].clone();
    if let Some(params) = params.as_object_mut() {
        // Reserve replay's own manifest, including for logs made by older clients.
        params.remove("log");
        if let Some(path) = params.get("output").and_then(Value::as_str) {
            let name = path
                .trim_end_matches(['/', '\\'])
                .rsplit(path::is_separator)
                .next()
                .unwrap_or_default();
            let seq = entry["seq"].as_u64().expect("validated replay sequence");
            params.insert(
                "output".into(),
                json!(output.join(format!("{seq:04}-{name}"))),
            );
        }
    }
    let step = super::approval::checked_step(&json!({"op":op,"params":params}))?;
    let status = run(case, step)?;
    if status["status"] == "approval_required" {
        return Ok(vec!["step needs an approval; not replayed".into()]);
    }
    let entries = replay_entries(&case.join(STEP_LOG))?;
    let actual = status["seq"]
        .as_u64()
        .and_then(|seq| usize::try_from(seq).ok())
        .and_then(|seq| entries.get(seq))
        .ok_or_else(|| Error::failed("replayed step did not produce a log entry"))?;
    let mut differences = Vec::new();
    if status["exit_code"] != entry["exit_code"] {
        differences.push(format!(
            "exit code {} != {}",
            status["exit_code"], entry["exit_code"]
        ));
    }
    if replay_digests(&actual["inputs"], "size") != replay_digests(&entry["inputs"], "size") {
        differences.push("inputs differ (hash or size)".into());
    }
    let writes = &definition["effects"]["writes"];
    // File outputs are renamed during replay. Directory listings use relative paths.
    let output_key = if writes == "output_dir" {
        "path"
    } else {
        "size"
    };
    if replay_digests(&actual["outputs"], output_key)
        != replay_digests(&entry["outputs"], output_key)
    {
        differences.push("outputs differ".into());
    }
    if writes == "none" && actual["result_sha256"] != entry["result_sha256"] {
        differences.push("result differs".into());
    }
    Ok(differences)
}

fn replay_entries(path: &Path) -> Result<Vec<Value>, Error> {
    let reader = BufReader::new(File::open(path).map_err(failed)?);
    let mut entries = Vec::new();
    for line in reader.lines() {
        let line = line.map_err(failed)?;
        if !line.trim().is_empty() {
            let entry: Map<String, Value> = serde_json::from_str(&line).map_err(failed)?;
            entries.push(Value::Object(entry));
        }
    }
    Ok(entries)
}

fn replay_digests<'a>(files: &'a Value, key: &str) -> Vec<(&'a Value, &'a Value)> {
    files
        .as_array()
        .into_iter()
        .flatten()
        .map(|file| (&file["sha256"], &file[key]))
        .collect()
}

pub fn prepare(operation: Operation, params: &Map<String, Value>) -> Result<Prepared, Error> {
    if client_operation(operation.id()).is_none() {
        return Err(Error::usage("case operation unavailable"));
    }
    validate(&operation.definition(), params)?;
    if matches!(operation, Operation::EvidenceRegister) {
        let path = evidence::normalize(Path::new(params["path"].as_str().expect("validated path")))
            .map_err(failed)?;
        let entry = evidence::inspect(path.clone()).map_err(failed)?;
        return Ok(Prepared {
            envelope: Value::Null,
            evidence_record: None,
            sources: vec![path],
            registration: Some(entry),
            scan_stdout: None,
            acquisition_header_keys: Vec::new(),
        });
    }
    let mut sources = Vec::new();
    let mut evidence_record = None;
    let mut scan_report = None;
    let mut acquisition_header_keys = Vec::new();
    if let Some(name) = params.get("image").and_then(Value::as_str) {
        let format = Format::parse(
            params
                .get("image_format")
                .and_then(Value::as_str)
                .unwrap_or("auto"),
        )
        .ok_or_else(|| Error::usage("unknown image format"))?;
        if let Ok(mut image) = Image::open(Path::new(name), format) {
            sources = image.source_paths().map(Path::to_path_buf).collect();
            if matches!(operation, Operation::ImageInfo) {
                acquisition_header_keys = image.acquisition_header_keys().to_vec();
            }
            evidence_record =
                Some(input_record(&mut image, params, hash_algorithms(params)).map_err(failed)?);
            if matches!(operation, Operation::Scan) {
                scan_report = Some(super::scan::scan_image(
                    &mut image,
                    params.get("format").and_then(Value::as_str),
                ));
            }
        }
    }
    let mut native_params = params.clone();
    for param in [
        "extra_hashes",
        "no_hash_inputs",
        "no_run_summary",
        "verify_stored_hash",
        "key_prompt",
        "key_stdin",
    ] {
        native_params.remove(param);
    }
    let (envelope, scan_stdout) = if let Some(result) = scan_report {
        let text = result
            .as_ref()
            .ok()
            .map(super::scan_stdout)
            .unwrap_or_default();
        let reply = serde_json::to_value(super::scan::client_reply(result)).map_err(failed)?;
        (reply, Some(CapturedStdout::new(&text)))
    } else {
        let (_, envelope) =
            call_json(&json!({"op":operation.id(),"params":native_params}).to_string());
        (serde_json::from_str(&envelope).map_err(failed)?, None)
    };
    Ok(Prepared {
        envelope,
        evidence_record,
        sources,
        registration: None,
        scan_stdout,
        acquisition_header_keys,
    })
}

fn registration_envelope(result: Value) -> Value {
    json!({"amanecer_version":VERSION,"op":"evidence.register","ok":true,"exit_code":0,
           "error":null,"result":result,"manifest":null})
}

fn resolve_value(case: &Path, value: &mut Value) -> Result<(), Error> {
    if let Some(id) = value.as_str().filter(|value| evidence::is_id(value)) {
        *value = evidence::resolve(case, id).map_err(Error::usage)?;
    } else if let Some(items) = value.as_array_mut() {
        for item in items {
            resolve_value(case, item)?;
        }
    }
    Ok(())
}

pub fn resolve_step_params(case: &Path, params: &mut Map<String, Value>) -> Result<(), Error> {
    for value in params.values_mut() {
        resolve_value(case, value)?;
    }
    Ok(())
}

fn valid_string(value: &Value) -> bool {
    value
        .as_str()
        .is_some_and(|s| !s.contains(['\0', '\r', '\n']))
}

fn failed(error: impl std::fmt::Display) -> Error {
    Error::failed(error.to_string())
}

fn validate(schema: &Value, params: &Map<String, Value>) -> Result<(), Error> {
    let mut invalid = Vec::new();
    let input = &schema["input"];
    for required in input["required"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
    {
        if !params.contains_key(required) {
            invalid.push(format!("missing required property {required}"));
        }
    }
    for (key, value) in params {
        let property = &input["properties"][key];
        let valid = if let Some(choices) = property["enum"].as_array() {
            choices.contains(value)
        } else {
            match property["type"].as_str() {
                Some("boolean") => value.is_boolean(),
                Some("string") => valid_string(value),
                Some("array") if property["items"]["type"] == "string" => value
                    .as_array()
                    .is_some_and(|items| items.iter().all(valid_string)),
                Some("integer") => value.is_i64() || value.is_u64(),
                _ => false,
            }
        };
        if !valid {
            invalid.push(format!("invalid parameter {key}"));
        }
    }
    for key in [
        "key_file",
        "key_prompt",
        "key_stdin",
        "key_type",
        "unlock",
        "unlock_offset",
        "log",
    ] {
        if params
            .get(key)
            .is_some_and(|value| !value.is_null() && value != &Value::Bool(false))
        {
            invalid.push(format!(
                "{key} requires the native approval or output runtime"
            ));
        }
    }
    if invalid.is_empty() {
        Ok(())
    } else {
        Err(Error::usage(format!(
            "{}: {}",
            schema["id"].as_str().unwrap_or_default(),
            invalid.join("; ")
        )))
    }
}

fn words(schema: &Value, params: &Map<String, Value>) -> Result<Vec<String>, Error> {
    let cli = &schema["cli"];
    let strings = |key| {
        cli[key]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
    };
    let mut argv: Vec<_> = strings("path").map(str::to_owned).collect();
    let positional: Vec<_> = strings("positional").collect();
    for (key, value) in params {
        if positional.contains(&key.as_str()) {
            continue;
        }
        let option = &cli["options"][key];
        let flag = option["flag"]
            .as_str()
            .ok_or_else(|| Error::usage(format!("no CLI flag for {key}")))?;
        if option["kind"] == "bool" {
            if value == &Value::Bool(true) {
                argv.push(flag.into())
            }
        } else {
            let value = value
                .as_str()
                .map_or_else(|| value.to_string(), str::to_owned);
            argv.push(format!("{flag}={value}"));
        }
    }
    if !positional.is_empty() {
        argv.push("--".into());
        argv.extend(
            positional
                .into_iter()
                .filter_map(|name| params[name].as_str().map(str::to_owned)),
        );
    }
    Ok(argv)
}

pub(crate) fn input_record(
    image: &mut Image,
    params: &Map<String, Value>,
    hashes: &[&str],
) -> io::Result<(Value, Value)> {
    let do_hash = params.get("no_hash_inputs") != Some(&Value::Bool(true));
    let algorithms = if do_hash { hashes } else { &[] };
    let input = path::absolute(&image.path)?;
    let mut record = describe_file(&input, algorithms)?;
    record["argument"] = params["image"].clone();
    record["path"] = json!(input);
    record["type"] = json!("regular file");
    record["media_size"] = json!(image.len());
    record["image_format"] = json!(image.kind);
    let mut segments = Vec::new();
    for segment in image.source_paths() {
        let segment = path::absolute(segment)?;
        if segment == input {
            continue;
        }
        let mut entry = describe_file(&segment, algorithms)?;
        entry["type"] = json!("regular file");
        entry["path"] = json!(segment);
        segments.push(entry);
    }
    if !segments.is_empty() {
        record["segments"] = json!(segments)
    }
    let mut stored = image
        .extra_info
        .get("stored_hashes")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    stored.retain(|_, value| value.as_str().is_some_and(|hash| !hash.is_empty()));
    for algorithm in ["md5", "sha1"] {
        let key = format!("stored_{algorithm}");
        if let Some(hash) = image
            .extra_info
            .get(&key)
            .and_then(Value::as_str)
            .filter(|hash| !hash.is_empty())
        {
            stored.insert(algorithm.into(), json!(hash));
        }
    }
    if !stored.is_empty() {
        record["stored_hashes"] = json!(stored);
        record["stored_hashes_verified"] =
            json!("not checked (use --verify-stored-hash or `image verify`)");
        if params.get("verify_stored_hash") == Some(&Value::Bool(true)) {
            if let Some(mut result) = image.verify_stored_hashes()? {
                result["kind"] = json!(image.kind);
                record["stored_hashes_verified"] = result["verified"].clone();
                record["stored_hash_check"] = result;
            }
        }
    }
    let compact = json!({"path":record["path"],"size":record["size"],"sha256":record["sha256"]});
    Ok((record, compact))
}

pub fn report_stdout(
    operation: Operation,
    result: &Value,
    acquisition_header_keys: &[String],
) -> io::Result<String> {
    let mut encoded = Vec::new();
    if result.is_null() || matches!(operation, Operation::ProbeQuick) {
        return Ok(String::new());
    }
    if matches!(operation, Operation::Capacity) {
        return super::capacity_stdout(result).map_err(io::Error::other);
    }
    if matches!(operation, Operation::ShadowsList) {
        let lines = result["lines"]
            .as_array()
            .ok_or_else(|| io::Error::other("missing shadow list output"))?;
        return Ok(lines
            .iter()
            .filter_map(Value::as_str)
            .map(|line| format!("{line}\n"))
            .collect());
    }
    let keys: &[&str] = match operation {
        Operation::ImageInfo if result.get("stored_md5").is_some() => &[
            "kind",
            "path",
            "segments",
            "size",
            "bytes_per_sector",
            "sectors_per_chunk",
            "chunks",
            "stored_md5",
            "stored_sha1",
            "acquisition_errors",
            "header",
            "notes",
            "encrypted_volume_offset",
            "encryption",
        ],
        Operation::ImageInfo if result.get("stored_hashes").is_some() => &[
            "kind",
            "path",
            "size",
            "volume",
            "image",
            "data_stream",
            "stored_hashes",
            "notes",
            "encrypted_volume_offset",
            "encryption",
        ],
        Operation::ImageInfo if result.get("block_size").is_some() => &[
            "kind",
            "path",
            "size",
            "block_size",
            "stored_blocks",
            "notes",
            "encrypted_volume_offset",
            "encryption",
        ],
        Operation::ImageInfo => &[
            "kind",
            "path",
            "size",
            "segments",
            "encrypted_volume_offset",
            "encryption",
            "notes",
        ],
        Operation::ImageVerify
            if result.get("stored").is_some()
                && result["kind"]
                    .as_str()
                    .is_some_and(|kind| kind.starts_with("aff4 ")) =>
        {
            &[
                "kind",
                "stored",
                "computed",
                "checks",
                "verified",
                "bad_chunks",
            ]
        }
        Operation::ImageVerify if result.get("stored").is_some() => &[
            "kind",
            "stored",
            "computed",
            "verified",
            "checks",
            "reason",
            "bad_chunks",
        ],
        Operation::ImageVerify => &["kind", "verified", "reason"],
        _ => &[],
    };
    let entries = result.as_object().expect("operation result is an object");
    ReportFields {
        entries,
        keys,
        acquisition_header_keys,
    }
    .serialize(&mut serde_json::Serializer::pretty(&mut encoded))
    .map_err(io::Error::other)?;
    Ok(format!(
        "{}\n",
        ascii_json(str::from_utf8(&encoded).expect("JSON is UTF-8"))
    ))
}

struct ReportFields<'a> {
    entries: &'a Map<String, Value>,
    keys: &'a [&'a str],
    acquisition_header_keys: &'a [String],
}

impl Serialize for ReportFields<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap;
        let mut map = serializer.serialize_map(Some(self.entries.len()))?;
        let mut written = 0;
        for &key in self.keys {
            let Some(value) = self.entries.get(key) else {
                continue;
            };
            written += 1;
            if let Some(entries) = value.as_object().filter(|_| key == "encryption") {
                let keys: &[&str] = if value["encryption"] == "bitlocker" {
                    &[
                        "encryption",
                        "method",
                        "key_bits",
                        "volume_guid",
                        "description",
                        "unlocked_with",
                        "metadata_copies",
                        "protectors",
                        "sector_size",
                        "encrypted_size",
                    ]
                } else {
                    &[
                        "encryption",
                        "unlocked_with",
                        "data_offset",
                        "cipher",
                        "key_bits",
                        "uuid",
                        "label",
                        "sector_size",
                    ]
                };
                map.serialize_entry(
                    key,
                    &ReportFields {
                        entries,
                        keys,
                        acquisition_header_keys: &[],
                    },
                )?;
            } else if let Some(entries) = value.as_object().filter(|_| key == "header") {
                let keys: Vec<_> = self
                    .acquisition_header_keys
                    .iter()
                    .map(String::as_str)
                    .collect();
                map.serialize_entry(
                    key,
                    &ReportFields {
                        entries,
                        keys: &keys,
                        acquisition_header_keys: &[],
                    },
                )?;
            } else {
                map.serialize_entry(key, value)?;
            }
        }
        if written < self.entries.len() {
            for (key, value) in self.entries {
                if !self.keys.contains(&key.as_str()) {
                    map.serialize_entry(key, value)?;
                }
            }
        }
        map.end()
    }
}

pub(crate) fn write_summary(
    out: &mut impl Write,
    det: &Value,
    timing: &Value,
    hash: &str,
) -> io::Result<()> {
    let text = |key| det[key].as_str().unwrap_or_default();
    let when = |key| timing[key].as_str().unwrap_or_default();
    let argv = det["argv"]
        .as_array()
        .expect("manifest argv")
        .iter()
        .filter_map(Value::as_str)
        .collect::<Vec<_>>()
        .join(" ");
    writeln!(
        out,
        "amanecer run: {}  (exit code {})",
        text("command"),
        det["exit_code"]
    )?;
    writeln!(
        out,
        "started {}  ended {}  ({} s)",
        when("started_utc"),
        when("ended_utc"),
        timing["duration_seconds"]
    )?;
    writeln!(
        out,
        "amanecer {VERSION}; Rust; {}",
        det["software"]["platform"].as_str().unwrap_or_default()
    )?;
    writeln!(out, "command line: amanecer {argv}\n\nInputs (read only):")?;
    for input in det["inputs"].as_array().expect("manifest inputs") {
        writeln!(
            out,
            "  {}  [{}]  {} bytes  sha256 {}",
            input["path"].as_str().unwrap_or_default(),
            input["type"].as_str().unwrap_or("?"),
            input["size"],
            input["sha256"]
                .as_str()
                .or_else(|| input["hash"].as_str())
                .unwrap_or("-")
        )?;
        for segment in input["segments"].as_array().into_iter().flatten() {
            writeln!(
                out,
                "    segment {}  {} bytes  sha256 {}",
                segment["path"].as_str().unwrap_or_default(),
                segment["size"],
                segment["sha256"].as_str().unwrap_or("-")
            )?;
        }
    }
    if let Some(root) = det["output_root"].as_str() {
        let records = det["outputs"].as_array().expect("manifest outputs");
        writeln!(out, "\nOutputs ({} files under {root}):", records.len())?;
        for file in records {
            writeln!(
                out,
                "  {}  {} bytes  sha256 {}",
                file["path"].as_str().unwrap_or_default(),
                file["size"],
                file["sha256"].as_str().unwrap_or_default()
            )?;
        }
    } else {
        writeln!(out, "\nOutputs: none (results on stdout only)")?;
    }
    writeln!(
        out,
        "stdout: {} bytes, sha256 {}",
        det["stdout"]["bytes"],
        det["stdout"]["sha256"].as_str().unwrap_or_default()
    )?;
    for (key, label) in [("warnings", "Warnings"), ("errors", "Errors")] {
        if let Some(messages) = det[key].as_array().filter(|messages| !messages.is_empty()) {
            writeln!(out, "\n{label}:")?;
            for message in messages.iter().filter_map(Value::as_str) {
                writeln!(out, "  {message}")?;
            }
        }
    }
    writeln!(out, "\ndeterministic_sha256 {hash}")?;
    writeln!(
        out,
        "Check later with: amanecer verify-output <output folder or manifest>"
    )
}

pub(crate) fn case_log(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true).append(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    match fs::symlink_metadata(path) {
        Ok(metadata) if !metadata.is_file() => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "case log must be a regular file",
            ));
        }
        Ok(_) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    let file = options.open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let metadata = file.metadata()?;
        if !metadata.is_file() || metadata.nlink() != 1 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "case log must be a private regular file",
            ));
        }
    }
    Ok(file)
}

pub(crate) fn read_log_tail(file: &File) -> io::Result<(usize, String)> {
    let mut seq = 0;
    let mut previous = GENESIS.to_owned();
    let mut log = BufReader::new(file);
    let mut line = String::new();
    while log.read_line(&mut line)? != 0 {
        if !line.ends_with('\n') {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "case log has an incomplete final record",
            ));
        }
        if line.trim().is_empty() {
            line.clear();
            continue;
        }
        let mut entry: Map<String, Value> =
            serde_json::from_str(&line).map_err(io::Error::other)?;
        let hash = entry.remove("entry_sha256").unwrap_or(Value::Null);
        if entry.get("seq").and_then(Value::as_u64) != Some(seq as u64)
            || entry.get("prev_sha256").and_then(Value::as_str) != Some(previous.as_str())
            || hash.as_str()
                != Some(
                    digest(
                        serde_json::to_string(&entry)
                            .map_err(io::Error::other)?
                            .as_bytes(),
                    )
                    .as_str(),
                )
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("case log entry {seq} fails hash-chain verification"),
            ));
        }
        previous = hash.as_str().expect("verified entry hash").into();
        seq += 1;
        line.clear();
    }
    Ok((seq, previous))
}

pub(crate) fn canonical_candidate(path: &Path) -> io::Result<PathBuf> {
    match fs::canonicalize(path) {
        Ok(path) => Ok(path),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            if let (Some(parent), Some(name)) = (path.parent(), path.file_name()) {
                return Ok(canonical_candidate(parent)?.join(name));
            }
            Err(error)
        }
        Err(error) => Err(error),
    }
}

fn reject_overlap(case: &Path, evidence: &Path) -> Result<(), Error> {
    let path = canonical_candidate(&path::absolute(evidence).map_err(failed)?).map_err(failed)?;
    if case.starts_with(&path) || path.starts_with(case) {
        return Err(Error::usage(format!(
            "case folder {:?} overlaps evidence {:?}",
            case, path
        )));
    }
    Ok(())
}

fn ensure_case_subdir(case: &Path, subdir: &Path) -> Result<(), Error> {
    if !canonical_candidate(subdir)
        .map_err(failed)?
        .starts_with(case)
    {
        return Err(Error::usage(
            "case manifests directory resolves outside the case",
        ));
    }
    fs::create_dir_all(subdir).map_err(failed)
}

pub fn nonce<const N: usize>() -> io::Result<String> {
    use std::fmt::Write as _;
    let mut bytes = [0; N];
    getrandom::getrandom(&mut bytes).map_err(|error| io::Error::other(error.to_string()))?;
    let mut name = String::with_capacity(2 * N);
    for byte in bytes {
        write!(&mut name, "{byte:02x}").expect("write to String");
    }
    Ok(name)
}

pub(crate) fn ascii_json(text: &str) -> String {
    use std::fmt::Write as _;
    let mut escaped = String::with_capacity(text.len());
    for ch in text.chars() {
        if ch < '\x7f' {
            escaped.push(ch);
        } else {
            for word in ch.encode_utf16(&mut [0; 2]) {
                write!(&mut escaped, "\\u{word:04x}").expect("write to String");
            }
        }
    }
    escaped
}
