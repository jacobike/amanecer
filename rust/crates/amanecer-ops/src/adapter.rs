// SPDX-License-Identifier: GPL-3.0-or-later
use super::{case, VERSION};
use amanecer_adapters::{execute, output_files, relative_name, safety};
use amanecer_io::{Format, Image};
use amanecer_manifest::{describe_file, digest, write_manifest};
use amanecer_model::Error;
use serde_json::{json, Value};
use std::{
    fs::{self, File},
    path::{self, Path, PathBuf},
    time::Instant,
};
use time::{format_description::well_known::Rfc3339, OffsetDateTime};

pub use amanecer_adapters::AdapterRun;

#[derive(Default, serde::Deserialize)]
#[serde(default)]
pub struct AdapterOptions {
    #[serde(flatten)]
    pub adapter: AdapterRun,
    pub log: Option<PathBuf>,
    pub extra_hashes: bool,
    pub no_hash_inputs: bool,
    pub no_run_summary: bool,
    pub verify_stored_hash: bool,
    pub strict: bool,
    pub read_only_outputs: bool,
    pub scan: bool,
    pub quarantine_archive: bool,
}

pub struct AdapterResult {
    pub result: Value,
    pub manifest: Value,
    pub message: String,
    pub error: Option<Error>,
}

impl AdapterOptions {
    pub fn run(
        &self,
        argv: &[String],
        json_mode: bool,
        mut warn: impl FnMut(&str),
    ) -> Result<AdapterResult, Error> {
        let args = &self.adapter;
        let input = path::absolute(&args.input).map_err(failed)?;
        let output = path::absolute(&args.output).map_err(failed)?;
        let log = self
            .log
            .as_ref()
            .map(path::absolute)
            .transpose()
            .map_err(failed)?
            .unwrap_or_else(|| output.join("amanecer-run.json"));
        let summary = if log.extension().is_some_and(|ext| ext == "txt") {
            log.with_extension("txt.txt")
        } else {
            log.with_extension("txt")
        };
        let input_location = case::canonical_candidate(&input).map_err(failed)?;
        let output_location = case::canonical_candidate(&output).map_err(failed)?;
        if input_location.starts_with(&output_location)
            || output_location.starts_with(&input_location)
        {
            return Err(Error::usage(format!(
                "output {:?} overlaps input {:?}; give a separate location",
                args.output, args.input
            )));
        }
        let (mut stderr, mut same_device) = (vec![], vec![]);
        if same_filesystem(&output, &input) {
            let reason = "the output is on the same file system as this input";
            let message = format!("output {} and input {}: {reason}. Writing there can overwrite deleted data that is still recoverable; use a different disk.",
                quoted(&args.output), quoted(&args.input));
            if self.strict {
                return Err(Error::usage(message + " (refused because of --strict)"));
            }
            let line = format!("amanecer: warning: {message}");
            warn(&line);
            stderr.push(line);
            same_device.push(json!({"input":args.input,"reason":reason}));
        }
        check_report(&log, &input_location)?;
        if !self.no_run_summary {
            check_report(&summary, &input_location)?;
        }
        let algorithms: &[&str] = if self.extra_hashes {
            &["sha256", "md5", "sha1"]
        } else {
            &["sha256"]
        };
        let start = OffsetDateTime::now_utc();
        let clock = Instant::now();
        let record = self.input_record(&input, algorithms)?;
        let result = execute(args)?;
        let message = format!(
            "adapter {} {}: exit {}, sandbox {}, {} files, {} records",
            args.id,
            args.operation,
            result["exit_code"],
            result["sandbox"].as_str().unwrap_or_default(),
            result["files"].as_array().map_or(0, Vec::len),
            result["records"].as_array().map_or(0, Vec::len)
        );
        let report = safety::inspect(
            &output,
            self.read_only_outputs,
            self.scan,
            self.quarantine_archive,
            json!(same_device),
        );
        match report {
            Ok(lines) => {
                for line in lines {
                    warn(&line);
                    stderr.push(line);
                }
            }
            Err(error) => {
                let line = format!("amanecer: warning: output safety pass failed: {error}");
                warn(&line);
                stderr.push(line);
            }
        }
        let mut outputs = Vec::new();
        for path in output_files(&output).map_err(failed)? {
            if path == log || path == summary {
                continue;
            }
            let mut file = describe_file(&path, algorithms).map_err(failed)?;
            file["path"] = json!(relative_name(&output, &path));
            outputs.push(file);
        }
        let mut fact = result.clone();
        if let Some(report) = fact.as_object_mut() {
            report.remove("files");
            report.remove("records");
        }
        let error = if result["exit_code"] != 0 {
            let tail = result["stderr_tail"]
                .as_str()
                .unwrap_or_default()
                .trim()
                .lines()
                .last()
                .map(|line| format!("['{}']", line.replace('\'', "\\'")))
                .unwrap_or_default();
            let message = format!(
                "adapter {} {} failed with exit code {}: {tail}",
                args.id, args.operation, result["exit_code"]
            );
            let line = format!("amanecer: error: {message}");
            warn(&line);
            stderr.push(line);
            Some(Error::usage(message))
        } else {
            None
        };
        let stdout = if json_mode {
            String::new()
        } else {
            format!("{message}\n")
        };
        let options = json!({
            "cmd":"adapter","adapter_cmd":"run","debug":false,"json":json_mode,"id":args.id,
            "operation":args.operation,"input":args.input,"output":args.output,"log":self.log,
            "param":if args.param.is_empty() { Value::Null } else { json!(args.param) },
            "unsandboxed":args.unsandboxed,"timeout":args.timeout,
            "extra_hashes":self.extra_hashes,"no_hash_inputs":self.no_hash_inputs,"no_run_summary":self.no_run_summary,
            "verify_stored_hash":self.verify_stored_hash,"strict":self.strict,"scan":self.scan,
            "read_only_outputs":self.read_only_outputs,"quarantine_archive":self.quarantine_archive
        });
        let det = json!({"software":{"amanecer_version":VERSION,"implementation":"rust","native":true,"git_commit":null,
            "platform":format!("{}-{}",std::env::consts::OS,std::env::consts::ARCH),"python":null,"native_extension":null},
            "command":"adapter run","argv":argv,"options":options,"inputs":[record],"output_kind":"dir",
            "output_root":output,"outputs":outputs,"hash_algorithms":algorithms,"facts":{"adapter":fact},
            "stdout":{"bytes":stdout.len(),"sha256":digest(stdout.as_bytes())},"stderr":stderr,"warnings":[],
            "errors":error.as_ref().map(|e|vec![e.message.as_str()]).unwrap_or_default(),
            "exit_code":error.as_ref().map_or(0,Error::exit_code)});
        let timing = json!({"started_utc":start.format(&Rfc3339).map_err(failed)?,
            "ended_utc":OffsetDateTime::now_utc().format(&Rfc3339).map_err(failed)?,
            "duration_seconds":(clock.elapsed().as_secs_f64()*1000.0).round()/1000.0});
        if let Some(parent) = log.parent() {
            fs::create_dir_all(parent).map_err(failed)?;
        }
        let mut file = File::create_new(&log).map_err(failed)?;
        let hash = write_manifest(&mut file, &det, &timing).map_err(failed)?;
        file.sync_all().map_err(failed)?;
        safety::protect(&log, self.read_only_outputs).map_err(failed)?;
        if !self.no_run_summary {
            let mut file = File::create_new(&summary).map_err(failed)?;
            case::write_summary(&mut file, &det, &timing, &hash).map_err(failed)?;
            safety::protect(&summary, self.read_only_outputs).map_err(failed)?;
        }
        let manifest =
            json!({"path":log,"deterministic_sha256":hash,"output_root":output,"outputs":outputs});
        Ok(AdapterResult {
            result,
            manifest,
            message,
            error,
        })
    }

    fn input_record(&self, input: &Path, algorithms: &[&str]) -> Result<Value, Error> {
        let args = json!({"image":self.adapter.input,"no_hash_inputs":self.no_hash_inputs,"verify_stored_hash":self.verify_stored_hash});
        if let Ok(mut image) = Image::open(input, Format::Auto) {
            let (record, _) = case::input_record(
                &mut image,
                args.as_object().expect("input options"),
                algorithms,
            )
            .map_err(failed)?;
            return Ok(record);
        }
        let mut record = describe_file(input, if self.no_hash_inputs { &[] } else { algorithms })
            .map_err(failed)?;
        record["argument"] = json!(self.adapter.input);
        record["path"] = json!(input);
        record["type"] = json!("regular file");
        Ok(record)
    }
}

pub(crate) fn quoted(path: &Path) -> String {
    format!(
        "'{}'",
        path.to_string_lossy()
            .replace('\\', "\\\\")
            .replace('\'', "\\'")
    )
}

fn failed(error: impl std::fmt::Display) -> Error {
    Error::failed(error.to_string())
}

fn check_report(path: &Path, evidence: &Path) -> Result<(), Error> {
    if fs::symlink_metadata(path).is_ok() {
        return Err(Error::usage(format!("output {:?} already exists", path)));
    }
    let location = case::canonical_candidate(path).map_err(failed)?;
    if evidence.starts_with(&location) || location.starts_with(evidence) {
        return Err(Error::usage(format!(
            "output {:?} overlaps input {:?}",
            path, evidence
        )));
    }
    Ok(())
}

fn existing_parent(path: &Path) -> Option<&Path> {
    path.ancestors().find(|parent| parent.exists())
}

#[cfg(unix)]
pub(crate) fn same_filesystem(output: &Path, input: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    existing_parent(output)
        .and_then(|parent| fs::metadata(parent).ok())
        .zip(fs::metadata(input).ok())
        .is_some_and(|(out, input)| out.dev() == input.dev())
}

#[cfg(not(unix))]
pub(crate) fn same_filesystem(output: &Path, input: &Path) -> bool {
    existing_parent(output)
        .and_then(|path| path.canonicalize().ok())
        .zip(input.canonicalize().ok())
        .is_some_and(|(out, input)| out.components().next() == input.components().next())
}
