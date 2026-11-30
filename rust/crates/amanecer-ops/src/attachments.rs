// SPDX-License-Identifier: GPL-3.0-or-later
//! Standalone attachment matching and provenance.
mod matcher;

use super::{
    adapter, case, evidence,
    pst::{refuse_output, usage, with_path},
    pst_export::run_summary_path,
    VERSION,
};
use amanecer_adapters::{output_files, relative_name, safety};
use amanecer_manifest::{describe_file, digest, write_manifest};
use amanecer_model::Error;
use serde_json::{json, Value};
use std::{
    fs::{self, File},
    io::{self, Write},
    path::{Path, PathBuf},
    time::Instant,
};
use time::{format_description::well_known::Rfc3339, OffsetDateTime};

#[derive(serde::Deserialize)]
#[serde(default)]
pub struct MatchAttachmentsOptions {
    pub encrypted: PathBuf,
    pub source: Vec<PathBuf>,
    pub output: PathBuf,
    pub trailer: Option<i64>,
    pub strip: Vec<String>,
    pub max_candidates: i64,
    pub log: Option<PathBuf>,
    pub debug: bool,
    pub extra_hashes: bool,
    pub no_hash_inputs: bool,
    pub no_run_summary: bool,
    pub verify_stored_hash: bool,
    pub strict: bool,
    pub scan: bool,
    pub quarantine_archive: bool,
    pub read_only_outputs: bool,
}

impl Default for MatchAttachmentsOptions {
    fn default() -> Self {
        Self {
            encrypted: PathBuf::new(),
            source: Vec::new(),
            output: PathBuf::new(),
            trailer: None,
            strip: Vec::new(),
            max_candidates: 5,
            log: None,
            debug: false,
            extra_hashes: false,
            no_hash_inputs: false,
            no_run_summary: false,
            verify_stored_hash: false,
            strict: false,
            scan: false,
            quarantine_archive: false,
            read_only_outputs: false,
        }
    }
}

pub struct MatchAttachmentsRun {
    pub stdout: String,
    pub manifest: Option<Value>,
    pub error: Option<Error>,
}

fn input_record(input: &Path, hashes: &[&str]) -> Result<Value, Error> {
    let location = evidence::normalize(input).map_err(usage)?;
    let mut record = json!({"argument":input, "path":location});
    let metadata = match fs::metadata(input) {
        Ok(meta) => meta,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            record["error"] = json!("FileNotFoundError: No such file or directory");
            return Ok(record);
        }
        Err(error) => return Err(with_path(error, input)),
    };
    if metadata.is_dir() {
        let mut files = Vec::new();
        for child in output_files(input).map_err(|error| with_path(error, input))? {
            let mut entry =
                describe_file(&child, hashes).map_err(|error| with_path(error, &child))?;
            entry["relpath"] = json!(relative_name(input, &child));
            files.push(entry);
        }
        record["type"] = json!("directory");
        record["files"] = json!(files);
    } else if metadata.is_file() {
        record["type"] = json!("regular file");
        let entry = describe_file(input, hashes).map_err(|error| with_path(error, input))?;
        record
            .as_object_mut()
            .expect("JSON object")
            .extend(entry.as_object().expect("file record").clone());
    } else {
        record["type"] = json!("other");
        record["size"] = json!(metadata.len());
        if hashes.is_empty() {
            record["hash"] = json!("skipped (--no-hash-inputs)");
        }
    }
    Ok(record)
}

fn output_is_empty(path: &Path) -> Result<(), Error> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.is_file() => Err(usage(format!("Not a directory: {}", path.display()))),
        Ok(meta) if !meta.is_dir() => Err(usage(format!(
            "output {} exists and is not a directory",
            adapter::quoted(path)
        ))),
        Ok(_)
            if fs::read_dir(path)
                .map_err(|error| with_path(error, path))?
                .next()
                .is_some() =>
        {
            Err(usage(format!(
                "output {} is not empty",
                adapter::quoted(path)
            )))
        }
        Ok(_) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(with_path(error, path)),
    }
}

impl MatchAttachmentsOptions {
    fn options(&self, json_mode: bool) -> Value {
        json!({
            "cmd":"match-attachments", "encrypted":self.encrypted, "source":self.source, "output":self.output,
            "trailer":self.trailer, "strip":(!self.strip.is_empty()).then_some(&self.strip), "max_candidates":self.max_candidates,
            "strict":self.strict, "scan":self.scan, "quarantine_archive":self.quarantine_archive,
            "read_only_outputs":self.read_only_outputs, "log":self.log, "extra_hashes":self.extra_hashes,
            "no_hash_inputs":self.no_hash_inputs, "no_run_summary":self.no_run_summary, "verify_stored_hash":self.verify_stored_hash,
            "json":json_mode, "debug":self.debug,
        })
    }

    pub fn run(
        &self,
        argv: &[String],
        json_mode: bool,
        mut emit: impl FnMut(&str),
    ) -> Result<MatchAttachmentsRun, Error> {
        let started = OffsetDateTime::now_utc();
        let start = Instant::now();
        let root = evidence::normalize(&self.output).map_err(usage)?;
        let inputs: Vec<_> = std::iter::once(self.encrypted.as_path())
            .chain(self.source.iter().map(PathBuf::as_path))
            .collect();
        let explicit = self.log.as_ref().filter(|log| !log.as_os_str().is_empty());
        let log = if let Some(log) = explicit {
            refuse_output(log, &inputs)?;
            evidence::normalize(log).map_err(usage)?
        } else {
            root.join("amanecer-run.json")
        };
        let summary = run_summary_path(&log);
        let overlap = super::pst::refuse_overlap(&self.output, &inputs).map_err(|error| {
            let message = error
                .message
                .strip_suffix("; give a separate location")
                .map(|message| format!("{message}; give a separate directory"))
                .unwrap_or(error.message);
            usage(message)
        });
        let fresh = overlap.and_then(|()| output_is_empty(&self.output));
        let hashes: &[&str] = if self.extra_hashes {
            &["sha256", "md5", "sha1"]
        } else {
            &["sha256"]
        };
        let input_hashes = if self.no_hash_inputs { &[] } else { hashes };
        let writable = explicit.is_some() || fresh.is_ok();
        let input_records = writable
            .then(|| {
                inputs
                    .iter()
                    .map(|input| input_record(input, input_hashes))
                    .collect::<Result<Vec<_>, _>>()
            })
            .transpose()?;
        let mut stderr = Vec::new();
        let mut note = |line: String| {
            emit(&line);
            stderr.push(line);
        };
        let mut same_device = Vec::new();
        let mut run = MatchAttachmentsRun {
            stdout: String::new(),
            manifest: None,
            error: None,
        };
        let may_harden = fresh.is_ok();
        for input in inputs {
            if adapter::same_filesystem(&root, input) {
                let reason = "the output is on the same file system as this input";
                let message = format!(
                    "output {} and input {}: {reason}. Writing there can overwrite deleted data that is still recoverable; use a different disk.",
                    adapter::quoted(&self.output), adapter::quoted(input)
                );
                if self.strict {
                    run.error = Some(usage(message + " (refused because of --strict)"));
                    break;
                }
                note(format!("amanecer: warning: {message}"));
                same_device.push(json!({"input":input,"reason":reason}));
            }
        }
        if run.error.is_none() {
            let matched = fresh.and_then(|()| {
                matcher::run(
                    &self.encrypted,
                    &self.source,
                    &self.output,
                    self.trailer.map(i128::from),
                    &self.strip,
                    self.max_candidates,
                    &mut note,
                )
            });
            if may_harden && self.output.is_dir() {
                match safety::inspect(
                    &self.output,
                    self.read_only_outputs,
                    self.scan,
                    self.quarantine_archive,
                    json!(same_device),
                ) {
                    Ok(lines) => lines.into_iter().for_each(&mut note),
                    Err(error) => note(format!(
                        "amanecer: warning: output safety pass failed: {error}"
                    )),
                }
            }
            match matched {
                Ok(report) => {
                    let pretty = serde_json::to_string_pretty(&report).map_err(usage)?;
                    run.stdout = case::ascii_json(&pretty) + "\n";
                }
                Err(error) => run.error = Some(error),
            }
        }
        if let Some(error) = &run.error {
            note(format!("amanecer: error: {}", error.message));
        }
        if let Some(input_records) =
            input_records.filter(|_| explicit.is_some() || self.output.is_dir())
        {
            let records = if root.is_dir() {
                output_files(&root)
                    .map_err(usage)?
                    .into_iter()
                    .filter(|file| *file != log && *file != summary)
                    .map(|file| {
                        let mut record = describe_file(&file, hashes)?;
                        record["path"] = json!(relative_name(&root, &file));
                        Ok(record)
                    })
                    .collect::<io::Result<Vec<_>>>()
                    .map_err(usage)?
            } else {
                Vec::new()
            };
            let deterministic = json!({
                "software":{"amanecer_version":VERSION,"implementation":"rust","native":true,
                  "platform":format!("{}-{}",std::env::consts::OS,std::env::consts::ARCH),
                  "git_commit":null,"python":null,"native_extension":null},
                "command":"match-attachments", "argv":argv, "options":self.options(json_mode), "inputs":input_records,
                "output_kind":"dir", "output_root":root, "outputs":records, "hash_algorithms":hashes,
                "facts":{}, "stdout":{"bytes":run.stdout.len(),"sha256":digest(run.stdout.as_bytes())},
                "stderr":stderr,"warnings":[], "errors":run.error.iter().map(|error|&error.message).collect::<Vec<_>>(),
                "exit_code":run.error.as_ref().map_or(0,Error::exit_code),
            });
            let timing = json!({
                "started_utc":started.format(&Rfc3339).map_err(usage)?,
                "ended_utc":OffsetDateTime::now_utc().format(&Rfc3339).map_err(usage)?,
                "duration_seconds":(start.elapsed().as_secs_f64()*1000.0).round()/1000.0,
            });
            let written = (|| -> io::Result<()> {
                if let Some(parent) = log.parent() {
                    fs::create_dir_all(parent)?;
                }
                let mut handle = File::create_new(&log)?;
                let hash = write_manifest(&mut handle, &deterministic, &timing)?;
                handle.flush()?;
                let outputs = records.iter().map(|file| json!({"path":file["path"],"size":file["size"],"sha256":file["sha256"]})).collect::<Vec<_>>();
                run.manifest = Some(
                    json!({"path":log,"output_root":root,"deterministic_sha256":hash,"outputs":outputs}),
                );
                safety::protect(&log, self.read_only_outputs)?;
                if !self.no_run_summary {
                    let mut handle = File::create_new(&summary)?;
                    case::write_summary(&mut handle, &deterministic, &timing, &hash)?;
                    safety::protect(&summary, self.read_only_outputs)?;
                }
                Ok(())
            })();
            if let Err(error) = written {
                emit(&format!(
                    "amanecer: error: run manifest not written: {}",
                    with_path(error, &log).message
                ));
                run.error.get_or_insert_with(|| usage("exit code 2"));
            }
        }
        Ok(run)
    }
}
