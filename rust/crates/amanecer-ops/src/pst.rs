// SPDX-License-Identifier: GPL-3.0-or-later
use super::{adapter, case, VERSION};
use amanecer_adapters::safety;
use amanecer_mail::pst::rebuild_archive;
use amanecer_manifest::{describe_file, digest, write_manifest};
use amanecer_model::Error;
use serde_json::{json, Value};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read},
    path::{self, Path, PathBuf},
    time::Instant,
};
use time::{format_description::well_known::Rfc3339, OffsetDateTime};

#[derive(serde::Deserialize)]
#[serde(default)]
pub struct PstOptions {
    pub input: PathBuf,
    pub output: PathBuf,
    pub log: Option<PathBuf>,
    pub layout: String,
    pub crypt: u8,
    pub strip_tail: i64,
    pub strict: bool,
    pub scan: bool,
    pub read_only_outputs: bool,
    pub quarantine_archive: bool,
    pub extra_hashes: bool,
    pub no_hash_inputs: bool,
    pub no_run_summary: bool,
    pub verify_stored_hash: bool,
    pub debug: bool,
}

impl Default for PstOptions {
    fn default() -> Self {
        Self {
            input: PathBuf::new(),
            output: PathBuf::new(),
            log: None,
            layout: "auto".into(),
            crypt: 1,
            strip_tail: 0,
            strict: false,
            scan: false,
            read_only_outputs: false,
            quarantine_archive: false,
            extra_hashes: false,
            no_hash_inputs: false,
            no_run_summary: false,
            verify_stored_hash: false,
            debug: false,
        }
    }
}

pub struct PstRun {
    pub stdout: String,
    pub manifest: Option<Value>,
    pub error: Option<Error>,
}

pub(super) fn usage(error: impl std::fmt::Display) -> Error {
    Error::usage(error.to_string())
}

pub(super) fn with_path(error: io::Error, path: &Path) -> Error {
    let text = match error.kind() {
        io::ErrorKind::NotFound => "No such file or directory".into(),
        io::ErrorKind::PermissionDenied => "Permission denied".into(),
        io::ErrorKind::AlreadyExists => "File exists".into(),
        _ => error.to_string(),
    };
    usage(format!("{text}: {}", path.display()))
}

pub(super) fn refuse_output(path: &Path, inputs: &[&Path]) -> Result<(), Error> {
    refuse_overlap(path, inputs)?;
    if fs::symlink_metadata(path).is_ok() {
        return Err(usage(format!(
            "output {} already exists; give a new file name",
            adapter::quoted(path)
        )));
    }
    Ok(())
}

pub(super) fn refuse_overlap(path: &Path, inputs: &[&Path]) -> Result<(), Error> {
    let absolute = path::absolute(path).map_err(usage)?;
    let candidate = case::canonical_candidate(&absolute).map_err(usage)?;
    for input in inputs {
        let reference =
            case::canonical_candidate(&path::absolute(input).map_err(usage)?).map_err(usage)?;
        if reference.starts_with(&candidate)
            || candidate.starts_with(&reference)
            || hardlink_alias(path, input)
        {
            return Err(usage(format!(
                "output {} overlaps input {}; give a separate location",
                adapter::quoted(path),
                adapter::quoted(input)
            )));
        }
    }
    Ok(())
}

#[cfg(unix)]
fn hardlink_alias(first: &Path, second: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    fs::metadata(first)
        .ok()
        .zip(fs::metadata(second).ok())
        .is_some_and(|(a, b)| a.dev() == b.dev() && a.ino() == b.ino())
}

#[cfg(not(unix))]
fn hardlink_alias(_: &Path, _: &Path) -> bool {
    false
}

impl PstOptions {
    fn options(&self, json_mode: bool) -> Value {
        json!({
            "cmd":"pst","pst_cmd":"rebuild","input":self.input,"output":self.output,
            "crypt":self.crypt,"layout":self.layout,"strip_tail":self.strip_tail,
            "json":json_mode,"debug":self.debug,"log":self.log,"strict":self.strict,
            "scan":self.scan,"quarantine_archive":self.quarantine_archive,
            "read_only_outputs":self.read_only_outputs,"extra_hashes":self.extra_hashes,
            "no_hash_inputs":self.no_hash_inputs,"no_run_summary":self.no_run_summary,
            "verify_stored_hash":self.verify_stored_hash,
        })
    }

    fn repair(
        &self,
        page: Option<usize>,
        stdout: &mut String,
        created: &mut bool,
    ) -> Result<(), Error> {
        let metadata = fs::metadata(&self.input).map_err(|e| with_path(e, &self.input))?;
        if !metadata.is_file() {
            return Err(usage("PST input must be a regular file"));
        }
        let mut source = File::open(&self.input).map_err(|e| with_path(e, &self.input))?;
        let size = source
            .metadata()
            .map_err(|e| with_path(e, &self.input))?
            .len();
        refuse_output(&self.output, &[&self.input])?;
        let strip = u64::try_from(self.strip_tail)
            .ok()
            .filter(|strip| *strip < size)
            .ok_or_else(|| {
                usage(format!(
                    "--strip-tail must be at least 0 and less than the input size ({size} bytes)"
                ))
            })?;
        let mut output = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&self.output)
            .map_err(|e| with_path(e, &self.output))?;
        *created = true;
        let kept = size - strip;
        let copied = io::copy(&mut (&mut source).take(kept), &mut output).map_err(usage)?;
        if copied != kept {
            return Err(usage("PST input became shorter during the copy"));
        }
        let report = rebuild_archive(&mut output, kept, page, self.crypt, |line| {
            stdout.push_str(&line);
            stdout.push('\n');
        })
        .map_err(usage)?;
        output.sync_all().map_err(usage)?;
        let report = serde_json::to_string_pretty(&report).map_err(usage)?;
        stdout.push_str(&case::ascii_json(&report));
        stdout.push('\n');
        Ok(())
    }

    pub fn run_rebuild(
        &self,
        argv: &[String],
        json_mode: bool,
        mut emit: impl FnMut(&str),
    ) -> Result<PstRun, Error> {
        let page = match self.layout.as_str() {
            "auto" => None,
            "512" => Some(512),
            "4k" => Some(4096),
            _ => return Err(usage(format!("invalid PST layout {}", self.layout))),
        };
        if self.crypt > 2 {
            return Err(usage("invalid PST data encoding"));
        }
        let started = OffsetDateTime::now_utc();
        let elapsed = Instant::now();
        let output = path::absolute(&self.output).map_err(usage)?;
        let root = output
            .parent()
            .ok_or_else(|| usage("invalid output path"))?;
        let explicit = self.log.as_ref().filter(|log| !log.as_os_str().is_empty());
        let log = if let Some(log) = explicit {
            refuse_output(log, &[&self.input, &self.output])?;
            path::absolute(log).map_err(usage)?
        } else {
            let mut name = output.as_os_str().to_os_string();
            name.push(".amanecer-run.json");
            PathBuf::from(name)
        };
        let writable = explicit.is_some()
            || (fs::symlink_metadata(&output).is_err() && fs::symlink_metadata(&log).is_err());
        let hashes: &[&str] = if self.extra_hashes {
            &["sha256", "md5", "sha1"]
        } else {
            &["sha256"]
        };
        let input = writable.then(|| self.input_record(hashes)).transpose()?;
        let mut status = PstRun {
            stdout: String::new(),
            manifest: None,
            error: None,
        };
        let mut stderr = Vec::new();
        let mut log_line = |line: String| {
            emit(&line);
            stderr.push(line);
        };
        if adapter::same_filesystem(&output, &self.input) {
            let warning = format!(
                "output {} and input {}: the output is on the same file system as this input. Writing there can overwrite deleted data that is still recoverable; use a different disk.",
                adapter::quoted(&self.output), adapter::quoted(&self.input)
            );
            if self.strict {
                status.error = Some(usage(warning + " (refused because of --strict)"));
            } else {
                log_line(format!("amanecer: warning: {warning}"));
            }
        }
        let mut created = false;
        if status.error.is_none() {
            status.error = self.repair(page, &mut status.stdout, &mut created).err();
            if created {
                match safety::inspect_file(&self.output, self.read_only_outputs, self.scan) {
                    Ok(lines) => lines.into_iter().for_each(&mut log_line),
                    Err(error) => log_line(format!(
                        "amanecer: warning: output safety pass failed: {error}"
                    )),
                }
                // A single-file output is kept as a file, as in the reference CLI.
            }
        }
        if let Some(error) = &status.error {
            log_line(format!("amanecer: error: {}", error.message));
        }
        if let Some(input) = input {
            let (records, compact) = if created {
                let mut file = describe_file(&output, hashes).map_err(usage)?;
                file["path"] = json!(output
                    .file_name()
                    .and_then(|name| name.to_str())
                    .ok_or_else(|| usage("output file name must be UTF-8"))?);
                let compact =
                    json!({"path":file["path"],"size":file["size"],"sha256":file["sha256"]});
                (vec![file], vec![compact])
            } else {
                (Vec::new(), Vec::new())
            };
            let deterministic = json!({
                "software":{"amanecer_version":VERSION,"implementation":"rust","native":true,
                    "platform":format!("{}-{}",std::env::consts::OS,std::env::consts::ARCH),
                    "git_commit":null,"python":null,"native_extension":null},
                "command":"pst rebuild","argv":argv,"options":self.options(json_mode),"inputs":[input],
                "output_kind":"file","output_root":root,"outputs":records,"hash_algorithms":hashes,
                "facts":{},"stdout":{"bytes":status.stdout.len(),"sha256":digest(status.stdout.as_bytes())},
                "stderr":stderr,"warnings":[],
                "errors":status.error.iter().map(|error| &error.message).collect::<Vec<_>>(),
                "exit_code":status.error.as_ref().map_or(0, Error::exit_code),
            });
            let timing = json!({
                "started_utc":started.format(&Rfc3339).map_err(usage)?,
                "ended_utc":OffsetDateTime::now_utc().format(&Rfc3339).map_err(usage)?,
                "duration_seconds":(elapsed.elapsed().as_secs_f64()*1000.0).round()/1000.0,
            });
            let write_result = self
                .write_log(&log, &deterministic, &timing)
                .and_then(|hash| {
                    status.manifest = Some(json!({"path":log,"output_root":root,
                    "deterministic_sha256":hash,"outputs":compact}));
                    self.write_run_summary(&log, &deterministic, &timing, &hash)
                });
            if let Err(error) = write_result {
                let message = with_path(error, &log).message;
                emit(&format!(
                    "amanecer: error: run manifest not written: {message}"
                ));
                status.error.get_or_insert_with(|| usage("exit code 2"));
            }
        } else if status.error.is_none() {
            emit(&format!(
                "amanecer: note: run manifest not written: {} was not a new or empty location (give --log FILE)",
                self.output.display()
            ));
        }
        Ok(status)
    }

    pub(super) fn input_record(&self, hashes: &[&str]) -> Result<Value, Error> {
        let absolute = path::absolute(&self.input).map_err(usage)?;
        let mut result = json!({"argument":self.input,"path":absolute});
        match fs::metadata(&self.input) {
            Ok(meta) if meta.is_file() => {
                result["type"] = json!("regular file");
                result["size"] = json!(meta.len());
                let hashes = if self.no_hash_inputs { &[][..] } else { hashes };
                match describe_file(&self.input, hashes) {
                    Ok(record) => result
                        .as_object_mut()
                        .expect("input record")
                        .extend(record.as_object().expect("file record").clone()),
                    Err(error) => result["hash_error"] = json!(error.to_string()),
                }
            }
            Ok(meta) if meta.is_dir() => {
                result["type"] = json!("directory");
                result["files"] = json!([]);
            }
            Ok(_) => result["type"] = json!("other"),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                result["error"] = json!("FileNotFoundError: No such file or directory");
            }
            Err(error) => result["error"] = json!(error.to_string()),
        }
        Ok(result)
    }

    pub(super) fn write_log(
        &self,
        log: &Path,
        deterministic: &Value,
        timing: &Value,
    ) -> io::Result<String> {
        if let Some(parent) = log.parent() {
            fs::create_dir_all(parent)?;
        }
        let mut file = File::create_new(log)?;
        let hash = write_manifest(&mut file, deterministic, timing)?;
        file.sync_all()?;
        safety::protect(log, self.read_only_outputs)?;
        Ok(hash)
    }

    pub(super) fn write_run_summary(
        &self,
        log: &Path,
        deterministic: &Value,
        timing: &Value,
        hash: &str,
    ) -> io::Result<()> {
        if !self.no_run_summary {
            let mut summary = log.with_extension("txt");
            if summary == log {
                summary.set_extension("txt.txt");
            }
            let mut file = File::create_new(&summary)?;
            case::write_summary(&mut file, deterministic, timing, hash)?;
            file.sync_all()?;
            safety::protect(&summary, self.read_only_outputs)?;
        }
        Ok(())
    }
}
