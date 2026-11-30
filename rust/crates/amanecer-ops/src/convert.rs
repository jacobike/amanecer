// SPDX-License-Identifier: GPL-3.0-or-later
use amanecer_io::{ByteSource, Format, Image};
use amanecer_manifest::{describe_file, digest, write_manifest};
use amanecer_model::Error;
use serde::Deserialize;
use serde_json::{json, Value};
use std::{
    collections::BTreeSet,
    fs::{self, File},
    io::{self, Seek, SeekFrom, Write},
    path::{self, Path, PathBuf},
    time::Instant,
};
use time::{format_description::well_known::Rfc3339, OffsetDateTime};

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ConvertOptions {
    pub image: PathBuf,
    pub output: PathBuf,
    pub image_format: Option<String>,
    pub log: Option<PathBuf>,
    pub extra_hashes: bool,
    pub no_hash_inputs: bool,
    pub no_run_summary: bool,
    pub verify_stored_hash: bool,
    #[serde(skip)]
    pub unlock: super::UnlockOptions,
}

pub struct Conversion {
    pub result: Value,
    pub manifest: Value,
    pub error: Option<Error>,
}

impl ConvertOptions {
    pub fn run(
        &self,
        argv: &[String],
        json_mode: bool,
        warn: impl FnMut(&str),
    ) -> Result<Conversion, Error> {
        if self.image.as_os_str().is_empty() || self.output.as_os_str().is_empty() {
            return Err(Error::usage(
                "image convert requires an image and an output path",
            ));
        }
        let name = self.image_format.as_deref().unwrap_or("auto");
        let format = Format::parse(name)
            .ok_or_else(|| Error::usage(format!("unknown image format {name}")))?;
        let image =
            Image::open(&self.image, format).map_err(|error| Error::usage(error.to_string()))?;
        self.run_inner(image, argv, json_mode, warn)
            .map_err(|error| {
                if matches!(
                    error.kind(),
                    io::ErrorKind::AlreadyExists | io::ErrorKind::InvalidInput
                ) {
                    Error::usage(error.to_string())
                } else {
                    Error::failed(error.to_string())
                }
            })
    }

    fn run_inner(
        &self,
        mut image: Image,
        argv: &[String],
        json_mode: bool,
        mut warn: impl FnMut(&str),
    ) -> io::Result<Conversion> {
        let start = OffsetDateTime::now_utc();
        let elapsed = Instant::now();
        let output = path::absolute(&self.output)?;
        let root = output
            .parent()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid output path"))?;
        let log = match &self.log {
            Some(path) => path::absolute(path)?,
            None => {
                let mut log = output.as_os_str().to_os_string();
                log.push(".amanecer-run.json");
                PathBuf::from(log)
            }
        };
        let summary = if log.extension().is_some_and(|ext| ext == "txt") {
            log.with_extension("txt.txt")
        } else {
            log.with_extension("txt")
        };
        let algorithms: &[&str] = if self.extra_hashes {
            &["sha256", "md5", "sha1"]
        } else {
            &["sha256"]
        };
        let input_hashes = if self.no_hash_inputs {
            &[][..]
        } else {
            algorithms
        };
        let mut input = describe_file(&self.image, input_hashes)?;
        let input_path = path::absolute(&self.image)?;
        input["argument"] = json!(self.image);
        input["path"] = json!(input_path);
        input["type"] = json!("regular file");
        input["media_size"] = json!(image.len());
        input["image_format"] = json!(image.kind);
        let mut seen = BTreeSet::from([input_path]);
        let mut segments = Vec::new();
        for file in image.source_paths() {
            let path = path::absolute(file)?;
            if seen.insert(path.clone()) {
                let mut segment = describe_file(&path, input_hashes)?;
                segment["path"] = json!(path);
                segment["type"] = json!("regular file");
                segments.push(segment);
            }
        }
        if !segments.is_empty() {
            input["segments"] = json!(segments);
        }
        let mut stored = image
            .extra_info
            .get("stored_hashes")
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();
        stored.retain(|_, value| value.as_str().is_some_and(|hash| !hash.is_empty()));
        for name in ["md5", "sha1"] {
            if let Some(hash) = image
                .extra_info
                .get(&format!("stored_{name}"))
                .and_then(Value::as_str)
                .filter(|hash| !hash.is_empty())
            {
                stored.insert(name.into(), json!(hash));
            }
        }
        if !stored.is_empty() {
            input["stored_hashes"] = json!(stored);
            input["stored_hashes_verified"] =
                json!("not checked (use --verify-stored-hash or `image verify`)");
            if self.verify_stored_hash {
                if let Some(mut report) = image.verify_stored_hashes()? {
                    report["kind"] = json!(image.kind);
                    input["stored_hashes_verified"] = report["verified"].clone();
                    input["stored_hash_check"] = report;
                }
            }
        }
        let mut stderr = Vec::new();
        let unlock = self.unlock.load();
        let facts = if unlock.is_ok() {
            self.unlock.record(&self.image)
        } else {
            json!({})
        };
        let prepared = unlock.map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error.message))
            .and_then(|unlock| {
                if same_filesystem(root, &self.image)? {
                    let message = format!(
                        "amanecer: warning: output {} and input {}: the output is on the same file system as this input. Writing there can overwrite deleted data that is still recoverable; use a different disk.",
                        super::adapter::quoted(&self.output), super::adapter::quoted(&self.image),
                    );
                    warn(&message);
                    stderr.push(message);
                }
                if let Some(unlock) = unlock {
                    let (view, note) = unlock.open_with_note(image)
                        .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
                    warn(&note);
                    stderr.push(note);
                    Ok(view)
                } else {
                    Ok(image)
                }
            });
        let (mut image, error) = match prepared {
            Ok(image) => (Some(image), None),
            Err(error)
                if self.unlock.is_requested() && error.kind() == io::ErrorKind::InvalidInput =>
            {
                let error = Error::usage(error.to_string());
                let message = format!("amanecer: error: {}", error.message);
                warn(&message);
                stderr.push(message);
                (None, Some(error))
            }
            Err(error) => return Err(error),
        };
        if error.is_some()
            && self.log.is_none()
            && (output.symlink_metadata().is_ok() || log.symlink_metadata().is_ok())
        {
            return Ok(Conversion {
                result: json!({"lines": []}),
                manifest: Value::Null,
                error,
            });
        }
        // Reserve every destination before reading the media into the output.
        if let Some(directory) = log.parent() {
            fs::create_dir_all(directory)?;
        }
        let mut files = Destinations::default();
        if image.is_some() {
            files.reserve(&output)?;
        }
        let log_index = files.opened.len();
        files.reserve(&log)?;
        if !self.no_run_summary {
            files.reserve(&summary)?;
        }
        let (line, output_records) = if let Some(image) = &mut image {
            copy_sparse(image, &mut files.opened[0].1, root)?;
            files.opened[0].1.sync_all()?;
            let mut entry = describe_file(&output, algorithms)?;
            let filename = output
                .file_name()
                .and_then(|name| name.to_str())
                .ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidInput, "output name must be UTF-8")
                })?;
            entry["path"] = json!(filename);
            (
                Some(format!(
                    "wrote {} bytes to {}",
                    image.len(),
                    self.output.display()
                )),
                json!([entry]),
            )
        } else {
            (None, json!([]))
        };
        let stdout = line
            .as_ref()
            .map_or(String::new(), |line| format!("{line}\n"));
        let code = error.as_ref().map_or(0, Error::exit_code);
        let mut options = json!({
            "cmd": "image", "image_cmd": "convert", "json": json_mode, "debug": false,
            "image": self.image, "image_format": self.image_format.as_deref().unwrap_or("auto"),
            "output": self.output, "log": self.log, "no_hash_inputs": self.no_hash_inputs, "extra_hashes": self.extra_hashes,
            "no_run_summary": self.no_run_summary, "verify_stored_hash": self.verify_stored_hash,
            "strict": false, "scan": false, "read_only_outputs": false, "quarantine_archive": false,
        });
        options.as_object_mut().expect("manifest options").extend(
            self.unlock
                .options()
                .as_object()
                .expect("unlock options")
                .clone(),
        );
        let deterministic = json!({
            "software": {
                "amanecer_version": super::VERSION, "implementation": "rust", "native": true,
                "platform": format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH),
                "git_commit": null, "python": null, "native_extension": null,
            },
            "command": "image convert", "argv": argv, "options": options,
            "inputs": [input], "output_kind": "file", "output_root": root, "outputs": output_records,
            "hash_algorithms": algorithms, "facts": facts, "stdout": {"bytes": stdout.len(), "sha256": digest(stdout.as_bytes())},
            "stderr": stderr, "warnings": [], "errors": error.iter().map(|e| &e.message).collect::<Vec<_>>(), "exit_code": code,
        });
        let timing = json!({
            "started_utc": start.format(&Rfc3339).map_err(io::Error::other)?,
            "ended_utc": OffsetDateTime::now_utc().format(&Rfc3339).map_err(io::Error::other)?,
            "duration_seconds": (elapsed.elapsed().as_secs_f64() * 1000.0).round() / 1000.0,
        });
        let hash = write_manifest(&mut files.opened[log_index].1, &deterministic, &timing)?;
        files.opened[log_index].1.sync_all()?;
        if !self.no_run_summary {
            let summary = &mut files.opened[log_index + 1].1;
            writeln!(summary, "amanecer run: image convert  (exit code {code})")?;
            if let Some(line) = &line {
                writeln!(summary, "{line}")?;
                writeln!(
                    summary,
                    "Output SHA-256 {}",
                    output_records[0]["sha256"].as_str().unwrap_or("-")
                )?;
            }
            writeln!(summary, "deterministic_sha256 {hash}")?;
            summary.sync_all()?;
        }
        files.complete = true;
        Ok(Conversion {
            result: json!({"lines": line.into_iter().collect::<Vec<_>>()}),
            manifest: json!({"path": log, "output_root": root, "deterministic_sha256": hash, "outputs": output_records}),
            error,
        })
    }
}

#[derive(Default)]
struct Destinations {
    opened: Vec<(PathBuf, File)>,
    complete: bool,
}

impl Destinations {
    fn reserve(&mut self, path: &Path) -> io::Result<()> {
        let file = File::create_new(path).map_err(|error| {
            io::Error::new(error.kind(), format!("{}: {error}", path.display()))
        })?;
        self.opened.push((path.to_owned(), file));
        Ok(())
    }
}

impl Drop for Destinations {
    fn drop(&mut self) {
        if !self.complete {
            for (path, file) in self.opened.drain(..).rev() {
                drop(file);
                let _ = fs::remove_file(path);
            }
        }
    }
}

fn copy_sparse(image: &mut Image, output: &mut File, root: &Path) -> io::Result<()> {
    let mut bytes = vec![0; 8 << 20];
    let mut offset = 0;
    while offset < image.len() {
        let count = image.len().saturating_sub(offset).min(bytes.len() as u64) as usize;
        let chunk = &mut bytes[..count];
        image.read_at(offset, chunk)?;
        if chunk.iter().any(|&byte| byte != 0) {
            if fs4::available_space(root)? < (256 << 20) + count as u64 {
                return Err(io::Error::other(
                    "output volume has less than 256 MiB of free space plus the next chunk",
                ));
            }
            output.seek(SeekFrom::Start(offset))?;
            output.write_all(chunk)?;
        }
        offset += count as u64;
    }
    output.set_len(image.len())
}

#[cfg(unix)]
fn same_filesystem(directory: &Path, file: &Path) -> io::Result<bool> {
    use std::os::unix::fs::MetadataExt;
    Ok(fs::metadata(directory)?.dev() == fs::metadata(file)?.dev())
}

#[cfg(windows)]
fn same_filesystem(directory: &Path, file: &Path) -> io::Result<bool> {
    Ok(directory.canonicalize()?.components().next() == file.canonicalize()?.components().next())
}
