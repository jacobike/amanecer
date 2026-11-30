// SPDX-License-Identifier: GPL-3.0-or-later
use super::{adapter, case, schema, KeySource, Operation, UnlockOptions, VERSION};
use amanecer_io::{
    luks::{KeyKind, Scheme},
    Format, Image,
};
use amanecer_manifest::{digest, write_manifest};
use amanecer_model::{Error, ErrorClass};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    borrow::BorrowMut,
    fs,
    path::{self, Path, PathBuf},
    time::Instant,
};
use time::{format_description::well_known::Rfc3339, OffsetDateTime};

pub struct ReadOnlyResult {
    pub report: Result<Value, Error>,
    pub manifest: Option<Value>,
}

pub struct ImageReadOptions {
    pub image: PathBuf,
    pub image_format: Option<String>,
    pub log: Option<PathBuf>,
    pub extra_hashes: bool,
    pub verify_stored_hash: bool,
    pub no_hash_inputs: bool,
    pub no_run_summary: bool,
    pub unlock: UnlockOptions,
}

impl ImageReadOptions {
    pub(super) fn from_json(op: Operation, mut params: Value) -> Result<Self, Error> {
        // These fields accepted null in the original operation-specific JSON types.
        if let Some(params) = params.as_object_mut() {
            let nullable: &[&str] = match op {
                Operation::Capacity => &["image_format", "host_offset", "log"],
                Operation::Scan => &["image_format", "format"],
                _ => &["image_format"],
            };
            for name in nullable {
                if params.get(*name).is_some_and(Value::is_null) {
                    params.remove(*name);
                }
            }
        }
        let definition = schema::operation(op.id())?;
        let errors = schema::validate(&params, &definition["input"]);
        if !errors.is_empty() {
            return Err(usage(format!("invalid parameters: {}", errors.join("; "))));
        }
        let text = |key| params[key].as_str();
        let flag = |key| params[key] == true;
        let key_file = text("key_file");
        if flag("key_stdin") || flag("key_prompt") || key_file == Some("-") {
            return Err(usage(
                "a client can't pass a key on stdin or a prompt: give key_file",
            ));
        }
        let scheme = text("unlock")
            .map(|name| Scheme::parse(name).ok_or_else(|| usage("unknown unlock scheme")))
            .transpose()?;
        let key_kind = text("key_type")
            .map(|name| KeyKind::parse(name).ok_or_else(|| usage("unknown key type")))
            .transpose()?;
        let offset = params
            .get("unlock_offset")
            .map(|offset| {
                let bytes = if let Some(text) = offset.as_str() {
                    match text.strip_prefix("0x") {
                        Some(hex) => u64::from_str_radix(hex, 16).ok(),
                        None => text.parse().ok(),
                    }
                } else {
                    offset.as_u64()
                };
                bytes.ok_or_else(|| usage("invalid unlock offset"))
            })
            .transpose()?;
        Ok(Self {
            image: text("image").expect("validated image path").into(),
            image_format: text("image_format").map(str::to_owned),
            log: text("log").map(PathBuf::from),
            extra_hashes: flag("extra_hashes"),
            verify_stored_hash: flag("verify_stored_hash"),
            no_hash_inputs: flag("no_hash_inputs"),
            no_run_summary: flag("no_run_summary"),
            unlock: UnlockOptions {
                scheme,
                offset,
                key_kind,
                source: key_file.map(|path| KeySource::File(path.into())),
            },
        })
    }

    pub fn run(
        &self,
        op: Operation,
        argv: &[String],
        json_mode: bool,
        mut emit: impl FnMut(&str),
    ) -> Result<(ReadOnlyResult, Vec<String>), Error> {
        let image_cmd = match op {
            Operation::ImageInfo => "info",
            Operation::ImageVerify => "verify",
            _ => return Err(Error::usage("expected image info or image verify")),
        };
        let format_name = self.image_format.as_deref().unwrap_or("auto");
        let format = Format::parse(format_name)
            .ok_or_else(|| usage(format!("unknown image format {format_name}")))?;
        let Some(log) = self.log.as_ref().filter(|log| !log.as_os_str().is_empty()) else {
            let unlock = self.unlock.load()?;
            let image = Image::open(&self.image, format)
                .map_err(|error| Error::failed(format!("{}: {error}", self.image.display())))?;
            let keys = image.acquisition_header_keys().to_vec();
            let view = if let Some(unlock) = unlock {
                unlock.open(image, &mut emit).map_err(usage)
            } else {
                Ok(image)
            };
            let report = view.and_then(|view| op.inspect_open_image(view, format));
            return Ok((
                ReadOnlyResult {
                    report,
                    manifest: None,
                },
                keys,
            ));
        };
        let mut options = json!({
            "cmd":"image","image_cmd":image_cmd,"image":self.image,"image_format":format_name,
            "log":log,"json":json_mode,"debug":false,"extra_hashes":self.extra_hashes,
            "no_hash_inputs":self.no_hash_inputs,"no_run_summary":self.no_run_summary,
            "verify_stored_hash":self.verify_stored_hash
        });
        options
            .as_object_mut()
            .expect("image command options")
            .extend(
                self.unlock
                    .options()
                    .as_object()
                    .expect("unlock options")
                    .clone(),
            );
        let run = ReadOnlyRun {
            command: if image_cmd == "info" {
                "image info"
            } else {
                "image verify"
            },
            argv,
            options,
            log,
        };
        let image = super::probe::open(&self.image, format)?;
        let keys = image.acquisition_header_keys().to_vec();
        let result = run.run_with_details(
            image,
            |image, stderr, facts| {
                let view = self.unlock.open_image(image, facts, |note| {
                    stderr.push(note.to_owned());
                    emit(note);
                })?;
                let result = op.inspect_open_image(view, format)?;
                if matches!(op, Operation::ImageVerify) {
                    facts["stored_hash_verification"] = result.clone();
                }
                Ok(result)
            },
            |report| case::report_stdout(op, report, &keys).map_err(serde_json::Error::io),
        )?;
        Ok((result, keys))
    }
}

pub(crate) struct ReadOnlyRun<'a> {
    pub command: &'static str,
    pub argv: &'a [String],
    pub options: Value,
    pub log: &'a Path,
}

struct Observation {
    input: Value,
    report: Result<Value, Error>,
    stderr: Vec<String>,
    facts: Value,
}

pub(crate) fn usage(error: impl std::fmt::Display) -> Error {
    Error::usage(error.to_string())
}

#[derive(Deserialize, Serialize)]
pub(super) struct CapturedStdout {
    pub bytes: usize,
    pub sha256: String,
    pub warnings: Vec<String>,
}

impl CapturedStdout {
    pub fn new(text: &str) -> Self {
        Self {
            bytes: text.len(),
            sha256: digest(text.as_bytes()),
            warnings: split_lines(text)
                .map(trim)
                .filter(|line| {
                    ["note:", "warning:", "damaged:"].iter().any(|prefix| {
                        line.get(..prefix.len())
                            .is_some_and(|begin| begin.eq_ignore_ascii_case(prefix))
                    })
                })
                .map(str::to_owned)
                .collect(),
        }
    }
}

pub(super) fn split_lines(text: &str) -> impl Iterator<Item = &str> {
    text.split([
        '\n', '\r', '\x0b', '\x0c', '\x1c', '\x1d', '\x1e', '\u{85}', '\u{2028}', '\u{2029}',
    ])
}

pub(super) fn trim(text: &str) -> &str {
    text.trim_matches(|ch: char| ch.is_whitespace() || ('\x1c'..='\x1f').contains(&ch))
}

impl ReadOnlyRun<'_> {
    pub(crate) fn run_with_details<T: BorrowMut<Image>>(
        self,
        mut image: T,
        operation: impl FnOnce(T, &mut Vec<String>, &mut Value) -> Result<Value, Error>,
        text_output: impl FnOnce(&Value) -> Result<String, serde_json::Error>,
    ) -> Result<ReadOnlyResult, Error> {
        let sources: Vec<_> = image
            .borrow_mut()
            .source_paths()
            .map(Path::to_path_buf)
            .collect();
        let options = self.options.clone();
        self.run_logged(
            sources.iter().map(|path| path.as_path()),
            |hashes| {
                let input = case::input_record(
                    image.borrow_mut(),
                    options.as_object().expect("read-only operation options"),
                    hashes,
                )
                .map_err(usage)?
                .0;
                let mut stderr = Vec::new();
                let mut facts = json!({});
                let report = operation(image, &mut stderr, &mut facts);
                Ok(Observation {
                    input,
                    report,
                    stderr,
                    facts,
                })
            },
            text_output,
        )
    }

    pub(crate) fn unavailable_input(
        self,
        source: &Path,
        input_error: String,
        command_error: Error,
    ) -> Result<ReadOnlyResult, Error> {
        self.run_logged(
            [source],
            |_| {
                let path = path::absolute(source).map_err(usage)?;
                Ok(Observation {
                    input: json!({"argument":source, "path":path, "error":input_error}),
                    report: Err(command_error),
                    stderr: Vec::new(),
                    facts: json!({}),
                })
            },
            |_| Ok(String::new()),
        )
    }

    fn run_logged<'a>(
        self,
        sources: impl IntoIterator<Item = &'a Path>,
        observe: impl FnOnce(&[&str]) -> Result<Observation, Error>,
        text_output: impl FnOnce(&Value) -> Result<String, serde_json::Error>,
    ) -> Result<ReadOnlyResult, Error> {
        let started = OffsetDateTime::now_utc();
        let clock = Instant::now();
        let location = path::absolute(self.log).map_err(usage)?;
        let target = case::canonical_candidate(&location).map_err(usage)?;
        for source in sources {
            let resolved = case::canonical_candidate(&path::absolute(source).map_err(usage)?)
                .map_err(usage)?;
            if target.starts_with(&resolved) || resolved.starts_with(&target) {
                return Err(usage(format!(
                    "output {} overlaps input {}; give a separate location",
                    adapter::quoted(self.log),
                    adapter::quoted(source)
                )));
            }
        }
        if fs::symlink_metadata(self.log).is_ok() {
            return Err(usage(format!(
                "output {} already exists; give a new file name",
                adapter::quoted(self.log)
            )));
        }
        let hashes: &[&str] = if self.options["extra_hashes"] == true {
            &["sha256", "md5", "sha1"]
        } else {
            &["sha256"]
        };
        let Observation {
            input,
            report,
            mut stderr,
            facts,
        } = observe(hashes)?;
        let (stdout, errors, code) = match &report {
            Ok(result) => (
                text_output(result).map_err(usage)?,
                Vec::new(),
                u8::from(self.command == "image verify" && result["verified"] == false),
            ),
            Err(error) => {
                let prefix = if error.class == ErrorClass::NothingFound {
                    "amanecer: "
                } else {
                    "amanecer: error: "
                };
                stderr.push(format!("{prefix}{}", error.message));
                (String::new(), vec![&error.message], error.exit_code())
            }
        };
        let stdout = CapturedStdout::new(&stdout);
        let deterministic = json!({
            "software":{"amanecer_version":VERSION,"implementation":"rust","native":true,
                "platform":format!("{}-{}",std::env::consts::OS,std::env::consts::ARCH),
                "git_commit":null,"python":null,"native_extension":null},
            "command":self.command,"argv":self.argv,"options":self.options,"inputs":[input],
            "output_kind":null,"output_root":null,"outputs":[],"hash_algorithms":hashes,"facts":facts,
            "stdout":{"bytes":stdout.bytes,"sha256":stdout.sha256},
            "stderr":stderr,"warnings":stdout.warnings,"errors":errors,"exit_code":code
        });
        let timing = json!({
            "started_utc":started.format(&Rfc3339).map_err(usage)?,
            "ended_utc":OffsetDateTime::now_utc().format(&Rfc3339).map_err(usage)?,
            "duration_seconds":(clock.elapsed().as_secs_f64()*1000.0).round()/1000.0
        });
        if let Some(parent) = location.parent() {
            fs::create_dir_all(parent).map_err(usage)?;
        }
        let mut file = fs::File::create_new(&location).map_err(usage)?;
        let hash = write_manifest(&mut file, &deterministic, &timing).map_err(usage)?;
        file.sync_all().map_err(usage)?;
        if self.options["no_run_summary"] != true {
            let mut summary = location.with_extension("txt");
            if summary == location {
                summary.set_extension("txt.txt");
            }
            let mut file = fs::File::create_new(&summary).map_err(usage)?;
            case::write_summary(&mut file, &deterministic, &timing, &hash).map_err(usage)?;
            amanecer_adapters::safety::protect(&summary, false).map_err(usage)?;
        }
        amanecer_adapters::safety::protect(&location, false).map_err(usage)?;
        let manifest =
            json!({"path":location,"output_root":null,"deterministic_sha256":hash,"outputs":[]});
        Ok(ReadOnlyResult {
            report,
            manifest: Some(manifest),
        })
    }
}
