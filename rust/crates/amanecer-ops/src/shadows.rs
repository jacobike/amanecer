// SPDX-License-Identifier: GPL-3.0-or-later
use super::{adapter, case, UnlockOptions, VERSION};
use amanecer_adapters::{output_files, relative_name, safety};
use amanecer_fs::{
    ntfs::volume::Boot,
    vss::{Store, Volume, BLOCK, MAX_STORE_BLOCKS},
};
use amanecer_io::{ByteSource, Format, Image};
use amanecer_manifest::{describe_file, digest, write_manifest};
use amanecer_model::{CommandResult, Error, ErrorClass};
use serde::Serialize;
use serde_json::{json, Value};
use std::{
    fmt::Write as _,
    fs::{self, File},
    io::{self, Write},
    path::{self, Path, PathBuf},
    time::Instant,
};
use time::{format_description::well_known::Rfc3339, OffsetDateTime};

const NO_SHADOWS: &str = "no Volume Shadow Copy header on any NTFS volume";

#[derive(Default, serde::Deserialize)]
#[serde(default)]
pub struct ShadowsOptions {
    pub image: PathBuf,
    pub output: Option<PathBuf>,
    pub image_format: Option<String>,
    pub index: Option<i64>,
    pub volume_offset: Option<u64>,
    pub log: Option<PathBuf>,
    pub whole_disk: bool,
    pub extra_hashes: bool,
    pub no_hash_inputs: bool,
    pub no_run_summary: bool,
    pub verify_stored_hash: bool,
    pub strict: bool,
    pub scan: bool,
    pub quarantine_archive: bool,
    pub read_only_outputs: bool,
    #[serde(skip)]
    pub unlock: UnlockOptions,
}

pub struct ShadowsResult {
    pub lines: Vec<String>,
    pub manifest: Value,
    pub error: Option<Error>,
}

impl ShadowsResult {
    pub fn into_reply(self, op: super::Operation) -> CommandResult<Value, Value> {
        let exit_code = self.error.as_ref().map_or(0, Error::exit_code);
        CommandResult {
            amanecer_version: VERSION,
            op: op.id(),
            ok: exit_code == 0,
            exit_code,
            error: self.error,
            result: Some(json!({"lines":self.lines})),
            manifest: (!self.manifest.is_null()).then_some(self.manifest),
        }
    }
}

#[derive(Clone, Serialize)]
pub struct StoreReport<'a> {
    index: usize,
    pub(crate) creation: Option<String>,
    shadow_copy_id: &'a str,
    shadow_copy_set_id: &'a str,
    store_id: &'a str,
    volume_size: u64,
    stored_blocks: usize,
    stored_bytes: usize,
    overlays: usize,
    attributes: String,
    machine: &'a str,
    notes: &'a [String],
}

#[derive(Serialize)]
struct VolumeReport<'a> {
    volume_offset: u64,
    volume_size: Option<u64>,
    volume_id: &'a str,
    catalog_offset: u64,
    notes: &'a [String],
    shadow_copies: Vec<StoreReport<'a>>,
}

#[derive(Serialize)]
struct Extracted<'a> {
    file: PathBuf,
    size: u64,
    #[serde(flatten)]
    store: StoreReport<'a>,
}

fn filetime(ticks: u64) -> Result<Option<String>, Error> {
    if ticks == 0 {
        return Ok(None);
    }
    let nanos = (i128::from(ticks / 10) - 11_644_473_600_000_000) * 1_000;
    let dt = OffsetDateTime::from_unix_timestamp_nanos(nanos).map_err(failed)?;
    let mut text = format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}",
        dt.year(),
        u8::from(dt.month()),
        dt.day(),
        dt.hour(),
        dt.minute(),
        dt.second()
    );
    if dt.microsecond() != 0 {
        write!(&mut text, ".{:06}", dt.microsecond()).expect("write to String");
    }
    text.push_str("+00:00");
    Ok(Some(text))
}

pub(crate) fn store_report(index: usize, store: &Store) -> Result<StoreReport<'_>, Error> {
    let blocks = store.stored_blocks();
    Ok(StoreReport {
        index,
        creation: filetime(store.creation)?,
        shadow_copy_id: &store.shadow_id,
        shadow_copy_set_id: &store.set_id,
        store_id: &store.store_id,
        volume_size: store.volume_size,
        stored_blocks: blocks,
        stored_bytes: blocks * BLOCK,
        overlays: store.overlay_blocks(),
        attributes: format!("{:#x}", store.attributes),
        machine: &store.machine,
        notes: &store.notes,
    })
}

fn list_text(volumes: &[Volume]) -> Result<String, Error> {
    let volumes = volumes
        .iter()
        .map(|volume| {
            Ok(VolumeReport {
                volume_offset: volume.base,
                volume_size: volume.volume_size,
                volume_id: &volume.volume_id,
                catalog_offset: volume.catalog_offset,
                notes: &volume.notes,
                shadow_copies: volume
                    .stores
                    .iter()
                    .enumerate()
                    .map(|(index, store)| store_report(index, store))
                    .collect::<Result<_, Error>>()?,
            })
        })
        .collect::<Result<Vec<_>, Error>>()?;
    Ok(pretty(&volumes)? + "\n")
}

fn pretty(value: &impl Serialize) -> Result<String, Error> {
    let text = serde_json::to_string_pretty(value).map_err(failed)?;
    if text.is_ascii() && !text.contains('\x7f') {
        return Ok(text);
    }
    let mut ascii = String::with_capacity(text.len());
    for ch in text.chars() {
        if ch < '\x7f' {
            ascii.push(ch);
        } else {
            for word in ch.encode_utf16(&mut [0; 2]) {
                write!(&mut ascii, "\\u{word:04x}").expect("write to String");
            }
        }
    }
    Ok(ascii)
}

fn failed(error: impl std::fmt::Display) -> Error {
    Error::failed(error.to_string())
}

fn report_error(error: &Error) -> String {
    if error.class == ErrorClass::NothingFound {
        format!("amanecer: {}", error.message)
    } else {
        format!("amanecer: error: {}", error.message)
    }
}

fn nothing(message: impl Into<String>) -> Error {
    Error {
        class: ErrorClass::NothingFound,
        message: message.into(),
    }
}

fn discover(image: &mut Image) -> Result<Vec<Volume>, Error> {
    let mut sector = [0; 512];
    image.read_at(0, &mut sector).map_err(failed)?;
    let candidates = if Boot::parse(&sector).is_some() {
        vec![0]
    } else {
        let parts = amanecer_fs::partitions(image).map_err(failed)?;
        parts
            .partitions
            .into_iter()
            .filter(|part| {
                part.offset < image.len()
                    && match parts.scheme {
                        "gpt" => part.kind == "basic data",
                        "mbr" => matches!(part.kind.as_str(), "0x07" | "0x27"),
                        _ => false,
                    }
            })
            .map(|part| part.offset)
            .collect()
    };
    let mut volumes = Vec::new();
    for base in candidates {
        image.read_at(base, &mut sector).map_err(failed)?;
        let Some(boot) = Boot::parse(&sector) else {
            continue;
        };
        let size = boot.total_sectors.checked_mul(boot.sector as u64);
        match Volume::open(
            &mut |off, out| image.read_at(off, out),
            base,
            size,
            MAX_STORE_BLOCKS,
        ) {
            Ok(volume) => volumes.push(volume),
            Err(err) if err.kind() == io::ErrorKind::InvalidData => (),
            Err(err) => return Err(failed(err)),
        }
    }
    Ok(volumes)
}

pub(crate) fn list(image: &mut Image) -> Result<Value, Error> {
    if image.is_empty() {
        return Err(nothing(format!(
            "{}: the image is empty (0 bytes)",
            image.path.display()
        )));
    }
    let volumes = discover(image)?;
    if volumes.is_empty() {
        return Err(nothing(NO_SHADOWS));
    }
    Ok(json!({"lines": list_text(&volumes)?.lines().collect::<Vec<_>>()}))
}

impl ShadowsOptions {
    pub(super) fn for_list(read: super::ImageReadOptions) -> Self {
        Self {
            image: read.image,
            image_format: read.image_format,
            log: read.log,
            extra_hashes: read.extra_hashes,
            no_hash_inputs: read.no_hash_inputs,
            no_run_summary: read.no_run_summary,
            verify_stored_hash: read.verify_stored_hash,
            unlock: read.unlock,
            ..Default::default()
        }
    }

    pub fn run(
        &self,
        argv: &[String],
        json_mode: bool,
        mut warn: impl FnMut(&str),
    ) -> Result<ShadowsResult, Error> {
        let format = self.image_format.as_deref().unwrap_or("auto");
        let mut image = Image::open(
            &self.image,
            Format::parse(format).ok_or_else(|| Error::usage("unknown image format"))?,
        )
        .map_err(failed)?;
        let output = self
            .output
            .as_ref()
            .map(path::absolute)
            .transpose()
            .map_err(failed)?;
        let log = self
            .log
            .as_ref()
            .map(path::absolute)
            .transpose()
            .map_err(failed)?
            .or_else(|| output.as_ref().map(|path| path.join("amanecer-run.json")));
        let started = OffsetDateTime::now_utc();
        let clock = Instant::now();
        let hashes: &[&str] = if self.extra_hashes {
            &["sha256", "md5", "sha1"]
        } else {
            &["sha256"]
        };
        let mut stderr = Vec::new();
        let mut same_device = Vec::new();
        if let Some(log) = &self.log {
            let error = refuse_overlap(log, image.source_paths()).err().or_else(|| {
                fs::symlink_metadata(log).is_ok().then(|| {
                    Error::usage(format!(
                        "output {} already exists; give a new file name",
                        adapter::quoted(log)
                    ))
                })
            });
            if let Some(error) = error {
                warn(&report_error(&error));
                return Ok(ShadowsResult {
                    lines: Vec::new(),
                    manifest: Value::Null,
                    error: Some(error),
                });
            }
        }
        let (unlock, mut preflight_error, facts) = match self.unlock.load() {
            Ok(unlock) => (unlock, None, self.unlock.record(&self.image)),
            Err(error) => (None, Some(error), json!({})),
        };
        if let Some(output_path) = self.output.as_ref().filter(|_| preflight_error.is_none()) {
            if output
                .as_ref()
                .is_some_and(|absolute| adapter::same_filesystem(absolute, &self.image))
            {
                let reason = "the output is on the same file system as this input";
                let message = format!(
                    "output {} and input {}: {reason}. Writing there can overwrite deleted data that is still recoverable; use a different disk.",
                    adapter::quoted(output_path), adapter::quoted(&self.image)
                );
                if self.strict {
                    preflight_error =
                        Some(Error::usage(message + " (refused because of --strict)"));
                } else {
                    stderr.push(format!("amanecer: warning: {message}"));
                    warn(&stderr[0]);
                    same_device.push(json!({"input":self.image,"reason":reason}));
                }
            }
            preflight_error =
                preflight_error.or_else(|| refuse_overlap(output_path, image.source_paths()).err());
        }
        let options = self.options(format, json_mode);
        let command = if output.is_some() {
            "shadows extract"
        } else {
            "shadows list"
        };
        let manifest_summary = log.as_ref().map(|log| {
            if log.extension().is_some_and(|ext| ext == "txt") {
                log.with_extension("txt.txt")
            } else {
                log.with_extension("txt")
            }
        });
        let input = if log.is_some() {
            Some(
                case::input_record(
                    &mut image,
                    options.as_object().expect("shadows options"),
                    hashes,
                )
                .map_err(failed)?
                .0,
            )
        } else {
            None
        };
        let prepared = match (preflight_error, unlock) {
            (Some(error), _) => Err(error),
            (None, None) => Ok(image),
            (None, Some(unlock)) => unlock
                .open(image, |line| {
                    warn(line);
                    stderr.push(line.to_owned());
                })
                .map_err(super::read_only::usage),
        };
        let (mut image, mut error, volumes) = match prepared {
            Err(error) => (None, Some(error), Vec::new()),
            Ok(image) if image.is_empty() => (
                None,
                Some(nothing(format!(
                    "{}: the image is empty (0 bytes)",
                    self.image.display()
                ))),
                Vec::new(),
            ),
            Ok(mut image) => {
                let volumes = discover(&mut image)?;
                (
                    Some(image),
                    volumes.is_empty().then(|| nothing(NO_SHADOWS)),
                    volumes,
                )
            }
        };
        let mut stdout = String::new();
        let mut records = Vec::new();
        let mut wrote_output = false;
        if let Some(output_path) = &self.output {
            if error.is_none() {
                if let Err(err) = new_or_empty(output_path) {
                    error = Some(err);
                } else {
                    wrote_output = true;
                    self.extract(
                        image.as_mut().expect("opened volume"),
                        &volumes,
                        output_path,
                        &mut stdout,
                    )?;
                    for line in safety::inspect(
                        output_path,
                        self.read_only_outputs,
                        self.scan,
                        self.quarantine_archive,
                        json!(same_device),
                    )
                    .map_err(failed)?
                    {
                        warn(&line);
                        stderr.push(line);
                    }
                    let root = output.as_ref().expect("absolute output root");
                    records = output_files(root)
                        .map_err(failed)?
                        .into_iter()
                        .map(|file| {
                            let mut record = describe_file(&file, hashes)?;
                            record["path"] = json!(relative_name(root, &file));
                            Ok(record)
                        })
                        .collect::<io::Result<Vec<Value>>>()
                        .map_err(failed)?;
                }
            }
        } else if image.is_some() {
            stdout = list_text(&volumes)?;
        }
        if let Some(error) = &error {
            let message = report_error(error);
            warn(&message);
            stderr.push(message);
        }
        let mut manifest = Value::Null;
        if let Some(path) = log.filter(|_| self.log.is_some() || wrote_output) {
            let error_text: Vec<_> = error.iter().map(|error| &error.message).collect();
            let output_kind = self.output.as_ref().map(|_| "dir");
            let exit = error.as_ref().map_or(0, Error::exit_code);
            let deterministic = json!({
                "software":{"amanecer_version":VERSION,"implementation":"rust","native":true,
                    "platform":format!("{}-{}",std::env::consts::OS,std::env::consts::ARCH),
                    "git_commit":null,"python":null,"native_extension":null},
                "command":command,"argv":argv,"options":options,"inputs":[input],
                "output_kind":output_kind,"output_root":output,"outputs":records,"hash_algorithms":hashes,
                "facts":facts,"stdout":{"bytes":stdout.len(),"sha256":digest(stdout.as_bytes())},
                "stderr":stderr,"warnings":[],"errors":error_text,"exit_code":exit
            });
            let timing = json!({
                "started_utc":started.format(&Rfc3339).map_err(failed)?,
                "ended_utc":OffsetDateTime::now_utc().format(&Rfc3339).map_err(failed)?,
                "duration_seconds":(clock.elapsed().as_secs_f64()*1000.0).round()/1000.0
            });
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent).map_err(failed)?;
            }
            let mut file = File::create_new(&path).map_err(failed)?;
            let hash = write_manifest(&mut file, &deterministic, &timing).map_err(failed)?;
            file.sync_all().map_err(failed)?;
            safety::protect(&path, self.read_only_outputs).map_err(failed)?;
            if !self.no_run_summary {
                let summary = manifest_summary.expect("manifest summary path");
                let mut file = File::create_new(&summary).map_err(failed)?;
                case::write_summary(&mut file, &deterministic, &timing, &hash).map_err(failed)?;
                safety::protect(&summary, self.read_only_outputs).map_err(failed)?;
            }
            let compact = records.iter().map(|record| {
                json!({"path":record["path"],"size":record["size"],"sha256":record["sha256"]})
            }).collect::<Vec<_>>();
            manifest = json!({"path":path,"output_root":output,"deterministic_sha256":hash,"outputs":compact});
        }
        Ok(ShadowsResult {
            lines: stdout
                .lines()
                .filter(|line| !line.trim().is_empty())
                .map(str::to_owned)
                .collect(),
            manifest,
            error,
        })
    }

    fn options(&self, format: &str, json_mode: bool) -> Value {
        let mut result = json!({
            "cmd":"shadows","shadows_cmd":if self.output.is_some() {"extract"} else {"list"},
            "image":self.image,"image_format":format,"log":self.log,"json":json_mode,"debug":false,
            "extra_hashes":self.extra_hashes,"verify_stored_hash":self.verify_stored_hash,
            "no_hash_inputs":self.no_hash_inputs,"no_run_summary":self.no_run_summary,
        });
        result.as_object_mut().expect("shadows options").extend(
            self.unlock
                .options()
                .as_object()
                .expect("unlock options")
                .clone(),
        );
        if let Some(output) = &self.output {
            result["output"] = json!(output);
            result["index"] = json!(self.index);
            result["volume_offset"] = json!(self.volume_offset);
            result["whole_disk"] = json!(self.whole_disk);
            result["strict"] = json!(self.strict);
            result["scan"] = json!(self.scan);
            result["quarantine_archive"] = json!(self.quarantine_archive);
            result["read_only_outputs"] = json!(self.read_only_outputs);
        }
        result
    }

    fn extract(
        &self,
        image: &mut Image,
        volumes: &[Volume],
        output: &Path,
        stdout: &mut String,
    ) -> Result<(), Error> {
        let mut buffer = vec![0; 8 << 20];
        let mut written = Vec::new();
        for volume in volumes {
            if self
                .volume_offset
                .is_some_and(|offset| offset != volume.base)
            {
                continue;
            }
            for (index, store) in volume.stores.iter().enumerate() {
                if self.index.is_some_and(|selected| selected != index as i64) {
                    continue;
                }
                let name = format!(
                    "shadow-{:x}-{index:02}{}.raw",
                    volume.base,
                    if self.whole_disk { "-disk" } else { "" }
                );
                let path = output.join(name);
                let mut snapshot = volume.snapshot(index).map_err(failed)?;
                let size = if self.whole_disk {
                    image.len()
                } else {
                    snapshot.size
                };
                let mut file = File::create_new(&path).map_err(failed)?;
                let mut pos = 0;
                while pos < size {
                    let count = (size - pos).min(buffer.len() as u64) as usize;
                    let out = &mut buffer[..count];
                    let mut source = |offset, bytes: &mut [u8]| image.read_at(offset, bytes);
                    if self.whole_disk {
                        let end = pos + count as u64;
                        let first = volume.base.clamp(pos, end);
                        let last = volume.base.saturating_add(snapshot.size).clamp(pos, end);
                        let (prefix, out) = out.split_at_mut((first - pos) as usize);
                        let (out, suffix) = out.split_at_mut((last - first) as usize);
                        if !prefix.is_empty() {
                            source(pos, prefix).map_err(failed)?;
                        }
                        if !out.is_empty() {
                            snapshot
                                .read(volume, &mut source, first - volume.base, out)
                                .map_err(failed)?;
                        }
                        if !suffix.is_empty() {
                            source(last, suffix).map_err(failed)?;
                        }
                    } else {
                        snapshot
                            .read(volume, &mut source, pos, out)
                            .map_err(failed)?;
                    }
                    file.write_all(&buffer[..count]).map_err(failed)?;
                    pos += count as u64;
                }
                let store = store_report(index, store)?;
                writeln!(
                    stdout,
                    "shadow copy {index} of volume {:#x} ({}) -> {}",
                    volume.base,
                    store.creation.as_deref().unwrap_or("None"),
                    path.display()
                )
                .expect("write to String");
                written.push(Extracted {
                    file: path,
                    size,
                    store,
                });
            }
        }
        let mut inventory = File::create_new(output.join("shadows.json")).map_err(failed)?;
        let text = pretty(&written)?;
        let text = if cfg!(windows) {
            text.replace('\n', "\r\n")
        } else {
            text
        };
        inventory.write_all(text.as_bytes()).map_err(failed)
    }
}

fn refuse_overlap<'a>(target: &Path, sources: impl Iterator<Item = &'a Path>) -> Result<(), Error> {
    let resolved =
        case::canonical_candidate(&path::absolute(target).map_err(failed)?).map_err(failed)?;
    for source in sources {
        let location =
            case::canonical_candidate(&path::absolute(source).map_err(failed)?).map_err(failed)?;
        if resolved.starts_with(&location) || location.starts_with(&resolved) {
            return Err(Error::usage(format!(
                "output {} overlaps input {}; give a separate location",
                adapter::quoted(target),
                adapter::quoted(source)
            )));
        }
    }
    Ok(())
}

fn new_or_empty(path: &Path) -> Result<(), Error> {
    if path.exists() {
        if !path.is_dir() {
            return Err(Error::usage(format!(
                "output {} exists and is not a directory",
                adapter::quoted(path)
            )));
        }
        if fs::read_dir(path).map_err(failed)?.next().is_some() {
            return Err(Error::usage(format!(
                "output {} is not empty; give a new or empty directory",
                adapter::quoted(path)
            )));
        }
    }
    fs::create_dir_all(path).map_err(failed)
}
