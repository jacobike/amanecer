// SPDX-License-Identifier: GPL-3.0-or-later
use super::{adapter, case, UnlockOptions, VERSION};
use amanecer_adapters::{output_files, relative_name, safety};
use amanecer_fs::{carve, recovered::report::write_csv};
use amanecer_io::{ByteSource, Format, Image};
use amanecer_manifest::{describe_file, digest, write_manifest};
use amanecer_model::{Error, ErrorClass};
use serde_json::{json, Value};
use std::{
    collections::BTreeSet,
    fs::{self, File},
    io::{self, BufWriter, Read, Seek, SeekFrom, Write},
    path::{self, Path, PathBuf},
    process::{Command, Stdio},
    time::Instant,
};
use time::{format_description::well_known::Rfc3339, OffsetDateTime};

#[derive(Default, serde::Deserialize)]
#[serde(default)]
pub struct CarveOptions {
    pub image: PathBuf,
    pub image_format: Option<String>,
    pub output: PathBuf,
    pub types: Option<String>,
    pub cluster: Option<i64>,
    pub max_gap: Option<i64>,
    /// MiB; see `carve::SEARCH_BUDGET`.
    pub search_budget: Option<i64>,
    pub aligned_only: bool,
    pub all_space: bool,
    pub no_fragments: bool,
    pub no_text: bool,
    pub keep_small_text: bool,
    pub engine: Option<String>,
    #[serde(skip)]
    pub unlock: UnlockOptions,
    pub log: Option<PathBuf>,
    pub strict: bool,
    pub extra_hashes: bool,
    pub no_hash_inputs: bool,
    pub no_run_summary: bool,
    pub verify_stored_hash: bool,
    pub scan: bool,
    pub quarantine_archive: bool,
    pub read_only_outputs: bool,
}

pub struct CarveResult {
    pub lines: Vec<String>,
    pub error: Option<Error>,
    pub manifest: Value,
}

fn failed(error: impl std::fmt::Display) -> Error {
    Error::usage(error.to_string())
}

fn new_or_empty(path: &Path) -> Result<(), Error> {
    match fs::metadata(path) {
        Ok(meta) => {
            if !meta.is_dir() {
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
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            fs::create_dir_all(path).map_err(failed)?;
        }
        Err(error) => return Err(failed(error)),
    }
    Ok(())
}

fn refuse_overlap(target: &Path, image: &Image) -> Result<(), Error> {
    let target_identity =
        case::canonical_candidate(&path::absolute(target).map_err(failed)?).map_err(failed)?;
    for source in image.source_paths() {
        let source_identity =
            case::canonical_candidate(&path::absolute(source).map_err(failed)?).map_err(failed)?;
        if target_identity.starts_with(&source_identity)
            || source_identity.starts_with(&target_identity)
        {
            return Err(Error::usage(format!(
                "output {} overlaps input {}; give a separate location",
                adapter::quoted(target),
                adapter::quoted(source)
            )));
        }
    }
    Ok(())
}

fn existing_file(path: &Path) -> Result<(), Error> {
    if fs::symlink_metadata(path).is_ok() {
        return Err(Error::usage(format!(
            "output {} already exists; give a new file name",
            adapter::quoted(path)
        )));
    }
    Ok(())
}

fn metadata(fields: &[(&str, Value)]) -> String {
    if fields.is_empty() {
        return String::new();
    }
    let body = fields
        .iter()
        .map(|(key, value)| format!("{}: {}", json!(key), value))
        .collect::<Vec<_>>()
        .join(", ");
    format!("{{{body}}}")
}

pub(crate) fn write(
    output: &Path,
    image: &mut impl ByteSource,
    files: &[carve::Carved],
) -> io::Result<()> {
    let mut rows = vec![header(files.is_empty())];
    let mut buffer = Vec::new();
    let mut made = BTreeSet::new();
    for carved in files {
        let mut relative = String::new();
        if carved.level != carve::Level::Handoff {
            let folder = output.join("carved").join(carved.kind);
            fs::create_dir_all(&folder)?;
            let prefix = format!("carved/{}/{:012x}", carved.kind, carved.offset);
            let extension = carved.kind;
            relative = format!("{prefix}.{extension}");
            for sequence in 2.. {
                if made.insert(relative.clone()) {
                    break;
                }
                relative = format!("{prefix} ({sequence}).{extension}");
            }
            let mut destination = BufWriter::new(File::create_new(output.join(&relative))?);
            for &(offset, length) in &carved.extents {
                let mut at = 0;
                while at < length {
                    let count = (length - at).min(8 << 20);
                    buffer.resize(count as usize, 0);
                    image.read_at(offset + at, &mut buffer)?;
                    destination.write_all(&buffer)?;
                    at += count;
                }
            }
            destination.flush()?;
            #[cfg(windows)]
            {
                relative = relative.replace('/', "\\");
            }
        }
        let extents = carved
            .extents
            .iter()
            .map(|(offset, length)| format!("{offset:#x}+{length}"))
            .collect::<Vec<_>>()
            .join(";");
        rows.push(vec![
            relative,
            carved.offset.to_string(),
            carved.length.to_string(),
            carved.kind.to_owned(),
            carved.level.status().to_owned(),
            carved.level.check().to_owned(),
            carved.fragments.to_string(),
            extents,
            metadata(&carved.metadata),
        ]);
    }
    let report = File::create_new(output.join("carved.csv"))?;
    write_csv(report, rows)
}

fn header(empty: bool) -> Vec<String> {
    let mut columns = vec!["file"];
    if !empty {
        columns.extend([
            "offset",
            "length",
            "type",
            "status",
            "check",
            "fragments",
            "extents",
            "metadata",
        ]);
    }
    columns.into_iter().map(str::to_owned).collect()
}

fn external_files(directory: &Path, found: &mut Vec<PathBuf>) -> io::Result<()> {
    let mut directories = Vec::new();
    let mut files = Vec::new();
    for entry in fs::read_dir(directory)? {
        let entry = entry?;
        let kind = entry.file_type()?;
        if kind.is_dir() {
            directories.push(entry.path());
        } else if kind.is_file()
            && !matches!(
                entry.file_name().to_str(),
                Some("report.xml" | "photorec.log")
            )
        {
            files.push(entry.path());
        }
    }
    files.sort();
    found.extend(files);
    for directory in directories {
        external_files(&directory, found)?;
    }
    Ok(())
}

fn photorec(image: &Path, output: &Path) -> io::Result<usize> {
    let program = super::catalogue::which("photorec", true).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotFound,
            "--engine photorec: no photorec binary on PATH",
        )
    })?;
    let work = tempfile::Builder::new()
        .prefix("photorec-")
        .tempdir_in(output)?
        .keep();
    Command::new(program)
        .arg("/log")
        .arg("/d")
        .arg(work.join("recup"))
        .arg("/cmd")
        .arg(path::absolute(image)?)
        .arg("wholespace,fileopt,everything,enable,search")
        .current_dir(&work)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()?;

    let mut files = Vec::new();
    external_files(&work, &mut files)?;
    let mut rows = vec![header(files.is_empty())];
    let mut made = BTreeSet::new();
    for file in &files {
        let basename = file.file_name().unwrap_or_default().to_string_lossy();
        let ext = basename
            .rsplit_once('.')
            .map(|(_, ext)| ext)
            .filter(|ext| !ext.is_empty())
            .unwrap_or("bin")
            .to_lowercase();
        let offset = basename
            .strip_prefix('f')
            .and_then(|value| value.split(['.', '_']).next())
            .and_then(|value| value.parse::<u64>().ok())
            .and_then(|sectors| sectors.checked_mul(512))
            .unwrap_or(0);
        let mut source = File::open(file)?;
        let length = source.metadata()?.len();
        let level = carve::external_verdict(&ext, length, &mut |position, out| {
            source.seek(SeekFrom::Start(position))?;
            source.read_exact(out)
        })?;
        let mut relative = PathBuf::new();
        if length != 0 {
            let directory = Path::new("carved").join(&ext);
            fs::create_dir_all(output.join(&directory))?;
            let stem = format!("{offset:012x}");
            relative = directory.join(format!("{stem}.{ext}"));
            for index in 2.. {
                if made.insert(relative.clone()) {
                    break;
                }
                relative = directory.join(format!("{stem} ({index}).{ext}"));
            }
            source.rewind()?;
            let mut destination = File::create_new(output.join(&relative))?;
            io::copy(&mut source, &mut destination)?;
        }
        rows.push(vec![
            relative.to_string_lossy().into_owned(),
            offset.to_string(),
            length.to_string(),
            ext,
            level.status().to_owned(),
            level.check().to_owned(),
            "1".to_owned(),
            String::new(),
            metadata(&[(
                "photorec_file",
                json!(file.strip_prefix(output).map_err(io::Error::other)?),
            )]),
        ]);
    }
    write_csv(File::create_new(output.join("carved.csv"))?, rows)?;
    Ok(files.len())
}

pub(crate) fn counts(files: &[carve::Carved]) -> String {
    let mut statuses = Vec::<(&str, usize)>::new();
    for file in files {
        let name = file.level.status();
        if let Some((_, count)) = statuses.iter_mut().find(|(other, _)| *other == name) {
            *count += 1;
        } else {
            statuses.push((name, 1));
        }
    }
    format!(
        "{{{}}}",
        statuses
            .into_iter()
            .map(|(name, count)| format!("'{name}': {count}"))
            .collect::<Vec<_>>()
            .join(", ")
    )
}

impl CarveOptions {
    fn search_budget_mib(&self) -> i64 {
        self.search_budget
            .unwrap_or((carve::SEARCH_BUDGET >> 20) as i64)
    }

    fn arguments(&self, json_mode: bool, image_format: &str) -> Value {
        let mut options = json!({
            "cmd":"carve","image":self.image,"image_format":image_format,"output":self.output,
            "cluster":self.cluster,"all_space":self.all_space,"types":self.types,"max_gap":self.max_gap.unwrap_or(256),
            "search_budget":self.search_budget_mib(),"aligned_only":self.aligned_only,
            "no_fragments":self.no_fragments,"keep_small_text":self.keep_small_text,"no_text":self.no_text,
            "engine":self.engine.as_deref().unwrap_or("amanecer"),"log":self.log,"json":json_mode,"debug":false,
            "extra_hashes":self.extra_hashes,"no_hash_inputs":self.no_hash_inputs,"no_run_summary":self.no_run_summary,
            "verify_stored_hash":self.verify_stored_hash,"strict":self.strict,"scan":self.scan,
            "quarantine_archive":self.quarantine_archive,"read_only_outputs":self.read_only_outputs,
        });
        if let (Some(data), Value::Object(unlock)) =
            (options.as_object_mut(), self.unlock.options())
        {
            data.extend(unlock);
        }
        options
    }

    pub fn run(
        &self,
        argv: &[String],
        json_mode: bool,
        mut warn: impl FnMut(&str),
    ) -> Result<CarveResult, Error> {
        let started = OffsetDateTime::now_utc();
        let clock = Instant::now();
        let external = match self.engine.as_deref() {
            None | Some("amanecer") => false,
            Some("photorec") => true,
            Some(engine) => return Err(Error::usage(format!("unknown carve engine {engine}"))),
        };
        let signatures = carve::select(self.types.as_deref());
        let format_name = self.image_format.as_deref().unwrap_or("auto");
        let format =
            Format::parse(format_name).ok_or_else(|| Error::usage("unknown image format"))?;
        let mut image = Image::open(&self.image, format).map_err(failed)?;
        let output = path::absolute(&self.output).map_err(failed)?;
        let log = self
            .log
            .as_ref()
            .map(path::absolute)
            .transpose()
            .map_err(failed)?
            .unwrap_or_else(|| output.join("amanecer-run.json"));
        let mut summary = log.with_extension("txt");
        if summary == log {
            summary.set_extension("txt.txt");
        }
        refuse_overlap(&self.output, &image)?;
        refuse_overlap(&log, &image)?;
        existing_file(&log)?;
        if !self.no_run_summary {
            refuse_overlap(&summary, &image)?;
            existing_file(&summary)?;
        }
        if image.is_empty() {
            return Err(Error {
                class: ErrorClass::NothingFound,
                message: format!("{}: the image is empty (0 bytes)", self.image.display()),
            });
        }
        let opts = self.arguments(json_mode, format_name);
        let hashes: &[&str] = if self.extra_hashes {
            &["sha256", "md5", "sha1"]
        } else {
            &["sha256"]
        };
        let (input, _) =
            case::input_record(&mut image, opts.as_object().expect("carve options"), hashes)
                .map_err(failed)?;
        let mut lines = Vec::new();
        let mut stderr = Vec::new();
        let mut device = Vec::new();
        if adapter::same_filesystem(&output, &self.image) {
            let reason = "the output is on the same file system as this input";
            let message = format!("output {} and input {}: {reason}. Writing there can overwrite deleted data that is still recoverable; use a different disk.",
                adapter::quoted(&self.output), adapter::quoted(&self.image));
            if self.strict {
                return Err(Error::usage(message + " (refused because of --strict)"));
            }
            stderr.push(format!("amanecer: warning: {message}"));
            warn(&stderr[0]);
            device.push(json!({"input":self.image,"reason":reason}));
        }
        if let Some(unlock) = self.unlock.load()? {
            image = unlock
                .open(image, |line| {
                    warn(line);
                    stderr.push(line.to_owned());
                })
                .map_err(failed)?;
        }
        new_or_empty(&self.output)?;
        let result = (|| -> Result<(), Error> {
            if external {
                let count = photorec(&self.image, &output).map_err(failed)?;
                lines.push(format!("photorec: {count} files"));
                return Ok(());
            }
            let scan_clock = Instant::now();
            let ranges = if self.all_space {
                carve::SearchRanges {
                    cluster: 4096,
                    runs: vec![(0, image.len())],
                    messages: Vec::new(),
                }
            } else {
                carve::unallocated(&mut image).map_err(failed)?
            };
            lines.extend(ranges.messages);
            let cluster = match self.cluster {
                None | Some(0) => ranges.cluster,
                Some(value) => u64::try_from(value).map_err(failed)?,
            };
            let max_gap = self.max_gap.unwrap_or(256).max(0) as u64;
            let options = carve::Options {
                cluster,
                max_gap,
                fragments: !self.no_fragments,
                text: !self.no_text,
                text_minimum: if self.keep_small_text {
                    0
                } else {
                    carve::MIN_TEXT
                },
                unaligned: !self.aligned_only,
                search_budget: (self.search_budget_mib().max(0) as u64).saturating_mul(1 << 20),
            };
            let files =
                carve::carve(&mut image, &ranges.runs, &signatures, options).map_err(failed)?;
            write(&output, &mut image, &files).map_err(failed)?;
            lines.push(format!(
                "carved {} files in {:.1}s: {}; report {}",
                files.len(),
                scan_clock.elapsed().as_secs_f64(),
                counts(&files),
                self.output.join("carved.csv").display()
            ));
            for file in files
                .iter()
                .filter(|file| file.level == carve::Level::Handoff)
            {
                lines.push(format!(
                    "   {} container header at {:#x}: run `amanecer recover` to reassemble it",
                    file.kind, file.offset
                ));
            }
            if files.is_empty() {
                return Err(Error {
                    class: ErrorClass::NothingFound,
                    message: "no file signature validated".to_owned(),
                });
            }
            Ok(())
        })();
        for line in safety::inspect(
            &output,
            self.read_only_outputs,
            self.scan,
            self.quarantine_archive,
            json!(device),
        )
        .map_err(failed)?
        {
            warn(&line);
            stderr.push(line);
        }
        let error = result.err();
        if let Some(error) = &error {
            let prefix = if error.class == ErrorClass::NothingFound {
                "amanecer: "
            } else {
                "amanecer: error: "
            };
            let line = format!("{prefix}{}", error.message);
            warn(&line);
            stderr.push(line);
        }
        let records = output_files(&output)
            .map_err(failed)?
            .into_iter()
            .filter(|path| path != &log && path != &summary)
            .map(|file| {
                let mut record = describe_file(&file, hashes)?;
                record["path"] = json!(relative_name(&output, &file));
                Ok(record)
            })
            .collect::<io::Result<Vec<_>>>()
            .map_err(failed)?;
        let stdout = if lines.is_empty() {
            String::new()
        } else {
            lines.join("\n") + "\n"
        };
        let code = error.as_ref().map_or(0, Error::exit_code);
        let errors = error.iter().map(|error| &error.message).collect::<Vec<_>>();
        let warnings: Vec<_> = lines
            .iter()
            .filter_map(|line| {
                let clean = line.trim();
                ["note:", "warning", "damaged:"]
                    .iter()
                    .any(|prefix| clean.to_ascii_lowercase().starts_with(prefix))
                    .then_some(clean)
            })
            .collect();
        let deterministic = json!({
            "software":{"amanecer_version":VERSION,"implementation":"rust","native":true,
                "platform":format!("{}-{}",std::env::consts::OS,std::env::consts::ARCH),
                "git_commit":null,"python":null,"native_extension":null},
            "command":"carve","argv":argv,"options":opts,"inputs":[input],"output_kind":"dir",
            "output_root":output,"outputs":records,"hash_algorithms":hashes,"facts":self.unlock.record(&self.image),
            "stdout":{"bytes":stdout.len(),"sha256":digest(stdout.as_bytes())},"stderr":stderr,
            "warnings":warnings,"errors":errors,"exit_code":code
        });
        let timing = json!({"started_utc":started.format(&Rfc3339).map_err(failed)?,
            "ended_utc":OffsetDateTime::now_utc().format(&Rfc3339).map_err(failed)?,
            "duration_seconds":(clock.elapsed().as_secs_f64()*1000.0).round()/1000.0});
        if let Some(parent) = log.parent() {
            fs::create_dir_all(parent).map_err(failed)?;
        }
        let mut manifest = File::create_new(&log).map_err(failed)?;
        let hash = write_manifest(&mut manifest, &deterministic, &timing).map_err(failed)?;
        manifest.sync_all().map_err(failed)?;
        safety::protect(&log, self.read_only_outputs).map_err(failed)?;
        if !self.no_run_summary {
            let mut file = File::create_new(&summary).map_err(failed)?;
            case::write_summary(&mut file, &deterministic, &timing, &hash).map_err(failed)?;
            safety::protect(&summary, self.read_only_outputs).map_err(failed)?;
        }
        Ok(CarveResult {
            lines,
            error,
            manifest: json!({"path":log,"output_root":output,"deterministic_sha256":hash,"outputs":records}),
        })
    }
}
