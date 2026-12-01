// SPDX-License-Identifier: GPL-3.0-or-later
//! Standalone salvage for JPEG, PDF, PNG, PST/OST, SQLite, ZIP, and text inputs.
mod metadata;
mod png;
mod pst;
mod sqlite;
mod text;
mod zip;

use super::{adapter, case, evidence, VERSION};
use amanecer_adapters::{output_files, relative_name, safety};
use amanecer_fs::{recovered::paths, salvage};
use amanecer_manifest::{describe_file, digest, write_manifest};
use amanecer_model::{Error, ErrorClass};
use serde::Serialize;
use serde_json::{json, Value};
use std::{
    fs::{self, File},
    io::{self, Read, Write},
    path::{Path, PathBuf},
    time::Instant,
};
use time::{format_description::well_known::Rfc3339, OffsetDateTime};

#[derive(Default, serde::Deserialize)]
#[serde(default)]
pub struct SalvageOptions {
    pub inputs: Vec<PathBuf>,
    pub output: PathBuf,
    pub format: Option<String>,
    pub fill: Option<String>,
    pub log: Option<PathBuf>,
    pub identify: bool,
    pub no_keystream: bool,
    pub strict: bool,
    pub extra_hashes: bool,
    pub no_hash_inputs: bool,
    pub no_run_summary: bool,
    pub verify_stored_hash: bool,
    pub scan: bool,
    pub quarantine_archive: bool,
    pub read_only_outputs: bool,
}

pub struct SalvageResult {
    pub lines: Vec<String>,
    pub manifest: Value,
    pub error: Option<Error>,
}

#[derive(Serialize)]
struct Report {
    input: PathBuf,
    size: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    prepended_header: Option<metadata::Header>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    trailer_markers: Vec<metadata::Marker>,
    #[serde(skip_serializing_if = "Option::is_none")]
    footer: Option<metadata::Footer>,
    #[serde(skip_serializing_if = "Option::is_none")]
    known_encrypted_regions: Option<Vec<(usize, usize)>>,
    format: &'static str,
    #[serde(rename = "output", skip_serializing_if = "Option::is_none")]
    pst_output: Option<PathBuf>,
    #[serde(flatten)]
    findings: Findings,
    #[serde(skip_serializing_if = "Option::is_none")]
    appended_trailer: Option<metadata::Trailer>,
    pattern: text::Pattern,
    identified: Vec<metadata::Identification>,
    #[serde(skip_serializing_if = "Option::is_none")]
    output: Option<Option<PathBuf>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    recovered_rows: Option<RowsSummary>,
    #[serde(skip_serializing_if = "Option::is_none")]
    output_size: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    output_sha256: Option<String>,
    input_size: u64,
}

#[derive(Serialize)]
#[serde(untagged)]
enum Findings {
    Jpeg(JpegFindings),
    Pdf(salvage::PdfReport),
    Png(png::Findings),
    Pst(pst::Findings),
    Sqlite(sqlite::Findings),
    Text(TextFindings),
    Unknown(UnknownFindings),
    Zip(zip::Findings),
}

#[derive(Serialize)]
struct JpegFindings {
    verified_by: &'static str,
    survived_fraction: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    scan_bytes_kept: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    logical_end: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    note: Option<&'static str>,
}

#[derive(Serialize)]
struct TextFindings {
    #[serde(skip_serializing_if = "Option::is_none")]
    damaged_runs: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    damaged_bytes: Option<usize>,
    survived_fraction: f64,
    verified_by: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    fill: Option<String>,
}

/// Where the deleted and superseded rows of a SQLite input went, or why there are none.
#[derive(Serialize)]
#[serde(untagged)]
enum RowsSummary {
    Skipped {
        skipped: &'static str,
    },
    Written {
        rows: usize,
        states: Counts,
        json: PathBuf,
        csv: PathBuf,
    },
}

struct Counts(Vec<(String, usize)>);

impl Serialize for Counts {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap;
        let mut map = serializer.serialize_map(Some(self.0.len()))?;
        for (name, count) in &self.0 {
            map.serialize_entry(name, count)?;
        }
        map.end()
    }
}

/// Write `<stem>.recovered-rows.json` and `.csv` for a SQLite input beside its salvaged copy.
fn sqlite_rows(
    source: &Path,
    data: &[u8],
    base: usize,
    parent: &Path,
    stem: &str,
) -> Result<RowsSummary, Error> {
    let normalize = |path: &Path| evidence::normalize(path).unwrap_or_else(|_| path.to_path_buf());
    let document = match sqlite::rows::recover(source, data, base, &normalize) {
        Ok(document) => document,
        Err(skipped) => return Ok(RowsSummary::Skipped { skipped }),
    };
    let (text, table) = document.render();
    let json = create_numbered(
        parent,
        &format!("{stem}.recovered-rows.json"),
        text.as_bytes(),
    )?;
    let csv = create_numbered(parent, &format!("{stem}.recovered-rows.csv"), &table)?;
    Ok(RowsSummary::Written {
        rows: document.count,
        states: Counts(document.states.clone()),
        json,
        csv,
    })
}

/// Create a new file in `parent`, adding " (2)", " (3)" ... before the extension on a clash.
fn create_numbered(parent: &Path, name: &str, bytes: &[u8]) -> Result<PathBuf, Error> {
    let name = paths::safe_parts(name, "").remove(0);
    for index in 1..=10000 {
        let destination = parent.join(if index == 1 {
            name.clone()
        } else {
            suffixed(&name, &format!(" ({index})"))
        });
        match File::create_new(&destination) {
            Ok(mut file) => {
                file.write_all(bytes).map_err(failed)?;
                return Ok(destination);
            }
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::AlreadyExists | io::ErrorKind::IsADirectory
                ) => {}
            Err(error) => return Err(failed(error)),
        }
    }
    Err(Error::usage("too many colliding salvage output names"))
}

fn stem(name: &str) -> &str {
    match name.rfind('.') {
        Some(dot) if name[..dot].bytes().any(|byte| byte != b'.') => &name[..dot],
        _ => name,
    }
}

#[derive(Serialize)]
struct UnknownFindings {
    #[serde(skip_serializing_if = "Option::is_none")]
    survived_fraction: Option<f64>,
    note: &'static str,
}

impl Report {
    fn destination(&self) -> Option<&Path> {
        self.pst_output
            .as_deref()
            .or_else(|| self.output.as_ref().and_then(|path| path.as_deref()))
    }

    fn line(&self, identify: bool) -> String {
        let name = self.input.file_name().unwrap_or_default().to_string_lossy();
        let pattern = self.pattern.name();
        if identify {
            let catalog = if self.identified.is_empty() {
                "no catalogued footer, marker or shape".to_owned()
            } else {
                self.identified
                    .iter()
                    .map(metadata::Identification::line)
                    .collect::<Vec<_>>()
                    .join("; ")
            };
            format!("{name}: pattern {pattern}; {catalog}")
        } else {
            let fraction = match &self.findings {
                Findings::Jpeg(report) => Some(report.survived_fraction),
                Findings::Pdf(report) => Some(report.fraction()),
                Findings::Png(report) => report.survived_fraction,
                Findings::Pst(_) => None,
                Findings::Sqlite(report) => Some(report.fraction()),
                Findings::Text(report) => Some(report.survived_fraction),
                Findings::Unknown(report) => report.survived_fraction,
                Findings::Zip(report) => report.survived_fraction(),
            }
            .map_or_else(
                || "?".into(),
                |fraction| format!("{:.1}%", fraction * 100.0),
            );
            let destination = self
                .destination()
                .map_or("nothing recoverable".into(), |p| p.to_string_lossy());
            format!(
                "{name}: {}, survived {fraction}, pattern {pattern}, -> {destination}",
                self.format
            )
        }
    }
}

struct Source {
    path: PathBuf,
    relative: String,
}

fn failed(error: impl std::fmt::Display) -> Error {
    Error::failed(error.to_string())
}

fn check_overlap(target: &Path, inputs: &[PathBuf]) -> Result<(), Error> {
    let candidate =
        case::canonical_candidate(&std::path::absolute(target).map_err(failed)?).map_err(failed)?;
    for source in inputs {
        let location = fs::canonicalize(source).map_err(|error| {
            if error.kind() == io::ErrorKind::NotFound {
                Error::usage(format!("No such file or directory: {}", source.display()))
            } else {
                failed(error)
            }
        })?;
        if candidate.starts_with(&location) || location.starts_with(&candidate) {
            return Err(Error::usage(format!(
                "output {} overlaps input {}; give a separate location",
                adapter::quoted(target),
                adapter::quoted(source)
            )));
        }
    }
    Ok(())
}

fn check_empty(path: &Path) -> Result<(), Error> {
    match fs::symlink_metadata(path) {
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
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(failed(error)),
    }
    Ok(())
}

fn unsupported(kind: &str, path: Option<&Path>) -> Error {
    let subject = path.map_or_else(
        || kind.to_owned(),
        |path| format!("{kind} ({})", path.display()),
    );
    Error::usage(format!("unsupported salvage format: {subject}"))
}

fn read_prefix(file: &File) -> io::Result<Vec<u8>> {
    let mut head = Vec::new();
    file.take(1280).read_to_end(&mut head)?;
    Ok(head)
}

fn check_source(path: &Path, format: &str) -> Result<(), Error> {
    let file = File::open(path).map_err(failed)?;
    let head = read_prefix(&file).map_err(failed)?;
    let body = metadata::strip_header(&head);
    supported_format(body, path, format)?;
    Ok(())
}

fn supported_format(body: &[u8], path: &Path, requested: &str) -> Result<&'static str, Error> {
    let detected = if requested == "auto" {
        metadata::detect(body, path)
    } else {
        requested
    };
    match detected {
        "text" => Ok("text"),
        "jpeg" => Ok("jpeg"),
        "pdf" => Ok("pdf"),
        "png" => Ok("png"),
        "pst" => Ok("pst"),
        "sqlite" => Ok("sqlite"),
        "unknown" if requested == "auto" => Ok("unknown"),
        "zip" => Ok("zip"),
        other => Err(unsupported(other, Some(path))),
    }
}

fn suffixed(name: &str, suffix: &str) -> String {
    match name.rfind('.') {
        Some(dot) if name[..dot].bytes().any(|byte| byte != b'.') => {
            format!("{}{suffix}{}", &name[..dot], &name[dot..])
        }
        _ => format!("{name}{suffix}"),
    }
}

fn text_recovery(
    data: &[u8],
    known: Option<&[(usize, usize)]>,
    fill: &str,
    identify: bool,
) -> (Findings, text::Pattern, Option<Vec<u8>>) {
    let exact = known.is_some();
    let runs = if let Some(known) = known {
        text::merge_adjacent(known)
    } else {
        salvage::standalone_text_damage(data)
    };
    let bad_bytes = runs.iter().map(|&(_, count)| count).sum();
    let report = TextFindings {
        damaged_runs: (!exact).then_some(runs.len()),
        damaged_bytes: (!exact).then_some(bad_bytes),
        survived_fraction: text::round_fraction(1.0 - text::ratio(bad_bytes, data.len())),
        verified_by: if exact {
            "ciphertext positions from the footer"
        } else {
            "text plausibility per 16 bytes (no checksum)"
        },
        fill: (!exact).then(|| fill.to_owned()),
    };
    let recovered = if identify {
        None
    } else {
        salvage::render_text(data, &runs, fill, exact)
    };
    (
        Findings::Text(report),
        text::classify(&runs, data.len()),
        recovered,
    )
}

fn unknown_recovery(
    data: &[u8],
    ranges: Option<&[(usize, usize)]>,
    identify: bool,
) -> (UnknownFindings, Option<Vec<u8>>) {
    let Some(ranges) = ranges else {
        return (
            UnknownFindings {
                survived_fraction: None,
                note: "no format-specific salvage; damage map only",
            },
            None,
        );
    };
    let ranges = text::merge_adjacent(ranges);
    let damaged = ranges.iter().map(|&(_, length)| length).sum();
    let report = UnknownFindings {
        survived_fraction: Some(text::round_fraction(1.0 - text::ratio(damaged, data.len()))),
        note: "encrypted blocks (from the footer) zeroed; everything else kept as is",
    };
    let recovered = if identify {
        None
    } else {
        salvage::render_text(data, &ranges, "zero", true)
    };
    (report, recovered)
}

fn recover(
    source: &Source,
    output: &Path,
    identify: bool,
    format: &str,
    fill: &str,
    try_keystream: bool,
) -> Result<Report, Error> {
    let raw = fs::read(&source.path).map_err(failed)?;
    let body = metadata::strip_header(&raw);
    let kind = supported_format(body, &source.path, format)?;
    let footer = metadata::medusa(body);
    let known = footer.as_ref().map(metadata::Footer::regions);
    let data = footer
        .as_ref()
        .map_or(body, |footer| &body[..footer.original_size]);
    let compressed_pattern = || {
        known
            .as_deref()
            .map_or_else(text::Pattern::compressed, |ranges| {
                text::classify(&text::merge_adjacent(ranges), data.len())
            })
    };
    let (findings, pattern, recovered, logical_end) = if kind == "text" {
        let (findings, pattern, recovered) = text_recovery(data, known.as_deref(), fill, identify);
        (findings, pattern, recovered, None)
    } else if matches!(kind, "pdf" | "pst" | "sqlite" | "unknown") {
        let (findings, recovered, logical_end, minimum) = if kind == "pdf" {
            let (recovered, findings) = salvage::rebuild_pdf(data, identify).map_err(|error| {
                if error.kind() == io::ErrorKind::InvalidData {
                    Error::usage(error.to_string())
                } else {
                    failed(error)
                }
            })?;
            let logical_end = findings.logical_end();
            (Findings::Pdf(findings), recovered, logical_end, 256)
        } else if kind == "sqlite" {
            let (findings, recovered) = sqlite::recover(data, identify)?;
            let logical_end = findings.logical_end();
            (Findings::Sqlite(findings), recovered, logical_end, 1)
        } else if kind == "pst" {
            let (findings, recovered) = pst::recover(data, identify)?;
            (Findings::Pst(findings), recovered, None, 1)
        } else {
            let (findings, recovered) = unknown_recovery(data, known.as_deref(), identify);
            (Findings::Unknown(findings), recovered, None, 1)
        };
        let pattern = known.as_deref().map_or_else(
            || {
                text::classify(
                    &salvage::random_damage_runs(data, minimum),
                    logical_end.unwrap_or(data.len()),
                )
            },
            |ranges| text::classify(&text::merge_adjacent(ranges), data.len()),
        );
        (findings, pattern, recovered, logical_end)
    } else if kind == "png" {
        let (findings, recovered) = png::recover(data, try_keystream)?;
        let logical_end = findings.logical_end();
        (
            Findings::Png(findings),
            compressed_pattern(),
            recovered,
            logical_end,
        )
    } else if kind == "zip" {
        let (findings, recovered) = zip::recover(data, try_keystream, identify)?;
        let logical_end = findings.logical_end();
        (
            Findings::Zip(findings),
            compressed_pattern(),
            recovered,
            logical_end,
        )
    } else {
        let (recovered, report) = salvage::jpeg(data);
        let findings = JpegFindings {
            verified_by: "marker structure (JPEG has no checksum)",
            survived_fraction: report.fraction,
            reason: report.reason,
            scan_bytes_kept: report.scan_bytes_kept,
            logical_end: report.logical_end,
            note: report.note,
        };
        (
            Findings::Jpeg(findings),
            compressed_pattern(),
            recovered,
            report.logical_end,
        )
    };
    let raw_footer;
    let identified_footer = if raw.len() == body.len() {
        footer.as_ref()
    } else {
        raw_footer = metadata::medusa(&raw);
        raw_footer.as_ref()
    };
    let mut info = metadata::metadata(&raw, body, data.len(), logical_end, identified_footer);
    info.identified.extend(pattern.families());
    let mut result = Report {
        input: evidence::normalize(&source.path).map_err(failed)?,
        size: raw.len(),
        prepended_header: info.prefix,
        trailer_markers: info.markers,
        footer,
        known_encrypted_regions: known,
        format: kind,
        pst_output: None,
        findings,
        appended_trailer: info.trailer,
        pattern,
        identified: info.identified,
        output: Some(None),
        recovered_rows: None,
        output_size: None,
        output_sha256: None,
        input_size: source.path.metadata().map_err(failed)?.len(),
    };
    if let Some(bytes) = recovered.filter(|_| !identify) {
        let mut parts = paths::safe_parts(&source.relative, "/\\");
        let leaf = parts.pop().expect("sanitized paths contain a component");
        let name = paths::safe_parts(&suffixed(&leaf, ".salvaged"), "").remove(0);
        let parent = parts
            .iter()
            .fold(output.to_path_buf(), |dir, component| dir.join(component));
        let stable_root = fs::canonicalize(output).map_err(failed)?;
        let parent_absolute = std::path::absolute(&parent).map_err(failed)?;
        if !case::canonical_candidate(&parent_absolute)
            .map_err(failed)?
            .starts_with(&stable_root)
        {
            return Err(Error::usage(
                "salvage output subdirectory resolves outside the output folder",
            ));
        }
        fs::create_dir_all(&parent).map_err(failed)?;
        for index in 1..=10000 {
            let destination = parent.join(if index == 1 {
                name.clone()
            } else {
                suffixed(&name, &format!(" ({index})"))
            });
            match File::create_new(&destination) {
                Ok(mut file) => {
                    file.write_all(&bytes).map_err(failed)?;
                    drop(file);
                    if kind == "pst" {
                        result.pst_output = Some(destination);
                        result.output = None;
                    } else {
                        result.output = Some(Some(destination));
                    }
                    result.output_size = Some(bytes.len());
                    result.output_sha256 = Some(digest(&bytes));
                    if kind == "sqlite" {
                        let base = raw.len() - body.len();
                        result.recovered_rows =
                            Some(sqlite_rows(&source.path, data, base, &parent, stem(&leaf))?);
                    }
                    return Ok(result);
                }
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::AlreadyExists | io::ErrorKind::IsADirectory
                    ) => {}
                Err(error) => return Err(failed(error)),
            }
        }
        return Err(Error::usage("too many colliding salvage output names"));
    }
    Ok(result)
}

impl SalvageOptions {
    pub fn run(
        &self,
        argv: &[String],
        json_mode: bool,
        mut warn: impl FnMut(&str),
    ) -> Result<SalvageResult, Error> {
        let started = OffsetDateTime::now_utc();
        let clock = Instant::now();
        let format = self.format.as_deref().unwrap_or("auto");
        if !matches!(
            format,
            "jpeg" | "pdf" | "png" | "pst" | "sqlite" | "text" | "zip" | "auto"
        ) {
            return Err(unsupported(format, None));
        }
        let fill = self.fill.as_deref().unwrap_or("marker");
        if !matches!(fill, "marker" | "zero" | "drop") {
            return Err(Error::usage(format!("unknown salvage fill policy {fill}")));
        }
        if self.inputs.is_empty() || self.output.as_os_str().is_empty() {
            return Err(Error::usage("give at least one input and --output DIR"));
        }
        check_overlap(&self.output, &self.inputs)?;
        check_empty(&self.output)?;
        let hashes: &[&str] = if self.extra_hashes {
            &["sha256", "md5", "sha1"]
        } else {
            &["sha256"]
        };
        let input_hashes = if self.no_hash_inputs { &[] } else { hashes };
        let mut sources = Vec::new();
        let mut input_records = Vec::new();
        for input in &self.inputs {
            let location = evidence::normalize(input).map_err(failed)?;
            let meta = match fs::metadata(input) {
                Ok(meta) => meta,
                Err(error) if error.kind() == io::ErrorKind::NotFound => {
                    return Err(Error::usage(format!(
                        "No such file or directory: {}",
                        input.display()
                    )));
                }
                Err(error) => return Err(failed(error)),
            };
            let name = location
                .file_name()
                .unwrap_or_default()
                .to_str()
                .ok_or_else(|| Error::usage("salvage requires Unicode file names"))?;
            let mut record = if meta.is_dir() {
                let mut files = Vec::new();
                for child in output_files(input).map_err(failed)? {
                    if child.to_str().is_none() {
                        return Err(Error::usage("salvage requires Unicode file names"));
                    }
                    check_source(&child, format)?;
                    let relative = relative_name(input, &child);
                    let mut record = describe_file(&child, input_hashes).map_err(failed)?;
                    record["relpath"] = json!(relative);
                    files.push(record);
                    sources.push(Source {
                        path: child,
                        relative: if name.is_empty() {
                            relative
                        } else {
                            format!("{name}/{relative}")
                        },
                    });
                }
                json!({"type":"directory", "files":files})
            } else if meta.is_file() {
                check_source(input, format)?;
                sources.push(Source {
                    path: input.to_owned(),
                    relative: name.to_owned(),
                });
                let mut record = describe_file(input, input_hashes).map_err(failed)?;
                record["type"] = json!("regular file");
                record
            } else {
                return Err(Error::usage("salvage takes regular files or directories"));
            };
            record["argument"] = json!(input);
            record["path"] = json!(location);
            input_records.push(record);
        }
        let output = evidence::normalize(&self.output).map_err(failed)?;
        let log = evidence::normalize(
            &self
                .log
                .clone()
                .unwrap_or_else(|| output.join("amanecer-run.json")),
        )
        .map_err(failed)?;
        let summary = if log.extension().is_some_and(|ext| ext == "txt") {
            log.with_extension("txt.txt")
        } else {
            log.with_extension("txt")
        };
        for path in [&log, &summary] {
            if path == &summary && self.no_run_summary {
                continue;
            }
            check_overlap(path, &self.inputs)?;
            if fs::symlink_metadata(path).is_ok() {
                return Err(Error::usage(format!(
                    "output {} already exists; give a new file name",
                    adapter::quoted(path)
                )));
            }
        }
        let mut same_device = Vec::new();
        let mut stderr = Vec::new();
        for input in &self.inputs {
            if adapter::same_filesystem(&output, input) {
                let reason = "the output is on the same file system as this input";
                let message = format!(
                    "output {} and input {}: {reason}. Writing there can overwrite deleted data that is still recoverable; use a different disk.",
                    adapter::quoted(&self.output), adapter::quoted(input)
                );
                if self.strict {
                    return Err(Error::usage(message + " (refused because of --strict)"));
                }
                let line = format!("amanecer: warning: {message}");
                warn(&line);
                stderr.push(line);
                same_device.push(json!({"input":input, "reason":reason}));
            }
        }
        fs::create_dir_all(&self.output).map_err(failed)?;
        let reports = sources
            .iter()
            .map(|source| {
                recover(
                    source,
                    &self.output,
                    self.identify,
                    format,
                    fill,
                    !self.no_keystream,
                )
            })
            .collect::<Result<Vec<_>, _>>()?;
        let lines: Vec<_> = reports
            .iter()
            .map(|report| report.line(self.identify))
            .collect();
        let stdout: String = lines.iter().map(|line| format!("{line}\n")).collect();
        let report_text = serde_json::to_string_pretty(&reports).map_err(failed)?;
        let mut file = File::create_new(self.output.join("salvage-report.json")).map_err(failed)?;
        file.write_all(case::ascii_json(&report_text).as_bytes())
            .map_err(failed)?;
        drop(file);
        let error = (!self.identify && reports.iter().all(|report| report.destination().is_none()))
            .then(|| Error {
                class: ErrorClass::NothingFound,
                message: "nothing recoverable in the input(s)".into(),
            });
        if let Some(error) = &error {
            let line = format!("amanecer: {}", error.message);
            warn(&line);
            stderr.push(line);
        }
        match safety::inspect(
            &self.output,
            self.read_only_outputs,
            self.scan,
            self.quarantine_archive,
            json!(same_device),
        ) {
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
        let outputs = output_files(&output)
            .map_err(failed)?
            .into_iter()
            .map(|path| {
                let mut record = describe_file(&path, hashes)?;
                record["path"] = json!(relative_name(&output, &path));
                Ok(record)
            })
            .collect::<io::Result<Vec<_>>>()
            .map_err(failed)?;
        let exit = error.as_ref().map_or(0, Error::exit_code);
        let deterministic = json!({
            "software":{"amanecer_version":VERSION,"implementation":"rust","native":true,
                "platform":format!("{}-{}",std::env::consts::OS,std::env::consts::ARCH),
                "git_commit":null,"python":null,"native_extension":null},
            "command":"salvage","argv":argv,"options":{
                "cmd":"salvage","json":json_mode,"debug":false,"inputs":self.inputs,"output":self.output,
                "format":format,"fill":self.fill.as_deref().unwrap_or("marker"),"log":self.log,
                "identify":self.identify,"no_keystream":self.no_keystream,"strict":self.strict,
                "extra_hashes":self.extra_hashes,"no_hash_inputs":self.no_hash_inputs,
                "no_run_summary":self.no_run_summary,"verify_stored_hash":self.verify_stored_hash,
                "scan":self.scan,"quarantine_archive":self.quarantine_archive,"read_only_outputs":self.read_only_outputs
            },
            "inputs":input_records,"output_kind":"dir","output_root":output,"outputs":outputs,
            "hash_algorithms":hashes,"facts":{},"stdout":{"bytes":stdout.len(),"sha256":digest(stdout.as_bytes())},
            "stderr":stderr,"warnings":[],"errors":error.iter().map(|error| &error.message).collect::<Vec<_>>(),
            "exit_code":exit
        });
        let timing = json!({
            "started_utc":started.format(&Rfc3339).map_err(failed)?,
            "ended_utc":OffsetDateTime::now_utc().format(&Rfc3339).map_err(failed)?,
            "duration_seconds":(clock.elapsed().as_secs_f64() * 1000.0).round() / 1000.0
        });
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
        let compact: Vec<_> = outputs
            .iter()
            .map(
                |entry| json!({"path":entry["path"],"size":entry["size"],"sha256":entry["sha256"]}),
            )
            .collect();
        Ok(SalvageResult {
            lines,
            error,
            manifest: json!({
                "path":log,"output_root":output,"deterministic_sha256":hash,"outputs":compact
            }),
        })
    }
}
