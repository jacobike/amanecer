// SPDX-License-Identifier: GPL-3.0-or-later
use super::{
    read_only::{usage, ReadOnlyResult, ReadOnlyRun},
    scan::scan_hits,
    UnlockOptions,
};
use amanecer_fs::{partitions, probe};
use amanecer_io::{ByteSource, Format, Image};
use amanecer_model::{Error, ErrorClass};
use serde_json::{json, Value};
use std::{
    fmt::Write as _,
    fs, io,
    path::{Path, PathBuf},
};

#[derive(Default)]
pub struct ProbeOptions {
    pub image: PathBuf,
    pub image_format: Option<String>,
    pub quick: bool,
    pub log: Option<PathBuf>,
    pub extra_hashes: bool,
    pub verify_stored_hash: bool,
    pub no_hash_inputs: bool,
    pub no_run_summary: bool,
    pub unlock: UnlockOptions,
}

impl ProbeOptions {
    pub fn new(options: super::ImageReadOptions, quick: bool) -> Self {
        Self {
            image: options.image,
            image_format: options.image_format,
            quick,
            log: options.log,
            extra_hashes: options.extra_hashes,
            verify_stored_hash: options.verify_stored_hash,
            no_hash_inputs: options.no_hash_inputs,
            no_run_summary: options.no_run_summary,
            unlock: options.unlock,
        }
    }

    pub fn run(
        &self,
        argv: &[String],
        json_mode: bool,
        mut emit: impl FnMut(&str),
    ) -> Result<ReadOnlyResult, Error> {
        let format_name = self.image_format.as_deref().unwrap_or("auto");
        let format = Format::parse(format_name)
            .ok_or_else(|| usage(format!("unknown image format {format_name}")))?;
        let Some(log) = self
            .log
            .as_ref()
            .filter(|path| !path.as_os_str().is_empty())
        else {
            let mut image = open(&self.image, format)?;
            let report = self.unlock.load().and_then(|unlock| {
                if let Some(unlock) = unlock {
                    image = unlock_image(unlock, image, &mut emit)?;
                }
                report(&mut image, format, self.quick)
            });
            return Ok(ReadOnlyResult {
                report,
                manifest: None,
            });
        };
        let mut options = json!({
            "cmd":"probe", "image":self.image, "image_format":format_name, "quick":self.quick,
            "log":log, "json":json_mode, "debug":false, "extra_hashes":self.extra_hashes,
            "no_hash_inputs":self.no_hash_inputs, "no_run_summary":self.no_run_summary,
            "verify_stored_hash":self.verify_stored_hash
        });
        options.as_object_mut().expect("probe options").extend(
            self.unlock
                .options()
                .as_object()
                .expect("unlock options")
                .clone(),
        );
        let run = ReadOnlyRun {
            command: "probe",
            argv,
            options,
            log,
        };
        let image = match Image::open(&self.image, format) {
            Ok(image) => image,
            Err(error) => {
                let command_error = open_error(&self.image, &error);
                if let Err(stat) = fs::metadata(&self.image) {
                    let kind = match stat.kind() {
                        io::ErrorKind::NotFound => "FileNotFoundError",
                        io::ErrorKind::PermissionDenied => "PermissionError",
                        _ => "OSError",
                    };
                    return run.unavailable_input(
                        &self.image,
                        format!("{kind}: {}", os_message(&stat)),
                        command_error,
                    );
                }
                return Err(command_error);
            }
        };
        run.run_with_details(
            image,
            |mut raw, stderr, facts| {
                let Some(unlock) = self.unlock.load()? else {
                    return report(&mut raw, format, self.quick);
                };
                *facts = self.unlock.record(&self.image);
                let mut image = unlock_image(unlock, raw, |line| {
                    stderr.push(line.to_owned());
                    emit(line);
                })?;
                report(&mut image, format, self.quick)
            },
            |report| {
                Ok(if json_mode {
                    String::new()
                } else {
                    probe_stdout(report)
                })
            },
        )
    }
}

fn unlock_image(
    unlock: super::unlock::Unlock,
    image: Image,
    mut emit: impl FnMut(&str),
) -> Result<Image, Error> {
    let (view, note) = unlock.open_with_note(image).map_err(usage)?;
    // The Python CLI checks the image is nonempty, then opens it again for inspection.
    emit(&note);
    if !view.is_empty() {
        emit(&note);
    }
    Ok(view)
}

pub(crate) fn open(path: &Path, format: Format) -> Result<Image, Error> {
    Image::open(path, format).map_err(|error| open_error(path, &error))
}

fn open_error(path: &Path, error: &io::Error) -> Error {
    if matches!(
        error.kind(),
        io::ErrorKind::NotFound | io::ErrorKind::PermissionDenied
    ) {
        usage(format!("{}: {}", os_message(error), path.display()))
    } else {
        usage(error)
    }
}

fn os_message(error: &io::Error) -> String {
    let message = error.to_string();
    message
        .split(" (os error ")
        .next()
        .unwrap_or(&message)
        .to_owned()
}

pub(crate) fn report(image: &mut Image, format: Format, quick: bool) -> Result<Value, Error> {
    if image.is_empty() {
        return Err(Error {
            class: ErrorClass::NothingFound,
            message: format!("{}: the image is empty (0 bytes)", image.path.display()),
        });
    }
    inspect(image, format, !quick).map_err(usage)
}

pub fn quick(image: &mut Image, format: Format) -> io::Result<Value> {
    inspect(image, format, false)
}

fn inspect(image: &mut Image, format: Format, scan_containers: bool) -> io::Result<Value> {
    let size = image.len();
    let format = match format {
        Format::Auto if image.stored_kind().starts_with("split ") => "split",
        Format::Auto if image.stored_kind().starts_with("ewf") => "ewf",
        Format::Auto if image.stored_kind().starts_with("aff4") => "aff4",
        Format::Auto if image.block_size.is_some() => "vdisk",
        Format::Auto | Format::Raw => "raw",
        Format::Aff4 => "aff4",
        Format::Split => "split",
        Format::Ewf => "ewf",
        Format::VirtualDisk => "vdisk",
    };
    let mut result = json!({
        "image": {"path": image.path, "format": format, "size": size, "kind": image.kind},
        "partition_scheme": "none", "partitions": [], "filesystems": [],
        "damage_hints": [], "encryption": [], "containers": [], "next": [],
    });
    if size == 0 {
        result["damage_hints"] = json!(["the input is empty"]);
        return Ok(result);
    }
    let mut hints = Vec::new();
    if !size.is_multiple_of(512) {
        hints.push(format!(
            "size {size} is not a multiple of 512 (truncated acquisition?)"
        ));
    }
    if let Some(errors) = image
        .extra_info
        .get("acquisition_errors")
        .and_then(Value::as_array)
        .filter(|e| !e.is_empty())
    {
        hints.push(format!(
            "{} acquisition error range(s) recorded in the image",
            errors.len()
        ));
    }
    if ["stored_md5", "stored_sha1"].iter().any(|key| {
        image
            .extra_info
            .get(*key)
            .and_then(Value::as_str)
            .is_some_and(|hash| !hash.is_empty())
    }) || image
        .extra_info
        .get("stored_hashes")
        .and_then(Value::as_object)
        .is_some_and(|hashes| {
            hashes
                .values()
                .any(|value| value.as_str().is_some_and(|hash| !hash.is_empty()))
        })
    {
        hints.push("the image stores a media hash: check it with `image verify`".into());
    }
    let table = partitions(image)?;
    hints.extend(table.hints.iter().map(|note| (*note).to_owned()));
    for p in &table.partitions {
        if p.offset.saturating_add(p.length) > size {
            hints.push(format!(
                "partition {} ends beyond the end of the image",
                p.index
            ));
        }
    }
    let starts: Vec<_> = if table.scheme == "none" {
        vec![0]
    } else {
        table
            .partitions
            .iter()
            .map(|partition| partition.offset)
            .collect()
    };
    let mut filesystems = Vec::new();
    let mut encryption = Vec::new();
    let mut boot = [0; 4096];
    for offset in starts.into_iter().filter(|offset| *offset < size) {
        image.read_at(offset, &mut boot)?;
        if boot[3..11] == *b"-FVE-FS-" {
            encryption.push(json!({"offset": offset, "scheme": "bitlocker"}));
        } else if boot[..6] == *b"LUKS\xba\xbe" && boot[6] == 0 && matches!(boot[7], 1 | 2) {
            encryption.push(json!({"offset": offset, "scheme": "luks"}));
        } else if let Some(kind) =
            probe(&boot).or_else(|| (boot[3..11] == *b"ReFS\0\0\0\0").then_some("refs"))
        {
            filesystems.push(json!({"offset": offset, "kind": kind}));
        } else if boot.iter().all(|&byte| byte == 0) {
            hints.push(format!("no file system at offset {offset}: the first 4 KiB are zero (wiped, or a trimmed / unallocated area)"));
        } else {
            hints.push(format!("no readable file system at offset {offset}"));
        }
    }
    let containers = if scan_containers {
        scan_hits(image, None)?
    } else {
        Vec::new()
    };
    let mut next = Vec::new();
    if !encryption.is_empty() {
        next.push(json!({"op": "undelete", "why": "encrypted volume found: unlock with --unlock and a key file (needs a human approval)"}));
    }
    if !filesystems.is_empty() {
        next.push(
            json!({"op": "undelete", "why": "file system found: list and extract deleted files"}),
        );
        if filesystems.iter().any(|fs| fs["kind"] == "ntfs") {
            next.push(
                json!({"op": "shadows.list", "why": "NTFS volume: look for Volume Shadow Copies"}),
            );
        }
    }
    if !containers.is_empty() {
        next.push(json!({"op":"recover", "why":"container headers found: reassemble deleted virtual disks"}));
    }
    if filesystems.is_empty() && encryption.is_empty() {
        next.push(
            json!({"op": "carve", "why": "no readable file system: carve files by signature"}),
        );
    }
    if hints.iter().any(|hint| hint.contains("capacity")) {
        next.push(json!({"op": "capacity", "why": "test for counterfeit capacity"}));
    }
    result["partition_scheme"] = json!(table.scheme);
    result["partitions"] = json!(table.partitions);
    result["filesystems"] = json!(filesystems);
    result["encryption"] = json!(encryption);
    result["damage_hints"] = json!(hints);
    result["containers"] = json!(containers);
    result["next"] = json!(next);
    Ok(result)
}

pub fn probe_stdout(result: &Value) -> String {
    fn text(value: &Value) -> &str {
        value.as_str().unwrap_or_default()
    }
    let image = &result["image"];
    let mut output = format!(
        "image: {}  format {}  {} bytes\npartition table: {}\n",
        text(&image["path"]),
        text(&image["kind"]),
        image["size"],
        text(&result["partition_scheme"])
    );
    for row in result["partitions"].as_array().into_iter().flatten() {
        let line = format!(
            "  partition {}: offset {} length {} {} {}",
            row["index"],
            row["offset"],
            row["length"],
            text(&row["type"]),
            text(&row["name"])
        );
        let line =
            line.trim_end_matches(|ch: char| ch.is_whitespace() || ('\x1c'..='\x1f').contains(&ch));
        writeln!(output, "{line}").expect("write to String");
    }
    for row in result["encryption"].as_array().into_iter().flatten() {
        writeln!(
            output,
            "encrypted: {} at offset {}",
            text(&row["scheme"]),
            row["offset"]
        )
        .expect("write to String");
    }
    for row in result["filesystems"].as_array().into_iter().flatten() {
        writeln!(
            output,
            "file system: {} at offset {}",
            text(&row["kind"]),
            row["offset"]
        )
        .expect("write to String");
    }
    for row in result["containers"].as_array().into_iter().flatten() {
        writeln!(
            output,
            "container: {} at {:#x}  {}",
            text(&row["format"]),
            row["offset"].as_u64().unwrap_or_default(),
            text(&row["summary"])
        )
        .expect("write to String");
    }
    for hint in result["damage_hints"].as_array().into_iter().flatten() {
        writeln!(output, "note: {}", text(hint)).expect("write to String");
    }
    for row in result["next"].as_array().into_iter().flatten() {
        writeln!(
            output,
            "next: {}  ({})",
            text(&row["op"]),
            text(&row["why"])
        )
        .expect("write to String");
    }
    output
}
