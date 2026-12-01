// SPDX-License-Identifier: GPL-3.0-or-later
use super::{case, UnlockOptions, VERSION};
use amanecer_adapters::{output_files, relative_name, safety};
use amanecer_fs::{
    ext, fat,
    ntfs::volume::{Boot, Volume},
    recovered::{
        self, paths,
        report::{self, DeletedRow},
        times::Stamp,
        verdict,
    },
    refs, xfs,
};
use amanecer_io::{ByteSource, Format, Image};
use amanecer_manifest::{describe_file, digest, write_manifest};
use amanecer_model::{Error, ErrorClass};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    fs::{self, File},
    io::{self, BufWriter, Seek, SeekFrom, Write},
    path::{self, Path, PathBuf},
    time::Instant,
};
use time::{format_description::well_known::Rfc3339, OffsetDateTime};

#[derive(Default, serde::Deserialize)]
#[serde(default)]
pub struct UndeleteOptions {
    pub image: PathBuf,
    pub output: PathBuf,
    pub image_format: Option<String>,
    pub volume_offset: Option<u64>,
    pub log: Option<PathBuf>,
    pub list_only: bool,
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

pub struct UndeleteResult {
    pub lines: Vec<String>,
    pub manifest: Value,
    pub error: Option<Error>,
}

impl UndeleteOptions {
    pub fn run(
        &self,
        argv: &[String],
        json_mode: bool,
        mut warn: impl FnMut(&str),
    ) -> Result<UndeleteResult, Error> {
        let format = self.image_format.as_deref().unwrap_or("auto");
        let mut image = Image::open(
            &self.image,
            Format::parse(format).ok_or_else(|| Error::usage("unknown image format"))?,
        )
        .map_err(failed)?;
        if image.is_empty() && !self.unlock.is_requested() {
            return Err(Error {
                class: ErrorClass::NothingFound,
                message: format!("{}: the image is empty (0 bytes)", self.image.display()),
            });
        }
        let output = path::absolute(&self.output).map_err(failed)?;
        let location = case::canonical_candidate(&output).map_err(failed)?;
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
        let log_location = case::canonical_candidate(&log).map_err(failed)?;
        let summary_location = case::canonical_candidate(&summary).map_err(failed)?;
        if fs::symlink_metadata(&log).is_ok()
            || (!self.no_run_summary && fs::symlink_metadata(&summary).is_ok())
        {
            return Err(Error::usage("run manifest or summary already exists"));
        }
        let input_path = path::absolute(&self.image).map_err(failed)?;
        let mut stderr = Vec::new();
        let mut device = Vec::new();
        for source in image.source_paths() {
            let source = case::canonical_candidate(&path::absolute(source).map_err(failed)?)
                .map_err(failed)?;
            for path in [&location, &log_location]
                .into_iter()
                .chain((!self.no_run_summary).then_some(&summary_location))
            {
                if path.starts_with(&source) || source.starts_with(path) {
                    return Err(Error::usage(format!(
                        "output {path:?} overlaps input {source:?}; give a separate location"
                    )));
                }
            }
        }
        let started = OffsetDateTime::now_utc();
        let clock = Instant::now();
        let hashes: &[&str] = if self.extra_hashes {
            &["sha256", "md5", "sha1"]
        } else {
            &["sha256"]
        };
        let opts = json!({"image":self.image,"no_hash_inputs":self.no_hash_inputs,"verify_stored_hash":self.verify_stored_hash});
        let (input, _) =
            case::input_record(&mut image, opts.as_object().expect("input options"), hashes)
                .map_err(failed)?;
        let mut facts = json!({});
        let prepared = (|| {
            let unlock = self.unlock.load()?;
            facts = self.unlock.record(&self.image);
            if super::adapter::same_filesystem(&output, &input_path) {
                let reason = "the output is on the same file system as this input";
                let message = format!("output {} and input {}: {reason}. Writing there can overwrite deleted data that is still recoverable; use a different disk.",
                    super::adapter::quoted(&self.output),super::adapter::quoted(&self.image));
                if self.strict {
                    return Err(Error::usage(message + " (refused because of --strict)"));
                }
                let message = format!("amanecer: warning: {message}");
                warn(&message);
                stderr.push(message);
                device.push(json!({"input":self.image,"reason":reason}));
            }
            if let Some(unlock) = unlock {
                image = unlock
                    .open(image, |line| {
                        warn(line);
                        stderr.push(line.to_owned());
                    })
                    .map_err(super::read_only::usage)?;
            }
            let volumes = self.find_volumes(&mut image)?;
            Ok((image, volumes))
        })();
        let (lines, records, error) = match prepared {
            Ok((mut image, volumes)) => {
                let lines = self.write_outputs(volumes, &mut image, &output)?;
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
                let records = output_files(&output)
                    .map_err(failed)?
                    .into_iter()
                    .map(|path| {
                        let mut record = describe_file(&path, hashes)?;
                        record["path"] = json!(relative_name(&output, &path));
                        Ok(record)
                    })
                    .collect::<io::Result<Vec<_>>>()
                    .map_err(failed)?;
                (lines, records, None)
            }
            Err(error) if self.unlock.is_requested() && self.log.is_some() => {
                let prefix = if error.class == ErrorClass::NothingFound {
                    "amanecer: "
                } else {
                    "amanecer: error: "
                };
                stderr.push(format!("{prefix}{}", error.message));
                (Vec::new(), Vec::new(), Some(error))
            }
            Err(error) => return Err(error),
        };
        let stdout = if lines.is_empty() {
            String::new()
        } else {
            lines.join("\n") + "\n"
        };
        let mut options = json!({
            "cmd":"undelete","image":self.image,"image_format":format,"output":self.output,"volume_offset":self.volume_offset,
            "list_only":self.list_only,"log":self.log,"json":json_mode,"debug":false,"extra_hashes":self.extra_hashes,
            "verify_stored_hash":self.verify_stored_hash,"no_hash_inputs":self.no_hash_inputs,"no_run_summary":self.no_run_summary,
            "strict":self.strict,"scan":self.scan,"quarantine_archive":self.quarantine_archive,"read_only_outputs":self.read_only_outputs,
        });
        options.as_object_mut().expect("undelete options").extend(
            self.unlock
                .options()
                .as_object()
                .expect("unlock options")
                .clone(),
        );
        let det = json!({
            "software":{"amanecer_version":VERSION,"implementation":"rust","native":true,"platform":format!("{}-{}",std::env::consts::OS,std::env::consts::ARCH),
                "git_commit":null,"python":null,"native_extension":null},
            "command":"undelete","argv":argv,"options":options,
            "inputs":[input],"output_kind":"dir","output_root":output,"outputs":records,"hash_algorithms":hashes,
            "facts":facts,"stdout":{"bytes":stdout.len(),"sha256":digest(stdout.as_bytes())},"stderr":stderr,"warnings":[],
            "errors":error.iter().map(|e| &e.message).collect::<Vec<_>>(),"exit_code":error.as_ref().map_or(0, Error::exit_code)
        });
        let timing = json!({"started_utc":started.format(&Rfc3339).map_err(failed)?,"ended_utc":OffsetDateTime::now_utc().format(&Rfc3339).map_err(failed)?,
            "duration_seconds":(clock.elapsed().as_secs_f64()*1000.0).round()/1000.0});
        if let Some(parent) = log.parent() {
            fs::create_dir_all(parent).map_err(failed)?;
        }
        let mut manifest = File::create_new(&log).map_err(failed)?;
        let hash = write_manifest(&mut manifest, &det, &timing).map_err(failed)?;
        manifest.sync_all().map_err(failed)?;
        safety::protect(&log, self.read_only_outputs).map_err(failed)?;
        if !self.no_run_summary {
            let mut file = File::create_new(&summary).map_err(failed)?;
            case::write_summary(&mut file, &det, &timing, &hash).map_err(failed)?;
            safety::protect(&summary, self.read_only_outputs).map_err(failed)?;
        }
        Ok(UndeleteResult {
            lines,
            error,
            manifest: json!({"path":log,"output_root":output,"deterministic_sha256":hash,"outputs":records}),
        })
    }

    fn find_volumes(&self, image: &mut Image) -> Result<Vec<FoundVolume>, Error> {
        if image.is_empty() {
            return Err(nothing(format!(
                "{}: the image is empty (0 bytes)",
                self.image.display()
            )));
        }
        let offsets = if let Some(on) = self.volume_offset {
            let mut boot = [0; 4096];
            image.read_at(on, &mut boot).map_err(failed)?;
            vec![(on, filesystem(&boot).map_err(failed)?)]
        } else {
            offsets(image).map_err(failed)?
        };
        if offsets.is_empty() {
            return Err(nothing("no supported file system on the image"));
        }
        let image_len = image.len();
        offsets
            .into_iter()
            .map(|(offset, kind)| {
                let mut reader = |start, bytes: &mut [u8]| image.read_at(start, bytes);
                let inventory = match kind {
                    None => Err("no supported file system".to_owned()),
                    // A volume that cannot be read is reported; the others are still scanned.
                    Some(kind) => match scan(offset, kind, image_len, &mut reader) {
                        Ok(inventory) => Ok(inventory),
                        Err(error) if error.kind() == io::ErrorKind::InvalidData => {
                            Err(error.to_string())
                        }
                        Err(error) => return Err(failed(error)),
                    },
                };
                Ok((offset, inventory))
            })
            .collect()
    }

    fn write_outputs(
        &self,
        volumes: Vec<FoundVolume>,
        image: &mut Image,
        output: &Path,
    ) -> Result<Vec<String>, Error> {
        // Scan all selected volumes before reserving outputs, to keep unsupported volumes from giving a partial inventory.
        new_or_empty(output)?;
        let mut lines = Vec::new();
        let mut inventories = Vec::new();
        for (offset, volume) in volumes {
            let inventory = match volume {
                Ok(inventory) => inventory,
                Err(message) => {
                    lines.push(format!("   volume {offset:#x}: {message}"));
                    inventories.push((format!("{offset:#x}"), Vec::new()));
                    continue;
                }
            };
            let (rows, messages) = inventory
                .write(output, offset, image, !self.list_only)
                .map_err(failed)?;
            lines.extend(messages);
            inventories.push((format!("{offset:#x}"), rows));
        }
        let mut file = File::create_new(output.join("deleted.json")).map_err(failed)?;
        if cfg!(windows) {
            let mut encoded = Vec::new();
            report::write_deleted_json(&mut encoded, &inventories).map_err(failed)?;
            let encoded = String::from_utf8(encoded)
                .expect("JSON is UTF-8")
                .replace('\n', "\r\n");
            file.write_all(encoded.as_bytes()).map_err(failed)?;
        } else {
            let mut buffered = BufWriter::new(file);
            report::write_deleted_json(&mut buffered, &inventories).map_err(failed)?;
            buffered.flush().map_err(failed)?;
        }
        Ok(lines)
    }
}

type FoundVolume = (u64, Result<Inventory, String>);

fn nothing(message: impl Into<String>) -> Error {
    Error {
        class: ErrorClass::NothingFound,
        message: message.into(),
    }
}

fn failed(error: impl std::fmt::Display) -> Error {
    Error::failed(error.to_string())
}

fn offsets(image: &mut Image) -> io::Result<Vec<(u64, Option<&'static str>)>> {
    let mut boot = [0; 4096];
    image.read_at(0, &mut boot)?;
    if let Some(kind) = filesystem(&boot)? {
        return Ok(vec![(0, Some(kind))]);
    }
    let partitions = amanecer_fs::partitions(image)?;
    let mut result = Vec::new();
    let mut refs = None;
    for part in partitions.partitions {
        if part.offset >= image.len()
            || (partitions.scheme == "mbr"
                && matches!(part.kind.as_str(), "0x05" | "0x0f" | "0x85" | "0xee"))
        {
            continue;
        }
        image.read_at(part.offset, &mut boot)?;
        match filesystem(&boot)? {
            Some("refs") => {
                refs.get_or_insert(part.offset);
            }
            Some(kind) => result.push((part.offset, Some(kind))),
            None => {}
        }
    }
    if let Some(offset) = refs {
        result.push((offset, Some("refs")));
    }
    Ok(result)
}

fn filesystem(boot: &[u8; 4096]) -> io::Result<Option<&'static str>> {
    if Boot::parse(&boot[..512]).is_some() {
        return Ok(Some("ntfs"));
    }
    if refs::probe(boot) {
        return Ok(Some("refs"));
    }
    if let Some(other) = amanecer_fs::probe(boot) {
        if matches!(
            other,
            "fat12" | "fat16" | "fat32" | "exfat" | "ext4" | "xfs"
        ) {
            return Ok(Some(other));
        }
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!("undelete does not support {other}"),
        ));
    }
    Ok(None)
}

struct Candidate {
    path: String,
    size: u64,
    extents: Vec<recovered::Extent>,
    resident: Option<Vec<u8>>,
    source: &'static str,
    ident: String,
    notes: Vec<String>,
    name_only: bool,
    assumed: bool,
    times: Vec<Stamp>,
    resident_state: &'static str,
    size_recorded: bool,
}

struct Inventory {
    kind: &'static str,
    files: Vec<Candidate>,
    rows: Vec<DeletedRow>,
    trustworthy: bool,
}

impl Inventory {
    fn write(
        self,
        output: &Path,
        offset: u64,
        image: &mut impl ByteSource,
        do_extract: bool,
    ) -> io::Result<(Vec<DeletedRow>, Vec<String>)> {
        let Self {
            kind,
            files,
            rows,
            trustworthy,
        } = self;
        let label = format!("deleted-{offset:x}");
        let csv = File::create_new(output.join(format!("{label}.csv")))?;
        write_csv(csv, &rows)?;
        let suffix = if trustworthy {
            ""
        } else {
            "; no trustworthy allocation map, overwrites not detected"
        };
        let mut lines = vec![format!(
            "   volume {offset:#x} ({kind}): {} deleted entries {}{suffix}",
            rows.len(),
            counts(&rows)
        )];
        if do_extract && !rows.is_empty() {
            let saved = extract(&output.join(&label), image, files, &rows)?;
            lines.push(format!("   extracted {saved} deleted files to {label}/"));
        }
        Ok((rows, lines))
    }
}

pub(super) fn scan_guest(
    output: &Path,
    offset: u64,
    image: &mut impl ByteSource,
    do_extract: bool,
) -> io::Result<Vec<String>> {
    let size = image.len();
    let mut boot = [0; 4096];
    image.read_at(offset, &mut boot)?;
    let Some(kind) = filesystem(&boot)? else {
        return Ok(vec![format!(
            "   volume {offset:#x}: no supported file system"
        )]);
    };
    let mut read = |start, bytes: &mut [u8]| image.read_at(start, bytes);
    let inventory = match scan(offset, kind, size, &mut read) {
        Ok(inventory) => inventory,
        Err(error) if error.kind() == io::ErrorKind::InvalidData => {
            return Ok(vec![format!("   volume {offset:#x}: {error}")]);
        }
        Err(error) => return Err(error),
    };
    let (_, lines) = inventory.write(output, offset, image, do_extract)?;
    Ok(lines)
}

fn scan(
    offset: u64,
    kind: &'static str,
    image_len: u64,
    read: &mut impl FnMut(u64, &mut [u8]) -> io::Result<()>,
) -> io::Result<Inventory> {
    // Block numbers count from the volume start in the unit TSK's istat reports: a sector on
    // FAT32 and exFAT, a block on ext and XFS, a cluster on NTFS and ReFS.
    let (files, bitmap, (base, unit)): (Vec<_>, _, _) = if kind == "ntfs" {
        let volume = Volume::open(read, offset)?;
        let allocation = volume
            .allocation(read)?
            .map(|map| (offset, map.unit, map.clusters, map.bits));
        let files = volume
            .discover_deleted(read)?
            .into_iter()
            .map(|file| Candidate {
                path: file.path,
                size: file.size,
                extents: file.extents,
                resident: file.resident,
                source: if file.name_only { "i30-slack" } else { "mft" },
                ident: format!("mft:{}", file.number),
                notes: file.notes,
                name_only: file.name_only,
                assumed: false,
                times: file.times,
                resident_state: file.resident_state,
                size_recorded: true,
            })
            .collect();
        (files, allocation, (offset, volume.layout.cluster))
    } else if kind == "ext4" {
        let volume = ext::Volume::open(read, offset)?;
        let (files, bitmap) = volume.discover_deleted(read)?;
        let files = files
            .into_iter()
            .map(|file| Candidate {
                path: file.path,
                size: file.size,
                extents: file.extents,
                resident: file.resident,
                source: file.source,
                ident: file.ident,
                notes: file.notes,
                name_only: file.name_only,
                assumed: file.assumed,
                times: file.times,
                resident_state: file.resident_state,
                size_recorded: file.size_recorded,
            })
            .collect();
        (
            files,
            Some((offset, volume.block_size, volume.blocks, bitmap)),
            (offset, volume.block_size),
        )
    } else if kind == "xfs" {
        let volume = xfs::Volume::open(read, offset)?;
        let (files, bitmap) = volume.discover_deleted(read)?;
        let files = files
            .into_iter()
            .map(|file| Candidate {
                path: file.path,
                size: file.size,
                extents: file.extents,
                resident: None,
                source: file.source,
                ident: file.ident,
                notes: file.notes,
                name_only: false,
                assumed: file.assumed,
                times: file.times,
                resident_state: "",
                size_recorded: true,
            })
            .collect();
        (
            files,
            Some((volume.base, volume.unit, volume.units, bitmap)),
            (volume.base, volume.unit),
        )
    } else if kind == "refs" {
        let volume = refs::Volume::open(read, offset, image_len)?;
        let (files, bitmap) = volume.discover_deleted(read)?;
        let files = files
            .into_iter()
            .map(|file| Candidate {
                path: file.path,
                size: file.size,
                extents: file.extents,
                resident: None,
                source: "refs-older-page",
                ident: file.ident,
                notes: file.notes,
                name_only: false,
                assumed: false,
                times: Vec::new(),
                resident_state: "",
                size_recorded: true,
            })
            .collect();
        (
            files,
            bitmap.map(|bits| (offset, volume.unit, volume.units, bits)),
            (offset, volume.unit),
        )
    } else {
        let volume = fat::Volume::open(read, offset)?;
        let (files, bitmap) = volume.discover_deleted(read)?;
        let files = files
            .into_iter()
            .map(|file| Candidate {
                path: file.path,
                size: file.size,
                extents: file.extents,
                resident: None,
                source: "dirent",
                ident: format!("cluster:{}", file.first),
                notes: file.notes,
                name_only: file.name_only,
                assumed: file.assumed,
                times: file.times,
                resident_state: "",
                size_recorded: true,
            })
            .collect();
        (
            files,
            Some((
                offset + volume.heap,
                volume.unit,
                volume.units.into(),
                bitmap,
            )),
            (offset, volume.sector),
        )
    };
    let allocation = bitmap
        .as_ref()
        .map(|(origin, unit, units, bits)| recovered::Allocation {
            origin: *origin,
            unit: *unit,
            bits,
            units: *units,
        });
    let mut rows = Vec::new();
    for file in &files {
        let result = verdict::deleted(
            read,
            verdict::DeletedFile {
                name: &file.path,
                size: file.size,
                extents: &file.extents,
                resident_len: file.resident.as_ref().map(|bytes| bytes.len() as u64),
                resident_state: file.resident_state,
                assumed: file.assumed,
                name_only: file.name_only,
            },
            allocation,
        )?;
        let round = |x| format!("{x:.4}").parse().expect("formatted number");
        rows.push(DeletedRow {
            path: file.path.clone(),
            size: file.size_recorded.then_some(file.size),
            located: round(result.located),
            overwritten: round(result.overwritten),
            checks_failed: result.failed.into_iter().map(str::to_owned).collect(),
            status: result.verdict.label().into(),
            source: file.source.into(),
            ident: file.ident.clone(),
            assumed: file.assumed,
            notes: file.notes.clone(),
            block_size: Some(unit),
            extents: report::placement(&file.extents, file.size, base, unit),
            times: file.times.clone(),
        });
    }
    Ok(Inventory {
        kind,
        files,
        rows,
        trustworthy: bitmap.is_some(),
    })
}

fn write_csv(file: File, rows: &[DeletedRow]) -> io::Result<()> {
    let mut file = BufWriter::new(file);
    let header = [
        "path",
        "size",
        "status",
        "located",
        "overwritten",
        "checks_failed",
        "source",
        "id",
        "placement_assumed",
        "notes",
        "block_size",
        "blocks",
        "extents",
        "created",
        "modified",
        "changed",
        "accessed",
        "deleted",
    ];
    report::write_csv(&mut file, [header])?;
    report::write_csv(
        &mut file,
        rows.iter().map(|v| {
            let (blocks, extents) = report::csv_placement(&v.extents);
            [
                v.path.clone(),
                v.size.map_or_else(String::new, |size| size.to_string()),
                v.status.clone(),
                json!(v.located).to_string(),
                json!(v.overwritten).to_string(),
                v.checks_failed.join(";"),
                v.source.clone(),
                v.ident.clone(),
                u8::from(v.assumed).to_string(),
                v.notes.join("; "),
                v.block_size
                    .map_or_else(String::new, |unit| unit.to_string()),
                blocks,
                extents,
                report::csv_time(&v.times, "created"),
                report::csv_time(&v.times, "modified"),
                report::csv_time(&v.times, "changed"),
                report::csv_time(&v.times, "accessed"),
                report::csv_time(&v.times, "deleted"),
            ]
        }),
    )?;
    file.flush()
}

fn counts(rows: &[DeletedRow]) -> String {
    let mut counts: Vec<(&str, usize)> = Vec::new();
    for row in rows {
        let name = if row.status.starts_with("intact (") {
            &row.status
        } else {
            row.status
                .split_once(" (")
                .map_or(row.status.as_str(), |(name, _)| name)
        };
        if let Some((_, n)) = counts.iter_mut().find(|(key, _)| *key == name) {
            *n += 1;
        } else {
            counts.push((name, 1));
        }
    }
    format!(
        "{{{}}}",
        counts
            .into_iter()
            .map(|(name, n)| format!("'{name}': {n}"))
            .collect::<Vec<_>>()
            .join(", ")
    )
}

fn new_or_empty(path: &Path) -> Result<(), Error> {
    if path.exists() {
        if !path.is_dir() || fs::read_dir(path).map_err(failed)?.next().is_some() {
            return Err(Error::usage("output is not a new or empty directory"));
        }
        Ok(())
    } else {
        fs::create_dir_all(path).map_err(failed)
    }
}

fn extract(
    directory: &Path,
    image: &mut impl ByteSource,
    files: Vec<Candidate>,
    rows: &[DeletedRow],
) -> io::Result<usize> {
    fs::create_dir(directory)?;
    let mut files: Vec<_> = files.into_iter().zip(rows).collect();
    files.sort_by(|(a, _), (b, _)| a.path.cmp(&b.path));
    let mut dirs = BTreeMap::new();
    let mut saved = 0;
    let mut buf = Vec::new();
    for (file, row) in files {
        if row.status == "lost" {
            continue;
        }
        let need = file.resident.as_ref().map_or(file.size, |x| x.len() as u64);
        if fs4::available_space(directory)? < need.saturating_add(64 << 20) {
            continue;
        }
        let name = file.path.trim_start_matches('/');
        let fallback = format!("unnamed-{}", row.ident);
        let parts = paths::safe_parts(if name.is_empty() { &fallback } else { name }, "/\\");
        let Some((name, ancestors)) = parts.split_last() else {
            continue;
        };
        let Ok(parent) = paths::parent_directory(directory, ancestors, &mut dirs) else {
            continue;
        };
        let Ok((mut output, _)) = paths::open_new(&parent, name) else {
            continue;
        };
        saved += 1; // Reference counts every reserved destination, including partial writes.
        let _ = if let Some(bytes) = file.resident {
            output.write_all(&bytes)
        } else {
            recovered::copy_extents(&file.extents, file.size, |offset, source, len| {
                if let Some(offset) = offset {
                    output.seek(SeekFrom::Start(offset))?;
                }
                buf.resize(len, 0);
                image.read_at(source, &mut buf)?;
                output.write_all(&buf)
            })
            .and_then(|()| output.set_len(file.size))
        };
    }
    Ok(saved)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Disk(Vec<u8>);

    impl ByteSource for Disk {
        fn len(&self) -> u64 {
            self.0.len() as u64
        }

        fn read_at(&mut self, offset: u64, out: &mut [u8]) -> io::Result<()> {
            out.fill(0);
            if let Some(rest) = self.0.get(offset.min(self.len()) as usize..) {
                let count = out.len().min(rest.len());
                out[..count].copy_from_slice(&rest[..count]);
            }
            Ok(())
        }
    }

    #[test]
    fn a_guest_volume_that_cannot_be_read_is_reported() {
        // An ext superblock that names no blocks per group.
        let mut disk = Disk(vec![0; 1 << 16]);
        disk.0[1024 + 56..1024 + 58].copy_from_slice(&0xef53u16.to_le_bytes());
        let output = tempfile::tempdir().unwrap();
        assert_eq!(
            scan_guest(output.path(), 0, &mut disk, true).unwrap(),
            ["   volume 0x0: implausible ext geometry"]
        );
        assert_eq!(fs::read_dir(output.path()).unwrap().count(), 0);
    }
}
