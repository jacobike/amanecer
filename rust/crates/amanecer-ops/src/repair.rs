// SPDX-License-Identifier: GPL-3.0-or-later
//! Repair damaged VM acquisitions using surviving block tables or guest evidence.

mod structures;
mod vhdx;

use crate::{
    adapter, case, evidence, guest_report, read_only::CapturedStdout, recovery_output, VERSION,
};
use amanecer_adapters::{output_files, relative_name, safety};
use amanecer_fs::recovery_vdi::headerless;
use amanecer_io::{
    vhdx_repair::{self, Examination},
    ByteSource, Format, Image,
};
use amanecer_manifest::{describe_file, write_manifest};
use amanecer_model::{Error, ErrorClass};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    fs::{self, File},
    io::{self, Write},
    path::{Path, PathBuf},
    time::Instant,
};
use time::{format_description::well_known::Rfc3339, OffsetDateTime};

const MIB: u64 = 1 << 20;

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RepairOptions {
    pub container: PathBuf,
    pub output: PathBuf,
    pub format: Option<String>,
    pub extract: bool,
    pub no_guest: bool,
    pub write_container: bool,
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

pub struct RepairResult {
    pub lines: Vec<String>,
    pub error: Option<Error>,
    pub manifest: Option<Value>,
}

fn failure(error: impl std::fmt::Display) -> Error {
    Error::failed(error.to_string())
}

/// The file lines of one guest volume. A volume that cannot be read through this reconstruction
/// is reported and the others still get their files.
fn guest_lines(
    directory: &Path,
    volume: u64,
    view: &mut impl guest_report::GuestView,
    extract: bool,
) -> Result<Vec<String>, Error> {
    let policy = guest_report::Policy {
        extract,
        ..guest_report::Policy::default()
    };
    match guest_report::write(directory, volume, view, policy) {
        Ok(lines) => Ok(lines),
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::InvalidData
                    | io::ErrorKind::Unsupported
                    | io::ErrorKind::UnexpectedEof
            ) =>
        {
            Ok(vec![format!(
                "   guest volume {volume:#x}: not readable from this container alone ({error})"
            )])
        }
        Err(error) => Err(failure(error)),
    }
}

fn canonical(path: &Path) -> Result<PathBuf, Error> {
    case::canonical_candidate(&std::path::absolute(path).map_err(failure)?).map_err(failure)
}

fn overlap(path: &Path, source: &Path) -> Result<(), Error> {
    let (target, evidence) = (canonical(path)?, canonical(source)?);
    if target.starts_with(&evidence) || evidence.starts_with(&target) {
        return Err(Error::usage(format!(
            "output {} overlaps input {}; give a separate location",
            adapter::quoted(path),
            adapter::quoted(source)
        )));
    }
    Ok(())
}

fn nonempty(path: &Path) -> Result<(), Error> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if !metadata.is_dir() => Err(Error::usage(format!(
            "output {} exists and is not a directory",
            adapter::quoted(path)
        ))),
        Ok(_) if fs::read_dir(path).map_err(failure)?.next().is_some() => {
            Err(Error::usage(format!(
                "output {} is not empty; give a new or empty directory",
                adapter::quoted(path)
            )))
        }
        Ok(_) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(failure(error)),
    }
}

#[derive(Serialize)]
struct Damage<'a> {
    structure: &'a str,
    offset: u64,
    length: u64,
    ok: bool,
    entropy: Option<f64>,
    problem: &'a str,
}

#[derive(Serialize)]
struct ExamRecord<'a> {
    findings: Vec<Damage<'a>>,
    block_size: Option<u64>,
    virtual_size: Option<u64>,
    logical_sector: u64,
    bat_offset: Option<u64>,
    bat_length: Option<u64>,
    metadata_offset: Option<u64>,
    region_table_ok: bool,
    absent: Vec<u64>,
    unknown: Vec<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    block_size_source: Option<Option<&'a str>>,
    slot_grid: bool,
}

#[derive(Serialize)]
struct Unconfirmed {
    file_offset: u64,
    length: u64,
}

#[derive(Serialize)]
struct Report<'a, D> {
    tool: &'static str,
    container: &'static str,
    header_host_offset: u64,
    creator: &'static str,
    virtual_size: u64,
    block_size: u64,
    file_size: u64,
    payload_blocks_present: u64,
    payload_blocks_fully_mapped: usize,
    payload_blocks_incomplete: Vec<u64>,
    guest_ntfs_volumes: &'a [u64],
    fragments: Vec<recovery_output::Fragment<'a>>,
    unconfirmed_file_ranges: Vec<Unconfirmed>,
    notes: &'a [String],
    warnings: Vec<String>,
    format_details: D,
    source: &'a Path,
    bat_entries_recovered: &'a BTreeMap<u64, u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    container_rebuild: Option<&'a structures::Plan>,
}

fn examination(ex: &Examination, slot_grid: bool) -> ExamRecord<'_> {
    ExamRecord {
        findings: ex
            .findings
            .iter()
            .map(|finding| Damage {
                structure: &finding.name,
                offset: finding.offset,
                length: finding.length,
                ok: finding.ok,
                entropy: finding.entropy,
                problem: finding.problem,
            })
            .collect(),
        block_size: ex.block_size,
        virtual_size: ex.virtual_size,
        logical_sector: ex.logical_sector,
        bat_offset: ex.bat_offset,
        bat_length: ex.bat_length,
        metadata_offset: ex.metadata_offset,
        region_table_ok: ex.region_table_ok,
        absent: ex.absent.iter().copied().collect(),
        unknown: ex.unknown.iter().copied().collect(),
        block_size_source: ex.block_size_source,
        slot_grid,
    }
}

fn save_report(path: &Path, raw: &impl Serialize) -> io::Result<()> {
    let mut encoded =
        case::ascii_json(&serde_json::to_string_pretty(raw).map_err(io::Error::other)?);
    if cfg!(windows) {
        encoded = encoded.replace('\n', "\r\n");
    }
    File::create_new(path)?.write_all(encoded.as_bytes())
}

fn write_rebuilt(
    plan: &structures::Plan,
    source: &mut Image,
    directory: &Path,
    bat: &BTreeMap<u64, u64>,
    examined: &Examination,
    lines: &mut Vec<String>,
) -> Result<(), Error> {
    plan.write(
        source,
        &directory.join("repaired.vhdx"),
        bat,
        &examined.unknown,
    )
    .map_err(failure)?;
    let changes = [
        ("file identifier", plan.file_identifier),
        ("headers", plan.headers),
        ("region tables", plan.region_tables),
        ("metadata", plan.metadata),
    ]
    .into_iter()
    .filter_map(|(name, status)| status.map(|status| format!("{name} {status}")))
    .collect::<Vec<_>>()
    .join("; ");
    lines.push(format!(
        "   repaired.vhdx: {} BAT entries written back; {}",
        bat.len(),
        changes,
    ));
    Ok(())
}

fn looks_vhdx(source: &mut Image, forced: bool) -> io::Result<bool> {
    let mut prefix = [0; 8];
    source.read_at(0, &mut prefix)?;
    if forced || prefix == *b"vhdxfile" {
        return Ok(true);
    }
    let mut signature = [0; 4];
    for offset in [64 << 10, 128 << 10] {
        source.read_at(offset, &mut signature)?;
        if signature == *b"head" {
            return Ok(true);
        }
    }
    vhdx_repair::find_bat(source.len(), &mut |offset, bytes| {
        source.read_at(offset, bytes)
    })
    .map(|position| position.is_some())
}

impl RepairOptions {
    fn write_generic(
        &self,
        source: &mut Image,
        results: &[headerless::Headerless],
        lines: &mut Vec<String>,
    ) -> Result<(), Error> {
        let path = evidence::normalize(&self.container).map_err(failure)?;
        for (index, result) in results.iter().enumerate() {
            let directory = self.output.join(format!("guest{index:02}"));
            crate::recover_headerless::write_result(
                source,
                result,
                &directory,
                &path,
                !self.no_guest,
                true,
            )
            .map_err(failure)?;
            lines.push(format!(
                "== guest {index}: volumes at {:?}; output {}",
                result.guest_volumes,
                directory.display()
            ));
            lines.extend(result.notes.iter().map(|line| format!("   note: {line}")));
            let mut view = crate::recover_headerless::GuestView {
                guest: result,
                source,
            };
            for &volume in &result.guest_volumes {
                lines.extend(guest_lines(&directory, volume, &mut view, self.extract)?);
            }
        }
        Ok(())
    }

    pub fn run(
        &self,
        argv: &[String],
        json_mode: bool,
        mut warn: impl FnMut(&str),
    ) -> Result<RepairResult, Error> {
        let started = OffsetDateTime::now_utc();
        let clock = Instant::now();
        let location = evidence::normalize(&self.output).map_err(failure)?;
        let log = evidence::normalize(
            &self
                .log
                .clone()
                .unwrap_or_else(|| location.join("amanecer-run.json")),
        )
        .map_err(failure)?;
        let summary = if log.extension().is_some_and(|suffix| suffix == "txt") {
            log.with_extension("txt.txt")
        } else {
            log.with_extension("txt")
        };
        let paths = if self.no_run_summary {
            vec![&log]
        } else {
            vec![&log, &summary]
        };
        for path in &paths {
            if fs::symlink_metadata(path).is_ok() {
                return Err(Error::usage(format!(
                    "output {} already exists; give a new file name",
                    adapter::quoted(path)
                )));
            }
        }
        let mut source = Image::open(&self.container, Format::Auto).map_err(failure)?;
        for path in source.source_paths() {
            overlap(&self.output, path)?;
            for destination in &paths {
                overlap(destination, path)?;
            }
        }
        nonempty(&self.output)?;
        let mut stderr = Vec::new();
        let mut same_device = Vec::new();
        if adapter::same_filesystem(&location, &self.container) {
            let reason = "the output is on the same file system as this input";
            let message = format!(
                "output {} and input {}: {reason}. Writing there can overwrite deleted data that is still recoverable; use a different disk.",
                adapter::quoted(&self.output), adapter::quoted(&self.container),
            );
            if self.strict {
                return Err(Error::usage(message + " (refused because of --strict)"));
            }
            stderr.push(format!("amanecer: warning: {message}"));
            warn(&stderr[0]);
            same_device.push(json!({"input":self.container,"reason":reason}));
        }
        let size = source.len();
        let (mut lines, mut errored, mut ex) = (Vec::new(), None, None);
        let mut generic = Vec::new();
        let mut examined_guests = Vec::new();
        if size == 0 {
            errored = Some(Error {
                class: ErrorClass::NothingFound,
                message: format!("{}: the image is empty (0 bytes)", self.container.display()),
            });
        } else if looks_vhdx(&mut source, self.format.as_deref() == Some("vhdx"))
            .map_err(failure)?
        {
            let examined =
                vhdx_repair::examine(size, &mut |offset, data| source.read_at(offset, data))
                    .map_err(failure)?;
            // Valid BAT entries are fixed pieces; the guest's own anchors place every other block.
            examined_guests =
                vhdx::assemble(self, &mut source, &examined, &mut lines).map_err(failure)?;
            if examined_guests.is_empty() {
                errored = Some(Error {
                    class: ErrorClass::NothingFound,
                    message: "no guest NTFS volume found in the file".into(),
                });
            }
            for finding in examined.findings.iter().filter(|finding| !finding.ok) {
                let entropy = finding
                    .entropy
                    .map_or_else(|| "None".into(), |number| format!("{number:?}"));
                lines.push(format!(
                    "   damaged: {} at {:#x} (+{}): {}; entropy {entropy} bits/byte",
                    finding.name, finding.offset, finding.length, finding.problem
                ));
            }
            ex = Some(examined);
        } else {
            generic = headerless::repair(&mut source).map_err(failure)?;
            for result in &mut generic {
                lines.append(&mut result.messages);
            }
            if generic.is_empty() {
                errored = Some(Error {
                    class: ErrorClass::NothingFound,
                    message: "no guest NTFS volume found in the file".into(),
                });
            }
        }
        let hashes: &[&str] = if self.extra_hashes {
            &["sha256", "md5", "sha1"]
        } else {
            &["sha256"]
        };
        let options = json!({"cmd":"repair","container":self.container,"output":self.output,"format":self.format,
            "extract":self.extract,"no_guest":self.no_guest,"write_container":self.write_container,"log":self.log,
            "strict":self.strict,"extra_hashes":self.extra_hashes,"no_hash_inputs":self.no_hash_inputs,
            "no_run_summary":self.no_run_summary,"verify_stored_hash":self.verify_stored_hash,"scan":self.scan,
            "quarantine_archive":self.quarantine_archive,"read_only_outputs":self.read_only_outputs,
            "debug":false,"json":json_mode});
        let imaging = json!({"image":self.container,"no_hash_inputs":self.no_hash_inputs,"verify_stored_hash":self.verify_stored_hash});
        let (input, _) = case::input_record(
            &mut source,
            imaging.as_object().expect("input options"),
            hashes,
        )
        .map_err(failure)?;
        if size != 0 {
            fs::create_dir_all(&self.output).map_err(failure)?;
        }
        if !generic.is_empty() {
            self.write_generic(&mut source, &generic, &mut lines)?;
        }
        if let Some(examined) = &ex {
            for (index, result) in examined_guests.iter().enumerate() {
                result.write(self, &mut source, examined, index, &mut lines)?;
            }
        }
        if let Some(error) = &errored {
            let line = format!("amanecer: {}", error.message);
            warn(&line);
            stderr.push(line);
        }
        let mut outputs = Vec::new();
        if location.is_dir() {
            for line in safety::inspect(
                &location,
                self.read_only_outputs,
                self.scan,
                self.quarantine_archive,
                json!(same_device),
            )
            .map_err(failure)?
            {
                warn(&line);
                stderr.push(line);
            }
            for path in output_files(&location).map_err(failure)? {
                let mut entry = describe_file(&path, hashes).map_err(failure)?;
                entry["path"] = json!(relative_name(&location, &path));
                outputs.push(entry);
            }
        }
        let stdout = CapturedStdout::new(
            &lines
                .iter()
                .map(|line| format!("{line}\n"))
                .collect::<String>(),
        );
        let code = errored.as_ref().map_or(0, Error::exit_code);
        let deterministic = json!({
            "software":{"amanecer_version":VERSION,"implementation":"rust","native":true,"git_commit":null,
                "platform":format!("{}-{}",std::env::consts::OS,std::env::consts::ARCH),"python":null,"native_extension":null},
            "command":"repair","argv":argv,"options":options,"inputs":[input],
            "output_kind":"dir","output_root":location,"outputs":outputs,"hash_algorithms":hashes,"facts":{},
            "stdout":{"bytes":stdout.bytes,"sha256":stdout.sha256},"stderr":stderr,"warnings":stdout.warnings,
            "errors":errored.iter().map(|error| &error.message).collect::<Vec<_>>(),"exit_code":code,
        });
        let timing = json!({"started_utc":started.format(&Rfc3339).map_err(failure)?,
            "ended_utc":OffsetDateTime::now_utc().format(&Rfc3339).map_err(failure)?,
            "duration_seconds":(clock.elapsed().as_secs_f64()*1000.0).round()/1000.0});
        let manifest = if size != 0 || self.log.is_some() {
            if let Some(parent) = log.parent() {
                fs::create_dir_all(parent).map_err(failure)?;
            }
            let mut file = File::create_new(&log).map_err(failure)?;
            let digest = write_manifest(&mut file, &deterministic, &timing).map_err(failure)?;
            file.sync_all().map_err(failure)?;
            safety::protect(&log, self.read_only_outputs).map_err(failure)?;
            if !self.no_run_summary {
                let mut file = File::create_new(&summary).map_err(failure)?;
                case::write_summary(&mut file, &deterministic, &timing, &digest)
                    .map_err(failure)?;
                safety::protect(&summary, self.read_only_outputs).map_err(failure)?;
            }
            let compact: Vec<_> = outputs.iter().map(|entry| json!({"path":entry["path"],"size":entry["size"],"sha256":entry["sha256"]})).collect();
            Some(
                json!({"path":log,"deterministic_sha256":digest,"output_root":location,"outputs":compact}),
            )
        } else {
            None
        };
        Ok(RepairResult {
            lines,
            error: errored,
            manifest,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The 8 MiB NTFS volume of the fuzz corpus: non-zero sectors, gzip-compressed.
    fn ntfs_volume() -> Vec<u8> {
        let path =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../tests/fuzz/corpus/ntfs.raw.seed");
        let packed = fs::read(path).expect("NTFS seed");
        // gzip: a 10-byte header, the deflate stream, then CRC and length.
        let body = &packed[10..packed.len() - 8];
        let raw =
            amanecer_io::compression::inflate(body, "deflate", 16 << 20, false).expect("gzip seed");
        assert_eq!(&raw[..4], b"AMSP");
        let word = |at: usize| u64::from_le_bytes(raw[at..at + 8].try_into().unwrap()) as usize;
        let mut volume = vec![0; word(4)];
        let mut at = 12;
        while at < raw.len() {
            let offset = word(at);
            let length = u32::from_le_bytes(raw[at + 8..at + 12].try_into().unwrap()) as usize;
            volume[offset..offset + length].copy_from_slice(&raw[at + 12..at + 12 + length]);
            at += 12 + length;
        }
        volume
    }

    /// What is left of a VHDX whose identifier, headers, region tables and metadata are gone:
    /// a BAT at 3 MiB and the payload blocks from 4 MiB on. The entries in `lost` are ciphertext.
    fn damaged(guest: &[u8], lost: &[usize]) -> Vec<u8> {
        let mut file = vec![0; 4 * MIB as usize];
        for block in 0..guest.len() / MIB as usize {
            let entry = if lost.contains(&block) {
                u64::MAX
            } else {
                ((4 + block as u64) * MIB) | 6
            };
            let at = 3 * MIB as usize + block * 8;
            file[at..at + 8].copy_from_slice(&entry.to_le_bytes());
        }
        file.extend_from_slice(guest);
        file
    }

    fn repair(file: &[u8]) -> (tempfile::TempDir, RepairResult) {
        let folder = tempfile::tempdir().unwrap();
        let container = folder.path().join("damaged.vhdx");
        fs::write(&container, file).unwrap();
        let options = RepairOptions {
            container,
            output: folder.path().join("out"),
            format: Some("vhdx".into()),
            extract: true,
            write_container: true,
            ..RepairOptions::default()
        };
        let result = match options.run(&[], false, |_| {}) {
            Ok(result) => result,
            Err(error) => panic!("repair ended: {}", error.message),
        };
        (folder, result)
    }

    #[test]
    fn the_entry_of_the_block_with_the_boot_sector_may_be_the_one_that_failed() {
        let guest = ntfs_volume();
        let (folder, result) = repair(&damaged(&guest, &[0]));
        assert!(result.error.is_none());
        let recovered = folder.path().join("out/guest00");
        assert!(fs::read(recovered.join("guest.raw")).unwrap() == guest);
        let report: Value =
            serde_json::from_slice(&fs::read(recovered.join("report.json")).unwrap()).unwrap();
        assert_eq!(report["container"], "vhdx-repair");
        assert_eq!(report["bat_entries_recovered"], json!({"0": 4 * MIB}));
        assert_eq!(report["format_details"]["examination"]["slot_grid"], true);
        assert!(result
            .lines
            .iter()
            .any(|line| line.starts_with("   repaired.vhdx: 1 BAT entries written back; ")));
        let rebuilt = fs::read(recovered.join("repaired.vhdx")).unwrap();
        let entry = u64::from_le_bytes(rebuilt[3 * MIB as usize..][..8].try_into().unwrap());
        assert_eq!(entry, (4 * MIB) | 6);
        assert!(recovered.join("files-0.csv").is_file());
    }

    #[test]
    fn two_copies_of_mft_record_0_and_two_failed_entries_give_two_guests() {
        let guest = ntfs_volume();
        let mut file = damaged(&guest, &[3, 5]);
        // An older copy of the first block in a slot that no entry names.
        file.extend_from_slice(&guest[..MIB as usize]);
        let (folder, result) = repair(&file);
        assert!(result.error.is_none());
        for name in ["guest00", "guest01"] {
            let recovered = folder.path().join("out").join(name);
            assert!(recovered.join("report.json").is_file(), "{name}");
            assert!(recovered.join("repaired.vhdx").is_file(), "{name}");
            let raw = fs::read(recovered.join("guest.raw")).unwrap();
            assert!(
                raw[..3 * MIB as usize] == guest[..3 * MIB as usize],
                "{name}"
            );
        }
        assert!(!folder.path().join("out/guest02").exists());
    }

    #[test]
    fn a_container_that_cannot_be_rebuilt_does_not_end_the_repair() {
        let guest = ntfs_volume();
        let mut file = damaged(&guest, &[2]);
        // One header survives, and its sequence number cannot be advanced.
        let header = vhdx_repair::rebuild::header(u64::MAX, [1; 16], [2; 16], MIB, MIB as u32);
        file[64 << 10..(64 << 10) + header.len()].copy_from_slice(&header);
        let (folder, result) = repair(&file);
        assert!(result.error.is_none());
        let recovered = folder.path().join("out/guest00");
        assert!(result.lines.contains(
            &"   repaired.vhdx not written: the surviving structures leave no valid block size, disk size or header sequence"
                .to_owned()
        ));
        assert!(!recovered.join("repaired.vhdx").exists());
        assert!(fs::read(recovered.join("guest.raw")).unwrap() == guest);
        let report: Value =
            serde_json::from_slice(&fs::read(recovered.join("report.json")).unwrap()).unwrap();
        assert!(report.get("container_rebuild").is_none());
        assert_eq!(report["bat_entries_recovered"], json!({"2": 6 * MIB}));
    }

    struct Unreadable(io::ErrorKind);

    impl ByteSource for Unreadable {
        fn len(&self) -> u64 {
            8 * MIB
        }

        fn read_at(&mut self, _: u64, out: &mut [u8]) -> io::Result<()> {
            if self.0 == io::ErrorKind::InvalidData {
                // Zeros hold no file system.
                out.fill(0);
                return Ok(());
            }
            Err(io::Error::new(self.0, "the medium failed"))
        }
    }

    impl guest_report::GuestView for Unreadable {
        fn host_ranges(&self, _: u64, length: u64) -> io::Result<Vec<guest_report::HostRange>> {
            Ok(vec![guest_report::HostRange { length, host: None }])
        }

        fn unconfirmed_bytes(&self, _: u64, _: u64) -> io::Result<u64> {
            Ok(0)
        }
    }

    #[test]
    fn a_guest_volume_that_cannot_be_read_is_reported_and_the_others_go_on() {
        let folder = tempfile::tempdir().unwrap();
        let lines = guest_lines(
            folder.path(),
            MIB,
            &mut Unreadable(io::ErrorKind::InvalidData),
            true,
        )
        .unwrap();
        let [line] = lines.as_slice() else {
            panic!("{lines:?}");
        };
        assert!(
            line.starts_with("   guest volume 0x100000: not readable from this container alone ("),
            "{line}"
        );
        assert!(fs::read_dir(folder.path()).unwrap().next().is_none());
        // A failing medium is not a property of one volume.
        let failed = guest_lines(
            folder.path(),
            MIB,
            &mut Unreadable(io::ErrorKind::PermissionDenied),
            true,
        );
        assert!(failed.is_err());
    }
}
