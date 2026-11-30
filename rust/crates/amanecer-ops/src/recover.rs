// SPDX-License-Identifier: GPL-3.0-or-later
//! Standalone container recovery command and run provenance.

use super::{
    adapter, case, guest_report, recover_qcow2, recover_vhd, recover_vhdx, recover_vmdk,
    recovery_output, scan,
    shadow_recovery::{self, ShadowCandidate, ShadowViews},
    UnlockOptions, VERSION,
};
use amanecer_adapters::{output_files, relative_name, safety};
use amanecer_fs::placement::HostHint;
use amanecer_fs::{
    capacity,
    ntfs::host::NtfsHost,
    recovery_host::RecoveryHost,
    recovery_vdi::{self, HostOptions, VdiRecovery},
};
use amanecer_io::{ByteSource, CapacityView, Format, Image};
use amanecer_manifest::{describe_file, digest, write_manifest};
use amanecer_model::{Error, ErrorClass};
use recovery_vdi::chain::{parent_uuid, Chain, GivenVdi, Layer};
use serde::Serialize;
use serde_json::{json, Value};
use std::{
    fmt::Write as _,
    fs::{self, File},
    io::{self, Write},
    num::NonZeroU64,
    path::{self, Path, PathBuf},
    time::Instant,
};
use time::{format_description::well_known::Rfc3339, OffsetDateTime};

#[derive(Serialize, serde::Deserialize)]
#[serde(default)]
pub struct RecoverOptions {
    pub image: PathBuf,
    pub output: PathBuf,
    pub image_format: Option<String>,
    pub format: Option<String>,
    pub capacity: String,
    pub shadows: String,
    pub cluster: u64,
    pub only: Option<u64>,
    pub host_offset: Option<u64>,
    pub parent: Option<Vec<PathBuf>>,
    pub snapshot: Option<String>,
    pub passphrase_file: Option<PathBuf>,
    #[serde(skip)]
    pub unlock: UnlockOptions,
    pub no_host_fs: bool,
    pub headerless: bool,
    pub no_headerless: bool,
    /// Candidates of the current format that could not be interpreted, awaiting their reports.
    #[serde(skip)]
    #[doc(hidden)]
    pub unreadable: std::cell::RefCell<Vec<(String, u64, &'static str)>>,
    pub no_chain: bool,
    pub no_mft_hint: bool,
    pub no_log_replay: bool,
    pub include_live: bool,
    pub no_guest: bool,
    pub extract: bool,
    pub deleted: bool,
    pub carve: bool,
    pub verbose: bool,
    pub log: Option<PathBuf>,
    pub extra_hashes: bool,
    pub no_hash_inputs: bool,
    pub no_run_summary: bool,
    pub verify_stored_hash: bool,
    pub strict: bool,
    pub scan: bool,
    pub quarantine_archive: bool,
    pub read_only_outputs: bool,
}

impl Default for RecoverOptions {
    fn default() -> Self {
        Self {
            image: PathBuf::new(),
            output: PathBuf::new(),
            image_format: None,
            format: None,
            capacity: "auto".into(),
            shadows: "auto".into(),
            cluster: 4096,
            only: None,
            host_offset: None,
            parent: None,
            snapshot: None,
            passphrase_file: None,
            unlock: UnlockOptions::default(),
            no_host_fs: false,
            headerless: false,
            no_headerless: false,
            unreadable: Default::default(),
            no_chain: false,
            no_mft_hint: false,
            no_log_replay: false,
            include_live: false,
            no_guest: false,
            extract: false,
            deleted: false,
            carve: false,
            verbose: false,
            log: None,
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

pub struct RecoverResult {
    pub lines: Vec<String>,
    pub stdout: String,
    pub manifest: Value,
    pub error: Option<Error>,
}

struct Run<'a> {
    options: &'a RecoverOptions,
    output: PathBuf,
    log: PathBuf,
    summary: PathBuf,
    started: OffsetDateTime,
    clock: Instant,
    stderr: Vec<String>,
    same_device: Vec<Value>,
    inputs: Vec<Value>,
}

struct RecoveredVdi {
    label: String,
    anchor: u64,
    recovery: VdiRecovery,
    hints: Vec<HostHint>,
}

struct ParentVdi {
    label: String,
    vdi: GivenVdi,
}

struct Assembly {
    recovered: Vec<RecoveredVdi>,
    parents: Vec<ParentVdi>,
    pub(super) stdout: String,
    pub(super) chain_messages: String,
}

enum Prepared {
    Vhdx(recover_vhdx::Assembly),
    Vhd(recover_vhd::Assembly),
    Vmdk(recover_vmdk::Plan),
    Qcow2(recover_qcow2::Plan),
    Vdi(Assembly),
}

impl Prepared {
    fn discovery_messages(&mut self) -> &mut String {
        match self {
            Self::Vhdx(assembly) => &mut assembly.stdout,
            Self::Vhd(assembly) => &mut assembly.stdout,
            Self::Vmdk(plan) => &mut plan.stdout,
            Self::Qcow2(plan) => &mut plan.stdout,
            Self::Vdi(assembly) => &mut assembly.stdout,
        }
    }

    fn chain_messages(&self) -> &str {
        match self {
            Self::Vhdx(assembly) => &assembly.chain_messages,
            Self::Vhd(assembly) => &assembly.chain_messages,
            Self::Vdi(assembly) => &assembly.chain_messages,
            Self::Vmdk(plan) => &plan.chain_messages,
            Self::Qcow2(plan) => &plan.chain_messages,
        }
    }

    fn format(&self) -> &'static str {
        match self {
            Self::Vhdx(_) => "vhdx",
            Self::Vhd(_) => "vhd",
            Self::Vmdk(_) => "vmdk",
            Self::Qcow2(_) => "qcow2",
            Self::Vdi(_) => "vdi",
        }
    }

    fn append_acquired<'a>(&'a self, entries: &mut Vec<recover_qcow2::Acquired<'a>>) {
        match self {
            Self::Vhdx(assembly) => assembly.append_acquired(entries),
            Self::Vhd(assembly) => assembly.append_acquired(entries),
            Self::Vmdk(plan) => plan.append_acquired(entries),
            Self::Qcow2(_) => {}
            Self::Vdi(assembly) => {
                entries.extend(
                    assembly
                        .recovered
                        .iter()
                        .map(|entry| recover_qcow2::Acquired {
                            label: &entry.label,
                            offset: entry.recovery.header,
                            hints: &entry.hints,
                            layer: amanecer_fs::recovery_vdi::backing::Layer::Vdi(&entry.recovery),
                        }),
                )
            }
        }
    }
}

fn prepared_at(
    plans: &mut [Prepared],
    index: usize,
    no_chain: bool,
) -> (&mut Prepared, recover_qcow2::AcquiredPool<'_>) {
    let (before, remaining) = plans.split_at_mut(index);
    let (plan, after) = remaining
        .split_first_mut()
        .expect("valid prepared-plan index");
    let mut acquired = recover_qcow2::AcquiredPool::default();
    if !no_chain && matches!(plan, Prepared::Qcow2(_)) {
        for sibling in before {
            sibling.append_acquired(&mut acquired.entries);
        }
        acquired.before = acquired.entries.len();
        for sibling in after {
            sibling.append_acquired(&mut acquired.entries);
        }
    }
    (plan, acquired)
}

impl RecoverOptions {
    pub fn run(
        &self,
        argv: &[String],
        json_mode: bool,
        mut warn: impl FnMut(&str),
    ) -> Result<RecoverResult, Error> {
        if self.cluster == 0 {
            return Err(Error::usage("recover requires a positive cluster size"));
        }
        if !matches!(self.shadows.as_str(), "auto" | "none") {
            return Err(Error::usage("--shadows must be auto or none"));
        }
        let storage = self.image_format.as_deref().unwrap_or("auto");
        let format = Format::parse(storage)
            .ok_or_else(|| Error::usage(format!("unknown image format {storage}")))?;
        let mut image = Image::open(&self.image, format).map_err(failed)?;
        if image.is_empty() {
            return Err(nothing(format!(
                "{}: the image is empty (0 bytes)",
                self.image.display()
            )));
        }
        let mut run = Run::begin(self, &mut image, json_mode, &mut warn)?;
        if let Some(unlock) = self.unlock.load()? {
            image = unlock
                .open(image, |note| {
                    warn(note);
                    run.stderr.push(note.to_owned());
                })
                .map_err(|error| Error::usage(error.to_string()))?;
        }
        let host = self.host(&mut image)?;
        let mut stdout = self.apply_capacity(&mut image)?;
        let kinds = self.select_formats(&mut image)?;
        if self.format.is_some() && !kinds.contains(&"qcow2") && self.passphrase_file.is_some() {
            return Err(Error::usage("--passphrase-file requires QCOW2 evidence"));
        }
        let shadows = if self.shadows == "auto" {
            host.as_ref()
                .and_then(RecoveryHost::as_ntfs)
                .map(|host| ShadowViews::open(&mut image, host))
                .transpose()?
                .unwrap_or_default()
        } else {
            ShadowViews::default()
        };
        check_output(&run.output)?;
        if kinds.len() > 1 && self.parent.is_some() {
            return Err(Error::usage(
                "recovering multiple formats with explicit parents requires --format",
            ));
        }
        let mut plans = Vec::new();
        stdout.push_str(&RecoveryHost::banner(host.as_ref(), self.cluster));
        if self.parent.as_ref().is_none_or(Vec::is_empty) {
            shadow_recovery::write_count(&shadows, &mut stdout);
        }
        for &kind in &kinds {
            let mut plan = self.prepare(kind, &mut image, host.as_ref(), &shadows)?;
            stdout.push_str(&std::mem::take(plan.discovery_messages()));
            plans.push(plan);
        }
        if let Some(index) = plans
            .iter()
            .position(|plan| matches!(plan, Prepared::Qcow2(_)))
        {
            let (plan, acquired) = prepared_at(&mut plans, index, self.no_chain);
            let Prepared::Qcow2(plan) = plan else {
                unreachable!("QCOW2 plan selected above");
            };
            plan.finalize(&mut image, self, host.as_ref(), &acquired)?;
        }
        for plan in &plans {
            stdout.push_str(plan.chain_messages());
        }
        fs::create_dir_all(&run.output).map_err(failed)?;
        let mut containers = Vec::new();
        for index in 0..plans.len() {
            let (plan, acquired) = prepared_at(&mut plans, index, self.no_chain);
            let (mut results, messages) =
                self.write_prepared(&mut image, &run.output, plan, &acquired)?;
            stdout.push_str(&messages);
            let unread = self.write_unreadable(&run.output, plan.format(), None, &mut stdout)?;
            if !unread.is_empty() {
                results.extend(unread);
                results.sort_by_key(|entry| entry.header);
            }
            containers.extend(results);
        }
        if let Some(host) = host.as_ref().and_then(RecoveryHost::as_ntfs) {
            self.write_shadows(
                &mut image,
                host,
                &shadows,
                &run.output,
                &mut containers,
                &mut stdout,
            )?;
        }
        let headerless = if self.headerless || (containers.is_empty() && !self.no_headerless) {
            super::recover_headerless::append(
                self,
                &mut image,
                host.as_ref(),
                &run.output,
                &mut stdout,
            )?
        } else {
            Vec::new()
        };
        let summary: Vec<_> = containers
            .iter()
            .map(Summary::Container)
            .chain(headerless.iter().map(Summary::Headerless))
            .collect();
        let mut summary_file = File::create_new(run.output.join("summary.json")).map_err(failed)?;
        let summary_text = serde_json::to_string_pretty(&summary).map_err(failed)?;
        summary_file
            .write_all(case::ascii_json(&summary_text).as_bytes())
            .map_err(failed)?;
        drop(summary_file);
        let error = summary
            .is_empty()
            .then(|| nothing("no container or guest volume found"));
        run.finish(argv, json_mode, stdout, error, warn)
    }

    /// `None` for a candidate that cannot be interpreted, which is queued for its report.
    pub(super) fn readable<T>(
        &self,
        result: io::Result<T>,
        label: &str,
        header: u64,
    ) -> Result<Option<T>, Error> {
        let error = match result {
            Ok(value) => return Ok(Some(value)),
            Err(error) => error,
        };
        let reason = match recovery_vdi::unreadable_reason(&error) {
            Some(reason) => reason,
            // The candidate's own metadata could not be worked with at a later stage.
            None if matches!(
                error.kind(),
                io::ErrorKind::InvalidData
                    | io::ErrorKind::UnexpectedEof
                    | io::ErrorKind::Unsupported
            ) =>
            {
                "cannot interpret container metadata"
            }
            None => return Err(failed(error)),
        };
        self.unreadable
            .borrow_mut()
            .push((label.to_owned(), header, reason));
        Ok(None)
    }

    /// The same for a shadow-copy candidate, whose caller writes the report on any early return.
    pub(super) fn require_readable<T>(
        &self,
        result: io::Result<T>,
        label: &str,
        header: u64,
    ) -> Result<T, Error> {
        self.readable(result, label, header)?
            .ok_or_else(|| Error::failed("cannot interpret container metadata"))
    }

    /// `shadow`: the store, its index and the note of a candidate read through a shadow copy,
    /// whose heading is already written.
    fn write_unreadable(
        &self,
        root: &Path,
        format: &'static str,
        shadow: Option<(&recovery_output::StoreReport, usize, &str)>,
        stdout: &mut String,
    ) -> Result<Vec<SummaryEntry>, Error> {
        let source = path::absolute(&self.image).map_err(failed)?;
        let pending = std::mem::take(&mut *self.unreadable.borrow_mut());
        let mut entries = Vec::new();
        for (label, header, reason) in pending {
            let mut notes = vec![format!("{reason}; nothing assembled")];
            notes.extend(shadow.map(|(_, _, note)| note.to_owned()));
            recovery_output::write_unreadable(
                &root.join(&label),
                header,
                reason,
                &notes,
                &source,
                shadow.map(|(store, _, _)| store),
            )
            .map_err(failed)?;
            let dir = self.output.join(&label);
            if shadow.is_some() {
                writeln!(stdout, "   guest volumes at []; output {}", dir.display())
            } else {
                writeln!(
                    stdout,
                    "\n== {label}: guest volumes at []; output {}",
                    dir.display()
                )
            }
            .expect("writing to a string");
            for note in &notes {
                writeln!(stdout, "   note: {note}").expect("writing to a string");
            }
            entries.push(SummaryEntry {
                format,
                report: dir.join("report.json"),
                dir,
                header,
                shadow_copy: shadow.map(|(_, index, _)| index),
                shadow_created: shadow.map(|(store, _, _)| store.creation.clone()),
                payload_blocks_present: 0,
                payload_blocks_fully_mapped: 0,
                log_replay: None,
                chain: None,
            });
        }
        Ok(entries)
    }

    fn select_formats<'a>(&'a self, image: &mut Image) -> Result<Vec<&'a str>, Error> {
        if let Some(kind) = self.format.as_deref() {
            if matches!(kind, "vdi" | "vhd" | "vhdx" | "vmdk" | "qcow2") {
                return Ok(vec![kind]);
            }
            return Err(Error::usage(format!("unknown container format {kind}")));
        }
        let mut selected = Vec::new();
        for hit in scan::scan_hits(image, None).map_err(failed)? {
            if self.only.is_none_or(|offset| offset == hit.offset)
                && !selected.contains(&hit.format)
            {
                selected.push(hit.format);
            }
        }
        if selected.is_empty() {
            selected.push("vdi");
        }
        Ok(selected)
    }

    fn prepare(
        &self,
        kind: &str,
        image: &mut Image,
        host: Option<&RecoveryHost>,
        shadows: &ShadowViews,
    ) -> Result<Prepared, Error> {
        match kind {
            "vhdx" => recover_vhdx::reassemble_with_shadows(self, image, host, shadows)
                .map(Prepared::Vhdx),
            "vhd" => {
                recover_vhd::reassemble_with_shadows(self, image, host, shadows).map(Prepared::Vhd)
            }
            "vmdk" => recover_vmdk::prepare_with_parents(
                image,
                recover_vmdk::Options {
                    recover: self,
                    only: self.only,
                    host,
                    cluster: self.cluster,
                    include_live: self.include_live,
                    no_mft_hint: self.no_mft_hint,
                },
                self.parent.as_deref().unwrap_or_default(),
                self.no_chain,
                shadows,
            )
            .map(Prepared::Vmdk),
            "qcow2" => recover_qcow2::prepare(
                image,
                recover_qcow2::Options {
                    recover: self,
                    only: self.only,
                    snapshot: self.snapshot.as_deref(),
                    parents: self.parent.as_deref().unwrap_or_default(),
                    passphrase_file: self.passphrase_file.as_deref(),
                    cluster: self.cluster,
                    host,
                    no_mft_hint: self.no_mft_hint,
                    include_live: self.include_live,
                },
                shadows,
            )
            .map(Prepared::Qcow2),
            "vdi" => self.reassemble(image, host, shadows).map(Prepared::Vdi),
            _ => unreachable!("validated recovery format"),
        }
    }

    fn write_prepared(
        &self,
        image: &mut Image,
        output: &Path,
        plan: &mut Prepared,
        acquired: &recover_qcow2::AcquiredPool<'_>,
    ) -> Result<(Vec<SummaryEntry>, String), Error> {
        match plan {
            Prepared::Vhdx(assembly) => recover_vhdx::write_results(self, image, output, assembly),
            Prepared::Vhd(assembly) => recover_vhd::write_results(self, image, output, assembly),
            Prepared::Vmdk(plan) => {
                let source = path::absolute(&self.image).map_err(failed)?;
                plan.write(
                    image,
                    recover_vmdk::Output {
                        root: output,
                        argument_dir: &self.output,
                        source: &source,
                        guest_raw: !self.no_guest,
                        extract: self.extract,
                        deleted: self.deleted,
                        carve: self.carve,
                    },
                )
            }
            Prepared::Qcow2(plan) => {
                let source = path::absolute(&self.image).map_err(failed)?;
                plan.write(image, output, &self.output, &source, self, acquired)
            }
            Prepared::Vdi(assembly) => self.write_results(image, output, assembly),
        }
    }

    fn manifest_options(&self, json_mode: bool) -> Value {
        let mut options = json!(self);
        let fixed = json!({"cmd":"recover","debug":false,"json":json_mode,
            "image_format":self.image_format.as_deref().unwrap_or("auto")});
        let entries = options.as_object_mut().expect("recovery options");
        entries.extend(fixed.as_object().expect("fixed options").clone());
        entries.extend(
            self.unlock
                .options()
                .as_object()
                .expect("unlock options")
                .clone(),
        );
        options
    }

    fn hashes(&self) -> &'static [&'static str] {
        if self.extra_hashes {
            &["sha256", "md5", "sha1"]
        } else {
            &["sha256"]
        }
    }

    fn host(&self, image: &mut Image) -> Result<Option<RecoveryHost>, Error> {
        if self.no_host_fs {
            return Ok(None);
        }
        RecoveryHost::open(image, self.host_offset).map_err(failed)
    }

    fn apply_capacity(&self, image: &mut Image) -> Result<String, Error> {
        let (capacity, mode, evidence) = match self.capacity.as_str() {
            "none" => return Ok(String::new()),
            "auto" => {
                let report = if self.no_host_fs {
                    capacity::detect(image.len(), &[], 64 * 1024, 512, &mut |offset, bytes| {
                        image.read_at(offset, bytes)
                    })
                } else {
                    let offset = self
                        .host_offset
                        .map(i64::try_from)
                        .transpose()
                        .map_err(failed)?;
                    capacity::detect_host(image, offset)
                }
                .map_err(failed)?;
                let Some(size) = report.real_capacity else {
                    return Ok(String::new());
                };
                (
                    NonZeroU64::new(size).ok_or_else(|| failed("zero detected capacity"))?,
                    report.mode,
                    report.evidence.join(" "),
                )
            }
            setting => {
                let (mode, size) = setting.rsplit_once(':').unwrap_or(("discard", setting));
                if !matches!(mode, "discard" | "wrap") {
                    return Err(Error::usage("--capacity mode must be discard or wrap"));
                }
                (
                    parse_capacity_size(size)?,
                    mode,
                    "set on the command line".to_owned(),
                )
            }
        };
        let stdout = format!(
            "counterfeit capacity ({mode}): only the first {:.0} MiB of {:.0} MiB are stored. {evidence}\n",
            capacity.get() as f64 / (1 << 20) as f64,
            image.len() as f64 / (1 << 20) as f64,
        );
        image.set_capacity_view(CapacityView {
            bytes: capacity,
            wrap: mode == "wrap",
        });
        Ok(stdout)
    }

    fn reassemble(
        &self,
        image: &mut Image,
        host: Option<&RecoveryHost>,
        shadows: &ShadowViews,
    ) -> Result<Assembly, Error> {
        let anchors = scan::vdi_anchors(image).map_err(failed)?;
        let mut candidates = host
            .map(|host| {
                host.candidates(
                    image,
                    anchors
                        .iter()
                        .copied()
                        .filter(|offset| self.only.is_none_or(|selected| selected == *offset)),
                    !self.no_mft_hint,
                )
            })
            .transpose()
            .map_err(failed)?
            .unwrap_or_default();
        let cluster = host.map_or(self.cluster, RecoveryHost::cluster);
        let mut stdout = String::new();
        let mut parents = Vec::new();
        for path in self.parent.iter().flatten() {
            if let Some(vdi) = GivenVdi::open(path).map_err(failed)? {
                let uuid = &vdi.recovery.layout.uuid_create;
                let identifiers = if uuid.is_empty() {
                    "{}".into()
                } else {
                    format!("{{'vdi_uuid': '{uuid}'}}")
                };
                writeln!(
                    &mut stdout,
                    "parent file {}: vdi, ids {identifiers}",
                    path.display()
                )
                .expect("writing to a string");
                parents.push(ParentVdi {
                    label: format!("given:{}", path.display()),
                    vdi,
                });
            } else {
                writeln!(
                    &mut stdout,
                    "--parent {}: not a container file amanecer can read; ignored",
                    path.display()
                )
                .expect("writing to a string");
            }
        }
        if self
            .parent
            .as_ref()
            .is_some_and(|parents| !parents.is_empty())
        {
            shadow_recovery::write_count(shadows, &mut stdout);
        }
        let mut older = if self.no_mft_hint {
            Vec::new()
        } else {
            shadows.older_hints(image, &anchors)?
        };
        let mut recovered = Vec::new();
        for (index, offset) in anchors.into_iter().enumerate() {
            if self.only.is_some_and(|selected| selected != offset) {
                continue;
            }
            let mut candidate = candidates.remove(&offset).unwrap_or_default();
            write!(
                &mut stdout,
                "\n== vdi #{index} at host {:.3} MiB",
                offset as f64 / (1 << 20) as f64
            )
            .expect("writing to a string");
            if candidate.live && !self.include_live {
                stdout.push_str(
                    ": a live (allocated) file; skipped (--include-live to process it)\n",
                );
                continue;
            }
            stdout.push('\n');
            for (index, snapshot) in older.iter_mut().enumerate() {
                if let Some(earlier) = snapshot
                    .remove(&offset)
                    .filter(|record| !record.hints.is_empty())
                {
                    writeln!(&mut stdout, "   shadow copy {index}: an older host file-system record of this file starts at the header").expect("writing to a string");
                    candidate.hints.extend(earlier.hints);
                }
            }
            let result = recovery_vdi::reconstruct_with(
                image,
                offset,
                HostOptions {
                    free: host.map_or(&[], RecoveryHost::free),
                    limit: host.and_then(RecoveryHost::limit),
                    hints: &candidate.hints,
                    cluster,
                },
            );
            let Some(result) =
                self.readable(result, &format!("vdi{index:02}_{offset:x}"), offset)?
            else {
                continue;
            };
            for message in &result.messages {
                writeln!(&mut stdout, "{message}").expect("writing to a string");
            }
            recovered.push(RecoveredVdi {
                anchor: offset,
                label: format!("vdi{index:02}_{offset:x}"),
                recovery: result,
                hints: candidate.hints,
            });
        }
        let mut chain_messages = String::new();
        if !self.no_chain {
            for i in 0..recovered.len() {
                if let Some(rebuilt) = reassemble_child(
                    image,
                    host,
                    cluster,
                    &recovered,
                    &parents,
                    i,
                    &mut chain_messages,
                )? {
                    recovered[i].recovery = rebuilt;
                }
            }
        }
        Ok(Assembly {
            recovered,
            parents,
            stdout,
            chain_messages,
        })
    }

    fn write_results(
        &self,
        image: &mut Image,
        root: &Path,
        assembly: &mut Assembly,
    ) -> Result<(Vec<SummaryEntry>, String), Error> {
        let Assembly {
            recovered,
            parents,
            stdout,
            ..
        } = assembly;
        let mut stdout = std::mem::take(stdout);
        let source = path::absolute(&self.image).map_err(failed)?;
        let mut summaries = Vec::new();
        let pool = chain_pool(recovered, parents);
        for item in recovered.iter() {
            let (label, recovery) = (&item.label, &item.recovery);
            let output = root.join(label);
            let argument_dir = self.output.join(label);
            let summary = write_vdi(image, recovery, &output, &source, !self.no_guest, None)?;
            writeln!(
                &mut stdout,
                "\n== {label}: guest volumes at {:?}; output {}",
                recovery.guest_volumes,
                argument_dir.display()
            )
            .expect("writing to a string");
            for note in &recovery.notes {
                writeln!(&mut stdout, "   note: {note}").expect("writing to a string");
            }
            let chain = (!self.no_chain && parent_uuid(&recovery.layout).is_some())
                .then(|| Chain::build(Layer::recovered(recovery, label), &pool));
            let mut view = VdiView { recovery, image };
            if chain.as_ref().is_some_and(|chain| chain.layers.len() > 1) {
                stdout.push_str(
                    "   (a differencing disk: guest files are listed for the merged chain below)\n",
                );
            } else {
                self.guest_outputs(
                    &argument_dir,
                    &recovery.guest_volumes,
                    &mut view,
                    &mut stdout,
                )?;
            }
            let mut chain_summary = None;
            if let Some(chain) = chain {
                let chain_dir = self.output.join(format!("chain-{label}"));
                let options = super::recover_chain::Options {
                    output: &root.join(format!("chain-{label}")),
                    argument_dir: &chain_dir,
                    source_image: &source,
                    guest_raw: !self.no_guest,
                    extract: self.extract,
                    deleted: self.deleted,
                    carve: self.carve,
                };
                for line in super::recover_chain::write(&chain, image, options).map_err(failed)? {
                    writeln!(&mut stdout, "{line}").expect("writing to a string");
                }
                chain_summary = Some(SummaryChain {
                    dir: chain_dir,
                    layers: chain
                        .layers
                        .iter()
                        .map(|layer| layer.label.into())
                        .collect(),
                });
            }
            summaries.push(SummaryEntry {
                format: "vdi",
                dir: argument_dir.clone(),
                header: item.anchor,
                shadow_copy: None,
                shadow_created: None,
                report: argument_dir.join("report.json"),
                payload_blocks_present: summary.payload_blocks_present,
                payload_blocks_fully_mapped: summary.payload_blocks_fully_mapped,
                log_replay: None,
                chain: chain_summary,
            });
        }
        Ok((summaries, stdout))
    }

    pub(super) fn guest_outputs(
        &self,
        dir: &Path,
        volumes: &[u64],
        view: &mut impl guest_report::GuestView,
        stdout: &mut String,
    ) -> Result<(), Error> {
        let mut append = |lines: Vec<String>| {
            for line in lines {
                writeln!(stdout, "{line}").expect("writing to a string");
            }
        };
        let policy = guest_report::Policy {
            extract: self.extract,
            ..Default::default()
        };
        for &offset in volumes {
            match guest_report::write(dir, offset, view, policy) {
                Ok(lines) => append(lines),
                // A volume that cannot be listed through this container is passed over.
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::InvalidData
                            | io::ErrorKind::UnexpectedEof
                            | io::ErrorKind::Unsupported
                    ) =>
                {
                    append(vec![format!(
                        "   guest volume {offset:#x}: not readable from this container alone ({error})"
                    )]);
                    continue;
                }
                Err(error) => return Err(failed(error)),
            }
            if self.deleted {
                append(
                    guest_report::write_deleted(dir, offset, view, self.extract).map_err(failed)?,
                );
            }
            if self.carve {
                append(guest_report::write_carved(dir, offset, view).map_err(failed)?);
            }
        }
        Ok(())
    }

    fn write_shadows(
        &self,
        image: &mut Image,
        host: &NtfsHost,
        shadows: &ShadowViews,
        root: &Path,
        summaries: &mut Vec<SummaryEntry>,
        stdout: &mut String,
    ) -> Result<(), Error> {
        let kinds: &[&str] = match self.format.as_deref() {
            Some("vdi") => &["vdi"],
            Some("vhd") => &["vhd"],
            Some("vhdx") => &["vhdx"],
            Some("vmdk") => &["vmdk"],
            Some("qcow2") => &["qcow2"],
            None => &["vhdx", "vhd", "vmdk", "qcow2", "vdi"],
            _ => return Ok(()),
        };
        let source = path::absolute(&self.image).map_err(failed)?;
        shadows.visit(image, host, kinds, self.only, |item, image| {
            let (format, store) = (item.format, item.store.clone());
            let (index, note) = (item.shadow_index, item.note());
            let summary = match item.format {
                "vdi" => self.write_vdi_shadow(image, item, root, &source, stdout),
                "vhd" => recover_vhd::write_shadow(self, image, item, root, &source, stdout),
                "vhdx" => recover_vhdx::write_shadow(self, image, item, root, &source, stdout),
                "qcow2" => recover_qcow2::write_shadow(self, image, item, root, &source, stdout),
                "vmdk" => recover_vmdk::write_shadow(self, image, item, root, &source, stdout),
                _ => unreachable!("formats with shadow-copy recovery"),
            };
            if self.unreadable.borrow().is_empty() {
                summaries.push(summary?);
            } else {
                let shadow = Some((&store, index, note.as_str()));
                summaries.extend(self.write_unreadable(root, format, shadow, stdout)?);
            }
            Ok(())
        })
    }

    fn write_vdi_shadow(
        &self,
        image: &mut impl ByteSource,
        item: ShadowCandidate<'_>,
        root: &Path,
        source: &Path,
        stdout: &mut String,
    ) -> Result<SummaryEntry, Error> {
        writeln!(stdout, "{}", item.heading()).expect("writing to a string");
        let recovery = recovery_vdi::reconstruct_with(image, item.offset, item.host_options());
        let mut recovery = self.require_readable(recovery, &item.label(), item.offset)?;
        for message in &recovery.messages {
            writeln!(stdout, "{message}").expect("writing to a string");
        }
        recovery.notes.push(item.note());
        let label = item.label();
        let dir = self.output.join(&label);
        let report = write_vdi(
            image,
            &recovery,
            &root.join(label),
            source,
            !self.no_guest,
            Some(&item.store),
        )?;
        writeln!(
            stdout,
            "   guest volumes at {:?}; output {}",
            recovery.guest_volumes,
            dir.display()
        )
        .expect("writing to a string");
        for note in &recovery.notes {
            writeln!(stdout, "   note: {note}").expect("writing to a string");
        }
        let mut view = VdiView {
            recovery: &recovery,
            image,
        };
        self.guest_outputs(&dir, &recovery.guest_volumes, &mut view, stdout)?;
        Ok(SummaryEntry {
            format: "vdi",
            dir: dir.clone(),
            header: recovery.header,
            shadow_copy: Some(item.shadow_index),
            shadow_created: Some(item.store.creation),
            report: dir.join("report.json"),
            payload_blocks_present: report.payload_blocks_present,
            payload_blocks_fully_mapped: report.payload_blocks_fully_mapped,
            log_replay: None,
            chain: None,
        })
    }
}

impl<'a> Run<'a> {
    fn begin(
        options: &'a RecoverOptions,
        image: &mut Image,
        json_mode: bool,
        warn: &mut impl FnMut(&str),
    ) -> Result<Self, Error> {
        let started = OffsetDateTime::now_utc();
        let clock = Instant::now();
        let output = path::absolute(&options.output).map_err(failed)?;
        let log = options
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
        let mut locations = vec![&output, &log];
        if !options.no_run_summary {
            locations.push(&summary);
        }
        let locations = locations
            .into_iter()
            .map(|location| case::canonical_candidate(location))
            .collect::<io::Result<Vec<_>>>()
            .map_err(failed)?;
        for source in image
            .source_paths()
            .chain(options.parent.iter().flatten().map(PathBuf::as_path))
        {
            let source = case::canonical_candidate(&path::absolute(source).map_err(failed)?)
                .map_err(failed)?;
            if locations
                .iter()
                .any(|location| location.starts_with(&source) || source.starts_with(location))
            {
                return Err(Error::usage(format!(
                    "output {} overlaps input {}; give a separate location",
                    adapter::quoted(&options.output),
                    adapter::quoted(&source)
                )));
            }
        }
        check_output(&output)?;
        if fs::symlink_metadata(&log).is_ok()
            || (!options.no_run_summary && fs::symlink_metadata(&summary).is_ok())
        {
            return Err(Error::usage("run manifest or summary already exists"));
        }
        let mut stderr = Vec::new();
        let mut same_device = Vec::new();
        for path in std::iter::once(&options.image)
            .chain(options.parent.iter().flatten())
            .filter(|path| adapter::same_filesystem(&output, path))
        {
            let reason = "the output is on the same file system as this input";
            let message = format!("output {} and input {}: {reason}. Writing there can overwrite deleted data that is still recoverable; use a different disk.", scan::repr(&options.output.to_string_lossy()), scan::repr(&path.to_string_lossy()));
            if options.strict {
                return Err(Error::usage(message + " (refused because of --strict)"));
            }
            let line = format!("amanecer: warning: {message}");
            warn(&line);
            stderr.push(line);
            same_device.push(json!({"input":path,"reason":reason}));
        }
        let run_options = options.manifest_options(json_mode);
        let (input, _) = case::input_record(
            image,
            run_options.as_object().expect("recovery options object"),
            options.hashes(),
        )
        .map_err(failed)?;
        let mut inputs = vec![input];
        let input_format = Format::parse(options.image_format.as_deref().unwrap_or("auto"))
            .expect("image format was validated");
        for parent in options.parent.iter().flatten() {
            let mut source = Image::open(parent, input_format).map_err(failed)?;
            for segment in source.source_paths() {
                let segment = case::canonical_candidate(&path::absolute(segment).map_err(failed)?)
                    .map_err(failed)?;
                if locations
                    .iter()
                    .any(|location| location.starts_with(&segment) || segment.starts_with(location))
                {
                    return Err(Error::usage(format!(
                        "output {} overlaps input {}; give a separate location",
                        adapter::quoted(&options.output),
                        adapter::quoted(&segment)
                    )));
                }
            }
            let mut args = run_options
                .as_object()
                .expect("recovery options object")
                .clone();
            args.insert("image".into(), json!(parent));
            inputs.push(
                case::input_record(&mut source, &args, options.hashes())
                    .map_err(failed)?
                    .0,
            );
        }
        Ok(Self {
            options,
            output,
            log,
            summary,
            started,
            clock,
            stderr,
            same_device,
            inputs,
        })
    }

    fn finish(
        mut self,
        argv: &[String],
        json_mode: bool,
        stdout: String,
        error: Option<Error>,
        mut warn: impl FnMut(&str),
    ) -> Result<RecoverResult, Error> {
        if let Some(error) = &error {
            let line = format!("amanecer: {}", error.message);
            warn(&line);
            self.stderr.push(line);
        }
        let options = self.options;
        for line in safety::inspect(
            &self.output,
            options.read_only_outputs,
            options.scan,
            options.quarantine_archive,
            json!(self.same_device),
        )
        .map_err(failed)?
        {
            warn(&line);
            self.stderr.push(line);
        }
        let records = output_files(&self.output)
            .map_err(failed)?
            .into_iter()
            .filter(|path| path != &self.log && path != &self.summary)
            .map(|path| {
                let mut record = describe_file(&path, options.hashes())?;
                record["path"] = json!(relative_name(&self.output, &path));
                Ok(record)
            })
            .collect::<io::Result<Vec<_>>>()
            .map_err(failed)?;
        let warnings: Vec<_> = stdout
            .lines()
            .map(str::trim)
            .filter(|line| {
                let lower = line.to_ascii_lowercase();
                lower.starts_with("note:")
                    || lower.starts_with("warning")
                    || lower.starts_with("damaged:")
            })
            .collect();
        let errors = error
            .as_ref()
            .map(|error| error.message.as_str())
            .into_iter()
            .collect::<Vec<_>>();
        let code = error.as_ref().map_or(0, Error::exit_code);
        let deterministic = json!({
            "software":{"amanecer_version":VERSION,"implementation":"rust","native":true,"platform":format!("{}-{}",std::env::consts::OS,std::env::consts::ARCH),"git_commit":null,"python":null,"native_extension":null},
            "command":"recover","argv":argv,"options":options.manifest_options(json_mode),
            "inputs":self.inputs,"output_kind":"dir","output_root":self.output,"outputs":records,"hash_algorithms":options.hashes(),
            "facts":options.unlock.record(&options.image),"stdout":{"bytes":stdout.len(),"sha256":digest(stdout.as_bytes())},"stderr":self.stderr,"warnings":warnings,"errors":errors,"exit_code":code
        });
        let timing = json!({"started_utc":self.started.format(&Rfc3339).map_err(failed)?,
            "ended_utc":OffsetDateTime::now_utc().format(&Rfc3339).map_err(failed)?,
            "duration_seconds":(self.clock.elapsed().as_secs_f64()*1000.0).round()/1000.0});
        if let Some(parent) = self.log.parent() {
            fs::create_dir_all(parent).map_err(failed)?;
        }
        let mut manifest = File::create_new(&self.log).map_err(failed)?;
        let hash = write_manifest(&mut manifest, &deterministic, &timing).map_err(failed)?;
        manifest.sync_all().map_err(failed)?;
        safety::protect(&self.log, options.read_only_outputs).map_err(failed)?;
        if !options.no_run_summary {
            let mut summary = File::create_new(&self.summary).map_err(failed)?;
            case::write_summary(&mut summary, &deterministic, &timing, &hash).map_err(failed)?;
            safety::protect(&self.summary, options.read_only_outputs).map_err(failed)?;
        }
        let lines = stdout
            .trim()
            .lines()
            .filter(|line| !line.trim().is_empty())
            .map(str::to_owned)
            .collect();
        Ok(RecoverResult {
            lines,
            stdout,
            manifest: json!({"path":self.log,"output_root":self.output,"deterministic_sha256":hash,"outputs":records}),
            error,
        })
    }
}

#[derive(Serialize)]
#[serde(untagged)]
enum Summary<'a> {
    Container(&'a SummaryEntry),
    Headerless(&'a super::recover_headerless::HeaderlessSummary),
}

#[derive(Serialize)]
pub(super) struct SummaryEntry {
    pub format: &'static str,
    pub dir: PathBuf,
    pub header: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub shadow_copy: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub shadow_created: Option<Option<String>>,
    pub report: PathBuf,
    pub payload_blocks_present: usize,
    pub payload_blocks_fully_mapped: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub log_replay: Option<super::recover_vhdx::LogDetails>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub chain: Option<SummaryChain>,
}

#[derive(Serialize)]
pub(super) struct SummaryChain {
    pub dir: PathBuf,
    pub layers: Vec<String>,
}

fn chain_pool<'a>(recovered: &'a [RecoveredVdi], parents: &'a [ParentVdi]) -> Vec<Layer<'a>> {
    recovered
        .iter()
        .map(|item| Layer::recovered(&item.recovery, &item.label))
        .chain(
            parents
                .iter()
                .map(|parent| Layer::given(&parent.vdi, &parent.label)),
        )
        .collect()
}

fn reassemble_child(
    image: &mut impl ByteSource,
    host: Option<&RecoveryHost>,
    cluster: u64,
    recovered: &[RecoveredVdi],
    parents: &[ParentVdi],
    i: usize,
    stdout: &mut String,
) -> Result<Option<VdiRecovery>, Error> {
    let item = &recovered[i];
    if parent_uuid(&item.recovery.layout).is_none() {
        return Ok(None);
    }
    let pool = chain_pool(recovered, parents);
    let chain = Chain::build(pool[i], &pool);
    let Some(parent) = chain.layers.get(1) else {
        return Ok(None);
    };
    writeln!(stdout, "\n== {}: differencing disk; parent {} (matched by vdi_uuid); reassembling again with the guest read through the parent, excluding the host ranges the parent occupies", item.label, parent.label).expect("writing to a string");
    let rebuilt = recovery_vdi::reconstruct_child(
        image,
        item.anchor,
        HostOptions {
            free: host.map_or(&[], RecoveryHost::free),
            limit: host.and_then(RecoveryHost::limit),
            hints: &item.hints,
            cluster,
        },
        &chain,
    )
    .map_err(failed)?;
    Ok(recovery_vdi::should_replace(&item.recovery, &rebuilt, &chain).then_some(rebuilt))
}

fn write_vdi(
    image: &mut impl ByteSource,
    recovery: &VdiRecovery,
    output: &Path,
    source: &Path,
    guest_raw: bool,
    shadow_copy: Option<&recovery_output::StoreReport<'_>>,
) -> Result<recovery_output::ArtifactSummary, Error> {
    use recovery_output::{
        ArtifactLayout, ArtifactOptions, Fragment, StoredBlock, Stream, VdiDetails,
    };
    let layout = &recovery.layout;
    let fragments: Vec<_> = recovery
        .fragments
        .iter()
        .map(|fragment| Fragment {
            file_offset: fragment.file_offset,
            length: fragment.length,
            host_offset: fragment.host_offset,
            source: &fragment.source,
            anchors_match: fragment.anchors_match,
            anchors_mismatch: fragment.anchors_mismatch,
        })
        .collect();
    let blocks: Vec<_> = layout
        .blocks
        .iter()
        .map(|(&index, &file_offset)| StoredBlock {
            index,
            file_offset,
            length: layout.block_size,
        })
        .collect();
    let layout = ArtifactLayout {
        kind: "vdi",
        header_host_offset: recovery.header,
        creator: &layout.creator,
        virtual_size: layout.virtual_size,
        block_size: layout.block_size,
        file_size: layout.file_size,
        stored_blocks: &blocks,
        guest_volumes: &recovery.guest_volumes,
        fragments: &fragments,
        unconfirmed: &recovery.unconfirmed,
        notes: &recovery.notes,
        warnings: &layout.warnings,
        format_details: VdiDetails {
            image_type: layout.image_type,
            block_size: layout.block_size,
            uuid_create: &layout.uuid_create,
            uuid_linkage: (!layout.uuid_linkage.is_empty()).then_some(&layout.uuid_linkage),
            blocks_allocated: layout.blocks_allocated,
        },
    };
    let options = ArtifactOptions {
        guest_raw,
        write_container: true,
        replayed_size: None,
        source_image: Some(source),
        amanecer_version: Some(VERSION),
        shadow_copy,
    };
    recovery_output::write_artifacts(
        output,
        &layout,
        options,
        |stream, offset, out| match stream {
            Stream::Container => recovery.read_file(image, offset, out),
            Stream::Guest => recovery.read_guest(image, offset, out),
            _ => Err(io::Error::other("VDI recovery has no replayed media")),
        },
    )
    .map_err(failed)
}

struct VdiView<'a, S> {
    recovery: &'a VdiRecovery,
    image: &'a mut S,
}

impl<S: ByteSource> ByteSource for VdiView<'_, S> {
    fn capacity_view(&self) -> Option<amanecer_io::CapacityView> {
        self.image.capacity_view()
    }

    fn len(&self) -> u64 {
        self.recovery.layout.virtual_size
    }

    fn read_at(&mut self, offset: u64, out: &mut [u8]) -> io::Result<()> {
        self.recovery.read_guest(self.image, offset, out)
    }
}

impl<S: ByteSource> guest_report::GuestView for VdiView<'_, S> {
    fn host_ranges(&self, offset: u64, length: u64) -> io::Result<Vec<guest_report::HostRange>> {
        self.recovery.host_ranges(offset, length).map(|ranges| {
            ranges
                .into_iter()
                .map(|(length, host)| guest_report::HostRange { length, host })
                .collect()
        })
    }

    fn unconfirmed_bytes(&self, offset: u64, length: u64) -> io::Result<u64> {
        self.recovery.unconfirmed_bytes(offset, length)
    }
}

fn parse_capacity_size(text: &str) -> Result<NonZeroU64, Error> {
    let invalid = || Error::usage(format!("invalid capacity size {text:?}"));
    let text = text.trim().to_ascii_lowercase().replace('_', "");
    let text = text.strip_prefix('+').unwrap_or(&text);
    let (number, shift) = match text.as_bytes().last() {
        Some(b'k') => (&text[..text.len() - 1], 10),
        Some(b'm') => (&text[..text.len() - 1], 20),
        Some(b'g') => (&text[..text.len() - 1], 30),
        Some(b't') => (&text[..text.len() - 1], 40),
        _ => (text, 0),
    };
    let bytes = if shift > 0 {
        let value = number.trim().parse::<f64>().map_err(|_| invalid())? * (1u64 << shift) as f64;
        if !(1.0..(u64::MAX as f64)).contains(&value) {
            return Err(invalid());
        }
        value as u64
    } else {
        let (number, radix) = match number.get(..2) {
            Some("0x") => (&number[2..], 16),
            Some("0o") => (&number[2..], 8),
            Some("0b") => (&number[2..], 2),
            _ => (number, 10),
        };
        u64::from_str_radix(number, radix).map_err(|_| invalid())?
    };
    NonZeroU64::new(bytes).ok_or_else(invalid)
}

fn check_output(output: &Path) -> Result<(), Error> {
    match fs::read_dir(output) {
        Ok(mut contents) => {
            if contents.next().transpose().map_err(failed)?.is_some() {
                return Err(Error::usage(format!(
                    "output {} is not empty; give a new or empty directory",
                    adapter::quoted(output)
                )));
            }
            Ok(())
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(Error::usage(format!(
            "output {}: {error}",
            adapter::quoted(output)
        ))),
    }
}

fn failed(error: impl std::fmt::Display) -> Error {
    Error::failed(error.to_string())
}

fn nothing(message: impl Into<String>) -> Error {
    Error {
        class: ErrorClass::NothingFound,
        message: message.into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Blank;

    impl ByteSource for Blank {
        fn len(&self) -> u64 {
            1 << 20
        }

        fn read_at(&mut self, _: u64, out: &mut [u8]) -> io::Result<()> {
            out.fill(0);
            Ok(())
        }
    }

    impl guest_report::GuestView for Blank {
        fn host_ranges(&self, _: u64, _: u64) -> io::Result<Vec<guest_report::HostRange>> {
            Ok(Vec::new())
        }

        fn unconfirmed_bytes(&self, _: u64, _: u64) -> io::Result<u64> {
            Ok(0)
        }
    }

    #[test]
    fn candidate_faults_of_any_stage_are_queued_for_their_report() {
        let options = RecoverOptions::default();
        for (index, kind) in [
            io::ErrorKind::Unsupported,
            io::ErrorKind::InvalidData,
            io::ErrorKind::UnexpectedEof,
        ]
        .into_iter()
        .enumerate()
        {
            let fault: io::Result<()> = Err(io::Error::new(kind, "beyond what can be read"));
            let label = format!("vhd{index:02}_0");
            assert!(matches!(options.readable(fault, &label, 0), Ok(None)));
        }
        {
            let queued = options.unreadable.borrow();
            assert_eq!(queued.len(), 3);
            assert!(queued
                .iter()
                .all(|(_, _, reason)| *reason == "cannot interpret container metadata"));
        }
        // Failing to read the evidence is not the candidate's fault.
        let failed: io::Result<()> = Err(io::Error::other("read failed"));
        assert!(options.readable(failed, "vhd03_0", 0).is_err());
    }

    #[test]
    fn guest_volume_that_cannot_be_listed_is_noted_and_passed_over() {
        let options = RecoverOptions::default();
        let mut stdout = String::new();
        let done = options.guest_outputs(
            Path::new("unused"),
            &[0x1000, 0x2000],
            &mut Blank,
            &mut stdout,
        );
        assert!(done.is_ok());
        let lines: Vec<_> = stdout.lines().collect();
        assert_eq!(lines.len(), 2, "{stdout}");
        assert!(lines[0]
            .starts_with("   guest volume 0x1000: not readable from this container alone ("));
        assert!(lines[1]
            .starts_with("   guest volume 0x2000: not readable from this container alone ("));
    }
}
