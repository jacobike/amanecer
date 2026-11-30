// SPDX-License-Identifier: GPL-3.0-or-later
//! Recover QCOW2 containers from an acquisition.

use super::{
    case, guest_report,
    recover::{RecoverOptions, SummaryChain, SummaryEntry},
    recovery_output::{self, ArtifactLayout, ArtifactOptions, Fragment, StoredBlock, Stream},
    scan,
    shadow_recovery::{self, ShadowCandidate, ShadowViews},
    shadows::StoreReport,
    VERSION,
};
use amanecer_fs::{
    ntfs::volume,
    recovery_host::RecoveryHost,
    recovery_vdi::{backing, qcow2, HostHint, HostOptions, ParentGuest, Recovery},
};
use amanecer_io::{
    luks::{KeyKind, Secret},
    mapped::Source,
    read_qcow2_recovery, ByteSource, Format, Image, Qcow2LuksDetails, Qcow2RecoveryInfo,
};
use amanecer_model::Error;
use serde::Serialize;
use std::{
    cell::RefCell,
    collections::{BTreeMap, BTreeSet},
    fmt::Write as _,
    fs::{self, File},
    io::{self, Write as _},
    path::{Path, PathBuf},
};
use time::{format_description::well_known::Rfc3339, OffsetDateTime};

const MIB: f64 = (1 << 20) as f64;

pub(crate) struct Options<'a> {
    pub recover: &'a RecoverOptions,
    pub only: Option<u64>,
    pub snapshot: Option<&'a str>,
    pub parents: &'a [PathBuf],
    pub passphrase_file: Option<&'a Path>,
    pub cluster: u64,
    pub host: Option<&'a RecoveryHost>,
    pub no_mft_hint: bool,
    pub include_live: bool,
}

pub(crate) struct Plan {
    disks: Vec<Recovered>,
    parents: Vec<Given>,
    chains: Vec<Option<Chain>>,
    hints: BTreeMap<u64, Vec<HostHint>>,
    secret: Option<Secret>,
    pub(super) stdout: String,
    pub(super) chain_messages: String,
}

pub(super) struct Acquired<'a> {
    pub label: &'a str,
    pub offset: u64,
    pub hints: &'a [HostHint],
    pub layer: backing::Layer<'a>,
}

#[derive(Default)]
pub(super) struct AcquiredPool<'a> {
    pub entries: Vec<Acquired<'a>>,
    pub before: usize,
}

struct Recovered {
    offset: u64,
    label: String,
    info: Qcow2RecoveryInfo,
    snapshot: Option<String>,
    notes: Vec<String>,
    placement: Recovery<()>,
    readable_compressed: BTreeSet<u64>,
}

struct Given {
    label: String,
    name: String,
    disk: GivenDisk,
}

enum GivenDisk {
    Qcow2(Box<GivenQcow2>),
    Other(Box<backing::Disk>),
}

struct GivenQcow2 {
    file: Image,
    info: Qcow2RecoveryInfo,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Layer {
    Recovered(usize),
    Acquired(usize),
    Given(usize),
}

struct Chain {
    layers: Vec<(Layer, &'static str)>,
    notes: Vec<String>,
    volumes: Vec<u64>,
}

struct Region<'a> {
    image: &'a mut dyn ByteSource,
    size: u64,
    placement: &'a Recovery<()>,
}

impl ByteSource for Region<'_> {
    fn len(&self) -> u64 {
        self.size
    }

    fn read_at(&mut self, offset: u64, out: &mut [u8]) -> io::Result<()> {
        let length = self.size.saturating_sub(offset).min(out.len() as u64) as usize;
        let (stored, tail) = out.split_at_mut(length);
        tail.fill(0);
        self.placement.read_file(self.image, offset, stored)
    }
}

fn pyrepr(text: &str) -> String {
    super::scan::repr(text)
}

pub(crate) fn prepare(
    image: &mut Image,
    options: Options<'_>,
    shadows: &ShadowViews,
) -> Result<Plan, Error> {
    let mut plan = Plan {
        disks: Vec::new(),
        parents: Vec::new(),
        chains: Vec::new(),
        hints: BTreeMap::new(),
        secret: None,
        stdout: String::new(),
        chain_messages: String::new(),
    };
    for path in options.parents {
        let mut file = Image::open(path, Format::Raw).map_err(failed)?;
        let mut signature = [0; 4];
        file.read_at(0, &mut signature).map_err(failed)?;
        let disk = if signature == *b"QFI\xfb" {
            // A file whose metadata cannot be interpreted is no backing container. Compressed
            // clusters that do not decode read as zeros.
            let info = match read_qcow2_recovery(&mut file, None) {
                Ok(info) => info,
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::InvalidData
                            | io::ErrorKind::UnexpectedEof
                            | io::ErrorKind::Unsupported
                    ) =>
                {
                    writeln!(
                        plan.stdout,
                        "--parent {}: not a container file amanecer can read; ignored",
                        path.display()
                    )
                    .unwrap();
                    continue;
                }
                Err(error) => return Err(failed(error)),
            };
            GivenDisk::Qcow2(Box::new(GivenQcow2 { file, info }))
        } else if let Some(vmdk) = super::recover_vmdk::open_backing_parent(path)? {
            GivenDisk::Other(Box::new(backing::Disk::Vmdk(Box::new(vmdk))))
        } else if let Some(disk) = backing::Disk::open(path).map_err(failed)? {
            GivenDisk::Other(Box::new(disk))
        } else {
            // Any other file is no backing container, whatever else it may be.
            writeln!(
                plan.stdout,
                "--parent {}: not a container file amanecer can read; ignored",
                path.display()
            )
            .unwrap();
            continue;
        };
        let ids = disk
            .identifier()
            .map_or_else(|| "{}".into(), |(key, id)| format!("{{'{key}': '{id}'}}"));
        writeln!(
            plan.stdout,
            "parent file {}: {}, ids {ids}",
            path.display(),
            disk.kind(),
        )
        .unwrap();
        let name = path
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .to_lowercase();
        plan.parents.push(Given {
            name,
            label: format!("given:{}", path.display()),
            disk,
        });
    }
    let secret = options
        .passphrase_file
        .map(|path| Secret::read_file(KeyKind::Keyfile, path).map_err(failed))
        .transpose()?;
    if !options.parents.is_empty() {
        shadow_recovery::write_count(shadows, &mut plan.stdout);
    }
    let hits = scan::scan_hits(image, Some("qcow2")).map_err(failed)?;
    let mut candidates = options
        .host
        .map(|host| {
            host.candidates(
                image,
                hits.iter()
                    .map(|hit| hit.offset)
                    .filter(|&offset| options.only.is_none_or(|wanted| wanted == offset)),
                !options.no_mft_hint,
            )
        })
        .transpose()
        .map_err(failed)?
        .unwrap_or_default();
    let geometry = host_geometry(options.host, options.cluster);
    let mut older = if options.no_mft_hint || shadows.is_empty() {
        Vec::new()
    } else {
        let selected = hits
            .iter()
            .filter_map(|hit| {
                options
                    .only
                    .is_none_or(|wanted| wanted == hit.offset)
                    .then_some(hit.offset)
            })
            .collect::<Vec<_>>();
        shadows.older_hints(image, &selected)?
    };
    for (index, hit) in hits.into_iter().enumerate() {
        let offset = hit.offset;
        if options.only.is_some_and(|wanted| wanted != offset) {
            continue;
        }
        let candidate = candidates.entry(offset).or_default();
        write!(
            plan.stdout,
            "\n== qcow2 #{index} at host {:.3} MiB",
            offset as f64 / MIB
        )
        .unwrap();
        if candidate.live && !options.include_live {
            plan.stdout
                .push_str(": a live (allocated) file; skipped (--include-live to process it)\n");
            continue;
        }
        plan.stdout.push('\n');
        shadow_recovery::append_hints(&mut older, offset, &mut candidate.hints, &mut plan.stdout);
        let host = || HostOptions {
            hints: &candidate.hints,
            ..geometry
        };
        let label = format!("qcow2{index:02}_{offset:x}");
        let view = qcow2::View {
            secret: secret.as_ref(),
            snapshot: None,
        };
        let placed = qcow2::reconstruct(image, offset, host(), view);
        let Some(placed) = options.recover.readable(placed, &label, offset)? else {
            continue;
        };
        for message in &placed.placement.messages {
            writeln!(plan.stdout, "{message}").unwrap();
        }
        let snapshots = selected_snapshots(options.snapshot, &placed.info, &mut plan.stdout);
        plan.disks.push(Recovered::from_placement(
            offset,
            label.clone(),
            placed,
            None,
        ));
        for (id, name) in snapshots {
            if id.is_empty()
                || !id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
            {
                // One snapshot's damaged ID; the container's other outputs are still written.
                writeln!(
                    plan.stdout,
                    "   internal snapshot {}: its ID cannot name an output directory; skipped",
                    pyrepr(&id)
                )
                .unwrap();
                continue;
            }
            writeln!(
                plan.stdout,
                "   internal snapshot {id} ({}): rebuilding its guest",
                pyrepr(&name)
            )
            .unwrap();
            let selected = qcow2::View {
                snapshot: Some(&id),
                ..view
            };
            let placed = qcow2::reconstruct(image, offset, host(), selected);
            let Some(placed) =
                options
                    .recover
                    .readable(placed, &format!("{label}-snapshot{id}"), offset)?
            else {
                continue;
            };
            plan.disks.push(Recovered::from_placement(
                offset,
                format!("{label}-snapshot{id}"),
                placed,
                Some(id),
            ));
        }
    }
    plan.hints = candidates
        .into_iter()
        .filter_map(|(offset, row)| (!row.hints.is_empty()).then_some((offset, row.hints)))
        .collect();
    plan.secret = secret;
    Ok(plan)
}

fn host_geometry(host: Option<&RecoveryHost>, cluster: u64) -> HostOptions<'_> {
    HostOptions {
        cluster: host.map_or(cluster, RecoveryHost::cluster),
        free: host.map_or(&[], RecoveryHost::free),
        limit: host.and_then(RecoveryHost::limit),
        hints: &[],
    }
}

impl Plan {
    pub(super) fn finalize(
        &mut self,
        image: &mut Image,
        options: &RecoverOptions,
        host: Option<&RecoveryHost>,
        acquired: &AcquiredPool<'_>,
    ) -> Result<(), Error> {
        let secret = self.secret.take();
        let hints = std::mem::take(&mut self.hints);
        let geometry = host_geometry(host, options.cluster);
        let host_options = |offset| HostOptions {
            hints: hints.get(&offset).map_or(&[], Vec::as_slice),
            ..geometry
        };
        let has_parent = |disk: &Recovered| !options.no_chain && disk.info.backing_file.is_some();
        for index in 0..self.disks.len() {
            if !has_parent(&self.disks[index]) {
                continue;
            }
            let top = Layer::Recovered(index);
            let chain = self.build_chain(acquired, top, |offset| host_options(offset).hints);
            let Some(&(parent, how)) = chain.layers.get(1) else {
                continue;
            };
            let line = format!("\n== {}: differencing disk; parent {} (matched by {how}); reassembling again with the guest read through the parent, excluding the host ranges the parent occupies", self.label(acquired, top), self.label(acquired, parent));
            writeln!(self.chain_messages, "{line}").unwrap();
            let offset = self.disks[index].offset;
            let snapshot = self.disks[index].snapshot.clone();
            let mut exclude = Vec::new();
            for &(layer, _) in &chain.layers[1..] {
                match layer {
                    Layer::Recovered(index) => {
                        exclude.extend(self.disks[index].occupied_host_ranges())
                    }
                    Layer::Acquired(index) => {
                        exclude.extend(acquired.entries[index].layer.occupied_host_ranges())
                    }
                    Layer::Given(_) => {}
                }
            }
            exclude.sort_unstable();
            let alternate = qcow2::reconstruct_with_parent(
                image,
                offset,
                host_options(offset),
                qcow2::View {
                    secret: secret.as_ref(),
                    snapshot: snapshot.as_deref(),
                },
                Some(&ChainParent {
                    plan: RefCell::new(self),
                    acquired,
                    layers: &chain.layers[1..],
                }),
                &exclude,
            )
            .map_err(failed)?;
            let original = &self.disks[index];
            let alternate =
                Recovered::from_placement(offset, original.label.clone(), alternate, snapshot);
            if alternate.placement_rank(&exclude) >= original.placement_rank(&exclude) {
                self.disks[index] = alternate;
            }
        }
        for index in 0..self.disks.len() {
            let mut chain = has_parent(&self.disks[index]).then(|| {
                self.build_chain(acquired, Layer::Recovered(index), |offset| {
                    host_options(offset).hints
                })
            });
            if let Some(chain) = &mut chain {
                let mut guest = ChainView {
                    plan: self,
                    acquired,
                    image,
                    chain,
                };
                chain.volumes = ntfs_volumes(&mut guest)?;
            }
            self.chains.push(chain);
        }
        Ok(())
    }
}

fn selected_snapshots(
    snapshot: Option<&str>,
    info: &Qcow2RecoveryInfo,
    stdout: &mut String,
) -> Vec<(String, String)> {
    let Some(snapshot) =
        snapshot.filter(|snapshot| !snapshot.is_empty() && !info.snapshots.is_empty())
    else {
        return Vec::new();
    };
    if snapshot == "all" {
        return info
            .snapshots
            .iter()
            .map(|entry| (entry.id.clone(), entry.name.clone()))
            .collect();
    }
    if let Some(entry) = info
        .snapshots
        .iter()
        .find(|entry| entry.id == snapshot)
        .or_else(|| info.snapshots.iter().find(|entry| entry.name == snapshot))
    {
        return vec![(entry.id.clone(), entry.name.clone())];
    }
    let names = info
        .snapshots
        .iter()
        .map(|entry| format!("{}:{}", entry.id, entry.name))
        .collect::<Vec<_>>();
    writeln!(
        stdout,
        "   --snapshot {}: not among this container's snapshots {}",
        pyrepr(snapshot),
        names.join(", ")
    )
    .unwrap();
    Vec::new()
}

pub(super) fn write_shadow(
    options: &RecoverOptions,
    image: &mut impl ByteSource,
    item: ShadowCandidate<'_>,
    root: &Path,
    source: &Path,
    stdout: &mut String,
) -> Result<SummaryEntry, Error> {
    writeln!(stdout, "{}", item.heading()).unwrap();
    let secret = options
        .passphrase_file
        .as_deref()
        .map(|path| Secret::read_file(KeyKind::Keyfile, path).map_err(failed))
        .transpose()?;
    let view = qcow2::View {
        secret: secret.as_ref(),
        snapshot: None,
    };
    let placed = qcow2::reconstruct(image, item.offset, item.host_options(), view);
    let placed = options.require_readable(placed, &item.label(), item.offset)?;
    for message in &placed.placement.messages {
        writeln!(stdout, "{message}").unwrap();
    }
    let mut disk = Recovered::from_placement(item.offset, item.label(), placed, None);
    disk.notes.push(item.note());
    let dir = options.output.join(&disk.label);
    let summary = disk.write(
        image,
        &root.join(&disk.label),
        source,
        options.no_guest,
        Some(&item.store),
    )?;
    writeln!(
        stdout,
        "   guest volumes at {:?}; output {}",
        disk.placement.guest_volumes,
        dir.display()
    )
    .unwrap();
    for note in &disk.notes {
        writeln!(stdout, "   note: {note}").unwrap();
    }
    let mut file = Region {
        image,
        size: disk.info.file_size,
        placement: &disk.placement,
    };
    let mut guest = Guest {
        info: &mut disk.info,
        file: &mut file,
        readable_compressed: Some(&disk.readable_compressed),
    };
    options.guest_outputs(&dir, &disk.placement.guest_volumes, &mut guest, stdout)?;
    Ok(SummaryEntry {
        format: "qcow2",
        header: item.offset,
        report: dir.join("report.json"),
        dir,
        shadow_copy: Some(item.shadow_index),
        shadow_created: Some(item.store.creation),
        log_replay: None,
        chain: None,
        payload_blocks_present: summary.payload_blocks_present,
        payload_blocks_fully_mapped: summary.payload_blocks_fully_mapped,
    })
}

impl Recovered {
    fn placement_rank(&self, exclude: &[(u64, u64)]) -> (std::cmp::Reverse<u128>, usize) {
        self.placement.placement_rank(
            exclude,
            self.info
                .stored
                .iter()
                .map(|&(_, file, length)| (file, length)),
        )
    }

    fn occupied_host_ranges(&self) -> Vec<(u64, u64)> {
        self.placement
            .fragments
            .iter()
            .map(|fragment| (fragment.host_offset, fragment.length))
            .collect()
    }

    fn location(&self) -> LayerLocation<'_> {
        LayerLocation {
            info: &self.info,
            placement: Some(&self.placement),
            readable_compressed: Some(&self.readable_compressed),
        }
    }

    fn from_placement(
        offset: u64,
        label: String,
        placed: qcow2::Placed,
        snapshot: Option<String>,
    ) -> Self {
        let mut notes = placed.placement.notes.clone();
        if let Some(id) = &snapshot {
            let status = if placed.info.selected.is_some() {
                "the guest as it was when the snapshot was taken"
            } else {
                "its table or L1 table was not found on the host; the guest shown is the active state, NOT the snapshot"
            };
            notes.insert(0, format!("internal snapshot {}: {status}", pyrepr(id)));
        }
        Self {
            offset,
            label,
            info: placed.info,
            notes,
            snapshot,
            placement: placed.placement,
            readable_compressed: placed.readable_compressed,
        }
    }

    fn write(
        &mut self,
        image: &mut impl ByteSource,
        directory: &Path,
        source: &Path,
        no_guest: bool,
        shadow_copy: Option<&StoreReport<'_>>,
    ) -> Result<recovery_output::ArtifactSummary, Error> {
        let size = self.info.file_size;
        let blocks = self
            .info
            .stored
            .iter()
            .map(|&(index, file_offset, length)| StoredBlock {
                index,
                file_offset,
                length,
            })
            .collect::<Vec<_>>();
        let fragments = self
            .placement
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
            .collect::<Vec<_>>();
        let warnings = self.info.warnings.clone();
        let details = Details::new(&self.info, self.snapshot.as_deref())?;
        let layout = ArtifactLayout {
            kind: "qcow2",
            header_host_offset: self.placement.header,
            creator: "",
            virtual_size: self.info.size,
            block_size: self.info.cluster_size,
            file_size: size,
            stored_blocks: &blocks,
            guest_volumes: &self.placement.guest_volumes,
            fragments: &fragments,
            unconfirmed: &self.placement.unconfirmed,
            notes: &self.notes,
            warnings: &warnings,
            format_details: details,
        };
        let mut region = Region {
            image,
            size,
            placement: &self.placement,
        };
        let options = ArtifactOptions {
            guest_raw: !no_guest,
            write_container: true,
            replayed_size: None,
            source_image: Some(source),
            amanecer_version: Some(VERSION),
            shadow_copy,
        };
        recovery_output::write_artifacts(
            directory,
            &layout,
            options,
            |stream, at, out| match stream {
                Stream::Container => region.read_at(at, out),
                Stream::Guest => self.info.read(&mut region, None, at, out),
                Stream::ReplayedContainer => {
                    Err(io::Error::other("QCOW2 has no replayed container"))
                }
            },
        )
        .map_err(failed)
    }
}

struct Guest<'a, 'b> {
    info: &'a mut Qcow2RecoveryInfo,
    file: &'a mut Region<'b>,
    readable_compressed: Option<&'a BTreeSet<u64>>,
}

impl ByteSource for Guest<'_, '_> {
    fn capacity_view(&self) -> Option<amanecer_io::CapacityView> {
        self.file.image.capacity_view()
    }

    fn len(&self) -> u64 {
        self.info.size
    }
    fn read_at(&mut self, offset: u64, out: &mut [u8]) -> io::Result<()> {
        self.info.read(self.file, None, offset, out)
    }
}

fn ntfs_volumes(guest: &mut impl ByteSource) -> Result<Vec<u64>, Error> {
    let mut boot = [0; 4096];
    guest.read_at(0, &mut boot).map_err(failed)?;
    if volume::Boot::parse(&boot).is_some() {
        return Ok(vec![0]);
    }
    let partitions = amanecer_fs::partitions(guest).map_err(failed)?;
    let len = guest.len();
    let mut volumes = Vec::new();
    for offset in partitions
        .partitions
        .into_iter()
        .filter(|part| {
            part.offset < len && matches!(part.kind.as_str(), "0x07" | "0x27" | "basic data")
        })
        .map(|part| part.offset)
    {
        guest.read_at(offset, &mut boot).map_err(failed)?;
        if volume::Boot::parse(&boot).is_some() {
            volumes.push(offset);
        }
    }
    Ok(volumes)
}

#[derive(Serialize)]
struct Details {
    version: u32,
    cluster_size: u64,
    extended_l2: bool,
    compression: &'static str,
    compressed_clusters: usize,
    zero_clusters: usize,
    refcount_bits: u128,
    backing_file: Option<String>,
    backing_format: Option<String>,
    l2_tables: usize,
    snapshots: Vec<SnapshotDetails>,
    snapshot: Option<SnapshotDetails>,
    pending: u8,
    #[serde(skip_serializing_if = "Option::is_none")]
    snapshot_not_found: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    encryption: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    decrypted: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    luks: Option<Qcow2LuksDetails>,
    #[serde(skip_serializing_if = "Option::is_none")]
    key_slot: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    key_check: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    iv_sectors: Option<&'static str>,
}

#[derive(Clone, Serialize)]
struct SnapshotDetails {
    index: usize,
    id: String,
    name: String,
    l1_table_offset: u64,
    l1_size: u64,
    virtual_size: Option<u64>,
    date: Option<String>,
    vm_clock_seconds: f64,
    vm_state_size: u64,
}

impl Details {
    fn new(info: &Qcow2RecoveryInfo, requested: Option<&str>) -> Result<Self, Error> {
        let snapshots = info
            .snapshots
            .iter()
            .enumerate()
            .map(|(index, entry)| {
                let date = if entry.date_seconds != 0 {
                    let timestamp =
                        OffsetDateTime::from_unix_timestamp(i64::from(entry.date_seconds))
                            .map_err(failed)?;
                    let formatted = timestamp.format(&Rfc3339).map_err(failed)?;
                    Some(format!("{}+00:00", formatted.trim_end_matches('Z')))
                } else {
                    None
                };
                Ok(SnapshotDetails {
                    index,
                    id: entry.id.clone(),
                    name: entry.name.clone(),
                    l1_table_offset: entry.l1,
                    l1_size: entry.count,
                    virtual_size: (entry.size != 0).then_some(entry.size),
                    date,
                    vm_clock_seconds: format!("{:.3}", entry.clock_nanoseconds as f64 / 1e9)
                        .parse()
                        .map_err(failed)?,
                    vm_state_size: entry.state_size,
                })
            })
            .collect::<Result<Vec<_>, Error>>()?;
        let snapshot = info.selected.map(|index| snapshots[index].clone());
        Ok(Self {
            version: info.version,
            cluster_size: info.cluster_size,
            extended_l2: info.extended_l2,
            compression: info.compression,
            compressed_clusters: info.compressed_clusters,
            zero_clusters: info.zero_clusters,
            refcount_bits: info.refcount_bits,
            backing_file: info.backing_file.clone(),
            backing_format: info.backing_format.clone(),
            l2_tables: info.l2_tables,
            snapshots,
            snapshot,
            pending: info.pending_snapshot_tables(),
            snapshot_not_found: requested
                .filter(|_| info.selected.is_none())
                .map(str::to_owned),
            encryption: info.encryption.clone(),
            decrypted: info
                .encryption
                .as_ref()
                .map(|_| info.iv_sectors().is_some()),
            luks: info.luks_details.clone(),
            key_slot: info.key_slot,
            key_check: info.key_check,
            iv_sectors: info.iv_sectors(),
        })
    }
}

fn failed(error: impl std::fmt::Display) -> Error {
    Error::failed(error.to_string())
}

impl GivenDisk {
    fn kind(&self) -> &'static str {
        match self {
            Self::Qcow2(_) => "qcow2",
            Self::Other(disk) => disk.layer().kind(),
        }
    }

    fn identifier(&self) -> Option<(&'static str, &str)> {
        match self {
            Self::Qcow2(_) => None,
            Self::Other(disk) => disk.layer().identifier(),
        }
    }
}

impl Plan {
    fn size(&self, acquired: &AcquiredPool<'_>, layer: Layer) -> u64 {
        match layer {
            Layer::Recovered(index) => self.disks[index].info.size,
            Layer::Acquired(index) => acquired.entries[index].layer.size(),
            Layer::Given(index) => match &self.parents[index].disk {
                GivenDisk::Qcow2(disk) => disk.info.size,
                GivenDisk::Other(disk) => disk.layer().size(),
            },
        }
    }

    fn parent<'a>(
        &'a self,
        acquired: &'a AcquiredPool<'_>,
        layer: Layer,
    ) -> Option<ParentReference<'a>> {
        match layer {
            Layer::Recovered(index) => ParentReference::qcow2(&self.disks[index].info),
            Layer::Acquired(index) => acquired.entries[index]
                .layer
                .parent()
                .map(ParentReference::Other),
            Layer::Given(index) => match &self.parents[index].disk {
                GivenDisk::Qcow2(disk) => ParentReference::qcow2(&disk.info),
                GivenDisk::Other(disk) => disk.layer().parent().map(ParentReference::Other),
            },
        }
    }

    fn span_at(
        &self,
        acquired: &AcquiredPool<'_>,
        layer: Layer,
        offset: u64,
        end: u64,
    ) -> (u64, backing::Span) {
        use backing::Span;
        let (next, source) = match layer {
            Layer::Recovered(index) => self.disks[index].info.span_at(offset, end),
            Layer::Acquired(index) => return acquired.entries[index].layer.span_at(offset, end),
            Layer::Given(index) => match &self.parents[index].disk {
                GivenDisk::Qcow2(disk) => disk.info.span_at(offset, end),
                GivenDisk::Other(disk) => return disk.layer().span_at(offset, end),
            },
        };
        (
            next,
            match source {
                None => Span::Zero,
                Some(Source::Parent(_)) => Span::Absent,
                _ => Span::Stored,
            },
        )
    }

    fn label<'a>(&'a self, acquired: &'a AcquiredPool<'_>, layer: Layer) -> &'a str {
        match layer {
            Layer::Recovered(index) => &self.disks[index].label,
            Layer::Acquired(index) => acquired.entries[index].label,
            Layer::Given(index) => &self.parents[index].label,
        }
    }

    fn offset(&self, acquired: &AcquiredPool<'_>, layer: Layer) -> u64 {
        match layer {
            Layer::Recovered(index) => self.disks[index].offset,
            Layer::Acquired(index) => acquired.entries[index].offset,
            Layer::Given(_) => 0,
        }
    }

    fn build_chain<'a>(
        &self,
        acquired: &AcquiredPool<'_>,
        top: Layer,
        hints: impl Fn(u64) -> &'a [HostHint],
    ) -> Chain {
        let mut layers = vec![(top, "top")];
        let mut current = top;
        while let Some(parent) = self.parent(acquired, current) {
            let basename = parent
                .name()
                .unwrap_or_default()
                .rsplit(['/', '\\'])
                .next()
                .unwrap_or_default()
                .to_lowercase();
            let mut strong = None;
            let mut same_size = None;
            let mut ambiguous = false;
            let pool = (0..acquired.before)
                .map(Layer::Acquired)
                .chain((0..self.disks.len()).map(Layer::Recovered))
                .chain((acquired.before..acquired.entries.len()).map(Layer::Acquired))
                .chain((0..self.parents.len()).map(Layer::Given));
            for candidate in pool {
                if layers.iter().any(|&(layer, _)| layer == candidate) {
                    continue;
                }
                let identifier = match candidate {
                    Layer::Recovered(_) => None,
                    Layer::Acquired(index) => acquired.entries[index].layer.identifier(),
                    Layer::Given(index) => self.parents[index].disk.identifier(),
                };
                if let Some((key, id)) = identifier {
                    if parent.matches_identifier(key, id) {
                        strong = Some((candidate, key));
                        break;
                    }
                }
                let name_matches = match candidate {
                    Layer::Given(index) => self.parents[index].name == basename,
                    Layer::Acquired(index) => acquired.entries[index]
                        .hints
                        .iter()
                        .any(|hint| hint.name.to_lowercase() == basename),
                    Layer::Recovered(index) => hints(self.disks[index].offset)
                        .iter()
                        .any(|hint| hint.name.to_lowercase() == basename),
                };
                if !basename.is_empty() && name_matches {
                    strong = Some((candidate, "name"));
                    break;
                }
                if parent.allows_size_match()
                    && self.size(acquired, candidate) == self.size(acquired, current)
                {
                    ambiguous |= same_size.replace(candidate).is_some();
                }
            }
            let Some((next, how)) = strong.or_else(|| {
                same_size
                    .filter(|_| !ambiguous)
                    .map(|layer| (layer, "name+size"))
            }) else {
                break;
            };
            layers.push((next, how));
            current = next;
        }
        let notes = if layers.len() == 1 {
            vec!["parent not found; unchanged blocks read as zeros".into()]
        } else if self.parent(acquired, current).is_some() {
            vec![format!("chain ends at {}, which itself has a parent that was not found; blocks absent from every layer read as zeros", pyrepr(self.label(acquired, current)))]
        } else {
            Vec::new()
        };
        Chain {
            layers,
            notes,
            volumes: Vec::new(),
        }
    }

    pub(super) fn write(
        &mut self,
        image: &mut Image,
        root: &Path,
        argument_dir: &Path,
        source: &Path,
        options: &RecoverOptions,
        acquired: &AcquiredPool<'_>,
    ) -> Result<(Vec<SummaryEntry>, String), Error> {
        let mut summaries = Vec::with_capacity(self.disks.len());
        let mut stdout = std::mem::take(&mut self.stdout);
        for index in 0..self.disks.len() {
            let disk = &mut self.disks[index];
            let directory = argument_dir.join(&disk.label);
            let summary = disk.write(
                image,
                &root.join(&disk.label),
                source,
                options.no_guest,
                None,
            )?;
            writeln!(
                stdout,
                "\n== {}: guest volumes at {:?}; output {}",
                disk.label,
                disk.placement.guest_volumes,
                directory.display()
            )
            .unwrap();
            for note in &disk.notes {
                writeln!(stdout, "   note: {note}").unwrap();
            }
            let label = disk.label.clone();
            let header = disk.offset;
            if self.chains[index]
                .as_ref()
                .is_none_or(|chain| chain.layers.len() == 1)
            {
                let mut region = Region {
                    image,
                    size: disk.info.file_size,
                    placement: &disk.placement,
                };
                let mut view = Guest {
                    file: &mut region,
                    info: &mut disk.info,
                    readable_compressed: Some(&disk.readable_compressed),
                };
                options.guest_outputs(
                    &directory,
                    &disk.placement.guest_volumes,
                    &mut view,
                    &mut stdout,
                )?;
            }
            let chain = if let Some(chain) = self.chains[index].take() {
                if chain.layers.len() > 1 {
                    stdout.push_str("   (a differencing disk: guest files are listed for the merged chain below)\n");
                }
                let actual = root.join(format!("chain-{label}"));
                let argument = argument_dir.join(format!("chain-{label}"));
                let mut view = ChainView {
                    plan: self,
                    acquired,
                    image,
                    chain: &chain,
                };
                let served = view.write(&actual, source, options.no_guest)?;
                let layers = chain
                    .layers
                    .iter()
                    .map(|&(layer, _)| view.plan.label(acquired, layer).to_owned())
                    .collect::<Vec<_>>();
                let description = chain
                    .layers
                    .iter()
                    .zip(&layers)
                    .map(|(&(_, how), label)| format!("{label} ({how})"))
                    .collect::<Vec<_>>();
                writeln!(
                    stdout,
                    "   chain: {}; merged guest in {}",
                    description.join(" -> "),
                    argument.display()
                )
                .unwrap();
                for (label, bytes) in layers.iter().zip(served) {
                    writeln!(
                        stdout,
                        "     {label}: {:.1} MiB of the guest",
                        bytes as f64 / MIB
                    )
                    .unwrap();
                }
                for note in &chain.notes {
                    writeln!(stdout, "   note: {note}").unwrap();
                }
                options.guest_outputs(&argument, &chain.volumes, &mut view, &mut stdout)?;
                Some(SummaryChain {
                    dir: argument,
                    layers,
                })
            } else {
                None
            };
            summaries.push(SummaryEntry {
                format: "qcow2",
                header,
                shadow_copy: None,
                shadow_created: None,
                report: directory.join("report.json"),
                dir: directory,
                payload_blocks_present: summary.payload_blocks_present,
                payload_blocks_fully_mapped: summary.payload_blocks_fully_mapped,
                log_replay: None,
                chain,
            });
        }
        Ok((summaries, stdout))
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Origin {
    Layer(usize),
    Zero,
    Absent,
    Mixed,
}

struct ChainView<'a, 'b> {
    plan: &'a mut Plan,
    acquired: &'a AcquiredPool<'b>,
    image: &'a mut Image,
    chain: &'a Chain,
}

struct ChainParent<'a, 'b> {
    plan: RefCell<&'a mut Plan>,
    acquired: &'a AcquiredPool<'b>,
    layers: &'a [(Layer, &'static str)],
}

impl ParentGuest for ChainParent<'_, '_> {
    fn read(&self, host: &mut dyn ByteSource, offset: u64, bytes: &mut [u8]) -> io::Result<()> {
        read_layers(
            &mut self.plan.borrow_mut(),
            self.acquired,
            host,
            self.layers,
            offset,
            bytes,
        )
    }
}

impl ByteSource for ChainView<'_, '_> {
    fn capacity_view(&self) -> Option<amanecer_io::CapacityView> {
        self.image.capacity_view()
    }

    fn len(&self) -> u64 {
        self.plan.size(self.acquired, self.chain.layers[0].0)
    }

    fn read_at(&mut self, offset: u64, out: &mut [u8]) -> io::Result<()> {
        read_layers(
            self.plan,
            self.acquired,
            self.image,
            &self.chain.layers,
            offset,
            out,
        )
    }
}

fn read_layers(
    plan: &mut Plan,
    acquired: &AcquiredPool<'_>,
    host: &mut dyn ByteSource,
    layers: &[(Layer, &'static str)],
    offset: u64,
    out: &mut [u8],
) -> io::Result<()> {
    let mut remaining = out;
    let mut cursor = offset;
    let end = offset
        .checked_add(remaining.len() as u64)
        .ok_or_else(|| io::Error::other("QCOW2 guest extent overflows"))?;
    while cursor < end {
        let (next, source) = layer_segment(plan, acquired, layers, cursor, end);
        let (bytes, rest) = remaining.split_at_mut((next - cursor) as usize);
        if let Origin::Layer(index) = source {
            match layers[index].0 {
                Layer::Recovered(index) => {
                    let disk = &mut plan.disks[index];
                    let mut source = Region {
                        image: host,
                        size: disk.info.file_size,
                        placement: &disk.placement,
                    };
                    disk.info.read(&mut source, None, cursor, bytes)?;
                }
                Layer::Acquired(index) => acquired.entries[index]
                    .layer
                    .read_stored(host, cursor, bytes)?,
                Layer::Given(index) => match &mut plan.parents[index].disk {
                    GivenDisk::Qcow2(disk) => {
                        let GivenQcow2 { file, info } = disk.as_mut();
                        info.read(file, None, cursor, bytes)?;
                    }
                    GivenDisk::Other(disk) => disk.read_guest(cursor, bytes)?,
                },
            }
        } else {
            bytes.fill(0);
        }
        cursor = next;
        remaining = rest;
    }
    Ok(())
}

fn layer_segment(
    plan: &Plan,
    acquired: &AcquiredPool<'_>,
    layers: &[(Layer, &'static str)],
    offset: u64,
    mut end: u64,
) -> (u64, Origin) {
    for (index, &(layer, _)) in layers.iter().enumerate() {
        let (next, origin) = plan.span_at(acquired, layer, offset, end);
        end = next;
        match origin {
            backing::Span::Stored => return (end, Origin::Layer(index)),
            backing::Span::Zero => return (end, Origin::Zero),
            backing::Span::Unavailable => return (end, Origin::Absent),
            backing::Span::Absent => {}
        }
    }
    (end, Origin::Absent)
}

fn located_host(info: &Qcow2RecoveryInfo, source: Option<Source>) -> Option<u64> {
    match source? {
        Source::Container(file) => Some(file),
        Source::Compressed(block, _) => info.compressed_offset(block),
        Source::Parent(_) => None,
    }
}

fn host_ranges(
    offset: u64,
    length: u64,
    mut locate: impl FnMut(u64, u64) -> (u64, Option<u64>),
) -> io::Result<Vec<guest_report::HostRange>> {
    let mut cursor = offset;
    let end = offset
        .checked_add(length)
        .ok_or_else(|| io::Error::other("QCOW2 guest extent overflows"))?;
    let mut ranges = Vec::new();
    while cursor < end {
        let (next, host) = locate(cursor, end);
        ranges.push(guest_report::HostRange {
            length: next - cursor,
            host,
        });
        cursor = next;
    }
    Ok(ranges)
}

struct LayerLocation<'a> {
    info: &'a Qcow2RecoveryInfo,
    placement: Option<&'a Recovery<()>>,
    readable_compressed: Option<&'a BTreeSet<u64>>,
}

impl LayerLocation<'_> {
    fn host_ranges(&self, offset: u64, length: u64) -> io::Result<Vec<guest_report::HostRange>> {
        let Some(placement) = self.placement else {
            return host_ranges(offset, length, |at, end| {
                let (next, source) = self.info.span_at(at, end);
                (next, located_host(self.info, source))
            });
        };
        let mut ranges = Vec::new();
        for (length, source) in stored_spans(self.info, offset, length)? {
            match source {
                Some(Source::Container(file)) => ranges.extend(
                    placement
                        .file_host_ranges(file, length)?
                        .into_iter()
                        .map(|(length, host)| guest_report::HostRange { length, host }),
                ),
                Some(Source::Compressed(block, _)) => {
                    let host = if self
                        .readable_compressed
                        .is_some_and(|blocks| blocks.contains(&block))
                    {
                        let file = self
                            .info
                            .compressed_offset(block)
                            .expect("known compressed cluster");
                        placement.file_host_ranges(file, 1)?[0].1
                    } else {
                        None
                    };
                    ranges.push(guest_report::HostRange { length, host });
                }
                _ => ranges.push(guest_report::HostRange { length, host: None }),
            }
        }
        Ok(ranges)
    }

    fn unconfirmed_bytes(&self, offset: u64, length: u64) -> io::Result<u64> {
        let Some(placement) = self.placement else {
            return Ok(0);
        };
        let mut count = 0;
        for (length, source) in stored_spans(self.info, offset, length)? {
            match source {
                Some(Source::Container(file)) => {
                    let end = file
                        .checked_add(length)
                        .ok_or_else(|| io::Error::other("QCOW2 file extent overflows"))?;
                    count += placement
                        .unconfirmed
                        .iter()
                        .map(|&(a, b)| end.min(b).saturating_sub(file.max(a)))
                        .sum::<u64>();
                }
                Some(Source::Compressed(block, _)) => {
                    let (file, compressed) = self
                        .info
                        .compressed_extent(block)
                        .expect("known compressed cluster");
                    let end = file
                        .checked_add(compressed)
                        .ok_or_else(|| io::Error::other("QCOW2 file extent overflows"))?;
                    if placement
                        .unconfirmed
                        .iter()
                        .any(|&(a, b)| a < end && file < b)
                    {
                        count += length;
                    }
                }
                _ => {}
            }
        }
        Ok(count)
    }
}

impl Guest<'_, '_> {
    fn location(&self) -> LayerLocation<'_> {
        LayerLocation {
            info: self.info,
            placement: Some(self.file.placement),
            readable_compressed: self.readable_compressed,
        }
    }
}

impl guest_report::GuestView for Guest<'_, '_> {
    fn host_ranges(&self, offset: u64, length: u64) -> io::Result<Vec<guest_report::HostRange>> {
        self.location().host_ranges(offset, length)
    }

    fn unconfirmed_bytes(&self, offset: u64, length: u64) -> io::Result<u64> {
        self.location().unconfirmed_bytes(offset, length)
    }
}

fn stored_spans(
    info: &Qcow2RecoveryInfo,
    offset: u64,
    length: u64,
) -> io::Result<impl Iterator<Item = (u64, Option<Source>)> + '_> {
    let mut offset = offset;
    let end = offset
        .checked_add(length)
        .ok_or_else(|| io::Error::other("QCOW2 guest extent overflows"))?;
    Ok(std::iter::from_fn(move || {
        if offset >= end {
            return None;
        }
        let (next, source) = info.span_at(offset, end);
        let length = next - offset;
        offset = next;
        Some((length, source))
    }))
}

impl guest_report::GuestView for ChainView<'_, '_> {
    fn host_ranges(&self, offset: u64, length: u64) -> io::Result<Vec<guest_report::HostRange>> {
        let mut ranges = Vec::new();
        for (at, length, origin) in self.spans(offset, length)? {
            if let Origin::Layer(index) = origin {
                let layer = self.chain.layers[index].0;
                match layer {
                    Layer::Recovered(index) => {
                        ranges.extend(self.plan.disks[index].location().host_ranges(at, length)?)
                    }
                    Layer::Acquired(index) => ranges.extend(
                        self.acquired.entries[index]
                            .layer
                            .host_ranges(at, length)?
                            .into_iter()
                            .map(|(length, host)| guest_report::HostRange { length, host }),
                    ),
                    Layer::Given(index) => match &self.plan.parents[index].disk {
                        GivenDisk::Qcow2(disk) => ranges.extend(
                            LayerLocation {
                                info: &disk.info,
                                placement: None,
                                readable_compressed: None,
                            }
                            .host_ranges(at, length)?,
                        ),
                        GivenDisk::Other(disk) => ranges.extend(
                            disk.layer()
                                .host_ranges(at, length)?
                                .into_iter()
                                .map(|(length, host)| guest_report::HostRange { length, host }),
                        ),
                    },
                }
            } else {
                ranges.push(guest_report::HostRange { length, host: None });
            }
        }
        Ok(ranges)
    }

    fn unconfirmed_bytes(&self, offset: u64, length: u64) -> io::Result<u64> {
        self.spans(offset, length)?
            .filter_map(|(at, length, origin)| {
                let Origin::Layer(index) = origin else {
                    return None;
                };
                match self.chain.layers[index].0 {
                    Layer::Recovered(index) => Some(
                        self.plan.disks[index]
                            .location()
                            .unconfirmed_bytes(at, length),
                    ),
                    Layer::Acquired(index) => Some(
                        self.acquired.entries[index]
                            .layer
                            .unconfirmed_bytes(at, length),
                    ),
                    Layer::Given(_) => None,
                }
            })
            .sum()
    }
}

impl ChainView<'_, '_> {
    fn spans(
        &self,
        start: u64,
        length: u64,
    ) -> io::Result<impl Iterator<Item = (u64, u64, Origin)> + '_> {
        let end = start
            .checked_add(length)
            .ok_or_else(|| io::Error::other("QCOW2 guest extent overflows"))?;
        let mut cursor = start;
        Ok(std::iter::from_fn(move || {
            if cursor == end {
                return None;
            }
            let at = cursor;
            let (next, origin) = self.segment(at, end);
            cursor = next;
            Some((at, next - at, origin))
        }))
    }

    fn segment(&self, offset: u64, end: u64) -> (u64, Origin) {
        layer_segment(self.plan, self.acquired, &self.chain.layers, offset, end)
    }

    fn write(
        &mut self,
        directory: &Path,
        source: &Path,
        no_guest: bool,
    ) -> Result<Vec<u64>, Error> {
        let size = self.len();
        let Layer::Recovered(top) = self.chain.layers[0].0 else {
            unreachable!("a QCOW2 recovery chain starts with a recovered child");
        };
        let unit = self.plan.disks[top].info.cluster_size;
        let (mut served, mut zero, mut absent) = (vec![0; self.chain.layers.len()], 0, 0);
        let mut runs = Vec::new();
        let mut cursor = 0;
        while cursor < size {
            let (end, origin) = self.segment(cursor, size);
            let count = end - cursor;
            match origin {
                Origin::Layer(index) => served[index] += count,
                Origin::Zero => zero += count,
                Origin::Absent => absent += count,
                Origin::Mixed => unreachable!(),
            }
            append_run(&mut runs, cursor / unit, (end - 1) / unit, origin);
            cursor = end;
        }
        fs::create_dir(directory).map_err(failed)?;
        let sha = if no_guest {
            None
        } else {
            Some(
                recovery_output::write_sparse(
                    directory,
                    "guest.raw",
                    size,
                    &mut Vec::new(),
                    |offset, out| self.read_at(offset, out),
                )
                .map_err(failed)?,
            )
        };
        let layers = self
            .chain
            .layers
            .iter()
            .enumerate()
            .map(|(index, &(layer, how))| {
                let (container, blocks_present_in_layer, identifier) = match layer {
                    Layer::Recovered(index) => {
                        ("qcow2", self.plan.disks[index].info.stored.len(), None)
                    }
                    Layer::Acquired(index) => {
                        let layer = self.acquired.entries[index].layer;
                        (layer.kind(), layer.stored_count(), layer.identifier())
                    }
                    Layer::Given(index) => match &self.plan.parents[index].disk {
                        GivenDisk::Qcow2(disk) => ("qcow2", disk.info.stored.len(), None),
                        GivenDisk::Other(disk) => {
                            let layer = disk.layer();
                            (layer.kind(), layer.stored_count(), layer.identifier())
                        }
                    },
                };
                ChainLayer {
                    label: self.plan.label(self.acquired, layer),
                    container,
                    matched_by: how,
                    header_host_offset: match layer {
                        // On a wrapping medium, the alias the header was placed at.
                        Layer::Recovered(index) => self.plan.disks[index].placement.header,
                        _ => self.plan.offset(self.acquired, layer),
                    },
                    bytes_served: served[index],
                    blocks_present_in_layer,
                    parent_reference: self.plan.parent(self.acquired, layer),
                    identifiers: identifier.into_iter().collect(),
                }
            })
            .collect();
        let block_sources = runs
            .into_iter()
            .take(20000)
            .map(|(first_block, last_block, origin)| {
                let layer = match origin {
                    Origin::Layer(index) => {
                        self.plan.label(self.acquired, self.chain.layers[index].0)
                    }
                    Origin::Zero => "zero",
                    Origin::Absent => "absent",
                    Origin::Mixed => "mixed",
                };
                BlockSource {
                    first_block,
                    last_block,
                    layer,
                }
            })
            .collect();
        let report = ChainReport {
            tool: "amanecer",
            container: "chain",
            virtual_size: size,
            block_unit: unit,
            layers,
            bytes_explicit_zero: zero,
            bytes_in_no_layer: absent,
            block_sources,
            guest_ntfs_volumes: &self.chain.volumes,
            notes: &self.chain.notes,
            sha256_guest_raw: sha,
            source_image: source,
            amanecer_version: VERSION,
        };
        let encoded = serde_json::to_string_pretty(&report).map_err(failed)?;
        let text = case::ascii_json(&encoded);
        let text = if cfg!(windows) {
            text.replace('\n', "\r\n")
        } else {
            text
        };
        File::create_new(directory.join("chain.json"))
            .and_then(|mut file| file.write_all(text.as_bytes()))
            .map_err(failed)?;
        Ok(served)
    }
}

fn append_run(runs: &mut Vec<(u64, u64, Origin)>, mut first: u64, last: u64, origin: Origin) {
    if runs.len() > 20_000 {
        return;
    }
    if let Some(&(start, previous, tag)) = runs.last() {
        if first == previous && tag != origin {
            runs.pop();
            if start < previous {
                runs.push((start, previous - 1, tag));
            }
            if let Some(run) = runs
                .last_mut()
                .filter(|run| run.2 == Origin::Mixed && run.1 + 1 == first)
            {
                run.1 = first;
            } else {
                runs.push((first, first, Origin::Mixed));
            }
            first += 1;
        }
    }
    if first <= last {
        if let Some(run) = runs
            .last_mut()
            .filter(|run| run.2 == origin && run.1 + 1 >= first)
        {
            run.1 = last;
        } else {
            runs.push((first, last, origin));
        }
    }
}

#[derive(Serialize)]
struct Empty {}

#[derive(Serialize)]
#[serde(untagged)]
enum ParentReference<'a> {
    Qcow2 {
        #[serde(rename = "match")]
        ids: Empty,
        name: &'a str,
        format: &'a str,
        allow_size_match: bool,
    },
    Other(backing::Parent<'a>),
}

impl<'a> ParentReference<'a> {
    fn qcow2(info: &'a Qcow2RecoveryInfo) -> Option<Self> {
        Some(Self::Qcow2 {
            ids: Empty {},
            name: info.backing_file.as_deref()?,
            format: info.backing_format.as_deref().unwrap_or_default(),
            allow_size_match: true,
        })
    }

    fn name(&self) -> Option<&'a str> {
        match self {
            Self::Qcow2 { name, .. } => Some(name),
            Self::Other(parent) => parent.name(),
        }
    }

    fn matches_identifier(&self, key: &str, id: &str) -> bool {
        match self {
            Self::Qcow2 { .. } => false,
            Self::Other(parent) => parent.matches_identifier(key, id),
        }
    }

    fn allows_size_match(&self) -> bool {
        matches!(
            self,
            Self::Qcow2 {
                allow_size_match: true,
                ..
            }
        )
    }
}

#[derive(Serialize)]
struct ChainLayer<'a> {
    label: &'a str,
    container: &'static str,
    matched_by: &'static str,
    header_host_offset: u64,
    bytes_served: u64,
    blocks_present_in_layer: usize,
    parent_reference: Option<ParentReference<'a>>,
    identifiers: BTreeMap<&'static str, &'a str>,
}

#[derive(Serialize)]
struct BlockSource<'a> {
    first_block: u64,
    last_block: u64,
    layer: &'a str,
}

#[derive(Serialize)]
struct ChainReport<'a> {
    tool: &'static str,
    container: &'static str,
    virtual_size: u64,
    block_unit: u64,
    layers: Vec<ChainLayer<'a>>,
    bytes_explicit_zero: u64,
    bytes_in_no_layer: u64,
    block_sources: Vec<BlockSource<'a>>,
    guest_ntfs_volumes: &'a [u64],
    notes: &'a [String],
    #[serde(skip_serializing_if = "Option::is_none")]
    sha256_guest_raw: Option<String>,
    source_image: &'a Path,
    amanecer_version: &'static str,
}
