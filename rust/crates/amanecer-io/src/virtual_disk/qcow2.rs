// SPDX-License-Identifier: GPL-3.0-or-later
//! qcow2 views of active and saved guest disks.
use super::{be_u32, be_u64, bitmap_ranges, name_repr, ByteSource, CompressedBlocks, Compression};
use super::{Image, Raw, DIFFERENCING_NOTE};
use crate::invalid;
use crate::mapped::{MappedDisk, PartialBlocks, Source};
use crate::{luks, sector_crypto::SectorCipher};
use serde::Serialize;
use std::{
    collections::{BTreeMap, HashSet},
    io,
    ops::Range,
    path::Path,
    sync::Arc,
};
use zeroize::Zeroizing;

const OFFSET: u64 = 0x00ff_ffff_ffff_fe00;
const COMPRESSED: u64 = 1 << 62;
/// QEMU refuses L1 tables over 32 MiB.
const MAX_L1: u64 = (32 << 20) / 8;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    /// A file opened as the input disk. Its L1 table must lie inside the file.
    File,
    /// A selected state or a layer over an explicit parent.
    View,
    /// A container read through the extents placed so far.
    Recovery,
}

pub(crate) fn open(
    path: &Path,
    mut raw: Raw,
    snapshot: Option<&str>,
    parent: Option<Image>,
) -> io::Result<Image> {
    let mode = if snapshot.is_none() && parent.is_none() {
        Mode::File
    } else {
        Mode::View
    };
    let info = parse(&mut raw, snapshot, mode)?;
    if parent.is_some() && info.backing_file.is_none() {
        return Err(invalid("qcow2: image does not name a backing file"));
    }
    let mut notes = Vec::new();
    if let Some(kind) = &info.encryption {
        notes.push(format!(
            "{kind}-encrypted qcow2: its guest reads as ciphertext"
        ));
    }
    notes.extend(info.warnings.iter().cloned());
    if info.backing_file.is_some() && parent.is_none() {
        notes.push(DIFFERENCING_NOTE.into());
    }
    let additional_files = parent
        .as_ref()
        .map(|parent| parent.source_paths().map(Path::to_path_buf).collect())
        .unwrap_or_default();
    let block_size = info.cluster_size;
    let stored = info.stored.len() - info.compressed_clusters;
    let disk = Disk { raw, info, parent };
    let mut image = Image::from_source(path, "qcow2 (as input disk)", disk);
    image.additional_files = additional_files;
    image.block_size = Some(block_size);
    image.stored_blocks = Some(stored);
    image.notes = notes;
    Ok(image)
}

/// One state of a qcow2 file read through its own tables.
struct Disk {
    raw: Raw,
    info: RecoveryInfo,
    parent: Option<Image>,
}

impl ByteSource for Disk {
    fn len(&self) -> u64 {
        self.info.size
    }

    fn read_at(&mut self, offset: u64, out: &mut [u8]) -> io::Result<()> {
        let parent = self
            .parent
            .as_mut()
            .map(|parent| parent as &mut dyn ByteSource);
        self.info.read(&mut self.raw, parent, offset, out)
    }
}

/// Read bytes that may lie past the end of the source. Those read as zeros.
fn read_padded(raw: &mut impl ByteSource, offset: Option<u64>, out: &mut [u8]) -> io::Result<()> {
    match offset.filter(|at| at.checked_add(out.len() as u64).is_some()) {
        Some(at) => raw.read_at(at, out),
        None => {
            out.fill(0);
            Ok(())
        }
    }
}

/// The guest map as the tables give it, before the report is built.
struct Tables {
    len: u64,
    block_size: u64,
    blocks: BTreeMap<u64, u64>,
    /// Sub-ranges this file holds for a partly allocated cluster.
    partial: PartialBlocks,
    /// End of the last allocated subcluster of a partly allocated cluster.
    partial_end: BTreeMap<u64, u64>,
    compressed: CompressedBlocks,
    notes: Vec<String>,
    snapshots: Vec<Snapshot>,
    snapshot_end: u64,
    selected: Option<usize>,
    unread_directory: Option<SnapshotDirectory>,
    unread_snapshot_l1: Option<(u64, u64)>,
    l2: usize,
    l2_end: u64,
    unread_l2: Vec<u64>,
    zeros: Vec<u64>,
    partial_zeros: PartialBlocks,
    backing_file: Option<String>,
}

fn parse(
    raw: &mut impl ByteSource,
    snapshot: Option<&str>,
    mode: Mode,
) -> io::Result<RecoveryInfo> {
    const EXTERNAL_DATA: u64 = 4;
    const EXTENDED_L2: u64 = 16;
    let mut header = [0; 112];
    raw.read_at(0, &mut header)?;
    let version = be_u32(&header, 4);
    let bits = be_u32(&header, 20);
    let mut len = be_u64(&header, 24);
    if !header.starts_with(b"QFI\xfb")
        || !(2..=3).contains(&version)
        || !(9..=21).contains(&bits)
        || len == 0
    {
        return Err(invalid("qcow2: invalid header"));
    }
    let incompatible = if version == 3 { be_u64(&header, 72) } else { 0 };
    let extended = incompatible & EXTENDED_L2 != 0;
    let block_size = 1u64 << bits;
    let entry_size = if extended { 16 } else { 8 };
    let entries = block_size / entry_size as u64;
    let active = (be_u64(&header, 40), u64::from(be_u32(&header, 36)));
    if active.1 * entries < len.div_ceil(block_size)
        || active.0 == 0
        || !active.0.is_multiple_of(block_size)
    {
        return Err(invalid("qcow2: invalid L1 table geometry"));
    }
    if mode == Mode::File && u128::from(active.0) + u128::from(active.1) * 8 > raw.len().into() {
        // A missing table would read as zeros and pass for an empty disk.
        return Err(invalid("qcow2: L1 table lies past the end of the file"));
    }
    let compression_type = if version == 3 && be_u32(&header, 100) > 104 {
        header[104]
    } else {
        0
    };
    // Clusters of an unknown compression type do not decode and read as zeros.
    let codec = if compression_type == 1 {
        Compression::zstd()
    } else {
        Compression::Deflate
    };
    let mut notes = Vec::new();
    if incompatible & EXTERNAL_DATA != 0 {
        notes.push(
            "guest data lives in an external data file; only metadata is in this file".into(),
        );
    }
    if incompatible & 1 != 0 {
        notes.push("dirty flag set (refcounts may be stale; lazy refcounts)".into());
    }
    if incompatible & 2 != 0 {
        notes.push("image marked corrupt by its writer".into());
    }
    let active_tables = len.div_ceil(block_size).div_ceil(entries);
    let directory = SnapshotDirectory {
        offset: be_u64(&header, 64),
        count: be_u32(&header, 60),
        cluster: block_size,
        guest_blocks: len.div_ceil(block_size),
        l2_entries: entries,
    };
    let (snapshots, snapshot_end) = read_snapshots(
        raw,
        directory.offset,
        directory.count,
        block_size,
        active_tables,
        &mut notes,
    )?;
    // Zeros or a malformed first entry: the table is not mapped yet.
    let unread_directory = (snapshots.is_empty() && directory.unread(raw)?).then_some(directory);
    let mut selected = None;
    let (l1_offset, l1_count) = if let Some(key) = snapshot {
        selected = select_snapshot(&snapshots, key);
        if let Some(index) = selected {
            let selected = &snapshots[index];
            if selected.size != 0 {
                len = selected.size;
            }
            (selected.l1, selected.count)
        } else if unread_directory.is_some() {
            notes.push(format!(
                "snapshot table not readable yet; the active state stands in for snapshot {}",
                name_repr(key)
            ));
            active
        } else {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("qcow2 snapshot {key:?} not found"),
            ));
        }
    } else {
        if !snapshots.is_empty() {
            let names = snapshots
                .iter()
                .take(8)
                .map(|s| format!("{}:{}", s.id, s.name))
                .collect::<Vec<_>>();
            notes.push(format!("{} internal snapshot(s) ({}); the active state is read (--snapshot ID|NAME|all for the others)",
                snapshots.len(), names.join(", ")));
        }
        active
    };

    let name_offset = be_u64(&header, 8);
    let name_size = be_u32(&header, 16) as usize;
    let mut backing_file = None;
    if name_offset != 0 && (1..1024).contains(&name_size) {
        let mut name = vec![0; name_size];
        read_padded(raw, Some(name_offset), &mut name)?;
        backing_file = Some(String::from_utf8_lossy(&name).into_owned());
    }

    let guest_blocks = len.div_ceil(block_size);
    // A damaged saved L1 can cover part of the disk. Its declared table bounds
    // are the only source of mappings for that view.
    let mut tables_to_read = l1_count.min(guest_blocks.div_ceil(entries));
    if tables_to_read > MAX_L1 {
        notes.push(format!(
            "L1 table of {tables_to_read} entries is implausible; only the first {MAX_L1} read"
        ));
        tables_to_read = MAX_L1;
    }
    let mut tables = Tables {
        len,
        block_size,
        blocks: BTreeMap::new(),
        partial: PartialBlocks::new(),
        partial_end: BTreeMap::new(),
        compressed: CompressedBlocks {
            codec,
            ..Default::default()
        },
        notes,
        snapshots,
        snapshot_end,
        selected,
        unread_directory,
        unread_snapshot_l1: None,
        l2: 0,
        l2_end: 0,
        unread_l2: Vec::new(),
        zeros: Vec::new(),
        partial_zeros: PartialBlocks::new(),
        backing_file,
    };
    let compression_shift = 62 - (bits - 8);
    let compression_mask = (1 << compression_shift) - 1;
    let unit = block_size / 32;
    let mut visited = HashSet::new();
    let mut l1 = [0; 8192];
    let mut l2 = vec![0; block_size as usize];
    let mut l1_has_entries = false;
    let mut table = 0;
    while table < tables_to_read {
        let count = (tables_to_read - table).min((l1.len() / 8) as u64);
        let group = &mut l1[..count as usize * 8];
        read_padded(raw, l1_offset.checked_add(table * 8), group)?;
        for (index, slot) in group.as_chunks::<8>().0.iter().enumerate() {
            let entry = be_u64(slot, 0);
            l1_has_entries |= entry != 0;
            let physical = entry & OFFSET;
            // An L2 table is never shared within one L1: the first guest range keeps it.
            if physical == 0 || !visited.insert(physical) {
                continue;
            }
            tables.l2 += 1;
            tables.l2_end = tables.l2_end.max(physical + block_size);
            read_padded(raw, Some(physical), &mut l2)?;
            // Zeros or malformed entries: read through a wrong placement, or not mapped yet.
            if l2.iter().all(|&byte| byte == 0)
                || l2_check(&l2, block_size, extended) == Some(false)
            {
                tables.unread_l2.push(physical);
                continue;
            }
            let first = (table + index as u64) * entries;
            for (index, slot) in l2
                .chunks_exact(entry_size)
                .take((guest_blocks - first).min(entries) as usize)
                .enumerate()
            {
                let entry = be_u64(slot, 0);
                let block = first + index as u64;
                if entry & COMPRESSED != 0 {
                    let offset = entry & compression_mask;
                    let sectors = ((entry & (COMPRESSED - 1)) >> compression_shift) + 1;
                    let bytes = sectors * 512 - (offset % 512);
                    tables
                        .compressed
                        .locations
                        .insert(block, (offset, bytes as usize));
                    continue;
                }
                let physical = entry & OFFSET;
                if !extended {
                    if entry & 1 != 0 && version == 3 {
                        tables.zeros.push(block);
                    } else if physical != 0 {
                        tables.blocks.insert(block, physical);
                    }
                    continue;
                }
                let bitmap = be_u64(slot, 8);
                let (present, zero) = (bitmap as u32, (bitmap >> 32) as u32);
                if physical != 0 && present != 0 {
                    tables.blocks.insert(block, physical);
                    if present != u32::MAX {
                        tables
                            .partial_end
                            .insert(block, u64::from(32 - present.leading_zeros()) * unit);
                    }
                    // Subclusters marked as zeros in part of a cluster read as zeros
                    // even where the same entry marks them allocated.
                    let held = if zero == u32::MAX {
                        present
                    } else {
                        present & !zero
                    };
                    if held != u32::MAX {
                        tables.partial.insert(block, ranges(held, unit));
                    }
                }
                if zero == u32::MAX {
                    tables.zeros.push(block);
                } else if zero != 0 {
                    tables.partial_zeros.insert(block, ranges(zero, unit));
                }
            }
        }
        table += count;
    }
    if selected.is_some() && tables_to_read != 0 && !l1_has_entries {
        tables.unread_snapshot_l1 = Some((l1_offset, l1_count));
    }
    recovery_info(raw, &header, tables, mode)
}

#[derive(Clone)]
pub struct Snapshot {
    pub id: String,
    pub name: String,
    pub l1: u64,
    pub count: u64,
    pub size: u64,
    pub date_seconds: u32,
    pub clock_nanoseconds: u64,
    pub state_size: u64,
}

#[derive(Clone, Copy)]
pub struct SnapshotDirectory {
    pub offset: u64,
    count: u32,
    pub cluster: u64,
    guest_blocks: u64,
    l2_entries: u64,
}

impl SnapshotDirectory {
    pub const ANCHOR_LENGTH: u64 = 40 + 24 + 64 + 64;

    pub fn from_host(raw: &mut impl ByteSource, header: u64) -> io::Result<Option<Self>> {
        let mut data = [0; 112];
        if raw.evidence_end().saturating_sub(header) < data.len() as u64 {
            return Ok(None);
        }
        raw.read_at(header, &mut data)?;
        let bits = be_u32(&data, 20);
        let version = be_u32(&data, 4);
        let offset = be_u64(&data, 64);
        let count = be_u32(&data, 60);
        if data[..4] != *b"QFI\xfb"
            || !matches!(version, 2 | 3)
            || !(9..=21).contains(&bits)
            || count == 0
            || offset == 0
            || !offset.is_multiple_of(8)
        {
            return Ok(None);
        }
        let cluster = 1 << bits;
        let width = if version == 3 && be_u64(&data, 72) & 16 != 0 {
            16
        } else {
            8
        };
        Ok(Some(Self {
            offset,
            count,
            cluster,
            guest_blocks: be_u64(&data, 24).div_ceil(cluster),
            l2_entries: cluster / width,
        }))
    }

    pub fn check(&self, data: &[u8]) -> Option<bool> {
        if data.iter().all(|&byte| byte == 0) {
            return None;
        }
        if data.len() < 40 {
            return Some(false);
        }
        let at = be_u64(data, 0);
        let count = u64::from(be_u32(data, 8));
        let id = u16::from_be_bytes([data[12], data[13]]) as usize;
        let name = u16::from_be_bytes([data[14], data[15]]) as usize;
        let extra = be_u32(data, 36) as usize;
        if at == 0
            || !at.is_multiple_of(self.cluster)
            || !(1..=1 << 22).contains(&count)
            || count * self.l2_entries < self.guest_blocks
            || extra > 1024
            || !extra.is_multiple_of(8)
            || !(1..=64).contains(&id)
            || name > 1024
            || 40 + extra + id > data.len()
        {
            return Some(false);
        }
        Some(
            data[40 + extra..40 + extra + id]
                .iter()
                .all(|byte| (33..127).contains(byte)),
        )
    }

    pub fn read(&self, raw: &mut impl ByteSource) -> io::Result<(Vec<Snapshot>, u64)> {
        read_snapshots(
            raw,
            self.offset,
            self.count,
            self.cluster,
            self.guest_blocks.div_ceil(self.l2_entries),
            &mut Vec::new(),
        )
    }
}

impl SnapshotDirectory {
    /// The header says where the table is but it reads as zeros or as a
    /// malformed first entry: it is not mapped yet.
    fn unread(self, raw: &mut impl ByteSource) -> io::Result<bool> {
        if self.count == 0 || self.offset == 0 {
            return Ok(false);
        }
        let mut first = [0; 4096];
        read_padded(raw, Some(self.offset), &mut first)?;
        Ok(first[..40] == [0; 40] || self.check(&first) == Some(false))
    }
}

pub fn snapshot_l1_check(data: &[u8], cluster: u64) -> Option<bool> {
    if data.iter().all(|&byte| byte == 0) {
        return None;
    }
    let mut used = false;
    for entry in data
        .as_chunks::<8>()
        .0
        .iter()
        .map(|slot| be_u64(slot, 0))
        .filter(|&entry| entry != 0)
    {
        if entry & 0x7f00_0000_0000_01ff != 0
            || !(entry & 0x00ff_ffff_ffff_fe00).is_multiple_of(cluster)
        {
            return Some(false);
        }
        used = true;
    }
    Some(used)
}

fn read_snapshots(
    raw: &mut impl ByteSource,
    offset: u64,
    count: u32,
    cluster: u64,
    tables: u64,
    notes: &mut Vec<String>,
) -> io::Result<(Vec<Snapshot>, u64)> {
    let mut snapshots = Vec::new();
    let mut end = 0;
    if offset == 0 || !offset.is_multiple_of(8) {
        return Ok((snapshots, end));
    }
    // An entry past the end of the source reads as zeros and ends the table.
    let mut offset = Some(offset);
    for index in 0..count.min(65_536) {
        let mut entry = [0; 40];
        read_padded(raw, offset, &mut entry)?;
        let Some(start) = offset.filter(|_| entry != [0; 40]) else {
            break;
        };
        let l1 = be_u64(&entry, 0);
        let l1_count = u64::from(be_u32(&entry, 8));
        let id = u16::from_be_bytes([entry[12], entry[13]]) as usize;
        let name = u16::from_be_bytes([entry[14], entry[15]]) as usize;
        let extra = be_u32(&entry, 36) as usize;
        let len = entry.len() + id + name + extra;
        if extra > 1024
            || !extra.is_multiple_of(8)
            || l1 == 0
            || l1 >= 1 << 44
            || !l1.is_multiple_of(cluster)
            || l1_count > (tables.saturating_mul(4)).max(64)
            || id > 1024
            || name > 1024
        {
            notes.push(format!(
                "snapshot table entry {index} is malformed; {index} of {count} read"
            ));
            break;
        }
        let mut contents = vec![0; extra + id + name];
        read_padded(raw, start.checked_add(entry.len() as u64), &mut contents)?;
        snapshots.push(Snapshot {
            id: String::from_utf8_lossy(&contents[extra..extra + id]).into_owned(),
            name: String::from_utf8_lossy(&contents[extra + id..]).into_owned(),
            l1,
            count: l1_count,
            size: if extra >= 16 { be_u64(&contents, 8) } else { 0 },
            date_seconds: be_u32(&entry, 16),
            clock_nanoseconds: be_u64(&entry, 24),
            state_size: u64::from(be_u32(&entry, 32)).max(if extra >= 8 {
                be_u64(&contents, 0)
            } else {
                0
            }),
        });
        end = start.saturating_add(len as u64);
        offset = start.checked_add(len.next_multiple_of(8) as u64);
    }
    Ok((snapshots, end))
}

pub struct RecoveryInfo {
    pub version: u32,
    pub cluster_size: u64,
    pub extended_l2: bool,
    pub compression: &'static str,
    pub refcount_bits: u128,
    pub l2_tables: usize,
    pub unread_l2: usize,
    pub unread_l2_offsets: Vec<u64>,
    pub backing_file: Option<String>,
    pub backing_format: Option<String>,
    pub encryption: Option<String>,
    pub luks_details: Option<LuksDetails>,
    pub key_check: Option<&'static str>,
    pub key_slot: Option<usize>,
    pub snapshots: Vec<Snapshot>,
    pub selected: Option<usize>,
    pub unread_snapshot_directory: Option<SnapshotDirectory>,
    pub unread_snapshot_l1: Option<(u64, u64)>,
    snapshot_table: Option<Range<u64>>,
    pub file_size: u64,
    pub metadata_end: u64,
    pub size: u64,
    pub zero_clusters: usize,
    pub compressed_clusters: usize,
    pub stored: Vec<(u64, u64, u64)>,
    pub warnings: Vec<String>,
    encryption_warning: Option<usize>,
    crypto_header: Option<(u64, u64)>,
    decryption: Option<Decryption>,
    map: MappedDisk,
    compressed: CompressedBlocks,
    /// Bytes the cached compressed cluster decoded to.
    decoded: usize,
}

#[derive(Clone, Serialize)]
#[serde(untagged)]
pub enum LuksDetails {
    Header(LuksHeader),
    Missing {},
}

#[derive(Clone, Serialize)]
pub struct LuksHeader {
    version: u16,
    cipher: String,
    mode: String,
    hash: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    key_bytes: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    uuid: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    mk_iter: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    active_slots: Option<Vec<usize>>,
}

impl LuksHeader {
    fn parse(header: &[u8; 592]) -> Option<Self> {
        if !header.starts_with(b"LUKS\xba\xbe") {
            return None;
        }
        let version = u16::from_be_bytes([header[6], header[7]]);
        let ascii = |range: Range<usize>| {
            header[range]
                .iter()
                .copied()
                .take_while(|&byte| byte != 0)
                .map(|byte| {
                    if byte.is_ascii() {
                        char::from(byte)
                    } else {
                        '\u{fffd}'
                    }
                })
                .collect()
        };
        let v1 = version == 1;
        Some(Self {
            version,
            cipher: ascii(8..40),
            mode: ascii(40..72),
            hash: ascii(72..104),
            key_bytes: v1.then(|| be_u32(header, 108)),
            uuid: v1.then(|| ascii(168..208)),
            mk_iter: v1.then(|| be_u32(header, 164)),
            active_slots: v1.then(|| {
                (0..8)
                    .filter(|&slot| be_u32(header, 208 + slot * 48) == 0x00ac_71f3)
                    .collect()
            }),
        })
    }
}

struct Decryption {
    key: RecoveryCipher,
    scratch: Zeroizing<Vec<u8>>,
}

/// Cipher and IV rule used to test stored QCOW2 data at a proposed host location.
#[derive(Clone)]
pub struct RecoveryCipher {
    cipher: Arc<SectorCipher>,
    physical: bool,
}

impl RecoveryCipher {
    fn basis(&self, file: u64, guest: u64) -> u64 {
        if self.physical {
            file
        } else {
            guest
        }
    }

    pub fn read_anchor(
        &self,
        source: &mut impl ByteSource,
        host: u64,
        file: u64,
        guest: u64,
        out: &mut [u8],
    ) -> io::Result<bool> {
        let basis = self.basis(file, guest);
        let shift = (basis % 512) as usize;
        let length = (shift + out.len()).next_multiple_of(512);
        let Some(start) = host.checked_sub(shift as u64) else {
            return Ok(false);
        };
        if length as u64 > source.evidence_end().saturating_sub(start) {
            return Ok(false);
        }
        let mut sector = Zeroizing::new([0; 512]);
        let mut buffer;
        let bytes = if length <= sector.len() {
            &mut sector[..length]
        } else {
            buffer = Zeroizing::new(vec![0; length]);
            buffer.as_mut_slice()
        };
        source.read_at(start, bytes)?;
        self.cipher.decrypt(bytes, basis / 512);
        out.copy_from_slice(&bytes[shift..shift + out.len()]);
        Ok(true)
    }
}

impl Decryption {
    fn new(cipher: SectorCipher, physical: bool) -> Self {
        Self {
            key: RecoveryCipher {
                cipher: Arc::new(cipher),
                physical,
            },
            scratch: Zeroizing::new(Vec::new()),
        }
    }

    fn read(
        &mut self,
        file: &mut impl ByteSource,
        at: u64,
        guest: u64,
        out: &mut [u8],
    ) -> io::Result<()> {
        let basis = self.key.basis(at, guest);
        let shift = (basis % 512) as usize;
        if shift == 0 && out.len().is_multiple_of(512) {
            file.read_at(at, out)?;
            self.key.cipher.decrypt(out, basis / 512);
        } else {
            self.scratch
                .resize((shift + out.len()).next_multiple_of(512), 0);
            file.read_at(at - shift as u64, &mut self.scratch)?;
            self.key.cipher.decrypt(&mut self.scratch, basis / 512);
            out.copy_from_slice(&self.scratch[shift..shift + out.len()]);
        }
        Ok(())
    }
}

impl RecoveryInfo {
    pub fn pending_snapshot_tables(&self) -> u8 {
        u8::from(self.unread_snapshot_directory.is_some())
            + u8::from(self.unread_snapshot_l1.is_some())
    }

    pub fn snapshot_metadata_ranges(&self) -> impl Iterator<Item = Range<u64>> + '_ {
        self.snapshot_table
            .clone()
            .into_iter()
            .chain(self.unread_snapshot_directory.map(|table| {
                table.offset
                    ..table
                        .offset
                        .saturating_add(SnapshotDirectory::ANCHOR_LENGTH)
            }))
            .chain(
                self.snapshots
                    .iter()
                    .map(|view| view.l1..view.l1.saturating_add(view.count * 8)),
            )
            .filter(|extent| extent.start < extent.end && extent.end <= self.file_size)
    }

    pub fn recovery_cipher(&self) -> Option<&RecoveryCipher> {
        self.decryption.as_ref().map(|decryption| &decryption.key)
    }

    pub fn crypto_header_extent(&self) -> Option<Range<u64>> {
        let (start, length) = self.crypto_header?;
        let end = start.checked_add(length)?;
        ((1..=64 << 20).contains(&length) && end <= self.file_size).then_some(start..end)
    }

    pub fn iv_sectors(&self) -> Option<&'static str> {
        self.decryption.as_ref().map(|decryption| {
            if decryption.key.physical {
                "host file offset"
            } else {
                "guest offset"
            }
        })
    }

    pub fn unlock(&mut self, file: &mut impl ByteSource, secret: &luks::Secret) -> io::Result<()> {
        let Some(index) = self.encryption_warning.take() else {
            return Ok(());
        };
        let bytes: &[u8] = &secret.bytes;
        let stripped = bytes
            .strip_suffix(b"\r\n")
            .or_else(|| bytes.strip_suffix(b"\n"));
        let warning = match self.encryption.as_deref() {
            Some("aes") => self.unlock_aes(file, std::iter::once(bytes).chain(stripped))?,
            Some("luks") => {
                let alternative =
                    stripped.map(|bytes| luks::Secret::new(luks::KeyKind::Keyfile, bytes.to_vec()));
                self.unlock_luks(file, std::iter::once(secret).chain(alternative.as_ref()))?
            }
            _ => return Ok(()),
        };
        if let Some(warning) = warning {
            self.warnings[index] = warning.into();
        } else {
            self.warnings.remove(index);
        }
        Ok(())
    }

    fn unlock_aes<'a>(
        &mut self,
        file: &mut impl ByteSource,
        secrets: impl Iterator<Item = &'a [u8]>,
    ) -> io::Result<Option<&'static str>> {
        let plain = self.stored.len() - self.compressed_clusters;
        let mut samples = Vec::new();
        for &(block, at, _) in self.stored[..plain].iter().take(16) {
            let mut bytes = [0; 512];
            file.read_at(at, &mut bytes)?;
            samples.push((block * (self.cluster_size / 512), bytes));
        }
        for secret in secrets {
            let mut key = Zeroizing::new([0; 16]);
            let n = key.len().min(secret.len());
            key[..n].copy_from_slice(&secret[..n]);
            let cipher = SectorCipher::new("cbc", "plain64", &*key, None)?;
            if samples.is_empty()
                || samples.iter().any(|&(sector, mut bytes)| {
                    cipher.decrypt(&mut bytes, sector);
                    bytes.iter().filter(|&&byte| byte == 0).count() >= 256
                        || bytes[510..] == [0x55, 0xaa]
                        || matches!(&bytes[3..11], b"NTFS    " | b"EXFAT   ")
                })
            {
                self.key_check = Some(if samples.is_empty() {
                    "none possible (no stored cluster readable yet)"
                } else {
                    "structured plaintext in the first stored clusters"
                });
                self.decryption = Some(Decryption::new(cipher, false));
                return Ok(None);
            }
        }
        Ok(Some("legacy AES: the given key does not decrypt the first stored clusters to anything structured (wrong key?): the guest is unreadable ciphertext"))
    }

    fn unlock_luks<'a>(
        &mut self,
        file: &mut impl ByteSource,
        secrets: impl Iterator<Item = &'a luks::Secret>,
    ) -> io::Result<Option<&'static str>> {
        let Some((offset, length)) = self.crypto_header else {
            return Ok(Some(
                "LUKS-encrypted image without an encryption header extension",
            ));
        };
        let mut header = [0; 592];
        if offset
            .checked_add(length)
            .is_some_and(|end| end <= file.len())
            && length >= header.len() as u64
        {
            file.read_at(offset, &mut header)?;
        }
        let Some(header) = LuksHeader::parse(&header) else {
            self.luks_details = Some(LuksDetails::Missing {});
            return Ok(Some("LUKS header not readable (yet)"));
        };
        self.luks_details = Some(LuksDetails::Header(header));
        for secret in secrets {
            let read = |at: u64, out: &mut [u8]| {
                if at.saturating_add(out.len() as u64) > length {
                    return Err(invalid("QCOW2 key slot extends beyond the LUKS header"));
                }
                file.read_at(offset + at, out)
            };
            if let Ok(key) = luks::open_luks1(read, secret) {
                self.key_slot = key.info["unlocked_with"]
                    .as_str()
                    .and_then(|how| how.strip_prefix("key slot "))
                    .and_then(|slot| slot.parse().ok());
                self.decryption = Some(Decryption::new(key.cipher, true));
                return Ok(None);
            }
        }
        Ok(Some(
            "no LUKS key slot opens with the given key: the guest is unreadable ciphertext",
        ))
    }

    pub fn read(
        &mut self,
        file: &mut impl ByteSource,
        parent: Option<&mut dyn ByteSource>,
        offset: u64,
        out: &mut [u8],
    ) -> io::Result<()> {
        let available = self.size.saturating_sub(offset).min(out.len() as u64) as usize;
        let (bytes, tail) = out.split_at_mut(available);
        tail.fill(0);
        let mut parent = parent;
        self.map.read(
            offset,
            bytes,
            parent.is_some(),
            |source, guest, out| match source {
                Source::Container(at) => match &mut self.decryption {
                    Some(decryption) => decryption.read(file, at, guest, out),
                    None => file.read_at(at, out),
                },
                Source::Parent(at) => parent.as_mut().expect("parent is present").read_at(at, out),
                Source::Compressed(block, within) => {
                    // A stream that is not complete reads as zeros, and so does
                    // the rest of a cluster after a short one.
                    if load_compressed(
                        file,
                        block,
                        self.cluster_size,
                        &mut self.compressed,
                        &mut self.decoded,
                    )? {
                        out.copy_from_slice(
                            &self.compressed.decoded[within as usize..within as usize + out.len()],
                        );
                    } else {
                        out.fill(0);
                    }
                    Ok(())
                }
            },
        )
    }

    /// Guest spans use Parent for absent sectors and None for explicit zeros.
    pub fn span_at(&self, offset: u64, end: u64) -> (u64, Option<Source>) {
        if offset >= self.size {
            (end, Some(Source::Parent(offset)))
        } else {
            self.map.span_at(offset, end.min(self.size))
        }
    }

    pub fn compressed_offset(&self, block: u64) -> Option<u64> {
        self.compressed.locations.get(&block).map(|&(file, _)| file)
    }

    pub fn compressed_extent(&self, block: u64) -> Option<(u64, u64)> {
        self.compressed
            .locations
            .get(&block)
            .map(|&(offset, length)| (offset, length as u64))
    }

    /// Reset decoded cluster contents before reading through a different file map.
    pub fn clear_compressed_cache(&mut self) {
        self.compressed.cache = None;
    }

    /// A compressed cluster is evidence when its bytes are one complete stream
    /// that fills the cluster, or the part of it inside the disk.
    pub fn check_compressed(&mut self, file: &mut impl ByteSource, block: u64) -> io::Result<bool> {
        if !self.compressed.locations.contains_key(&block) {
            return Ok(false);
        }
        let needed = self
            .size
            .saturating_sub(block * self.cluster_size)
            .min(self.cluster_size) as usize;
        Ok(load_compressed(
            file,
            block,
            self.cluster_size,
            &mut self.compressed,
            &mut self.decoded,
        )? && self.decoded >= needed)
    }

    /// Read an anchor from the physical container offset implied by the guest block map.
    pub fn read_stored(
        &mut self,
        file: &mut impl ByteSource,
        physical: u64,
        virtual_offset: u64,
        bytes: &mut [u8],
    ) -> io::Result<()> {
        match &mut self.decryption {
            Some(decryption) => decryption.read(file, physical, virtual_offset, bytes),
            None => file.read_at(physical, bytes),
        }
    }

    pub fn valid_compressed_blocks(&mut self, file: &mut impl ByteSource) -> io::Result<usize> {
        let mut count = 0;
        let blocks: Vec<_> = self.compressed.locations.keys().copied().collect();
        for block in blocks {
            count += usize::from(self.check_compressed(file, block)?);
        }
        Ok(count)
    }
}

/// Decode a compressed cluster into the cache. False when its bytes are not one
/// complete stream of at most a cluster.
fn load_compressed(
    file: &mut impl ByteSource,
    block: u64,
    size: u64,
    compressed: &mut CompressedBlocks,
    decoded: &mut usize,
) -> io::Result<bool> {
    if compressed.cache == Some(block) {
        return Ok(true);
    }
    compressed.cache = None;
    let (offset, length) = compressed.locations[&block];
    compressed.input.resize(length, 0);
    compressed.decoded.resize(size as usize + 1, 0);
    read_padded(file, Some(offset), &mut compressed.input)?;
    let Ok(written) =
        compressed
            .codec
            .decode(&compressed.input, &mut compressed.decoded, size as usize)
    else {
        return Ok(false);
    };
    compressed.decoded[written..].fill(0);
    *decoded = written;
    compressed.cache = Some(block);
    Ok(true)
}

/// Check a full L2 table or a slot-aligned prefix as structural recovery evidence.
pub fn l2_check(data: &[u8], cluster: u64, extended: bool) -> Option<bool> {
    if !cluster.is_power_of_two() || !(512..=2 << 20).contains(&cluster) {
        return Some(false);
    }
    const OFFSET: u64 = 0x00ff_ffff_ffff_fe00;
    const RESERVED: u64 = 0x3f00_0000_0000_01fe;
    const COMPRESSED: u64 = 1 << 62;
    const COPIED: u64 = 1 << 63;
    let entry_size = if extended { 16 } else { 8 };
    let compression_shift = 62 - (cluster.trailing_zeros() - 8);
    let compression_mask = (1 << compression_shift) - 1;
    let mut used = 0;
    for slot in data[..data.len().min(cluster as usize)].chunks_exact(entry_size) {
        let entry = be_u64(slot, 0);
        if entry == 0 {
            continue;
        }
        let malformed = if entry & COMPRESSED != 0 {
            entry & COPIED != 0 || entry & compression_mask == 0
        } else {
            entry & RESERVED != 0 || !(entry & OFFSET).is_multiple_of(cluster)
        };
        if malformed {
            return Some(false);
        }
        used += 1;
    }
    (used >= 4).then_some(true)
}

pub fn read_recovery_info(
    raw: &mut impl ByteSource,
    snapshot: Option<&str>,
) -> io::Result<RecoveryInfo> {
    parse(raw, snapshot, Mode::Recovery)
}

fn ranges(mask: u32, unit: u64) -> Vec<(u64, u64)> {
    bitmap_ranges(&mask.to_le_bytes(), 32, unit, false)
        .into_iter()
        .map(|range| (range.start, range.end))
        .collect()
}

fn select_snapshot(snapshots: &[Snapshot], name: &str) -> Option<usize> {
    snapshots
        .iter()
        .position(|entry| entry.id == name)
        .or_else(|| snapshots.iter().position(|entry| entry.name == name))
}

fn recovery_info(
    raw: &mut impl ByteSource,
    header: &[u8],
    mut tables: Tables,
    mode: Mode,
) -> io::Result<RecoveryInfo> {
    let block_size = tables.block_size;
    let version = be_u32(header, 4);
    let refcount_order = if version == 3 { be_u32(header, 96) } else { 4 };
    // No image has counts wider than 64 bits. A width that cannot be stated is 0.
    let refcount_bits = 1u128.checked_shl(refcount_order).unwrap_or(0);
    let refcount_offset = be_u64(header, 48);
    let refcount_clusters = u64::from(be_u32(header, 56));
    // Ends are sums of header fields and can pass 64 bits.
    let l1_end = u128::from(be_u64(header, 40)) + u128::from(be_u32(header, 36)) * 8;
    let refcount_end =
        u128::from(refcount_offset) + u128::from(refcount_clusters) * u128::from(block_size);
    let metadata_end = l1_end.max(refcount_end);
    let mut end = metadata_end.max(tables.l2_end.into());
    let stored = tables
        .blocks
        .iter()
        .map(|(&block, &offset)| (block, offset, block_size))
        .chain(
            tables
                .compressed
                .locations
                .iter()
                .map(|(&block, &(offset, count))| (block, offset, count as u64)),
        )
        .collect::<Vec<_>>();
    for (&block, &offset) in &tables.blocks {
        let last = tables
            .partial_end
            .get(&block)
            .map_or(block_size, |&end| end);
        end = end.max(u128::from(offset + last));
    }
    for &(offset, length) in tables.compressed.locations.values() {
        end = end.max(u128::from(offset + length as u64));
    }
    let (backing_format, crypto_header) = extensions(raw, header, block_size)?;
    // Snapshot and encryption tables read through a wrong placement can name any
    // offset. One far past everything else the file holds is not trusted.
    let far_cutoff = end * 2 + (64 << 20);
    let mut far = 0usize;
    for table_end in std::iter::once(u128::from(tables.snapshot_end))
        .chain(
            tables
                .snapshots
                .iter()
                .map(|sn| u128::from(sn.l1) + u128::from(sn.count) * 8),
        )
        .chain(
            crypto_header
                .filter(|&(_, size)| (1..=64 << 20).contains(&size))
                .map(|(offset, size)| u128::from(offset) + u128::from(size)),
        )
    {
        if table_end > far_cutoff {
            far += 1;
        } else {
            end = end.max(table_end);
        }
    }
    let mut notes = std::mem::take(&mut tables.notes);
    if !tables.unread_l2.is_empty() {
        notes.push(format!(
            "{} L2 table(s) not readable yet",
            tables.unread_l2.len()
        ));
    }
    if refcount_order <= 6 && refcount_offset != 0 {
        let (missing, inferred_end) = refcount_summary(
            raw,
            block_size,
            refcount_offset,
            refcount_clusters,
            1 << refcount_order,
            &tables.blocks,
            (!tables.unread_l2.is_empty()
                || tables.unread_directory.is_some()
                || tables.unread_snapshot_l1.is_some())
            .then_some(u64::from(be_u32(header, 60)) + 8),
        )?;
        if let Some(inferred_end) = inferred_end {
            end = end.max(inferred_end);
        }
        if missing != 0 {
            notes.push(format!("{missing} data cluster(s) have refcount 0 (image not cleanly closed, or refcount blocks not readable)"));
        }
    }
    if let Some(directory) = tables.unread_directory {
        end = end.max(u128::from(directory.offset) + u128::from(SnapshotDirectory::ANCHOR_LENGTH));
    }
    if mode == Mode::Recovery && end > raw.len().into() {
        // A container cannot be larger than the host image it lies on. Tables read
        // through a wrong placement, or a damaged header, can name any offset.
        return Err(invalid("qcow2: container is larger than the host image"));
    }
    let crypt_method = be_u32(header, 32);
    let encryption = match crypt_method {
        0 => None,
        1 => Some("aes".to_owned()),
        2 => Some("luks".to_owned()),
        other => Some(format!("method {other}")),
    };
    let encryption_warning = encryption.as_ref().map(|kind| {
        notes.push(if matches!(crypt_method, 1 | 2) {
            format!("encrypted image ({kind}) and no key given (--passphrase-file): the container is located and rebuilt from its own metadata only; the guest is unreadable ciphertext")
        } else {
            format!("encryption method {crypt_method} is unknown: guest data cannot be read")
        });
        notes.len() - 1
    });
    if far != 0 {
        notes.push(format!(
            "{far} snapshot/encryption table(s) named far past the rest of the file; ignored"
        ));
    }
    if let Some(name) = &tables.backing_file {
        notes.push(format!(
            "backing file {} is needed for unallocated clusters",
            name_repr(name)
        ));
    }
    let zero_clusters = tables.zeros.len();
    let compressed_clusters = tables.compressed.locations.len();
    let map = MappedDisk::new(
        tables.len,
        block_size,
        false,
        tables.blocks,
        tables.compressed.locations.keys().copied().collect(),
        tables.partial,
        (tables.zeros, tables.partial_zeros),
    )?;
    let compression = match tables.compressed.codec {
        Compression::Deflate => "deflate",
        _ => "zstd",
    };
    let saturate = |value: u128| u64::try_from(value).unwrap_or(u64::MAX);
    Ok(RecoveryInfo {
        version,
        cluster_size: block_size,
        extended_l2: version == 3 && be_u64(header, 72) & 16 != 0,
        compression,
        refcount_bits,
        l2_tables: tables.l2,
        unread_l2: tables.unread_l2.len(),
        unread_l2_offsets: tables.unread_l2,
        backing_file: tables.backing_file,
        backing_format,
        encryption,
        luks_details: None,
        key_check: None,
        key_slot: None,
        snapshots: tables.snapshots,
        selected: tables.selected,
        unread_snapshot_directory: tables.unread_directory,
        unread_snapshot_l1: tables.unread_snapshot_l1,
        snapshot_table: (tables.snapshot_end > be_u64(header, 64))
            .then_some(be_u64(header, 64)..tables.snapshot_end),
        file_size: saturate(end),
        metadata_end: saturate(metadata_end.max(block_size.into())),
        size: tables.len,
        zero_clusters,
        compressed_clusters,
        stored,
        warnings: notes,
        encryption_warning,
        crypto_header,
        decryption: None,
        map,
        compressed: tables.compressed,
        decoded: 0,
    })
}

type Extensions = (Option<String>, Option<(u64, u64)>);

fn extensions(raw: &mut impl ByteSource, header: &[u8], cluster: u64) -> io::Result<Extensions> {
    let start = if be_u32(header, 4) == 3 {
        u64::from(be_u32(header, 100))
    } else {
        72
    };
    if start >= cluster {
        return Ok((None, None));
    }
    let mut data = vec![0; (cluster - start) as usize];
    raw.read_at(start, &mut data)?;
    let (mut format, mut crypto) = (None, None);
    let mut cursor = 0;
    while cursor + 8 <= data.len() {
        let kind = be_u32(&data, cursor);
        let len = be_u32(&data, cursor + 4) as usize;
        if kind == 0 {
            break;
        }
        // A length that runs past the cluster keeps the bytes that are there.
        let value = &data[cursor + 8..data.len().min(cursor + 8 + len)];
        match kind {
            0xe279_2aca => format = Some(String::from_utf8_lossy(value).into_owned()),
            0x0537_be77 if value.len() >= 16 => crypto = Some((be_u64(value, 0), be_u64(value, 8))),
            _ => {}
        }
        cursor += 8 + len.next_multiple_of(8);
    }
    Ok((format.filter(|format| !format.is_empty()), crypto))
}

fn refcount_summary(
    raw: &mut impl ByteSource,
    cluster: u64,
    offset: u64,
    clusters: u64,
    bits: u64,
    stored: &BTreeMap<u64, u64>,
    infer_limit: Option<u64>,
) -> io::Result<(usize, Option<u128>)> {
    let mut wanted = BTreeMap::<u64, Vec<u64>>::new();
    let per_block = cluster * 8 / bits;
    for &address in stored.values() {
        let id = address / cluster;
        wanted
            .entry(id / per_block)
            .or_default()
            .push(id % per_block);
    }
    let mut any = false;
    let mut modest = 0;
    let mut last_modest = None;
    let mut verified = 0;
    let mut pointers = [0; 8192];
    let mut block = vec![0; cluster as usize];
    let count = clusters.min(64) * cluster / 8;
    let mut first = 0;
    while first < count {
        let length = (count - first).min(pointers.len() as u64 / 8);
        let bytes = &mut pointers[..length as usize * 8];
        read_padded(raw, offset.checked_add(first * 8), bytes)?;
        for (index, pointer) in bytes.as_chunks::<8>().0.iter().enumerate() {
            let address = u64::from_be_bytes(*pointer) & !0x1ff;
            if address == 0 {
                continue;
            }
            read_padded(raw, Some(address), &mut block)?;
            if block.iter().all(|&byte| byte == 0) {
                continue;
            }
            any = true;
            let table = first + index as u64;
            if let Some(max) = infer_limit {
                for id in 0..per_block {
                    if (1..=max).contains(&refcount(&block, bits, id)) {
                        modest += 1;
                        last_modest = Some(table * per_block + id);
                    }
                }
            }
            for id in wanted.remove(&table).into_iter().flatten() {
                verified += usize::from(refcount(&block, bits, id) != 0);
            }
        }
        first += length;
    }
    // The last cluster in use holds at least a sector.
    let inferred_end = last_modest
        .filter(|&last| modest >= (last + 1).div_ceil(2))
        .map(|last| u128::from(last) * u128::from(cluster) + 512);
    Ok((if any { stored.len() - verified } else { 0 }, inferred_end))
}

fn refcount(block: &[u8], bits: u64, id: u64) -> u64 {
    let byte = (id * bits / 8) as usize;
    if bits >= 8 {
        block[byte..byte + (bits / 8) as usize]
            .iter()
            .fold(0, |value, &next| (value << 8) | u64::from(next))
    } else {
        u64::from((block[byte] >> (id * bits % 8)) & ((1 << bits) - 1))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const C: usize = 512;
    const TABLE: u64 = 2 * C as u64;
    const UNREAD: &str = "1 L2 table(s) not readable yet";

    struct Bytes(Vec<u8>);

    impl ByteSource for Bytes {
        fn len(&self) -> u64 {
            self.0.len() as u64
        }

        fn read_at(&mut self, offset: u64, out: &mut [u8]) -> io::Result<()> {
            let stored = self.len().saturating_sub(offset).min(out.len() as u64) as usize;
            out[stored..].fill(0);
            if stored != 0 {
                out[..stored].copy_from_slice(&self.0[offset as usize..offset as usize + stored]);
            }
            Ok(())
        }
    }

    fn put32(data: &mut [u8], at: usize, value: u32) {
        data[at..at + 4].copy_from_slice(&value.to_be_bytes());
    }

    fn put64(data: &mut [u8], at: usize, value: u64) {
        data[at..at + 8].copy_from_slice(&value.to_be_bytes());
    }

    /// 512-byte clusters: the L1 table in cluster 1, an L2 table in cluster 2,
    /// clusters 4 to 11 filled with `a` to `h`.
    fn image(version: u32, guest_clusters: u64) -> Vec<u8> {
        let mut data = vec![0; 12 * C];
        data[..4].copy_from_slice(b"QFI\xfb");
        put32(&mut data, 4, version);
        put32(&mut data, 20, 9);
        put64(&mut data, 24, guest_clusters * C as u64);
        put32(&mut data, 36, 3);
        put64(&mut data, 40, C as u64);
        if version == 3 {
            put32(&mut data, 96, 4);
            put32(&mut data, 100, 104);
        }
        put64(&mut data, C, TABLE);
        for (index, cluster) in data[4 * C..].chunks_mut(C).enumerate() {
            cluster.fill(b'a' + index as u8);
        }
        data
    }

    fn stored(index: u64) -> u64 {
        (4 + index) * C as u64
    }

    fn guest(info: &mut RecoveryInfo, file: &mut Bytes, parent: Option<u8>) -> Vec<u8> {
        let mut out = vec![0xaa; info.size as usize];
        let mut parent = parent.map(|byte| Bytes(vec![byte; info.size as usize]));
        let parent = parent.as_mut().map(|parent| parent as &mut dyn ByteSource);
        info.read(file, parent, 0, &mut out).unwrap();
        out
    }

    fn cluster(guest: &[u8], index: usize) -> &[u8] {
        &guest[index * C..(index + 1) * C]
    }

    fn deflate(data: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(data.len() + 64);
        flate2::Compress::new(flate2::Compression::default(), false)
            .compress_vec(data, &mut out, flate2::FlushCompress::Finish)
            .unwrap();
        out
    }

    #[test]
    fn unknown_feature_bits_and_compression_types_do_not_refuse_the_image() {
        let mut data = image(3, 2);
        put64(&mut data, 72, (1 << 40) | 8 | 4);
        put32(&mut data, 100, 112);
        data[104] = 7;
        put64(&mut data, 2 * C, stored(0));
        let mut file = Bytes(data);
        for mode in [Mode::File, Mode::Recovery] {
            let mut info = parse(&mut file, None, mode).unwrap();
            assert_eq!(info.compression, "deflate");
            assert_eq!(
                info.warnings,
                ["guest data lives in an external data file; only metadata is in this file"]
            );
            let guest = guest(&mut info, &mut file, None);
            assert_eq!(cluster(&guest, 0), [b'a'; C]);
            assert_eq!(cluster(&guest, 1), [0; C]);
        }
        // Type 1 is zstd whether or not the feature bit says the field is used.
        put64(&mut file.0, 72, 0);
        file.0[104] = 1;
        assert_eq!(
            parse(&mut file, None, Mode::File).unwrap().compression,
            "zstd"
        );
    }

    #[test]
    fn damaged_table_entries_cost_their_table_only() {
        let mut data = image(3, 192);
        // Reserved bits of an L1 entry are ignored. A repeated L2 address keeps its
        // first guest range.
        put64(&mut data, C, TABLE | 1 << 60);
        put64(&mut data, C + 8, 3 * C as u64);
        put64(&mut data, C + 16, TABLE);
        put64(&mut data, 2 * C, stored(0));
        put64(&mut data, 2 * C + 8, 4096 * C as u64);
        put64(&mut data, 2 * C + 16, stored(2) | 1);
        // One entry with a reserved bit: the whole second table is not read.
        put64(&mut data, 3 * C, stored(3));
        put64(&mut data, 3 * C + 8, stored(4) | 2);
        let mut file = Bytes(data);
        let mut info = parse(&mut file, None, Mode::File).unwrap();
        assert_eq!(info.warnings, [UNREAD]);
        assert_eq!((info.l2_tables, info.unread_l2), (2, 1));
        assert_eq!(info.unread_l2_offsets, [3 * C as u64]);
        assert_eq!(info.stored.len(), 2);
        assert_eq!(info.zero_clusters, 1);
        let guest = guest(&mut info, &mut file, None);
        assert_eq!(cluster(&guest, 0), [b'a'; C]);
        // A data cluster past the end of the file reads as zeros.
        assert!(guest[C..].iter().all(|&byte| byte == 0));

        // An L2 table past the end of the file reads as zeros: not mapped.
        put64(&mut file.0, C + 8, 4096 * C as u64);
        let info = parse(&mut file, None, Mode::File).unwrap();
        assert_eq!(info.warnings, [UNREAD]);
        assert_eq!(info.unread_l2_offsets, [4096 * C as u64]);
    }

    #[test]
    fn version_2_has_no_zero_flag() {
        let mut data = image(2, 2);
        put64(&mut data, 2 * C, stored(0) | 1);
        put64(&mut data, 2 * C + 8, stored(1) | 1 << 63);
        let mut file = Bytes(data);
        let mut info = parse(&mut file, None, Mode::File).unwrap();
        assert_eq!((info.stored.len(), info.zero_clusters), (2, 0));
        let guest = guest(&mut info, &mut file, None);
        assert_eq!(cluster(&guest, 0), [b'a'; C]);
        assert_eq!(cluster(&guest, 1), [b'b'; C]);
    }

    #[test]
    fn compressed_clusters_that_do_not_decode_read_as_zeros() {
        let mut data = image(3, 5);
        let entry = |offset: usize| COMPRESSED | 1 << 61 | offset as u64;
        let full = deflate(&[b'x'; C]);
        let short = deflate(&[b'y'; 100]);
        data[6 * C..6 * C + full.len()].copy_from_slice(&full);
        data[8 * C..8 * C + short.len()].copy_from_slice(&short);
        put64(&mut data, 2 * C, entry(6 * C));
        put64(&mut data, 2 * C + 8, entry(8 * C));
        put64(&mut data, 2 * C + 16, entry(10 * C));
        // The descriptor names bytes past the end of the file.
        put64(&mut data, 2 * C + 24, entry(4096 * C));
        put64(&mut data, 2 * C + 32, entry(12 * C - 100));
        let mut file = Bytes(data);
        let mut info = parse(&mut file, None, Mode::File).unwrap();
        assert_eq!(info.compressed_clusters, 5);
        assert_eq!(info.compressed_extent(3), Some((4096 * C as u64, 1024)));
        let guest = guest(&mut info, &mut file, Some(0xee));
        assert_eq!(cluster(&guest, 0), [b'x'; C]);
        // A complete stream shorter than the cluster is followed by zeros.
        assert_eq!(cluster(&guest, 1)[..100], [b'y'; 100]);
        assert!(guest[C + 100..].iter().all(|&byte| byte == 0));
        // Only a stream that fills its cluster is placement evidence.
        let valid: Vec<_> = (0..5)
            .map(|block| info.check_compressed(&mut file, block).unwrap())
            .collect();
        assert_eq!(valid, [true, false, false, false, false]);
        assert_eq!(info.valid_compressed_blocks(&mut file).unwrap(), 1);
    }

    #[test]
    fn subcluster_bitmaps_are_read_as_they_stand() {
        let mut data = image(3, 4);
        put64(&mut data, 72, 16);
        let mut entry = |index: usize, value: u64, present: u32, zero: u32| {
            put64(&mut data, 2 * C + 16 * index, value);
            put64(
                &mut data,
                2 * C + 16 * index + 8,
                u64::from(zero) << 32 | u64::from(present),
            );
        };
        // Subcluster 2 is marked both allocated and zero: it reads as zeros.
        entry(0, stored(0), 0b0111, 0b0100);
        // Allocation bits without a host cluster store nothing.
        entry(1, 0, 1, 0);
        // Bit 0 of an extended entry is not a zero flag.
        entry(2, stored(1) | 1, u32::MAX, 0);
        // A compressed cluster ignores its bitmap.
        entry(3, COMPRESSED | (10 * C as u64), 5, 5);
        let mut file = Bytes(data);
        let mut info = parse(&mut file, None, Mode::File).unwrap();
        assert!(info.extended_l2 && info.warnings.is_empty());
        assert_eq!((info.stored.len(), info.compressed_clusters), (3, 1));
        let guest = guest(&mut info, &mut file, Some(0xee));
        assert_eq!(cluster(&guest, 0)[..32], [b'a'; 32]);
        assert_eq!(cluster(&guest, 0)[32..48], [0; 16]);
        assert_eq!(cluster(&guest, 0)[48..], [0xee; C - 48]);
        assert_eq!(cluster(&guest, 1), [0xee; C]);
        assert_eq!(cluster(&guest, 2), [b'b'; C]);
        assert_eq!(cluster(&guest, 3), [0; C]);

        // A cluster wholly marked zero still reads the subclusters it stores.
        let mut data = file.0;
        put64(&mut data, 2 * C + 8, u64::from(u32::MAX) << 32 | 0b11);
        let mut file = Bytes(data);
        let mut info = parse(&mut file, None, Mode::File).unwrap();
        assert_eq!(info.zero_clusters, 1);
        let whole = super::tests::guest(&mut info, &mut file, Some(0xee));
        assert_eq!(cluster(&whole, 0)[..32], [b'a'; 32]);
        assert_eq!(cluster(&whole, 0)[32..], [0xee; C - 32]);
    }

    #[test]
    fn names_and_extensions_past_the_end_are_padded() {
        let mut data = image(3, 2);
        let end = data.len();
        put64(&mut data, 2 * C, stored(0));
        data[end - 4..].copy_from_slice(b"base");
        put64(&mut data, 8, end as u64 - 4);
        put32(&mut data, 16, 6);
        // A backing format whose length runs past the first cluster.
        put32(&mut data, 104, 0xe279_2aca);
        put32(&mut data, 108, 4096);
        data[112..115].copy_from_slice(b"raw");
        let mut file = Bytes(data);
        let info = parse(&mut file, None, Mode::File).unwrap();
        assert_eq!(info.backing_file.as_deref(), Some("base\0\0"));
        assert_eq!(
            info.warnings,
            ["backing file 'base\\x00\\x00' is needed for unallocated clusters"]
        );
        let format = info.backing_format.unwrap();
        assert!(format.starts_with("raw\0") && format.len() == C - 112);

        // An encryption header extension cut short by the cluster is not one.
        put32(&mut file.0, 104, 0x0537_be77);
        put32(&mut file.0, 108, 4096);
        put32(&mut file.0, 100, C as u32 - 16);
        file.0.copy_within(104..112, C - 16);
        let info = parse(&mut file, None, Mode::File).unwrap();
        assert!(info.crypto_header.is_none() && info.backing_format.is_none());
        // A header length past the first cluster leaves no extensions.
        put32(&mut file.0, 100, 1 << 24);
        assert!(parse(&mut file, None, Mode::Recovery).is_ok());
    }

    #[test]
    fn a_snapshot_entry_at_the_end_of_the_file_is_read_padded() {
        let mut data = image(3, 2);
        let table = data.len() - 48;
        data[table..].fill(0);
        put32(&mut data, 60, 2);
        put64(&mut data, 64, table as u64);
        put64(&mut data, table, 3 * C as u64);
        put32(&mut data, table + 8, 1);
        data[table + 12..table + 16].copy_from_slice(&[0, 9, 0, 3]);
        data[table + 40..].copy_from_slice(b"snapshot");
        let mut file = Bytes(data);
        let info = parse(&mut file, None, Mode::File).unwrap();
        assert_eq!(info.snapshots.len(), 1);
        assert_eq!(info.snapshots[0].id, "snapshot\0");
        assert_eq!(info.snapshots[0].name, "\0\0\0");
        assert!(info.unread_snapshot_directory.is_none());
        // A table that is all zeros where the header names it is not mapped yet,
        // also at an offset no table can have.
        put64(&mut file.0, 64, 3 * C as u64 + 4);
        let info = parse(&mut file, Some("first"), Mode::Recovery).unwrap();
        assert!(info.unread_snapshot_directory.is_some() && info.selected.is_none());
        assert_eq!(
            info.warnings[0],
            "snapshot table not readable yet; the active state stands in for snapshot 'first'"
        );
    }

    #[test]
    fn header_numbers_out_of_range_neither_fail_nor_overflow() {
        let mut data = image(3, 2);
        put64(&mut data, 2 * C, stored(0));
        put32(&mut data, 96, 200);
        let mut file = Bytes(data);
        let info = parse(&mut file, None, Mode::Recovery).unwrap();
        assert_eq!(info.refcount_bits, 0);
        assert_eq!(info.file_size, 5 * C as u64);
        put32(&mut file.0, 96, 127);
        let info = parse(&mut file, None, Mode::Recovery).unwrap();
        assert_eq!(info.refcount_bits, 1 << 127);

        // Sizes past 64 bits are computed without overflow. A candidate larger
        // than the host image it was found on is not a container.
        put32(&mut file.0, 96, 4);
        put64(&mut file.0, 48, u64::MAX);
        put32(&mut file.0, 56, u32::MAX);
        let refused = parse(&mut file, None, Mode::Recovery).err().unwrap();
        assert_eq!(refused.kind(), io::ErrorKind::InvalidData);
        let info = parse(&mut file, None, Mode::View).unwrap();
        assert_eq!((info.file_size, info.metadata_end), (u64::MAX, u64::MAX));
        assert_eq!(info.stored, [(0, stored(0), C as u64)]);

        // An L1 table larger than QEMU accepts is read as far as that limit.
        let mut data = image(3, 1);
        put32(&mut data, 20, 21);
        put64(&mut data, 24, u64::MAX);
        put32(&mut data, 36, u32::MAX);
        put64(&mut data, 40, 2 << 20);
        let mut file = Bytes(data);
        let info = parse(&mut file, None, Mode::View).unwrap();
        assert_eq!(
            info.warnings,
            ["L1 table of 33554432 entries is implausible; only the first 4194304 read"]
        );
        assert_eq!((info.size, info.l2_tables), (u64::MAX, 0));
    }

    #[test]
    fn a_header_the_reference_refuses_is_refused() {
        let invalid = |data: Vec<u8>, mode| {
            parse(&mut Bytes(data), None, mode)
                .err()
                .map(|err| err.kind())
        };
        let refused = Some(io::ErrorKind::InvalidData);
        let data = image(3, 2);
        assert_eq!(invalid(data.clone(), Mode::File), None);
        for (at, value) in [(4, 4), (20, 8), (20, 22), (36, 0)] {
            let mut bad = data.clone();
            put32(&mut bad, at, value);
            assert_eq!(invalid(bad, Mode::Recovery), refused, "{at}");
        }
        for (at, value) in [(24, 0), (40, 0), (40, 100)] {
            let mut bad = data.clone();
            put64(&mut bad, at, value);
            assert_eq!(invalid(bad, Mode::Recovery), refused, "{at}");
        }
        // As an input file, an L1 table past the end would pass for an empty disk.
        let mut bad = data.clone();
        put64(&mut bad, 40, 4096 * C as u64);
        assert_eq!(invalid(bad.clone(), Mode::File), refused);
        assert_eq!(invalid(bad.clone(), Mode::Recovery), refused);
        assert_eq!(invalid(bad, Mode::View), None);
        let mut bad = data;
        bad.truncate(C + 16);
        assert_eq!(invalid(bad.clone(), Mode::File), refused);
        bad.extend_from_slice(&[0; 8]);
        assert_eq!(invalid(bad, Mode::File), None);
    }
}
