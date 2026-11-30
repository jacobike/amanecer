// SPDX-License-Identifier: GPL-3.0-or-later
//! Read-only replay of the active MS-VHDX log sequence.

use crate::{
    invalid,
    virtual_disk::{le_u32, le_u64, vhdx_checksum, vhdx_layout},
    ByteSource, Raw,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    io,
    ops::Range,
    sync::Arc,
};

const SECTOR: usize = 4096;
const MIB: u64 = 1 << 20;
/// The largest log, and the largest single entry, that is held in memory.
const MAX_LOG: u64 = 64 * MIB;

pub struct Replay {
    pub note: String,
    pub last_offset: u64,
    patches: BTreeMap<u64, Patch>,
    pub details: ReplayDetails,
}

pub struct ReplayDetails {
    pub log_guid: [u8; 16],
    pub entries_replayed: usize,
    pub sequence: Vec<u64>,
    pub sectors_written: usize,
    pub bytes_zeroed: u128,
    pub file_offsets: Vec<u64>,
    pub last_file_offset: u64,
    pub log_offset: u64,
    pub notes: Vec<String>,
}

pub enum RecoveryLog {
    Active(Box<Replay>),
    Empty(ReplayDetails),
}

#[derive(Clone)]
struct Patch {
    end: u64,
    data: Option<(Arc<[u8; SECTOR]>, usize)>,
}

struct Entry {
    off: usize,
    length: usize,
    tail: usize,
    seq: u64,
    last: u64,
    zeros: Vec<Range<u64>>,
    writes: Vec<(u64, [u8; SECTOR])>,
}

impl Replay {
    pub fn read(&self, offset: u64, data: &mut [u8]) {
        let end = offset.saturating_add(data.len() as u64);
        let start = self
            .patches
            .range(..=offset)
            .next_back()
            .map_or(offset, |(&start, _)| start);
        for (&start, patch) in self.patches.range(start..end) {
            let a = start.max(offset);
            let b = patch.end.min(end);
            if a >= b {
                continue;
            }
            let target = &mut data[(a - offset) as usize..(b - offset) as usize];
            if let Some((source, pos)) = &patch.data {
                let from = pos + (a - start) as usize;
                target.copy_from_slice(&source[from..from + target.len()]);
            } else {
                target.fill(0);
            }
        }
    }

    fn insert(&mut self, range: Range<u64>, data: Option<(Arc<[u8; SECTOR]>, usize)>) {
        if range.is_empty() {
            return;
        }
        let first = self
            .patches
            .range(..=range.start)
            .next_back()
            .filter(|(_, patch)| patch.end > range.start)
            .map_or(range.start, |(&start, _)| start);
        let covered: Vec<_> = self
            .patches
            .range(first..range.end)
            .map(|(&start, _)| start)
            .collect();
        for start in covered {
            let old = self.patches.remove(&start).expect("collected key");
            if start < range.start {
                self.patches.insert(
                    start,
                    Patch {
                        end: range.start,
                        data: old.data.clone(),
                    },
                );
            }
            if range.end < old.end {
                let data = old
                    .data
                    .map(|(bytes, at)| (bytes, at + (range.end - start) as usize));
                self.patches.insert(range.end, Patch { end: old.end, data });
            }
        }
        self.patches.insert(
            range.start,
            Patch {
                end: range.end,
                data,
            },
        );
    }

    pub fn patch_end(&self) -> u64 {
        self.patches
            .values()
            .next_back()
            .map_or(0, |patch| patch.end)
    }

    pub fn intersects(&self, range: &Range<u64>) -> bool {
        self.patches
            .range(..range.end)
            .next_back()
            .is_some_and(|(_, patch)| patch.end > range.start)
    }

    pub fn covers(&self, range: &Range<u64>) -> bool {
        let Some((&start, _)) = self.patches.range(..=range.start).next_back() else {
            return false;
        };
        let mut end = range.start;
        for (&position, patch) in self.patches.range(start..range.end) {
            if position > end {
                return false;
            }
            end = end.max(patch.end);
            if end >= range.end {
                return true;
            }
        }
        false
    }
}

/// The log's active sequence for a container file read in place. Log bytes past the end of
/// the file are zeros, and an unusable log replays nothing and says why.
pub(crate) fn replay(raw: &mut Raw, header: vhdx_layout::LogHeader) -> io::Result<RecoveryLog> {
    let mut details = empty_details(header.guid, header.start);
    if header.length == 0 || !header.start.is_multiple_of(MIB) || !header.length.is_multiple_of(MIB)
    {
        details
            .notes
            .push("header names a log with an invalid offset or length".into());
        return Ok(RecoveryLog::Empty(details));
    }
    let stored = raw
        .len()
        .saturating_sub(header.start)
        .min(header.length)
        .div_ceil(SECTOR as u64)
        * SECTOR as u64;
    if stored > MAX_LOG {
        details.notes.push(oversized());
        return Ok(RecoveryLog::Empty(details));
    }
    let mut log = vec![0; stored as usize];
    raw.read_at(header.start, &mut log)?;
    let result = parse_log(
        raw.len(),
        &log,
        header.length,
        header.guid,
        header.start,
        false,
    );
    // A replayed file's headers are rewritten with the next two sequence numbers.
    if matches!(result, RecoveryLog::Active(_)) && header.sequence > u64::MAX - 2 {
        return Err(invalid("vhdx: log sequence overflows"));
    }
    Ok(result)
}

fn oversized() -> String {
    format!(
        "log holds more than {} MiB: nothing replayed",
        MAX_LOG / MIB
    )
}

pub fn replay_recovered(
    read: &mut vhdx_layout::Reader<'_>,
    file_size: u64,
    header: vhdx_layout::LogHeader,
) -> io::Result<RecoveryLog> {
    if header.length > MAX_LOG {
        let mut details = empty_details(header.guid, header.start);
        details.notes.push(oversized());
        return Ok(RecoveryLog::Empty(details));
    }
    if header.length == 0 || !header.start.is_multiple_of(MIB) || !header.length.is_multiple_of(MIB)
    {
        let mut details = empty_details(header.guid, header.start);
        details
            .notes
            .push("header names a log with an invalid offset or length".into());
        return Ok(RecoveryLog::Empty(details));
    }
    let mut log = vec![0; header.length as usize];
    read(header.start, &mut log)?;
    let mut result = parse_log(
        file_size,
        &log,
        header.length,
        header.guid,
        header.start,
        true,
    );
    if let RecoveryLog::Active(replay) = &mut result {
        let first = header
            .sequence
            .checked_add(1)
            .and_then(|value| value.checked_add(1).map(|last| (value, last)))
            .ok_or_else(|| invalid("vhdx: recovery log sequence overflows"))?;
        let mut bytes = [0; SECTOR];
        read(header.position, &mut bytes)?;
        bytes[48..64].fill(0);
        let other = if header.position == 64 << 10 {
            128 << 10
        } else {
            64 << 10
        };
        for (position, sequence) in [(header.position, first.0), (other, first.1)] {
            bytes[8..16].copy_from_slice(&sequence.to_le_bytes());
            bytes[4..8].fill(0);
            let checksum = crate::kernels::crc32c(&bytes, 0);
            bytes[4..8].copy_from_slice(&checksum.to_le_bytes());
            replay.insert(
                position..position + SECTOR as u64,
                Some((Arc::new(bytes), 0)),
            );
        }
    }
    Ok(result)
}

fn empty_details(log_guid: [u8; 16], log_offset: u64) -> ReplayDetails {
    ReplayDetails {
        log_guid,
        entries_replayed: 0,
        sequence: Vec::new(),
        sectors_written: 0,
        bytes_zeroed: 0,
        file_offsets: Vec::new(),
        last_file_offset: 0,
        log_offset,
        notes: Vec::new(),
    }
}

/// `log` holds the start of a log of `length` bytes; the rest of the log is zeros. A bounded
/// replay also refuses entries that write past the file end they record.
fn parse_log(
    size: u64,
    log: &[u8],
    length: u64,
    guid: [u8; 16],
    log_offset: u64,
    bounded: bool,
) -> RecoveryLog {
    let mut entries = BTreeMap::new();
    let mut wrapped = Vec::new();
    for off in (0..log.len()).step_by(SECTOR) {
        if log[off..off + 4] != *b"loge" || log[off + 32..off + 48] != guid {
            continue;
        }
        let n = u64::from(le_u32(log, off + 8));
        if n < SECTOR as u64 || n > length.min(MAX_LOG) || !n.is_multiple_of(SECTOR as u64) {
            continue;
        }
        let n = n as usize;
        let bytes = if off + n <= log.len() {
            &log[off..off + n]
        } else {
            // The entry runs into the unstored zeros, or wraps to the start of the log.
            wrapped.clear();
            wrapped.resize(n, 0);
            let stored = (log.len() - off).min(n);
            wrapped[..stored].copy_from_slice(&log[off..off + stored]);
            let to_end = length - off as u64;
            if n as u64 > to_end {
                let to_end = to_end as usize;
                let rest = (n - to_end).min(log.len());
                wrapped[to_end..to_end + rest].copy_from_slice(&log[..rest]);
            }
            &wrapped
        };
        if let Some(entry) = parse_entry(bytes, off, length, bounded) {
            entries.insert(off, entry);
        }
    }
    let mut latest: Vec<_> = entries.values().collect();
    latest.sort_by_key(|entry| std::cmp::Reverse(entry.seq));
    let Some(sequence) = latest.into_iter().find_map(|last| {
        let mut run = Vec::new();
        let mut current = entries.get(&last.tail)?;
        loop {
            run.push(current);
            if current.off == last.off {
                return Some(run);
            }
            let after = (current.off as u64 + current.length as u64) % length;
            let next = entries.get(&usize::try_from(after).ok()?)?;
            if current.seq.checked_add(1) != Some(next.seq) || next.seq > last.seq {
                return None;
            }
            current = next;
        }
    }) else {
        let mut details = empty_details(guid, log_offset);
        details.notes.push(format!(
            "log GUID set but no complete active sequence ({} valid entries): nothing replayed",
            entries.len()
        ));
        return RecoveryLog::Empty(details);
    };
    let first = sequence[0].seq;
    let last = sequence[sequence.len() - 1].seq;
    let written: usize = sequence.iter().map(|entry| entry.writes.len()).sum();
    let zeroed: u128 = sequence
        .iter()
        .flat_map(|entry| &entry.zeros)
        .map(|range| u128::from(range.end - range.start))
        .sum();
    let mut result = Replay {
        last_offset: size,
        note: format!(
            "log replayed: {} entries (sequence {first}..{last}), {written} sectors written, {zeroed} bytes zeroed",
            sequence.len()
        ),
        patches: BTreeMap::new(),
        details: ReplayDetails {
            log_guid: guid,
            entries_replayed: sequence.len(),
            sequence: vec![first, last],
            sectors_written: written,
            bytes_zeroed: zeroed,
            file_offsets: sequence
                .iter()
                .flat_map(|entry| {
                    entry
                        .zeros
                        .iter()
                        .map(|range| range.start)
                        .chain(entry.writes.iter().map(|(offset, _)| *offset))
                })
                .collect::<BTreeSet<_>>()
                .into_iter()
                .take(200)
                .collect(),
            last_file_offset: sequence.iter().map(|entry| entry.last).max().unwrap_or(0),
            log_offset,
            notes: Vec::new(),
        },
    };
    for entry in sequence {
        result.last_offset = result.last_offset.max(entry.last);
        for zero in &entry.zeros {
            result.insert(zero.clone(), None);
        }
        for (offset, data) in &entry.writes {
            result.insert(
                *offset..offset.saturating_add(SECTOR as u64),
                Some((Arc::new(*data), 0)),
            );
        }
    }
    RecoveryLog::Active(Box::new(result))
}

fn parse_entry(bytes: &[u8], off: usize, log_length: u64, bounded: bool) -> Option<Entry> {
    if !vhdx_checksum(bytes) {
        return None;
    }
    let tail = le_u32(bytes, 12) as usize;
    let seq = le_u64(bytes, 16);
    let last = le_u64(bytes, 56);
    let count = le_u32(bytes, 24) as usize;
    let end = count.checked_mul(32)?.checked_add(64)?;
    let descriptors = bytes.get(64..end)?;
    let mut at = end.div_ceil(SECTOR) * SECTOR;
    if !tail.is_multiple_of(SECTOR)
        || at > bytes.len()
        || (bounded && (tail as u64 >= log_length || seq == 0 || last > 128 << 40))
    {
        return None;
    }
    let mut entry = Entry {
        off,
        length: bytes.len(),
        tail,
        seq,
        last,
        zeros: Vec::new(),
        writes: Vec::new(),
    };
    for desc in descriptors.as_chunks::<32>().0 {
        let offset = le_u64(desc, 16);
        if !offset.is_multiple_of(SECTOR as u64) || le_u64(desc, 24) != seq {
            return None;
        }
        match &desc[..4] {
            b"zero" => {
                let len = le_u64(desc, 8);
                let end = offset.saturating_add(len);
                if !len.is_multiple_of(SECTOR as u64) || (bounded && end > last) {
                    return None;
                }
                entry.zeros.push(offset..end);
            }
            b"desc" => {
                let sector = bytes.get(at..at + SECTOR)?;
                let sector_seq =
                    (u64::from(le_u32(sector, 4)) << 32) | u64::from(le_u32(sector, SECTOR - 4));
                if sector[..4] != *b"data"
                    || sector_seq != seq
                    || (bounded && offset.saturating_add(SECTOR as u64) > last)
                {
                    return None;
                }
                let mut data = [0; SECTOR];
                data[..8].copy_from_slice(&desc[8..16]);
                data[8..SECTOR - 4].copy_from_slice(&sector[8..SECTOR - 4]);
                data[SECTOR - 4..].copy_from_slice(&desc[4..8]);
                entry.writes.push((offset, data));
                at += SECTOR;
            }
            _ => return None,
        }
    }
    Some(entry)
}
