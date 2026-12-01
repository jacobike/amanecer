// SPDX-License-Identifier: GPL-3.0-or-later
//! Deleted FILE records and names found in NTFS directory index slack.
//!
//! Resident content is the record's own bytes, so the record is its evidence: a record whose
//! update sequence does not match in every sector was not written whole ("torn"), and one that
//! the $MFT bitmap marks in use again while its in-use flag is clear is being reused by another
//! file ("reallocated"). Timestamps: the four of $STANDARD_INFORMATION and the four of the
//! $FILE_NAME the name comes from (for index slack, the copy in the index entry).

use super::{
    fixups, parse_record, u16_at, u32_at, u64_at, utf16_lossy, utf16_units, Attribute, Record,
};
use crate::recovered::times::{self, Stamp};
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    io,
};

const MFT_REF_MASK: u64 = 0x0000_ffff_ffff_ffff;
const MAX_READ: usize = 4 << 20;
type Runs = [(u64, Option<i64>)];
pub use crate::recovered::Extent;

pub struct Geometry {
    pub volume_offset: u64,
    pub cluster: u64,
    pub record_size: usize,
    pub index_size: usize,
    pub sector: usize,
    pub record_count: u64,
}

pub struct Deleted {
    pub number: u64,
    pub path: String,
    pub size: u64,
    pub extents: Vec<Extent>,
    pub resident: Option<Vec<u8>>,
    pub notes: Vec<String>,
    pub name_only: bool,
    pub times: Vec<Stamp>,
    pub resident_state: &'static str,
}

pub fn discover(
    mut read: impl FnMut(u64, &mut [u8]) -> io::Result<()>,
    layout: &Geometry,
    mft_runs: &Runs,
    bitmap: Option<&[u8]>,
) -> io::Result<Vec<Deleted>> {
    if layout.cluster == 0
        || !(256..=65536).contains(&layout.record_size)
        || !(256..=1 << 20).contains(&layout.index_size)
        || layout.sector < 2
    {
        return Err(unsupported());
    }
    let records = records(&mut read, layout, mft_runs)?;
    let names: BTreeMap<_, _> = records
        .iter()
        .map(|(&n, record)| (n, names(record)))
        .collect();
    let in_use: HashSet<_> = records
        .iter()
        .filter(|(&n, record)| {
            record.flags & 1 != 0 && bitmap.is_none_or(|bitmap| super::volume::bit(bitmap, n))
        })
        .map(|(&n, _)| n)
        .collect();
    let mut extensions: HashMap<u64, Vec<&Record>> = HashMap::new();
    for (&n, record) in &records {
        if record.base_reference != 0 && record.base_reference != n {
            extensions
                .entry(record.base_reference)
                .or_default()
                .push(record);
        }
    }
    let mut pather = Pather {
        records: &records,
        names: &names,
        in_use: &in_use,
        cache: HashMap::new(),
    };
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    let mut paths = HashSet::new();
    for (&number, record) in &records {
        if number < 16
            || in_use.contains(&number)
            || record.base_reference != 0
            || record.flags & 2 != 0
        {
            continue;
        }
        let Some(name) = best_name(&names[&number]) else {
            continue;
        };
        let attrs = std::iter::once(record)
            .chain(extensions.get(&number).into_iter().flatten().copied())
            .flat_map(|record| &record.attributes)
            .filter(|attr| attr.kind == 0x80 && attr.name.is_empty())
            .collect::<Vec<_>>();
        let Some(mut file) = file_data(number, &attrs, layout) else {
            continue;
        };
        file.path = pather.path(number, 0);
        if record.torn {
            file.notes
                .push("record torn (update sequence mismatch)".into());
        }
        file.times = record_times(record, name);
        if file.resident.is_some() {
            file.resident_state = if record.torn {
                "torn"
            } else if bitmap.is_some_and(|bitmap| super::volume::bit(bitmap, number)) {
                "reallocated"
            } else {
                ""
            };
        }
        seen.insert((number, name.text.clone()));
        paths.insert(file.path.clone());
        out.push(file);
    }

    let mut block = vec![0; layout.index_size];
    for (&number, record) in &records {
        if record.flags & 2 == 0 {
            continue;
        }
        let Some(index) = record
            .attributes
            .iter()
            .find(|attr| attr.kind == 0xa0 && attr.name == "$I30" && !attr.resident)
        else {
            continue;
        };
        let mut total = 0;
        'runs: for (_, length, physical) in extents(&index.runs, layout) {
            let Some(physical) = physical else { continue };
            for off in (0..length).step_by(layout.index_size) {
                total += 1;
                if total > 1 << 16 {
                    break 'runs;
                }
                read(physical + off, &mut block)?;
                if !block.starts_with(b"INDX") {
                    continue;
                }
                fixups(&mut block, layout.sector);
                let mut at = (0x18 + u32_at(&block, 0x1c) as u64).next_multiple_of(8);
                let end = (0x18 + u64::from(u32_at(&block, 0x20))).min(block.len() as u64);
                while at + 82 <= end {
                    let Some((reference, sequence, name, size, consumed, stamps)) =
                        index_entry(&block, at as usize, number)
                    else {
                        at += 8;
                        continue;
                    };
                    at += consumed as u64;
                    if reference >= layout.record_count
                        || (in_use.contains(&reference) && records[&reference].sequence == sequence)
                        || (!in_use.contains(&reference)
                            && names.get(&reference).is_some_and(|names| {
                                names.iter().any(|current| current.text == name)
                            }))
                        || !seen.insert((reference, name.clone()))
                    {
                        continue;
                    }
                    let path = format!("{}/{name}", pather.path(number, 0));
                    if paths.insert(path.clone()) {
                        out.push(Deleted {
                            number: reference,
                            path,
                            size,
                            extents: Vec::new(),
                            resident: None,
                            notes: vec![
                                "name from $I30 index slack; MFT record reused or gone".into()
                            ],
                            name_only: true,
                            times: stamps,
                            resident_state: "",
                        });
                    }
                }
            }
        }
    }
    Ok(out)
}

fn records(
    read: &mut impl FnMut(u64, &mut [u8]) -> io::Result<()>,
    layout: &Geometry,
    runs: &Runs,
) -> io::Result<BTreeMap<u64, Record>> {
    let size = layout.record_size as u64;
    let mut batch = Vec::new();
    let mut out = BTreeMap::new();
    for (logical, length, physical) in extents(runs, layout) {
        let Some(physical) = physical else { continue };
        let first = logical / size;
        let count = (length / size).min(layout.record_count.saturating_sub(first));
        let chunk = MAX_READ / layout.record_size;
        for at in (0..count).step_by(chunk) {
            batch.resize(((count - at).min(chunk as u64) * size) as usize, 0);
            read(physical + at * size, &mut batch)?;
            for (i, bytes) in batch.chunks_exact(layout.record_size).enumerate() {
                // One damaged record among the others is read as far as it goes.
                if let Ok(Some(record)) = parse_record(bytes, layout.sector) {
                    out.insert(first + at + i as u64, record);
                }
            }
        }
    }
    Ok(out)
}

/// Where a run starts, counted from `base`. A run that a stale or damaged record puts before
/// the start of the disk or past what a 64-bit offset reaches locates nothing.
pub(super) fn run_start(base: u64, lcn: i64, cluster: u64) -> Option<u64> {
    u64::try_from(i128::from(base) + i128::from(lcn) * i128::from(cluster)).ok()
}

/// File extents of a runlist, whatever the record claims. A run without a start on the disk
/// is a hole. A length is cut where neither the file offset nor the disk offset can go
/// further, and runs past that point are left out: no file size reaches them. Every extent
/// returned ends at or before `u64::MAX`, in the file and on the disk.
pub(super) fn extents(runs: &Runs, layout: &Geometry) -> Vec<Extent> {
    let mut logical = 0u64;
    let mut extents = Vec::with_capacity(runs.len());
    for &(clusters, lcn) in runs {
        let physical = lcn.and_then(|lcn| run_start(layout.volume_offset, lcn, layout.cluster));
        let bytes = u128::from(clusters) * u128::from(layout.cluster);
        let room = u64::MAX - logical.max(physical.unwrap_or(0));
        extents.push((logical, bytes.min(room.into()) as u64, physical));
        match u64::try_from(u128::from(logical) + bytes) {
            Ok(next) => logical = next,
            Err(_) => break,
        }
    }
    extents
}

pub(super) struct Name {
    pub parent: u64,
    pub sequence: u16,
    pub namespace: u8,
    pub text: String,
    pub times: Vec<Stamp>,
}

/// $STANDARD_INFORMATION times of the record, then those of its $FILE_NAME `name`.
fn record_times(record: &Record, name: &Name) -> Vec<Stamp> {
    let source = "$STANDARD_INFORMATION";
    let mut out = match record
        .attributes
        .iter()
        .find(|attr| attr.kind == 0x10 && attr.resident)
    {
        Some(attr) => times::ntfs(source, &attr.value, 0),
        None => times::NTFS_FIELDS
            .iter()
            .map(|field| {
                times::absent(
                    source,
                    field,
                    "not recorded: no $STANDARD_INFORMATION attribute",
                )
            })
            .collect(),
    };
    out.extend(name.times.iter().cloned());
    out
}

pub(super) fn names(record: &Record) -> Vec<Name> {
    record
        .attributes
        .iter()
        .filter_map(|attr| {
            let bytes = &attr.value;
            if attr.kind != 0x30 || !attr.resident || bytes.len() < 66 {
                return None;
            }
            let reference = u64_at(bytes, 0);
            let end = (66 + 2 * usize::from(bytes[64])).min(bytes.len());
            Some(Name {
                parent: reference & MFT_REF_MASK,
                sequence: (reference >> 48) as u16,
                namespace: bytes[65],
                text: utf16_lossy(&bytes[66..end]),
                times: times::ntfs("$FILE_NAME", bytes, 8),
            })
        })
        .collect()
}

fn best_name(names: &[Name]) -> Option<&Name> {
    names
        .iter()
        .rev()
        .max_by_key(|name| (name.namespace != 2, name.text.chars().count()))
}

struct Pather<'a> {
    records: &'a BTreeMap<u64, Record>,
    names: &'a BTreeMap<u64, Vec<Name>>,
    in_use: &'a HashSet<u64>,
    cache: HashMap<u64, String>,
}

impl Pather<'_> {
    fn path(&mut self, number: u64, depth: u8) -> String {
        if number == 5 {
            return String::new();
        }
        if let Some(path) = self.cache.get(&number) {
            return path.clone();
        }
        let Some(name) = self
            .names
            .get(&number)
            .and_then(|names| best_name(names))
            .filter(|_| depth <= 64)
        else {
            return "$Orphan".into();
        };
        let parent = match self.records.get(&name.parent) {
            _ if name.parent == 5 => String::new(),
            Some(record)
                if record.sequence == name.sequence
                    || name.sequence == 0
                    || (!self.in_use.contains(&name.parent)
                        && record.sequence == name.sequence.wrapping_add(1)) =>
            {
                self.path(name.parent, depth + 1)
            }
            _ => "/$Orphan".into(),
        };
        let path = format!("{parent}/{}", name.text);
        self.cache.insert(number, path.clone());
        path
    }
}

fn file_data(number: u64, attrs: &[&Attribute], layout: &Geometry) -> Option<Deleted> {
    if attrs.is_empty() {
        return None;
    }
    let mut file = Deleted {
        number,
        path: String::new(),
        size: 0,
        extents: Vec::new(),
        resident: None,
        notes: Vec::new(),
        name_only: false,
        times: Vec::new(),
        resident_state: "",
    };
    let Some(first) = attrs
        .iter()
        .find(|attr| attr.resident || attr.start_vcn == 0)
    else {
        file.notes
            .push("no $DATA with start VCN 0 (attribute list record lost)".into());
        return Some(file);
    };
    file.size = first.data_size;
    if first.resident {
        file.resident =
            Some(first.value[..first.value.len().min(first.data_size as usize)].to_vec());
    } else {
        let mut segments: Vec<_> = attrs
            .iter()
            .copied()
            .filter(|attr| !attr.resident)
            .collect();
        segments.sort_by_key(|attr| attr.start_vcn);
        let mut runs = Vec::new();
        // Stale run lengths can add up past 64 bits. A later segment then starts before the
        // end of the earlier ones and is passed over.
        let mut vcn = 0u128;
        for attr in segments {
            let start = u128::from(attr.start_vcn);
            if start < vcn {
                continue;
            }
            if start > vcn {
                runs.push(((start - vcn) as u64, None));
                file.notes.push(format!("runlist gap at VCN {vcn}"));
            }
            vcn = attr
                .runs
                .iter()
                .fold(start, |end, &(n, _)| end + u128::from(n));
            runs.extend_from_slice(&attr.runs);
        }
        file.extents = extents(&runs, layout);
    }
    Some(file)
}

type IndexEntry = (u64, u16, String, u64, usize, Vec<Stamp>);

fn index_entry(block: &[u8], at: usize, parent: u64) -> Option<IndexEntry> {
    let key_length = usize::from(u16_at(block, at + 10));
    let key = block.get(at + 16..at + 16 + key_length)?;
    if key.len() < 66 || u64_at(key, 0) & MFT_REF_MASK != parent || key[65] > 3 {
        return None;
    }
    let name_end = 66 + usize::from(key[64]) * 2;
    if name_end == 66 || name_end > key.len() || u32_at(key, 56) & 0x1000_0000 != 0 {
        return None;
    }
    if (0..4)
        .any(|at| !(119600064000000000..=159725664000000000).contains(&u64_at(key, 8 + at * 8)))
    {
        return None;
    }
    let name = String::from_utf16(&utf16_units(&key[66..name_end])).ok()?;
    if name.chars().any(|c| c < ' ') {
        return None;
    }
    let entry_length = usize::from(u16_at(block, at + 8));
    let consumed = if entry_length >= 82 {
        entry_length.next_multiple_of(8)
    } else {
        8
    };
    let reference = u64_at(block, at);
    Some((
        reference & MFT_REF_MASK,
        (reference >> 48) as u16,
        name,
        u64_at(key, 48),
        consumed,
        times::ntfs("$FILE_NAME", key, 8),
    ))
}

fn unsupported() -> io::Error {
    io::Error::new(
        io::ErrorKind::Unsupported,
        "NTFS metadata exceeds native compatibility bounds",
    )
}

#[cfg(test)]
mod tests {
    use super::super::{fixture::*, volume::Volume};
    use super::*;

    fn layout(volume_offset: u64) -> Geometry {
        Geometry {
            volume_offset,
            cluster: CLUSTER,
            record_size: RECORD,
            index_size: 4096,
            sector: 512,
            record_count: 64,
        }
    }

    #[test]
    fn runs_that_no_offset_reaches_are_holes() {
        let last = (u64::MAX / 4096) as i64;
        let runs = [
            (2, Some(5)),
            (1, Some(-1)),
            (1, Some(-2)),
            (1, Some(last)),
            (3, Some(last - 1)),
            (1, Some(i64::MIN)),
            (1, Some(i64::MAX)),
            (1, None),
        ];
        // The volume starts one cluster into the disk, which cluster -1 still reaches.
        assert_eq!(
            extents(&runs, &layout(4096)),
            vec![
                (0, 8192, Some(6 * 4096)),
                (8192, 4096, Some(0)),
                (12288, 4096, None),
                (16384, 4096, None),
                (20480, 4095, Some(u64::MAX - 4095)),
                (32768, 4096, None),
                (36864, 4096, None),
                (40960, 4096, None),
            ],
        );
    }

    #[test]
    fn lengths_stop_where_offsets_do() {
        let near = u64::MAX / 4096;
        let runs = [
            (near, Some(1)),
            (u64::MAX, Some(2)),
            (1, Some(3)),
            (1, Some(4)),
        ];
        assert_eq!(
            extents(&runs, &layout(0)),
            vec![
                (0, u64::MAX - 4096, Some(4096)),
                (near * 4096, 4095, Some(8192)),
            ],
        );
        assert_eq!(
            extents(&[(u64::MAX, Some(7)), (1, Some(8))], &layout(0)),
            vec![(0, u64::MAX - 7 * 4096, Some(7 * 4096))],
        );
    }

    fn deleted(number: u32, text: &str, pairs: &[u8]) -> (u32, Vec<u8>) {
        let data = nonresident(AT_DATA, "", 0, 8192, pairs, 0, 0);
        (number, record(number, 0, 0, &[name(text), data]))
    }

    /// A deleted record holding `$STANDARD_INFORMATION`, a name in the root and resident data.
    fn resident_file(number: u32, text: &str, data: &[u8]) -> (u32, Vec<u8>) {
        let mut times = Vec::new();
        for k in 0..4u64 {
            times.extend((129_650_853_963_898_090 + k).to_le_bytes());
        }
        times.extend([0; 16]);
        let standard = resident(0x10, "", &times);
        (
            number,
            record(
                number,
                0,
                0,
                &[standard, name(text), resident(AT_DATA, "", data)],
            ),
        )
    }

    #[test]
    fn resident_records_say_whether_they_were_written_whole_and_are_still_free() {
        // $MFT's bitmap marks records 0-15 and 17 in use; record 17's own flag is clear.
        let mft = record(
            0,
            1,
            0,
            &[mft_data(), resident(AT_BITMAP, "", &[0xff, 0xff, 0x02, 0])],
        );
        let mut torn = resident_file(18, "ledger.txt", b"three");
        torn.1[510] ^= 1;
        let disk = volume(
            &boot(2048, 4, 2),
            &[
                (0, mft),
                resident_file(16, "\u{5317}\u{4eac}.txt", b"alpha"),
                resident_file(17, "\u{20b9f}\u{1f9e9}.txt", b"beta"),
                torn,
            ],
        );
        let mut read = read(&disk);
        let opened = Volume::open(&mut read, 0).unwrap();
        let files = opened.discover_deleted(&mut read).unwrap();
        let found: Vec<_> = files
            .iter()
            .map(|file| (file.path.as_str(), file.resident_state))
            .collect();
        assert_eq!(
            found,
            [
                ("/\u{5317}\u{4eac}.txt", ""),
                ("/\u{20b9f}\u{1f9e9}.txt", "reallocated"),
                ("/ledger.txt", "torn"),
            ]
        );
        let times = &files[0].times;
        assert_eq!(times.len(), 8);
        assert_eq!(
            (times[1].source.as_str(), times[1].field.as_str()),
            ("$STANDARD_INFORMATION", "modified")
        );
        assert_eq!(
            times[1].value.as_deref(),
            Some("2011-11-06T20:36:36.3898091Z")
        );
        assert_eq!(times[4].source, "$FILE_NAME");
        assert_eq!(times[4].note.as_deref(), Some("not set (0)"));
    }

    #[test]
    fn one_damaged_record_does_not_end_the_scan() {
        // A resident file, then an attribute whose header the end of the record cuts short.
        let mut cut = vec![0; RECORD];
        let mut attrs = name("cut.txt");
        attrs.extend(resident(AT_DATA, "", b"whole"));
        let last = attrs.len() - 32;
        let reach = (RECORD - 16 - 56 - last) as u32;
        attrs[last + 4..last + 8].copy_from_slice(&reach.to_le_bytes());
        cut[56..56 + attrs.len()].copy_from_slice(&attrs);
        cut[RECORD - 16..RECORD - 12].copy_from_slice(&AT_DATA.to_le_bytes());
        cut[RECORD - 12..RECORD - 8].copy_from_slice(&16u32.to_le_bytes());
        header(&mut cut, 16, 0, 0, RECORD as u32);

        let far = 1i128 << 70;
        let back = [pair(1, 1, Some((far, 9))), pair(1, 1, Some((21 - far, 9)))].concat();
        let sums = [
            pair(1 << 63, 8, None),
            pair(1 << 63, 8, None),
            pair(2, 1, Some((20, 1))),
        ]
        .concat();
        let later = pair(1, 1, Some((20, 1)));
        let later = nonresident(AT_DATA, "", u64::MAX, 8192, &later, 0, 0);
        let disk = volume(
            &boot(2048, 4, 2),
            &[
                (16, cut),
                deleted(17, "wide.bin", &pair(2, 9, Some((20, 9)))),
                deleted(18, "before.bin", &pair(2, 1, Some((-5, 1)))),
                deleted(19, "past.bin", &pair(2, 1, Some((1 << 60, 8)))),
                deleted(20, "long.bin", &pair(1 << 70, 9, Some((20, 1)))),
                deleted(21, "back.bin", &back),
                deleted(22, "sums.bin", &sums),
                (23, record(23, 0, 22, &[later])),
            ],
        );
        let mut read = read(&disk);
        let opened = Volume::open(&mut read, 0).unwrap();
        let files = opened.discover_deleted(&mut read).unwrap();
        let found: Vec<_> = files
            .iter()
            .map(|file| (file.path.as_str(), file.extents.clone(), file.notes.len()))
            .collect();
        let place = 20 * 4096;
        assert_eq!(
            found,
            vec![
                ("/cut.txt", vec![], 0),
                ("/wide.bin", vec![(0, 8192, Some(place))], 0),
                ("/before.bin", vec![(0, 8192, None)], 0),
                ("/past.bin", vec![(0, 8192, None)], 0),
                ("/long.bin", vec![(0, u64::MAX - place, Some(place))], 0),
                (
                    "/back.bin",
                    vec![(0, 4096, None), (4096, 4096, Some(place + 4096))],
                    0
                ),
                ("/sums.bin", vec![(0, u64::MAX, None)], 0),
            ],
        );
        assert_eq!(files[0].resident.as_deref(), Some(&b"whole"[..]));
    }
}
