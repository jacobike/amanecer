// SPDX-License-Identifier: GPL-3.0-or-later
//! Guest file coverage, verdicts, and extraction artifacts for a recovered disk.

use crate::case;
use amanecer_adapters::safety;
use amanecer_fs::{
    ext, fat,
    ntfs::{
        compression,
        volume::{Boot, Volume},
    },
    recovered::{self, paths, report, verdict, Extent, GuestFile, Reader},
    xfs,
};
use amanecer_io::ByteSource;
use amanecer_manifest::describe_file;
use amanecer_model::Verdict;
use serde::Serialize;
use std::{
    collections::BTreeMap,
    fs::{self, File},
    io::{self, BufWriter, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
};

const DECODE_LIMIT: u64 = 256 << 20;
const FREE_MARGIN: u64 = 64 << 20;

/// Byte locations on the acquisition, in guest order. `None` denotes a missing range.
pub struct HostRange {
    pub length: u64,
    pub host: Option<u64>,
}

pub trait GuestView: ByteSource {
    fn host_ranges(&self, offset: u64, length: u64) -> io::Result<Vec<HostRange>>;
    fn unconfirmed_bytes(&self, offset: u64, length: u64) -> io::Result<u64>;
}

#[derive(Clone, Copy, Default)]
pub struct Policy<'a> {
    pub capacity: Option<u64>,
    pub wrap: bool,
    pub stale: Option<&'a str>,
    pub extract: bool,
}

struct FileVerdict {
    verdict: Verdict,
    mapped: f64,
    stored: f64,
    unconfirmed: f64,
    failed: Vec<&'static str>,
}

/// Produce `files-<offset>.csv` and, when selected, extract the recoverable files.
/// The caller supplies a reserved recovery directory and a guest volume offset.
///
/// A volume whose file system cannot be read from this container is reported in one line and
/// gets no listing; `write_deleted` and `write_carved` then pass over it as well.
pub fn write(
    output: &Path,
    volume_offset: u64,
    view: &mut impl GuestView,
    policy: Policy<'_>,
) -> io::Result<Vec<String>> {
    let mut policy = policy;
    if let Some(capacity) = view.capacity_view() {
        policy.capacity = Some(capacity.bytes.get());
        policy.wrap = capacity.wrap;
    }
    let listing = guest_files(view, volume_offset).and_then(|mut files| {
        files.sort_by(|a, b| a.path.cmp(&b.path));
        let verdicts = files
            .iter()
            .map(|file| score(view, file, policy))
            .collect::<io::Result<Vec<_>>>()?;
        Ok((files, verdicts))
    });
    let (files, verdicts) = match listing {
        Ok(listing) => listing,
        Err(error) if error.kind() == io::ErrorKind::InvalidData => {
            return Ok(vec![format!(
                "   guest volume {volume_offset:#x}: not readable from this container alone ({error})"
            )]);
        }
        Err(error) => return Err(error),
    };
    let label = format!("files-{volume_offset:x}");
    let mut lines = Vec::new();
    let extraction = if policy.extract {
        let destination = output.join(&label);
        fs::create_dir(&destination)?;
        let extraction = extract(output, &destination, view, &files, &verdicts);
        let json = serde_json::to_string_pretty(&extraction.values().collect::<Vec<_>>())
            .map_err(io::Error::other)?;
        let json = case::ascii_json(&json);
        let mut file = File::create_new(output.join(format!("{label}-extracted.json")))?;
        if cfg!(windows) {
            file.write_all(json.replace('\n', "\r\n").as_bytes())?;
        } else {
            file.write_all(json.as_bytes())?;
        }
        lines.push(format!(
            "   extracted {} files to {}",
            extraction.len(),
            destination.display()
        ));
        extraction
    } else {
        BTreeMap::new()
    };
    let csv = File::create_new(output.join(format!("{label}.csv")))?;
    write_csv(csv, &files, &verdicts, &extraction)?;
    lines.push(format!(
        "   guest volume {volume_offset:#x}: files {}",
        counts(&verdicts)
    ));
    if let Some(stale) = policy.stale.filter(|reason| !reason.is_empty()) {
        lines.push(format!("   note: {stale}; files may be an older version of their content ('intact (older version)')"));
    }
    Ok(lines)
}

pub(crate) fn count_intact(volume_offset: u64, view: &mut impl GuestView) -> io::Result<usize> {
    let files = guest_files(view, volume_offset)?;
    files.iter().try_fold(0, |count, file| {
        let verdict = score(view, file, Policy::default())?.verdict;
        Ok(count
            + usize::from(matches!(
                verdict,
                Verdict::Intact | Verdict::IntactChecksums | Verdict::IntactResident
            )))
    })
}

fn guest_files(view: &mut impl ByteSource, offset: u64) -> io::Result<Vec<GuestFile>> {
    let mut boot = [0; 4096];
    view.read_at(offset, &mut boot)?;
    let mut read = |offset, bytes: &mut [u8]| view.read_at(offset, bytes);
    match amanecer_fs::probe(&boot) {
        Some("fat12" | "fat16" | "fat32" | "exfat") => {
            fat::Volume::open(&mut read, offset)?.guest_files(&mut read)
        }
        Some("ext4") => ext::Volume::open(&mut read, offset)?.guest_files(&mut read),
        Some("xfs") => xfs::Volume::open(&mut read, offset)?.guest_files(&mut read),
        None if Boot::parse(&boot[..512]).is_none() => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "no supported file system",
        )),
        _ => Volume::open(&mut read, offset)?.guest_files(&mut read),
    }
}

/// Whether `write` listed the files of this volume in `output`.
fn listed(output: &Path, volume_offset: u64) -> bool {
    output.join(format!("files-{volume_offset:x}.csv")).exists()
}

/// Recover deleted files from a guest volume using its own allocation map.
pub fn write_deleted(
    output: &Path,
    volume_offset: u64,
    view: &mut impl ByteSource,
    extract: bool,
) -> io::Result<Vec<String>> {
    if !listed(output, volume_offset) {
        return Ok(Vec::new());
    }
    crate::undelete::scan_guest(output, volume_offset, view, extract)
}

/// Carve free space of a selected guest volume regardless of live extraction.
pub fn write_carved(
    output: &Path,
    volume_offset: u64,
    view: &mut impl ByteSource,
) -> io::Result<Vec<String>> {
    use amanecer_fs::carve;
    if !listed(output, volume_offset) {
        return Ok(Vec::new());
    }
    let ranges = match carve::guest_unallocated(view, volume_offset) {
        Ok(ranges) => ranges,
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::InvalidData | io::ErrorKind::Unsupported
            ) =>
        {
            return Ok(vec![format!("   carve {volume_offset:#x}: {error}")]);
        }
        Err(error) => return Err(error),
    };
    let files = carve::carve(
        view,
        &ranges.runs,
        &carve::select(None),
        carve::Options {
            cluster: ranges.cluster,
            max_gap: 256,
            fragments: true,
            text: true,
            text_minimum: carve::MIN_TEXT,
            unaligned: true,
            search_budget: carve::SEARCH_BUDGET,
        },
    )?;
    let destination = output.join(format!("carved-{volume_offset:x}"));
    fs::create_dir(&destination)?;
    crate::carve::write(&destination, view, &files)?;
    Ok(vec![format!(
        "   carved {} files from unallocated space of {volume_offset:#x}: {}",
        files.len(),
        crate::carve::counts(&files)
    )])
}

fn bounded_runs(file: &GuestFile) -> impl Iterator<Item = Extent> + '_ {
    file.extents.iter().filter_map(|&(start, length, host)| {
        let length = length.min(file.size.saturating_sub(start));
        (length != 0).then_some((start, length, host))
    })
}

fn located(file: &GuestFile) -> u64 {
    bounded_runs(file)
        .filter_map(|(_, length, host)| host.map(|_| length))
        .fold(0u64, u64::saturating_add)
}

fn overclaimed(size: u64, located: u64) -> bool {
    size.saturating_sub(located) > FREE_MARGIN.max(located)
}

fn ratio(numerator: u64, denominator: u64, otherwise: f64) -> f64 {
    if denominator == 0 {
        otherwise
    } else {
        numerator as f64 / denominator as f64
    }
}

fn round(ratio: f64) -> f64 {
    format!("{ratio:.4}")
        .parse()
        .expect("formatted coverage fraction")
}

fn score(
    view: &mut impl GuestView,
    file: &GuestFile,
    policy: Policy<'_>,
) -> io::Result<FileVerdict> {
    let stale = policy.stale.is_some_and(|reason| !reason.is_empty());
    if file.resident.is_some() {
        return Ok(FileVerdict {
            verdict: if stale {
                Verdict::IntactOlderVersion
            } else {
                Verdict::IntactResident
            },
            mapped: 1.0,
            stored: 1.0,
            unconfirmed: 0.0,
            failed: Vec::new(),
        });
    }
    let loc = located(file);
    if overclaimed(file.size, loc) {
        let fraction = round(ratio(loc, file.size, 0.0));
        return Ok(FileVerdict {
            verdict: if loc != 0 {
                Verdict::Partial
            } else {
                Verdict::Lost
            },
            mapped: fraction,
            stored: fraction,
            unconfirmed: 0.0,
            failed: vec!["size-exceeds-data"],
        });
    }
    let capacity = policy.capacity.filter(|_| !policy.wrap);
    // Overlapping runs of a damaged record can add up to more than any one size.
    let (mut total, mut mapped, mut stored, mut unconfirmed) = (0u128, 0u128, 0u128, 0u128);
    for (_, length, guest) in bounded_runs(file) {
        let Some(guest) = guest else { continue };
        unconfirmed += u128::from(view.unconfirmed_bytes(guest, length)?);
        for range in view.host_ranges(guest, length)? {
            total += u128::from(range.length);
            let Some(host) = range.host else { continue };
            mapped += u128::from(range.length);
            stored += u128::from(capacity.map_or(range.length, |cap| {
                range.length.min(cap.saturating_sub(host))
            }));
        }
    }
    let mut failed = Vec::new();
    let mut read = |offset, bytes: &mut [u8]| view.read_at(offset, bytes);
    let extension = verdict::extension(&file.path);
    let checks = match file.codec {
        Some(("lznt1", unit)) if file.size <= DECODE_LIMIT => {
            match compression::decode(&mut read, &file.extents, file.size, unit) {
                Ok(decoded) => {
                    let mut read = |offset, out: &mut [u8]| read_buffer(&decoded, offset, out);
                    verdict::content(
                        &mut read,
                        &[(0, file.size, Some(0))],
                        file.size,
                        &extension,
                        verdict::Kind::Guest,
                    )?
                }
                Err(error) if decode_error(&error) => {
                    failed.push("decompression");
                    verdict::Checks::default()
                }
                Err(error) => return Err(error),
            }
        }
        Some(("lznt1" | "efs", _)) => verdict::Checks::default(),
        _ => verdict::content(
            &mut read,
            &file.extents,
            file.size,
            &extension,
            verdict::Kind::Guest,
        )?,
    };
    failed.extend(&checks.failed);
    let stored = share(stored, total, 1.0);
    let status = verdict::guest(
        stored,
        unconfirmed != 0,
        policy.wrap,
        stale,
        file.size,
        &checks,
        !failed.is_empty(),
    );
    Ok(FileVerdict {
        verdict: status,
        mapped: round(share(mapped, total, 1.0)),
        stored: round(stored),
        unconfirmed: round(share(unconfirmed, total, 0.0)),
        failed,
    })
}

fn share(numerator: u128, denominator: u128, otherwise: f64) -> f64 {
    if denominator == 0 {
        otherwise
    } else {
        numerator as f64 / denominator as f64
    }
}

fn read_buffer(data: &[u8], offset: u64, out: &mut [u8]) -> io::Result<()> {
    let start = offset.min(data.len() as u64) as usize;
    let take = out.len().min(data.len() - start);
    out[..take].copy_from_slice(&data[start..start + take]);
    out[take..].fill(0);
    Ok(())
}

fn decode_error(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::InvalidData | io::ErrorKind::Unsupported
    )
}

#[derive(Serialize)]
struct Extracted<'a> {
    path: &'a str,
    file: Option<String>,
    size: u64,
    status: &'static str,
    stored: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    decoded: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    truncated: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    extents: Option<Vec<ExtractedExtent>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    resident: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    written_size: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

#[derive(Serialize)]
struct ExtractedExtent {
    file_offset: u64,
    length: u64,
    virtual_offset: Option<u64>,
}

fn extract<'a>(
    output: &Path,
    directory: &Path,
    view: &mut impl GuestView,
    files: &'a [GuestFile],
    verdicts: &[FileVerdict],
) -> BTreeMap<&'a str, Extracted<'a>> {
    let wanted: BTreeMap<_, _> = files
        .iter()
        .zip(verdicts)
        .filter(|(_, v)| v.verdict != Verdict::Lost)
        .map(|(file, v)| (file.path.as_str(), v))
        .collect();
    let mut parents = BTreeMap::new();
    let mut extracted = BTreeMap::new();
    let mut buffer = Vec::new();
    let mut read = |offset, bytes: &mut [u8]| view.read_at(offset, bytes);
    for file in files {
        let Some(verdict) = wanted.get(file.path.as_str()) else {
            continue;
        };
        let mut item = Extracted {
            path: &file.path,
            file: None,
            size: file.size,
            status: verdict.verdict.label(),
            stored: verdict.stored,
            decoded: None,
            truncated: None,
            extents: None,
            resident: None,
            written_size: None,
            sha256: None,
            error: None,
        };
        if let Err(error) = extract_file(
            output,
            directory,
            file,
            &mut item,
            &mut parents,
            &mut read,
            &mut buffer,
        ) {
            let kind = if decode_error(&error) {
                "ValueError"
            } else {
                "OSError"
            };
            item.error = Some(format!("{kind}: {error}"));
        }
        extracted.insert(file.path.as_str(), item);
    }
    extracted
}

fn extract_file(
    output: &Path,
    directory: &Path,
    file: &GuestFile,
    rec: &mut Extracted<'_>,
    parents: &mut BTreeMap<Vec<String>, PathBuf>,
    read: &mut Reader<'_>,
    buffer: &mut Vec<u8>,
) -> io::Result<()> {
    let decoded;
    let content = match (file.resident.as_deref(), file.codec) {
        (None, Some(("lznt1", unit))) => {
            if file.size > DECODE_LIMIT {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "NTFS-compressed file over 256 MiB: not decoded",
                ));
            }
            decoded = compression::decode(read, &file.extents, file.size, unit)?;
            rec.decoded = Some("lznt1");
            Some(decoded.as_slice())
        }
        (content, _) => content,
    };
    let mut runs = Vec::new();
    let length;
    let need;
    if let Some(content) = content {
        length = content.len() as u64;
        need = length;
    } else {
        runs = bounded_runs(file).collect();
        runs.sort_by_key(|&(start, _, _)| start);
        need = located(file);
        if overclaimed(file.size, need) {
            length = runs
                .iter()
                .filter_map(|&(start, length, guest)| guest.map(|_| start + length))
                .max()
                .unwrap_or(0);
            rec.truncated = Some(true);
        } else {
            length = file.size;
        }
    }
    let free = fs4::available_space(directory)?;
    if need.saturating_add(FREE_MARGIN) > free {
        return Err(io::Error::other(format!(
            "not enough free space on the output for {need} bytes ({free} free)"
        )));
    }
    let parts = paths::safe_parts(&file.path, "/");
    let (name, directories) = parts
        .split_last()
        .expect("a safe path always has a component");
    let parent = paths::parent_directory(directory, directories, parents)?;
    let (mut destination, path) = paths::open_new(&parent, name)?;
    let relative = path.strip_prefix(output).map_err(io::Error::other)?;
    rec.file = Some(relative.to_string_lossy().into_owned());
    safety::protect(&path, false)?;
    if let Some(content) = content {
        destination.write_all(content)?;
        rec.extents = Some(Vec::new());
        rec.resident = Some(true);
    } else {
        recovered::copy_extents(&runs, length, |at, start, count| {
            if let Some(at) = at {
                destination.seek(SeekFrom::Start(at))?;
            }
            buffer.resize(count, 0);
            read(start, buffer)?;
            destination.write_all(buffer)
        })?;
        destination.set_len(length)?;
        rec.extents = Some(
            runs.into_iter()
                .filter(|&(start, _, _)| start < length)
                .map(|(start, count, guest)| ExtractedExtent {
                    file_offset: start,
                    length: count.min(length - start),
                    virtual_offset: guest,
                })
                .collect(),
        );
    }
    drop(destination);
    let digest = describe_file(&path, &["sha256"])?;
    rec.written_size = digest["size"].as_u64();
    rec.sha256 = digest["sha256"].as_str().map(str::to_owned);
    Ok(())
}

fn counts(verdicts: &[FileVerdict]) -> String {
    let mut counts = Vec::<(&str, usize)>::new();
    for result in verdicts {
        let label = if result.verdict == Verdict::IntactOlderVersion {
            result.verdict.label()
        } else {
            result.verdict.label().split(' ').next().unwrap_or("")
        };
        if let Some((_, count)) = counts.iter_mut().find(|(existing, _)| *existing == label) {
            *count += 1;
        } else {
            counts.push((label, 1));
        }
    }
    let entries = counts
        .into_iter()
        .map(|(label, count)| format!("'{label}': {count}"))
        .collect::<Vec<_>>();
    format!("{{{}}}", entries.join(", "))
}

fn write_csv(
    file: File,
    files: &[GuestFile],
    verdicts: &[FileVerdict],
    extracted: &BTreeMap<&str, Extracted<'_>>,
) -> io::Result<()> {
    let mut file = BufWriter::new(file);
    report::write_csv(
        &mut file,
        [[
            "path",
            "size",
            "mapped",
            "stored",
            "unconfirmed",
            "checks_failed",
            "status",
            "extracted_as",
            "extracted_size",
            "sha256",
        ]],
    )?;
    report::write_csv(
        &mut file,
        files.iter().zip(verdicts).map(|(f, v)| {
            let extracted = extracted.get(f.path.as_str());
            let fraction = |value: f64| serde_json::json!(value).to_string();
            [
                f.path.clone(),
                f.size.to_string(),
                fraction(v.mapped),
                fraction(v.stored),
                fraction(v.unconfirmed),
                v.failed.join(";"),
                v.verdict.label().to_owned(),
                extracted
                    .and_then(|entry| entry.file.clone())
                    .unwrap_or_default(),
                extracted
                    .and_then(|entry| entry.written_size)
                    .map(|size| size.to_string())
                    .unwrap_or_default(),
                extracted
                    .and_then(|entry| entry.sha256.clone())
                    .unwrap_or_default(),
            ]
        }),
    )?;
    file.flush()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A disk whose every byte is where the guest says, and what one range is said to span.
    struct Disk(Vec<u8>, u64);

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

    impl GuestView for Disk {
        fn host_ranges(&self, offset: u64, length: u64) -> io::Result<Vec<HostRange>> {
            Ok(vec![
                HostRange {
                    length: self.1.max(length),
                    host: Some(offset),
                },
                HostRange {
                    length: self.1,
                    host: None,
                },
            ])
        }

        fn unconfirmed_bytes(&self, _: u64, _: u64) -> io::Result<u64> {
            Ok(0)
        }
    }

    /// An ext superblock that names no blocks per group.
    fn damaged_ext() -> Disk {
        let mut disk = vec![0; 1 << 16];
        disk[1024 + 56..1024 + 58].copy_from_slice(&0xef53u16.to_le_bytes());
        Disk(disk, 0)
    }

    #[test]
    fn a_volume_that_cannot_be_read_is_reported_and_passed_over() {
        let output = tempfile::tempdir().unwrap();
        let policy = Policy {
            extract: true,
            ..Policy::default()
        };
        let mut disk = damaged_ext();
        assert_eq!(
            write(output.path(), 0, &mut disk, policy).unwrap(),
            ["   guest volume 0x0: not readable from this container alone (implausible ext geometry)"]
        );
        // As in the reference, a volume without a listing gets no deleted-file or carving pass.
        assert!(write_deleted(output.path(), 0, &mut disk, true)
            .unwrap()
            .is_empty());
        assert!(write_carved(output.path(), 0, &mut disk)
            .unwrap()
            .is_empty());
        assert_eq!(fs::read_dir(output.path()).unwrap().count(), 0);

        let mut blank = Disk(vec![0; 1 << 16], 0);
        assert_eq!(
            write(output.path(), 0, &mut blank, policy).unwrap(),
            ["   guest volume 0x0: not readable from this container alone (no supported file system)"]
        );
    }

    #[test]
    fn ranges_that_add_up_past_64_bits_still_give_shares() {
        let file = GuestFile {
            path: "/x.bin".into(),
            size: 100,
            extents: vec![(0, 60, Some(0)), (60, 40, Some(4096))],
            resident: None,
            codec: None,
        };
        // Each run is said to span 2^64 - 1 mapped bytes and as many missing ones.
        let mut disk = Disk(vec![0; 8192], u64::MAX);
        let verdict = score(&mut disk, &file, Policy::default()).unwrap();
        assert_eq!((verdict.mapped, verdict.stored), (0.5, 0.5));
        assert_eq!(verdict.verdict, Verdict::Partial);
    }
}
