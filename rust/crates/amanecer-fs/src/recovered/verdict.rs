// SPDX-License-Identifier: GPL-3.0-or-later
//! Recovery evidence checks and the shared report verdicts.

use super::{check_extents, coverage, in_order, read_clipped, Allocation, Extent, Reader};
use amanecer_model::Verdict;
use std::io;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Kind {
    Deleted,
    Guest,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Checks {
    pub head_checked: bool,
    pub tail_checked: bool,
    pub checksums_valid: bool,
    pub whole_file_verified: bool,
    pub failed: Vec<&'static str>,
}

pub fn extension(name: &str) -> String {
    let file = name.rsplit('/').next().unwrap_or_default();
    file.rsplit_once('.')
        .map_or_else(String::new, |(_, ext)| ext.to_lowercase())
}

pub fn check_head(extension: &str, data: &[u8], kind: Kind) -> (Option<bool>, bool) {
    let magic = magic(extension);
    let text = is_text_extension(extension);
    let acceptable_text = if text { is_text(data) } else { false };
    let signature = if magic.is_empty() {
        None
    } else if magic.iter().any(|prefix| data.starts_with(prefix)) {
        Some(true)
    } else if kind == Kind::Guest
        && matches!(extension, "doc" | "xls" | "ppt" | "msg")
        && is_text(data)
    {
        None
    } else {
        Some(false)
    };
    (signature, text && !acceptable_text)
}

pub(crate) fn magic(extension: &str) -> &'static [&'static [u8]] {
    match extension {
        "jpg" | "jpeg" => &[b"\xff\xd8\xff"],
        "png" => &[b"\x89PNG"],
        "gif" => &[b"GIF8"],
        "pdf" => &[b"%PDF"],
        "zip" | "docx" | "xlsx" | "pptx" | "odt" => &[b"PK\x03\x04"],
        "doc" | "xls" | "ppt" | "msg" => &[b"\xd0\xcf\x11\xe0"],
        "bmp" => &[b"BM"],
        "exe" | "dll" => &[b"MZ"],
        "tif" | "tiff" => &[b"II*\0", b"MM\0*"],
        "rtf" => &[b"{\\rtf"],
        "7z" => &[b"7z\xbc\xaf"],
        "rar" => &[b"Rar!"],
        "pst" | "ost" => &[b"!BDN"],
        "sqlite" => &[b"SQLite format 3"],
        "mp3" => &[b"ID3", b"\xff\xfb"],
        "wav" | "avi" => &[b"RIFF"],
        "evtx" => &[b"ElfFile"],
        "lnk" => &[b"L\0\0\0"],
        _ => &[],
    }
}

pub(crate) fn is_text_extension(extension: &str) -> bool {
    matches!(
        extension,
        "txt"
            | "csv"
            | "log"
            | "ini"
            | "xml"
            | "html"
            | "htm"
            | "json"
            | "md"
            | "bat"
            | "ps1"
            | "cfg"
    )
}

pub(crate) fn is_text(data: &[u8]) -> bool {
    if data.is_empty() {
        return false;
    }
    let length = data.len();
    let zeros = data.iter().filter(|&&b| b == 0).count();
    if zeros * 10 >= length * 3 && utf16_text(&data[..length & !1]) {
        return true;
    }
    if length >= 64
        && [data[0], data[length - 1], data[length / 2]]
            .iter()
            .any(|&b| data.iter().filter(|&&byte| byte == b).count() * 10 > length * 9)
    {
        return false;
    }
    let printable = data
        .iter()
        .filter(|&&b| b >= 128 || (32..127).contains(&b) || matches!(b, 9 | 10 | 13))
        .count();
    printable * 100 > length * 97 && zeros * 100 < length
}

fn utf16_text(mut data: &[u8]) -> bool {
    if data.starts_with(b"\xff\xfe") || data.starts_with(b"\xfe\xff") {
        data = &data[2..];
    }
    if data.len() < 32 {
        return false;
    }
    let units = data.as_chunks::<2>().0;
    let zero_count = |side: usize| units.iter().filter(|unit| unit[side] == 0).count();
    let side = usize::from(zero_count(1) * 100 < units.len() * 95);
    if zero_count(1 - side) * 100 < units.len() * 95 || zero_count(side) != 0 {
        return false;
    }
    let text = units.iter().map(|unit| unit[side]).collect::<Vec<_>>();
    is_text(&text)
}

pub fn tail(extension: &str) -> Option<(u64, &'static [u8])> {
    match extension {
        "pdf" => Some((32, b"%%EOF")),
        "jpg" | "jpeg" => Some((2, b"\xff\xd9")),
        "png" => Some((12, b"IEND\xaeB`\x82")),
        "gif" => Some((1, b";")),
        "zip" | "docx" | "xlsx" | "pptx" | "odt" => Some((64, b"PK\x05\x06")),
        _ => None,
    }
}

pub fn content(
    read: &mut Reader<'_>,
    extents: &[Extent],
    size: u64,
    extension: &str,
    kind: Kind,
) -> io::Result<Checks> {
    let mut result = Checks::default();
    if size != 0 {
        if let Some(source) = extents
            .iter()
            .find_map(|e| (e.0 == 0).then_some(e.2).flatten())
        {
            let mut head = [0; 512];
            // Guest checks read a sector regardless of small file size.
            let count = size.min(512) as usize;
            let request = if kind == Kind::Guest { 512 } else { count };
            read_clipped(read, source, &mut head[..request])?;
            let (magic, bad_text) = check_head(extension, &head[..count], kind);
            result.head_checked = magic.is_some();
            if magic == Some(false) {
                result.failed.push("signature");
            }
            if bad_text {
                result.failed.push("text");
            }
        }
    }
    if size != 0
        && matches!(
            extension,
            "png" | "zip" | "docx" | "xlsx" | "pptx" | "odt" | "jar"
        )
        && (kind == Kind::Guest || result.failed.is_empty())
        && tiled(extents, size)
    {
        let checks = check_extents(read, extents, size, extension == "png")?;
        result.checksums_valid = checks.valid;
        result.whole_file_verified = checks.whole;
        if !checks.valid {
            result.failed.push("checksum");
        }
    }
    if let Some((window, marker)) = tail(extension).filter(|(window, _)| size > *window) {
        let end = size - window;
        for &(start, length, source) in extents {
            let Some(source) = source else { continue };
            if let Some(within) = end.checked_sub(start).filter(|&within| within < length) {
                let mut trailer = [0; 64];
                let bytes = &mut trailer[..window as usize];
                // A trailer past the end of the address space reads as zeros and so fails.
                if let Some(offset) = source.checked_add(within) {
                    read_clipped(read, offset, bytes)?;
                }
                result.tail_checked = true;
                if !bytes.windows(marker.len()).any(|data| data == marker) {
                    result.failed.push("end-marker");
                }
                break;
            }
        }
    }
    Ok(result)
}

fn tiled(extents: &[Extent], size: u64) -> bool {
    let mut covered = 0;
    for (start, length, source) in in_order(extents, size) {
        if start > covered || source.is_none() {
            return false;
        }
        covered = covered.max(start + length);
    }
    covered >= size
}

pub struct DeletedFile<'a> {
    pub name: &'a str,
    pub size: u64,
    pub extents: &'a [Extent],
    pub resident_len: Option<u64>,
    /// For resident content: "" when its record passed its own check and is not allocated
    /// again, "torn" when that check failed, "reallocated" when the record is in use again,
    /// "unchecked" when the record has no whole-record check.
    pub resident_state: &'a str,
    pub assumed: bool,
    pub name_only: bool,
}

pub struct DeletedResult {
    pub located: f64,
    pub overwritten: f64,
    pub failed: Vec<&'static str>,
    pub verdict: Verdict,
}

pub fn deleted(
    read: &mut Reader<'_>,
    file: DeletedFile<'_>,
    allocation: Option<Allocation<'_>>,
) -> io::Result<DeletedResult> {
    use Verdict::*;
    let size = file.size;
    if let Some(resident) = file.resident_len {
        let (overwritten, failed, verdict) = if resident != size {
            (0.0, Vec::new(), Partial)
        } else if file.resident_state == "torn" {
            (0.0, vec!["record-check"], Damaged)
        } else if file.resident_state == "unchecked" {
            (0.0, Vec::new(), CompleteUnchecked)
        } else if file.resident_state == "reallocated" {
            (1.0, Vec::new(), Partial)
        } else {
            (0.0, Vec::new(), IntactResident)
        };
        return Ok(DeletedResult {
            located: 1.0,
            overwritten,
            failed,
            verdict,
        });
    }
    if file.name_only || (size == 0 && file.extents.is_empty()) {
        return Ok(DeletedResult {
            located: 0.0,
            overwritten: 0.0,
            failed: Vec::new(),
            verdict: if size == 0 && !file.name_only {
                Intact
            } else {
                Lost
            },
        });
    }
    let (loc, over) = coverage(file.extents, size, allocation)?;
    // A stale record can claim any size. Past 2^53 the fractions lose precision far below the
    // four decimals reported, and such a file is "size-exceeds-data" below in any case.
    let located = if size == 0 {
        1.0
    } else {
        loc as f64 / size as f64
    };
    let overwritten = if size == 0 {
        0.0
    } else {
        over as f64 / size as f64
    };
    if u128::from(size).saturating_sub(loc) > (64 << 20).max(loc) {
        return Ok(DeletedResult {
            located,
            overwritten,
            failed: vec!["size-exceeds-data"],
            verdict: if loc == 0 { Lost } else { Partial },
        });
    }
    let checks = content(
        read,
        file.extents,
        size,
        &extension(file.name),
        Kind::Deleted,
    )?;
    let partial = over != 0 || located < 1.0;
    let verdict = if loc == 0 && size != 0 {
        Lost
    } else if checks.whole_file_verified && checks.failed.is_empty() {
        if partial || file.assumed {
            IntactChecksums
        } else {
            Intact
        }
    } else if !checks.failed.is_empty() {
        Damaged
    } else if partial {
        Partial
    } else if !file.assumed && ((checks.head_checked && checks.tail_checked) || size == 0) {
        Intact
    } else {
        CompleteUnchecked
    };
    Ok(DeletedResult {
        located,
        overwritten,
        failed: checks.failed,
        verdict,
    })
}

pub fn guest(
    stored: f64,
    unconfirmed: bool,
    wrap: bool,
    stale: bool,
    size: u64,
    checks: &Checks,
    has_failures: bool,
) -> Verdict {
    use Verdict::*;
    if stored == 0.0 {
        return Lost;
    }
    if has_failures {
        return Damaged;
    }
    if stored < 1.0 {
        return Partial;
    }
    let result = if unconfirmed {
        if checks.whole_file_verified {
            IntactChecksums
        } else {
            Unconfirmed
        }
    } else if wrap && !checks.checksums_valid {
        Unconfirmed
    } else if checks.checksums_valid || (checks.head_checked && checks.tail_checked) || size == 0 {
        Intact
    } else {
        CompleteUnchecked
    };
    if stale && matches!(result, Intact | IntactChecksums) {
        IntactOlderVersion
    } else {
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn zeros(_: u64, out: &mut [u8]) -> io::Result<()> {
        out.fill(0);
        Ok(())
    }

    fn file<'a>(name: &'a str, size: u64, extents: &'a [Extent]) -> DeletedFile<'a> {
        DeletedFile {
            name,
            size,
            extents,
            resident_len: None,
            resident_state: "",
            assumed: false,
            name_only: false,
        }
    }

    // Each of these is the verdict the reference's rules give for the same record.

    #[test]
    fn a_record_placed_at_the_end_of_the_address_space_gets_a_verdict() {
        let bits = [0xff];
        let allocation = Allocation {
            origin: 0,
            unit: 4096,
            bits: &bits,
            units: 8,
        };
        let extents = [(0, 1000, Some(u64::MAX - 10))];
        let result = deleted(&mut zeros, file("/x.bin", 1000, &extents), Some(allocation)).unwrap();
        assert_eq!(result.verdict, Verdict::CompleteUnchecked);
        assert_eq!((result.located, result.overwritten), (1.0, 0.0));
        assert!(result.failed.is_empty());

        // The start and the trailer both read as zeros there.
        let result = deleted(&mut zeros, file("/x.pdf", 1000, &extents), Some(allocation)).unwrap();
        assert_eq!(result.verdict, Verdict::Damaged);
        assert_eq!(result.failed, ["signature", "end-marker"]);
    }

    #[test]
    fn resident_content_is_intact_only_from_a_whole_free_record() {
        let verdict = |resident_len, resident_state| {
            let file = DeletedFile {
                resident_len: Some(resident_len),
                resident_state,
                ..file("/alpha.txt", 5, &[])
            };
            let result = deleted(&mut zeros, file, None).unwrap();
            (result.verdict, result.overwritten, result.failed)
        };
        assert_eq!(verdict(5, ""), (Verdict::IntactResident, 0.0, vec![]));
        assert_eq!(
            verdict(5, "torn"),
            (Verdict::Damaged, 0.0, vec!["record-check"])
        );
        assert_eq!(verdict(5, "reallocated"), (Verdict::Partial, 1.0, vec![]));
        assert_eq!(
            verdict(5, "unchecked"),
            (Verdict::CompleteUnchecked, 0.0, vec![])
        );
        assert_eq!(verdict(4, ""), (Verdict::Partial, 0.0, vec![]));
    }

    #[test]
    fn a_range_that_runs_past_the_allocation_map_counts_only_what_the_map_marks() {
        let bits = [0b0000_0010];
        let allocation = Allocation {
            origin: 4096,
            unit: 4096,
            bits: &bits,
            units: 8,
        };
        // From the middle of unit 0 to far past the map: all of unit 1 is in use.
        let extents = [(0, u64::MAX - 6000, Some(6001))];
        let result = deleted(
            &mut zeros,
            file("/x.bin", u64::MAX - 6000, &extents),
            Some(allocation),
        )
        .unwrap();
        assert_eq!(result.verdict, Verdict::Partial);
        assert_eq!(result.located, 1.0);
        assert!(result.overwritten > 0.0);
        assert_eq!(
            super::super::coverage(&extents, u64::MAX - 6000, Some(allocation)).unwrap(),
            (u128::from(u64::MAX - 6000), 4096)
        );
    }

    #[test]
    fn overlapping_extents_that_add_up_past_64_bits_get_a_verdict() {
        let extents = [(0, u64::MAX, Some(0)), (0, u64::MAX, Some(0))];
        let result = deleted(&mut zeros, file("/x.bin", u64::MAX, &extents), None).unwrap();
        assert_eq!(result.verdict, Verdict::CompleteUnchecked);
        assert_eq!(result.located, 2.0);
        assert!(result.failed.is_empty());
    }

    #[test]
    fn guest_checks_read_an_unreachable_extent_as_zeros() {
        let extents = [(0, 1000, Some(u64::MAX - 10))];
        let checks = content(&mut zeros, &extents, 1000, "png", Kind::Guest).unwrap();
        assert_eq!(checks.failed, ["signature", "checksum", "end-marker"]);
        assert!(checks.head_checked && checks.tail_checked && !checks.checksums_valid);
    }
}
