// SPDX-License-Identifier: GPL-3.0-or-later
use super::{
    aligned_hits, kernels, le16, le32, le64, read_candidate, repr, scan_windows, wrap_period,
    ByteSource, ScanHit, MIB, SECTOR,
};
use std::{collections::BTreeSet, io};

const KIB: u64 = 1024;
const LIMIT: u64 = 8 * MIB;
const IDENTIFIER: &[u8] = b"vhdxfile";
const HEADERS: [u64; 2] = [64 * KIB, 128 * KIB];
const REGIONS: [u64; 2] = [192 * KIB, 256 * KIB];
const METADATA: &[u8] = b"\x06\xa2\x7c\x8b\x90\x47\x9a\x4b\xb8\xfe\x57\x5f\x05\x0f\x88\x6e";
const PARAMETERS: &[u8] = b"\x37\x67\xa1\xca\x36\xfa\x43\x4d\xb3\xb6\x33\xf0\xaa\x44\xe7\x6b";
const DISK_SIZE: &[u8] = b"\x24\x42\xa5\x2f\x1b\xcd\x76\x48\xb2\x11\x5d\xbe\xd8\x3b\xf4\xb8";
const LOGICAL_SECTOR: &[u8] = b"\x1d\xbf\x41\x81\x6f\xa9\x09\x47\xba\x47\xf2\x33\xa8\xfa\xab\x5f";
const PARENT_LOCATOR: &[u8] = b"\x2d\x5f\xd3\xa8\x0b\xb3\x4d\x45\xab\xf7\xd3\xd8\x48\x34\xab\x0c";

pub(super) fn scan(image: &mut impl ByteSource) -> io::Result<Vec<ScanHit>> {
    let mut starts = BTreeSet::new();
    let wrap = wrap_period(image);
    let mut bytes = vec![0; 64 * KIB as usize];
    scan_windows(image, 0, |base, _, buffer, image| {
        if wrap.is_some_and(|period| !(base - base % period).is_multiple_of(SECTOR as u64)) {
            return Ok(());
        }
        let hits = |signature| aligned_hits(buffer, signature, base, 4096);
        starts.extend(hits(IDENTIFIER).into_iter().map(|off| base + off));
        for (signature, offsets, length) in [
            (&b"head"[..], HEADERS, 4096),
            (b"regi", REGIONS, bytes.len()),
        ] {
            for offset in hits(signature)
                .into_iter()
                .map(|off| base + off)
                .filter(|&off| off >= offsets[0])
            {
                image.read_at(offset, &mut bytes[..length])?;
                if checksum_ok(&bytes[..length]) {
                    starts.extend(
                        offsets
                            .iter()
                            .filter_map(|&delta| offset.checked_sub(delta)),
                    );
                }
            }
        }
        Ok(())
    })?;
    let mut lines = Vec::new();
    let mut accepted = BTreeSet::new();
    for offset in starts {
        let physical = wrap.map_or(offset, |period| offset % period);
        if accepted.contains(&physical) {
            continue;
        }
        if let Some(summary) = inspect(image, offset)? {
            accepted.insert(physical);
            lines.push(ScanHit::new("vhdx", offset, summary));
        }
    }
    Ok(lines)
}

fn checksum_ok(data: &[u8]) -> bool {
    let prefix = kernels::crc32c(&data[..4], 0);
    let checksum = kernels::crc32c(&data[8..], kernels::crc32c(&[0; 4], prefix));
    le32(data, 4) == checksum
}

fn inspect(image: &mut impl ByteSource, base: u64) -> io::Result<Option<String>> {
    let mut file_id = [0; 520];
    read_candidate(image, base, LIMIT, 0, &mut file_id)?;
    let has_identifier = file_id.starts_with(IDENTIFIER);
    let creator = if has_identifier {
        utf16(&file_id[8..])
    } else {
        String::new()
    };
    let mut header = [0; 4096];
    let mut current = None;
    for offset in HEADERS {
        read_candidate(image, base, LIMIT, offset, &mut header)?;
        if !header.starts_with(b"head") || !checksum_ok(&header) {
            continue;
        }
        let seq = le64(&header, 8);
        if current.is_none_or(|(prior, _)| seq > prior) {
            current = Some((seq, header[48..64] != [0; 16]));
        }
    }
    let mut regions = vec![0; 64 * KIB as usize];
    read_candidate(image, base, LIMIT, REGIONS[0], &mut regions)?;
    let mut valid_regions = regions.starts_with(b"regi") && checksum_ok(&regions);
    if !valid_regions {
        let mut backup = vec![0; regions.len()];
        read_candidate(image, base, LIMIT, REGIONS[1], &mut backup)?;
        let backup_valid = backup.starts_with(b"regi") && checksum_ok(&backup);
        if backup_valid || !regions.starts_with(b"regi") || le32(&regions, 8) == 0 {
            regions = backup;
            valid_regions = backup_valid;
        }
    }
    let mut metadata = Metadata {
        logical_sector: 512,
        ..Metadata::default()
    };
    if current.is_none() {
        metadata
            .warnings
            .push("no header passed its CRC-32C check".into());
    }
    if !valid_regions {
        metadata
            .warnings
            .push("region table failed its CRC-32C check".into());
    }
    if regions.starts_with(b"regi") {
        for entry in regions[16..]
            .as_chunks::<32>()
            .0
            .iter()
            .take(le32(&regions, 8) as usize)
        {
            if &entry[..16] != METADATA {
                continue;
            }
            let size = u64::from(le32(entry, 24)).min(MIB) as usize;
            let mut data = vec![0; size];
            read_candidate(image, base, LIMIT, le64(entry, 16), &mut data)?;
            metadata.parse(&data);
        }
    }
    if !(has_identifier && current.is_some() || valid_regions && metadata.block != 0) {
        return Ok(None);
    }
    let mut prefix = String::new();
    if metadata.has_parent {
        prefix.push_str("differencing (checkpoint) ");
        if !metadata.linkage.is_empty() {
            prefix.push_str(&format!("parent={} ", metadata.linkage));
        }
    }
    if current.is_some_and(|(_, dirty)| dirty) {
        metadata
            .warnings
            .push("log is not empty (unreplayed writes may be missing)".into());
    }
    let mut result = format!(
        "{prefix}creator={} block={} virtual={} MiB",
        repr(creator.trim_end_matches('\0')),
        metadata.block,
        metadata.disk_size / MIB
    );
    for warning in metadata.warnings {
        result.push_str("; ");
        result.push_str(&warning);
    }
    Ok(Some(result))
}

#[derive(Default)]
struct Metadata {
    block: u32,
    disk_size: u64,
    logical_sector: u32,
    has_parent: bool,
    linkage: String,
    warnings: Vec<String>,
}

impl Metadata {
    fn parse(&mut self, data: &[u8]) {
        if !data.starts_with(b"metadata") || data.len() < 32 {
            self.warnings
                .push("metadata table signature missing".into());
            return;
        }
        for entry in data[32..]
            .as_chunks::<32>()
            .0
            .iter()
            .take(usize::from(le16(data, 10)).min(2047))
        {
            let id = &entry[..16];
            let item = sliced(data, le32(entry, 16), le32(entry, 20));
            match id {
                PARAMETERS if item.len() >= 8 => {
                    self.block = le32(item, 0);
                    self.has_parent = le32(item, 4) & 2 != 0;
                }
                DISK_SIZE if item.len() >= 8 => self.disk_size = le64(item, 0),
                LOGICAL_SECTOR if item.len() >= 4 => self.logical_sector = le32(item, 0),
                PARENT_LOCATOR if item.len() >= 20 => self.linkage = parent_linkage(item),
                _ => {}
            }
        }
        if self.block != 0
            && (!(1 << 20..=256 << 20).contains(&self.block) || !self.block.is_power_of_two())
        {
            self.warnings.push(format!(
                "implausible block size {} in metadata (ignored)",
                self.block
            ));
            self.block = 0;
        }
        if !matches!(self.logical_sector, 512 | 4096) {
            self.warnings.push(format!(
                "implausible logical sector size {} (512 assumed)",
                self.logical_sector
            ));
            self.logical_sector = 512;
        }
        if self.block == 0 || self.disk_size == 0 {
            self.warnings
                .push("block size or virtual size missing from metadata".into());
        }
    }
}

fn parent_linkage(data: &[u8]) -> String {
    let mut linkage = String::new();
    for entry in data[20..]
        .as_chunks::<12>()
        .0
        .iter()
        .take(usize::from(le16(data, 18)).min(64))
    {
        let key = utf16(sliced(data, le32(entry, 0), le16(entry, 8).into()));
        if key == "parent_linkage" {
            linkage = utf16(sliced(data, le32(entry, 4), le16(entry, 10).into()));
        }
    }
    linkage
}

fn utf16(data: &[u8]) -> String {
    let (words, tail) = data.as_chunks::<2>();
    let mut text = String::from_utf16_lossy(
        &words
            .iter()
            .copied()
            .map(u16::from_le_bytes)
            .collect::<Vec<_>>(),
    );
    if !tail.is_empty() {
        text.push('\u{fffd}');
    }
    text
}

fn sliced(data: &[u8], offset: u32, length: u32) -> &[u8] {
    let start = (offset as usize).min(data.len());
    let end = start.saturating_add(length as usize).min(data.len());
    &data[start..end]
}
