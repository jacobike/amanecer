// SPDX-License-Identifier: GPL-3.0-or-later
use super::{
    anchors, kernels, le32, le64, scan_windows, split_lines, wrap_period, ByteSource, ScanHit,
};
use regex::Regex;
use std::{
    collections::{BTreeSet, HashSet},
    io,
    sync::LazyLock,
};

const SIGNATURE: &[u8] = b"KDMV";
const DESCRIPTOR: &[u8] = b"# Disk DescriptorFile";
pub(crate) const MAX_TEXT: usize = 64 << 10;

pub(super) fn scan(image: &mut impl ByteSource) -> io::Result<Vec<ScanHit>> {
    let mut found = Vec::new();
    let mut seen = HashSet::new();
    let mut descriptor = vec![0; MAX_TEXT];
    scan_windows(
        image,
        DESCRIPTOR.len() - 1,
        |base, advance, buffer, image| {
            for offset in anchors(buffer, SIGNATURE, base, wrap_period(image))
                .into_iter()
                .take_while(|&off| off < advance as u64)
                .map(|off| base + off)
            {
                if let Some(summary) = sparse(image, offset)? {
                    found.push((offset, summary));
                }
            }
            for loc in kernels::find_all(buffer, DESCRIPTOR, 1, 0, buffer.len()) {
                if loc >= advance as u64 {
                    break;
                }
                let offset = base + loc;
                if let Some(summary) = standalone(image, offset, &mut descriptor, &mut seen)? {
                    found.push((offset, summary));
                }
            }
            Ok(())
        },
    )?;
    found.sort_unstable();
    Ok(found
        .into_iter()
        .map(|(offset, summary)| ScanHit::new("vmdk", offset, summary))
        .collect())
}

fn sparse(image: &mut dyn ByteSource, offset: u64) -> io::Result<Option<String>> {
    let mut header = [0; 512];
    image.read_at(offset, &mut header)?;
    let (capacity, grain, gtes) = (
        le64(&header, 12),
        le64(&header, 20),
        u64::from(le32(&header, 44)),
    );
    if !(1..=1 << 42).contains(&capacity)
        || !(1..=1 << 16).contains(&grain)
        || !(1..=4096).contains(&gtes)
        || capacity.div_ceil(grain * gtes) > 1 << 22
    {
        return Ok(None);
    }
    let at_end = le64(&header, 56) == u64::MAX;
    let kind = if at_end {
        "stream-optimized (tables at end)"
    } else if le32(&header, 8) & (1 << 16) != 0 {
        "stream-optimized"
    } else {
        "sparse"
    };
    let mut tar = [0; 5];
    if offset >= 512 {
        image.read_at(offset - 512 + 257, &mut tar)?;
    }
    let where_found = if &tar == b"ustar" {
        " in a tar/OVA archive"
    } else {
        ""
    };
    Ok(Some(format!(
        "{kind}{where_found} v{} grain={} virtual={} MiB",
        le32(&header, 4),
        grain * 512,
        capacity >> 11
    )))
}

fn standalone(
    image: &mut dyn ByteSource,
    offset: u64,
    buffer: &mut [u8],
    seen: &mut HashSet<String>,
) -> io::Result<Option<String>> {
    let mut magic = [0; 4];
    if offset >= 512 && offset.is_multiple_of(512) {
        image.read_at(offset - 512, &mut magic)?;
        if magic == SIGNATURE {
            return Ok(None);
        }
    }
    let Some(descriptor) = read_descriptor(image, offset, buffer)? else {
        return Ok(None);
    };
    if seen.insert(descriptor.text.clone()) {
        Ok(Some(descriptor.summary()))
    } else {
        Ok(None)
    }
}

pub(crate) fn read_descriptor(
    image: &mut dyn ByteSource,
    offset: u64,
    buffer: &mut [u8],
) -> io::Result<Option<Descriptor>> {
    image.read_at(offset, buffer)?;
    let mut magic = [0; 4];
    let mut record = [0; 4096];
    let mut source: &[u8] = buffer;
    for size in [1024, 4096] {
        let base = offset / size * size;
        if base == offset {
            continue;
        }
        image.read_at(base, &mut magic)?;
        if &magic == b"FILE" {
            let data = &mut record[..size as usize];
            image.read_at(base, data)?;
            if amanecer_fs::ntfs::fixups(data, 512) {
                source = &data[(offset - base) as usize..];
            }
            break;
        }
    }
    let end = source
        .iter()
        .position(|&byte| !(9..=0xfe).contains(&byte) || (13 < byte && byte < 32 && byte != 27))
        .unwrap_or(source.len());
    Ok(Descriptor::parse(
        String::from_utf8_lossy(&source[..end]).into_owned(),
    ))
}

#[derive(Default)]
pub(crate) struct Descriptor {
    pub text: String,
    pub create_type: String,
    pub cid: String,
    pub parent_cid: String,
    pub parent_hint: String,
    pub thin: bool,
    pub extents: Vec<DescriptorExtent>,
    pub warnings: Vec<String>,
}

pub(crate) struct DescriptorExtent {
    pub access: String,
    pub sectors: u128,
    pub kind: String,
    pub name: String,
    pub offset: u128,
}

impl Descriptor {
    fn parse(text: String) -> Option<Self> {
        static EXTENT: LazyLock<Regex> = LazyLock::new(|| {
            Regex::new(
                r#"^\s*(RW|RDONLY|NOACCESS)\s+(\d+)\s+([A-Z]+)(?:\s+"([^"]*)"(?:\s+(\d+))?)?\s*$"#,
            )
            .expect("VMDK extent pattern")
        });
        let mut descriptor = Self::default();
        for row in split_lines(&text) {
            let row = row.trim();
            if row.starts_with('#') || row.is_empty() {
                continue;
            }
            if let Some(fields) = EXTENT.captures(row) {
                if descriptor.extents.len() >= 4096 {
                    descriptor
                        .warnings
                        .push("more than 4096 extents; the rest ignored".into());
                    continue;
                }
                let kind = &fields[3];
                if !matches!(
                    kind,
                    "FLAT" | "SPARSE" | "ZERO" | "VMFS" | "VMFSSPARSE" | "VMFSRDM" | "VMFSRAW"
                ) {
                    descriptor
                        .warnings
                        .push(format!("extent type {kind} unknown"));
                }
                descriptor.extents.push(DescriptorExtent {
                    access: fields[1].into(),
                    sectors: decimal(&fields[2]),
                    kind: kind.into(),
                    name: fields.get(4).map_or("", |value| value.as_str()).into(),
                    offset: fields.get(5).map_or(0, |value| decimal(value.as_str())),
                });
            } else if let Some((key, value)) = row.split_once('=') {
                let value = value.trim().trim_matches('"');
                match key.trim() {
                    "createType" => descriptor.create_type = value.into(),
                    "CID" => descriptor.cid = value.to_lowercase(),
                    "parentCID" => descriptor.parent_cid = value.to_lowercase(),
                    "parentFileNameHint" => descriptor.parent_hint = value.into(),
                    "ddb.thinProvisioned" => descriptor.thin = value == "1",
                    _ => {}
                }
            }
        }
        if descriptor.extents.is_empty()
            || matches!(
                descriptor.create_type.as_str(),
                "monolithicSparse" | "streamOptimized"
            )
        {
            return None;
        }
        if descriptor.parent_cid == "ffffffff" {
            descriptor.parent_cid.clear();
        }
        descriptor.thin |= descriptor.create_type == "vmfsThin";
        descriptor.text = text;
        Some(descriptor)
    }

    fn summary(&self) -> String {
        let types: BTreeSet<_> = self
            .extents
            .iter()
            .map(|extent| extent.kind.as_str())
            .collect();
        let sectors = self
            .extents
            .iter()
            .fold(0u128, |sum, extent| sum.saturating_add(extent.sectors));
        let create_type = if self.create_type.is_empty() {
            "?"
        } else {
            &self.create_type
        };
        let mut summary = format!(
            "descriptor createType={create_type} extents={} ({}) virtual={} MiB",
            self.extents.len(),
            types.into_iter().collect::<Vec<_>>().join("/"),
            sectors >> 11,
        );
        if !self.parent_cid.is_empty() {
            summary.push_str(&format!(" parentCID={}", self.parent_cid));
        }
        summary
    }
}

fn decimal(text: &str) -> u128 {
    static DECIMAL: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"^\d$").expect("decimal pattern"));
    text.chars().fold(0u128, |acc, digit| {
        // Unicode decimal groups are contiguous runs of ten; mathematical
        // styles are consecutive groups of ten with no separating code point.
        let code = digit as u32;
        let value = digit.to_digit(10).unwrap_or_else(|| {
            let mut start = code;
            while let Some(prior) = start.checked_sub(1).and_then(char::from_u32) {
                if !DECIMAL.is_match(prior.encode_utf8(&mut [0; 4])) {
                    break;
                }
                start -= 1;
            }
            (code - start) % 10
        });
        acc.saturating_mul(10).saturating_add(value.into())
    })
}
