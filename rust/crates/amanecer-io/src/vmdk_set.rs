// SPDX-License-Identifier: GPL-3.0-or-later
//! Virtual reads across the sibling files of a VMDK descriptor.

use crate::{
    invalid,
    virtual_disk::{name_repr, newline_note, sparse_tables, LayerId, SparseHeader, SparseTables},
    ByteSource, Image, Raw,
};
use std::{collections::BTreeMap, io, path::Path};

#[derive(Default)]
pub(crate) struct Links {
    pub cid: Option<u32>,
    parent_cid: String,
    parent_name: String,
}

/// Line ends as the reference's text handling splits them.
fn lines(text: &str) -> impl Iterator<Item = &str> {
    let mut rest = text;
    std::iter::from_fn(move || {
        if rest.is_empty() {
            return None;
        }
        let end = rest.find([
            '\n', '\r', '\x0b', '\x0c', '\x1c', '\x1d', '\x1e', '\u{85}', '\u{2028}', '\u{2029}',
        ]);
        let Some(end) = end else {
            return Some(std::mem::take(&mut rest));
        };
        let line = &rest[..end];
        let skip = if rest[end..].starts_with("\r\n") {
            2
        } else {
            rest[end..].chars().next().map_or(1, char::len_utf8)
        };
        rest = &rest[end + skip..];
        Some(line)
    })
}

fn space(ch: char) -> bool {
    ch.is_whitespace() || ('\x1c'..='\x1f').contains(&ch)
}

fn strip(text: &str) -> &str {
    text.trim_matches(space)
}

fn value(text: &str) -> &str {
    strip(text).trim_matches('"')
}

impl Links {
    fn new(cid: &str, parent: &str, name: &str) -> Self {
        let parent = parent.to_lowercase();
        Self {
            cid: u32::from_str_radix(cid, 16).ok(),
            parent_cid: if parent == "ffffffff" {
                String::new()
            } else {
                parent
            },
            parent_name: name.into(),
        }
    }

    /// The links of a descriptor embedded in a sparse extent: the first line of a key counts.
    pub(crate) fn embedded(text: &str) -> Self {
        let field = |name| {
            lines(text)
                .map(|line| line.split_once('=').unwrap_or((line, "")))
                .find(|(key, _)| strip(key) == name)
                .map_or("", |(_, text)| value(text))
        };
        Self::new(
            field("CID"),
            field("parentCID"),
            field("parentFileNameHint"),
        )
    }

    pub(crate) fn has_parent(&self) -> bool {
        !self.parent_cid.is_empty()
    }

    pub(crate) fn check(&self, parent: Option<&Image>, len: u64) -> io::Result<()> {
        if let Some(parent) = parent {
            let expected = u32::from_str_radix(&self.parent_cid, 16)
                .ok()
                .map(LayerId::Vmdk);
            if expected.is_none() || parent.layer_id != expected || parent.len() != len {
                return Err(invalid(
                    "vmdk: supplied parent does not match the recorded CID and size",
                ));
            }
        }
        Ok(())
    }

    pub(crate) fn warning(&self) -> Option<String> {
        self.has_parent().then(|| {
            format!(
                "delta link; parent {} (CID {}) is needed for unchanged grains",
                name_repr(&self.parent_name),
                self.parent_cid
            )
        })
    }
}

/// One extent line: `ACCESS SECTORS TYPE ["FILENAME" [OFFSET]]`.
struct Line<'a> {
    sectors: &'a str,
    kind: &'a str,
    name: &'a str,
    offset: &'a str,
}

/// The text after at least one blank.
fn gap(text: &str) -> Option<&str> {
    let trimmed = text.trim_start_matches(space);
    (trimmed.len() < text.len()).then_some(trimmed)
}

fn digits(text: &str) -> usize {
    text.len()
        - text
            .trim_start_matches(|ch: char| ch.is_ascii_digit())
            .len()
}

fn extent_line(line: &str) -> Option<Line<'_>> {
    let rest = ["RW", "RDONLY", "NOACCESS"]
        .iter()
        .find_map(|access| line.strip_prefix(access))?;
    let rest = gap(rest)?;
    let (sectors, rest) = rest.split_at(digits(rest));
    let rest = gap(rest)?;
    let letters = rest.len()
        - rest
            .trim_start_matches(|ch: char| ch.is_ascii_uppercase())
            .len();
    let (kind, rest) = rest.split_at(letters);
    if sectors.is_empty() || kind.is_empty() {
        return None;
    }
    let mut found = Line {
        sectors,
        kind,
        name: "",
        offset: "",
    };
    if strip(rest).is_empty() {
        return Some(found);
    }
    let (name, rest) = gap(rest)?.strip_prefix('"')?.split_once('"')?;
    found.name = name;
    if strip(rest).is_empty() {
        return Some(found);
    }
    let rest = gap(rest)?;
    let (offset, rest) = rest.split_at(digits(rest));
    (!offset.is_empty() && strip(rest).is_empty()).then(|| {
        found.offset = offset;
        found
    })
}

struct Sparse {
    raw: Raw,
    /// Bytes per grain.
    grain: u64,
    tables: SparseTables,
}

enum Body {
    /// Raw data in a sibling file, from a byte offset; a missing file reads as zeros.
    Flat(Option<Raw>, Option<u64>),
    Zero,
    Sparse(Sparse),
    /// An extent that cannot be read: its blocks are the parent's, or zeros.
    Absent,
}

struct Extent {
    start: u64,
    end: u64,
    body: Body,
    /// Where the grains of this and every earlier sparse extent end. A grain table can list
    /// grains past its extent's size; those lie over the extents that follow.
    reach: u64,
}

enum Source {
    File(usize, u64),
    Zero,
    Absent,
}

struct ExtentSet {
    extents: Vec<Extent>,
    len: u64,
    parent: Option<Image>,
}

impl ExtentSet {
    /// What holds the bytes at `offset` inside extent `index`, and for how many of the next
    /// `limit` bytes. The last extent that lists a block has it.
    fn locate(&self, index: usize, offset: u64, mut limit: u64) -> (u64, Source) {
        let mut zero = matches!(self.extents[index].body, Body::Zero);
        for k in (0..=index).rev() {
            let extent = &self.extents[k];
            if k < index && extent.reach <= offset {
                break;
            }
            match &extent.body {
                Body::Flat(..) if k == index => {
                    return (limit, Source::File(k, offset - extent.start));
                }
                Body::Sparse(sparse) => {
                    let within = (offset - extent.start) % sparse.grain;
                    let grain = (offset - extent.start) / sparse.grain;
                    limit = limit.min(sparse.grain - within);
                    if let Some(&stored) = sparse.tables.grains.get(&grain) {
                        return (limit, Source::File(k, stored + within));
                    }
                    zero |= sparse.tables.zeros.contains(&grain);
                }
                _ => {}
            }
        }
        (limit, if zero { Source::Zero } else { Source::Absent })
    }
}

impl ByteSource for ExtentSet {
    fn len(&self) -> u64 {
        self.len
    }

    fn read_at(&mut self, mut offset: u64, mut out: &mut [u8]) -> io::Result<()> {
        let mut index = self.extents.partition_point(|extent| extent.end <= offset);
        while !out.is_empty() && index < self.extents.len() {
            let end = self.extents[index].end;
            if end <= offset {
                index += 1;
                continue;
            }
            let (count, source) = self.locate(index, offset, (end - offset).min(out.len() as u64));
            let (head, rest) = out.split_at_mut(count as usize);
            match source {
                Source::File(k, at) => match &mut self.extents[k].body {
                    Body::Sparse(sparse) => sparse.raw.read_at(at, head)?,
                    Body::Flat(Some(raw), Some(base)) => match base.checked_add(at) {
                        Some(at) => raw.read_at(at, head)?,
                        None => head.fill(0),
                    },
                    _ => head.fill(0),
                },
                Source::Zero => head.fill(0),
                Source::Absent => match &mut self.parent {
                    Some(parent) => parent.read_at(offset, head)?,
                    None => head.fill(0),
                },
            }
            offset += count;
            out = rest;
        }
        out.fill(0);
        Ok(())
    }
}

/// The sibling file an extent line names, or None when there is none to read.
fn sibling(
    path: &Path,
    name: &str,
    files: &mut Vec<std::path::PathBuf>,
) -> io::Result<Option<Raw>> {
    let separators: &[char] = if cfg!(windows) { &['/', '\\'] } else { &['/'] };
    let base = name.rsplit(separators).next().unwrap_or_default();
    if name.is_empty() {
        return Ok(None);
    }
    if base.is_empty() || matches!(base, "." | "..") || (cfg!(windows) && base.contains(':')) {
        return Err(invalid("vmdk: invalid extent filename"));
    }
    let file = path.with_file_name(base);
    if !file.try_exists()? {
        return Ok(None);
    }
    let raw = Raw::open(&file)?;
    files.push(file);
    Ok(Some(raw))
}

pub fn open(path: &Path, mut descriptor: Raw, parent: Option<Image>) -> io::Result<Image> {
    let too_large = || invalid("vmdk: extent set size overflows");
    let mut data = vec![0; descriptor.len().min(64 << 10) as usize];
    descriptor.read_at(0, &mut data)?;
    let end = data
        .iter()
        .position(|&b| b == 255 || b < 9 || ((14..32).contains(&b) && b != 27))
        .unwrap_or(data.len());
    let text = String::from_utf8_lossy(&data[..end]);
    // The last line of a key counts.
    let mut fields = BTreeMap::new();
    let mut extents = Vec::new();
    let mut start = 0u64;
    let mut block_shift = 20;
    let mut notes = Vec::new();
    let mut capacities = Vec::new();
    let mut later = Vec::new();
    let mut missing = Vec::new();
    let mut files = Vec::new();
    let mut reach = 0;
    for line in lines(&text)
        .map(strip)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
    {
        let Some(found) = extent_line(line) else {
            if let Some((key, text)) = line.split_once('=') {
                fields.insert(strip(key), value(text));
            }
            continue;
        };
        if extents.len() >= 4096 {
            notes.push("more than 4096 extents; the rest ignored".into());
            continue;
        }
        let index = extents.len();
        let (kind, name) = (found.kind, found.name);
        let sectors: u64 = found.sectors.parse().map_err(|_| too_large())?;
        let size = sectors.checked_mul(512).ok_or_else(too_large)?;
        let end = start.checked_add(size).ok_or_else(too_large)?;
        if size != 0 {
            block_shift = block_shift.min(size.trailing_zeros());
        }
        let known = [
            "FLAT",
            "SPARSE",
            "ZERO",
            "VMFS",
            "VMFSSPARSE",
            "VMFSRDM",
            "VMFSRAW",
        ];
        if !known.contains(&kind) {
            notes.push(format!("extent type {kind} unknown"));
        }
        let mut raw = if kind == "ZERO" {
            None
        } else {
            let raw = sibling(path, name, &mut files)?;
            if raw.is_none() {
                missing.push(name_repr(name));
            }
            raw
        };
        let body = match kind {
            "FLAT" | "VMFS" => {
                let offset = if found.offset.is_empty() {
                    0
                } else {
                    found
                        .offset
                        .parse::<u128>()
                        .ok()
                        .and_then(|sectors| sectors.checked_mul(512))
                        .ok_or_else(|| invalid("vmdk: extent offset is too large"))?
                };
                if offset != 0 {
                    block_shift = block_shift.min(offset.trailing_zeros());
                }
                // An offset no file can reach leaves the extent reading as zeros.
                Body::Flat(raw, u64::try_from(offset).ok())
            }
            "ZERO" => Body::Zero,
            "SPARSE" => {
                let mut sector = [0; 512];
                if let Some(raw) = &mut raw {
                    raw.read_at(0, &mut sector)?;
                }
                let header = SparseHeader::parse(&sector).filter(|header| !header.stream());
                match (raw, header) {
                    (Some(mut raw), Some(header)) => {
                        if header.capacity != sectors {
                            capacities.push(format!(
                                "extent {index} ({name}): header capacity {} sectors, descriptor {sectors}",
                                header.capacity
                            ));
                        }
                        let mut warnings = Vec::from_iter(newline_note(&sector));
                        let tables = sparse_tables(&mut raw, &header, &mut warnings)?;
                        later.extend(
                            warnings
                                .into_iter()
                                .map(|warning| format!("extent {index}: {warning}")),
                        );
                        let grain = header.grain * 512;
                        block_shift = block_shift.min(grain.trailing_zeros());
                        Body::Sparse(Sparse { raw, grain, tables })
                    }
                    _ => {
                        later.push(format!(
                            "extent {index} ({name}): sparse header not located (yet); its grains read as absent"
                        ));
                        Body::Absent
                    }
                }
            }
            _ => {
                later.push(format!(
                    "extent {index} ({name}): type {kind} is not supported; reads as absent"
                ));
                Body::Absent
            }
        };
        if let Body::Sparse(sparse) = &body {
            let last = sparse
                .tables
                .grains
                .keys()
                .chain(&sparse.tables.zeros)
                .max()
                .map_or(0, |&grain| {
                    (u128::from(grain) + 1) * u128::from(sparse.grain)
                });
            reach = reach.max(u64::try_from(u128::from(start) + last).unwrap_or(u64::MAX));
        }
        extents.push(Extent {
            start,
            end,
            body,
            reach,
        });
        start = end;
    }
    if extents.is_empty() {
        return Err(invalid("vmdk: descriptor has no extents"));
    }
    let field = |name| fields.get(name).copied().unwrap_or_default();
    let links = Links::new(
        &field("CID").to_lowercase(),
        field("parentCID"),
        field("parentFileNameHint"),
    );
    if let Some(parent) = parent.as_ref() {
        links.check(Some(parent), start)?;
        files.extend(parent.source_paths().map(Path::to_path_buf));
    }
    notes.append(&mut capacities);
    notes.append(&mut later);
    notes.extend(links.warning());
    if !missing.is_empty() {
        notes.push(format!(
            "extent files not found next to the descriptor: [{}]",
            missing.join(", ")
        ));
    }
    let kind = match field("createType") {
        "" => "set",
        kind => kind,
    };
    let stored = stored_blocks(&extents, block_shift);
    let mut image = Image::from_source(
        path,
        format!("vmdk {kind} (as input disk)"),
        ExtentSet {
            extents,
            len: start,
            parent,
        },
    );
    image.block_size = Some(1 << block_shift);
    image.stored_blocks = Some(usize::try_from(stored).map_err(io::Error::other)?);
    image.notes = notes;
    image.additional_files = files;
    image.layer_id = links.cid.map(LayerId::Vmdk);
    Ok(image)
}

/// How many blocks of the set's block size the extents map: every block of a flat extent and
/// every block of a listed grain, each counted once.
fn stored_blocks(extents: &[Extent], shift: u32) -> u128 {
    let mut ranges = Vec::new();
    let mut sum = 0;
    let mut disjoint = true;
    for extent in extents {
        match &extent.body {
            Body::Flat(..) => {
                sum += u128::from(extent.end - extent.start);
                ranges.push((u128::from(extent.start), u128::from(extent.end)));
            }
            Body::Sparse(sparse) => {
                let grain = u128::from(sparse.grain);
                for &index in sparse.tables.grains.keys() {
                    let first = u128::from(extent.start) + u128::from(index) * grain;
                    disjoint &= first + grain <= u128::from(extent.end);
                    sum += grain;
                    ranges.push((first, first + grain));
                }
            }
            _ => {}
        }
    }
    if !disjoint {
        ranges.sort_unstable();
        let mut end = 0;
        sum = 0;
        for (first, last) in ranges {
            sum += last.max(end) - first.max(end);
            end = end.max(last);
        }
    }
    sum >> shift
}
