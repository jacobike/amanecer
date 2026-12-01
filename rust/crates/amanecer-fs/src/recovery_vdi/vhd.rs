// SPDX-License-Identifier: GPL-3.0-or-later
//! Recover fixed and dynamically allocated VHD files and their guest views.

use super::{
    file_ranges, hint_map, hint_repr, insert, overflow, read_file, reconstruct_known, Extent,
    HostHint, HostOptions, ParentGuest, PlainLayout, Recovery,
};
use amanecer_io::ByteSource;
use std::{collections::BTreeMap, io, ops::Range};

pub mod chain;

const MIB: u64 = 1 << 20;
const SECTOR: u64 = 512;
const FIXED_BLOCK: u64 = 2 * MIB;
const UNUSED: u32 = u32::MAX;
const ENTRY_LIMIT: u32 = 1 << 22;

pub type VhdRecovery = Recovery<Layout>;

#[derive(Clone)]
struct Footer {
    bytes: [u8; 512],
    valid: bool,
    header: u64,
    size: u64,
    kind: u32,
}

impl Footer {
    fn parse(bytes: [u8; 512]) -> Self {
        let identified = bytes.starts_with(b"conectix");
        Self {
            valid: identified && checksum(&bytes, 64),
            header: be64(&bytes, 16),
            size: be64(&bytes, 48),
            kind: if identified { be32(&bytes, 60) } else { 0 },
            bytes,
        }
    }

    fn fixed(&self) -> bool {
        self.valid && self.kind == 2
    }

    fn creator(&self) -> String {
        self.bytes[28..32]
            .iter()
            .copied()
            .map(char::from)
            .collect::<String>()
            .trim()
            .to_owned()
    }
}

pub struct Layout {
    pub virtual_size: u64,
    pub block_size: u64,
    pub file_size: u64,
    pub blocks: BTreeMap<u64, u64>,
    pub kind: u32,
    pub creator: String,
    pub parent_name: Option<String>,
    pub warnings: Vec<String>,
    pub(super) identifier: String,
    pub(super) parent_uuid: Option<String>,
    pub(super) parent_locators: Vec<String>,
    metadata_end: u64,
    partial: BTreeMap<u64, Vec<Range<u64>>>,
    /// The end-of-file footer that stands in for a damaged footer copy at offset 0.
    alternate: Option<Box<Footer>>,
}

impl Layout {
    fn fixed(footer: &Footer) -> io::Result<Self> {
        let virtual_size = footer.size;
        let count = virtual_size.div_ceil(FIXED_BLOCK);
        if count > u64::from(ENTRY_LIMIT) {
            return Err(unsupported("fixed VHD has invalid block geometry"));
        }
        Ok(Self {
            virtual_size,
            block_size: FIXED_BLOCK,
            file_size: virtual_size.checked_add(SECTOR).ok_or_else(overflow)?,
            blocks: (0..count)
                .map(|index| (index, index * FIXED_BLOCK))
                .collect(),
            kind: footer.kind,
            creator: footer.creator(),
            parent_name: None,
            warnings: Vec::new(),
            identifier: hex(&footer.bytes[68..84]),
            parent_uuid: None,
            parent_locators: Vec::new(),
            metadata_end: MIB,
            partial: BTreeMap::new(),
            alternate: None,
        })
    }

    fn parse_dynamic(
        source: &mut impl ByteSource,
        map: &[Extent],
        alternate: Option<&Footer>,
    ) -> io::Result<Self> {
        let mut bytes = [0; 512];
        read_file(source, map, 0, &mut bytes)?;
        let current = Footer::parse(bytes);
        let mut warnings = Vec::new();
        let footer = if current.valid {
            &current
        } else if let Some(alternate) = alternate {
            warnings.push(
                "footer copy at offset 0 damaged; the footer at the end of the file was used"
                    .into(),
            );
            alternate
        } else {
            warnings.push("footer copy at offset 0 missing or its checksum is wrong".into());
            &current
        };
        if !matches!(footer.kind, 3 | 4) {
            return Err(unsupported(
                "VHD dynamic or differencing footer unavailable",
            ));
        }
        let mut header = [0; 1024];
        read_file(source, map, footer.header, &mut header)?;
        if !header.starts_with(b"cxsparse") {
            return Err(unsupported("VHD dynamic header unavailable"));
        }
        if !checksum(&header, 36) {
            warnings.push("dynamic disk header checksum is wrong".into());
        }
        let block_size = u64::from(be32(&header, 32));
        if block_size == 0 {
            return Err(unsupported("VHD dynamic header has no usable block size"));
        }
        // A block size that is not whole sectors: the header is kept, its block table is not read.
        let usable = block_size.is_multiple_of(SECTOR);
        if !usable {
            warnings.push("dynamic header has no usable block size".into());
        }
        let parent_name = (footer.kind == 4).then(|| {
            let units: Vec<_> = header[64..576]
                .as_chunks::<2>()
                .0
                .iter()
                .copied()
                .map(u16::from_be_bytes)
                .collect();
            String::from_utf16_lossy(&units)
                .trim_end_matches('\0')
                .to_owned()
        });
        if let Some(name) = parent_name.as_ref().filter(|_| usable) {
            warnings.push(format!(
                "differencing disk; parent {} is needed for unchanged blocks",
                hint_repr(name)
            ));
        }
        let parent_uuid = (footer.kind == 4).then(|| hex(&header[40..56]));
        let mut parent_locators = Vec::new();
        if footer.kind == 4 {
            for locator in header[576..768].as_chunks::<24>().0 {
                if locator[..4] != [0; 4] {
                    parent_locators.push(locator[..4].iter().copied().map(char::from).collect());
                }
            }
        }
        let table = be64(&header, 16);
        let entries = if usable {
            u64::from(be32(&header, 28).min(ENTRY_LIMIT))
        } else {
            0
        };
        let metadata_end = table.checked_add(entries * 4).ok_or_else(overflow)?;
        let sectors = block_size / SECTOR;
        let bitmap_size = sectors.div_ceil(8).div_ceil(SECTOR) * SECTOR;
        let mut size = metadata_end;
        let mut blocks = BTreeMap::new();
        let mut partial = BTreeMap::new();
        let mut bat = [0; 8192];
        let mut bitmap = vec![
            0;
            if parent_name.is_some() {
                bitmap_size as usize
            } else {
                0
            }
        ];
        let mut index = 0;
        while index < entries {
            let count = (entries - index).min((bat.len() / 4) as u64) as usize;
            let bytes = &mut bat[..count * 4];
            read_file(source, map, table + index * 4, bytes)?;
            for item in bytes.as_chunks::<4>().0 {
                let sector = u32::from_be_bytes(*item);
                if sector != UNUSED {
                    let base = u64::from(sector) * SECTOR;
                    let start = base + bitmap_size;
                    blocks.insert(index, start);
                    size = size.max(start + block_size);
                    if parent_name.is_some() {
                        read_file(source, map, base, &mut bitmap)?;
                        let present = sector_ranges(&bitmap, sectors);
                        if present.len() != 1 || present[0] != (0..block_size) {
                            partial.insert(index, present);
                        }
                    }
                }
                index += 1;
            }
        }
        Ok(Self {
            virtual_size: footer.size,
            block_size,
            file_size: size.checked_add(SECTOR).ok_or_else(overflow)?,
            blocks,
            kind: footer.kind,
            creator: footer.creator(),
            parent_name,
            warnings,
            identifier: hex(&footer.bytes[68..84]),
            parent_uuid,
            parent_locators,
            metadata_end,
            partial,
            alternate: alternate.cloned().map(Box::new),
        })
    }

    pub(super) fn mapping_at(&self, offset: u64, end: u64) -> (Option<u64>, u64) {
        if self.kind == 2 {
            return if offset >= self.virtual_size {
                (None, end)
            } else {
                (Some(offset), end.min(self.virtual_size))
            };
        }
        let index = offset / self.block_size;
        let within = offset % self.block_size;
        let start = offset - within;
        let limit = end.min(start.saturating_add(self.block_size));
        let Some(&file) = self.blocks.get(&index) else {
            return (None, limit);
        };
        if let Some(ranges) = self.partial.get(&index) {
            for range in ranges {
                if within < range.start {
                    return (None, limit.min(start + range.start));
                }
                if within < range.end {
                    return (Some(file + within), limit.min(start + range.end));
                }
            }
            return (None, limit);
        }
        (Some(file + within), limit)
    }
}

impl PlainLayout for Layout {
    const FORMAT: &'static str = "VHD";

    fn parse(source: &mut impl ByteSource, map: &[Extent], _replay_log: bool) -> io::Result<Self> {
        Self::parse_dynamic(source, map, None)
    }

    fn virtual_size(&self) -> u64 {
        self.virtual_size
    }
    fn block_size(&self) -> u64 {
        self.block_size
    }
    fn file_size(&self) -> u64 {
        self.file_size
    }
    fn metadata_end(&self) -> u64 {
        self.metadata_end
    }
    fn blocks(&self) -> &BTreeMap<u64, u64> {
        &self.blocks
    }
    fn warnings(&self) -> &[String] {
        &self.warnings
    }

    /// A differencing disk's sector bitmaps, read again through the final mapping: those of
    /// blocks outside fragment 0 were read through the provisional one.
    fn refresh(&mut self, source: &mut impl ByteSource, map: &[Extent], notes: &mut Vec<String>) {
        if self.parent_uuid.is_none() {
            return;
        }
        let Ok(reparsed) = Self::parse_dynamic(source, map, self.alternate.as_deref()) else {
            return;
        };
        if reparsed.block_size != self.block_size
            || reparsed.virtual_size != self.virtual_size
            || reparsed.file_size > source.len().max(self.file_size)
        {
            return;
        }
        notes.retain(|note| !self.warnings.contains(note) || reparsed.warnings.contains(note));
        for warning in &reparsed.warnings {
            if !notes.contains(warning) {
                notes.push(warning.clone());
            }
        }
        *self = Self {
            file_size: self.file_size.max(reparsed.file_size),
            ..reparsed
        };
    }

    fn file_offset(&self, offset: u64) -> Option<u64> {
        self.mapping_at(offset, offset.saturating_add(1)).0
    }

    fn segment(&self, offset: u64, end: u64) -> (u64, Option<u64>) {
        let (file, stop) = self.mapping_at(offset, end);
        (stop - offset, file)
    }

    fn read_guest(
        &self,
        source: &mut impl ByteSource,
        map: &[Extent],
        parent: Option<&dyn ParentGuest>,
        offset: u64,
        out: &mut [u8],
    ) -> io::Result<()> {
        out.fill(0);
        let end = offset
            .checked_add(out.len() as u64)
            .ok_or_else(overflow)?
            .min(self.virtual_size);
        let mut pos = offset;
        while pos < end {
            let (file, stop) = self.mapping_at(pos, end);
            let bytes = &mut out[(pos - offset) as usize..(stop - offset) as usize];
            if let Some(file) = file {
                read_file(source, map, file, bytes)?;
            } else if let Some(parent) = parent {
                parent.read(source, pos, bytes)?;
            }
            pos = stop;
        }
        Ok(())
    }
}

impl VhdRecovery {
    pub fn read_guest(
        &self,
        source: &mut impl ByteSource,
        offset: u64,
        out: &mut [u8],
    ) -> io::Result<()> {
        self.layout.read_guest(source, &self.map, None, offset, out)
    }

    pub fn host_ranges(&self, offset: u64, len: u64) -> io::Result<Vec<(u64, Option<u64>)>> {
        self.host_ranges_with(&self.layout, offset, len)
    }

    pub fn unconfirmed_bytes(&self, offset: u64, len: u64) -> io::Result<u64> {
        self.unconfirmed_bytes_with(&self.layout, offset, len)
    }
}

/// Recover one of the anchors emitted by the VHD scanner.
pub fn reconstruct(
    source: &mut impl ByteSource,
    anchor: u64,
    options: HostOptions<'_>,
) -> io::Result<VhdRecovery> {
    reconstruct_with_parent(source, anchor, options, None, &[])
}

fn reconstruct_with_parent(
    source: &mut impl ByteSource,
    anchor: u64,
    options: HostOptions<'_>,
    parent: Option<&dyn ParentGuest>,
    excluded: &[(u64, u64)],
) -> io::Result<VhdRecovery> {
    let mut bytes = [0; 512];
    source.read_at(anchor, &mut bytes)?;
    let footer = Footer::parse(bytes);
    if footer.fixed() {
        let Some(start) = fixed_start(source, anchor, footer.size, &options)? else {
            const REASON: &str = "fixed VHD footer found, but no partition table that fits it";
            let layout =
                Layout::fixed(&footer).map_err(|error| super::skip_candidate(error, REASON))?;
            return Ok(Recovery {
                header: anchor,
                layout,
                fragments: Vec::new(),
                guest_volumes: Vec::new(),
                notes: vec![format!("{REASON}; nothing assembled")],
                messages: Vec::new(),
                unconfirmed: Vec::new(),
                map: Vec::new(),
            });
        };
        let known = [Extent {
            file: footer.size,
            length: SECTOR,
            host: Some(anchor),
            source: "located",
            weight: 0.,
        }];
        return reconstruct_known(
            source,
            start,
            options,
            parent,
            excluded,
            (&known, |_, _, _| Layout::fixed(&footer)),
            false,
        );
    }
    let backup = if footer.valid {
        None
    } else {
        end_footer(source, anchor.checked_add(SECTOR).ok_or_else(overflow)?)?
    };
    let mut result = reconstruct_known(
        source,
        anchor,
        options,
        parent,
        excluded,
        (&[], |source, map, _| {
            Layout::parse_dynamic(source, map, backup.as_ref())
        }),
        false,
    )?;
    let expected = backup.as_ref().map_or(&footer.bytes, |copy| &copy.bytes);
    trailing_footer(source, &mut result, expected)?;
    Ok(result)
}

fn trailing_footer(
    source: &mut impl ByteSource,
    result: &mut VhdRecovery,
    expected: &[u8; 512],
) -> io::Result<()> {
    let end = result.layout.file_size - SECTOR;
    if end == 0 {
        return Ok(());
    }
    let (_, Some(last)) = file_ranges(&result.map, end - 1, end)
        .next()
        .expect("one byte of map")
    else {
        return Ok(());
    };
    let host = last.checked_add(1).ok_or_else(overflow)?;
    let bound = source.len().saturating_sub(host).min(MIB + SECTOR);
    let mut bytes = vec![0; bound as usize];
    if bound < SECTOR {
        return Ok(());
    }
    source.read_at(host, &mut bytes)?;
    for (index, block) in bytes.as_chunks::<512>().0.iter().enumerate() {
        if block == expected {
            if index == 0 {
                return Ok(());
            }
            let length = (index as u64 + 1) * SECTOR;
            result.map.retain(|extent| extent.file < end);
            for extent in &mut result.map {
                extent.length = extent.length.min(end - extent.file);
            }
            insert(
                &mut result.map,
                Extent {
                    file: end,
                    length,
                    host: Some(host),
                    source: "footer",
                    weight: 0.,
                },
            );
            result.layout.file_size = end + length;
            return Ok(());
        }
        if block.iter().any(|&byte| byte != 0) {
            break;
        }
    }
    Ok(())
}

fn end_footer(source: &mut impl ByteSource, header_offset: u64) -> io::Result<Option<Footer>> {
    let mut header = [0; 1024];
    source.read_at(header_offset, &mut header)?;
    let entries = u64::from(be32(&header, 28));
    let block = u64::from(be32(&header, 32));
    if !header.starts_with(b"cxsparse") || entries == 0 || block == 0 {
        return Ok(None);
    }
    let mut best = None;
    let size = source.len();
    visit_signatures(
        source,
        (0, size),
        SECTOR,
        0,
        b"conectix",
        |source, offset| {
            let mut bytes = [0; 512];
            source.read_at(offset, &mut bytes)?;
            let footer = Footer::parse(bytes);
            let key = (offset < header_offset, offset.abs_diff(header_offset));
            if !footer.valid
                || !matches!(footer.kind, 3 | 4)
                || footer.header != SECTOR
                || footer.size > entries * block
                || footer.size <= (entries - 1) * block
                || best.as_ref().is_some_and(|(prior, _)| key >= *prior)
            {
                return Ok(false);
            }
            let mut next = [0; 8];
            source.read_at(offset.saturating_add(SECTOR), &mut next)?;
            if &next != b"cxsparse" {
                best = Some((key, footer))
            }
            Ok(false)
        },
    )?;
    Ok(best.map(|(_, footer)| footer))
}

fn fixed_start(
    source: &mut impl ByteSource,
    anchor: u64,
    size: u64,
    options: &HostOptions<'_>,
) -> io::Result<Option<u64>> {
    if let Some(offset) = anchor.checked_sub(size) {
        if partition_table_ok(source, offset, size)? {
            return Ok(Some(offset));
        }
    }
    if let Some(offset) = hint_start(source, anchor, size, options.hints)? {
        return Ok(Some(offset));
    }
    let ranges = if options.free.is_empty() {
        &[(0, source.len())][..]
    } else {
        options.free
    };
    if options.cluster == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid VHD host cluster",
        ));
    }
    for &range in ranges {
        if let Some(offset) = visit_signatures(
            source,
            range,
            options.cluster,
            510,
            b"\x55\xaa",
            |source, offset| partition_table_ok(source, offset, size),
        )? {
            return Ok(Some(offset));
        }
    }
    Ok(None)
}

fn visit_signatures<S: ByteSource>(
    source: &mut S,
    (start, length): (u64, u64),
    align: u64,
    relative: usize,
    signature: &[u8],
    mut accept: impl FnMut(&mut S, u64) -> io::Result<bool>,
) -> io::Result<Option<u64>> {
    let check_length = relative + signature.len();
    let end = start.saturating_add(length).min(source.len());
    let mut pos = start.div_ceil(align).saturating_mul(align);
    let mut buffer = vec![0; MIB as usize];
    while end.saturating_sub(pos) >= check_length as u64 {
        let amount = (end - pos).min(MIB) as usize;
        source.read_at(pos, &mut buffer[..amount])?;
        let candidates = (amount - check_length) as u64 / align + 1;
        for index in 0..candidates {
            let delta = index * align;
            let offset = delta as usize + relative;
            if &buffer[offset..offset + signature.len()] == signature
                && accept(source, pos + delta)?
            {
                return Ok(Some(pos + delta));
            }
        }
        pos = pos.saturating_add(candidates.saturating_mul(align));
    }
    Ok(None)
}

/// The start a host record of the deleted file gives: one of exactly the file's size whose
/// extents put the footer where it was found, and through which the partition table and the
/// first partition's boot sector read as they should. On a fragmented host these lie in
/// different extents, so no single host offset shows both.
fn hint_start(
    source: &mut impl ByteSource,
    anchor: u64,
    size: u64,
    hints: &[HostHint],
) -> io::Result<Option<u64>> {
    let Some(file_size) = size.checked_add(SECTOR) else {
        return Ok(None);
    };
    for hint in hints {
        if hint.size.is_some_and(|hint_size| hint_size != file_size) {
            continue;
        }
        let first = hint
            .extents
            .iter()
            .find(|&&(file, length, _)| file == 0 && length >= SECTOR);
        let footer = hint.extents.iter().any(|&(file, length, host)| {
            file <= size
                && file.checked_add(length).is_some_and(|end| file_size <= end)
                && host.checked_add(size - file) == Some(anchor)
        });
        let (Some(&(_, _, start)), true) = (first, footer) else {
            continue;
        };
        let Ok(map) = hint_map(hint) else {
            continue;
        };
        if partition_table_at(size, |offset, out| {
            read_file(source, &map, offset, out).map(|()| true)
        })? {
            return Ok(Some(start));
        }
    }
    Ok(None)
}

fn partition_table_ok(source: &mut impl ByteSource, base: u64, size: u64) -> io::Result<bool> {
    partition_table_at(size, |offset, out| match base.checked_add(offset) {
        Some(host) => source.read_at(host, out).map(|()| true),
        None => Ok(false),
    })
}

/// The same check on a disk given by `read(disk offset, bytes)`, which returns false for an
/// offset it cannot address.
fn partition_table_at(
    size: u64,
    mut read: impl FnMut(u64, &mut [u8]) -> io::Result<bool>,
) -> io::Result<bool> {
    let mut first = [0; 512];
    if !read(0, &mut first)? || first[510..] != *b"\x55\xaa" {
        return Ok(false);
    }
    let mut gpt = [0; 512];
    if !read(SECTOR, &mut gpt)? {
        return Ok(false);
    }
    let mut lbas = Vec::new();
    if gpt.starts_with(b"EFI PART") {
        let Some(entries) = le64(&gpt, 72)
            .checked_mul(SECTOR)
            .filter(|&offset| offset < size)
        else {
            return Ok(false);
        };
        let count = le32(&gpt, 80).min(128);
        let length = u64::from(le32(&gpt, 84));
        if length < 128 {
            return Ok(false);
        }
        for index in 0..count {
            let Some(offset) = entries.checked_add(u64::from(index) * length) else {
                return Ok(false);
            };
            let mut entry = [0; 40];
            if !read(offset, &mut entry)? {
                return Ok(false);
            }
            if entry[..16].iter().any(|&byte| byte != 0) {
                lbas.push(le64(&entry, 32));
            }
        }
    } else {
        for part in first[446..510].as_chunks::<16>().0 {
            if part[4] != 0 {
                lbas.push(u64::from(le32(part, 8)));
            }
        }
    }
    for lba in lbas {
        if let Some(offset) = lba
            .checked_mul(SECTOR)
            .filter(|&offset| offset > 0 && offset < size)
        {
            if !read(offset, &mut first)? {
                continue;
            }
            if matches!(
                &first[3..11],
                b"NTFS    " | b"MSDOS5.0" | b"mkfs.fat" | b"EXFAT   "
            ) || &first[82..87] == b"FAT32"
            {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

fn sector_ranges(bitmap: &[u8], sectors: u64) -> Vec<Range<u64>> {
    let mut present = Vec::new();
    let mut start = None;
    for sector in 0..=sectors {
        let on = sector < sectors && bitmap[(sector / 8) as usize] & (0x80 >> (sector % 8)) != 0;
        if on {
            start.get_or_insert(sector * SECTOR);
        } else if let Some(start) = start.take() {
            present.push(start..sector * SECTOR);
        }
    }
    present
}

fn checksum(bytes: &[u8], field: usize) -> bool {
    let sum = bytes[..field]
        .iter()
        .chain(&bytes[field + 4..])
        .map(|&byte| u32::from(byte))
        .sum::<u32>();
    !sum == be32(bytes, field)
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut result = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        write!(result, "{byte:02x}").expect("writing to a string");
    }
    result
}

fn be32(bytes: &[u8], start: usize) -> u32 {
    u32::from_be_bytes(bytes[start..start + 4].try_into().expect("four bytes"))
}

fn be64(bytes: &[u8], start: usize) -> u64 {
    u64::from_be_bytes(bytes[start..start + 8].try_into().expect("eight bytes"))
}

fn le32(bytes: &[u8], start: usize) -> u32 {
    u32::from_le_bytes(bytes[start..start + 4].try_into().expect("four bytes"))
}

fn le64(bytes: &[u8], start: usize) -> u64 {
    u64::from_le_bytes(bytes[start..start + 8].try_into().expect("eight bytes"))
}

fn unsupported(text: &str) -> io::Error {
    io::Error::new(io::ErrorKind::Unsupported, text)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Disk(Vec<u8>);

    impl ByteSource for Disk {
        fn len(&self) -> u64 {
            self.0.len() as u64
        }

        fn read_at(&mut self, offset: u64, out: &mut [u8]) -> io::Result<()> {
            out.fill(0);
            if let Some(bytes) = self.0.get(offset as usize..) {
                let length = out.len().min(bytes.len());
                out[..length].copy_from_slice(&bytes[..length]);
            }
            Ok(())
        }
    }

    #[test]
    fn fixed_start_through_the_host_record() {
        // The cluster with the partition table and the one with the first partition's boot
        // sector are not neighbours on the host: only the host record joins them.
        let (size, head, rest, foot) = (65536u64, 0x20000usize, 0x4000usize, 0x30000u64);
        let mut disk = Disk(vec![0; 256 * 1024]);
        disk.0[head + 510..head + 512].copy_from_slice(b"\x55\xaa");
        let gpt = head + 512;
        disk.0[gpt..gpt + 8].copy_from_slice(b"EFI PART");
        disk.0[gpt + 72..gpt + 80].copy_from_slice(&2u64.to_le_bytes());
        disk.0[gpt + 80..gpt + 84].copy_from_slice(&128u32.to_le_bytes());
        disk.0[gpt + 84..gpt + 88].copy_from_slice(&128u32.to_le_bytes());
        disk.0[gpt + 512] = 0xa2;
        disk.0[gpt + 544..gpt + 552].copy_from_slice(&16u64.to_le_bytes());
        disk.0[rest + 4099..rest + 4107].copy_from_slice(b"NTFS    ");
        let record = |file_size, second| HostHint {
            name: "fixed.vhd".into(),
            size: Some(file_size),
            extents: vec![
                (0, 4096, head as u64),
                (4096, size - 4096, second),
                (size, 512, foot),
            ],
        };
        let free = [(0, disk.len())];
        let mut start = |anchor, hints: &[HostHint]| {
            let options = HostOptions {
                free: &free,
                limit: None,
                hints,
                cluster: 4096,
            };
            fixed_start(&mut disk, anchor, size, &options).unwrap()
        };
        assert_eq!(start(foot, &[]), None);
        assert_eq!(
            start(foot, &[record(size + 512, rest as u64)]),
            Some(head as u64)
        );
        assert_eq!(start(foot, &[record(size + 1024, rest as u64)]), None);
        assert_eq!(start(foot + 512, &[record(size + 512, rest as u64)]), None);
        assert_eq!(start(foot, &[record(size + 512, rest as u64 + 4096)]), None);
    }

    fn footer(kind: u32, size: u64) -> [u8; 512] {
        let mut bytes = [0; 512];
        bytes[..8].copy_from_slice(b"conectix");
        bytes[16..24].copy_from_slice(&512u64.to_be_bytes());
        bytes[48..56].copy_from_slice(&size.to_be_bytes());
        bytes[60..64].copy_from_slice(&kind.to_be_bytes());
        let sum: u32 = bytes.iter().map(|&byte| u32::from(byte)).sum();
        bytes[64..68].copy_from_slice(&(!sum).to_be_bytes());
        bytes
    }

    fn recover(disk: &mut Disk, anchor: u64) -> io::Result<VhdRecovery> {
        let options = HostOptions {
            free: &[],
            limit: None,
            hints: &[],
            cluster: 4096,
        };
        reconstruct(disk, anchor, options)
    }

    #[test]
    fn empty_fixed_disk_is_reported_not_refused() {
        let mut disk = Disk(vec![0; 64 * 1024]);
        disk.0[4096..4608].copy_from_slice(&footer(2, 0));
        let recovery = recover(&mut disk, 4096).unwrap();
        assert_eq!(recovery.layout.virtual_size, 0);
        assert_eq!(recovery.layout.file_size, 512);
        assert!(recovery.map.is_empty());
        assert_eq!(
            recovery.notes,
            ["fixed VHD footer found, but no partition table that fits it; nothing assembled"]
        );
    }

    /// A dynamic disk of two 4 KiB blocks whose guest starts with `boot`.
    fn dynamic(boot: &[u8; 512], block: u32) -> Vec<u8> {
        let mut file = footer(3, 8192).to_vec();
        let mut header = [0; 1024];
        header[..8].copy_from_slice(b"cxsparse");
        header[16..24].copy_from_slice(&1536u64.to_be_bytes());
        header[28..32].copy_from_slice(&2u32.to_be_bytes());
        header[32..36].copy_from_slice(&block.to_be_bytes());
        let sum: u32 = header.iter().map(|&byte| u32::from(byte)).sum();
        header[36..40].copy_from_slice(&(!sum).to_be_bytes());
        file.extend(header);
        let mut table = [0xff; 512];
        table[..4].copy_from_slice(&4u32.to_be_bytes());
        table[4..8].copy_from_slice(&13u32.to_be_bytes());
        file.extend(table);
        for index in 0..2 {
            file.extend([0xff; 512]);
            let mut data = [index as u8 + 1; 4096];
            if index == 0 {
                data[..512].copy_from_slice(boot);
            }
            file.extend(data);
        }
        file.extend(footer(3, 8192));
        file
    }

    #[test]
    fn guest_volume_claiming_every_sector_does_not_stop_the_container() {
        // An NTFS boot sector claiming more sectors than any offset can address: the container
        // is assembled, and the volume is named as far as it can be read.
        let mut boot = [0; 512];
        boot[3..11].copy_from_slice(b"NTFS    ");
        boot[11..13].copy_from_slice(&512u16.to_le_bytes());
        boot[13] = 8;
        boot[40..48].copy_from_slice(&u64::MAX.to_le_bytes());
        boot[48..56].copy_from_slice(&4u64.to_le_bytes());
        boot[64] = 0xf6;
        boot[68] = 0xf4;
        boot[510..].copy_from_slice(b"\x55\xaa");
        let file = dynamic(&boot, 4096);
        let mut disk = Disk(vec![0; 4096]);
        disk.0.extend(&file);
        disk.0.resize(64 * 1024, 0);
        let recovery = recover(&mut disk, 4096).unwrap();
        assert_eq!(recovery.guest_volumes, [0]);
        assert_eq!(recovery.layout.blocks.len(), 2);
        let mut guest = [0; 512];
        recovery.read_guest(&mut disk, 0, &mut guest).unwrap();
        assert_eq!(guest, boot);
    }

    #[test]
    fn partition_with_a_damaged_length_still_names_its_volume() {
        // The partition entry's sector count is zeroed; its type and first sector still say
        // where the volume starts.
        let mut table = [0; 512];
        table[446 + 4] = 7;
        table[446 + 8..446 + 12].copy_from_slice(&8u32.to_le_bytes());
        table[510..].copy_from_slice(b"\x55\xaa");
        let mut file = dynamic(&table, 4096);
        let boot = &mut file[7168..7680];
        boot.fill(0);
        boot[3..11].copy_from_slice(b"NTFS    ");
        boot[11..13].copy_from_slice(&512u16.to_le_bytes());
        boot[13] = 8;
        boot[40..48].copy_from_slice(&8u64.to_le_bytes());
        boot[48..56].copy_from_slice(&4u64.to_le_bytes());
        boot[64] = 0xf6;
        boot[68] = 0xf4;
        boot[510..].copy_from_slice(b"\x55\xaa");
        let mut disk = Disk(vec![0; 4096]);
        disk.0.extend(&file);
        disk.0.resize(64 * 1024, 0);
        let recovery = recover(&mut disk, 4096).unwrap();
        assert_eq!(recovery.guest_volumes, [4096]);
    }

    #[test]
    fn sector_bitmaps_are_read_through_the_final_mapping() {
        // A differencing disk of two 4 KiB blocks split in two pieces on the host: the second
        // block's sector bitmap (its first four sectors) lies in the second piece. The bytes
        // after the first piece read as a full bitmap; the bitmap that counts is the one the
        // host record places.
        let mut file = dynamic(&[0; 512], 4096);
        let end = file.len() - 512;
        for at in [0, end] {
            file[at + 60..at + 64].copy_from_slice(&4u32.to_be_bytes());
            file[at + 64..at + 68].fill(0);
            let sum: u32 = file[at..at + 512].iter().map(|&byte| u32::from(byte)).sum();
            file[at + 64..at + 68].copy_from_slice(&(!sum).to_be_bytes());
        }
        let header = &mut file[512..1536];
        header[40..56].copy_from_slice(&[0x11; 16]);
        header[64..66].copy_from_slice(&u16::from(b'p').to_be_bytes());
        header[36..40].fill(0);
        let sum: u32 = header.iter().map(|&byte| u32::from(byte)).sum();
        header[36..40].copy_from_slice(&(!sum).to_be_bytes());
        file[2048..2560].fill(0);
        file[2048] = 0xff;
        file[6656..7168].fill(0);
        file[6656] = 0xf0;
        let (cut, first, second) = (4096usize, 4096usize, 32768usize);
        let mut disk = Disk(vec![0; 64 * 1024]);
        disk.0[first..first + cut].copy_from_slice(&file[..cut]);
        disk.0[first + cut..second].fill(0xff);
        disk.0[second..second + file.len() - cut].copy_from_slice(&file[cut..]);
        let hints = [HostHint {
            name: "child.vhd".into(),
            size: Some(file.len() as u64),
            extents: vec![
                (0, cut as u64, first as u64),
                (cut as u64, (file.len() - cut) as u64, second as u64),
            ],
        }];
        let options = HostOptions {
            free: &[],
            limit: None,
            hints: &hints,
            cluster: 4096,
        };
        let recovery = reconstruct(&mut disk, first as u64, options).unwrap();
        assert_eq!(
            recovery.layout.parent_uuid.as_deref(),
            Some("11".repeat(16).as_str())
        );
        assert_eq!(recovery.layout.mapping_at(0, 8192), (Some(2560), 4096));
        assert_eq!(recovery.layout.mapping_at(4096, 8192), (Some(7168), 6144));
        assert_eq!(recovery.layout.mapping_at(6144, 8192), (None, 8192));
    }

    #[test]
    fn block_size_of_no_whole_sectors_keeps_the_header_only() {
        // The reference keeps such a container's metadata and reads no block table for it.
        let file = dynamic(&[0; 512], 513);
        let mut disk = Disk(vec![0; 4096]);
        disk.0.extend(&file);
        disk.0.resize(64 * 1024, 0);
        let recovery = recover(&mut disk, 4096).unwrap();
        assert!(recovery.layout.blocks.is_empty());
        assert_eq!(recovery.layout.file_size, 1536 + 512);
        assert_eq!(
            recovery.layout.warnings,
            ["dynamic header has no usable block size"]
        );
    }

    #[test]
    fn candidates_beyond_the_block_map_are_passed_over() {
        // A footer claiming more blocks than a map can hold, and a dynamic footer whose header
        // is gone: each is one candidate's fault, which the caller reports before going on.
        let mut disk = Disk(vec![0; 64 * 1024]);
        disk.0[4096..4608].copy_from_slice(&footer(2, 1 << 60));
        disk.0[8192..8704].copy_from_slice(&footer(3, 1 << 20));
        let oversized = recover(&mut disk, 4096).err().unwrap();
        assert_eq!(
            crate::recovery_vdi::unreadable_reason(&oversized),
            Some("fixed VHD footer found, but no partition table that fits it")
        );
        let headerless = recover(&mut disk, 8192).err().unwrap();
        assert_eq!(
            crate::recovery_vdi::unreadable_reason(&headerless),
            Some("cannot interpret container metadata")
        );
    }
}
