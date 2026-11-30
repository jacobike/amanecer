// SPDX-License-Identifier: GPL-3.0-or-later
//! Locate container anchors without opening their guest volumes or parent files.
mod qcow2;
mod vhdx;
pub(super) mod vmdk;

use super::read_only::{split_lines, trim, usage, ReadOnlyResult, ReadOnlyRun};
use super::{ImageReadOptions, UnlockOptions};
use amanecer_io::{kernels, ByteSource, Format, Image};
use amanecer_model::{CommandResult, Error, ErrorClass};
use serde_json::{json, Value};
use std::{fmt::Write, io, path::PathBuf};

const MIB: u64 = 1 << 20;
const SECTOR: usize = 512;
const WINDOW: usize = 16 << 20;
const VHD_FOOTER: &[u8] = b"conectix";
const VHD_DYNAMIC: &[u8] = b"cxsparse";
const VDI_SIGNATURE: &[u8] = b"\x7f\x10\xda\xbe";

#[derive(Default)]
pub struct ScanOptions {
    pub image: PathBuf,
    pub image_format: Option<String>,
    pub format: Option<String>,
    pub log: Option<PathBuf>,
    pub extra_hashes: bool,
    pub verify_stored_hash: bool,
    pub no_hash_inputs: bool,
    pub no_run_summary: bool,
    pub unlock: UnlockOptions,
}

pub(crate) fn client_reply(report: Result<Value, Error>) -> CommandResult<Value, Value> {
    let (result, error) = match report {
        Ok(result) => (scan_json(result), None),
        Err(error) => (json!({"lines":[]}), Some(error)),
    };
    let exit_code = error.as_ref().map_or(0, Error::exit_code);
    CommandResult {
        amanecer_version: super::VERSION,
        op: "scan",
        ok: exit_code == 0,
        exit_code,
        error,
        result: Some(result),
        manifest: None,
    }
}

impl ScanOptions {
    pub fn new(read: ImageReadOptions, format: Option<String>) -> Self {
        Self {
            image: read.image,
            image_format: read.image_format,
            format,
            log: read.log,
            extra_hashes: read.extra_hashes,
            verify_stored_hash: read.verify_stored_hash,
            no_hash_inputs: read.no_hash_inputs,
            no_run_summary: read.no_run_summary,
            unlock: read.unlock,
        }
    }

    pub fn run(
        &self,
        argv: &[String],
        json_mode: bool,
        mut emit: impl FnMut(&str),
    ) -> Result<ReadOnlyResult, Error> {
        let format = self.image_format.as_deref().unwrap_or("auto");
        let image_format =
            Format::parse(format).ok_or_else(|| usage(format!("unknown image format {format}")))?;
        let image = Image::open(&self.image, image_format).map_err(usage)?;
        let mut scan = |image: Image, stderr: &mut Vec<String>, facts: &mut Value| {
            let mut image = self.unlock.open_image(image, facts, |line| {
                emit(line);
                stderr.push(line.to_owned());
            })?;
            scan_image(&mut image, self.format.as_deref())
        };
        let Some(log) = &self.log else {
            return Ok(ReadOnlyResult {
                report: scan(image, &mut Vec::new(), &mut json!({})),
                manifest: None,
            });
        };
        let mut options = json!({
            "cmd":"scan","image":self.image,"format":self.format,"image_format":format,
            "log":log,"json":json_mode,"debug":false,"extra_hashes":self.extra_hashes,
            "verify_stored_hash":self.verify_stored_hash,"no_hash_inputs":self.no_hash_inputs,
            "no_run_summary":self.no_run_summary
        });
        options.as_object_mut().expect("scan options").extend(
            self.unlock
                .options()
                .as_object()
                .expect("unlock options")
                .clone(),
        );
        ReadOnlyRun {
            command: "scan",
            argv,
            options,
            log,
        }
        .run_with_details(image, scan, |value| Ok(scan_stdout(value)))
    }
}

fn nothing(message: impl Into<String>) -> Error {
    Error {
        class: ErrorClass::NothingFound,
        message: message.into(),
    }
}

pub(crate) fn scan_image(image: &mut Image, format: Option<&str>) -> Result<Value, Error> {
    if image.is_empty() {
        return Err(nothing(format!(
            "{}: the image is empty (0 bytes)",
            image.path.display()
        )));
    }
    let hits = scan_hits(image, format).map_err(usage)?;
    if hits.is_empty() {
        return Err(nothing("no containers found"));
    }
    Ok(json!({"lines":hits.iter().map(ScanHit::line).collect::<Vec<_>>()}))
}

#[derive(serde::Serialize)]
pub(crate) struct ScanHit {
    pub format: &'static str,
    pub offset: u64,
    pub summary: String,
}

impl ScanHit {
    fn new(format: &'static str, offset: u64, summary: String) -> Self {
        Self {
            format,
            offset,
            summary,
        }
    }

    fn line(&self) -> String {
        let Self {
            format,
            offset,
            summary,
        } = self;
        format!(
            "{format:6} {offset:#014x} ({:10.3} MiB)  {summary}",
            *offset as f64 / MIB as f64
        )
    }
}

pub(crate) fn scan_hits(
    image: &mut impl ByteSource,
    format: Option<&str>,
) -> io::Result<Vec<ScanHit>> {
    let mut hits = Vec::new();
    for kind in ["vhdx", "vhd", "vmdk", "qcow2", "vdi"] {
        if format.is_some_and(|selected| selected != kind) {
            continue;
        }
        let found = match kind {
            "vhdx" => vhdx::scan(image),
            "vhd" => scan_vhd(image),
            "vmdk" => vmdk::scan(image),
            "qcow2" => qcow2::scan(image),
            "vdi" => scan_vdi(image),
            _ => unreachable!("known scan formats"),
        };
        hits.extend(found?);
    }
    Ok(hits)
}

fn scan_windows(
    image: &mut impl ByteSource,
    overlap: usize,
    mut inspect: impl FnMut(u64, usize, &[u8], &mut dyn ByteSource) -> io::Result<()>,
) -> io::Result<()> {
    let end = image.evidence_end();
    let mut buffer = vec![0; end.min((WINDOW + overlap) as u64) as usize];
    let wrap = wrap_period(image);
    let mut base = 0;
    while base < end {
        let contiguous = wrap.map_or(end - base, |period| period - base % period);
        let length = (end - base).min(contiguous).min(buffer.len() as u64) as usize;
        let bytes = &mut buffer[..length];
        image.read_at(base, bytes)?;
        let advance = length.min(WINDOW);
        inspect(base, advance, bytes, image)?;
        base += advance as u64;
    }
    Ok(())
}

fn anchors(buffer: &[u8], signature: &[u8], base: u64, wrap: Option<u64>) -> Vec<u64> {
    if wrap.is_some_and(|period| !(base - base % period).is_multiple_of(SECTOR as u64)) {
        return Vec::new();
    }
    aligned_hits(buffer, signature, base, SECTOR)
}

fn aligned_hits(buffer: &[u8], signature: &[u8], base: u64, align: usize) -> Vec<u64> {
    let align64 = align as u64;
    let skip = ((align64 - base % align64) % align64) as usize;
    let Some(aligned) = buffer.get(skip..) else {
        return Vec::new();
    };
    let mut hits = kernels::find_all(aligned, signature, align, 0, aligned.len());
    for offset in &mut hits {
        *offset += skip as u64;
    }
    hits
}

fn wrap_period(image: &dyn ByteSource) -> Option<u64> {
    image
        .capacity_view()
        .filter(|view| view.wrap)
        .map(|view| view.bytes.get())
}

fn read_candidate(
    image: &mut dyn ByteSource,
    base: u64,
    limit: u64,
    relative: u64,
    out: &mut [u8],
) -> io::Result<()> {
    let available = image
        .len()
        .saturating_sub(base)
        .min(limit)
        .saturating_sub(relative);
    let length = available.min(out.len() as u64) as usize;
    out[length..].fill(0);
    if length != 0 {
        image.read_at(base + relative, &mut out[..length])?;
    }
    Ok(())
}

fn scan_vdi(image: &mut impl ByteSource) -> io::Result<Vec<ScanHit>> {
    let mut lines = Vec::new();
    find_vdi(image, |offset, header| {
        let kind = match le32(header, 0x4c) {
            1 => "dynamic",
            2 => "fixed",
            3 => "undo",
            4 => "differencing",
            _ => unreachable!("verified VDI type"),
        };
        let virtual_size = le64(header, 0x170) / MIB;
        let block = le32(header, 0x178);
        let count = le32(header, 0x180);
        let allocated = le32(header, 0x184);
        lines.push(ScanHit::new(
            "vdi",
            offset,
            format!(
                "{kind} block={block} virtual={virtual_size} MiB allocated={allocated}/{count}"
            ),
        ));
    })?;
    Ok(lines)
}

pub(crate) fn vdi_anchors(image: &mut impl ByteSource) -> io::Result<Vec<u64>> {
    let mut offsets = Vec::new();
    find_vdi(image, |offset, _| offsets.push(offset))?;
    Ok(offsets)
}

pub(crate) fn vhdx_anchors(image: &mut impl ByteSource) -> io::Result<Vec<u64>> {
    Ok(vhdx::scan(image)?
        .into_iter()
        .map(|hit| hit.offset)
        .collect())
}

fn find_vdi(image: &mut impl ByteSource, mut found: impl FnMut(u64, &[u8])) -> io::Result<()> {
    scan_windows(image, 0, |base, _, buffer, image| {
        const SIGNATURE_OFFSET: u64 = 0x40;
        let phase = (base % SECTOR as u64 + SECTOR as u64 - SIGNATURE_OFFSET) % SECTOR as u64;
        for off in aligned_hits(buffer, VDI_SIGNATURE, phase, SECTOR) {
            let Some(offset) = (base + off).checked_sub(SIGNATURE_OFFSET) else {
                continue;
            };
            let mut header = [0; SECTOR];
            image.read_at(offset, &mut header)?;
            let virtual_size = le64(&header, 0x170);
            let block = le32(&header, 0x178);
            let count = le32(&header, 0x180);
            if le32(&header, 0x44) >> 16 != 1
                || !(1..=4).contains(&le32(&header, 0x4c))
                || block == 0
                || !block.is_multiple_of(512)
                || u64::from(count) * u64::from(block) < virtual_size
                || le32(&header, 0x154) == 0
                || le32(&header, 0x158) == 0
            {
                continue;
            }
            found(offset, &header);
        }
        Ok(())
    })
}

struct VhdFooter {
    offset: u64,
    kind: u32,
    dynamic_header: u64,
    size: u64,
    creator: [u8; 4],
}

impl VhdFooter {
    fn read(image: &mut dyn ByteSource, offset: u64) -> io::Result<Option<Self>> {
        let mut footer = [0; SECTOR];
        image.read_at(offset, &mut footer)?;
        if !footer.starts_with(VHD_FOOTER) {
            return Ok(None);
        }
        let checksum = !footer[..64]
            .iter()
            .chain(&footer[68..])
            .map(|&n| u32::from(n))
            .sum::<u32>();
        Ok((checksum == be32(&footer, 64)).then(|| Self {
            offset,
            kind: be32(&footer, 60),
            dynamic_header: be64(&footer, 16),
            size: be64(&footer, 48),
            creator: footer[28..32]
                .try_into()
                .expect("creator field is four bytes"),
        }))
    }
}

struct VhdHeader {
    block: u32,
    entries: u32,
}

impl VhdHeader {
    fn parse(bytes: &[u8]) -> Option<Self> {
        if !bytes.starts_with(VHD_DYNAMIC) {
            return None;
        }
        let block = be32(bytes, 32);
        (block != 0).then(|| Self {
            block,
            entries: be32(bytes, 28),
        })
    }

    fn covers(&self, size: u64) -> bool {
        let capacity = u64::from(self.entries) * u64::from(self.block);
        size <= capacity && (self.entries == 0 || size > capacity - u64::from(self.block))
    }
}

fn scan_vhd(image: &mut impl ByteSource) -> io::Result<Vec<ScanHit>> {
    let mut lines = Vec::new();
    let mut end_footers = Vec::new();
    let mut damaged = Vec::new();
    scan_windows(image, 0, |base, _, buffer, image| {
        for offset in anchors(buffer, VHD_FOOTER, base, wrap_period(image))
            .into_iter()
            .map(|off| base + off)
        {
            let Some(footer) = VhdFooter::read(image, offset)? else {
                continue;
            };
            let creator = repr_latin1(&footer.creator);
            let size = footer.size / MIB;
            match footer.kind {
                2 => lines.push(ScanHit::new(
                    "vhd",
                    offset,
                    format!("fixed (footer) creator={creator} virtual={size} MiB"),
                )),
                3 | 4 if footer.dynamic_header == 512 => {
                    let mut header = [0; 36];
                    image.read_at(offset.saturating_add(512), &mut header)?;
                    if let Some(header) = VhdHeader::parse(&header) {
                        let kind = if footer.kind == 3 {
                            "dynamic"
                        } else {
                            "differencing"
                        };
                        lines.push(ScanHit::new(
                            "vhd",
                            offset,
                            format!(
                                "{kind} creator={creator} block={} virtual={size} MiB",
                                header.block
                            ),
                        ));
                    } else if !header.starts_with(VHD_DYNAMIC) {
                        end_footers.push(footer);
                    }
                }
                _ => {}
            }
        }
        for offset in anchors(buffer, VHD_DYNAMIC, base, wrap_period(image))
            .into_iter()
            .map(|off| base + off)
        {
            if offset < 512 || VhdFooter::read(image, offset - 512)?.is_some() {
                continue;
            }
            let mut header = [0; 36];
            image.read_at(offset, &mut header)?;
            if let Some(header) = VhdHeader::parse(&header) {
                damaged.push((offset, header));
            }
        }
        Ok(())
    })?;
    for (offset, header) in damaged {
        // Prefer matching end footers after this header, then minimize distance.
        if let Some(footer) = end_footers
            .iter()
            .filter(|footer| header.covers(footer.size))
            .min_by_key(|footer| (footer.offset < offset, footer.offset.abs_diff(offset)))
        {
            lines.push(ScanHit::new("vhd", offset - 512, format!(
                "dynamic (footer copy at offset 0 damaged; end footer at host {:.3} MiB) block={} virtual={} MiB",
                footer.offset as f64 / MIB as f64, header.block, footer.size / MIB
            )));
        }
    }
    Ok(lines)
}

fn repr_latin1(bytes: &[u8]) -> String {
    repr(&bytes.iter().copied().map(char::from).collect::<String>())
}

pub(crate) fn repr(text: &str) -> String {
    use regex::Regex;
    use std::sync::LazyLock;
    static NON_PRINTABLE: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"[\p{C}\p{Z}]").expect("non-printable characters"));
    let quote = if text.contains('\'') && !text.contains('"') {
        '"'
    } else {
        '\''
    };
    let mut out = String::from(quote);
    for ch in text.chars() {
        match ch {
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\\' => out.push_str("\\\\"),
            ch if ch != ' ' && NON_PRINTABLE.is_match(ch.encode_utf8(&mut [0; 4])) => {
                let code = ch as u32;
                match code {
                    0..=0xff => write!(out, "\\x{code:02x}"),
                    0x100..=0xffff => write!(out, "\\u{code:04x}"),
                    _ => write!(out, "\\U{code:08x}"),
                }
                .expect("write to String");
            }
            _ => {
                if ch == quote {
                    out.push('\\');
                }
                out.push(ch);
            }
        }
    }
    out.push(quote);
    out
}

pub fn scan_json(value: Value) -> Value {
    let text = scan_stdout(&value);
    json!({"lines":split_lines(&text).filter(|line| !trim(line).is_empty()).collect::<Vec<_>>()})
}

pub fn scan_stdout(value: &Value) -> String {
    let mut output = String::new();
    for line in value["lines"].as_array().expect("scan output lines") {
        writeln!(output, "{}", line.as_str().expect("scan output line")).expect("write to String");
    }
    output
}

fn le16(data: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes(data[offset..offset + 2].try_into().expect("16-bit field"))
}

fn be16(data: &[u8], offset: usize) -> u16 {
    u16::from_be_bytes(data[offset..offset + 2].try_into().expect("16-bit field"))
}

fn le32(data: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(data[offset..offset + 4].try_into().expect("32-bit field"))
}

fn le64(data: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(data[offset..offset + 8].try_into().expect("64-bit field"))
}

fn be32(data: &[u8], offset: usize) -> u32 {
    u32::from_be_bytes(data[offset..offset + 4].try_into().expect("32-bit field"))
}

fn be64(data: &[u8], offset: usize) -> u64 {
    u64::from_be_bytes(data[offset..offset + 8].try_into().expect("64-bit field"))
}
