// SPDX-License-Identifier: GPL-3.0-or-later
use super::{le16, le32, Level, Reader, Verdict, MIB};
use serde_json::Value;
use std::io::{self, Read, Seek, SeekFrom};
use zip::{result::ZipError, ZipArchive};

const CENTRAL: &[u8; 4] = b"PK\x01\x02";
const LOCAL: &[u8; 4] = b"PK\x03\x04";
const END: &[u8; 4] = b"PK\x05\x06";

struct View<'a, R> {
    read: &'a mut R,
    size: u64,
    position: u64,
}

impl<R: Reader> Read for View<'_, R> {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        let want = self
            .size
            .saturating_sub(self.position)
            .min(output.len() as u64) as usize;
        let got = self.read.read(self.position, &mut output[..want])?;
        self.position += got as u64;
        Ok(got)
    }
}

impl<R> Seek for View<'_, R> {
    fn seek(&mut self, target: SeekFrom) -> io::Result<u64> {
        self.position = match target {
            SeekFrom::Start(at) => Some(at),
            SeekFrom::Current(delta) => self.position.checked_add_signed(delta),
            SeekFrom::End(delta) => self.size.checked_add_signed(delta),
        }
        .ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "ZIP seek outside offset range")
        })?;
        Ok(self.position)
    }
}

struct Directory {
    position: u64,
    offset: u64,
    length: u64,
    comment: u16,
    entries: u16,
}

fn locate(r: &mut impl Reader) -> io::Result<Option<Directory>> {
    let mut pos = 0;
    let mut window = vec![0; MIB as usize];
    let mut shifted = None;
    while pos < r.limit() {
        let n = r.read(pos, &mut window)?;
        if n == 0 {
            break;
        }
        for index in amanecer_io::kernels::find_all(&window, END, 1, 0, n) {
            let index = index as usize;
            let p = pos + index as u64;
            let trailer = if index + 22 <= n {
                window[index..index + 22].to_vec()
            } else {
                r.bytes(p, 22)?
            };
            if trailer.len() != 22 {
                continue;
            }
            let length = u64::from(le32(&trailer, 12));
            let offset = u64::from(le32(&trailer, 16));
            let comment = le16(&trailer, 20);
            let entries = le16(&trailer, 10);
            if p == offset + length && r.bytes(offset, 4)? == CENTRAL {
                return Ok(Some(Directory {
                    position: p,
                    offset,
                    length,
                    comment,
                    entries,
                }));
            }
            if shifted.is_none() {
                let gap = p.saturating_sub(offset + length);
                if (1..=1 << 26).contains(&gap)
                    && gap.is_multiple_of(512)
                    && r.bytes(offset + gap, 4)? == CENTRAL
                {
                    shifted = Some(Directory {
                        position: p,
                        offset,
                        length,
                        comment,
                        entries,
                    });
                }
            }
        }
        if shifted.is_some() {
            break;
        }
        pos += if n > 21 { n - 21 } else { n } as u64;
    }
    Ok(shifted)
}

fn shifted(r: &mut impl Reader, directory: Directory) -> io::Result<Verdict> {
    let gap = directory.position - directory.length - directory.offset;
    let mut p = directory.offset + gap;
    let limit = p + directory.length;
    let mut offsets = Vec::new();
    while p + 46 <= limit {
        let header = r.bytes(p, 46)?;
        if header.len() < 46 || !header.starts_with(CENTRAL) {
            break;
        }
        offsets.push(u64::from(le32(&header, 42)));
        p += 46
            + u64::from(le16(&header, 28))
            + u64::from(le16(&header, 30))
            + u64::from(le16(&header, 32));
    }
    offsets.sort_unstable();
    let mut good = 0;
    for offset in offsets {
        if r.bytes(offset, 4)? == LOCAL {
            good = offset;
        } else if r.bytes(offset + gap, 4)? == LOCAL {
            return Ok(Verdict::partial(good, offset, "zip").meta(vec![("_gap", gap.into())]));
        }
    }
    Ok(Verdict::partial(good, directory.offset, "zip").meta(vec![("_gap", gap.into())]))
}

fn zip_error(error: ZipError) -> io::Result<()> {
    if let ZipError::Io(error) = error {
        if !matches!(
            error.kind(),
            io::ErrorKind::InvalidData
                | io::ErrorKind::UnexpectedEof
                | io::ErrorKind::InvalidInput
                | io::ErrorKind::Other
        ) {
            return Err(error);
        }
    }
    Ok(())
}

fn kind<R: Read + Seek>(
    archive: &mut ZipArchive<R>,
    names: &[String],
) -> Result<&'static str, ZipError> {
    let has = |name: &str| names.iter().any(|item| item == name);
    if has("[Content_Types].xml") {
        for (prefix, kind) in [
            ("word/", "docx"),
            ("xl/", "xlsx"),
            ("ppt/", "pptx"),
            ("visio/", "vsdx"),
        ] {
            if names.iter().any(|item| item.starts_with(prefix)) {
                return Ok(kind);
            }
        }
    }
    if names.first().is_some_and(|name| name == "mimetype") {
        let mut head = Vec::new();
        archive
            .by_name("mimetype")?
            .take(100)
            .read_to_end(&mut head)?;
        for (token, kind) in [
            ("opendocument.text", "odt"),
            ("opendocument.spreadsheet", "ods"),
            ("opendocument.presentation", "odp"),
            ("opendocument.graphics", "odg"),
            ("epub+zip", "epub"),
        ] {
            if head
                .windows(token.len())
                .any(|body| body == token.as_bytes())
            {
                return Ok(kind);
            }
        }
    }
    if has("AndroidManifest.xml") && has("classes.dex") {
        Ok("apk")
    } else if has("META-INF/MANIFEST.MF") {
        Ok("jar")
    } else {
        Ok("zip")
    }
}

fn metadata<R: Read + Seek>(
    archive: &mut ZipArchive<R>,
    names: &[String],
) -> Result<Vec<(&'static str, Value)>, ZipError> {
    let mut out = Vec::new();
    for name in ["docProps/core.xml", "meta.xml"] {
        if !names.iter().any(|item| item == name) {
            continue;
        }
        let mut file = archive.by_name(name)?;
        if file.size() >= MIB {
            continue;
        }
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)?;
        let xml = String::from_utf8_lossy(&bytes);
        for (tag, key) in [
            ("dc:title", "title"),
            ("dc:creator", "creator"),
            ("cp:lastModifiedBy", "last_modified_by"),
            ("meta:initial-creator", "creator"),
        ] {
            if out.iter().any(|(seen, _)| *seen == key) {
                continue;
            }
            let open = format!("<{tag}>");
            let close = format!("</{tag}>");
            let item = xml.match_indices(&open).find_map(|(position, _)| {
                let rest = &xml[position + open.len()..];
                let end = rest.find('<')?;
                let value = &rest[..end];
                (rest[end..].starts_with(&close) && (1..=300).contains(&value.chars().count()))
                    .then_some(value)
            });
            if let Some(value) = item {
                out.push((key, value.into()));
            }
        }
    }
    Ok(out)
}

pub(super) fn archive(r: &mut impl Reader) -> io::Result<Option<Verdict>> {
    if r.bytes(0, 4)? != LOCAL {
        return Ok(None);
    }
    let Some(directory) = locate(r)? else {
        return Ok(Some(Verdict::partial(0, r.limit(), "zip")));
    };
    if directory.offset + directory.length != directory.position {
        return Ok(Some(shifted(r, directory)?));
    }
    let end = directory.position + 22 + u64::from(directory.comment);
    let size = end.min(r.limit());
    let view = View {
        read: r,
        size,
        position: 0,
    };
    let mut zip = match ZipArchive::new(io::BufReader::with_capacity(MIB as usize, view)) {
        Ok(zip) => zip,
        Err(error) => {
            zip_error(error)?;
            return Ok(Some(Verdict::partial(0, end, "zip")));
        }
    };
    let mut names = Vec::new();
    for index in 0..zip.len() {
        match zip.by_index_raw(index) {
            Ok(member) => match member.name() {
                Ok(name) => names.push(name.into_owned()),
                Err(_) => return Ok(Some(Verdict::partial(0, end, "zip"))),
            },
            Err(error) => {
                zip_error(error)?;
                return Ok(Some(Verdict::partial(0, end, "zip")));
            }
        }
    }
    let kind = match kind(&mut zip, &names) {
        Ok(kind) => kind,
        Err(error) => {
            zip_error(error)?;
            return Ok(Some(Verdict::partial(0, end, "zip")));
        }
    };
    let meta = match metadata(&mut zip, &names) {
        Ok(meta) => meta,
        Err(error) => {
            zip_error(error)?;
            return Ok(Some(Verdict::partial(0, end, kind)));
        }
    };
    let mut coverage = Vec::new();
    let mut sink = io::sink();
    for index in 0..zip.len() {
        let mut member = match zip.by_index(index) {
            Ok(member) => member,
            Err(error) => {
                zip_error(error)?;
                return Ok(Some(Verdict::partial(0, end, kind)));
            }
        };
        let n = match io::copy(&mut member, &mut sink) {
            Ok(n) => n,
            Err(error)
                if error.kind() == io::ErrorKind::InvalidData
                    && error.to_string() == "Invalid checksum" =>
            {
                return Ok(Some(
                    Verdict::partial(member.header_start(), end, kind).meta(meta),
                ));
            }
            Err(error) => {
                zip_error(error.into())?;
                return Ok(Some(Verdict::partial(0, end, kind)));
            }
        };
        if n != member.size() {
            return Ok(Some(
                Verdict::partial(member.header_start(), end, kind).meta(meta),
            ));
        }
        coverage.push((
            member.header_start(),
            member
                .data_start()
                .unwrap_or(u64::MAX)
                .saturating_add(member.compressed_size()),
            member.central_header_start(),
        ));
    }
    let mut reader = zip.into_inner().into_inner();
    let full = directory.comment == 0
        && coverage.len() == usize::from(directory.entries)
        && coverage_check(&mut reader, directory.offset, coverage)?;
    Ok(Some(
        Verdict::new(
            size,
            if full {
                Level::Checked
            } else {
                Level::Structure
            },
            kind,
        )
        .meta(meta),
    ))
}

fn coverage_check<R: Reader>(
    reader: &mut View<'_, R>,
    directory: u64,
    mut ranges: Vec<(u64, u64, u64)>,
) -> io::Result<bool> {
    ranges.sort_unstable();
    let mut pos = 0u64;
    for (start, end, central) in ranges {
        if start != pos || reader.read.bytes(start, 4)? != LOCAL {
            return Ok(false);
        }
        pos = end;
        let flags = reader.read.bytes(central + 8, 2)?;
        if flags.len() != 2 {
            return Ok(false);
        }
        if le16(&flags, 0) & 8 != 0 {
            pos += if reader.read.bytes(pos, 4)? == b"PK\x07\x08" {
                16
            } else {
                12
            };
        }
    }
    Ok(pos == directory)
}
