// SPDX-License-Identifier: GPL-3.0-or-later
//! Seekable ZIP output with the metadata used by the reference ZipInfo writer.
use amanecer_native::salvage_zlib;
use std::{borrow::Cow, io};

const ZIP64_LIMIT: u64 = 0x7fff_ffff;
const VERSION: u16 = 20;
const ZIP64_VERSION: u16 = 45;
const DOS_DATE: u16 = 33;

fn words(out: &mut Vec<u8>, values: &[u16]) {
    for value in values {
        out.extend(value.to_le_bytes());
    }
}

fn dwords(out: &mut Vec<u8>, values: &[u32]) {
    for value in values {
        out.extend(value.to_le_bytes());
    }
}

fn qwords(out: &mut Vec<u8>, values: &[u64]) {
    for value in values {
        out.extend(value.to_le_bytes());
    }
}

fn size_field(value: u64, extended: bool) -> u32 {
    if extended {
        u32::MAX
    } else {
        value as u32
    }
}

fn zip64_extra(out: &mut Vec<u8>, values: &[u64]) {
    if !values.is_empty() {
        words(out, &[1, (8 * values.len()) as u16]);
        qwords(out, values);
    }
}

pub fn write_zip<'a>(
    members: impl IntoIterator<Item = (&'a str, u16, &'a [u8])>,
) -> io::Result<Vec<u8>> {
    let mut archive = Vec::new();
    let mut directory = Vec::new();
    let mut count = 0u64;
    for (name, method, data) in members {
        let name = if cfg!(windows) && name.contains('\\') {
            Cow::Owned(name.replace('\\', "/"))
        } else {
            Cow::Borrowed(name)
        };
        let name_len = u16::try_from(name.len())
            .map_err(|_| io::Error::other("ZIP member name exceeds the archive limit"))?;
        let flags = if name.is_ascii() { 0 } else { 0x800 };
        let encoded;
        let compressed = match method {
            0 => data,
            8 => {
                encoded = salvage_zlib::compress(data)?;
                // A stock zlib stream is the raw DEFLATE payload between CMF/FLG
                // and Adler-32. No preset dictionary is used.
                &encoded[2..encoded.len() - 4]
            }
            _ => {
                return Err(io::Error::other(
                    "unsupported recovered ZIP compression method",
                ))
            }
        };
        let offset = archive.len() as u64;
        let size = data.len() as u64;
        let stored = compressed.len() as u64;
        let crc = crc32fast::hash(data);

        let local_zip64 = size as f64 * 1.05 > ZIP64_LIMIT as f64;
        let sizes_zip64 = size > ZIP64_LIMIT || stored > ZIP64_LIMIT;
        let offset_zip64 = offset > ZIP64_LIMIT;
        if sizes_zip64 && !local_zip64 {
            return Err(io::Error::other("ZIP member unexpectedly requires ZIP64"));
        }
        let local_version = if local_zip64 { ZIP64_VERSION } else { VERSION };
        let version = if sizes_zip64 || offset_zip64 {
            ZIP64_VERSION
        } else {
            local_version
        };

        archive.extend(b"PK\x03\x04");
        words(&mut archive, &[local_version, flags, method, 0, DOS_DATE]);
        dwords(
            &mut archive,
            &[
                crc,
                size_field(stored, local_zip64),
                size_field(size, local_zip64),
            ],
        );
        words(&mut archive, &[name_len, if local_zip64 { 20 } else { 0 }]);
        archive.extend(name.as_bytes());
        if local_zip64 {
            zip64_extra(&mut archive, &[size, stored]);
        }
        archive.extend(compressed);

        let system = if cfg!(windows) { 0 } else { 3 };
        let extra = [size, stored, offset];
        let extra = match (sizes_zip64, offset_zip64) {
            (true, true) => &extra[..],
            (true, false) => &extra[..2],
            (false, true) => &extra[2..],
            (false, false) => &extra[..0],
        };
        let extra_len = if extra.is_empty() {
            0
        } else {
            4 + (8 * extra.len()) as u16
        };
        directory.extend(b"PK\x01\x02");
        words(
            &mut directory,
            &[version | (system << 8), version, flags, method, 0, DOS_DATE],
        );
        dwords(
            &mut directory,
            &[
                crc,
                size_field(stored, sizes_zip64),
                size_field(size, sizes_zip64),
            ],
        );
        words(&mut directory, &[name_len, extra_len, 0, 0, 0]);
        dwords(
            &mut directory,
            &[0o600 << 16, size_field(offset, offset_zip64)],
        );
        directory.extend(name.as_bytes());
        zip64_extra(&mut directory, extra);
        count += 1;
    }

    let position = archive.len() as u64;
    let size = directory.len() as u64;
    archive.append(&mut directory);
    if count > u64::from(u16::MAX) || position > ZIP64_LIMIT || size > ZIP64_LIMIT {
        archive.extend(b"PK\x06\x06");
        qwords(&mut archive, &[44]);
        words(&mut archive, &[ZIP64_VERSION, ZIP64_VERSION]);
        dwords(&mut archive, &[0, 0]);
        qwords(&mut archive, &[count, count, size, position]);
        archive.extend(b"PK\x06\x07");
        dwords(&mut archive, &[0]);
        qwords(&mut archive, &[position + size]);
        dwords(&mut archive, &[1]);
    }
    let count = count.min(u64::from(u16::MAX)) as u16;
    archive.extend(b"PK\x05\x06");
    words(&mut archive, &[0, 0, count, count]);
    dwords(
        &mut archive,
        &[
            size.min(u64::from(u32::MAX)) as u32,
            position.min(u64::from(u32::MAX)) as u32,
        ],
    );
    words(&mut archive, &[0]);
    Ok(archive)
}
