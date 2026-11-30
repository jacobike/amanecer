// SPDX-License-Identifier: GPL-3.0-or-later

use super::{with_ntfs_volume, with_read_at};
use amanecer_fs::ntfs::anchors::{Evidence, Metadata};
use pyo3::{prelude::*, types::PyList};
use std::io;

#[pyfunction]
pub fn ntfs_guest_anchor_plan<'py>(
    read: &Bound<'py, PyAny>,
    guest_read: &Bound<'py, PyAny>,
    base: u64,
    limit: u64,
    mapped: Option<&Bound<'py, PyAny>>,
) -> PyResult<Option<Bound<'py, PyList>>> {
    let mut guest_error = None;
    let mut mapped_error = None;
    let result = with_ntfs_volume(read, base, |volume, source| {
        let mut guest = |offset, out: &mut [u8]| {
            with_read_at(guest_read, |reader| reader(offset, out))
                .map_err(|error| {
                    guest_error = Some(error);
                    io::Error::other("guest read failed")
                })?
                .ok_or_else(|| {
                    io::Error::new(io::ErrorKind::Unsupported, "unsupported guest buffer")
                })
        };
        let mut mapped_at = |offset, size| match mapped {
            None => Ok(false),
            Some(mapped) => mapped
                .call1((offset, size))
                .and_then(|result| result.is_truthy())
                .map_err(|error| {
                    mapped_error = Some(error);
                    io::Error::other("guest mapping check failed")
                }),
        };
        volume.guest_anchors(source, &mut guest, limit, &mut mapped_at)
    });
    if let Some(error) = guest_error.or(mapped_error) {
        return Err(error);
    }
    let Some(plan) = result? else {
        return Ok(None);
    };
    let rows = PyList::empty(read.py());
    for event in plan {
        match event {
            Evidence::Metadata(offset, metadata) => {
                let key = match metadata {
                    Metadata::Mft(key) | Metadata::MftMirror(key) | Metadata::Index(key) => key,
                    Metadata::Boot | Metadata::BackupBoot => 0,
                };
                rows.append((metadata.kind(), offset, key))?;
            }
            Evidence::File {
                name,
                size,
                extents,
            } => rows.append(("file", name, size, extents))?,
        }
    }
    Ok(Some(rows))
}
