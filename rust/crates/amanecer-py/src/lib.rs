// SPDX-License-Identifier: GPL-3.0-or-later
#![forbid(unsafe_code)]

mod vss;

mod guest_content;
mod ntfs_anchors;
mod placement;
mod pst;
mod repair;

use amanecer_fs::{ntfs, recovered, refs};
mod salvage;
use amanecer_io::mapped::{MappedDisk, PartialBlocks, Source};
use pyo3::{exceptions::PyValueError, prelude::*, types::PyBytes};
use std::{collections::BTreeMap, io};

#[pyclass]
struct SectorDecryptor {
    cipher: amanecer_io::sector_crypto::SectorCipher,
}

#[pyfunction]
fn luks_af_merge<'py>(
    py: Python<'py>,
    material: &[u8],
    key_bytes: usize,
    stripes: usize,
    hash: &str,
) -> Option<Bound<'py, PyBytes>> {
    amanecer_io::sector_crypto::af_merge(material, key_bytes, stripes, hash)
        .map(|key| PyBytes::new(py, &key))
}

#[pymethods]
impl SectorDecryptor {
    #[new]
    #[pyo3(signature = (chain, iv, key, essiv=None))]
    fn new(chain: &str, iv: &str, key: &[u8], essiv: Option<&[u8]>) -> PyResult<Self> {
        let cipher = amanecer_io::sector_crypto::SectorCipher::new(chain, iv, key, essiv)
            .map_err(|err| PyValueError::new_err(err.to_string()))?;
        Ok(Self { cipher })
    }

    fn decrypt<'py>(
        &self,
        py: Python<'py>,
        data: &[u8],
        first_sector: u64,
    ) -> PyResult<Bound<'py, PyBytes>> {
        PyBytes::new_with(py, data.len(), |out| {
            out.copy_from_slice(data);
            self.cipher.decrypt(out, first_sector);
            Ok(())
        })
    }
}

#[pyfunction]
fn inflate_container<'py>(
    py: Python<'py>,
    data: &[u8],
    codec: &str,
    limit: usize,
    exact: bool,
) -> Option<Bound<'py, PyBytes>> {
    amanecer_io::compression::inflate(data, codec, limit, exact).map(|data| PyBytes::new(py, &data))
}

type CapacityResult = (Option<u64>, &'static str, Vec<String>);

#[pyfunction]
fn detect_capacity(
    read: &Bound<'_, PyAny>,
    size: u64,
    allocated: Vec<(u64, u64)>,
    sample: usize,
    probes: u64,
) -> PyResult<Option<CapacityResult>> {
    with_read_at(read, |source| {
        amanecer_fs::capacity::detect(size, &allocated, sample, probes, source)
            .map(|report| (report.real_capacity, report.mode, report.evidence))
    })
}

#[pyclass]
struct RecoveryDisk {
    map: MappedDisk,
}

#[pymethods]
impl RecoveryDisk {
    #[new]
    fn new(
        geometry: (u64, u64, bool),
        blocks: BTreeMap<u64, u64>,
        compressed: Vec<u64>,
        partial: PartialBlocks,
        zeros: (Vec<u64>, PartialBlocks),
    ) -> PyResult<Self> {
        let (size, block_size, identity) = geometry;
        let map = MappedDisk::new(
            size, block_size, identity, blocks, compressed, partial, zeros,
        )
        .map_err(|err| PyValueError::new_err(err.to_string()))?;
        Ok(Self { map })
    }

    fn read<'py>(
        &self,
        py: Python<'py>,
        range: (u64, usize),
        container: &Bound<'py, PyAny>,
        parent: Option<&Bound<'py, PyAny>>,
        compressed: Option<&Bound<'py, PyAny>>,
        decrypted: Option<&Bound<'py, PyAny>>,
    ) -> PyResult<Option<Bound<'py, PyBytes>>> {
        let (offset, length) = range;
        if length > 64 << 20 {
            return Ok(None);
        }
        let mut fallback = false;
        let data = PyBytes::new_with(py, length, |out| {
            let mut callback_error = None;
            let result = self
                .map
                .read(offset, out, parent.is_some(), |source, guest, out| {
                    let result = match source {
                        Source::Container(offset) => match decrypted {
                            Some(reader) => reader.call1((offset, guest, out.len())),
                            None => container.call1((offset, out.len())),
                        },
                        Source::Parent(offset) => {
                            parent.expect("parent supplied").call1((offset, out.len()))
                        }
                        Source::Compressed(block, within) => {
                            let reader = compressed.ok_or_else(|| {
                                io::Error::new(
                                    io::ErrorKind::Unsupported,
                                    "no compressed reader supplied",
                                )
                            })?;
                            reader.call1((block, within, out.len()))
                        }
                    };
                    let data = result.map_err(|err| {
                        callback_error = Some(err);
                        io::Error::other("evidence read failed")
                    })?;
                    let data = data.cast::<PyBytes>().ok().map(PyBytesMethods::as_bytes);
                    let Some(bytes) = data.filter(|bytes| bytes.len() == out.len()) else {
                        return Err(io::Error::new(
                            io::ErrorKind::Unsupported,
                            "unexpected evidence read size",
                        ));
                    };
                    out.copy_from_slice(bytes);
                    Ok(())
                });
            if let Some(err) = callback_error {
                return Err(err);
            }
            match result {
                Ok(()) => Ok(()),
                Err(err) if err.kind() == io::ErrorKind::Unsupported => {
                    fallback = true;
                    Ok(())
                }
                Err(err) => Err(err.into()),
            }
        })?;
        Ok((!fallback).then_some(data))
    }
}

#[pyfunction]
fn call(request_json: &str) -> String {
    amanecer_ops::call_json(request_json).1
}

type Attribute<'py> = (
    u32,
    String,
    bool,
    Bound<'py, PyBytes>,
    Vec<(u64, Option<i64>)>,
    u64,
    u64,
    u16,
    u8,
);
type Record<'py> = (usize, u16, Option<u32>, u16, u64, Vec<Attribute<'py>>, bool);

#[pyfunction]
fn parse_ntfs_records<'py>(
    py: Python<'py>,
    data: &[u8],
    record_size: usize,
    sector_size: usize,
) -> PyResult<Option<Vec<Record<'py>>>> {
    if !(256..=65536).contains(&record_size)
        || !matches!(sector_size, 512 | 1024 | 2048 | 4096)
        || data.len() > 4 << 20
        || !data.len().is_multiple_of(record_size)
    {
        return Err(PyValueError::new_err("invalid NTFS record batch geometry"));
    }
    let batch = py.detach(|| {
        data.chunks_exact(record_size)
            .enumerate()
            .filter_map(|(index, bytes)| {
                ntfs::parse_record(bytes, sector_size)
                    .transpose()
                    .map(|result| result.map(|record| (index, record)))
            })
            .collect::<Result<Vec<_>, _>>()
    });
    Ok(batch.ok().map(|records| {
        records
            .into_iter()
            .map(|(index, record)| {
                let attrs = record
                    .attributes
                    .into_iter()
                    .map(|a| {
                        (
                            a.kind,
                            a.name,
                            a.resident,
                            PyBytes::new(py, &a.value),
                            a.runs,
                            a.data_size,
                            a.start_vcn,
                            a.flags,
                            a.unit,
                        )
                    })
                    .collect();
                (
                    index,
                    record.sequence,
                    record.number,
                    record.flags,
                    record.base_reference,
                    attrs,
                    record.torn,
                )
            })
            .collect()
    }))
}

/// A timestamp entry: source, field, value, zone, raw, resolution, note.
type StampRow = (
    String,
    String,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
);

fn stamp_row(stamp: recovered::times::Stamp) -> StampRow {
    (
        stamp.source,
        stamp.field,
        stamp.value,
        stamp.zone,
        stamp.raw,
        stamp.resolution,
        stamp.note,
    )
}

type DeletedFile<'py> = (
    u64,
    String,
    u64,
    Vec<ntfs::deleted::Extent>,
    Option<Bound<'py, PyBytes>>,
    Vec<String>,
    bool,
    Vec<StampRow>,
    &'static str,
);
type DeletedScan<'py> = (
    Vec<DeletedFile<'py>>,
    Option<(u64, u64, Bound<'py, PyBytes>)>,
);

fn with_read_at<T>(
    read: &Bound<'_, PyAny>,
    operation: impl FnOnce(&mut recovered::Reader<'_>) -> io::Result<T>,
) -> PyResult<Option<T>> {
    let mut error = None;
    let result = {
        let mut read_at = |offset: u64, out: &mut [u8]| {
            let data = match read.call1((offset, out.len())) {
                Ok(bytes) => bytes,
                Err(err) => {
                    error = Some(err);
                    return Err(io::Error::other("evidence read failed"));
                }
            };
            let bytes = data.cast::<PyBytes>().ok().map(PyBytesMethods::as_bytes);
            if let Some(bytes) = bytes.filter(|bytes| bytes.len() == out.len()) {
                out.copy_from_slice(bytes);
                Ok(())
            } else {
                Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "evidence reader returned an unsupported buffer",
                ))
            }
        };
        operation(&mut read_at)
    };
    if let Some(error) = error {
        return Err(error);
    }
    match result {
        Ok(scan) => Ok(Some(scan)),
        Err(err) if err.kind() == io::ErrorKind::Unsupported => Ok(None),
        Err(err) if err.kind() == io::ErrorKind::InvalidData => {
            Err(PyValueError::new_err(err.to_string()))
        }
        Err(err) => Err(err.into()),
    }
}

fn with_ntfs_volume<T>(
    read: &Bound<'_, PyAny>,
    volume_offset: u64,
    operation: impl FnOnce(&ntfs::volume::Volume, &mut recovered::Reader<'_>) -> io::Result<T>,
) -> PyResult<Option<T>> {
    with_read_at(read, |source| {
        let volume = ntfs::volume::Volume::open(source, volume_offset)?;
        operation(&volume, source)
    })
}

#[pyfunction]
fn decode_ntfs_compressed<'py>(
    py: Python<'py>,
    read: &Bound<'py, PyAny>,
    extents: Vec<recovered::Extent>,
    size: u64,
    unit: u64,
) -> PyResult<Option<Bound<'py, PyBytes>>> {
    Ok(with_read_at(read, |source| {
        ntfs::compression::decode(source, &extents, size, unit)
    })?
    .map(|bytes| PyBytes::new(py, &bytes)))
}

#[pyfunction]
fn check_file_extents(
    read: &Bound<'_, PyAny>,
    extents: Vec<recovered::Extent>,
    size: u64,
    png: bool,
) -> PyResult<Option<(bool, bool)>> {
    Ok(with_read_at(read, |source| {
        recovered::check_extents(source, &extents, size, png)
    })?
    .map(|result| (result.valid, result.whole)))
}

#[pyfunction]
#[pyo3(signature = (extents, size, allocation=None))]
fn measure_deleted_file(
    extents: Vec<recovered::Extent>,
    size: u64,
    allocation: Option<(u64, u64, &[u8], u64)>,
) -> PyResult<Option<(u64, u64)>> {
    let bitmap = allocation.map(|(origin, unit, bits, units)| recovered::Allocation {
        origin,
        unit,
        bits,
        units,
    });
    match recovered::deleted_coverage(&extents, size, bitmap) {
        Ok(value) => Ok(Some(value)),
        Err(error) if error.kind() == io::ErrorKind::Unsupported => Ok(None),
        Err(error) => Err(error.into()),
    }
}

type ContentFacts = (bool, bool, bool, bool, Vec<&'static str>);

#[pyfunction]
fn recovery_content(
    read: &Bound<'_, PyAny>,
    extents: Vec<recovered::Extent>,
    size: u64,
    extension: &str,
    guest: bool,
) -> PyResult<Option<ContentFacts>> {
    use recovered::verdict::{content, Kind};
    let kind = if guest { Kind::Guest } else { Kind::Deleted };
    Ok(with_read_at(read, |source| {
        content(source, &extents, size, extension, kind)
    })?
    .map(|checks| {
        (
            checks.head_checked,
            checks.tail_checked,
            checks.checksums_valid,
            checks.whole_file_verified,
            checks.failed,
        )
    }))
}

#[pyfunction]
fn choose_guest_verdict(
    stored: f64,
    unconfirmed: bool,
    wrap: bool,
    stale: bool,
    size: u64,
    facts: (bool, bool, bool, bool, bool),
) -> &'static str {
    use recovered::verdict::{guest, Checks};
    let (head_checked, tail_checked, checksums_valid, whole_file_verified, failed) = facts;
    let checks = Checks {
        head_checked,
        tail_checked,
        checksums_valid,
        whole_file_verified,
        failed: Vec::new(),
    };
    guest(stored, unconfirmed, wrap, stale, size, &checks, failed).label()
}

type DeletedVerdict = (f64, f64, Vec<&'static str>, &'static str);

#[pyfunction]
#[pyo3(signature = (read, name, size, extents, metadata, allocation=None))]
fn choose_deleted_verdict(
    read: &Bound<'_, PyAny>,
    name: &str,
    size: u64,
    extents: Vec<recovered::Extent>,
    metadata: (Option<u64>, bool, bool, &str),
    allocation: Option<(u64, u64, &[u8], u64)>,
) -> PyResult<Option<DeletedVerdict>> {
    let (resident_len, assumed, name_only, resident_state) = metadata;
    let file = recovered::verdict::DeletedFile {
        name,
        size,
        extents: &extents,
        resident_len,
        resident_state,
        assumed,
        name_only,
    };
    let bitmap = allocation.map(|(origin, unit, bits, units)| recovered::Allocation {
        origin,
        unit,
        bits,
        units,
    });
    Ok(with_read_at(read, |source| {
        recovered::verdict::deleted(source, file, bitmap)
    })?
    .map(|result| {
        (
            result.located,
            result.overwritten,
            result.failed,
            result.verdict.label(),
        )
    }))
}

#[pyfunction]
fn recovery_csv<'py>(py: Python<'py>, rows: Vec<Vec<String>>) -> PyResult<Bound<'py, PyBytes>> {
    let mut output = Vec::new();
    recovered::report::write_csv(&mut output, rows)?;
    Ok(PyBytes::new(py, &output))
}

#[pyfunction]
fn recovery_path_parts(path: &str, separators: &str) -> Vec<String> {
    recovered::paths::safe_parts(path, separators)
}

/// A placed extent: file offset, length, volume offset, first block, block count.
type ExtentRow = (u64, u64, Option<i128>, Option<i128>, Option<i128>);

type InventoryHead = (
    String,
    Option<u64>,
    f64,
    f64,
    Vec<String>,
    String,
    String,
    String,
    bool,
    Vec<String>,
);

/// A report row: the verdict fields, then the block size, placement and timestamps.
type InventoryRow = (InventoryHead, Option<u64>, Vec<ExtentRow>, Vec<StampRow>);

#[pyfunction]
fn deleted_inventory_json<'py>(
    py: Python<'py>,
    volumes: Vec<(String, Vec<InventoryRow>)>,
) -> PyResult<Option<Bound<'py, PyBytes>>> {
    let volumes: Vec<_> = volumes
        .into_iter()
        .map(|(volume, rows)| {
            (
                volume,
                rows.into_iter()
                    .map(
                        |(
                            (
                                path,
                                size,
                                located,
                                overwritten,
                                checks_failed,
                                status,
                                source,
                                ident,
                                assumed,
                                notes,
                            ),
                            block_size,
                            extents,
                            times,
                        )| {
                            recovered::report::DeletedRow {
                                path,
                                size,
                                located,
                                overwritten,
                                checks_failed,
                                status,
                                source,
                                ident,
                                assumed,
                                notes,
                                block_size,
                                extents: extents
                                    .into_iter()
                                    .map(
                                        |(
                                            file_offset,
                                            length,
                                            volume_offset,
                                            first_block,
                                            block_count,
                                        )| {
                                            recovered::report::PlacedExtent {
                                                file_offset,
                                                length,
                                                volume_offset,
                                                first_block,
                                                block_count,
                                            }
                                        },
                                    )
                                    .collect(),
                                times: times
                                    .into_iter()
                                    .map(|(source, field, value, zone, raw, resolution, note)| {
                                        recovered::times::Stamp {
                                            source,
                                            field,
                                            value,
                                            zone,
                                            raw,
                                            resolution,
                                            note,
                                        }
                                    })
                                    .collect(),
                            }
                        },
                    )
                    .collect::<Vec<_>>(),
            )
        })
        .collect();
    if volumes
        .iter()
        .flat_map(|(_, records)| records)
        .any(|record| {
            [record.located, record.overwritten]
                .into_iter()
                .any(|value| !value.is_finite() || value.abs() >= 1e16)
        })
    {
        return Ok(None);
    }
    let mut output = Vec::new();
    recovered::report::write_deleted_json(&mut output, &volumes).map_err(io::Error::other)?;
    Ok(Some(PyBytes::new(py, &output)))
}

#[pyfunction]
fn copy_file_extents(
    read: &Bound<'_, PyAny>,
    output: &Bound<'_, PyAny>,
    extents: Vec<recovered::Extent>,
    size: u64,
) -> PyResult<bool> {
    let mut error = None;
    let transfer = |start, source, count| -> PyResult<()> {
        if let Some(start) = start {
            output.call_method1("seek", (start,))?;
        }
        let bytes = read.call1((source, count))?;
        output.call_method1("write", (bytes,))?;
        Ok(())
    };
    let status = recovered::copy_extents(&extents, size, |start, source, count| {
        transfer(start, source, count).map_err(|err| {
            error = Some(err);
            io::Error::other("evidence copy failed")
        })
    });
    if let Some(error) = error {
        return Err(error);
    }
    match status {
        Ok(()) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::Unsupported => Ok(false),
        Err(error) => Err(error.into()),
    }
}

#[pyfunction]
fn discover_ntfs_deleted<'py>(
    py: Python<'py>,
    read: &Bound<'py, PyAny>,
    volume_offset: u64,
) -> PyResult<Option<DeletedScan<'py>>> {
    let Some((files, allocation)) = with_ntfs_volume(read, volume_offset, |volume, mut source| {
        let allocation = volume.allocation(&mut source)?;
        let files = volume.discover_deleted(&mut source)?;
        Ok((files, allocation))
    })?
    else {
        return Ok(None);
    };
    Ok(Some((
        files
            .into_iter()
            .map(|file| {
                let data = file.resident.as_ref().map(|data| PyBytes::new(py, data));
                (
                    file.number,
                    file.path,
                    file.size,
                    file.extents,
                    data,
                    file.notes,
                    file.name_only,
                    file.times.into_iter().map(stamp_row).collect(),
                    file.resident_state,
                )
            })
            .collect(),
        allocation.map(|allocation| {
            (
                allocation.unit,
                allocation.clusters,
                PyBytes::new(py, &allocation.bits),
            )
        }),
    )))
}

type GuestFile<'py> = (
    String,
    u64,
    Vec<ntfs::deleted::Extent>,
    Option<Bound<'py, PyBytes>>,
    Option<(&'static str, u64)>,
);

#[pyfunction]
fn list_ntfs_files<'py>(
    py: Python<'py>,
    read: &Bound<'py, PyAny>,
    volume_offset: u64,
) -> PyResult<Option<Vec<GuestFile<'py>>>> {
    Ok(with_ntfs_volume(read, volume_offset, |volume, mut source| {
        volume.guest_files(&mut source)
    })?
    .map(|files| {
        files
            .into_iter()
            .map(|file| {
                (
                    file.path,
                    file.size,
                    file.extents,
                    file.resident.map(|bytes| PyBytes::new(py, &bytes)),
                    file.codec,
                )
            })
            .collect()
    }))
}

#[pyclass]
struct RefsHost {
    read: Py<PyAny>,
    volume: refs::Volume,
    current: Option<refs::CurrentFiles>,
    history: Option<refs::FileHistory>,
}

#[pymethods]
impl RefsHost {
    #[staticmethod]
    fn open(read: &Bound<'_, PyAny>, offset: u64, size: u64) -> PyResult<Option<Self>> {
        Ok(
            with_read_at(read, |source| refs::Volume::open(source, offset, size))?.map(|volume| {
                Self {
                    read: read.clone().unbind(),
                    volume,
                    current: None,
                    history: None,
                }
            }),
        )
    }

    fn free_space(&self, py: Python<'_>) -> PyResult<Option<refs::FreeSpace>> {
        Ok(with_read_at(self.read.bind(py), |source| self.volume.free_space(source))?.flatten())
    }

    fn is_live(&mut self, py: Python<'_>, host: u64) -> PyResult<Option<bool>> {
        with_read_at(self.read.bind(py), |source| {
            Ok(Self::current(&self.volume, &mut self.current, source)?.is_live(host))
        })
    }

    fn runlist_hint(
        &mut self,
        py: Python<'_>,
        host: u64,
    ) -> PyResult<Option<Vec<refs::FileRunlist>>> {
        with_read_at(self.read.bind(py), |source| {
            let current = Self::current(&self.volume, &mut self.current, source)?;
            if self.history.is_none() {
                self.history = Some(self.volume.file_history(source, current)?);
            }
            Ok(self.history.as_ref().unwrap().runlist_hint(current, host))
        })
    }
}

impl RefsHost {
    fn current<'a>(
        volume: &refs::Volume,
        cache: &'a mut Option<refs::CurrentFiles>,
        source: &mut recovered::Reader<'_>,
    ) -> io::Result<&'a refs::CurrentFiles> {
        if cache.is_none() {
            *cache = Some(volume.current_files(source)?);
        }
        Ok(cache.as_ref().unwrap())
    }
}

#[pymodule]
fn amanecer_engine(module: &Bound<'_, PyModule>) -> PyResult<()> {
    guest_content::register(module)?;
    repair::register(module)?;
    module.add_function(wrap_pyfunction!(
        ntfs_anchors::ntfs_guest_anchor_plan,
        module
    )?)?;
    placement::register(module)?;
    module.add_function(wrap_pyfunction!(detect_capacity, module)?)?;
    module.add_function(wrap_pyfunction!(luks_af_merge, module)?)?;
    vss::register(module)?;
    module.add_class::<pst::PstIndex>()?;
    module.add_function(wrap_pyfunction!(pst::pst_decompress_rtf, module)?)?;
    module.add_function(wrap_pyfunction!(pst::pst_extract_rtf, module)?)?;
    module.add_function(wrap_pyfunction!(pst::pst_rebuild_tree, module)?)?;
    module.add_function(wrap_pyfunction!(pst::pst_rebuild_header, module)?)?;
    module.add_function(wrap_pyfunction!(pst::pst_scan_archive, module)?)?;
    salvage::register(module)?;
    module.add_class::<SectorDecryptor>()?;
    module.add_function(wrap_pyfunction!(inflate_container, module)?)?;
    module.add_class::<RecoveryDisk>()?;
    module.add_class::<RefsHost>()?;
    module.add_function(wrap_pyfunction!(call, module)?)?;
    module.add_function(wrap_pyfunction!(parse_ntfs_records, module)?)?;
    module.add_function(wrap_pyfunction!(discover_ntfs_deleted, module)?)?;
    module.add_function(wrap_pyfunction!(list_ntfs_files, module)?)?;
    module.add_function(wrap_pyfunction!(decode_ntfs_compressed, module)?)?;
    module.add_function(wrap_pyfunction!(check_file_extents, module)?)?;
    module.add_function(wrap_pyfunction!(measure_deleted_file, module)?)?;
    module.add_function(wrap_pyfunction!(recovery_content, module)?)?;
    module.add_function(wrap_pyfunction!(choose_guest_verdict, module)?)?;
    module.add_function(wrap_pyfunction!(choose_deleted_verdict, module)?)?;
    module.add_function(wrap_pyfunction!(recovery_csv, module)?)?;
    module.add_function(wrap_pyfunction!(recovery_path_parts, module)?)?;
    module.add_function(wrap_pyfunction!(deleted_inventory_json, module)?)?;
    module.add_function(wrap_pyfunction!(copy_file_extents, module)?)?;
    module.add("__version__", amanecer_ops::VERSION)
}
