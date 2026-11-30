// SPDX-License-Identifier: GPL-3.0-or-later
use crate::with_read_at;
use amanecer_fs::guest_locator;
use amanecer_io::vhdx_repair;
use pyo3::{
    prelude::*,
    types::{PyBytes, PyDict, PyList, PySet},
};

#[pyfunction]
fn locate_ntfs_repair_guests(
    read: &Bound<'_, PyAny>,
    size: u64,
    free: Vec<(u64, u64)>,
    excluded: Vec<u64>,
) -> PyResult<Option<Vec<LocatedGuest>>> {
    with_read_at(read, |source| {
        guest_locator::locate_ntfs(size, &free, &excluded, source).map(|guests| {
            guests
                .into_iter()
                .map(|guest| {
                    (
                        guest.volume_offset,
                        guest.disk_size,
                        guest.boots,
                        guest
                            .gpt
                            .map(|gpt| (gpt.partition_offset, gpt.disk_size, gpt.host)),
                        guest.mft0,
                    )
                })
                .collect()
        })
    })
}

type LocatedGuest = (u64, u64, Vec<u64>, Option<(u64, u64, i128)>, Vec<u64>);
type ByteRanges = Vec<(u64, u64)>;

#[pyfunction]
fn repair_ciphertext_ranges(
    read: &Bound<'_, PyAny>,
    lo: u64,
    hi: u64,
) -> PyResult<Option<ByteRanges>> {
    with_read_at(read, |source| {
        vhdx_repair::ciphertext::flagged(source, lo, hi)
    })
}

#[pyfunction]
fn find_vhdx_repair_bat(read: &Bound<'_, PyAny>, size: u64) -> PyResult<Option<(Option<u64>,)>> {
    Ok(with_read_at(read, |source| vhdx_repair::find_bat(size, source))?.map(|found| (found,)))
}

#[pyfunction]
fn examine_vhdx_repair<'py>(
    read: &Bound<'py, PyAny>,
    size: u64,
) -> PyResult<Option<Bound<'py, PyDict>>> {
    let Some(report) = with_read_at(read, |source| vhdx_repair::examine(size, source))? else {
        return Ok(None);
    };
    let py = read.py();
    let findings = PyList::empty(py);
    for finding in report.findings {
        let row = PyDict::new(py);
        row.set_item("structure", finding.name)?;
        row.set_item("offset", finding.offset)?;
        row.set_item("length", finding.length)?;
        row.set_item("ok", finding.ok)?;
        row.set_item("entropy", finding.entropy)?;
        row.set_item("problem", finding.problem)?;
        findings.append(row)?;
    }
    let out = PyDict::new(py);
    out.set_item("findings", findings)?;
    out.set_item("block_size", report.block_size)?;
    out.set_item("virtual_size", report.virtual_size)?;
    out.set_item("logical_sector", report.logical_sector)?;
    out.set_item("bat_offset", report.bat_offset)?;
    out.set_item("bat_length", report.bat_length)?;
    out.set_item("metadata_offset", report.metadata_offset)?;
    out.set_item("region_table_ok", report.region_table_ok)?;
    out.set_item("known", report.known)?;
    out.set_item("absent", PySet::new(py, report.absent)?)?;
    out.set_item("unknown", PySet::new(py, report.unknown)?)?;
    out.set_item("entries", report.entries)?;
    if let Some(source) = report.block_size_source {
        out.set_item("block_size_source", source)?;
    }
    Ok(Some(out))
}

pub fn register(module: &Bound<'_, PyModule>) -> PyResult<()> {
    module.add_function(wrap_pyfunction!(repair_ciphertext_ranges, module)?)?;
    module.add_function(wrap_pyfunction!(locate_ntfs_repair_guests, module)?)?;
    module.add_function(wrap_pyfunction!(find_vhdx_repair_bat, module)?)?;
    module.add_function(wrap_pyfunction!(examine_vhdx_repair, module)?)?;
    module.add_function(wrap_pyfunction!(vhdx_repair_identifier, module)?)?;
    module.add_function(wrap_pyfunction!(vhdx_repair_header, module)?)?;
    module.add_function(wrap_pyfunction!(vhdx_repair_regions, module)?)?;
    module.add_function(wrap_pyfunction!(vhdx_repair_metadata, module)?)?;
    Ok(())
}

#[pyfunction]
fn vhdx_repair_identifier<'py>(py: Python<'py>, creator: &str) -> Bound<'py, PyBytes> {
    PyBytes::new(py, &vhdx_repair::rebuild::identifier(creator))
}

#[pyfunction]
fn vhdx_repair_header<'py>(
    py: Python<'py>,
    sequence: u64,
    file_write: &[u8],
    data_write: &[u8],
    log_offset: u64,
    log_length: u32,
) -> Option<Bound<'py, PyBytes>> {
    let data = vhdx_repair::rebuild::header(
        sequence,
        file_write.try_into().ok()?,
        data_write.try_into().ok()?,
        log_offset,
        log_length,
    );
    Some(PyBytes::new(py, &data))
}

#[pyfunction]
fn vhdx_repair_regions(
    py: Python<'_>,
    bat: (u64, u32),
    metadata: (u64, u32),
) -> Bound<'_, PyBytes> {
    PyBytes::new(py, &vhdx_repair::rebuild::region_table(bat, metadata))
}

#[pyfunction]
#[pyo3(signature = (geometry, flags, page83, locator=None))]
fn vhdx_repair_metadata<'py>(
    py: Python<'py>,
    geometry: (u32, u64, u32, u32),
    flags: (bool, bool),
    page83: &[u8],
    locator: Option<&[u8]>,
) -> Option<Bound<'py, PyBytes>> {
    let (block_size, virtual_size, logical_sector, physical_sector) = geometry;
    let (leave_allocated, has_parent) = flags;
    let metadata = vhdx_repair::rebuild::Metadata {
        block_size,
        leave_allocated,
        has_parent,
        virtual_size,
        logical_sector,
        physical_sector,
        page83,
        locator,
    };
    vhdx_repair::rebuild::metadata_region(metadata).map(|data| PyBytes::new(py, &data))
}
