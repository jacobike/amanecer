// SPDX-License-Identifier: GPL-3.0-or-later

use amanecer_fs::salvage;
use pyo3::{
    prelude::*,
    types::{PyBytes, PyDict, PyList, PySet},
};

type ImageSalvage<'py> = (Option<Bound<'py, PyBytes>>, Bound<'py, PyDict>);

struct ByteView<'py>(Bound<'py, PyBytes>);

impl AsRef<[u8]> for ByteView<'_> {
    fn as_ref(&self) -> &[u8] {
        self.0.as_bytes()
    }
}

#[pyfunction]
fn salvage_jpeg<'py>(py: Python<'py>, data: &[u8]) -> PyResult<ImageSalvage<'py>> {
    let (output, report) = py.detach(|| salvage::jpeg(data));
    let result = PyDict::new(py);
    result.set_item("format", "jpeg")?;
    result.set_item("verified_by", "marker structure (JPEG has no checksum)")?;
    result.set_item("survived_fraction", report.fraction)?;
    if let Some(reason) = report.reason {
        result.set_item("reason", reason)?;
    }
    if let Some(kept) = report.scan_bytes_kept {
        result.set_item("scan_bytes_kept", kept)?;
    }
    if let Some(end) = report.logical_end {
        result.set_item("logical_end", end)?;
    }
    if let Some(note) = report.note {
        result.set_item("note", note)?;
    }
    Ok((output.map(|bytes| PyBytes::new(py, &bytes)), result))
}

#[pyfunction]
fn salvage_png<'py>(
    py: Python<'py>,
    data: &[u8],
    inflate: &Bound<'py, PyAny>,
    deflate: &Bound<'py, PyAny>,
) -> PyResult<Option<ImageSalvage<'py>>> {
    let Some((output, report)) = salvage::png(
        data,
        |bytes, _limit| {
            let (value, ended) = inflate
                .call1((PyBytes::new(py, bytes),))?
                .extract::<(Bound<'py, PyBytes>, bool)>()?;
            Ok::<_, PyErr>((ByteView(value), ended))
        },
        |bytes| {
            let result = deflate.call1((PyBytes::new(py, bytes),))?;
            Ok(ByteView(result.cast_into::<PyBytes>()?))
        },
    )?
    else {
        return Ok(None);
    };
    let result = PyDict::new(py);
    result.set_item("format", "png")?;
    if report.parsed {
        result.set_item("chunks", report.chunks)?;
        result.set_item("chunks_crc_ok", report.chunks_crc_ok)?;
        result.set_item("chunks_bad", report.chunks_bad)?;
    }
    result.set_item("verified_fraction", report.verified_fraction)?;
    if report.parsed {
        result.set_item("verified_by", "chunk CRC-32")?;
        result.set_item("logical_end", report.logical_end)?;
    }
    if let Some(reason) = report.reason {
        result.set_item("reason", reason)?;
    }
    if let Some(rows) = report.rows_kept {
        result.set_item("rows_kept", rows)?;
        result.set_item("rows_total", report.rows_total)?;
        result.set_item("survived_fraction", report.survived_fraction)?;
    }
    if let Some(note) = report.note {
        result.set_item("note", note)?;
    }
    Ok(Some((output.map(|bytes| PyBytes::new(py, &bytes)), result)))
}

pub(crate) fn register(module: &Bound<'_, PyModule>) -> PyResult<()> {
    module.add_function(wrap_pyfunction!(salvage_jpeg, module)?)?;
    module.add_function(wrap_pyfunction!(salvage_png, module)?)?;
    module.add_function(wrap_pyfunction!(salvage_pdf_objects, module)?)?;
    module.add_function(wrap_pyfunction!(salvage_text_damage, module)?)?;
    module.add_function(wrap_pyfunction!(salvage_render_text, module)?)?;
    module.add_function(wrap_pyfunction!(salvage_zip_members, module)?)?;
    module.add_function(wrap_pyfunction!(salvage_sqlite_record, module)?)?;
    module.add_function(wrap_pyfunction!(salvage_sqlite_page, module)?)?;
    Ok(())
}

type PdfParts<'py> = (
    usize,
    Bound<'py, PySet>,
    Bound<'py, PyDict>,
    Bound<'py, PyDict>,
    Vec<u64>,
);

#[pyfunction]
fn salvage_pdf_objects<'py>(
    py: Python<'py>,
    data: &[u8],
    random: &Bound<'py, PyAny>,
) -> PyResult<Option<PdfParts<'py>>> {
    let result = salvage::collect_pdf(data, |window| {
        random.call1((PyBytes::new(py, window),))?.extract()
    })?;
    let Some(objects) = result else {
        return Ok(None);
    };
    let count = objects.len();
    let numbers = PySet::empty(py)?;
    let kept = PyDict::new(py);
    let lost = PyDict::new(py);
    let mut framing_only = Vec::new();
    for object in objects {
        let number = object.number;
        numbers.add(number)?;
        match object.value {
            Ok(value) => {
                if value.framing_only {
                    framing_only.push(number);
                }
                kept.set_item(
                    number,
                    (
                        object.generation,
                        PyBytes::new(py, value.dictionary),
                        value.stream.map(|stream| PyBytes::new(py, stream)),
                    ),
                )?;
                if lost.contains(number)? {
                    lost.del_item(number)?;
                }
            }
            Err(reason) => lost.set_item(number, reason)?,
        }
    }
    Ok(Some((count, numbers, kept, lost, framing_only)))
}

#[pyfunction]
fn salvage_sqlite_record<'py>(
    py: Python<'py>,
    payload: &[u8],
    printable: &Bound<'py, PyAny>,
) -> PyResult<Option<Bound<'py, PyList>>> {
    let record = salvage::sqlite_record(payload, |text| printable.call1((text,))?.extract())?;
    let Some(values) = record else {
        return Ok(None);
    };
    let output = PyList::empty(py);
    for value in values {
        match value {
            salvage::SqliteValue::Null => output.append(py.None())?,
            salvage::SqliteValue::Integer(value) => output.append(value)?,
            salvage::SqliteValue::Float(value) => output.append(value)?,
            salvage::SqliteValue::Blob(value) => output.append(PyBytes::new(py, value))?,
            salvage::SqliteValue::Text(value) => output.append(value)?,
        }
    }
    Ok(Some(output))
}

type PageContents<'py> = (u8, Bound<'py, PyList>, Option<u32>);

#[pyfunction]
fn salvage_sqlite_page<'py>(
    py: Python<'py>,
    data: &[u8],
    geometry: (usize, usize, usize),
    threshold: (f64, f64),
    printable: &Bound<'py, PyAny>,
    random: &Bound<'py, PyAny>,
) -> PyResult<Option<PageContents<'py>>> {
    let (page, size, usable) = geometry;
    let parsed = salvage::sqlite_page(
        data,
        page,
        size,
        usable,
        threshold,
        |text| printable.call1((text,))?.extract(),
        |window| random.call1((PyBytes::new(py, window),))?.extract(),
    )?;
    let Some(parsed) = parsed else {
        return Ok(None);
    };
    let cells = PyList::empty(py);
    for cell in parsed.cells {
        match cell {
            salvage::SqliteCell::Child(child, key) => cells.append((child, key))?,
            salvage::SqliteCell::Row {
                rowid,
                size,
                payload,
                overflow,
                end,
            } => {
                cells.append((rowid, size, PyBytes::new(py, payload), overflow, end))?;
            }
            salvage::SqliteCell::Index => cells.append(py.None())?,
        }
    }
    Ok(Some((parsed.kind, cells, parsed.right)))
}

type ZipParts<'py> = (
    Bound<'py, PyDict>,
    Bound<'py, PyDict>,
    Bound<'py, PyList>,
    Option<usize>,
);

#[pyfunction]
fn salvage_zip_members<'py>(
    py: Python<'py>,
    data: &[u8],
    inflate: &Bound<'py, PyAny>,
    printable: &Bound<'py, PyAny>,
) -> PyResult<Option<ZipParts<'py>>> {
    let outcome = salvage::collect_zip(
        data,
        |stored, limit| {
            let decoded = inflate.call1((PyBytes::new(py, stored), limit))?;
            Ok::<_, PyErr>(
                decoded
                    .extract::<Option<(Bound<'py, PyBytes>, usize)>>()?
                    .map(|(value, read)| (ByteView(value), read)),
            )
        },
        |name| {
            printable
                .call1((PyBytes::new(py, name),))?
                .extract::<bool>()
        },
    )?;
    let Some(outcome) = outcome else {
        return Ok(None);
    };
    let members = PyDict::new(py);
    let names = PyDict::new(py);
    for member in outcome.members {
        let name = PyBytes::new(py, member.name);
        let body = match member.body {
            salvage::ZipBody::Stored(bytes) => PyBytes::new(py, bytes),
            salvage::ZipBody::Deflated(value) => value.0,
        };
        names.set_item(&name, member.offset)?;
        members.set_item(member.offset, (name, member.method, body, member.how))?;
    }
    let directory = PyList::empty(py);
    for record in outcome.directory {
        let entry = PyDict::new(py);
        entry.set_item("name", PyBytes::new(py, record.name))?;
        entry.set_item("usize", record.unpacked())?;
        directory.append(entry)?;
    }
    Ok(Some((members, names, directory, outcome.logical_end)))
}

#[pyfunction]
fn salvage_text_damage(
    data: &[u8],
    granularity: usize,
    slack: usize,
    printable: &Bound<'_, PyAny>,
) -> PyResult<Vec<(usize, usize)>> {
    salvage::text_damage(data, granularity, slack, |offset, length| {
        printable.call1((offset, length))?.extract::<bool>()
    })
}

#[pyfunction]
fn salvage_render_text<'py>(
    py: Python<'py>,
    data: &[u8],
    regions: Vec<(usize, usize)>,
    fill: &str,
    exact: bool,
) -> Option<Bound<'py, PyBytes>> {
    py.detach(|| salvage::render_text(data, &regions, fill, exact))
        .map(|bytes| PyBytes::new(py, &bytes))
}
