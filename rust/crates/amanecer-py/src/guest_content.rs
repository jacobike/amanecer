// SPDX-License-Identifier: GPL-3.0-or-later

use super::with_read_at;
use amanecer_fs::{
    guest_content::{self, Check, Mapper},
    recovered::Extent,
};
use pyo3::{
    prelude::*,
    types::{PyBytes, PyList},
};
use std::{borrow::Cow, io};

#[pyclass]
struct GuestContentCheck(Check);

#[pymethods]
impl GuestContentCheck {
    fn check(&self, bytes: Cow<'_, [u8]>) -> Option<bool> {
        self.0.matches(&bytes)
    }
}

#[pyfunction]
fn guest_content_anchors<'py>(
    read: &Bound<'py, PyAny>,
    name: &str,
    size: u64,
    extents: Vec<Extent>,
    cluster: u64,
    mapped: Option<&Bound<'py, PyAny>>,
) -> PyResult<Option<Bound<'py, PyList>>> {
    let mut mapped_error = None;
    let plan = with_read_at(read, |reader| {
        let mut mapped_at = mapped.map(|mapped| {
            |offset, size| {
                mapped
                    .call1((offset, size))
                    .and_then(|result| result.is_truthy())
                    .map_err(|error| {
                        mapped_error = Some(error);
                        io::Error::other("guest mapping check failed")
                    })
            }
        });
        guest_content::plan(
            name,
            size,
            &extents,
            cluster,
            reader,
            mapped_at.as_mut().map(|mapped| mapped as &mut Mapper<'_>),
        )
    });
    if let Some(error) = mapped_error {
        return Err(error);
    }
    let Some(plan) = plan? else {
        return Ok(None);
    };
    let py = read.py();
    let rows = PyList::empty(py);
    for anchor in plan {
        rows.append((
            anchor.offset,
            anchor.length,
            anchor.weight,
            anchor.kind,
            anchor.search_prefix.map(|prefix| PyBytes::new(py, prefix)),
            Py::new(py, GuestContentCheck(anchor.check))?,
        ))?;
    }
    Ok(Some(rows))
}

pub fn register(module: &Bound<'_, PyModule>) -> PyResult<()> {
    module.add_function(wrap_pyfunction!(guest_content_anchors, module)?)
}
