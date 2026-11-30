// SPDX-License-Identifier: GPL-3.0-or-later
use amanecer_mail::pst::{
    HeaderRoot, Index, NodeIndex, Properties, ReadAt, ScanResult, ScannedBlocks, Subnodes,
    TreeResult, Value,
};
use pyo3::{exceptions::PyValueError, prelude::*, types::PyBytes};
use std::{collections::HashMap, io};

type PythonProperties = Vec<(u16, (u16, Py<PyAny>))>;
type PythonInference<'py> = (Vec<(u32, Bound<'py, PyBytes>)>, String);
type PythonScanNodes<'py> = Vec<(u64, (u64, Bound<'py, PyBytes>))>;
type ScanCheckpoint = (u64, usize, usize, Vec<(u8, usize)>);
type PythonScan<'py> = (
    Vec<(u64, (u64, u32))>,
    PythonScanNodes<'py>,
    Vec<(u64, (u64, u16, u16))>,
    Vec<(u8, usize)>,
    u64,
    u64,
    Vec<ScanCheckpoint>,
);

#[pyfunction]
#[pyo3(signature = (read, page, size, candidates=None, progress_chunk=None))]
pub(crate) fn pst_scan_archive<'py>(
    py: Python<'py>,
    read: &Bound<'py, PyAny>,
    page: usize,
    size: u64,
    candidates: Option<(Vec<u64>, ScannedBlocks, u64)>,
    progress_chunk: Option<u64>,
) -> PyResult<PythonScan<'py>> {
    let ScanResult {
        blocks,
        nodes,
        named_blocks,
        page_counts,
        bad_crc,
        max_bid,
        checkpoints,
    } = with_reader(read, |source| match candidates {
        Some((pages, blocks, bad_crc)) => {
            amanecer_mail::pst::finish_scan(page, pages, blocks, bad_crc, source)
        }
        None => amanecer_mail::pst::scan_reader(page, size, progress_chunk, source),
    })?;
    Ok((
        blocks.into_iter().collect(),
        nodes
            .iter()
            .map(|(&nid, (bid, data))| (nid, (*bid, PyBytes::new(py, data))))
            .collect(),
        named_blocks.into_iter().collect(),
        page_counts,
        bad_crc,
        max_bid,
        checkpoints,
    ))
}

#[pyfunction]
pub(crate) fn pst_decompress_rtf<'py>(
    py: Python<'py>,
    data: &[u8],
    check_crc: bool,
) -> PyResult<Bound<'py, PyBytes>> {
    let out = amanecer_mail::pst::decompress_rtf(data, check_crc)
        .map_err(|err| PyValueError::new_err(err.to_string()))?;
    Ok(PyBytes::new(py, &out))
}

#[pyfunction]
pub(crate) fn pst_extract_rtf(data: &[u8]) -> PyResult<(&'static str, String)> {
    use amanecer_mail::pst::RtfKind;
    let (kind, text) = amanecer_mail::pst::extract_rtf(data)
        .map_err(|error| PyValueError::new_err(error.to_string()))?;
    let label = match kind {
        RtfKind::Html => "html",
        RtfKind::Text => "text",
        RtfKind::Rtf => "rtf",
    };
    Ok((label, text))
}

#[pyfunction]
pub(crate) fn pst_rebuild_tree(
    write: &Bound<'_, PyAny>,
    page: usize,
    entries: Vec<(u64, Vec<u8>)>,
    page_type: u8,
    width: usize,
    address: (u64, u64),
) -> PyResult<TreeResult> {
    let mut error = None;
    let result = amanecer_mail::pst::rebuild_tree(
        page,
        entries,
        page_type,
        width,
        address.0,
        address.1,
        |offset, data| {
            write
                .call1((offset, PyBytes::new(write.py(), data)))
                .map(|_| ())
                .map_err(|err| {
                    error = Some(err);
                    io::Error::other("PST tree write failed")
                })
        },
    );
    if let Some(err) = error {
        return Err(err);
    }
    result.map_err(|err| PyValueError::new_err(err.to_string()))
}

#[pyfunction]
pub(crate) fn pst_rebuild_header<'py>(
    py: Python<'py>,
    page: usize,
    client: &[u8],
    roots: (HeaderRoot, HeaderRoot),
    eof: u64,
    next: (u64, u64),
    encoding: u8,
) -> PyResult<Bound<'py, PyBytes>> {
    let data =
        amanecer_mail::pst::rebuild_header(page, client, roots.0, roots.1, eof, next, encoding)
            .map_err(|err| PyValueError::new_err(err.to_string()))?;
    Ok(PyBytes::new(py, &data))
}

#[pyclass]
pub(crate) struct PstIndex {
    index: Index,
}

#[pymethods]
impl PstIndex {
    #[new]
    fn new(read: &Bound<'_, PyAny>, size: u64) -> PyResult<Self> {
        let index = with_reader(read, |source| Index::open(size, source))?;
        Ok(Self { index })
    }

    fn block_index(&self) -> &HashMap<u64, (u64, u16)> {
        &self.index.blocks
    }

    fn node_index(&self) -> &NodeIndex {
        &self.index.nodes
    }

    fn inferred(&self) -> Vec<u32> {
        self.index.inferred.iter().copied().collect()
    }

    fn read_block<'py>(
        &self,
        py: Python<'py>,
        read: &Bound<'py, PyAny>,
        bid: u64,
    ) -> PyResult<Bound<'py, PyBytes>> {
        with_reader(read, |source| self.index.raw(bid, source)).map(|data| PyBytes::new(py, &data))
    }

    fn data_blocks<'py>(
        &self,
        py: Python<'py>,
        read: &Bound<'py, PyAny>,
        bid: u64,
        depth: usize,
    ) -> PyResult<Vec<Bound<'py, PyBytes>>> {
        with_reader(read, |source| self.index.data_blocks(bid, depth, source))
            .map(|blocks| blocks.iter().map(|block| PyBytes::new(py, block)).collect())
    }

    fn subnodes(&self, read: &Bound<'_, PyAny>, bid: u64, depth: usize) -> PyResult<Subnodes> {
        with_reader(read, |source| self.index.subnodes(bid, depth, source))
    }

    fn infer<'py>(
        &self,
        py: Python<'py>,
        read: &Bound<'py, PyAny>,
    ) -> PyResult<PythonInference<'py>> {
        let (nodes, report) = with_reader(read, |source| self.index.infer(source))?;
        let report = report
            .to_json()
            .map_err(|err| PyValueError::new_err(err.to_string()))?;
        Ok((
            nodes
                .iter()
                .map(|(nid, bytes)| (*nid, PyBytes::new(py, bytes)))
                .collect(),
            report,
        ))
    }

    fn properties(
        &self,
        py: Python<'_>,
        read: &Bound<'_, PyAny>,
        data: u64,
        sub: u64,
    ) -> PyResult<PythonProperties> {
        convert(
            py,
            with_reader(read, |source| self.index.properties(data, sub, source))?,
        )
    }

    fn table(
        &self,
        py: Python<'_>,
        read: &Bound<'_, PyAny>,
        data: u64,
        sub: u64,
    ) -> PyResult<Vec<PythonProperties>> {
        with_reader(read, |source| self.index.table(data, sub, source))?
            .into_iter()
            .map(|row| convert(py, row))
            .collect()
    }
}

fn convert(py: Python<'_>, properties: Properties) -> PyResult<PythonProperties> {
    properties
        .into_iter()
        .map(|(id, (kind, value))| {
            let object = match value {
                Value::Number(value) => value.into_pyobject(py)?.into_any().unbind(),
                Value::Bytes(value) => PyBytes::new(py, &value).into_any().unbind(),
                Value::Missing => py.None(),
            };
            Ok((id, (kind, object)))
        })
        .collect()
}

fn with_reader<T>(
    read: &Bound<'_, PyAny>,
    operation: impl FnOnce(&mut ReadAt<'_>) -> io::Result<T>,
) -> PyResult<T> {
    let mut source_error = None;
    let result = operation(&mut |offset, length| {
        read.call1((offset, length))
            .and_then(|data| data.extract::<Vec<u8>>())
            .map_err(|err| {
                source_error = Some(err);
                io::Error::other("PST source read failed")
            })
    });
    if let Some(err) = source_error {
        return Err(err);
    }
    result.map_err(|err| PyValueError::new_err(err.to_string()))
}
