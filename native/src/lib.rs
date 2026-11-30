//! amanecer_native: optional compiled kernels. See amanecer/core/native.py for how they are
//! selected and kernels.rs for what each one mirrors.
pub mod kernels;

#[cfg(feature = "salvage-zlib")]
pub mod salvage_zlib;

#[cfg(feature = "python")]
mod py {
    use super::kernels as k;
    use pyo3::buffer::PyBuffer;
    use pyo3::exceptions::PyValueError;
    use pyo3::prelude::*;
    use pyo3::types::PyBytes;

    /// Borrow any contiguous byte buffer (bytes, bytearray, memoryview, mmap) without copying.
    /// The exporter keeps the memory alive (and an mmap from closing) while `buf` lives.
    fn slice<'a>(buf: &'a PyBuffer<u8>) -> PyResult<&'a [u8]> {
        if !buf.is_c_contiguous() {
            return Err(PyValueError::new_err("buffer must be contiguous"));
        }
        let n = buf.len_bytes();
        if n == 0 {
            return Ok(&[]);
        }
        // SAFETY: a contiguous u8 buffer of n bytes, held exported for the borrow's lifetime.
        Ok(unsafe { std::slice::from_raw_parts(buf.buf_ptr() as *const u8, n) })
    }

    #[pyfunction]
    #[pyo3(name = "crc32c", signature = (data, crc=0))]
    fn py_crc32c(py: Python<'_>, data: &Bound<'_, PyAny>, crc: u32) -> PyResult<u32> {
        let b = PyBuffer::<u8>::get(data)?;
        let s = slice(&b)?;
        Ok(if s.len() > 1 << 16 {
            py.detach(|| k::crc32c(s, crc))
        } else {
            k::crc32c(s, crc)
        })
    }

    #[pyfunction]
    fn pst_crc(data: &Bound<'_, PyAny>) -> PyResult<u32> {
        let b = PyBuffer::<u8>::get(data)?;
        Ok(k::pst_crc(slice(&b)?))
    }

    /// (page_candidates, [(start, cb, bid)], bad_crc)
    #[pyfunction]
    fn pst_scan(
        py: Python<'_>,
        data: &Bound<'_, PyAny>,
        page: usize,
        trailer: usize,
        align: usize,
        block_trailer: usize,
        max_cb: usize,
    ) -> PyResult<(Vec<u64>, Vec<(u64, u32, u64)>, u64)> {
        let b = PyBuffer::<u8>::get(data)?;
        let s = slice(&b)?;
        let l = k::PstLayout {
            page,
            trailer,
            align,
            block_trailer,
            max_cb,
        };
        let r = py.detach(|| k::pst_scan(s, &l));
        Ok((r.pages, r.blocks, r.bad_crc))
    }

    #[pyfunction]
    fn text_flags<'py>(
        py: Python<'py>,
        data: &Bound<'py, PyAny>,
        gran: usize,
    ) -> PyResult<Bound<'py, PyBytes>> {
        let b = PyBuffer::<u8>::get(data)?;
        let s = slice(&b)?;
        let v = py.detach(|| k::text_flags(s, gran));
        Ok(PyBytes::new(py, &v))
    }

    #[pyfunction]
    fn random_flags<'py>(
        py: Python<'py>,
        data: &Bound<'py, PyAny>,
        gran: usize,
        full: (f64, f64),
        last: (f64, f64),
    ) -> PyResult<Bound<'py, PyBytes>> {
        let b = PyBuffer::<u8>::get(data)?;
        let s = slice(&b)?;
        let v = py.detach(|| k::random_flags(s, gran, full, last));
        Ok(PyBytes::new(py, &v))
    }

    #[pyfunction]
    fn cipher_mixed(data: &Bound<'_, PyAny>) -> PyResult<bool> {
        let b = PyBuffer::<u8>::get(data)?;
        Ok(k::cipher_mixed(slice(&b)?))
    }

    fn bytes_result<'py>(
        py: Python<'py>,
        r: Result<Vec<u8>, String>,
    ) -> PyResult<Bound<'py, PyBytes>> {
        r.map(|v| PyBytes::new(py, &v))
            .map_err(PyValueError::new_err)
    }

    #[pyfunction]
    fn snappy_decompress<'py>(
        py: Python<'py>,
        data: &Bound<'py, PyAny>,
    ) -> PyResult<Bound<'py, PyBytes>> {
        let b = PyBuffer::<u8>::get(data)?;
        let s = slice(&b)?;
        let r = py.detach(|| k::snappy_decompress(s));
        bytes_result(py, r)
    }

    #[pyfunction]
    fn lz4_block_decompress<'py>(
        py: Python<'py>,
        data: &Bound<'py, PyAny>,
        max_out: usize,
    ) -> PyResult<Bound<'py, PyBytes>> {
        let b = PyBuffer::<u8>::get(data)?;
        let s = slice(&b)?;
        let r = py.detach(|| k::lz4_block_decompress(s, max_out));
        bytes_result(py, r)
    }

    #[pyfunction]
    fn snappy_compress<'py>(
        py: Python<'py>,
        data: &Bound<'py, PyAny>,
    ) -> PyResult<Bound<'py, PyBytes>> {
        let b = PyBuffer::<u8>::get(data)?;
        Ok(PyBytes::new(py, &k::snappy_compress(slice(&b)?)))
    }

    #[pyfunction]
    fn lz4_compress<'py>(
        py: Python<'py>,
        data: &Bound<'py, PyAny>,
    ) -> PyResult<Bound<'py, PyBytes>> {
        let b = PyBuffer::<u8>::get(data)?;
        Ok(PyBytes::new(py, &k::lz4_compress(slice(&b)?)))
    }

    #[pyfunction]
    fn find_all(
        py: Python<'_>,
        data: &Bound<'_, PyAny>,
        needle: &[u8],
        align: usize,
        start: usize,
        end: usize,
    ) -> PyResult<Vec<u64>> {
        let b = PyBuffer::<u8>::get(data)?;
        let s = slice(&b)?;
        Ok(py.detach(|| k::find_all(s, needle, align, start, end)))
    }

    #[pyfunction]
    fn vhdx_bat_score(data: &Bound<'_, PyAny>, fsize: u64, o: u64) -> PyResult<(u64, u64)> {
        let b = PyBuffer::<u8>::get(data)?;
        Ok(k::vhdx_bat_score(slice(&b)?, fsize, o))
    }

    #[pymodule]
    fn amanecer_native(m: &Bound<'_, PyModule>) -> PyResult<()> {
        m.add_function(wrap_pyfunction!(py_crc32c, m)?)?;
        m.add_function(wrap_pyfunction!(pst_crc, m)?)?;
        m.add_function(wrap_pyfunction!(find_all, m)?)?;
        m.add_function(wrap_pyfunction!(vhdx_bat_score, m)?)?;
        m.add_function(wrap_pyfunction!(pst_scan, m)?)?;
        m.add_function(wrap_pyfunction!(text_flags, m)?)?;
        m.add_function(wrap_pyfunction!(random_flags, m)?)?;
        m.add_function(wrap_pyfunction!(cipher_mixed, m)?)?;
        m.add_function(wrap_pyfunction!(snappy_decompress, m)?)?;
        m.add_function(wrap_pyfunction!(lz4_block_decompress, m)?)?;
        m.add_function(wrap_pyfunction!(snappy_compress, m)?)?;
        m.add_function(wrap_pyfunction!(lz4_compress, m)?)?;
        Ok(())
    }
}
