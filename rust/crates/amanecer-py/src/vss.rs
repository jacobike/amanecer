// SPDX-License-Identifier: GPL-3.0-or-later
use super::with_read_at;
use amanecer_fs::vss::{Snapshot, Volume, MAX_STORE_BLOCKS};
use pyo3::{
    exceptions::PyIndexError,
    prelude::*,
    types::{PyBytes, PyDict, PyList},
};
use std::sync::Arc;

#[pyclass]
struct VssVolume {
    volume: Arc<Volume>,
}

#[pymethods]
impl VssVolume {
    #[staticmethod]
    fn open(
        read: &Bound<'_, PyAny>,
        base: u64,
        volume_size: Option<u64>,
    ) -> PyResult<Option<Self>> {
        Ok(with_read_at(read, |source| {
            Volume::open(source, base, volume_size, MAX_STORE_BLOCKS)
        })?
        .map(|volume| Self {
            volume: Arc::new(volume),
        }))
    }

    fn metadata<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyDict>> {
        let volume = &self.volume;
        let out = PyDict::new(py);
        out.set_item("base", volume.base)?;
        out.set_item("volume_size", volume.volume_size)?;
        out.set_item("version", volume.version)?;
        out.set_item("catalog_offset", volume.catalog_offset)?;
        out.set_item("max_size", volume.max_size)?;
        out.set_item("volume_id", &volume.volume_id)?;
        out.set_item("storage_volume_id", &volume.storage_volume_id)?;
        out.set_item("notes", &volume.notes)?;
        let stores = PyList::empty(py);
        for (index, store) in volume.stores.iter().enumerate() {
            let row = PyDict::new(py);
            row.set_item("index", index)?;
            row.set_item("store_id", &store.store_id)?;
            row.set_item("volume_size", store.volume_size)?;
            row.set_item("creation", store.creation)?;
            row.set_item("sequence", store.sequence)?;
            row.set_item("flags", store.flags)?;
            row.set_item("block_list", store.block_list)?;
            row.set_item("header_offset", store.header_offset)?;
            row.set_item("range_list", store.range_list)?;
            row.set_item("bitmap_offset", store.bitmap_offset)?;
            row.set_item("prev_bitmap_offset", store.prev_bitmap_offset)?;
            row.set_item("shadow_id", &store.shadow_id)?;
            row.set_item("set_id", &store.set_id)?;
            row.set_item("attributes", store.attributes)?;
            row.set_item("machine", &store.machine)?;
            row.set_item("notes", &store.notes)?;
            row.set_item("stored_blocks", store.stored_blocks())?;
            row.set_item("overlay_blocks", store.overlay_blocks())?;
            stores.append(row)?;
        }
        out.set_item("stores", stores)?;
        Ok(out)
    }

    fn snapshot(&self, index: usize) -> PyResult<VssSnapshot> {
        let snapshot = self
            .volume
            .snapshot(index)
            .map_err(|err| PyIndexError::new_err(err.to_string()))?;
        Ok(VssSnapshot {
            volume: Arc::clone(&self.volume),
            snapshot,
        })
    }
}

#[pyclass]
struct VssSnapshot {
    volume: Arc<Volume>,
    snapshot: Snapshot,
}

#[pymethods]
impl VssSnapshot {
    #[getter]
    fn size(&self) -> u64 {
        self.snapshot.size
    }

    fn read<'py>(
        &mut self,
        py: Python<'py>,
        read: &Bound<'py, PyAny>,
        offset: u64,
        length: usize,
    ) -> PyResult<Option<Bound<'py, PyBytes>>> {
        if length > 64 << 20 {
            return Ok(None);
        }
        let mut supported = false;
        let data = PyBytes::new_with(py, length, |out| {
            supported = with_read_at(read, |source| {
                self.snapshot.read(&self.volume, source, offset, out)
            })?
            .is_some();
            Ok(())
        })?;
        Ok(supported.then_some(data))
    }
}

pub(super) fn register(module: &Bound<'_, PyModule>) -> PyResult<()> {
    module.add_class::<VssVolume>()?;
    module.add_class::<VssSnapshot>()
}
