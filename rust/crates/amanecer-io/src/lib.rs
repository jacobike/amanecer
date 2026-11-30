// SPDX-License-Identifier: GPL-3.0-or-later
#![forbid(unsafe_code)]

mod aff4;
mod bitlocker;
pub mod compression;
mod ewf;
pub mod luks;
pub mod mapped;
pub mod sector_crypto;
mod split;
mod vhdx_log;
mod virtual_disk;
mod vmdk_set;

use std::{
    fs::{self, File},
    io::{self, Read, Seek, SeekFrom},
    num::NonZeroU64,
    path::{Path, PathBuf},
};

pub use amanecer_native::kernels;
pub use vhdx_log::{
    replay_recovered as replay_vhdx_recovered, RecoveryLog as VhdxRecoveryLog,
    Replay as VhdxReplay, ReplayDetails as VhdxReplayDetails,
};
pub use virtual_disk::qcow2::{
    l2_check as qcow2_l2_check, read_recovery_info as read_qcow2_recovery,
    snapshot_l1_check as qcow2_snapshot_l1_check, LuksDetails as Qcow2LuksDetails,
    RecoveryCipher as Qcow2RecoveryCipher, RecoveryInfo as Qcow2RecoveryInfo,
    Snapshot as Qcow2Snapshot, SnapshotDirectory as Qcow2SnapshotDirectory,
};
pub use virtual_disk::vhdx_layout;
pub use virtual_disk::vhdx_repair;

/// The physically stored prefix of a device that advertises a larger image.
#[derive(Clone, Copy)]
pub struct CapacityView {
    pub bytes: NonZeroU64,
    pub wrap: bool,
}

impl CapacityView {
    fn read(self, source: &mut dyn ByteSource, offset: u64, out: &mut [u8]) -> io::Result<()> {
        let bytes = self.bytes.get();
        let first_offset = if self.wrap { offset % bytes } else { offset };
        let first_len = bytes.saturating_sub(first_offset).min(out.len() as u64) as usize;
        let (first, rest) = out.split_at_mut(first_len);
        if !first.is_empty() {
            source.read_at(first_offset, first)?;
        }
        if !self.wrap {
            rest.fill(0);
        } else if !rest.is_empty() {
            let period = bytes.min(rest.len() as u64) as usize;
            let (tile, tail) = rest.split_at_mut(period);
            source.read_at(0, tile)?;
            for chunk in tail.chunks_mut(period) {
                chunk.copy_from_slice(&tile[..chunk.len()]);
            }
        }
        Ok(())
    }
}

pub trait ByteSource {
    fn len(&self) -> u64;
    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Read bytes at an offset, zero-filling the part outside the source.
    fn read_at(&mut self, offset: u64, out: &mut [u8]) -> io::Result<()>;

    /// The visible acquisition with any counterfeit-capacity remapping bypassed.
    fn read_unmapped_at(&mut self, offset: u64, out: &mut [u8]) -> io::Result<()> {
        self.read_at(offset, out)
    }

    /// Capacity context for reporting where candidate bytes came from.
    fn capacity_view(&self) -> Option<CapacityView> {
        None
    }

    /// Exclusive end of the image bytes available as placement evidence.
    fn evidence_end(&self) -> u64 {
        self.len()
    }

    fn verify_stored_hashes(&mut self) -> io::Result<Option<serde_json::Value>> {
        Ok(None)
    }
}

struct Raw {
    file: File,
    len: u64,
    overlay: Option<vhdx_log::Replay>,
}

impl Raw {
    fn open(path: &Path) -> io::Result<Self> {
        if !fs::metadata(path)?.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "expected a regular image file",
            ));
        }
        let file = File::open(path)?;
        let meta = file.metadata()?;
        if !meta.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "expected a regular image file",
            ));
        }
        Ok(Self {
            file,
            len: meta.len(),
            overlay: None,
        })
    }
}

impl ByteSource for Raw {
    fn len(&self) -> u64 {
        self.overlay
            .as_ref()
            .map_or(self.len, |overlay| overlay.last_offset)
    }

    fn read_at(&mut self, offset: u64, out: &mut [u8]) -> io::Result<()> {
        let available = self.len.saturating_sub(offset).min(out.len() as u64) as usize;
        let (stored, beyond) = out.split_at_mut(available);
        beyond.fill(0);
        if !stored.is_empty() {
            self.file.seek(SeekFrom::Start(offset))?;
            self.file.read_exact(stored)?;
        }
        if let Some(overlay) = &self.overlay {
            overlay.read(offset, out);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Format {
    Auto,
    Raw,
    Split,
    Ewf,
    Aff4,
    VirtualDisk,
}

impl Format {
    pub fn parse(value: &str) -> Option<Self> {
        Some(match value {
            "auto" => Self::Auto,
            "raw" => Self::Raw,
            "split" => Self::Split,
            "ewf" => Self::Ewf,
            "aff4" => Self::Aff4,
            "vdisk" => Self::VirtualDisk,
            _ => return None,
        })
    }
}

pub struct Image {
    pub path: PathBuf,
    pub kind: String,
    pub segments: Option<Vec<PathBuf>>,
    pub block_size: Option<u64>,
    pub stored_blocks: Option<usize>,
    pub notes: Vec<String>,
    pub extra_info: serde_json::Map<String, serde_json::Value>,
    acquisition_header_keys: Vec<String>,
    additional_files: Vec<PathBuf>,
    layer_id: Option<virtual_disk::LayerId>,
    stored_kind: Option<String>,
    capacity_view: Option<CapacityView>,
    source: Box<dyn ByteSource>,
}

impl Image {
    /// The on-disk order of EWF acquisition fields for human-readable reports.
    pub fn acquisition_header_keys(&self) -> &[String] {
        &self.acquisition_header_keys
    }

    /// Expose a decrypted volume while retaining access to the acquisition's stored hashes.
    pub fn unlock(
        mut self,
        scheme: luks::Scheme,
        offset: Option<u64>,
        secret: Option<&luks::Secret>,
    ) -> io::Result<(Self, String)> {
        let volume = luks::open(self.source.as_mut(), &self.path, scheme, offset, secret)?;
        let (scheme, message, info, source): (_, _, _, Box<dyn ByteSource>) = match volume.key {
            luks::OpenedKey::Luks(key) => (
                "luks",
                key.message.clone(),
                key.info.clone(),
                Box::new(luks::Volume::new(
                    self.source,
                    volume.offset,
                    volume.length,
                    key,
                )?),
            ),
            luks::OpenedKey::Bitlocker(key) => (
                "bitlocker",
                key.message.clone(),
                key.info.clone(),
                Box::new(bitlocker::Volume::new(
                    self.source,
                    volume.offset,
                    volume.length,
                    key,
                )),
            ),
        };
        let kind = std::mem::replace(&mut self.kind, format!("{scheme} (unlocked, read-only)"));
        self.stored_kind.get_or_insert(kind);
        self.notes = volume.notes;
        self.extra_info.insert(
            "encrypted_volume_offset".into(),
            serde_json::json!(volume.offset),
        );
        self.extra_info.insert("encryption".into(), info);
        self.extra_info
            .insert("notes".into(), serde_json::json!(self.notes));
        self.source = source;
        Ok((self, message))
    }

    /// Read a differencing disk over an explicit parent. The on-disk path is
    /// descriptive only. VHD, VHDX, VDI and VMDK require matching parent identifiers.
    pub fn open_with_parent(path: &Path, parent: Image) -> io::Result<Self> {
        let mut raw = Raw::open(path)?;
        let mut head = [0; 4096];
        raw.read_at(0, &mut head)?;
        let disk = virtual_disk::detect(&mut raw, &head)?
            .ok_or_else(|| invalid("not a supported differencing disk"))?;
        virtual_disk::open(path, raw, disk, Some(parent))
    }

    /// Open the active qcow2 disk or a snapshot selected by ID before name.
    /// Use an already opened parent to resolve holes in the selected state.
    /// Paths recorded in image metadata are never opened automatically.
    pub fn open_qcow2_view(
        path: &Path,
        snapshot: Option<&str>,
        parent: Option<Image>,
    ) -> io::Result<Self> {
        virtual_disk::qcow2::open(path, Raw::open(path)?, snapshot, parent)
    }

    pub fn open(path: &Path, format: Format) -> io::Result<Self> {
        let mut raw = Raw::open(path)?;
        if format == Format::Raw {
            return Ok(Self::from_source(path, "raw", raw));
        }
        if format == Format::Split {
            return split::open(path);
        }
        let mut head = [0; 4096];
        raw.read_at(0, &mut head)?;
        if format == Format::Ewf || (format == Format::Auto && ewf::is_ewf(&head)) {
            return ewf::open(path);
        }
        if format == Format::Aff4
            || (format == Format::Auto && head.starts_with(b"PK\x03\x04") && aff4::detect(path))
        {
            return aff4::open(path);
        }
        let disk = virtual_disk::detect(&mut raw, &head)?;
        if let Some(disk) = disk {
            return virtual_disk::open(path, raw, disk, None);
        }
        if format == Format::VirtualDisk {
            return Err(invalid("not a VMDK, VHD, VHDX, qcow2 or VDI file"));
        }
        if split::is_first(path) {
            let segments = split::segments(path)?;
            if segments.len() > 1 {
                return split::open_segments(path, segments);
            }
        }
        Ok(Self::from_source(path, "raw", raw))
    }

    fn from_source(
        path: &Path,
        kind: impl Into<String>,
        source: impl ByteSource + 'static,
    ) -> Self {
        Self {
            path: path.to_owned(),
            kind: kind.into(),
            segments: None,
            block_size: None,
            stored_blocks: None,
            notes: Vec::new(),
            extra_info: serde_json::Map::new(),
            acquisition_header_keys: Vec::new(),
            additional_files: Vec::new(),
            layer_id: None,
            stored_kind: None,
            capacity_view: None,
            source: Box::new(source),
        }
    }

    pub fn set_capacity_view(&mut self, view: CapacityView) {
        self.capacity_view = Some(view);
    }

    pub fn source_paths(&self) -> impl Iterator<Item = &Path> {
        std::iter::once(self.path.as_path())
            .chain(self.segments.iter().flatten().map(PathBuf::as_path))
            .chain(self.additional_files.iter().map(PathBuf::as_path))
    }

    /// The acquisition format remains available when the visible image is decrypted.
    pub fn stored_kind(&self) -> &str {
        self.stored_kind.as_deref().unwrap_or(&self.kind)
    }
}

impl ByteSource for Image {
    fn len(&self) -> u64 {
        self.source.len()
    }

    fn read_at(&mut self, offset: u64, out: &mut [u8]) -> io::Result<()> {
        let Some(view) = self.capacity_view else {
            return self.read_unmapped_at(offset, out);
        };
        let available = self.len().saturating_sub(offset).min(out.len() as u64) as usize;
        let (visible, beyond) = out.split_at_mut(available);
        beyond.fill(0);
        view.read(self.source.as_mut(), offset, visible)
    }

    fn read_unmapped_at(&mut self, offset: u64, out: &mut [u8]) -> io::Result<()> {
        self.source.read_at(offset, out)
    }

    fn capacity_view(&self) -> Option<CapacityView> {
        self.capacity_view
    }

    fn evidence_end(&self) -> u64 {
        self.capacity_view
            .filter(|view| !view.wrap)
            .map_or(self.len(), |view| self.len().min(view.bytes.get()))
    }

    fn verify_stored_hashes(&mut self) -> io::Result<Option<serde_json::Value>> {
        self.source.verify_stored_hashes()
    }
}

fn unsupported(format: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::Unsupported,
        format!("{format}: Rust reader is not implemented"),
    )
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
