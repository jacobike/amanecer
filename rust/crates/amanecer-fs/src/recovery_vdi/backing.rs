// SPDX-License-Identifier: GPL-3.0-or-later
//! Virtual disk layouts used as supplied or acquired backing layers.

use super::{chain, vhd, vhdx, vmdk};
use amanecer_io::ByteSource;
use serde::Serialize;
use std::{collections::BTreeMap, io, path::Path};

const VDI_UUID: &str = "vdi_uuid";
const VHD_UUID: &str = "vhd_uuid";

pub enum Disk {
    Vdi(chain::GivenVdi),
    Vhd(vhd::chain::Given),
    Vhdx(Box<vhdx::chain::Given>),
    Vmdk(Box<vmdk::chain::Given>),
}

impl Disk {
    pub fn open(path: &Path) -> io::Result<Option<Self>> {
        if let Some(vdi) = chain::GivenVdi::open(path)? {
            Ok(Some(Self::Vdi(vdi)))
        } else if let Some(vhd) = vhd::chain::Given::open(path)? {
            Ok(Some(Self::Vhd(vhd)))
        } else {
            Ok(vhdx::chain::Given::open(path)?
                .map(Box::new)
                .map(Self::Vhdx))
        }
    }

    pub fn layer(&self) -> Layer<'_> {
        match self {
            Self::Vdi(disk) => Layer::Vdi(&disk.recovery),
            Self::Vhd(disk) => Layer::Vhd(&disk.recovery),
            Self::Vhdx(disk) => Layer::Vhdx(&disk.recovery),
            Self::Vmdk(disk) => Layer::Vmdk(vmdk::chain::Layer::given(disk, "")),
        }
    }

    pub fn read_guest(&self, offset: u64, out: &mut [u8]) -> io::Result<()> {
        match self {
            Self::Vdi(disk) => disk.read_guest(offset, out),
            Self::Vhd(disk) => disk.read_guest(offset, out),
            Self::Vhdx(disk) => disk.read_guest(offset, out),
            Self::Vmdk(disk) => disk.read_guest(offset, out),
        }
    }
}

#[derive(Clone, Copy)]
pub enum Layer<'a> {
    Vdi(&'a super::VdiRecovery),
    Vhd(&'a vhd::VhdRecovery),
    Vhdx(&'a vhdx::VhdxRecovery),
    Vmdk(vmdk::chain::Layer<'a>),
}

pub enum Span {
    Stored,
    Zero,
    Absent,
    Unavailable,
}

impl<'a> Layer<'a> {
    pub fn kind(self) -> &'static str {
        match self {
            Self::Vdi(_) => "vdi",
            Self::Vhd(_) => "vhd",
            Self::Vhdx(_) => "vhdx",
            Self::Vmdk(_) => "vmdk",
        }
    }

    pub fn size(self) -> u64 {
        match self {
            Self::Vdi(row) => row.layout.virtual_size,
            Self::Vhd(row) => row.layout.virtual_size,
            Self::Vhdx(row) => row.layout.info.virtual_size,
            Self::Vmdk(row) => row.size(),
        }
    }

    pub fn stored_count(self) -> usize {
        match self {
            Self::Vdi(row) => row.layout.blocks.len(),
            Self::Vhd(row) => row.layout.blocks.len(),
            Self::Vhdx(row) => row.layout.info.blocks.len(),
            Self::Vmdk(row) => row.blocks_present(),
        }
    }

    pub fn identifier(self) -> Option<(&'static str, &'a str)> {
        match self {
            Self::Vdi(row) => {
                let id = row.layout.uuid_create.as_str();
                (!id.is_empty()).then_some((VDI_UUID, id))
            }
            Self::Vhd(row) => Some((VHD_UUID, &row.layout.identifier)),
            Self::Vhdx(row) => Some((
                vhdx::chain::DATA_WRITE_GUID,
                row.layout.identifier.as_deref()?,
            )),
            Self::Vmdk(row) => {
                let id = row.links().cid.as_str();
                (!id.is_empty()).then_some((vmdk::chain::CID, id))
            }
        }
    }

    pub fn parent(self) -> Option<Parent<'a>> {
        match self {
            Self::Vdi(row) => Some(Parent::Vdi {
                identifiers: BTreeMap::from([(VDI_UUID, chain::parent_uuid(&row.layout)?)]),
            }),
            Self::Vhd(row) => {
                let layout = &row.layout;
                Some(Parent::Vhd {
                    identifiers: BTreeMap::from([(VHD_UUID, layout.parent_uuid.as_deref()?)]),
                    name: layout.parent_name.as_deref().unwrap_or_default(),
                    locators: &layout.parent_locators,
                })
            }
            Self::Vhdx(row) => vhdx::chain::parent_reference(&row.layout).map(Parent::Vhdx),
            Self::Vmdk(row) => {
                let links = row.links();
                (!links.parent_cid.is_empty()).then(|| Parent::Vmdk {
                    identifiers: BTreeMap::from([(vmdk::chain::CID, links.parent_cid.as_str())]),
                    name: &links.parent_hint,
                })
            }
        }
    }

    pub fn span_at(self, offset: u64, end: u64) -> (u64, Span) {
        match self {
            Self::Vdi(row) => {
                let layout = &row.layout;
                let block = offset / layout.block_size;
                let end =
                    offset + (layout.block_size - offset % layout.block_size).min(end - offset);
                let source = if layout.blocks.contains_key(&block) {
                    Span::Stored
                } else if layout.zero.contains(&block) {
                    Span::Zero
                } else {
                    Span::Absent
                };
                (end, source)
            }
            Self::Vhd(row) => {
                let (file, end) = row.layout.mapping_at(offset, end);
                (end, file.map_or(Span::Absent, |_| Span::Stored))
            }
            Self::Vhdx(row) => {
                let (length, state) = row.layout.guest_segment(offset, end);
                let source = match state {
                    vhdx::Segment::Stored(_) => Span::Stored,
                    vhdx::Segment::Zero => Span::Zero,
                    vhdx::Segment::Absent => Span::Absent,
                };
                (offset + length, source)
            }
            Self::Vmdk(row) => {
                use vmdk::chain::Block;
                let (next, block, _) = row.block_at(offset, end);
                let state = match block {
                    Block::Plain(_) | Block::Compressed => Span::Stored,
                    Block::Zero => Span::Zero,
                    Block::Absent => Span::Absent,
                    Block::Unknown => Span::Unavailable,
                };
                (next, state)
            }
        }
    }

    /// Reads a single stored segment identified by span_at from the acquisition.
    pub fn read_stored(
        self,
        source: &mut dyn ByteSource,
        offset: u64,
        out: &mut [u8],
    ) -> io::Result<()> {
        let end = offset
            .checked_add(out.len() as u64)
            .ok_or_else(super::overflow)?;
        match self {
            Self::Vdi(row) => row.read_guest(source, offset, out),
            Self::Vhd(row) => {
                let (file, _) = row.layout.mapping_at(offset, end);
                super::read_file(source, &row.map, file.ok_or_else(not_stored)?, out)
            }
            Self::Vhdx(row) => {
                let (_, vhdx::Segment::Stored(file)) = row.layout.guest_segment(offset, end) else {
                    return Err(not_stored());
                };
                row.read_replayed(source, file, out)
            }
            Self::Vmdk(row) => {
                use vmdk::chain::Block;
                let (_, block, within) = row.block_at(offset, end);
                let file = match block {
                    Block::Plain(file) => Some(file + within),
                    Block::Compressed => None,
                    _ => return Err(not_stored()),
                };
                row.read(source, offset, file, out)
            }
        }
    }

    pub fn host_ranges(self, offset: u64, len: u64) -> io::Result<Vec<(u64, Option<u64>)>> {
        match self {
            Self::Vdi(row) => row.host_ranges(offset, len),
            Self::Vhd(row) => row.host_ranges(offset, len),
            Self::Vhdx(row) => row.host_ranges(offset, len),
            Self::Vmdk(row) => row.host_ranges(offset, len),
        }
    }

    pub fn unconfirmed_bytes(self, offset: u64, len: u64) -> io::Result<u64> {
        match self {
            Self::Vdi(row) => row.unconfirmed_bytes(offset, len),
            Self::Vhd(row) => row.unconfirmed_bytes(offset, len),
            Self::Vhdx(row) => row.unconfirmed_bytes(offset, len),
            Self::Vmdk(row) => row.unconfirmed(offset, len),
        }
    }

    pub fn occupied_host_ranges(self) -> impl Iterator<Item = (u64, u64)> + 'a {
        let map = match self {
            Self::Vdi(row) => &row.map[..],
            Self::Vhd(row) => &row.map,
            Self::Vhdx(row) => &row.map,
            Self::Vmdk(row) => row.map(),
        };
        map.iter()
            .filter_map(|extent| Some((extent.host?, extent.length)))
    }
}

fn not_stored() -> io::Error {
    io::Error::other("backing disk span is not stored")
}

#[derive(Serialize)]
#[serde(untagged)]
pub enum Parent<'a> {
    Vdi {
        #[serde(rename = "match")]
        identifiers: BTreeMap<&'static str, &'a str>,
    },
    Vhd {
        #[serde(rename = "match")]
        identifiers: BTreeMap<&'static str, &'a str>,
        name: &'a str,
        locators: &'a [String],
    },
    Vhdx(vhdx::chain::ParentReference<'a>),
    Vmdk {
        #[serde(rename = "match")]
        identifiers: BTreeMap<&'static str, &'a str>,
        name: &'a str,
    },
}

impl<'a> Parent<'a> {
    pub fn matches_identifier(&self, key: &str, value: &str) -> bool {
        match self {
            Self::Vdi { identifiers }
            | Self::Vhd { identifiers, .. }
            | Self::Vmdk { identifiers, .. } => identifiers.get(key).is_some_and(|&id| id == value),
            Self::Vhdx(parent) => parent.matches_identifier(key, value),
        }
    }

    pub fn name(&self) -> Option<&'a str> {
        match self {
            Self::Vdi { .. } => None,
            Self::Vhd { name, .. } | Self::Vmdk { name, .. } => Some(name),
            Self::Vhdx(parent) => Some(parent.name()),
        }
    }
}
