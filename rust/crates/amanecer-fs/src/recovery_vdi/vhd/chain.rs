// SPDX-License-Identifier: GPL-3.0-or-later
//! Merge VHD layers by footer UUID or recorded parent file name.

use super::{reconstruct_with_parent, Footer, Layout, VhdRecovery, SECTOR};
use crate::{
    placement::HostHint,
    recovery_vdi::{
        chain::{attribution, find_guest_volumes, Attribution, ChainReport, LayerReport, Source},
        hint_repr, overflow, placement_rank, read_file, subtract, Extent, HostOptions, ParentGuest,
    },
};
use amanecer_io::{ByteSource, Format, Image};
use serde::Serialize;
use std::{
    cell::RefCell,
    collections::{BTreeMap, HashSet},
    io,
    ops::Range,
    path::Path,
};

const UUID: &str = "vhd_uuid";

pub struct Given {
    source: RefCell<Image>,
    pub(in crate::recovery_vdi) recovery: VhdRecovery,
    name: Option<String>,
}

impl Given {
    pub fn open(path: &Path) -> io::Result<Option<Self>> {
        let mut source = Image::open(path, Format::Raw)?;
        let map = vec![Extent {
            file: 0,
            length: source.len(),
            host: Some(0),
            source: "given-file",
            weight: 0.,
        }];
        let Some(footer_offset) = source.len().checked_sub(SECTOR) else {
            return Ok(None);
        };
        let mut bytes = [0; 512];
        source.read_at(footer_offset, &mut bytes)?;
        let footer = Footer::parse(bytes);
        let layout = if footer.fixed() {
            Layout::fixed(&footer)
        } else {
            Layout::parse_dynamic(&mut source, &map, None)
        };
        let layout = match layout {
            Ok(layout) => layout,
            Err(error) if super::super::uninterpretable(&error) => return Ok(None),
            Err(error) => return Err(error),
        };
        Ok(Some(Self {
            source: RefCell::new(source),
            recovery: VhdRecovery {
                header: 0,
                layout,
                map,
                fragments: Vec::new(),
                guest_volumes: Vec::new(),
                notes: Vec::new(),
                messages: Vec::new(),
                unconfirmed: Vec::new(),
            },
            name: path
                .file_name()
                .and_then(|name| name.to_str())
                .map(ToOwned::to_owned),
        }))
    }

    pub fn identifier(&self) -> &str {
        &self.recovery.layout.identifier
    }

    pub(in crate::recovery_vdi) fn read_guest(
        &self,
        offset: u64,
        out: &mut [u8],
    ) -> io::Result<()> {
        self.recovery
            .read_guest(&mut *self.source.borrow_mut(), offset, out)
    }
}

#[derive(Clone, Copy)]
pub struct Layer<'a> {
    pub label: &'a str,
    pub matched_by: &'static str,
    recovery: &'a VhdRecovery,
    given: Option<&'a Given>,
    hints: &'a [HostHint],
}

impl<'a> Layer<'a> {
    pub fn recovered(recovery: &'a VhdRecovery, label: &'a str, hints: &'a [HostHint]) -> Self {
        Self {
            label,
            matched_by: "top",
            recovery,
            given: None,
            hints,
        }
    }

    pub fn given(given: &'a Given, label: &'a str) -> Self {
        Self {
            label,
            matched_by: "top",
            recovery: &given.recovery,
            given: Some(given),
            hints: &[],
        }
    }

    fn matches(self, uuid: &str, name: &str) -> Option<&'static str> {
        if self.recovery.layout.identifier == uuid {
            return Some(UUID);
        }
        if !name.is_empty()
            && (self
                .given
                .and_then(|given| given.name.as_deref())
                .is_some_and(|given| given.to_lowercase() == name)
                || self
                    .hints
                    .iter()
                    .any(|hint| hint.name.to_lowercase() == name))
        {
            return Some("name");
        }
        None
    }

    fn read_file(
        &self,
        host: &mut (impl ByteSource + ?Sized),
        offset: u64,
        out: &mut [u8],
    ) -> io::Result<()> {
        if let Some(given) = self.given {
            read_file(
                &mut *given.source.borrow_mut(),
                &self.recovery.map,
                offset,
                out,
            )
        } else {
            read_file(host, &self.recovery.map, offset, out)
        }
    }
}

pub struct Chain<'a> {
    pub layers: Vec<Layer<'a>>,
}

impl<'a> Chain<'a> {
    pub fn build(top: Layer<'a>, pool: &[Layer<'a>]) -> Self {
        let mut layers = vec![top];
        let mut seen = HashSet::from([std::ptr::from_ref(top.recovery)]);
        let mut current = top;
        while let Some(uuid) = current.recovery.layout.parent_uuid.as_deref() {
            let name = current
                .recovery
                .layout
                .parent_name
                .as_deref()
                .and_then(|name| name.rsplit(['\\', '/']).next())
                .unwrap_or_default()
                .to_lowercase();
            let Some(candidate) = pool.iter().copied().find_map(|mut layer| {
                if seen.contains(&std::ptr::from_ref(layer.recovery)) {
                    return None;
                }
                layer.matched_by = layer.matches(uuid, &name)?;
                Some(layer)
            }) else {
                break;
            };
            layers.push(candidate);
            seen.insert(std::ptr::from_ref(candidate.recovery));
            current = candidate;
        }
        Self { layers }
    }

    pub fn len_bytes(&self) -> u64 {
        self.layers[0].recovery.layout.virtual_size
    }

    pub fn read_guest(
        &self,
        host: &mut (impl ByteSource + ?Sized),
        offset: u64,
        out: &mut [u8],
    ) -> io::Result<()> {
        let end = offset.checked_add(out.len() as u64).ok_or_else(overflow)?;
        for (span, source) in self.walk(offset..end) {
            let bytes = &mut out[(span.start - offset) as usize..(span.end - offset) as usize];
            if let Some((index, file)) = source {
                self.layers[index].read_file(host, file, bytes)?;
            } else {
                bytes.fill(0);
            }
        }
        Ok(())
    }

    pub fn host_ranges(&self, offset: u64, length: u64) -> io::Result<Vec<(u64, Option<u64>)>> {
        let end = offset.checked_add(length).ok_or_else(overflow)?;
        let mut result = Vec::new();
        for (span, source) in self.walk(offset..end) {
            let length = span.end - span.start;
            if let Some((index, _)) = source {
                result.extend(
                    self.layers[index]
                        .recovery
                        .host_ranges(span.start, length)?,
                );
            } else {
                result.push((length, None));
            }
        }
        Ok(result)
    }

    pub fn unconfirmed_bytes(&self, offset: u64, length: u64) -> io::Result<u64> {
        let end = offset.checked_add(length).ok_or_else(overflow)?;
        let mut total = 0;
        for (span, source) in self.walk(offset..end) {
            if let Some((index, _)) = source {
                total += self.layers[index]
                    .recovery
                    .unconfirmed_bytes(span.start, span.end - span.start)?;
            }
        }
        Ok(total)
    }

    pub fn report(
        &self,
        host: &mut impl ByteSource,
    ) -> io::Result<ChainReport<'a, ParentReference<'a>>> {
        let top = &self.layers[0].recovery.layout;
        let Attribution {
            counts,
            zeros,
            absent,
            runs,
        } = attribution(
            self.walk(0..top.virtual_size).map(|(span, source)| {
                (
                    span,
                    source.map_or(Source::Absent, |(index, _)| Source::Layer(index)),
                )
            }),
            self.layers.len(),
            |i| self.layers[i].label,
            top.block_size,
        );
        let mut notes = Vec::new();
        let last = self.layers.last().expect("a chain has a top layer");
        if last.recovery.layout.parent_uuid.is_some() {
            if self.layers.len() == 1 {
                notes.push("parent not found; unchanged blocks read as zeros".into());
            } else {
                notes.push(format!(
                    "chain ends at {}, which itself has a parent that was not found; blocks absent from every layer read as zeros",
                    hint_repr(last.label)
                ));
            }
        }
        let layers = self
            .layers
            .iter()
            .zip(counts)
            .map(|(layer, bytes_served)| {
                let layout = &layer.recovery.layout;
                LayerReport {
                    label: layer.label,
                    container: "vhd",
                    matched_by: layer.matched_by,
                    header_host_offset: layer.recovery.header,
                    bytes_served,
                    blocks_present_in_layer: layout.blocks.len(),
                    parent_reference: parent_reference(layout),
                    identifiers: BTreeMap::from([(UUID, layout.identifier.as_str())]),
                }
            })
            .collect();
        Ok(ChainReport {
            tool: "amanecer",
            container: "chain",
            virtual_size: top.virtual_size,
            block_unit: top.block_size,
            layers,
            bytes_explicit_zero: zeros,
            bytes_in_no_layer: absent,
            block_sources: runs,
            guest_ntfs_volumes: find_guest_volumes(&mut Guest { chain: self, host })?,
            notes,
        })
    }

    fn walk(
        &self,
        range: Range<u64>,
    ) -> impl Iterator<Item = (Range<u64>, Option<(usize, u64)>)> + '_ {
        let mut pos = range.start;
        std::iter::from_fn(move || {
            if pos >= range.end {
                return None;
            }
            let start = pos;
            let mut end = range.end;
            for (index, layer) in self.layers.iter().enumerate() {
                let (file, limit) = layer.recovery.layout.mapping_at(pos, end);
                end = limit;
                if let Some(file) = file {
                    pos = end;
                    return Some((start..pos, Some((index, file))));
                }
            }
            pos = end;
            Some((start..pos, None))
        })
    }

    pub fn reassemble_child(
        &self,
        host: &mut impl ByteSource,
        options: HostOptions<'_>,
    ) -> io::Result<Option<VhdRecovery>> {
        if self.layers.len() < 2 {
            return Ok(None);
        }
        let below = Self {
            layers: self.layers[1..].to_vec(),
        };
        let mut excluded: Vec<_> = below
            .layers
            .iter()
            .filter(|layer| layer.given.is_none())
            .flat_map(|layer| &layer.recovery.map)
            .filter_map(|row| row.host.map(|host| (host, row.length)))
            .collect();
        excluded.sort_unstable();
        let free = subtract(options.free, &excluded)?;
        let original = self.layers[0].recovery;
        let rebuilt = reconstruct_with_parent(
            host,
            original.header,
            HostOptions {
                free: &free,
                ..options
            },
            Some(&below),
            &excluded,
        )?;
        Ok(
            (placement_rank(&rebuilt, &excluded) >= placement_rank(original, &excluded))
                .then_some(rebuilt),
        )
    }
}

impl ParentGuest for Chain<'_> {
    fn read(&self, host: &mut dyn ByteSource, offset: u64, out: &mut [u8]) -> io::Result<()> {
        self.read_guest(host, offset, out)
    }
}

struct Guest<'a, 'b, T> {
    chain: &'a Chain<'b>,
    host: &'a mut T,
}

impl<T: ByteSource> ByteSource for Guest<'_, '_, T> {
    fn len(&self) -> u64 {
        self.chain.len_bytes()
    }

    fn read_at(&mut self, offset: u64, out: &mut [u8]) -> io::Result<()> {
        self.chain.read_guest(self.host, offset, out)
    }
}

#[derive(Serialize)]
pub struct ParentReference<'a> {
    #[serde(rename = "match")]
    identifiers: BTreeMap<&'static str, &'a str>,
    name: &'a str,
    locators: &'a [String],
}

fn parent_reference(layout: &Layout) -> Option<ParentReference<'_>> {
    Some(ParentReference {
        identifiers: BTreeMap::from([(UUID, layout.parent_uuid.as_deref()?)]),
        name: layout.parent_name.as_deref().unwrap_or_default(),
        locators: &layout.parent_locators,
    })
}
