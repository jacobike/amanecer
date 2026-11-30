// SPDX-License-Identifier: GPL-3.0-or-later
//! Recover QCOW2 through the shared host placement and NTFS anchor engine.

use super::{
    evidence::Anchor, read_file, reconstruct_known, subtract, Extent, HostOptions, ParentGuest,
    PlainLayout, Recovery,
};
use amanecer_io::{
    luks::Secret, mapped::Source, qcow2_snapshot_l1_check, read_qcow2_recovery, ByteSource,
    Qcow2RecoveryCipher, Qcow2RecoveryInfo, Qcow2SnapshotDirectory,
};
use std::{
    cell::RefCell,
    collections::{BTreeMap, BTreeSet},
    io,
};

struct ContainerFile<'a, S: ByteSource> {
    source: &'a mut S,
    map: &'a [Extent],
}

impl<S: ByteSource> ByteSource for ContainerFile<'_, S> {
    fn len(&self) -> u64 {
        self.source.len()
    }

    fn read_at(&mut self, offset: u64, data: &mut [u8]) -> io::Result<()> {
        read_file(self.source, self.map, offset, data)
    }
}

struct Layout<'a> {
    info: RefCell<Qcow2RecoveryInfo>,
    view: View<'a>,
    blocks: BTreeMap<u64, u64>,
    size: u64,
    cluster: u64,
    file_size: u64,
    metadata_end: u64,
    warnings: Vec<String>,
}

impl<'a> Layout<'a> {
    fn parse_with_key(
        source: &mut impl ByteSource,
        map: &[Extent],
        view: View<'a>,
    ) -> io::Result<Self> {
        let mut file = ContainerFile { source, map };
        let mut info = read_qcow2_recovery(&mut file, view.snapshot)?;
        if let Some(secret) = view.secret.filter(|_| info.encryption.is_some()) {
            info.unlock(&mut file, secret)?;
        }
        Ok(Self {
            blocks: info
                .stored
                .iter()
                .map(|&(block, file, _)| (block, file))
                .collect(),
            size: info.size,
            cluster: info.cluster_size,
            file_size: info.file_size,
            metadata_end: info.metadata_end,
            warnings: info.warnings.clone(),
            info: RefCell::new(info),
            view,
        })
    }

    fn refresh_tables(
        &mut self,
        source: &mut impl ByteSource,
        map: &[Extent],
        notes: &mut Vec<String>,
    ) -> bool {
        let (unread, pending, locked, provisional) = {
            let info = self.info.borrow();
            (
                info.unread_l2,
                info.pending_snapshot_tables(),
                self.view.secret.is_some()
                    && info.encryption.is_some()
                    && info.recovery_cipher().is_none(),
                self.view.snapshot.is_some() && info.selected.is_none(),
            )
        };
        if unread == 0 && pending == 0 && !locked {
            return false;
        }
        let Ok(mut updated) = Self::parse_with_key(source, map, self.view) else {
            return false;
        };
        let improved = {
            let info = updated.info.get_mut();
            info.unread_l2 < unread
                || info.pending_snapshot_tables() < pending
                || (provisional && info.selected.is_some())
                || (locked && info.recovery_cipher().is_some())
        };
        if (updated.size != self.size && !provisional)
            || updated.cluster != self.cluster
            || !improved
            || updated.file_size > source.len().max(self.file_size)
        {
            return false;
        }
        updated.file_size = updated.file_size.max(self.file_size);
        updated.info.get_mut().file_size = updated.file_size;
        notes.retain(|note| !self.warnings.contains(note) || updated.warnings.contains(note));
        for note in &updated.warnings {
            if !notes.contains(note) {
                notes.push(note.clone());
            }
        }
        *self = updated;
        true
    }
}

impl PlainLayout for Layout<'_> {
    const FORMAT: &'static str = "qcow2";

    fn parse(source: &mut impl ByteSource, map: &[Extent], _: bool) -> io::Result<Self> {
        Self::parse_with_key(source, map, View::default())
    }

    fn virtual_size(&self) -> u64 {
        self.size
    }

    fn block_size(&self) -> u64 {
        self.cluster
    }

    fn file_size(&self) -> u64 {
        self.file_size
    }

    fn metadata_end(&self) -> u64 {
        self.metadata_end
    }

    fn blocks(&self) -> &BTreeMap<u64, u64> {
        &self.blocks
    }

    fn warnings(&self) -> &[String] {
        &self.warnings
    }

    fn file_offset(&self, offset: u64) -> Option<u64> {
        match self
            .info
            .borrow()
            .span_at(offset, offset.saturating_add(1))
            .1
        {
            Some(Source::Container(file)) => Some(file),
            _ => None,
        }
    }

    fn needs_table(&self, gap: &std::ops::Range<u64>) -> bool {
        let info = self.info.borrow();
        info.unread_l2_offsets
            .iter()
            .any(|&offset| offset < gap.end && gap.start < offset.saturating_add(self.cluster))
            || info
                .crypto_header_extent()
                .is_some_and(|extent| extent.start < gap.end && gap.start < extent.end)
            || info
                .snapshot_metadata_ranges()
                .any(|extent| extent.start < gap.end && gap.start < extent.end)
    }

    fn structural_anchors(&self) -> Vec<Anchor> {
        let info = self.info.borrow();
        let tables = info
            .unread_l2_offsets
            .iter()
            .map(|&offset| Anchor::qcow2_l2(offset, self.cluster, info.extended_l2));
        let clusters = info.stored.iter().filter_map(|&(block, _, _)| {
            let (offset, length) = info.compressed_extent(block)?;
            let required = self
                .size
                .saturating_sub(block.saturating_mul(self.cluster))
                .min(self.cluster);
            Some(Anchor::qcow2_compressed(
                offset,
                length,
                info.compression,
                self.cluster,
                required,
            ))
        });
        clusters
            .chain(info.unread_snapshot_directory.map(Anchor::qcow2_snapshots))
            .chain(
                info.unread_snapshot_l1
                    .map(|(file, count)| Anchor::qcow2_snapshot_l1(file, count, self.cluster)),
            )
            .chain(tables)
            .collect()
    }

    fn refresh(&mut self, source: &mut impl ByteSource, map: &[Extent], notes: &mut Vec<String>) {
        self.refresh_tables(source, map, notes);
    }

    fn refresh_after_placement(
        &mut self,
        source: &mut impl ByteSource,
        map: &[Extent],
        notes: &mut Vec<String>,
        messages: &mut Vec<String>,
    ) {
        if self.refresh_tables(source, map, notes) {
            messages.push(format!(
                "block tables re-read: {} blocks known",
                self.blocks.len()
            ));
        }
    }

    fn begin_guest_evidence(&self) {
        // Each evidence pass may be reading a different host placement.
        self.info.borrow_mut().clear_compressed_cache();
    }

    fn guest_anchor_cipher(&self) -> Option<Qcow2RecoveryCipher> {
        self.info.borrow().recovery_cipher().cloned()
    }

    fn read_guest(
        &self,
        source: &mut impl ByteSource,
        map: &[Extent],
        parent: Option<&dyn ParentGuest>,
        offset: u64,
        data: &mut [u8],
    ) -> io::Result<()> {
        let mut info = self.info.borrow_mut();
        let Some(parent) = parent else {
            return info.read(&mut ContainerFile { source, map }, None, offset, data);
        };
        let size = self.size.saturating_sub(offset).min(data.len() as u64) as usize;
        data[size..].fill(0);
        let end = offset + size as u64;
        let mut at = offset;
        while at < end {
            let (next, origin) = info.span_at(at, end);
            let bytes = &mut data[(at - offset) as usize..(next - offset) as usize];
            if matches!(origin, Some(Source::Parent(_))) {
                parent.read(source, at, bytes)?;
            } else {
                info.read(&mut ContainerFile { source, map }, None, at, bytes)?;
            }
            at = next;
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Default)]
pub struct View<'a> {
    pub secret: Option<&'a Secret>,
    pub snapshot: Option<&'a str>,
}

/// The file placement and parsed QCOW2 view for an active or saved disk.
pub struct Placed {
    pub info: Qcow2RecoveryInfo,
    pub placement: Recovery<()>,
    pub readable_compressed: BTreeSet<u64>,
}

fn locate_snapshot_table(
    source: &mut impl ByteSource,
    header: u64,
    options: &HostOptions<'_>,
) -> io::Result<Vec<Extent>> {
    let Some(directory) = Qcow2SnapshotDirectory::from_host(source, header)? else {
        return Ok(Vec::new());
    };
    let mut sector = [0; 4096];
    let limit = source.evidence_end();
    if let Some(at) = header.checked_add(directory.offset) {
        source.read_at(at, &mut sector)?;
        if directory.check(&sector) == Some(true) {
            return Ok(Vec::new());
        }
    }
    let cluster = options.cluster;
    if cluster == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid snapshot scan alignment",
        ));
    }
    let ranges = if options.free.is_empty() {
        &[(0, limit)][..]
    } else {
        options.free
    };
    let mut examined = 0u64;
    let mut found = None;
    for &(start, length) in ranges {
        let end = start.saturating_add(length).min(limit);
        let mut at = start.div_ceil(cluster).saturating_mul(cluster);
        while end.saturating_sub(at) >= sector.len() as u64 && examined < 1 << 31 {
            source.read_at(at, &mut sector[..64])?;
            if sector[..8] != [0; 8] && sector[8..12] != [0; 4] {
                source.read_at(at, &mut sector)?;
                if directory.check(&sector) == Some(true) && found.replace(at).is_some() {
                    return Ok(Vec::new());
                }
            }
            at = at.saturating_add(cluster);
            examined = examined.saturating_add(cluster);
        }
    }
    let Some(host) = found else {
        return Ok(Vec::new());
    };
    let located = |file, length, host| Extent {
        file,
        length,
        host: Some(host),
        source: "located",
        weight: 0.,
    };
    let read_limit = (1u64 << 20)
        .min(limit - host)
        .min(u64::MAX - directory.offset);
    let directory_map = [located(directory.offset, read_limit, host)];
    let (snapshots, end) = directory.read(&mut ContainerFile {
        source,
        map: &directory_map,
    })?;
    let mut known = vec![located(
        directory.offset,
        end.saturating_sub(directory.offset).max(512),
        host,
    )];
    for view in snapshots {
        let Some(at) =
            u64::try_from(i128::from(host) + i128::from(view.l1) - i128::from(directory.offset))
                .ok()
        else {
            continue;
        };
        if view.count == 0 || view.count > 1 << 22 || view.count * 8 > limit.saturating_sub(at) {
            continue;
        }
        let mut table = vec![0; (view.count * 8) as usize];
        source.read_at(at, &mut table)?;
        if qcow2_snapshot_l1_check(&table, directory.cluster) == Some(true) {
            known.push(located(view.l1, view.count * 8, at));
        }
    }
    Ok(known)
}

pub fn reconstruct(
    source: &mut impl ByteSource,
    header: u64,
    options: HostOptions<'_>,
    view: View<'_>,
) -> io::Result<Placed> {
    reconstruct_with_parent(source, header, options, view, None, &[])
}

pub fn reconstruct_with_parent(
    source: &mut impl ByteSource,
    header: u64,
    options: HostOptions<'_>,
    view: View<'_>,
    parent: Option<&dyn ParentGuest>,
    exclude: &[(u64, u64)],
) -> io::Result<Placed> {
    let known = if view.snapshot.is_some() {
        locate_snapshot_table(source, header, &options)?
    } else {
        Vec::new()
    };
    let free = if exclude.is_empty() {
        None
    } else {
        Some(subtract(options.free, exclude)?)
    };
    let recovery = reconstruct_known(
        source,
        header,
        HostOptions {
            free: free.as_deref().unwrap_or(options.free),
            ..options
        },
        parent,
        exclude,
        (&known, |source, map, _| {
            Layout::parse_with_key(source, map, view)
        }),
        false,
    )?;
    let mut info = recovery.layout.info.into_inner();
    let mut readable_compressed = BTreeSet::new();
    info.clear_compressed_cache();
    let compressed: Vec<_> = info
        .stored
        .iter()
        .filter_map(|&(block, _, _)| Some((block, info.compressed_extent(block)?)))
        .collect();
    let mut file = ContainerFile {
        source,
        map: &recovery.map,
    };
    for (block, (offset, length)) in compressed {
        let end = offset.checked_add(length).ok_or_else(super::overflow)?;
        if super::file_ranges(&recovery.map, offset, end).all(|(_, host)| host.is_some())
            && info.check_compressed(&mut file, block)?
        {
            readable_compressed.insert(block);
        }
    }
    Ok(Placed {
        info,
        readable_compressed,
        placement: Recovery {
            header: recovery.header,
            layout: (),
            fragments: recovery.fragments,
            guest_volumes: recovery.guest_volumes,
            notes: recovery.notes,
            messages: recovery.messages,
            unconfirmed: recovery.unconfirmed,
            map: recovery.map,
        },
    })
}
