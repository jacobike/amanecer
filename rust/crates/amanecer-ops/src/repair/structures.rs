// SPDX-License-Identifier: GPL-3.0-or-later
//! Rebuild VHDX structures around surviving metadata and recovered BAT slots.

use amanecer_io::{
    vhdx_repair::{self, Examination},
    ByteSource,
};
use serde::Serialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::File,
    io::{self, Seek, SeekFrom, Write},
    path::Path,
};

const MIB: u64 = 1 << 20;
const HEADERS: [u64; 2] = [64 << 10, 128 << 10];
const REGIONS: [u64; 2] = [192 << 10, 256 << 10];

#[derive(Serialize)]
struct Sources {
    file_parameters: &'static str,
    virtual_disk_size: &'static str,
    logical_sector: &'static str,
    physical_sector: &'static str,
    page83: &'static str,
    parent_locator: &'static str,
}

#[derive(Serialize)]
struct BlockSizeConflict {
    metadata: u32,
    bat: u64,
}

#[derive(Serialize)]
pub struct Plan {
    #[serde(skip_serializing_if = "Option::is_none")]
    block_size_conflict: Option<BlockSizeConflict>,
    #[serde(skip_serializing_if = "Option::is_none")]
    parent_locator: Option<&'static str>,
    log: &'static str,
    #[serde(rename = "metadata_offset", skip_serializing_if = "Option::is_none")]
    new_metadata_offset: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file_identifier: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub headers: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub region_tables: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub metadata: Option<&'static str>,
    metadata_sources: Sources,
    block_size: u64,
    virtual_size: u64,
    logical_sector: u64,
    physical_sector: u32,
    bat_offset: u64,
    bat_length: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    metadata_offset: Option<u64>,
    log_offset: u64,
    log_length: u32,
    differencing: bool,
    #[serde(skip)]
    patches: Vec<(u64, Vec<u8>)>,
}

/// What survives gives no container that could be written: the caller reports this and goes on.
fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::Unsupported,
        "the surviving structures leave no valid block size, disk size or header sequence",
    )
}

fn le32(data: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(
        data[offset..offset + 4]
            .try_into()
            .expect("validated field"),
    )
}

fn le64(data: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(
        data[offset..offset + 8]
            .try_into()
            .expect("validated field"),
    )
}

impl Plan {
    pub fn prepare<S: ByteSource>(
        source: &mut S,
        ex: &Examination,
        restored: &BTreeMap<u64, u64>,
        mut guest: impl FnMut(&mut S, u64, &mut [u8]) -> io::Result<()>,
    ) -> io::Result<Self> {
        // The file parameters hold the block size in 32 bits (which also keeps the chunk ratio
        // above zero).
        let block_size = ex
            .block_size
            .filter(|&size| u32::try_from(size).is_ok())
            .ok_or_else(invalid)?;
        let (bat_offset, original_bat_length) =
            ex.bat_offset.zip(ex.bat_length).ok_or_else(invalid)?;
        let mut meta = vec![0; MIB as usize];
        if let Some(offset) = ex.metadata_offset {
            source.read_at(offset, &mut meta)?;
        }
        let items = vhdx_repair::rebuild::read_items(&meta);
        let (stored_block, flags) = items.parameters.unwrap_or((block_size as u32, 0));
        let differencing = flags & 2 != 0
            || ex
                .entries
                .iter()
                .any(|&(_, entry, ok)| ok && entry & 7 == 7);
        let parent_locator = (differencing && items.locator.is_none()).then_some(
            "differencing disk whose parent locator did not survive: written without one",
        );
        let block_size_conflict =
            (u64::from(stored_block) != block_size).then_some(BlockSizeConflict {
                metadata: stored_block,
                bat: block_size,
            });
        let mut read_guest = |offset, bytes: &mut [u8]| guest(source, offset, bytes);
        let mut gpt_at_four_k = [0; 8];
        // A sector size other than 512 or 4096 did not survive (the examination assumes 512 too).
        let stored_sector = items
            .logical_sector
            .filter(|sector| matches!(sector, 512 | 4096));
        let (logical, logical_source) = if let Some(sector) = stored_sector {
            (sector, "surviving metadata item")
        } else {
            read_guest(4096, &mut gpt_at_four_k)?;
            if gpt_at_four_k == *b"EFI PART" {
                (4096, "guest GPT at byte 4096")
            } else {
                (512, "default 512")
            }
        };
        let physical = items.physical_sector.unwrap_or(4096);
        let last = ex
            .entries
            .iter()
            .rev()
            .find(|&&(_, entry, ok)| ok && matches!(entry & 7, 6 | 7))
            .map(|&(index, _, _)| index + 1);
        let stored_size = items
            .virtual_size
            .filter(|size| (1..=vhdx_repair::MAX_VIRTUAL_SIZE).contains(size));
        let (virtual_size, size_source) = if let Some(size) = stored_size {
            (size, "surviving metadata item")
        } else {
            let (size, label) = infer_size(&mut read_guest, last.unwrap_or(0) * block_size)?;
            (
                size.max(last.map_or(0, |index| (index - 1) * block_size + 1)),
                label,
            )
        };
        let logical_sector = u64::from(logical);
        let virtual_size = virtual_size
            .checked_next_multiple_of(logical_sector)
            .filter(|&size| size > 0)
            .ok_or_else(invalid)?;
        let payload_blocks = virtual_size.div_ceil(block_size);
        let ratio = (1 << 23) * logical_sector / block_size;
        let entry_count = if differencing {
            payload_blocks
                .div_ceil(ratio)
                .checked_mul(ratio + 1)
                .ok_or_else(invalid)?
        } else {
            payload_blocks + (payload_blocks - 1) / ratio
        };
        let bat_length = original_bat_length.max(
            entry_count
                .checked_mul(8)
                .and_then(|size| size.checked_next_multiple_of(MIB))
                .ok_or_else(invalid)?,
        );
        let bat_region_length = u32::try_from(bat_length).map_err(|_| invalid())?;
        // Nothing new may be written over a payload block a BAT entry names.
        let payload: Vec<_> = ex
            .known
            .values()
            .chain(restored.values())
            .map(|&start| (start, block_size))
            .collect();
        let mut headers = [[0; 80]; 2];
        for (header, offset) in headers.iter_mut().zip(HEADERS) {
            source.read_at(offset, header)?;
            if !header.starts_with(b"head") {
                header.fill(0);
            }
        }
        let valid = [ex.findings[1].ok, ex.findings[2].ok];
        let selection = match valid {
            [true, true] if le64(&headers[1], 8) > le64(&headers[0], 8) => Some(&headers[1]),
            [true, _] => Some(&headers[0]),
            [false, true] => Some(&headers[1]),
            [false, false] => None,
        };
        let mut patches = Vec::new();
        if !ex.findings[0].ok {
            patches.push((0, vhdx_repair::rebuild::identifier("amanecer repair")));
        }
        let (log_offset, log_length, log, sequence, data_write) = if let Some(header) = selection {
            (
                le64(header, 72),
                le32(header, 68),
                "from the surviving header",
                le64(header, 8),
                header[32..48].try_into().expect("data write GUID"),
            )
        } else {
            let mut used = vec![(bat_offset, bat_length)];
            if let Some(offset) = ex.metadata_offset {
                used.push((offset, MIB));
            }
            let mut log = None;
            // A damaged header may still name its log sanely.
            for header in &headers {
                let offset = le64(header, 72);
                let length = le32(header, 68);
                if offset != 0
                    && offset.is_multiple_of(MIB)
                    && u64::from(length).is_multiple_of(MIB)
                    && (1..=64 * MIB).contains(&u64::from(length))
                    && offset
                        .checked_add(length.into())
                        .is_some_and(|end| end <= source.len())
                    && !occupied(&used, offset, length.into())
                    && !occupied(&payload, offset, length.into())
                {
                    log = Some((offset, length));
                }
            }
            let (offset, length) = log.unwrap_or_else(|| {
                used.extend_from_slice(&payload);
                (free_slot(&mut used), MIB as u32)
            });
            let description = if headers.iter().any(|header| le64(header, 72) == offset) {
                "damaged header's log fields"
            } else {
                "free slot"
            };
            (offset, length, description, 0, uuid()?)
        };
        let metadata_offset = match ex.metadata_offset {
            Some(offset) => offset,
            None => {
                let mut used = payload.clone();
                used.extend([(bat_offset, bat_length), (log_offset, log_length.into())]);
                free_slot(&mut used)
            }
        };
        let mut header_change = None;
        if !valid.iter().all(|valid| *valid) {
            let first = sequence
                .checked_add(1)
                .filter(|&value| value != u64::MAX)
                .ok_or_else(invalid)?;
            let file_write = uuid()?;
            for (index, offset) in HEADERS.into_iter().enumerate() {
                patches.push((
                    offset,
                    vhdx_repair::rebuild::header(
                        first + index as u64,
                        file_write,
                        data_write,
                        log_offset,
                        log_length,
                    ),
                ));
            }
            header_change = Some(if selection.is_some() {
                "rebuilt from the surviving header"
            } else {
                "rebuilt (none survived)"
            });
            if selection.is_none() {
                patches.push((log_offset, vec![0; log_length as usize]));
            }
        }
        let mut region_change = None;
        let valid = [ex.findings[3].ok, ex.findings[4].ok];
        if !valid.iter().all(|valid| *valid) {
            for offset in REGIONS {
                patches.push((
                    offset,
                    vhdx_repair::rebuild::region_table(
                        (bat_offset, bat_region_length),
                        (metadata_offset, MIB as u32),
                    ),
                ));
            }
            region_change = Some(if valid.iter().any(|valid| *valid) {
                "rebuilt from the other copy"
            } else {
                "rebuilt from the located BAT and metadata"
            });
        }
        let surviving = "surviving metadata item";
        let rebuild_meta = !meta.starts_with(b"metadata")
            || items.parameters.is_none()
            || stored_size.is_none()
            || stored_sector.is_none()
            || items.physical_sector.is_none()
            || items.page83.is_none();
        if rebuild_meta {
            let generated;
            let page83 = match items.page83 {
                Some(value) => value,
                None => {
                    generated = uuid()?;
                    &generated
                }
            };
            let bytes = vhdx_repair::rebuild::metadata_region(vhdx_repair::rebuild::Metadata {
                block_size: block_size as u32,
                leave_allocated: flags & 1 != 0,
                has_parent: differencing,
                virtual_size,
                logical_sector: logical,
                physical_sector: physical,
                page83,
                locator: items.locator,
            })
            .ok_or_else(invalid)?;
            patches.push((metadata_offset, bytes));
        }
        Ok(Self {
            block_size_conflict,
            parent_locator,
            log,
            new_metadata_offset: ex.metadata_offset.is_none().then_some(metadata_offset),
            file_identifier: (!ex.findings[0].ok).then_some("rewritten"),
            headers: header_change,
            region_tables: region_change,
            metadata: rebuild_meta.then_some("rebuilt"),
            metadata_sources: Sources {
                file_parameters: if items.parameters.is_some() {
                    surviving
                } else {
                    "block size from BAT offset spacing"
                },
                virtual_disk_size: size_source,
                logical_sector: logical_source,
                physical_sector: if items.physical_sector.is_some() {
                    surviving
                } else {
                    "default 4096"
                },
                page83: if items.page83.is_some() {
                    surviving
                } else {
                    "new GUID"
                },
                parent_locator: if items.locator.is_some() {
                    surviving
                } else {
                    "none"
                },
            },
            block_size,
            virtual_size,
            logical_sector,
            physical_sector: physical,
            bat_offset,
            bat_length,
            metadata_offset: ex.metadata_offset.map(|_| metadata_offset),
            log_offset,
            log_length,
            differencing,
            patches,
        })
    }

    pub fn write(
        &self,
        source: &mut impl ByteSource,
        target: &Path,
        bat: &BTreeMap<u64, u64>,
        unknown: &BTreeSet<u64>,
    ) -> io::Result<()> {
        let mut destination = File::create_new(target)?;
        let mut buf = vec![0; 4 * MIB as usize];
        for offset in (0..source.len()).step_by(buf.len()) {
            let length = (source.len() - offset).min(buf.len() as u64) as usize;
            source.read_at(offset, &mut buf[..length])?;
            destination.write_all(&buf[..length])?;
        }
        for (offset, bytes) in &self.patches {
            destination.seek(SeekFrom::Start(*offset))?;
            destination.write_all(bytes)?;
        }
        let ratio = (1 << 23) * self.logical_sector / self.block_size;
        for &index in unknown {
            let offset = self.bat_offset + 8 * (index + index / ratio);
            destination.seek(SeekFrom::Start(offset))?;
            let value = bat.get(&index).map_or(0, |&host| host | 6);
            destination.write_all(&value.to_le_bytes())?;
        }
        destination.sync_all()
    }
}

fn infer_size(
    read: &mut impl FnMut(u64, &mut [u8]) -> io::Result<()>,
    bat_bound: u64,
) -> io::Result<(u64, &'static str)> {
    // A size no 64-bit field can hold is no size: the container is then not written.
    let bounded = |size: Option<u64>| size.ok_or_else(invalid);
    let mut gpt = [0; 92];
    for (sector, label) in [
        (512, "GPT backup header LBA (512-byte sectors)"),
        (4096, "GPT backup header LBA (4096-byte sectors)"),
    ] {
        read(sector, &mut gpt)?;
        if gpt.starts_with(b"EFI PART") && le64(&gpt, 32) != 0 {
            let lba = le64(&gpt, 32);
            let size = bounded(
                lba.checked_add(1)
                    .and_then(|count| count.checked_mul(sector)),
            )?;
            return Ok((size, label));
        }
    }
    let mut boot = [0; 512];
    read(0, &mut boot)?;
    if boot[3..11] == *b"NTFS    " {
        let sectors = le64(&boot, 40);
        let size = bounded(
            sectors
                .checked_add(1)
                .and_then(|count| count.checked_mul(512)),
        )?;
        return Ok((size, "NTFS volume size + backup boot sector"));
    }
    let mut ext = [0; 1024];
    read(1024, &mut ext)?;
    if ext[56..58] == *b"\x53\xef" {
        let high = if le32(&ext, 0x60) & 0x80 != 0 {
            u64::from(le32(&ext, 0x150))
        } else {
            0
        };
        let blocks = (high << 32) | u64::from(le32(&ext, 4));
        let shift = le32(&ext, 24);
        let block = (shift <= 53).then(|| 1024u64 << shift);
        let size = if blocks == 0 {
            Some(0)
        } else {
            block.and_then(|block| blocks.checked_mul(block))
        };
        return Ok((bounded(size)?, "ext superblock block count"));
    }
    if boot.starts_with(b"XFSB") {
        let block = u64::from(u32::from_be_bytes(
            boot[4..8].try_into().expect("XFS block size"),
        ));
        let blocks = u64::from_be_bytes(boot[8..16].try_into().expect("XFS block count"));
        return Ok((bounded(blocks.checked_mul(block))?, "XFS data blocks"));
    }
    if boot[510..512] == *b"\x55\xaa" {
        let max = boot[446..510]
            .as_chunks::<16>()
            .0
            .iter()
            .filter(|entry| entry[4] != 0 && le32(*entry, 12) != 0)
            .map(|entry| (u64::from(le32(entry, 8)) + u64::from(le32(entry, 12))) * 512)
            .max();
        if let Some(end) = max {
            return Ok((end, "MBR last partition end (a lower bound)"));
        }
    }
    Ok((bat_bound, "BAT: last present block"))
}

/// The first 1 MiB-aligned 1 MiB slot from 1 MiB on that nothing in `used` holds. It may lie
/// past the end of the file, which then grows.
fn free_slot(used: &mut [(u64, u64)]) -> u64 {
    used.sort_unstable();
    let mut slot = MIB;
    for &(start, length) in used.iter() {
        let end = start.saturating_add(length);
        if start >= slot.saturating_add(MIB) {
            break;
        }
        if end > slot {
            slot = end.div_ceil(MIB).saturating_mul(MIB);
        }
    }
    slot
}

fn occupied(known: &[(u64, u64)], offset: u64, length: u64) -> bool {
    known.iter().any(|&(start, size)| {
        start < offset.saturating_add(length) && offset < start.saturating_add(size)
    })
}

fn uuid() -> io::Result<[u8; 16]> {
    let mut bytes = [0; 16];
    getrandom::getrandom(&mut bytes).map_err(|error| io::Error::other(error.to_string()))?;
    // Version 4 and RFC 4122 variant, encoded as a VHDX little-endian GUID.
    bytes[7] = bytes[7] & 0x0f | 0x40;
    bytes[8] = bytes[8] & 0x3f | 0x80;
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use amanecer_io::vhdx_repair::rebuild;

    struct Disk(Vec<u8>);

    impl ByteSource for Disk {
        fn len(&self) -> u64 {
            self.0.len() as u64
        }

        fn read_at(&mut self, offset: u64, out: &mut [u8]) -> io::Result<()> {
            out.fill(0);
            let start = (offset as usize).min(self.0.len());
            let end = start.saturating_add(out.len()).min(self.0.len());
            out[..end - start].copy_from_slice(&self.0[start..end]);
            Ok(())
        }
    }

    /// A file with only a BAT at `bat` and four 1 MiB payload blocks from `payload` on.
    fn bare(bat: u64, payload: u64) -> Disk {
        let mut file = vec![0; (payload + 4 * MIB) as usize];
        for block in 0..4u64 {
            let entry = (payload + block * MIB) | 6;
            let at = (bat + block * 8) as usize;
            file[at..at + 8].copy_from_slice(&entry.to_le_bytes());
            file[(payload + block * MIB) as usize] = 0xa0 + block as u8;
        }
        Disk(file)
    }

    fn examine(disk: &mut Disk) -> Examination {
        let size = disk.len();
        vhdx_repair::examine(size, &mut |offset, bytes| disk.read_at(offset, bytes)).unwrap()
    }

    fn plan(disk: &mut Disk, ex: &Examination) -> io::Result<Plan> {
        // The guest holds nothing that names a disk size.
        Plan::prepare(disk, ex, &BTreeMap::new(), |_, _, bytes| {
            bytes.fill(0);
            Ok(())
        })
    }

    #[test]
    fn a_free_slot_avoids_structures_and_payload_and_may_pass_the_end_of_the_file() {
        assert_eq!(free_slot(&mut []), MIB);
        assert_eq!(free_slot(&mut [(4 * MIB, MIB), (MIB, MIB)]), 2 * MIB);
        assert_eq!(
            free_slot(&mut [(2 * MIB, 2 * MIB), (MIB, MIB), (4 * MIB, 8 * MIB)]),
            12 * MIB
        );
        // Ranges that are not aligned, or empty.
        assert_eq!(free_slot(&mut [(MIB + 5, 1)]), 2 * MIB);
        assert_eq!(free_slot(&mut [(MIB, 0), (2 * MIB, 0)]), MIB);
        assert_eq!(free_slot(&mut [(0, 3 * MIB - 1)]), 3 * MIB);
    }

    #[test]
    fn the_disk_size_is_read_from_ext_and_xfs_guests_too() {
        let mut ext = vec![0; 4096];
        ext[1024 + 56..1024 + 58].copy_from_slice(b"\x53\xef");
        ext[1024 + 4..1024 + 8].copy_from_slice(&1000u32.to_le_bytes());
        ext[1024 + 24..1024 + 28].copy_from_slice(&2u32.to_le_bytes());
        let read = |image: Vec<u8>| {
            move |offset: u64, bytes: &mut [u8]| {
                bytes.fill(0);
                let start = (offset as usize).min(image.len());
                let end = (start + bytes.len()).min(image.len());
                bytes[..end - start].copy_from_slice(&image[start..end]);
                Ok(())
            }
        };
        assert_eq!(
            infer_size(&mut read(ext.clone()), 7).unwrap(),
            (4_096_000, "ext superblock block count")
        );
        // A block size exponent no disk has: no size, and no panic.
        ext[1024 + 24..1024 + 28].copy_from_slice(&u32::MAX.to_le_bytes());
        let error = infer_size(&mut read(ext), 7).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::Unsupported);
        let mut xfs = vec![0; 4096];
        xfs[..4].copy_from_slice(b"XFSB");
        xfs[4..8].copy_from_slice(&4096u32.to_be_bytes());
        xfs[8..16].copy_from_slice(&300u64.to_be_bytes());
        assert_eq!(
            infer_size(&mut read(xfs), 7).unwrap(),
            (300 * 4096, "XFS data blocks")
        );
        assert_eq!(
            infer_size(&mut read(vec![0; 4096]), 7).unwrap(),
            (7, "BAT: last present block")
        );
        let mut gpt = vec![0; 4096];
        gpt[512..520].copy_from_slice(b"EFI PART");
        gpt[512 + 32..512 + 40].copy_from_slice(&u64::MAX.to_le_bytes());
        let error = infer_size(&mut read(gpt), 7).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::Unsupported);
    }

    #[test]
    fn structures_with_no_room_below_the_payload_go_past_the_end_of_the_file() {
        // BAT at 1 MiB, payload from 2 MiB to the end: no free 1 MiB slot inside the file.
        let mut disk = bare(MIB, 2 * MIB);
        let ex = examine(&mut disk);
        assert_eq!(ex.bat_offset, Some(MIB));
        assert_eq!(ex.known.len(), 4);
        let plan = plan(&mut disk, &ex).expect("a plan that extends the file");
        assert_eq!((plan.log_offset, plan.log_length), (6 * MIB, MIB as u32));
        assert_eq!(plan.new_metadata_offset, Some(7 * MIB));
        assert_eq!(plan.virtual_size, 4 * MIB);
        let folder = tempfile::tempdir().unwrap();
        let target = folder.path().join("repaired.vhdx");
        plan.write(&mut disk, &target, &BTreeMap::new(), &ex.unknown)
            .unwrap();
        let written = std::fs::read(target).unwrap();
        assert_eq!(written.len() as u64, 8 * MIB);
        assert_eq!(&written[..8], b"vhdxfile");
        assert_eq!(&written[7 * MIB as usize..][..8], b"metadata");
        // Every payload block is as it was.
        assert_eq!(
            written[2 * MIB as usize..6 * MIB as usize],
            disk.0[2 * MIB as usize..]
        );
    }

    #[test]
    fn an_implausible_stored_sector_size_is_replaced_not_refused() {
        let mut disk = bare(3 * MIB, 4 * MIB);
        let page83 = [7; 16];
        let metadata = rebuild::metadata_region(rebuild::Metadata {
            block_size: MIB as u32,
            leave_allocated: false,
            has_parent: false,
            virtual_size: 4 * MIB,
            logical_sector: 520,
            physical_sector: 4096,
            page83: &page83,
            locator: None,
        })
        .unwrap();
        disk.0[2 * MIB as usize..3 * MIB as usize].copy_from_slice(&metadata);
        let ex = examine(&mut disk);
        assert_eq!(ex.metadata_offset, Some(2 * MIB));
        let plan = plan(&mut disk, &ex).expect("a plan with the default sector size");
        assert_eq!(plan.logical_sector, 512);
        assert_eq!(plan.metadata_sources.logical_sector, "default 512");
        assert_eq!(plan.metadata, Some("rebuilt"));
        assert_eq!(plan.metadata_sources.page83, "surviving metadata item");
    }

    #[test]
    fn a_header_sequence_that_cannot_advance_leaves_the_container_unwritten() {
        let mut disk = bare(3 * MIB, 4 * MIB);
        let header = rebuild::header(u64::MAX, [1; 16], [2; 16], MIB, MIB as u32);
        disk.0[64 << 10..(64 << 10) + header.len()].copy_from_slice(&header);
        let ex = examine(&mut disk);
        assert!(ex.findings[1].ok && !ex.findings[2].ok);
        let error = plan(&mut disk, &ex).err().expect("no plan");
        // The caller reports this kind for the container alone and still writes the guest.
        assert_eq!(error.kind(), io::ErrorKind::Unsupported);
        assert_eq!(
            error.to_string(),
            "the surviving structures leave no valid block size, disk size or header sequence"
        );
    }

    #[test]
    fn a_guest_without_any_size_leaves_the_container_unwritten() {
        // Every entry failed its checks and the metadata is lost: nothing names a disk size.
        let mut disk = bare(3 * MIB, 4 * MIB);
        let mut ex = examine(&mut disk);
        ex.entries.iter_mut().for_each(|entry| entry.2 = false);
        let error = plan(&mut disk, &ex).err().expect("no plan");
        assert_eq!(error.kind(), io::ErrorKind::Unsupported);
    }
}
