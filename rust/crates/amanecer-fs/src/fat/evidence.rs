// SPDX-License-Identifier: GPL-3.0-or-later
use super::{le16, le32, le64, lfn_checksum, Volume};
use crate::recovered::{GuestFile, Reader};
use std::io;

pub(crate) struct Anchor {
    pub offset: u64,
    pub length: usize,
    pub weight: f64,
    pub weak: bool,
    check: Check,
}

#[derive(Clone)]
enum Check {
    Boot16(Box<[u8; 62]>),
    Boot32(Box<[u8; 90]>),
    BootExfat {
        signature: Box<[u8; 106]>,
        checksum: u32,
        sector: usize,
    },
    FsInfo,
    FatCopy(Vec<u8>),
    Directory32(u32),
    Directory(bool),
    Upcase(u32),
    Bitmap(Box<[u8; 512]>),
}

impl Anchor {
    fn new(offset: u64, length: usize, weight: f64, check: Check) -> Self {
        Self {
            offset,
            length,
            weight,
            weak: matches!(check, Check::Directory(_)),
            check,
        }
    }

    pub fn prefix(&self) -> Option<&[u8]> {
        match &self.check {
            Check::Boot16(signature) => Some(&signature[..36]),
            Check::Boot32(signature) => Some(&signature[..64]),
            Check::BootExfat { signature, .. } => Some(&signature[..80]),
            _ => None,
        }
    }

    pub fn matches(&self, bytes: &[u8]) -> Option<bool> {
        Some(match &self.check {
            // Byte 37 is the FAT12/16 state byte, set by Linux while mounted.
            Check::Boot16(signature) => {
                bytes[..37] == signature[..37] && bytes[38..62] == signature[38..62]
            }
            Check::Boot32(signature) => {
                bytes[..65] == signature[..65] && bytes[66..90] == signature[66..90]
            }
            Check::BootExfat {
                signature,
                checksum,
                sector,
            } => {
                bytes[..106] == **signature
                    && bytes[11 * sector..12 * sector]
                        .as_chunks::<4>()
                        .0
                        .iter()
                        .all(|word| le32(word, 0) == *checksum)
            }
            Check::FsInfo => {
                bytes[..4] == *b"RRaA"
                    && bytes[484..488] == *b"rrAa"
                    && bytes[510..512] == [0x55, 0xaa]
            }
            Check::FatCopy(expected) => bytes == expected,
            Check::Directory32(cluster) => {
                bytes[..11] == *b".          "
                    && bytes[11] & 0x10 != 0
                    && ((u32::from(le16(bytes, 20)) << 16) | u32::from(le16(bytes, 26))) == *cluster
                    && bytes[32..43] == *b"..         "
            }
            Check::Directory(exfat) => return directory_matches(bytes, *exfat),
            Check::Upcase(expected) => checksum32(bytes.iter().copied()) == *expected,
            Check::Bitmap(mask) => bytes
                .iter()
                .zip(mask.iter())
                .all(|(byte, bits)| byte & bits == *bits),
        })
    }
}

impl Volume {
    pub(crate) fn guest_evidence(
        &self,
        read: &mut Reader<'_>,
        mapped: &mut dyn FnMut(u64, usize) -> bool,
    ) -> io::Result<(Vec<Anchor>, Vec<GuestFile>)> {
        let mut anchors = self.boot_anchors(read)?;
        if self.fat_copies == 2 {
            let first = self.base + self.fat_offset;
            let second = first + self.fat_length;
            for start in (0..self.fat.len()).step_by(4096) {
                let n = (self.fat.len() - start).min(4096);
                for (from, to) in [(first, second), (second, first)] {
                    if !mapped(from + start as u64, n) || n < 16 {
                        continue;
                    }
                    let mut bytes = vec![0; n];
                    read(from + start as u64, &mut bytes)?;
                    if bytes.iter().filter(|&&byte| byte != 0).take(16).count() == 16 {
                        anchors.push(Anchor::new(
                            to + start as u64,
                            n,
                            1.5,
                            Check::FatCopy(bytes),
                        ));
                        break;
                    }
                }
            }
        }
        let mut files = Vec::new();
        let mut bitmap = None;
        let mut upcase = None;
        self.walk(read, 400_000, |dir, entry, bytes| {
            if let Some(entry) = entry {
                if let Some(file) = super::addressable(self.guest_file(dir, entry))? {
                    files.push(file);
                }
            } else if let Some((offset, length)) = self.fixed_root(dir.first) {
                // The fixed root directory region: well-formed entries, weak like other clusters.
                anchors.push(Anchor::new(
                    self.base + offset,
                    length as usize,
                    0.5,
                    Check::Directory(false),
                ));
            } else {
                let mut clusters = self
                    .directory_runs(dir, true)
                    .into_iter()
                    .flat_map(|(start, count)| (0..count).map(move |i| start + i as u32))
                    .take(256);
                if let Some(first) = clusters.next() {
                    if !self.exfat && !dir.path.is_empty() {
                        anchors.push(Anchor::new(
                            self.address(first)?,
                            64,
                            2.,
                            Check::Directory32(dir.first),
                        ));
                    } else {
                        anchors.push(Anchor::new(
                            self.address(first)?,
                            self.unit as usize,
                            0.5,
                            Check::Directory(self.exfat),
                        ));
                    }
                }
                for cluster in clusters {
                    anchors.push(Anchor::new(
                        self.address(cluster)?,
                        self.unit as usize,
                        0.5,
                        Check::Directory(self.exfat),
                    ));
                }
                if self.exfat {
                    for row in bytes
                        .as_chunks::<32>()
                        .0
                        .iter()
                        .take_while(|row| row[0] != 0)
                    {
                        match row[0] {
                            0x81 => bitmap = Some((le32(row, 20), le64(row, 24))),
                            0x82 => upcase = Some((le32(row, 20), le64(row, 24), le32(row, 4))),
                            _ => {}
                        }
                    }
                }
            }
            Ok(())
        })?;
        if let Some((first, size, expected)) = upcase.filter(|&(first, size, _)| {
            (2..self.units + 2).contains(&first) && (1..=1 << 17).contains(&size)
        }) {
            anchors.push(Anchor::new(
                self.address(first)?,
                size as usize,
                2.,
                Check::Upcase(expected),
            ));
        }
        if let Some((first, size)) = bitmap.filter(|&(first, size)| {
            (2..self.units + 2).contains(&first)
                && (1..=u64::from(self.units).div_ceil(8) + self.unit).contains(&size)
        }) {
            let bytes = size.min(u64::from(self.units).div_ceil(8)) as usize;
            let mut used = vec![0u8; bytes];
            let mut mark = |first: u32, count: u64| {
                let begin = first.saturating_sub(2) as usize;
                let end = (begin as u64 + count).min(bytes as u64 * 8) as usize;
                for bit in begin..end {
                    used[bit >> 3] |= 1 << (bit & 7);
                }
            };
            self.walk(read, 2_000_000, |dir, entry, _| {
                let runs = entry.as_ref().map_or_else(
                    || self.directory_runs(dir, true),
                    |entry| self.file_runs(entry),
                );
                for (start, count) in runs {
                    mark(start, count);
                }
                Ok(())
            })?;
            for (first, size) in
                std::iter::once((first, size)).chain(upcase.map(|(first, size, _)| (first, size)))
            {
                if (2..self.units + 2).contains(&first) {
                    mark(
                        first,
                        size.div_ceil(self.unit)
                            .min(u64::from(self.units + 2 - first)),
                    );
                }
            }
            let start = self.address(first)?;
            for (index, sector) in used.chunks(512).enumerate() {
                if sector.iter().map(|byte| byte.count_ones()).sum::<u32>() >= 64 {
                    let mut bits = Box::new([0; 512]);
                    bits[..sector.len()].copy_from_slice(sector);
                    anchors.push(Anchor::new(
                        start + index as u64 * 512,
                        512,
                        1.5,
                        Check::Bitmap(bits),
                    ));
                }
            }
        }
        Ok((anchors, files))
    }

    fn boot_anchors(&self, read: &mut Reader<'_>) -> io::Result<Vec<Anchor>> {
        let mut boot = [0; 512];
        read(self.base, &mut boot)?;
        let mut anchors = Vec::new();
        if self.exfat {
            let sector = self.sector as usize;
            let length = 12 * sector;
            let mut region = vec![0; length];
            read(self.base, &mut region)?;
            let checksum = checksum32(
                region[..11 * sector]
                    .iter()
                    .enumerate()
                    .filter_map(|(i, &byte)| (!matches!(i, 106 | 107 | 112)).then_some(byte)),
            );
            let check = Check::BootExfat {
                signature: Box::new(boot[..106].try_into().expect("exFAT boot prefix")),
                checksum,
                sector,
            };
            anchors.push(Anchor::new(self.base, length, 5., check.clone()));
            anchors.push(Anchor::new(self.base + length as u64, length, 5., check));
        } else if self.root_region.is_some() {
            // FAT12/16: no backup boot sector, no FSInfo.
            let check = Check::Boot16(Box::new(boot[..62].try_into().expect("FAT16 boot prefix")));
            anchors.push(Anchor::new(self.base, 62, 5., check));
        } else {
            let backup = u64::from(le16(&boot, 50));
            let fsinfo = u64::from(le16(&boot, 48));
            let check = Check::Boot32(Box::new(boot[..90].try_into().expect("FAT32 boot prefix")));
            anchors.push(Anchor::new(self.base, 90, 5., check.clone()));
            if backup != 0 {
                anchors.push(Anchor::new(self.base + backup * self.sector, 90, 5., check));
            }
            for sector in [fsinfo, if backup != 0 { fsinfo + backup } else { 0 }] {
                if sector != 0 {
                    anchors.push(Anchor::new(
                        self.base + sector * self.sector,
                        512,
                        2.,
                        Check::FsInfo,
                    ));
                }
            }
        }
        Ok(anchors)
    }
}

fn checksum32(bytes: impl Iterator<Item = u8>) -> u32 {
    bytes.fold(0u32, |sum, byte| {
        sum.rotate_right(1).wrapping_add(u32::from(byte))
    })
}

fn directory_matches(bytes: &[u8], exfat: bool) -> Option<bool> {
    if bytes.first().copied()? == 0 {
        return None;
    }
    if exfat {
        let mut found = false;
        let mut at = 0;
        while at + 32 <= bytes.len() && bytes[at] != 0 {
            let count = usize::from(bytes[at + 1]);
            let end = at + (count + 1) * 32;
            if bytes[at] == 0x85 && (2..=18).contains(&count) && end <= bytes.len() {
                let checksum = bytes[at..end]
                    .iter()
                    .enumerate()
                    .filter(|(i, _)| !matches!(i, 2 | 3))
                    .fold(0u16, |sum, (_, byte)| {
                        sum.rotate_right(1).wrapping_add(u16::from(*byte))
                    });
                if checksum != le16(bytes, at + 2) {
                    return Some(false);
                }
                found = true;
                at = end;
            } else {
                at += 32;
            }
        }
        return Some(found);
    }
    let mut good = 0;
    let mut lfn_ok = false;
    let mut previous = None;
    for (index, row) in bytes
        .as_chunks::<32>()
        .0
        .iter()
        .enumerate()
        .take_while(|(_, row)| row[0] != 0)
    {
        if row[0] == 0xe5 {
            continue;
        }
        if row[11] == 0x0f {
            if row[26..28] != [0; 2] {
                return Some(false);
            }
            previous = Some((index, row[13]));
            continue;
        }
        if row[11] & 0xc0 != 0 || row[..11].iter().any(|&byte| byte < 0x20 && byte != 5) {
            return Some(false);
        }
        good += 1;
        if let Some((_, checksum)) = previous.filter(|(old, _)| old + 1 == index) {
            if checksum != lfn_checksum(row[0], &row[1..11]) {
                return Some(false);
            }
            lfn_ok = true;
        }
    }
    Some(good > 0 && (lfn_ok || good >= 4))
}

impl Volume {
    /// Allocation includes written boot, FAT and directory metadata outside the data heap.
    pub(crate) fn written_allocation(
        &self,
        read: &mut Reader<'_>,
    ) -> io::Result<Option<(Vec<u8>, u64)>> {
        let (anchors, files) = self.guest_evidence(read, &mut |_, _| true)?;
        let clusters = self.size / self.unit;
        let bytes = clusters.div_ceil(8);
        if (anchors.is_empty() && files.is_empty()) || clusters == 0 || bytes > super::META_LIMIT {
            return Ok(None);
        }
        let mut bits = vec![0; bytes as usize];
        let mut mark = |offset: u64, len: u64| {
            if len == 0 {
                return;
            }
            let start = offset.saturating_sub(self.base) / self.unit;
            let end = offset.saturating_add(len - 1).saturating_sub(self.base) / self.unit + 1;
            for c in start..end.min(clusters) {
                bits[(c / 8) as usize] |= 1 << (c % 8);
            }
        };
        for file in files {
            for (_, len, start) in file.extents {
                if let Some(start) = start {
                    mark(start, len);
                }
            }
        }
        for anchor in anchors {
            mark(anchor.offset, anchor.length as u64);
        }

        let sectors = if self.exfat {
            24
        } else if self.root_region.is_some() {
            3
        } else {
            let mut boot = [0; 512];
            read(self.base, &mut boot)?;
            u64::from(le16(&boot, 48).max(le16(&boot, 50))) + 3
        };
        mark(self.base, sectors * self.sector);
        let mut block = [0; 4096];
        for copy in 0..u64::from(self.fat_copies) {
            let start = self.base + self.fat_offset + copy * self.fat_length;
            for offset in (0..self.fat.len()).step_by(block.len()) {
                let at = start + offset as u64;
                read(at, &mut block)?;
                if block.iter().any(|&byte| byte != 0) {
                    mark(at, block.len() as u64);
                }
            }
        }
        let data_used = self.allocation(read)?;
        for i in 0..u64::from(self.units) {
            if data_used[(i / 8) as usize] & (1 << (i % 8)) != 0 {
                mark(self.base + self.heap + i * self.unit, self.unit);
            }
        }
        Ok(Some((bits, self.size)))
    }
}
