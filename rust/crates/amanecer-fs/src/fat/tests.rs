// SPDX-License-Identifier: GPL-3.0-or-later
//! Volumes whose metadata describes more than a fixture can hold, on a disk of zeros.
use super::Volume;
use crate::recovered::sparse::{le16, le32, le64, Sparse};

const TABLE: u32 = 24; // first sector of the allocation table

/// An exFAT boot sector: 512-byte sectors, clusters of `512 << shift` bytes.
fn boot(shift: u8, clusters: u32, sectors: u64) -> ([u8; 512], u64) {
    let table = (u64::from(clusters) + 2).div_ceil(128) as u32;
    let heap = TABLE + table;
    let mut boot = [0u8; 512];
    boot[3..11].copy_from_slice(b"EXFAT   ");
    le64(&mut boot, 72, sectors);
    le32(&mut boot, 80, TABLE);
    le32(&mut boot, 84, table);
    le32(&mut boot, 88, heap);
    le32(&mut boot, 92, clusters);
    le32(&mut boot, 96, 2);
    boot[108..111].copy_from_slice(&[9, shift, 1]);
    boot[510..512].copy_from_slice(b"\x55\xaa");
    (boot, u64::from(heap) * 512)
}

/// The entry set of a contiguous file of five bytes in cluster 20.
fn entry_set(name: &str) -> Vec<u8> {
    let mut set = vec![0u8; 96];
    set[..2].copy_from_slice(&[0x85, 2]);
    set[32..36].copy_from_slice(&[0xc0, 3, 0, name.len() as u8]);
    le32(&mut set, 32 + 20, 20);
    le64(&mut set, 32 + 24, 5);
    set[64] = 0xc1;
    for (i, unit) in name.encode_utf16().enumerate() {
        le16(&mut set, 66 + 2 * i, unit);
    }
    let checksum = set
        .iter()
        .enumerate()
        .filter(|(i, _)| !matches!(i, 2 | 3))
        .fold(0u16, |sum, (_, byte)| {
            sum.rotate_right(1).wrapping_add(u16::from(*byte))
        });
    le16(&mut set, 2, checksum);
    set
}

fn paths(files: &[crate::recovered::GuestFile]) -> Vec<&str> {
    files.iter().map(|file| file.path.as_str()).collect()
}

#[test]
fn a_volume_whose_table_is_larger_than_256_mib_is_listed() {
    let clusters = (64 << 20) + 1024;
    let (boot, heap) = boot(0, clusters, 1 << 40);
    let mut disk = Sparse::default();
    disk.put(0, &boot);
    disk.put(heap, &entry_set("a.bin"));
    let mut read = |offset: u64, out: &mut [u8]| disk.read(offset, out);
    let volume = Volume::open(&mut read, 0).unwrap();
    let files = volume.guest_files(&mut read).unwrap();
    assert_eq!(paths(&files), ["/a.bin"]);
    assert_eq!(files[0].extents, [(0, 5, Some(heap + 18 * 512))]);
}

#[test]
fn a_volume_that_states_an_impossible_length_is_listed() {
    let (boot, heap) = boot(3, 4096, u64::MAX);
    let mut disk = Sparse::default();
    disk.put(0, &boot);
    disk.put(heap, &entry_set("a.bin"));
    let mut read = |offset: u64, out: &mut [u8]| disk.read(offset, out);
    let volume = Volume::open(&mut read, 0).unwrap();
    let files = volume.guest_files(&mut read).unwrap();
    assert_eq!(paths(&files), ["/a.bin"]);
    let (deleted, _) = volume.discover_deleted(&mut read).unwrap();
    assert!(deleted.is_empty());
}

#[test]
fn a_directory_chain_longer_than_256_mib_does_not_end_the_listing() {
    // Clusters of 32 MiB; the root directory's chain runs through ten of them.
    let (boot, heap) = boot(16, 64, 1 << 30);
    let mut disk = Sparse::default();
    disk.put(0, &boot);
    let mut table = vec![0u8; 4 * 16];
    for cluster in 2..12u32 {
        let next = if cluster == 11 {
            0x0fff_ffff
        } else {
            cluster + 1
        };
        le32(&mut table, 4 * cluster as usize, next);
    }
    disk.put(u64::from(TABLE) * 512, &table);
    disk.put(heap, &entry_set("a.bin"));
    let mut read = |offset: u64, out: &mut [u8]| disk.read(offset, out);
    let volume = Volume::open(&mut read, 0).unwrap();
    assert_eq!(paths(&volume.guest_files(&mut read).unwrap()), ["/a.bin"]);
}

/// A FAT12 or FAT16 volume of 512-byte sectors: one reserved sector, two FATs, a fixed root
/// directory of `roots` entries, `per_cluster` sectors per cluster.
struct Small {
    disk: Vec<u8>,
    twelve: bool,
    per_cluster: usize,
    fat_sectors: usize,
    roots: usize,
}

impl Small {
    fn new(twelve: bool) -> Self {
        let (total, per_cluster, roots, fat_sectors) = if twelve {
            (8192, 4, 224, 6)
        } else {
            (16384, 1, 512, 64)
        };
        let mut disk = vec![0u8; total * 512];
        disk[..3].copy_from_slice(b"\xeb\x3c\x90");
        le16(&mut disk, 11, 512);
        disk[13] = per_cluster as u8;
        le16(&mut disk, 14, 1);
        disk[16] = 2;
        le16(&mut disk, 17, roots as u16);
        le16(&mut disk, 19, total as u16);
        disk[21] = 0xf8;
        le16(&mut disk, 22, fat_sectors as u16);
        disk[54..62].copy_from_slice(if twelve { b"FAT12   " } else { b"FAT16   " });
        disk[510..512].copy_from_slice(b"\x55\xaa");
        let mut volume = Self {
            disk,
            twelve,
            per_cluster,
            fat_sectors,
            roots,
        };
        volume.set(0, 0xfff8);
        volume.set(1, 0xffff);
        volume
    }

    fn root(&self) -> usize {
        (1 + 2 * self.fat_sectors) * 512
    }

    fn cluster(&self, cluster: usize) -> usize {
        self.root() + self.roots * 32 + (cluster - 2) * self.per_cluster * 512
    }

    fn set(&mut self, cluster: usize, value: u16) {
        for copy in 0..2 {
            let table = 512 + copy * self.fat_sectors * 512;
            if self.twelve {
                let at = table + cluster + cluster / 2;
                let value = value & 0xfff;
                if cluster & 1 == 1 {
                    self.disk[at] = self.disk[at] & 0x0f | (value << 4) as u8;
                    self.disk[at + 1] = (value >> 4) as u8;
                } else {
                    self.disk[at] = value as u8;
                    self.disk[at + 1] = self.disk[at + 1] & 0xf0 | (value >> 8) as u8;
                }
            } else {
                le16(&mut self.disk, table + 2 * cluster, value);
            }
        }
    }

    /// Writes `data` over `clusters`; a live file gets its chain, a deleted one none.
    fn store(&mut self, clusters: &[usize], data: &[u8], live: bool) {
        let unit = self.per_cluster * 512;
        for (i, (&cluster, piece)) in clusters.iter().zip(data.chunks(unit)).enumerate() {
            let at = self.cluster(cluster);
            self.disk[at..at + piece.len()].copy_from_slice(piece);
            if live {
                self.set(
                    cluster,
                    clusters.get(i + 1).map_or(0xffff, |&next| next as u16),
                );
            }
        }
    }

    fn entry(
        &mut self,
        at: usize,
        short: &[u8; 11],
        attr: u8,
        first: usize,
        size: usize,
        high: u16,
    ) {
        let row = &mut self.disk[at..at + 32];
        row[..11].copy_from_slice(short);
        row[11] = attr;
        le16(row, 20, high);
        le16(row, 26, first as u16);
        le32(row, 28, size as u32);
    }

    /// One long-name entry for `name` (at most 12 characters) at `at`, for the short name `short`.
    fn long_name(&mut self, at: usize, name: &str, short: &[u8; 11]) {
        let checksum = super::lfn_checksum(short[0], &short[1..]);
        let mut units = name.encode_utf16().collect::<Vec<_>>();
        units.push(0);
        units.resize(13, 0xffff);
        let row = &mut self.disk[at..at + 32];
        row[0] = 0x41;
        row[11] = 0x0f;
        row[13] = checksum;
        let places = [1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30];
        for (unit, offset) in units.iter().zip(places) {
            le16(row, offset, *unit);
        }
    }
}

fn read_from(disk: &[u8], offset: u64, out: &mut [u8]) -> std::io::Result<()> {
    out.fill(0);
    let start = (offset as usize).min(disk.len());
    let end = (start + out.len()).min(disk.len());
    out[..end - start].copy_from_slice(&disk[start..end]);
    Ok(())
}

fn text(tag: &str, lines: usize) -> Vec<u8> {
    (0..lines)
        .flat_map(|i| format!("{tag} line {i:05} of a synthetic ledger\n").into_bytes())
        .collect()
}

fn bytes_of(disk: &[u8], extents: &[crate::recovered::Extent]) -> Vec<u8> {
    extents
        .iter()
        .flat_map(|&(_, length, at)| {
            let at = at.expect("placed extent") as usize;
            disk[at..at + length as usize].to_vec()
        })
        .collect()
}

#[test]
fn fat12_and_fat16_are_told_apart_by_the_cluster_count() {
    for twelve in [true, false] {
        let volume = Small::new(twelve);
        let kind = Some(if twelve { "fat12" } else { "fat16" });
        let mut boot = [0; 4096];
        boot.copy_from_slice(&volume.disk[..4096]);
        assert_eq!(crate::probe(&boot), kind);
        // The label does not decide.
        boot[54..62].copy_from_slice(if twelve { b"FAT16   " } else { b"FAT12   " });
        assert_eq!(crate::probe(&boot), kind);
        for (at, value) in [(13, 3u8), (16, 3), (21, 0x12), (0, 0)] {
            let mut bad = boot;
            bad[at] = value;
            assert_eq!(crate::probe(&bad), None, "byte {at}");
        }
        let mut bad = boot;
        le16(&mut bad, 22, 1);
        assert_eq!(crate::probe(&bad), None, "FAT too small");
    }
}

#[test]
fn twelve_bit_chains_and_the_fixed_root_are_read() {
    let mut volume = Small::new(true);
    let ledger = text("ledger", 340);
    let clusters = [7, 8, 11, 2000, 13, 2040, 3];
    volume.store(&clusters, &ledger, true);
    let root = volume.root();
    volume.entry(root, b"LEDGER  TXT", 0x20, 7, ledger.len(), 0);
    let mut read = |offset: u64, out: &mut [u8]| read_from(&volume.disk, offset, out);
    let fat = Volume::open(&mut read, 0).unwrap();
    assert_eq!(fat.chain(7, 100), clusters.map(|c| c as u32));
    let files = fat.guest_files(&mut read).unwrap();
    assert_eq!(paths(&files), ["/LEDGER.TXT"]);
    assert_eq!(bytes_of(&volume.disk, &files[0].extents), ledger);
    let bitmap = fat.allocation(&mut read).unwrap();
    let marked = (0..fat.units as usize)
        .filter(|i| bitmap[i >> 3] >> (i & 7) & 1 == 1)
        .map(|i| i + 2)
        .collect::<Vec<_>>();
    let mut used = clusters.to_vec();
    used.sort();
    assert_eq!(marked, used);
}

#[test]
fn deleted_fat16_entries_in_the_root_region_and_a_subdirectory() {
    let mut volume = Small::new(false);
    let root = volume.root();
    // A live subdirectory in cluster 2 holding a deleted short-named file whose entry carries
    // an extended-attribute handle where FAT32 keeps the high word.
    volume.set(2, 0xffff);
    let sub = volume.cluster(2);
    volume.entry(sub, b".          ", 0x10, 2, 0, 0);
    volume.entry(sub + 32, b"..         ", 0x10, 0, 0, 0);
    let notes = text("notes", 30);
    volume.store(&[20, 21, 22], &notes, false);
    volume.entry(sub + 64, b"\xe5OTES   TXT", 0x20, 20, notes.len(), 0x1234);
    volume.entry(root, b"ALPHA      ", 0x10, 2, 0, 0);
    // A deleted file with a long name in the root region.
    let ledger = text("ledger", 40);
    let short = *b"QUARTE~1TXT";
    volume.long_name(root + 32, "Quarterly.txt", &short);
    volume.disk[root + 32] = 0xe5;
    let clusters = (40..40 + ledger.len().div_ceil(512)).collect::<Vec<_>>();
    volume.store(&clusters, &ledger, false);
    let mut deleted = short;
    deleted[0] = 0xe5;
    volume.entry(root + 64, &deleted, 0x20, 40, ledger.len(), 0);
    let mut read = |offset: u64, out: &mut [u8]| read_from(&volume.disk, offset, out);
    let fat = Volume::open(&mut read, 0).unwrap();
    let (files, _) = fat.discover_deleted(&mut read).unwrap();
    let mut found = files
        .iter()
        .map(|file| {
            (
                file.path.as_str(),
                file.first,
                file.assumed,
                file.notes.len(),
            )
        })
        .collect::<Vec<_>>();
    found.sort();
    assert_eq!(
        found,
        [
            ("/ALPHA/_OTES.TXT", 20, true, 2),
            ("/Quarterly.txt", 40, true, 1)
        ]
    );
    for file in &files {
        let want = if file.first == 20 { &notes } else { &ledger };
        assert_eq!(&bytes_of(&volume.disk, &file.extents), want);
    }
}
