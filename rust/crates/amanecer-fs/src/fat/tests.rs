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
