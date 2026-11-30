// SPDX-License-Identifier: GPL-3.0-or-later
//! Volumes whose metadata describes more than a fixture can hold, on a disk of zeros.
use super::{journal::Journal, Volume};
use crate::recovered::sparse::{be32, le16, le32, Sparse};

const TABLE: u64 = 20; // inode table of group 0
const ROOT: u32 = 2;
const FILE: u32 = 12;

/// A file system of `blocks` blocks of `1024 << log` bytes with 128-byte inodes and one
/// group descriptor that places the first inode table.
fn disk(log: u32, blocks: u32) -> Sparse {
    let size = 1024u32 << log;
    let per_group = (8 * size).min(32768);
    let mut superblock = [0u8; 1024];
    le32(&mut superblock, 0, 8192 * blocks.div_ceil(per_group));
    le32(&mut superblock, 4, blocks);
    le32(&mut superblock, 20, u32::from(log == 0));
    le32(&mut superblock, 24, log);
    le32(&mut superblock, 32, per_group);
    le32(&mut superblock, 40, 8192);
    le16(&mut superblock, 56, 0xef53);
    le32(&mut superblock, 96, 2); // directory entries give a file type
    let mut descriptor = [0u8; 32];
    le32(&mut descriptor, 8, TABLE as u32);
    let mut disk = Sparse::default();
    disk.put(1024, &superblock);
    disk.put(u64::from(size) * if log == 0 { 2 } else { 1 }, &descriptor);
    disk
}

fn inode(mode: u16, size: u64, flags: u32, map: &[u8]) -> [u8; 128] {
    let mut inode = [0u8; 128];
    le16(&mut inode, 0, mode);
    le32(&mut inode, 4, size as u32);
    le32(&mut inode, 108, (size >> 32) as u32);
    le16(&mut inode, 26, 1);
    le32(&mut inode, 32, flags);
    inode[40..40 + map.len()].copy_from_slice(map);
    inode
}

fn put_inode(disk: &mut Sparse, block_size: u64, number: u32, inode: &[u8]) {
    disk.put(TABLE * block_size + u64::from(number - 1) * 128, inode);
}

/// A directory block whose one entry names `FILE`.
fn directory(name: &[u8], block_size: usize) -> Vec<u8> {
    let mut block = vec![0u8; block_size.min(1024)];
    le32(&mut block, 0, FILE);
    le16(&mut block, 4, block_size as u16);
    block[6] = name.len() as u8;
    block[7] = 1;
    block[8..8 + name.len()].copy_from_slice(name);
    block
}

fn pointers(values: impl Iterator<Item = u32>) -> Vec<u8> {
    values.flat_map(u32::to_le_bytes).collect()
}

#[test]
fn a_file_of_millions_of_blocks_behind_indirect_blocks_is_listed() {
    const SIZE: u64 = 4096;
    const PER: u64 = SIZE / 4;
    const SINGLE: u64 = 100_000; // 4200 pointer blocks
    const DOUBLE: u64 = 110_000;
    const TRIPLE: u64 = 120_000;
    const DATA: u64 = 1_000_000;
    const TABLES: u64 = 4200;
    let mut disk = disk(2, 8_000_000);
    let mut map = [0u8; 60];
    le32(&mut map, 0, 30);
    put_inode(&mut disk, SIZE, ROOT, &inode(0x41ed, SIZE, 0, &map));
    disk.put(30 * SIZE, &directory(b"big.bin", SIZE as usize));
    // Only the triple indirect pointer is set: everything before it is a hole.
    let hole = 12 + PER + PER * PER;
    let blocks = TABLES * PER;
    let mut map = [0u8; 60];
    le32(&mut map, 56, TRIPLE as u32);
    put_inode(
        &mut disk,
        SIZE,
        FILE,
        &inode(0x81a4, (hole + blocks) * SIZE, 0, &map),
    );
    let mut read = |offset: u64, out: &mut [u8]| {
        disk.read(offset, out)?;
        let block = offset / SIZE;
        let table = if (SINGLE..SINGLE + TABLES).contains(&block) {
            let first = DATA + (block - SINGLE) * PER;
            pointers((first..first + PER).map(|pointer| pointer as u32))
        } else if (DOUBLE..DOUBLE + 5).contains(&block) {
            let first = (block - DOUBLE) * PER;
            pointers((first..first + PER).map(|index| {
                if index < TABLES {
                    (SINGLE + index) as u32
                } else {
                    0
                }
            }))
        } else if block == TRIPLE {
            pointers((0..PER).map(|index| {
                if index < 5 {
                    (DOUBLE + index) as u32
                } else {
                    0
                }
            }))
        } else {
            return Ok(());
        };
        out.copy_from_slice(&table[..out.len()]);
        Ok(())
    };
    let volume = Volume::open(&mut read, 0).unwrap();
    let files = volume.guest_files(&mut read).unwrap();
    assert_eq!(files.len(), 1);
    assert_eq!(files[0].path, "/big.bin");
    assert_eq!(
        files[0].extents,
        [
            (0, hole * SIZE, None),
            (hole * SIZE, blocks * SIZE, Some(DATA * SIZE))
        ]
    );
}

/// An extent header, then entries of 12 bytes.
fn extent_node(depth: u16, entries: &[[u8; 12]]) -> Vec<u8> {
    let mut node = vec![0u8; 12];
    le16(&mut node, 0, 0xf30a);
    le16(&mut node, 2, entries.len() as u16);
    le16(&mut node, 4, entries.len().max(4) as u16);
    le16(&mut node, 6, depth);
    node.extend(entries.iter().flatten());
    node
}

fn leaf_entry(logical: u32, count: u16, start: u32) -> [u8; 12] {
    let mut entry = [0u8; 12];
    le32(&mut entry, 0, logical);
    le16(&mut entry, 4, count);
    le32(&mut entry, 8, start);
    entry
}

fn index_entry(block: u32) -> [u8; 12] {
    let mut entry = [0u8; 12];
    le32(&mut entry, 4, block);
    entry
}

#[test]
fn a_directory_that_claims_millions_of_blocks_does_not_end_the_listing() {
    const SIZE: u64 = 1024;
    let mut disk = disk(0, 84 * 32768 + 100);
    // The root directory: one index entry to a leaf of 84 extents of 32768 blocks each. Its
    // first block holds the one real entry.
    let root = extent_node(1, &[index_entry(50)]);
    put_inode(
        &mut disk,
        SIZE,
        ROOT,
        &inode(0x41ed, 84 * 32768 * SIZE, 0x80000, &root),
    );
    let leaf = (0..84)
        .map(|i| leaf_entry(i * 32768, 32768, 60 + i * 32768))
        .collect::<Vec<_>>();
    disk.put(50 * SIZE, &extent_node(0, &leaf));
    disk.put(60 * SIZE, &directory(b"a.txt", SIZE as usize));
    let mut map = [0u8; 60];
    le32(&mut map, 0, 70);
    put_inode(&mut disk, SIZE, FILE, &inode(0x81a4, 5, 0, &map));
    let mut read = |offset: u64, out: &mut [u8]| disk.read(offset, out);
    let volume = Volume::open(&mut read, 0).unwrap();
    let files = volume.guest_files(&mut read).unwrap();
    assert_eq!(files.len(), 1);
    assert_eq!(files[0].path, "/a.txt");
    assert_eq!(files[0].extents, [(0, 5, Some(70 * SIZE))]);
    // Deleted-file discovery walks the same directory.
    let (deleted, _) = volume.discover_deleted(&mut read).unwrap();
    assert!(deleted.is_empty());
}

#[test]
fn a_file_whose_extent_tree_is_over_budget_is_passed_over() {
    const SIZE: u64 = 65536;
    let mut disk = disk(6, 1 << 20);
    let mut root = [0u8; 60];
    le32(&mut root, 0, 30);
    put_inode(&mut disk, SIZE, ROOT, &inode(0x41ed, SIZE, 0, &root));
    // Two entries: the damaged file and a sound one.
    let mut block = vec![0u8; 64];
    le32(&mut block, 0, FILE);
    le16(&mut block, 4, 16);
    block[6..11].copy_from_slice(&[3, 1, b'b', b'a', b'd']);
    le32(&mut block, 16, FILE + 1);
    le16(&mut block, 20, (SIZE - 16) as u16);
    block[22..27].copy_from_slice(&[4, 1, b'g', b'o', b'o']);
    block[27] = b'd';
    disk.put(30 * SIZE, &block);
    // Four index entries lead to one block of 5460 index entries that all lead to one leaf of
    // 5460 extents: over a hundred million extents from three blocks.
    let tree = extent_node(2, &[index_entry(40); 4]);
    put_inode(
        &mut disk,
        SIZE,
        FILE,
        &inode(0x81a4, 1 << 40, 0x80000, &tree),
    );
    let index = extent_node(1, &vec![index_entry(41); 5460]);
    let leaf = extent_node(
        0,
        &(0..5460).map(|i| leaf_entry(i, 1, 100)).collect::<Vec<_>>(),
    );
    let mut map = [0u8; 60];
    le32(&mut map, 0, 70);
    put_inode(&mut disk, SIZE, FILE + 1, &inode(0x81a4, 5, 0, &map));
    let mut read = |offset: u64, out: &mut [u8]| {
        disk.read(offset, out)?;
        let node = match offset / SIZE {
            40 => &index,
            41 => &leaf,
            _ => return Ok(()),
        };
        let at = (offset % SIZE) as usize;
        let count = out.len().min(node.len() - at);
        out[..count].copy_from_slice(&node[at..at + count]);
        Ok(())
    };
    let volume = Volume::open(&mut read, 0).unwrap();
    let files = volume.guest_files(&mut read).unwrap();
    assert_eq!(files.len(), 1);
    assert_eq!(files[0].path, "/good");
}

#[test]
fn a_full_journal_of_a_large_volume_is_read() {
    const SIZE: u64 = 65536;
    const COPIES: u32 = 4500; // 281 MiB of logged blocks
    let mut disk = disk(6, 20_000);
    let mut superblock = [0u8; 1024];
    disk.read(1024, &mut superblock).unwrap();
    le32(&mut superblock, 92, 4); // has a journal
    le32(&mut superblock, 224, 8);
    disk.put(1024, &superblock);
    let journal = extent_node(0, &[leaf_entry(0, 5000, 100)]);
    put_inode(
        &mut disk,
        SIZE,
        8,
        &inode(0x8180, 5000 * SIZE, 0x80000, &journal),
    );
    let mut head = [0u8; 1024];
    be32(&mut head, 0, 0xc03b3998);
    be32(&mut head, 4, 4);
    be32(&mut head, 12, SIZE as u32);
    be32(&mut head, 16, 5000);
    be32(&mut head, 20, 1);
    disk.put(100 * SIZE, &head);
    // One descriptor block whose tags name every block that follows it.
    let mut descriptor = vec![0u8; 12 + 8 * COPIES as usize];
    be32(&mut descriptor, 0, 0xc03b3998);
    be32(&mut descriptor, 4, 1);
    be32(&mut descriptor, 8, 7);
    for tag in 0..COPIES {
        let at = 12 + 8 * tag as usize;
        be32(&mut descriptor, at, 6000 + tag);
        descriptor[at + 7] = if tag + 1 == COPIES { 2 | 8 } else { 2 };
    }
    disk.put(101 * SIZE, &descriptor);
    let mut read = |offset: u64, out: &mut [u8]| disk.read(offset, out);
    let volume = Volume::open(&mut read, 0).unwrap();
    let journal = Journal::read(&volume, &mut read).unwrap();
    assert_eq!(journal.blocks.len(), COPIES as usize);
}

#[test]
fn geometry_messages_follow_the_reference() {
    let message = |change: &dyn Fn(&mut [u8; 1024])| {
        let mut disk = disk(2, 100_000);
        let mut superblock = [0u8; 1024];
        disk.read(1024, &mut superblock).unwrap();
        change(&mut superblock);
        disk.put(1024, &superblock);
        let mut read = |offset: u64, out: &mut [u8]| disk.read(offset, out);
        Volume::open(&mut read, 0)
            .err()
            .map(|error| error.to_string())
    };
    assert_eq!(message(&|_| ()), None);
    assert_eq!(
        message(&|superblock| le32(superblock, 32, 0)).as_deref(),
        Some("implausible ext geometry")
    );
    assert_eq!(
        message(&|superblock| le32(superblock, 4, 0)).as_deref(),
        Some("implausible group count")
    );
}
