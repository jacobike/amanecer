// SPDX-License-Identifier: GPL-3.0-or-later
//! Volumes whose metadata describes more than a fixture can hold, on a disk of zeros.
use super::{evidence::Evidence, log::Log, Volume};
use crate::recovered::sparse::{be16, be32, be64, Sparse};

struct Shape {
    block_log: u8,
    group_log: u8,
    groups: u32,
}

impl Shape {
    fn block(&self) -> u64 {
        1 << self.block_log
    }

    /// Inodes of 256 bytes fill a block.
    fn inode_log(&self) -> u8 {
        self.block_log - 8
    }

    /// The inode in `slot` of block 8, where the root directory is slot 0.
    fn inode_number(&self, slot: u64) -> u64 {
        (8 << self.inode_log()) | slot
    }

    fn disk(&self) -> Sparse {
        let mut head = [0u8; 512];
        head[..4].copy_from_slice(b"XFSB");
        be32(&mut head, 4, self.block() as u32);
        be64(&mut head, 8, u64::from(self.groups) << self.group_log);
        be64(&mut head, 56, self.inode_number(0));
        be32(&mut head, 84, 1 << self.group_log);
        be32(&mut head, 88, self.groups);
        be16(&mut head, 100, 4);
        be16(&mut head, 102, 512);
        be16(&mut head, 104, 256);
        be16(&mut head, 106, 1 << self.inode_log());
        head[120] = self.block_log;
        head[123] = self.inode_log();
        head[124] = self.group_log;
        let mut disk = Sparse::default();
        disk.put(0, &head);
        disk
    }

    fn put_inode(&self, disk: &mut Sparse, slot: u64, inode: &[u8]) {
        disk.put(8 * self.block() + slot * 256, inode);
    }
}

/// A version 4 inode whose data fork starts at byte 100.
fn inode(mode: u16, format: u8, size: u64, extents: u32, fork: &[u8]) -> [u8; 256] {
    let mut inode = [0u8; 256];
    inode[..2].copy_from_slice(b"IN");
    be16(&mut inode, 2, mode);
    inode[4] = 2;
    inode[5] = format;
    be64(&mut inode, 56, size);
    be32(&mut inode, 76, extents);
    inode[100..100 + fork.len()].copy_from_slice(fork);
    inode
}

fn extent(logical: u64, start: u64, count: u64) -> [u8; 16] {
    let mut record = [0u8; 16];
    be64(&mut record, 0, (logical << 9) | (start >> 43));
    be64(&mut record, 8, (start << 21) | count);
    record
}

/// A short-form directory of the named inodes.
fn short_directory(entries: &[(&[u8], u64)]) -> Vec<u8> {
    let mut fork = vec![entries.len() as u8, 0, 0, 0, 0, 0];
    for (name, number) in entries {
        fork.extend([name.len() as u8, 0, 0]);
        fork.extend(*name);
        fork.extend((*number as u32).to_be_bytes());
    }
    fork
}

fn paths(files: &[crate::recovered::GuestFile]) -> Vec<&str> {
    files.iter().map(|file| file.path.as_str()).collect()
}

#[test]
fn a_volume_of_more_than_two_billion_blocks_is_listed() {
    let shape = Shape {
        block_log: 12,
        group_log: 30,
        groups: 5,
    };
    let mut disk = shape.disk();
    let file = shape.inode_number(1);
    shape.put_inode(
        &mut disk,
        0,
        &inode(0x41ed, 1, 0, 0, &short_directory(&[(b"a.bin", file)])),
    );
    // The file's one block lies in the last allocation group, 16 TiB into the volume.
    let block = (4u64 << 30) | 77;
    shape.put_inode(&mut disk, 1, &inode(0x81a4, 2, 5, 1, &extent(0, block, 1)));
    let mut read = |offset: u64, out: &mut [u8]| disk.read(offset, out);
    let volume = Volume::open(&mut read, 0).unwrap();
    let files = volume.guest_files(&mut read).unwrap();
    assert_eq!(paths(&files), ["/a.bin"]);
    assert_eq!(files[0].extents, [(0, 5, Some(((4u64 << 30) + 77) * 4096))]);
    // The allocation map of such a volume is over the memory budget: an error for this
    // volume alone, which the callers report.
    let error = volume.discover_deleted(&mut read).err().unwrap();
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
}

/// A directory of two extents of two million blocks each after its one real block.
fn huge_directory() -> (Shape, Sparse) {
    let shape = Shape {
        block_log: 9,
        group_log: 23,
        groups: 1,
    };
    let mut disk = shape.disk();
    let mut fork = Vec::new();
    fork.extend(extent(0, 100, 1));
    fork.extend(extent(1, 200, 0x1f_ffff));
    fork.extend(extent(0x20_0000, 200, 0x1f_ffff));
    shape.put_inode(&mut disk, 0, &inode(0x41ed, 2, 4 << 30, 3, &fork));
    let mut block = vec![0u8; 512];
    block[..4].copy_from_slice(b"XD2D");
    be64(&mut block, 16, shape.inode_number(1));
    block[24..30].copy_from_slice(b"\x05a.bin");
    disk.put(100 * 512, &block);
    shape.put_inode(&mut disk, 1, &inode(0x81a4, 2, 5, 1, &extent(0, 300, 1)));
    (shape, disk)
}

#[test]
fn a_directory_that_claims_millions_of_blocks_does_not_end_the_listing() {
    let (_, disk) = huge_directory();
    let mut read = |offset: u64, out: &mut [u8]| disk.read(offset, out);
    let volume = Volume::open(&mut read, 0).unwrap();
    let files = volume.guest_files(&mut read).unwrap();
    assert_eq!(paths(&files), ["/a.bin"]);
    assert_eq!(files[0].extents, [(0, 5, Some(300 * 512))]);
    let (deleted, _) = volume.discover_deleted(&mut read).unwrap();
    assert!(deleted.is_empty());
}

#[test]
fn a_directory_that_claims_millions_of_blocks_gives_bounded_evidence() {
    let (_, disk) = huge_directory();
    let mut read = |offset: u64, out: &mut [u8]| disk.read(offset, out);
    let volume = Volume::open(&mut read, 0).unwrap();
    let evidence = volume.guest_evidence(&mut read, 400_000).unwrap();
    let files = evidence
        .iter()
        .filter_map(|item| match item {
            Evidence::File(file) => Some(file.path.as_str()),
            Evidence::Metadata(_) => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(files, ["/a.bin"]);
    assert_eq!(evidence.len(), (1 << 21) + 1);
}

#[test]
fn a_file_whose_extent_tree_is_over_budget_is_passed_over() {
    let shape = Shape {
        block_log: 16,
        group_log: 20,
        groups: 1,
    };
    let mut disk = shape.disk();
    let (bad, good) = (shape.inode_number(1), shape.inode_number(2));
    shape.put_inode(
        &mut disk,
        0,
        &inode(
            0x41ed,
            1,
            0,
            0,
            &short_directory(&[(b"bad", bad), (b"good", good)]),
        ),
    );
    // Nine pointers in the inode lead to one block of 4094 pointers that all lead to one leaf
    // of 4094 extents: over a hundred million extents from two blocks.
    let mut root = vec![0u8; 156];
    be16(&mut root, 0, 2);
    be16(&mut root, 2, 9);
    for slot in 0..9 {
        be64(&mut root, 4 + 9 * 8 + slot * 8, 20);
    }
    shape.put_inode(&mut disk, 1, &inode(0x81a4, 3, 1 << 40, 0, &root));
    shape.put_inode(&mut disk, 2, &inode(0x81a4, 2, 5, 1, &extent(0, 300, 1)));
    let node = |level: u16, body: &dyn Fn(&mut Vec<u8>)| {
        let mut block = vec![0u8; 65536];
        block[..4].copy_from_slice(b"BMAP");
        be16(&mut block, 4, level);
        be16(&mut block, 6, 4094);
        let mut rows = Vec::new();
        body(&mut rows);
        let at = if level == 0 { 24 } else { 24 + 4094 * 8 };
        block[at..at + rows.len()].copy_from_slice(&rows);
        block
    };
    let index = node(1, &|rows| {
        (0..4094).for_each(|_| rows.extend(30u64.to_be_bytes()))
    });
    let leaf = node(0, &|rows| {
        (0..4094).for_each(|i| rows.extend(extent(i, 400, 1)))
    });
    let mut read = |offset: u64, out: &mut [u8]| {
        disk.read(offset, out)?;
        let block = match offset >> 16 {
            20 => &index,
            30 => &leaf,
            _ => return Ok(()),
        };
        let at = (offset & 0xffff) as usize;
        out.copy_from_slice(&block[at..at + out.len()]);
        Ok(())
    };
    let volume = Volume::open(&mut read, 0).unwrap();
    assert_eq!(paths(&volume.guest_files(&mut read).unwrap()), ["/good"]);
}

#[test]
fn a_log_placed_at_the_end_of_the_address_space_is_read_as_far_as_it_exists() {
    let shape = Shape {
        block_log: 9,
        group_log: 23,
        groups: 1,
    };
    let base = u64::MAX - (1 << 32);
    let mut head = [0u8; 512];
    shape.disk().read(0, &mut head).unwrap();
    // The log starts 512 bytes before the end of the last block and claims a gigabyte.
    let start = (1u64 << 23) - 1;
    be64(&mut head, 48, start);
    be32(&mut head, 96, 1 << 21);
    // The one sector that exists is a record header whose body would lie past the end.
    let mut record = [0u8; 512];
    record[..4].copy_from_slice(b"\xfe\xed\xba\xbe");
    be32(&mut record, 8, 2);
    be32(&mut record, 12, 4096);
    let mut read = |offset: u64, out: &mut [u8]| {
        assert!(offset.checked_add(out.len() as u64).is_some());
        out.fill(0);
        let piece = if offset == base {
            &head
        } else if offset == base + start * 512 {
            &record
        } else {
            return Ok(());
        };
        let count = out.len().min(512);
        out[..count].copy_from_slice(&piece[..count]);
        Ok(())
    };
    let volume = Volume::open(&mut read, base).unwrap();
    let log = Log::read(&volume, &mut read).unwrap();
    assert!(log.inodes.is_empty() && log.blocks.is_empty());
}
