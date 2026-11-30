// SPDX-License-Identifier: GPL-3.0-or-later
//! Stable, deterministic mutation smoke checks for read-only disk and partition parsers.
//! Run from the repository root:
//! cargo test --manifest-path rust/Cargo.toml --locked -p amanecer-fs --test malformed_media

use amanecer_fs::partitions;
use amanecer_io::{ByteSource, Format, Image};
use flate2::read::GzDecoder;
use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

const MUTATIONS: usize = 48;
const SEEDS: &[(&str, &str)] = &[
    ("c.qcow2", "qcow2"),
    ("c-v2c.qcow2", "qcow2"),
    ("c-snap.qcow2", "qcow2"),
    ("c.vmdk", "vmdk"),
    ("c-stream.vmdk", "vmdk"),
    ("c.vhd", "vhd"),
    ("c.vhdx", "vhdx"),
    ("c.vdi", "vdi"),
];

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> io::Result<Self> {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let directory = std::env::temp_dir().join(format!(
            "amanecer-malformed-media-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir(&directory)?;
        Ok(Self(directory))
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct Seed {
    length: u64,
    segments: Vec<(u64, Vec<u8>)>,
}

impl Seed {
    fn read(name: &str) -> io::Result<Self> {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../../tests/fuzz/corpus")
            .join(format!("{name}.seed"));
        let mut packed = Vec::new();
        GzDecoder::new(File::open(path)?).read_to_end(&mut packed)?;
        assert_eq!(&packed[..4], b"AMSP");
        let length = u64::from_le_bytes(packed[4..12].try_into().unwrap());
        let mut remaining = &packed[12..];
        let mut segments = Vec::new();
        while !remaining.is_empty() {
            let at = u64::from_le_bytes(remaining[..8].try_into().unwrap());
            let count = u32::from_le_bytes(remaining[8..12].try_into().unwrap()) as usize;
            let (chunk, rest) = remaining[12..].split_at(count);
            assert!(at <= length && count as u64 <= length - at);
            segments.push((at, chunk.to_vec()));
            remaining = rest;
        }
        Ok(Self { length, segments })
    }

    fn write(&self, path: &Path, mutation: Option<(usize, u64)>) -> io::Result<()> {
        let mut out = File::create(path)?;
        let mut length = self.length;
        let mutation = mutation.map(|(case, mut random)| {
            if case % 6 == 5 {
                length = match case % 5 {
                    0 => 0,
                    1 => 511,
                    2 => 4096,
                    3 => self.length - 1,
                    _ => next(&mut random) % self.length,
                };
            }
            let segment = if case.is_multiple_of(2) {
                0
            } else {
                next(&mut random) as usize % self.segments.len()
            };
            (case, random, segment)
        });
        out.set_len(length)?;
        for (index, (at, original)) in self.segments.iter().enumerate() {
            let count = length.saturating_sub(*at).min(original.len() as u64) as usize;
            if count == 0 {
                continue;
            }
            out.seek(SeekFrom::Start(*at))?;
            if let Some((case, mut state, _)) = mutation.filter(|&(_, _, segment)| segment == index)
            {
                let mut changed = original[..count].to_vec();
                damage(&mut changed, case, &mut state);
                out.write_all(&changed)?;
            } else {
                out.write_all(&original[..count])?;
            }
        }
        Ok(())
    }
}

fn next(state: &mut u64) -> u64 {
    *state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
    *state >> 32
}

fn damage(bytes: &mut [u8], case: usize, state: &mut u64) {
    let at = if case.is_multiple_of(2) {
        next(state) as usize % bytes.len().min(512)
    } else {
        next(state) as usize % bytes.len()
    };
    let span = &mut bytes[at..];
    let width = span.len().min(8);
    match case % 4 {
        0 => span[0] ^= 1 << (next(state) % 8),
        1 => span[..width].fill(0),
        2 => span[..width].fill(0xff),
        _ => {
            for byte in &mut span[..width] {
                *byte = next(state) as u8;
            }
        }
    }
}

fn probe_partitions(source: &mut impl ByteSource, label: &str) {
    // Malformed tables and unreadable backing ranges may be rejected.
    if let Ok(table) = partitions(source) {
        assert!(matches!(table.scheme, "none" | "mbr" | "gpt"), "{label}");
        let maximum = match table.scheme {
            "mbr" => 4,
            "gpt" => 1024,
            _ => 0,
        };
        assert!(table.partitions.len() <= maximum, "{label}");
        for entry in table.partitions {
            assert!(entry.index < maximum, "{label}");
            assert!(entry.offset.is_multiple_of(512), "{label}");
            assert!(entry.length.is_multiple_of(512), "{label}");
        }
    }
}

fn probe_disk(image: &mut Image, label: &str) {
    probe_partitions(image, label);
    let end = image.len();
    let mut offsets = vec![0, 511, 4093, end / 2, end.saturating_sub(7), end];
    if let Some(unit) = image.block_size.filter(|&unit| unit < end) {
        offsets.extend([unit.saturating_sub(7), unit, unit + 1]);
    }
    for offset in offsets {
        let mut first = [0x55; 73];
        let mut second = [0xaa; 73];
        if image.read_at(offset, &mut first).is_ok() {
            image.read_at(offset, &mut second).unwrap_or_else(|err| {
                panic!("{label}: successful read at {offset:#x} failed when repeated: {err}")
            });
            assert_eq!(first, second, "{label}: unstable read at {offset:#x}");
            let available = end.saturating_sub(offset).min(first.len() as u64) as usize;
            assert!(
                first[available..].iter().all(|&byte| byte == 0),
                "{label}: padding at {offset:#x}"
            );
        }
    }
}

#[test]
fn virtual_disks() -> io::Result<()> {
    let directory = Scratch::new()?;
    for &(name, kind) in SEEDS {
        let original = directory.0.join(name);
        let seed = Seed::read(name)?;
        seed.write(&original, None)?;
        let mut good = Image::open(&original, Format::VirtualDisk)?;
        assert!(
            good.kind.starts_with(kind) && !good.is_empty(),
            "{name}: {}",
            good.kind
        );
        probe_disk(&mut good, name);
        drop(good);
        let target = directory.0.join("mutated.img");
        let mut random = 0x4d45_4449_415f_3032;
        for case in 0..MUTATIONS {
            let label = format!("{name}, mutation {case}");
            // Print before entering parser code so panics name the responsible seed and iteration.
            eprintln!("{label}");
            next(&mut random);
            seed.write(&target, Some((case, random)))?;
            if let Ok(mut image) = Image::open(&target, Format::VirtualDisk) {
                probe_disk(&mut image, &label);
            }
        }
    }
    Ok(())
}

struct Disk(Vec<u8>);

impl ByteSource for Disk {
    fn len(&self) -> u64 {
        self.0.len() as u64
    }

    fn read_at(&mut self, offset: u64, out: &mut [u8]) -> io::Result<()> {
        out.fill(0);
        if offset < self.len() {
            let source = &self.0[offset as usize..];
            let count = source.len().min(out.len());
            out[..count].copy_from_slice(&source[..count]);
        }
        Ok(())
    }
}

fn partition_seed(gpt: bool) -> Vec<u8> {
    let mut bytes = vec![0; 16384];
    bytes[510..512].copy_from_slice(b"\x55\xaa");
    bytes[450] = if gpt { 0xee } else { 0x07 };
    bytes[454..458].copy_from_slice(&1u32.to_le_bytes());
    bytes[458..462].copy_from_slice(&31u32.to_le_bytes());
    if gpt {
        bytes[512..520].copy_from_slice(b"EFI PART");
        bytes[544..552].copy_from_slice(&31u64.to_le_bytes());
        bytes[584..592].copy_from_slice(&2u64.to_le_bytes());
        bytes[592..596].copy_from_slice(&4u32.to_le_bytes());
        bytes[596..600].copy_from_slice(&128u32.to_le_bytes());
        bytes[1024] = 1;
        bytes[1056..1064].copy_from_slice(&4u64.to_le_bytes());
        bytes[1064..1072].copy_from_slice(&30u64.to_le_bytes());
    }
    bytes
}

#[test]
fn partitions_mbr_and_gpt() -> io::Result<()> {
    let mut random = 0x5041_5254_5f30_325f;
    for scheme in ["mbr", "gpt"] {
        let seed = partition_seed(scheme == "gpt");
        let table = partitions(&mut Disk(seed.clone()))?;
        assert_eq!(table.scheme, scheme);
        assert_eq!(table.partitions.len(), 1);

        // Hit the entry count, width, table offset and LBA arithmetic with full-width values.
        for at in [454, 458, 584, 592, 596, 1056, 1064] {
            let mut bytes = seed.clone();
            bytes[at..at + 8].fill(0xff);
            probe_partitions(&mut Disk(bytes), &format!("{scheme}, saturated field {at}"));
        }
        for case in 0..MUTATIONS {
            let mut bytes = seed.clone();
            damage(&mut bytes[446..1536], case, &mut random);
            if case % 6 == 5 {
                bytes.truncate(next(&mut random) as usize % 1536);
            }
            probe_partitions(&mut Disk(bytes), &format!("{scheme}, mutation {case}"));
        }
    }
    Ok(())
}
