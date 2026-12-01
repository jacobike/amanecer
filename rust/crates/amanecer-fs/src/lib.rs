// SPDX-License-Identifier: GPL-3.0-or-later
#![forbid(unsafe_code)]

pub mod capacity;
pub mod carve;
pub mod ext;
pub mod fat;
pub mod guest_content;
pub mod guest_locator;
pub mod ntfs;
pub mod placement;
pub mod recovered;
pub mod recovery_host;
pub mod recovery_vdi;
pub mod refs;
pub mod salvage;
pub mod vss;
pub mod xfs;

use amanecer_io::ByteSource;
use serde::Serialize;
use std::io;

#[derive(Serialize)]
pub struct Partition {
    pub index: usize,
    pub offset: u64,
    pub length: u64,
    #[serde(rename = "type")]
    pub kind: String,
    pub name: String,
}

pub struct PartitionTable {
    pub scheme: &'static str,
    pub partitions: Vec<Partition>,
    pub hints: Vec<&'static str>,
}

pub fn partitions(image: &mut impl ByteSource) -> io::Result<PartitionTable> {
    let mut disk = [0; 4096];
    image.read_at(0, &mut disk)?;
    let mut table = PartitionTable {
        scheme: "none",
        partitions: Vec::new(),
        hints: Vec::new(),
    };
    if disk[510..512] != *b"\x55\xaa" || probe(&disk).is_some() || disk[3..11] == *b"-FVE-FS-" {
        return Ok(table);
    }
    let header = &disk[512..1024];
    if header[..8] != *b"EFI PART" {
        table.scheme = "mbr";
        for (i, entry) in disk[446..510].as_chunks::<16>().0.iter().enumerate() {
            let start = le32(entry, 8);
            let count = le32(entry, 12);
            if entry[4] != 0 && start != 0 && count != 0 {
                table.partitions.push(Partition {
                    index: i,
                    offset: u64::from(start) * 512,
                    length: u64::from(count) * 512,
                    kind: format!("0x{:02x}", entry[4]),
                    name: String::new(),
                });
            }
        }
        return Ok(table);
    }

    table.scheme = "gpt";
    let n = le32(header, 80) as usize;
    let width = le32(header, 84) as usize;
    let Some(offset) = le64(header, 72).checked_mul(512) else {
        table
            .hints
            .push("GPT header with an implausible entry table");
        return Ok(table);
    };
    if !(128..=4096).contains(&width) || n > 1024 {
        table
            .hints
            .push("GPT header with an implausible entry table");
        return Ok(table);
    }
    if le64(header, 32) >= image.len() / 512 {
        table.hints.push("GPT backup header lies beyond the end of the image (truncated image or counterfeit capacity: try `capacity`)");
    }
    let mut entries = vec![0; (n * width).min(128 << 10)];
    image.read_at(offset, &mut entries)?;
    for (i, entry) in entries.chunks_exact(width).enumerate() {
        if entry[..16] == [0; 16] {
            continue;
        }
        let first = le64(entry, 32);
        let last = le64(entry, 40);
        let Some(offset) = first.checked_mul(512) else {
            table
                .hints
                .push("GPT partition offset exceeds the supported byte range");
            continue;
        };
        let length = if last < first {
            Some(0)
        } else {
            (last - first)
                .checked_add(1)
                .and_then(|sectors| sectors.checked_mul(512))
        };
        let Some(length) = length else {
            table
                .hints
                .push("GPT partition length exceeds the supported byte range");
            continue;
        };
        let name = String::from_utf16_lossy(
            &entry[56..128]
                .as_chunks::<2>()
                .0
                .iter()
                .copied()
                .map(u16::from_le_bytes)
                .collect::<Vec<_>>(),
        );
        table.partitions.push(Partition {
            index: i,
            offset,
            length,
            kind: partition_type(entry),
            name: name.trim_end_matches('\0').to_string(),
        });
    }
    Ok(table)
}

fn partition_type(entry: &[u8]) -> String {
    let id = format!(
        "{:08X}-{:04X}-{:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}",
        le32(entry, 0),
        le16(entry, 4),
        le16(entry, 6),
        entry[8],
        entry[9],
        entry[10],
        entry[11],
        entry[12],
        entry[13],
        entry[14],
        entry[15]
    );
    match id.as_str() {
        "C12A7328-F81F-11D2-BA4B-00A0C93EC93B" => "EFI system".into(),
        "EBD0A0A2-B9E5-4433-87C0-68B6B72699C7" => "basic data".into(),
        "E3C9E316-0B5C-4DB8-817D-F92DF00215AE" => "Microsoft reserved".into(),
        "DE94BBA4-06D1-4D40-A16A-BFD50179D6AC" => "Windows recovery".into(),
        "0FC63DAF-8483-4772-8E79-3D69D8477DE4" => "Linux file system".into(),
        "0657FD6D-A4AB-43C4-84E5-0933C84B4F4F" => "Linux swap".into(),
        "E6D6D379-F507-44C2-A23C-238F2A3DF928" => "Linux LVM".into(),
        "CA7D7CCB-63ED-4C53-861C-1742536059CC" => "LUKS".into(),
        _ => id,
    }
}

pub fn probe(boot: &[u8; 4096]) -> Option<&'static str> {
    let boot_signature = boot[510..512] == *b"\x55\xaa";
    let sector = le16(boot, 11);
    let standard_sector = matches!(sector, 512 | 1024 | 2048 | 4096);
    if boot_signature {
        if ntfs::volume::Boot::parse(boot).is_some() {
            return Some("ntfs");
        }
        if boot[3..11] == *b"EXFAT   "
            && (9..=12).contains(&boot[108])
            && boot[109] <= 25 - boot[108]
            && matches!(boot[110], 1 | 2)
        {
            return Some("exfat");
        }
        if boot[82..90] == *b"FAT32   "
            && standard_sector
            && boot[13].is_power_of_two()
            && matches!(boot[16], 1 | 2)
            && le16(boot, 14) != 0
        {
            return Some("fat32");
        }
        if let Some(small) = fat::Small::parse(boot) {
            return Some(small.kind);
        }
    }
    if boot[..4] == *b"XFSB"
        && (512..=65536).contains(&u32::from_be_bytes(boot[4..8].try_into().unwrap()))
    {
        return Some("xfs");
    }
    if le16(boot, 1080) == 0xef53 && le32(boot, 1048) <= 6 {
        return Some("ext4");
    }
    None
}

fn le16(data: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes(data[offset..offset + 2].try_into().expect("bounded field"))
}
fn le32(data: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(data[offset..offset + 4].try_into().expect("bounded field"))
}
fn le64(data: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(data[offset..offset + 8].try_into().expect("bounded field"))
}
