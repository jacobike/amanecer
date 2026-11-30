// SPDX-License-Identifier: GPL-3.0-or-later
//! Read-only parser probe for differential corpus replay.
#![forbid(unsafe_code)]
use amanecer_io::{ByteSource, Format, Image};
use amanecer_native::kernels::{lz4_block_decompress, snappy_decompress};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{env, fs, io, path::Path};

const WHOLE_GUEST: u64 = 64 << 20;

fn sha256(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn rejected(stage: &str, class: &str) -> Value {
    json!({"error": class, "stage": stage})
}

fn disk_error(stage: &str, err: io::Error) -> io::Result<Value> {
    let class = match err.kind() {
        io::ErrorKind::InvalidData
            if err.to_string() == "not a VMDK, VHD, VHDX, qcow2 or VDI file" =>
        {
            "unrecognized"
        }
        io::ErrorKind::InvalidData | io::ErrorKind::UnexpectedEof => "invalid-layout",
        io::ErrorKind::Unsupported => "unsupported",
        _ => return Err(err),
    };
    Ok(rejected(stage, class))
}

fn disk(path: &Path) -> io::Result<Value> {
    let mut img = match Image::open(path, Format::VirtualDisk) {
        Ok(img) => img,
        Err(e) => return disk_error("open", e),
    };
    let size = img.len();
    let mut samples = Vec::new();
    for offset in [0, size / 2, size.saturating_sub(4096)] {
        let mut bytes = vec![0; (size - offset).min(4096) as usize];
        if let Err(e) = img.read_at(offset, &mut bytes) {
            return disk_error("read", e);
        }
        samples.push(sha256(&bytes));
    }
    // The whole guest, when it is small enough to read in a replay.
    let mut whole = None;
    if size <= WHOLE_GUEST {
        let mut hash = Sha256::new();
        let mut bytes = vec![0; 1 << 20];
        let mut offset = 0;
        while offset < size {
            let count = (size - offset).min(bytes.len() as u64) as usize;
            if let Err(e) = img.read_at(offset, &mut bytes[..count]) {
                return disk_error("read", e);
            }
            hash.update(&bytes[..count]);
            offset += count as u64;
        }
        whole = Some(
            hash.finalize()
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>(),
        );
    }
    Ok(
        json!({"kind": img.kind, "size": size, "block_size": img.block_size,
              "stored_blocks": img.stored_blocks, "notes": img.notes, "samples": samples,
              "sha256": whole}),
    )
}

fn main() -> io::Result<()> {
    let args: Vec<_> = env::args_os().skip(1).collect();
    let [target, path] = args.as_slice() else {
        return Err(io::Error::other("usage: parse_one TARGET INPUT"));
    };
    let path = Path::new(path);
    let result = match target.to_str() {
        Some("vdisk") => disk(path)?,
        Some(codec @ ("lz4" | "snappy")) => {
            let bytes = fs::read(path)?;
            let decoded = if codec == "lz4" {
                lz4_block_decompress(&bytes, 65536)
            } else {
                snappy_decompress(&bytes)
            };
            match decoded {
                Ok(out) => {
                    json!({"size": out.len(), "sha256": sha256(&out)})
                }
                Err(_) => rejected("decode", "invalid-block"),
            }
        }
        _ => return Err(io::Error::other("unknown target")),
    };
    println!("{result}");
    Ok(())
}
