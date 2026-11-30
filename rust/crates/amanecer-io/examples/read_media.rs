// SPDX-License-Identifier: GPL-3.0-or-later
#![forbid(unsafe_code)]

use amanecer_io::{ByteSource, Format, Image};
use sha2::{Digest, Sha256};
use std::{
    env,
    io::{self, Write},
    path::{Path, PathBuf},
};

fn main() -> io::Result<()> {
    let mut args = env::args_os().skip(1);
    let path = args
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "image path is required"))?;
    let mut only_hash = false;
    let mut snapshot = None;
    let mut parents = Vec::new();
    while let Some(arg) = args.next() {
        if arg == "--sha256" {
            only_hash = true;
        } else if arg == "--snapshot" && snapshot.is_none() {
            snapshot = Some(
                args.next()
                    .and_then(|name| name.into_string().ok())
                    .ok_or_else(|| {
                        io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "snapshot ID or name is required",
                        )
                    })?,
            );
        } else if arg == "--parent" {
            parents.push(PathBuf::from(args.next().ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "parent path is required")
            })?));
        } else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "unknown reader argument",
            ));
        }
    }
    let mut image = if snapshot.is_some() || !parents.is_empty() {
        let mut parent = None;
        for path in parents.iter().rev() {
            parent = Some(match parent {
                Some(layer) => Image::open_with_parent(path, layer)?,
                None => Image::open(path, Format::Auto)?,
            });
        }
        if snapshot.is_some() {
            Image::open_qcow2_view(Path::new(&path), snapshot.as_deref(), parent)?
        } else if let Some(layer) = parent {
            Image::open_with_parent(Path::new(&path), layer)?
        } else {
            Image::open(Path::new(&path), Format::Auto)?
        }
    } else {
        Image::open(Path::new(&path), Format::Auto)?
    };
    let mut stdout = io::stdout().lock();
    let mut data = [0; 65536];
    let mut hash = Sha256::new();
    let mut offset = 0;
    while offset < image.len() {
        let count = (image.len() - offset).min(data.len() as u64) as usize;
        image.read_at(offset, &mut data[..count])?;
        if only_hash {
            hash.update(&data[..count]);
        } else {
            stdout.write_all(&data[..count])?;
        }
        offset += count as u64;
    }
    if only_hash {
        for byte in hash.finalize() {
            write!(stdout, "{byte:02x}")?;
        }
        writeln!(stdout)?;
    }
    Ok(())
}
