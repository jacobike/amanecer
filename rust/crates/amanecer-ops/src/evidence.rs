// SPDX-License-Identifier: GPL-3.0-or-later
//! The v1 evidence registry shared with the Python CLI.

use super::case::{case_log, nonce};
use amanecer_manifest::describe_file;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    fs::{self, File, Metadata, OpenOptions},
    io::{self, Read, Write},
    path::{self, Component, Path, PathBuf},
    time::UNIX_EPOCH,
};

const REGISTRY: &str = "evidence.json";
const LIMIT: u64 = 64 << 20;

#[derive(Deserialize, Serialize)]
pub(crate) struct Entry {
    path: PathBuf,
    size: u64,
    mtime_ns: i128,
    sha256: String,
}

type Registry = BTreeMap<String, Entry>;

pub(crate) fn normalize(path: &Path) -> io::Result<PathBuf> {
    let mut absolute = PathBuf::new();
    for part in path::absolute(path)?.components() {
        match part {
            Component::ParentDir => {
                absolute.pop();
            }
            Component::CurDir => {}
            _ => absolute.push(part),
        }
    }
    Ok(absolute)
}

fn fingerprint(meta: &Metadata) -> io::Result<(u64, i128)> {
    if !meta.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "evidence must be a regular file",
        ));
    }
    let mtime = match meta.modified()?.duration_since(UNIX_EPOCH) {
        Ok(duration) => duration.as_nanos() as i128,
        Err(error) => -(error.duration().as_nanos() as i128),
    };
    Ok((meta.len(), mtime))
}

fn load(case: &Path) -> io::Result<Registry> {
    let path = case.join(REGISTRY);
    match fs::symlink_metadata(&path) {
        Ok(meta) if !meta.is_file() => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "evidence registry must be a regular file",
            ));
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Registry::new()),
        Err(error) => return Err(error),
        Ok(_) => {}
    }
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let input = options.open(path)?;
    if !input.metadata()?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "evidence registry must be a regular file",
        ));
    }
    let mut bytes = Vec::new();
    input.take(LIMIT + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > LIMIT {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "evidence registry exceeds its read budget",
        ));
    }
    serde_json::from_slice(&bytes).map_err(io::Error::other)
}

fn existing(registry: &Registry, path: &Path, size: u64, mtime_ns: i128) -> Option<Value> {
    registry
        .iter()
        .find(|(_, entry)| entry.path == path && entry.size == size && entry.mtime_ns == mtime_ns)
        .map(|(id, entry)| result(id, entry, true))
}

pub(crate) fn registered(case: &Path, path: &Path) -> io::Result<Option<Value>> {
    let (size, mtime_ns) = fingerprint(&fs::metadata(path)?)?;
    Ok(existing(&load(case)?, path, size, mtime_ns))
}

pub(crate) fn inspect(path: PathBuf) -> io::Result<Entry> {
    let (size, mtime_ns) = fingerprint(&fs::metadata(&path)?)?;
    let hashes = describe_file(&path, &["sha256"])?;
    if hashes["size"].as_u64() != Some(size)
        || fingerprint(&fs::metadata(&path)?)? != (size, mtime_ns)
    {
        return Err(io::Error::other("evidence changed while hashing"));
    }
    let sha256 = hashes["sha256"]
        .as_str()
        .ok_or_else(|| io::Error::other("evidence hash is missing"))?
        .to_owned();
    Ok(Entry {
        path,
        size,
        mtime_ns,
        sha256,
    })
}

fn result(id: &str, entry: &Entry, already_registered: bool) -> Value {
    json!({"id":id,"path":entry.path,"size":entry.size,"mtime_ns":entry.mtime_ns,"sha256":entry.sha256,
           "already_registered":already_registered})
}

pub(crate) fn register(case: &Path, entry: Entry) -> io::Result<Value> {
    let lock = case_log(&case.join("evidence.lock"))?;
    fs4::FileExt::lock(&lock)?;
    let mut registry = load(case)?;
    if fingerprint(&fs::metadata(&entry.path)?)? != (entry.size, entry.mtime_ns) {
        return Err(io::Error::other("evidence changed before registration"));
    }
    if let Some(previous) = existing(&registry, &entry.path, entry.size, entry.mtime_ns) {
        return Ok(previous);
    }
    let id = format!(
        "ev-{}",
        entry
            .sha256
            .get(..16)
            .ok_or_else(|| io::Error::other("invalid evidence hash"))?
    );
    let response = result(&id, &entry, false);
    registry.insert(id, entry);
    let temporary = case.join(format!(".evidence-{}.tmp", nonce::<8>()?));
    let mut file = File::create_new(&temporary)?;
    let saved = (|| {
        serde_json::to_writer_pretty(&mut file, &registry).map_err(io::Error::other)?;
        file.write_all(b"\n")?;
        file.sync_all()?;
        drop(file);
        fs::rename(&temporary, case.join(REGISTRY))
    })();
    if saved.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    saved.map(|()| response)
}

pub(crate) fn is_id(value: &str) -> bool {
    value.strip_prefix("ev-").is_some_and(|hex| {
        hex.len() == 16
            && hex
                .bytes()
                .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
    })
}

pub(crate) fn resolve(case: &Path, id: &str) -> Result<Value, String> {
    let entries = load(case).map_err(|_| format!("unknown evidence id {id}"))?;
    let entry = entries
        .get(id)
        .ok_or_else(|| format!("unknown evidence id {id}"))?;
    let observed = fs::metadata(&entry.path).and_then(|meta| fingerprint(&meta));
    if !observed.is_ok_and(|fingerprint| fingerprint == (entry.size, entry.mtime_ns)) {
        return Err(format!(
            "{id}: {} changed since it was registered",
            entry.path.display()
        ));
    }
    Ok(json!(entry.path))
}
