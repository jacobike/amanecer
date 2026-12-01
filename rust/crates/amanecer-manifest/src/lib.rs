// SPDX-License-Identifier: GPL-3.0-or-later
#![forbid(unsafe_code)]

use md5::digest::{Digest, DynDigest};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::Sha256;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
    io::{self, Read, Write},
    path::{self, Component, Path, PathBuf},
    sync::OnceLock,
};

const MANIFEST: &str = "amanecer-run.json";
const MANIFEST_LIMIT: u64 = 64 << 20;

static EXECUTABLE: OnceLock<PathBuf> = OnceLock::new();
static EXECUTABLE_SHA256: OnceLock<Option<String>> = OnceLock::new();

/// Associate subsequent CLI manifests with this executable. Library callers leave it unset.
pub fn register_executable(path: PathBuf) {
    let _ = EXECUTABLE.set(path);
}

pub fn digest(data: &[u8]) -> String {
    hex(&Sha256::digest(data))
}

pub fn write_manifest(
    file: &mut impl Write,
    deterministic: &Value,
    timing: &Value,
) -> io::Result<String> {
    let mut with_identity;
    let deterministic = if let Some(executable) = EXECUTABLE.get() {
        let sha256 = EXECUTABLE_SHA256.get_or_init(|| {
            hashes(executable, &BTreeSet::from(["sha256"]))
                .ok()
                .and_then(|(_, mut digests)| digests.remove("sha256"))
        });
        with_identity = deterministic.clone();
        if let Some(software) = with_identity
            .get_mut("software")
            .and_then(Value::as_object_mut)
        {
            software.insert("executable_sha256".into(), json!(sha256));
        }
        &with_identity
    } else {
        deterministic
    };
    let canonical = serde_json::to_vec_pretty(deterministic).map_err(io::Error::other)?;
    let hash = digest(&canonical);
    let doc = json!({"amanecer_run_manifest": 1, "deterministic": deterministic,
                     "deterministic_sha256": hash, "timing": timing});
    let mut encoded = serde_json::to_vec_pretty(&doc).map_err(io::Error::other)?;
    encoded.push(b'\n');
    file.write_all(&encoded)?;
    Ok(hash)
}

pub fn describe_file(file: &Path, algorithms: &[&str]) -> io::Result<Value> {
    if algorithms.is_empty() {
        return Ok(
            json!({"size": fs::metadata(file)?.len(), "hash": "skipped (--no-hash-inputs)"}),
        );
    }
    let (size, hashes) = hashes(file, &algorithms.iter().copied().collect())?;
    let mut report = json!(hashes);
    report["size"] = json!(size);
    Ok(report)
}

#[derive(Deserialize)]
struct ExpectedOutput {
    path: String,
    size: u64,
    sha256: String,
    #[serde(flatten)]
    extra: BTreeMap<String, Value>,
}

#[derive(Deserialize)]
struct Deterministic {
    output_root: Option<PathBuf>,
    output_kind: Option<String>,
    #[serde(default)]
    hash_algorithms: Option<Vec<String>>,
    outputs: Vec<ExpectedOutput>,
}

pub fn verify(target: &Path) -> io::Result<Value> {
    let directory = if target.is_dir() {
        Some(path::absolute(target)?)
    } else {
        None
    };
    let manifest = path::absolute(if directory.is_some() {
        target.join(MANIFEST)
    } else {
        target.to_owned()
    })?;
    let mut data = Vec::new();
    File::open(&manifest)?
        .take(MANIFEST_LIMIT + 1)
        .read_to_end(&mut data)?;
    if data.len() as u64 > MANIFEST_LIMIT {
        return Err(invalid("manifest exceeds its read budget"));
    }
    let doc: Value = serde_json::from_slice(&data).map_err(io::Error::other)?;
    let canonical = serde_json::to_vec_pretty(&doc["deterministic"]).map_err(io::Error::other)?;
    let self_consistent =
        doc["deterministic_sha256"].as_str() == Some(&hex(&Sha256::digest(canonical)));
    let det: Deterministic =
        serde_json::from_value(doc["deterministic"].clone()).map_err(io::Error::other)?;
    let is_dir = det.output_kind.as_deref() == Some("dir");
    let root = if is_dir {
        directory.or(det.output_root)
    } else {
        det.output_root
    };
    let mut report = json!({"manifest":manifest, "modified":[], "missing":[], "extra":[],
                            "ok":0,"manifest_self_consistent":self_consistent});
    let Some(root) = root else {
        report["note"] = json!("this run wrote no output files");
        return Ok(report);
    };
    let root = path::absolute(root)?;
    let algorithms = det.hash_algorithms.unwrap_or_default();
    let algorithms: BTreeSet<_> = algorithms
        .iter()
        .map(String::as_str)
        .chain(std::iter::once("sha256"))
        .collect();
    let mut listed = BTreeSet::new();
    let mut missing = Vec::new();
    let mut modified = Vec::new();
    let mut ok = 0;
    for output in det.outputs {
        let relative = Path::new(&output.path);
        if output.path.is_empty()
            || relative
                .components()
                .any(|part| !matches!(part, Component::Normal(_)))
        {
            return Err(invalid(
                "manifest output path must be relative to the output root",
            ));
        }
        let file = root.join(relative);
        listed.insert(file.clone());
        if !regular_inside(&root, relative)? {
            missing.push(output.path);
            continue;
        }
        let (size, got) = hashes(&file, &algorithms)?;
        let mismatch = got.iter().any(|(&key, actual)| {
            if key == "sha256" {
                return actual != &output.sha256;
            }
            output
                .extra
                .get(key)
                .and_then(Value::as_str)
                .is_some_and(|expected| actual != expected)
        });
        if size == output.size && !mismatch {
            ok += 1;
        } else {
            modified.push(json!({"path":output.path,"expected_sha256":output.sha256,
                "actual_sha256":got["sha256"],"expected_size":output.size,"actual_size":size}));
        }
    }
    let mut extra = Vec::new();
    if is_dir && root.is_dir() {
        let mut summary = manifest.with_extension("txt");
        if summary == manifest {
            summary = manifest.with_extension("txt.txt");
        }
        walk(&root, &mut |file| {
            if !listed.contains(file) && file != manifest && file != summary {
                let relative = file.strip_prefix(&root).expect("walk starts at root");
                let name = relative
                    .iter()
                    .map(|part| part.to_string_lossy())
                    .collect::<Vec<_>>()
                    .join("/");
                extra.push(name);
            }
        })?;
    }
    report["verified"] =
        json!(self_consistent && missing.is_empty() && modified.is_empty() && extra.is_empty());
    report["ok"] = json!(ok);
    report["missing"] = json!(missing);
    report["modified"] = json!(modified);
    report["extra"] = json!(extra);
    Ok(report)
}

fn regular_inside(root: &Path, relative: &Path) -> io::Result<bool> {
    let mut path = root.to_owned();
    let mut parts = relative.components().peekable();
    while let Some(part) = parts.next() {
        path.push(part.as_os_str());
        let metadata = match fs::symlink_metadata(&path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
            Err(error) => return Err(error),
        };
        if metadata.is_symlink() {
            return Ok(false);
        }
        if parts.peek().is_none() {
            return Ok(metadata.is_file());
        }
        if !metadata.is_dir() {
            return Ok(false);
        }
    }
    Ok(false)
}

fn hashes<'a>(
    file: &Path,
    algorithms: &BTreeSet<&'a str>,
) -> io::Result<(u64, BTreeMap<&'a str, String>)> {
    let mut hashers = Vec::<(_, Box<dyn DynDigest>)>::new();
    for &name in algorithms {
        let digest: Box<dyn DynDigest> = match name {
            "md5" => Box::new(md5::Md5::default()),
            "sha1" => Box::new(sha1::Sha1::default()),
            "sha256" => Box::new(Sha256::default()),
            _ => return Err(invalid("unsupported manifest digest algorithm")),
        };
        hashers.push((name, digest));
    }
    let mut f = File::open(file)?;
    let mut buf = vec![0; 256 << 10];
    let mut size = 0;
    loop {
        let count = f.read(&mut buf)?;
        if count == 0 {
            break;
        }
        size += count as u64;
        for (_, hasher) in &mut hashers {
            hasher.update(&buf[..count]);
        }
    }
    Ok((
        size,
        hashers
            .into_iter()
            .map(|(name, hasher)| (name, hex(&hasher.finalize())))
            .collect(),
    ))
}

fn walk(base: &Path, file: &mut impl FnMut(&Path)) -> io::Result<()> {
    let mut entries = fs::read_dir(base)?.collect::<io::Result<Vec<_>>>()?;
    entries.sort_by_key(fs::DirEntry::file_name);
    let mut dirs = Vec::new();
    for entry in entries {
        let ty = entry.file_type()?;
        if ty.is_file() {
            file(&entry.path());
        } else if ty.is_dir() {
            dirs.push(entry.path());
        }
    }
    for dir in dirs {
        walk(&dir, file)?;
    }
    Ok(())
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|value| format!("{value:02x}")).collect()
}

fn invalid(reason: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, reason)
}
