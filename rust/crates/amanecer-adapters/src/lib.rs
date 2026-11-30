// SPDX-License-Identifier: GPL-3.0-or-later
#![forbid(unsafe_code)]

mod container;
mod execution;
mod parsers;
mod process;
pub mod safety;

pub use execution::{execute, AdapterRun};
pub use parsers::{output_files, relative_name};

use amanecer_manifest::describe_file;
use amanecer_model::Error;
use process::{run, which};
use regex::Regex;
use serde::Deserialize;
use serde_json::{json, Value};
use std::{collections::BTreeMap, env, process::Command, sync::OnceLock, time::Duration};

const MANIFESTS: &str = include_str!(concat!(env!("OUT_DIR"), "/adapters.json"));

#[derive(Deserialize)]
struct Adapter {
    id: String,
    catalogue: Option<String>,
    summary: Option<String>,
    operations: BTreeMap<String, execution::Operation>,
    binaries: BTreeMap<String, Binary>,
    sandbox: Sandbox,
}

#[derive(Deserialize)]
struct Sandbox {
    container_image: Option<String>,
    max_runtime_s: u64,
    network: bool,
}

#[derive(Deserialize)]
struct Binary {
    version_cmd: Option<Vec<String>>,
    version_regex: Option<String>,
    #[serde(default)]
    pinned: Pin,
}

#[derive(Default, Deserialize)]
struct Pin {
    #[serde(default)]
    version: Value,
    #[serde(default)]
    sha256: BTreeMap<String, String>,
}

fn manifests() -> &'static BTreeMap<String, Adapter> {
    static ALL: OnceLock<BTreeMap<String, Adapter>> = OnceLock::new();
    ALL.get_or_init(|| serde_json::from_str(MANIFESTS).expect("embedded adapter manifests"))
}

pub fn list() -> Value {
    json!({"adapters":manifests().values().map(|adapter|
        json!({"id":adapter.id,"catalogue":adapter.catalogue,"summary":adapter.summary,
               "operations":adapter.operations.keys().collect::<Vec<_>>()})).collect::<Vec<_>>()})
}

pub fn check(ids: &[String]) -> Result<Value, Error> {
    let all = manifests();
    let names = if ids.is_empty() {
        all.keys().collect::<Vec<_>>()
    } else {
        ids.iter().collect()
    };
    let mut adapters = Vec::with_capacity(names.len());
    let platform = platform();
    for name in names {
        let adapter = all.get(name).ok_or_else(|| {
            Error::usage(format!(
                "unknown adapter '{name}'; one of {}",
                all.keys()
                    .map(String::as_str)
                    .collect::<Vec<_>>()
                    .join(", ")
            ))
        })?;
        let binaries = adapter
            .binaries
            .iter()
            .map(|(name, spec)| check_binary(name, spec, &platform))
            .collect::<Result<Vec<_>, _>>()?;
        let installed = binaries.iter().all(|binary| binary["installed"] == true);
        adapters.push(
            json!({"id":name,"catalogue":adapter.catalogue,"binaries":binaries,
                            "installed":installed,"sandbox":sandbox(adapter)}),
        );
    }
    Ok(json!({"adapters":adapters}))
}

fn platform() -> String {
    let os = match env::consts::OS {
        "macos" => "darwin",
        "windows" => "win32",
        other => other,
    };
    let arch = match (os, env::consts::ARCH) {
        ("darwin" | "win32", "aarch64") => "arm64",
        ("win32", "x86_64") => "amd64",
        ("win32", "x86") => "x86",
        (_, other) => other,
    };
    format!("{os}-{arch}")
}

fn check_binary(name: &str, spec: &Binary, platform: &str) -> Result<Value, Error> {
    let mut report = json!({"name":name,"installed":false,"path":null,"version":null,
                            "sha256":null,"pin":"unpinned"});
    let Some(path) = which(name) else {
        return Ok(report);
    };
    report["installed"] = json!(true);
    report["path"] = json!(path);
    let hashes =
        describe_file(&path, &["sha256"]).map_err(|error| Error::failed(error.to_string()))?;
    report["sha256"] = hashes["sha256"].clone();
    if let Some(args) = spec.version_cmd.as_ref().filter(|args| !args.is_empty()) {
        let mut command = Command::new(&path);
        command.args(&args[1..]);
        if let Ok((_, stdout, stderr)) = run(command, Duration::from_secs(20)) {
            let text = String::from_utf8_lossy(&[stdout, stderr].concat()).into_owned();
            report["version"] = version(spec, &text)?;
        }
    }
    mark_pin(&mut report, spec, platform);
    Ok(report)
}

fn version(spec: &Binary, text: &str) -> Result<Value, Error> {
    let pattern = spec.version_regex.as_deref().unwrap_or(r"(\d[\w.\-]*)");
    let regex = Regex::new(pattern).map_err(|error| Error::failed(error.to_string()))?;
    Ok(regex
        .captures(text)
        .and_then(|captures| captures.get(1))
        .map_or(Value::Null, |capture| json!(capture.as_str())))
}

fn mark_pin(report: &mut Value, spec: &Binary, platform: &str) {
    let want_hash = spec
        .pinned
        .sha256
        .get(platform)
        .filter(|value| !value.is_empty())
        .map(String::as_str);
    let want_version = spec
        .pinned
        .version
        .as_str()
        .or_else(|| spec.pinned.version[platform].as_str())
        .filter(|value| !value.is_empty());
    if want_hash.is_some() || want_version.is_some() {
        let mismatched = want_hash.is_some_and(|sha| report["sha256"] != sha)
            || want_version.is_some_and(|version| report["version"] != version);
        report["pin"] = json!(if mismatched { "mismatch" } else { "match" });
    }
}

fn require_pins(adapter: &Adapter, binaries: &[Value]) -> Result<(), Error> {
    for binary in binaries {
        let name = binary["name"].as_str().unwrap_or_default();
        if binary["installed"] != true {
            return Err(Error::usage(format!(
                "adapter {}: {name} is not installed (see `amanecer tools install {}`)",
                adapter.id,
                adapter.catalogue.as_deref().unwrap_or("None")
            )));
        }
        if binary["pin"] == "mismatch" {
            return Err(Error::usage(format!(
                "adapter {}: {name} {} sha256 {} does not match the pinned version/hash",
                adapter.id,
                binary["version"].as_str().unwrap_or("None"),
                binary["sha256"].as_str().unwrap_or("None")
            )));
        }
    }
    Ok(())
}

fn container_image(adapter: &Adapter) -> Option<String> {
    let overrides = env::var("AMANECER_ADAPTER_IMAGES")
        .ok()
        .and_then(|value| serde_json::from_str::<Value>(&value).ok());
    overrides
        .as_ref()
        .and_then(|overrides| overrides[&adapter.id].as_str())
        .filter(|image| !image.is_empty())
        .or(adapter.sandbox.container_image.as_deref())
        .map(str::to_owned)
}

fn sandbox(adapter: &Adapter) -> &'static str {
    let image = container_image(adapter);
    sandbox_for(image.as_deref())
}

fn sandbox_for(image: Option<&str>) -> &'static str {
    if let Some(image) = image.filter(|image| !image.is_empty() && !image.starts_with('-')) {
        if let Some((engine, path)) = ["podman", "docker"]
            .into_iter()
            .find_map(|engine| which(engine).map(|path| (engine, path)))
        {
            let mut command = Command::new(path);
            command.args(["image", "inspect", image]);
            if run(command, Duration::from_secs(30)).is_ok_and(|(status, _, _)| status.success()) {
                return engine;
            }
        }
    }
    if cfg!(target_os = "linux") && which("bwrap").is_some() {
        "bwrap"
    } else {
        "none"
    }
}
