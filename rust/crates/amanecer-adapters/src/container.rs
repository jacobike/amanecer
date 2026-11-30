// SPDX-License-Identifier: GPL-3.0-or-later
//! Hash the selected executable in a stopped image before exposing evidence.

use super::{mark_pin, process, require_pins, version, Adapter};
use amanecer_manifest::describe_file;
use amanecer_model::Error;
use serde_json::{json, Value};
use std::{
    fs,
    io::{self, Read},
    path::{Path, PathBuf},
    process::Command,
    time::Duration,
};

const LIMIT: Duration = Duration::from_secs(30);
const DISCOVER: &str = "set -eu; command -v \"$1\"";
pub(super) const RESTRICTIONS: &[&str] = &[
    "--pull=never",
    "--network",
    "none",
    "--read-only",
    "--cap-drop",
    "ALL",
    "--security-opt",
    "no-new-privileges",
];

pub(super) struct Verified {
    image_id: String,
    platform: String,
    container_arch: String,
    binary: Value,
    pub binary_path: String,
}

impl Verified {
    pub(super) fn verify(
        engine: &str,
        image: &str,
        adapter: &Adapter,
        name: &str,
    ) -> Result<Self, Error> {
        let engine_path = process::which(engine)
            .ok_or_else(|| Error::usage("adapter container engine disappeared"))?;
        let spec = adapter
            .binaries
            .get(name)
            .ok_or_else(|| Error::usage("adapter executable is absent from its manifest"))?;
        let info = call(
            &engine_path,
            &["image", "inspect", "--format", "{{json .}}", image],
            "image inspection",
        )?;
        let info: Value = serde_json::from_slice(&info)
            .map_err(|_| Error::usage("invalid adapter container image metadata"))?;
        let image_id = info["Id"].as_str().unwrap_or_default();
        let digest = image_id.strip_prefix("sha256:").unwrap_or(image_id);
        let arch = info["Architecture"].as_str().unwrap_or_default();
        if !valid_id(digest)
            || info["Os"] != "linux"
            || !matches!(
                arch,
                "amd64" | "arm64" | "386" | "arm" | "ppc64le" | "s390x" | "riscv64"
            )
        {
            return Err(Error::usage("invalid adapter container image metadata"));
        }
        let platform = format!(
            "linux-{}",
            match arch {
                "amd64" => "x86_64",
                "arm64" => "aarch64",
                "386" => "x86",
                other => other,
            }
        );
        let container_arch = format!("linux/{arch}");
        let mut verified = Self {
            image_id: format!("sha256:{digest}"),
            platform,
            container_arch,
            binary_path: String::new(),
            binary: Value::Null,
        };
        let mut args = verified.preflight_run(engine, "/bin/sh");
        args.extend(["-c", DISCOVER, "sh", name]);
        let candidate = call(&engine_path, &args, "executable lookup")?;
        let text = std::str::from_utf8(&candidate)
            .map_err(|_| Error::usage("invalid adapter executable path"))?
            .trim_end_matches(['\r', '\n']);
        if !valid_path(text, name) {
            return Err(Error::usage("invalid adapter executable path"));
        }
        verified.binary_path = text.to_owned();
        let sha = verified.copy_hash(engine, &engine_path)?;
        let mut binary = json!({"name":name,"path":text,"version":null,"installed":true,"sha256":sha,"pin":"unpinned"});
        // Reject a hash mismatch before even executing the version probe.
        if spec
            .pinned
            .sha256
            .get(&verified.platform)
            .is_some_and(|expected| *expected != sha)
        {
            binary["pin"] = json!("mismatch");
            require_pins(adapter, std::slice::from_ref(&binary))?;
        }
        if let Some(command) = spec
            .version_cmd
            .as_ref()
            .filter(|command| !command.is_empty())
        {
            let mut args = verified.preflight_run(engine, &verified.binary_path);
            args.extend(command.iter().skip(1).map(String::as_str));
            let mut probe = Command::new(&engine_path);
            probe.args(args);
            if let Ok((_, stdout, stderr)) = process::run(probe, LIMIT) {
                binary["version"] =
                    version(spec, &String::from_utf8_lossy(&[stdout, stderr].concat()))?;
            }
        }
        mark_pin(&mut binary, spec, &verified.platform);
        require_pins(adapter, std::slice::from_ref(&binary))?;
        verified.binary = binary;
        Ok(verified)
    }

    fn preflight_run<'a>(&'a self, engine: &str, entrypoint: &'a str) -> Vec<&'a str> {
        let mut args = vec!["run", "--rm"];
        args.extend(RESTRICTIONS);
        args.extend([
            "--platform",
            &self.container_arch,
            "--entrypoint",
            entrypoint,
            self.engine_image(engine),
        ]);
        args
    }

    fn copy_hash(&self, engine: &str, engine_path: &Path) -> Result<String, Error> {
        let mut options = vec!["create"];
        options.extend(RESTRICTIONS);
        options.extend([
            "--platform",
            &self.container_arch,
            "--entrypoint",
            &self.binary_path,
            self.engine_image(engine),
        ]);
        let id = call(engine_path, &options, "inspection container creation")?;
        let id = std::str::from_utf8(&id)
            .unwrap_or_default()
            .trim_end_matches(['\r', '\n']);
        if !valid_id(id) {
            return Err(Error::usage("invalid adapter inspection container ID"));
        }
        let container = Stopped {
            id,
            engine: engine_path.to_owned(),
        };
        let temporary = tempfile::tempdir().map_err(|err| Error::failed(err.to_string()))?;
        let path = temporary.path().join("binary");
        let dest = path
            .to_str()
            .ok_or_else(|| Error::usage("unsupported adapter inspection directory path"))?;
        call(
            engine_path,
            &[
                "cp",
                "-L",
                &format!("{}:{}", container.id, self.binary_path),
                dest,
            ],
            "executable copy",
        )?;
        let meta = fs::symlink_metadata(&path)
            .map_err(|_| Error::usage("adapter executable was not copied"))?;
        if !meta.is_file() || meta.len() > 64 << 20 {
            return Err(Error::usage(
                "invalid adapter executable in container image",
            ));
        }
        let record =
            describe_file(&path, &["sha256"]).map_err(|err| Error::failed(err.to_string()))?;
        record["sha256"]
            .as_str()
            .map(str::to_owned)
            .ok_or_else(|| Error::failed("adapter hash missing"))
    }

    pub(super) fn engine_image(&self, engine: &str) -> &str {
        if engine == "podman" {
            &self.image_id[7..]
        } else {
            &self.image_id
        }
    }

    pub(super) fn container_arch(&self) -> &str {
        &self.container_arch
    }

    pub(super) fn report(&self) -> Value {
        json!({"container_image":self.image_id,"container_platform":self.platform,"binary":self.binary})
    }
}

struct Stopped<'a> {
    id: &'a str,
    engine: PathBuf,
}

/// The engine writes this ID before starting the tool. It lives outside both
/// bind mounts and is used only to remove this invocation's container.
pub(super) struct ToolId {
    _directory: tempfile::TempDir,
    pub path: PathBuf,
}

impl ToolId {
    pub(super) fn new() -> io::Result<Self> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("tool.cid");
        Ok(Self {
            _directory: directory,
            path,
        })
    }

    pub(super) fn stop(&self, engine: &Path, cwd: &Path) -> io::Result<()> {
        let input = match fs::File::open(&self.path) {
            Ok(file) => file,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(err) => return Err(err),
        };
        let mut text = String::new();
        input.take(128).read_to_string(&mut text)?;
        let id = text.trim_end_matches(['\r', '\n']);
        if !valid_id(id) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid adapter tool container ID",
            ));
        }
        let run = |args: &[&str]| {
            let mut command = Command::new(engine);
            command
                .args(args)
                .current_dir(cwd)
                .env_clear()
                .envs(process::sandbox_env());
            process::run(command, Duration::from_secs(5))
        };
        if run(&["rm", "-fv", id]).is_ok_and(|(status, _, _)| status.success()) {
            return Ok(());
        }
        // The container may have exited and auto-removed as the deadline fired.
        if run(&["ps", "-aq", "--filter", &format!("id={id}")]).is_ok_and(|(status, stdout, _)| {
            status.success() && stdout.iter().all(u8::is_ascii_whitespace)
        }) {
            return Ok(());
        }
        Err(io::Error::other(format!(
            "could not stop adapter tool container {id}"
        )))
    }
}

impl Drop for Stopped<'_> {
    fn drop(&mut self) {
        let _ = call(
            &self.engine,
            &["rm", "-fv", self.id],
            "inspection container cleanup",
        );
    }
}

fn call(engine: &Path, args: &[&str], action: &str) -> Result<Vec<u8>, Error> {
    let mut command = Command::new(engine);
    command.args(args);
    let failed = || Error::usage(format!("adapter container {action} failed"));
    let (status, stdout, _) = process::run(command, LIMIT).map_err(|_| failed())?;
    if !status.success() {
        return Err(failed());
    }
    Ok(stdout)
}

fn valid_id(id: &str) -> bool {
    id.len() == 64
        && id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn valid_path(path: &str, name: &str) -> bool {
    path.len() <= 1024
        && path.rsplit('/').next() == Some(name)
        && path.strip_prefix('/').is_some_and(|inner| {
            inner.split('/').all(|component| {
                !matches!(component, "" | "." | "..")
                    && component
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
            })
        })
}
