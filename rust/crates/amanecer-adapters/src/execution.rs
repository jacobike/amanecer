// SPDX-License-Identifier: GPL-3.0-or-later
use super::{
    check_binary,
    container::{ToolId, Verified, RESTRICTIONS},
    container_image, manifests, parsers, platform,
    process::{sandbox_env, which},
    require_pins, sandbox_for,
};
use amanecer_model::Error;
use regex::Regex;
use serde::Deserialize;
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    fs::{self, File},
    io::{self, Read, Seek, SeekFrom, Write},
    path::{self, Component, Path, PathBuf},
    process::{Command, Stdio},
    sync::LazyLock,
    thread,
    time::{Duration, Instant},
};

#[derive(Deserialize)]
pub(super) struct Operation {
    argv: Vec<String>,
    input_types: Vec<String>,
    output_types: Vec<String>,
    params: BTreeMap<String, Parameter>,
    parser: String,
    stdout_to: Option<String>,
}

#[derive(Deserialize)]
struct Parameter {
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    values: Vec<String>,
    #[serde(default)]
    required: bool,
    position: Option<String>,
    argv: Vec<String>,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AdapterRun {
    pub id: String,
    pub operation: String,
    pub input: PathBuf,
    pub output: PathBuf,
    pub param: Vec<String>,
    pub unsandboxed: bool,
    pub timeout: Option<f64>,
}

pub fn execute(args: &AdapterRun) -> Result<Value, Error> {
    let known = manifests();
    let adapter = known
        .get(&args.id)
        .ok_or_else(|| Error::usage(format!("unknown adapter '{}'", args.id)))?;
    let operation = adapter.operations.get(&args.operation).ok_or_else(|| {
        Error::usage(format!(
            "adapter {} has no operation '{}'; one of {}",
            args.id,
            args.operation,
            adapter
                .operations
                .keys()
                .cloned()
                .collect::<Vec<_>>()
                .join(", ")
        ))
    })?;
    let input = path::absolute(&args.input).map_err(failed)?;
    if !input.exists() {
        return Err(Error::usage(format!(
            "input not found: {}",
            args.input.display()
        )));
    }
    let output = path::absolute(&args.output).map_err(failed)?;
    refuse_overlap(&input, &output)?;
    let input_str = as_argument(&input)?;
    let output_str = as_argument(&output)?;
    let argv = build_argv(operation, input_str, output_str, &args.param)?;
    let seconds = args
        .timeout
        .filter(|n| *n != 0.0)
        .unwrap_or(adapter.sandbox.max_runtime_s as f64);
    let timeout = Duration::try_from_secs_f64(seconds)
        .map_err(|_| Error::usage("invalid adapter timeout"))?;
    if adapter.sandbox.network {
        return Err(Error::usage(
            "adapter manifests must disable network access",
        ));
    }
    let image = container_image(adapter);
    let sandbox = sandbox_for(image.as_deref());
    if sandbox == "none" && !args.unsandboxed {
        return Err(Error::usage(format!("adapter {}: no sandbox available (container image {}, no bwrap); refusing. Give --unsandboxed to run it directly, which the manifest records",
            args.id, image.as_deref().unwrap_or("not set"))));
    }
    let (wrapped, binaries) = if matches!(sandbox, "podman" | "docker") {
        let verified = Verified::verify(
            sandbox,
            image.as_deref().expect("local image"),
            adapter,
            &argv[0],
        )?;
        (
            Some(container_argv(sandbox, &verified, &argv, &input, &output)?),
            verified.report(),
        )
    } else {
        let platform = platform();
        let binaries = adapter
            .binaries
            .iter()
            .map(|(name, spec)| check_binary(name, spec, &platform))
            .collect::<Result<Vec<_>, _>>()?;
        require_pins(adapter, &binaries)?;
        let wrapped = (sandbox == "bwrap").then(|| bwrap_argv(&argv, input_str, output_str));
        (wrapped, json!(binaries))
    };
    new_or_empty(&output)?;
    let full = wrapped.as_ref().unwrap_or(&argv);
    let exe = which(&full[0])
        .ok_or_else(|| Error::failed(format!("adapter executable {} disappeared", full[0])))?;
    let mut executable = path::absolute(exe).map_err(failed)?;
    if sandbox == "none" {
        if let Some(binary) = binaries
            .as_array()
            .into_iter()
            .flatten()
            .find(|bin| bin["name"] == full[0])
        {
            executable = path::absolute(Path::new(
                binary["path"].as_str().expect("installed binary"),
            ))
            .map_err(failed)?;
        }
    }
    let start = Instant::now();
    let (code, mut stdout, mut stderr) = capture(
        executable,
        &full[1..],
        &output,
        timeout,
        matches!(sandbox, "podman" | "docker"),
    )
    .map_err(failed)?;
    let duration = (start.elapsed().as_secs_f64() * 1000.0).round() / 1000.0;
    if let Some(filename) = operation
        .stdout_to
        .as_deref()
        .filter(|_| stdout.metadata().is_ok_and(|meta| meta.len() != 0))
    {
        let mut file = create_report(&output, filename).map_err(failed)?;
        io::copy(&mut stdout, &mut file).map_err(failed)?;
        stdout.rewind().map_err(failed)?;
    }
    let (records, files, summary) = if code != 0 {
        (vec![], vec![], json!({}))
    } else {
        let mut text = Vec::new();
        if matches!(
            operation.parser.as_str(),
            "tsk-bodyfile-v1"
                | "mmls-text-v1"
                | "libyal-info-text-v1"
                | "ewfverify-text-v1"
                | "qemu-img-info-json-v1"
        ) {
            (&mut stdout)
                .take((64 << 20) + 1)
                .read_to_end(&mut text)
                .map_err(failed)?;
            if text.len() > (64 << 20) {
                return Err(Error::usage("adapter text exceeds its parser budget"));
            }
        }
        parsers::parse(&operation.parser, &String::from_utf8_lossy(&text), &output)
            .map_err(|error| Error::usage(error.to_string()))?
    };
    let end = stderr.metadata().map_err(failed)?.len();
    stderr
        .seek(SeekFrom::Start(end.saturating_sub(8192)))
        .map_err(failed)?;
    let mut tail = Vec::new();
    stderr.read_to_end(&mut tail).map_err(failed)?;
    let text = String::from_utf8_lossy(&tail);
    let offset = text
        .char_indices()
        .rev()
        .nth(1999)
        .map_or(0, |(index, _)| index);
    let result = json!({
        "adapter":args.id,"operation":args.operation,"catalogue":adapter.catalogue,"argv":argv,
        "sandbox":sandbox,"unsandboxed":sandbox == "none","sandboxed_argv":wrapped,
        "binaries":binaries,
        "exit_code":code,"stderr_tail":&text[offset..],"duration_seconds":duration,
        "input_types":operation.input_types,"output_types":operation.output_types,"parser":operation.parser,
        "records":records,"files":files,"summary":summary
    });
    let mut file = create_report(&output, "adapter-result.json").map_err(failed)?;
    serde_json::to_writer_pretty(&mut file, &result).map_err(failed)?;
    file.write_all(b"\n").map_err(failed)?;
    Ok(result)
}

fn failed(error: impl std::fmt::Display) -> Error {
    Error::failed(error.to_string())
}

fn as_argument(path: &Path) -> Result<&str, Error> {
    path.to_str()
        .ok_or_else(|| Error::usage("adapter paths must be UTF-8"))
}

fn new_or_empty(path: &Path) -> Result<(), Error> {
    if path.exists() {
        if !path.is_dir() || fs::read_dir(path).map_err(failed)?.next().is_some() {
            return Err(Error::usage(format!(
                "output {} is not a new or empty directory",
                path.display()
            )));
        }
    } else {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(failed)?;
        }
        fs::create_dir(path).map_err(failed)?;
    }
    Ok(())
}

fn candidate(path: &Path) -> io::Result<PathBuf> {
    match fs::canonicalize(path) {
        Ok(path) => Ok(path),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            let parent = path
                .parent()
                .ok_or(io::Error::from(io::ErrorKind::InvalidInput))?;
            let name = path
                .file_name()
                .ok_or(io::Error::from(io::ErrorKind::InvalidInput))?;
            Ok(candidate(parent)?.join(name))
        }
        Err(error) => Err(error),
    }
}

fn refuse_overlap(input: &Path, output: &Path) -> Result<(), Error> {
    let input = candidate(input).map_err(failed)?;
    let output = candidate(output).map_err(failed)?;
    if input.starts_with(&output) || output.starts_with(&input) {
        return Err(Error::usage(format!(
            "output {:?} overlaps input {:?}; give a separate location",
            output, input
        )));
    }
    Ok(())
}

fn create_report(output: &Path, name: &str) -> io::Result<File> {
    let mut parts = Path::new(name).components();
    let (Some(Component::Normal(_)), None) = (parts.next(), parts.next()) else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "adapter report name must be a single component",
        ));
    };
    File::create_new(output.join(name))
}

fn build_argv(
    spec: &Operation,
    input: &str,
    output: &str,
    args: &[String],
) -> Result<Vec<String>, Error> {
    static PLACEHOLDER: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"\{([a-z_]+)\}").expect("placeholder syntax"));
    static NAME: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"^[A-Za-z0-9._][A-Za-z0-9._-]{0,127}$").expect("parameter syntax")
    });
    let mut values = BTreeMap::new();
    for arg in args {
        let (key, value) = arg
            .split_once('=')
            .ok_or_else(|| Error::usage("--param takes NAME=VALUE"))?;
        let param = spec
            .params
            .get(key)
            .ok_or_else(|| Error::usage(format!("unknown adapter parameter {key}")))?;
        let value = match param.kind.as_str() {
            "integer"
                if (1..=19).contains(&value.len()) && value.bytes().all(|b| b.is_ascii_digit()) =>
            {
                value.parse::<u64>().expect("at most 19 digits").to_string()
            }
            "enum" if param.values.iter().any(|allowed| allowed == value) => value.to_owned(),
            "name" if NAME.is_match(value) => value.to_owned(),
            _ => return Err(Error::usage(format!("invalid adapter parameter {key}"))),
        };
        values.insert(key, value);
    }
    for (key, param) in &spec.params {
        if param.required && !values.contains_key(key.as_str()) {
            return Err(Error::usage(format!("adapter parameter {key} is required")));
        }
    }
    let fill = |token: &String| {
        let mut result = String::new();
        let mut offset = 0;
        for m in PLACEHOLDER.captures_iter(token) {
            let span = m.get(0).expect("placeholder span");
            result.push_str(&token[offset..span.start()]);
            let replacement = match &m[1] {
                "input" => input,
                "output" => output,
                key => values.get(key).ok_or_else(|| {
                    Error::usage(format!("template placeholder {{{key}}} has no value"))
                })?,
            };
            result.push_str(replacement);
            offset = span.end();
        }
        result.push_str(&token[offset..]);
        Ok(result)
    };
    let mut argv = spec
        .argv
        .iter()
        .map(fill)
        .collect::<Result<Vec<_>, Error>>()?;
    for (name, param) in &spec.params {
        if values.contains_key(name.as_str()) {
            let offset = if param.position.as_deref() == Some("end") {
                argv.len()
            } else {
                argv.iter()
                    .position(|arg| arg == input)
                    .unwrap_or(argv.len())
            };
            argv.splice(
                offset..offset,
                param.argv.iter().map(fill).collect::<Result<Vec<_>, _>>()?,
            );
        }
    }
    Ok(argv)
}

fn container_argv(
    engine: &str,
    verified: &Verified,
    argv: &[String],
    input: &Path,
    output: &Path,
) -> Result<Vec<String>, Error> {
    let input_str = as_argument(input)?;
    let output_str = as_argument(output)?;
    let name = input
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| Error::usage("invalid adapter input name"))?;
    let mount = format!("/evidence/{name}");
    let mut full = [engine, "run", "--rm"].map(str::to_owned).to_vec();
    full.extend(RESTRICTIONS.iter().copied().map(str::to_owned));
    full.extend(["--tmpfs", "/tmp", "-w", "/out"].map(str::to_owned));
    full.extend([
        "-v".into(),
        format!("{input_str}:{mount}:ro"),
        "-v".into(),
        format!("{output_str}:/out:rw"),
    ]);
    #[cfg(unix)]
    full.extend([
        "--user".into(),
        format!(
            "{}:{}",
            rustix::process::getuid().as_raw(),
            rustix::process::getgid().as_raw()
        ),
    ]);
    full.extend(
        [
            "--platform",
            verified.container_arch(),
            "--entrypoint",
            &verified.binary_path,
            verified.engine_image(engine),
        ]
        .map(str::to_owned),
    );
    full.extend(
        argv.iter()
            .skip(1)
            .map(|arg| arg.replace(input_str, &mount).replace(output_str, "/out")),
    );
    Ok(full)
}

fn bwrap_argv(argv: &[String], input: &str, output: &str) -> Vec<String> {
    let mut full = [
        "bwrap",
        "--unshare-all",
        "--die-with-parent",
        "--new-session",
        "--proc",
        "/proc",
        "--dev",
        "/dev",
        "--tmpfs",
        "/tmp",
    ]
    .map(str::to_owned)
    .to_vec();
    for root in ["/usr", "/bin", "/lib", "/lib64", "/sbin", "/etc"]
        .into_iter()
        .filter(|root| Path::new(root).exists())
    {
        full.extend(["--ro-bind", root, root].map(str::to_owned));
    }
    full.extend(["--ro-bind", input, input, "--bind", output, output, "--"].map(str::to_owned));
    full.extend_from_slice(argv);
    full
}

fn capture(
    executable: PathBuf,
    args: &[String],
    cwd: &Path,
    timeout: Duration,
    container: bool,
) -> io::Result<(i32, File, File)> {
    let mut stdout = tempfile::tempfile()?;
    let mut stderr = tempfile::tempfile()?;
    let mut command = Command::new(&executable);
    let container_id = container.then(ToolId::new).transpose()?;
    if let Some(id) = &container_id {
        // The private CID file is engine bookkeeping. Record the portable
        // sandbox arguments separately from this invocation-local path.
        let (operation, flags) = args
            .split_first()
            .ok_or_else(|| io::Error::other("missing adapter container command"))?;
        command
            .arg(operation)
            .arg("--cidfile")
            .arg(&id.path)
            .args(flags);
    } else {
        command.args(args);
    }
    command
        .current_dir(cwd)
        .env_clear()
        .envs(sandbox_env())
        .stdin(Stdio::null())
        .stdout(stdout.try_clone()?)
        .stderr(stderr.try_clone()?);
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        command.process_group(0);
    }
    let mut child = command.spawn()?;
    let started = Instant::now();
    let code = loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                #[cfg(unix)]
                {
                    use std::os::unix::process::ExitStatusExt;
                    break status
                        .code()
                        .unwrap_or_else(|| -status.signal().unwrap_or(1));
                }
                #[cfg(not(unix))]
                break status.code().unwrap_or(1);
            }
            Ok(None) if started.elapsed() < timeout => thread::sleep(
                timeout
                    .saturating_sub(started.elapsed())
                    .min(Duration::from_millis(2)),
            ),
            pending => {
                #[cfg(unix)]
                {
                    use rustix::process::{kill_process_group, Pid, Signal};
                    if let Some(group) = i32::try_from(child.id()).ok().and_then(Pid::from_raw) {
                        let _ = kill_process_group(group, Signal::KILL);
                    }
                }
                let _ = child.kill();
                let _ = child.wait();
                if let Some(id) = &container_id {
                    id.stop(&executable, cwd)?;
                }
                pending?;
                stderr.seek(SeekFrom::End(0))?;
                stderr.write_all(b"\ntimed out")?;
                break 124;
            }
        }
    };
    stdout.rewind()?;
    stderr.rewind()?;
    Ok((code, stdout, stderr))
}
