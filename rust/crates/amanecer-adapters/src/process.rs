// SPDX-License-Identifier: GPL-3.0-or-later
use std::{
    env,
    ffi::OsString,
    fs,
    io::{self, Read},
    path::{Path, PathBuf},
    process::{Command, ExitStatus, Stdio},
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};

pub(super) fn sandbox_env() -> impl Iterator<Item = (&'static str, OsString)> {
    ["PATH", "LANG", "LC_ALL", "HOME", "TMPDIR", "SystemRoot"]
        .into_iter()
        .filter_map(|key| env::var_os(key).map(|value| (key, value)))
}

pub(super) fn which(name: &str) -> Option<PathBuf> {
    let fallback = if cfg!(windows) { "" } else { "/bin:/usr/bin" };
    let path = env::var_os("PATH").unwrap_or_else(|| fallback.into());
    if path.is_empty() {
        return None;
    }
    env::split_paths(&path).find_map(|directory| candidate(&directory.join(name)))
}

#[cfg(unix)]
fn candidate(path: &Path) -> Option<PathBuf> {
    use rustix::fs::{access, Access};
    (fs::metadata(path).is_ok_and(|meta| meta.is_file()) && access(path, Access::EXEC_OK).is_ok())
        .then(|| path.to_path_buf())
}

#[cfg(windows)]
fn candidate(path: &Path) -> Option<PathBuf> {
    let extensions =
        env::var("PATHEXT").unwrap_or_else(|_| ".COM;.EXE;.BAT;.CMD;.VBS;.JS;.WSF;.MSC".into());
    // Use native executables. Batch scripts would go through cmd.exe.
    extensions
        .split(';')
        .filter(|ext| matches!(ext.to_ascii_uppercase().as_str(), ".EXE" | ".COM"))
        .map(|ext| path.with_extension(ext.trim_start_matches('.')))
        .find(|path| fs::metadata(path).is_ok_and(|meta| meta.is_file()))
}

#[cfg(not(any(unix, windows)))]
fn candidate(path: &Path) -> Option<PathBuf> {
    path.is_file().then(|| path.to_path_buf())
}

pub(super) fn run(
    mut command: Command,
    timeout: Duration,
) -> io::Result<(ExitStatus, Vec<u8>, Vec<u8>)> {
    let start = Instant::now();
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let stdout = child.stdout.take().expect("stdout is piped");
    let stderr = child.stderr.take().expect("stderr is piped");
    let stdout = background_capture(stdout);
    let stderr = background_capture(stderr);
    let result = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Ok(status),
            Ok(None) if start.elapsed() < timeout => thread::sleep(Duration::from_millis(2)),
            result => {
                let _ = child.kill();
                let _ = child.wait();
                break Err(result.err().unwrap_or_else(|| {
                    io::Error::new(io::ErrorKind::TimedOut, "adapter check timed out")
                }));
            }
        }
    };
    let status = result?;
    let receive = |pipe: mpsc::Receiver<io::Result<Vec<u8>>>| {
        pipe.recv_timeout(timeout.saturating_sub(start.elapsed()))
            .map_err(|error| io::Error::other(error.to_string()))?
    };
    let stdout = receive(stdout)?;
    let stderr = receive(stderr)?;
    Ok((status, stdout, stderr))
}

fn background_capture(pipe: impl Read + Send + 'static) -> mpsc::Receiver<io::Result<Vec<u8>>> {
    let (sender, receiver) = mpsc::sync_channel(1);
    thread::spawn(move || {
        let _ = sender.send(capture(pipe));
    });
    receiver
}

fn capture(mut input: impl Read) -> io::Result<Vec<u8>> {
    // Only version and availability probes use this capture path.
    let mut captured = Vec::new();
    (&mut input).take(1 << 20).read_to_end(&mut captured)?;
    io::copy(&mut input, &mut io::sink())?;
    Ok(captured)
}
