// SPDX-License-Identifier: GPL-3.0-or-later
//! Time-limited read workers return results to the parent, which alone writes case files.

use amanecer_model::Error;
use amanecer_ops::{
    case::{client_operation, execute_with, prepare, Prepared},
    Operation,
};
use serde_json::{json, Value};
use std::{
    io::{self, Read, Write},
    path::Path,
    process::{Command, ExitCode, Stdio},
    thread,
    time::{Duration, Instant},
};

const REQUEST_LIMIT: u64 = 4 << 20;
const RESPONSE_LIMIT: u64 = 64 << 20;

pub fn seconds(value: &str) -> Result<Duration, Error> {
    value
        .parse::<f64>()
        .ok()
        .and_then(|value| Duration::try_from_secs_f64(value).ok())
        .ok_or_else(|| Error::usage("--timeout needs a finite nonnegative number of seconds"))
}

pub fn run(
    case: &Path,
    operation: Operation,
    args: Value,
    timeout: Duration,
) -> Result<(Value, Option<Value>), Error> {
    execute_with(case, operation, args, |op, params| {
        if timeout.is_zero() {
            return Ok(Prepared::timeout(op, 0.0));
        }
        let request = json!({"op":op.id(),"params":params}).to_string();
        start_worker(request, op, timeout).map_err(|error| Error::failed(error.to_string()))
    })
}

fn start_worker(request: String, op: Operation, timeout: Duration) -> io::Result<Prepared> {
    let start = Instant::now();
    let mut command = Command::new(std::env::current_exe()?);
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        command.process_group(0);
    }
    let mut worker = command
        .arg("--case-read-worker")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let mut input = worker.stdin.take().expect("worker stdin is piped");
    let output = worker.stdout.take().expect("worker stdout is piped");
    let send = thread::spawn(move || input.write_all(request.as_bytes()));
    let receive = thread::spawn(move || read_limited(output, RESPONSE_LIMIT));

    let status = loop {
        match worker.try_wait() {
            Ok(Some(status)) => break Ok(Some(status)),
            Ok(None) if start.elapsed() < timeout => thread::sleep(
                timeout
                    .saturating_sub(start.elapsed())
                    .min(Duration::from_millis(2)),
            ),
            result => {
                #[cfg(unix)]
                {
                    use rustix::process::{kill_process_group, Pid, Signal};
                    if let Some(group) = i32::try_from(worker.id()).ok().and_then(Pid::from_raw) {
                        let _ = kill_process_group(group, Signal::KILL);
                    }
                }
                let _ = worker.kill();
                let _ = worker.wait();
                break result;
            }
        }
    };
    let sent = send
        .join()
        .map_err(|_| io::Error::other("worker stdin was interrupted"))?;
    let received = receive
        .join()
        .map_err(|_| io::Error::other("worker stdout was interrupted"))?;
    match status? {
        None => Ok(Prepared::timeout(op, timeout.as_secs_f64())),
        Some(status) if status.success() => {
            sent?;
            serde_json::from_slice(&received?).map_err(io::Error::other)
        }
        Some(status) => Err(io::Error::other(format!(
            "case read worker failed ({status})"
        ))),
    }
}

fn read_limited(input: impl Read, limit: u64) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    input.take(limit + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limit {
        return Err(io::Error::other(
            "case worker message exceeds its byte budget",
        ));
    }
    Ok(bytes)
}

pub fn worker() -> ExitCode {
    match worker_inner() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{error}");
            ExitCode::FAILURE
        }
    }
}

fn worker_inner() -> io::Result<()> {
    let request: Value = serde_json::from_slice(&read_limited(io::stdin().lock(), REQUEST_LIMIT)?)
        .map_err(io::Error::other)?;
    let op = request["op"]
        .as_str()
        .and_then(client_operation)
        .ok_or_else(|| io::Error::other("unknown case operation"))?;
    let params = request["params"]
        .as_object()
        .ok_or_else(|| io::Error::other("invalid case parameters"))?;
    let result = prepare(op, params).map_err(|error| io::Error::other(error.message))?;
    serde_json::to_writer(io::stdout().lock(), &result).map_err(io::Error::other)
}
