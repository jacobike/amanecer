// SPDX-License-Identifier: GPL-3.0-or-later
use super::read_only::{emit, Options};
use amanecer_ops::{scan_json, scan_stdout, Operation, ScanOptions};
use std::process::ExitCode;

pub fn run(argv: &[String], args: &[String]) -> ExitCode {
    let json = args
        .iter()
        .take_while(|arg| *arg != "--")
        .any(|arg| arg == "--json");
    let parsed = super::unlock::extract(args).and_then(|(unlock, remaining)| {
        Options::parse(&remaining, "--format").map(|parsed| (unlock, parsed))
    });
    let (unlock, mut parsed) = match parsed {
        Ok(options) => options,
        Err(error) => return super::finish(Operation::Scan, json, Err(error), None),
    };
    let format = parsed.selection.take();
    let options = ScanOptions::new(parsed.with_unlock(unlock), format);
    let (result, manifest) = match options.run(argv, json, |line| eprintln!("{line}")) {
        Ok(result) => (result.report, result.manifest),
        Err(error) => (Err(error), None),
    };
    let result = if json { result.map(scan_json) } else { result };
    emit(Operation::Scan, json, result, manifest, |report| {
        print!("{}", scan_stdout(report))
    })
}
