// SPDX-License-Identifier: GPL-3.0-or-later
use super::read_only::{emit, Options};
use amanecer_model::Error;
use amanecer_ops::{capacity_stdout, CapacityOptions, Operation};
use std::process::ExitCode;

pub fn run(argv: &[String], args: &[String]) -> ExitCode {
    let json = args
        .iter()
        .take_while(|arg| *arg != "--")
        .any(|arg| arg == "--json");
    let options = match parse(args) {
        Ok(options) => options,
        Err(error) => return super::finish(Operation::Capacity, json, Err(error), None),
    };
    let (result, manifest) = match options.run(argv, json, |line| eprintln!("{line}")) {
        Ok(result) => (result.report, result.manifest),
        Err(error) => (Err(error), None),
    };
    emit(Operation::Capacity, json, result, manifest, |report| {
        print!("{}", capacity_stdout(report).expect("valid JSON report"));
    })
}

fn parse(args: &[String]) -> Result<CapacityOptions, Error> {
    let (unlock, remaining) = super::unlock::extract(args)?;
    let mut options = Options::parse(&remaining, "--host-offset")?;
    let host_offset = options
        .selection
        .take()
        .map(|value| value.parse())
        .transpose()
        .map_err(|_| Error::usage("invalid host offset"))?;
    Ok(CapacityOptions::new(
        options.with_unlock(unlock),
        host_offset,
    ))
}
