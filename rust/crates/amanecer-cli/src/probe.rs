// SPDX-License-Identifier: GPL-3.0-or-later
use amanecer_model::{Error, ErrorClass};
use amanecer_ops::{probe_stdout, Operation, ProbeOptions};
use std::process::ExitCode;

pub fn run(argv: &[String], args: &[String]) -> ExitCode {
    let json = args
        .iter()
        .take_while(|arg| *arg != "--")
        .any(|arg| arg == "--json");
    let result =
        parse(args).and_then(|options| options.run(argv, json, |note| eprintln!("{note}")));
    let (report, manifest) = match result {
        Ok(result) => (result.report, result.manifest),
        Err(error) => (Err(error), None),
    };
    match &report {
        Ok(value) if !json => {
            print!("{}", probe_stdout(value));
            return ExitCode::SUCCESS;
        }
        Err(error) if json && error.class != ErrorClass::NothingFound => {
            eprintln!("amanecer: error: {}", error.message);
        }
        _ => {}
    }
    super::finish(Operation::ProbeQuick, json, report, manifest)
}

fn parse(args: &[String]) -> Result<ProbeOptions, Error> {
    let (unlock, mut rest) = super::unlock::extract(args)?;
    let mut quick = false;
    let mut literal = false;
    rest.retain(|arg| {
        literal |= arg == "--";
        if !literal && arg == "--quick" {
            quick = true;
            false
        } else {
            true
        }
    });
    let options = super::read_only::Options::parse(&rest, "--")?;
    Ok(ProbeOptions::new(options.with_unlock(unlock), quick))
}
