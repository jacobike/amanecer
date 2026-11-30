// SPDX-License-Identifier: GPL-3.0-or-later
use std::{env, ffi::OsString, fs, io, path::Path};

fn main() -> io::Result<()> {
    let args: Vec<OsString> = env::args_os().skip(1).collect();
    match args.as_slice() {
        [version] if version == "-V" => eprintln!("bulk_extractor 0.0.0-oracle"),
        [quiet, output, destination, threads, count, source]
            if quiet == "-q" && output == "-o" && threads == "-j" && count == "2" =>
        {
            let destination = Path::new(destination);
            fs::create_dir(destination)?;
            fs::copy(source, destination.join("oracle.txt"))?;
        }
        _ => return Err(io::Error::other("unexpected adapter oracle arguments")),
    }
    Ok(())
}
