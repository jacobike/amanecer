// SPDX-License-Identifier: GPL-3.0-or-later
//! Exercise the guest report writer for oracle/guest_report.py.

use amanecer_io::{ByteSource, Format, Image};
use amanecer_ops::guest_report::{self, GuestView, HostRange, Policy};
use serde::Deserialize;
use std::{env, io, path::Path};

#[derive(Deserialize)]
struct Fixture {
    missing: Option<(u64, u64)>,
    uncertain: Option<(u64, u64)>,
    capacity: Option<u64>,
    stale: Option<String>,
    wrap: bool,
    extract: bool,
    deleted: bool,
    carve: bool,
}

struct View {
    image: Image,
    missing: Option<(u64, u64)>,
    uncertain: Option<(u64, u64)>,
}

fn overlap(offset: u64, length: u64, span: Option<(u64, u64)>) -> Option<(u64, u64)> {
    let (a, b) = span?;
    let start = offset.max(a);
    let end = (offset + length).min(b);
    (start < end).then_some((start, end))
}

impl ByteSource for View {
    fn len(&self) -> u64 {
        self.image.len()
    }

    fn read_at(&mut self, offset: u64, out: &mut [u8]) -> io::Result<()> {
        self.image.read_at(offset, out)?;
        if let Some((a, b)) = overlap(offset, out.len() as u64, self.missing) {
            out[(a - offset) as usize..(b - offset) as usize].fill(0);
        }
        Ok(())
    }
}

impl GuestView for View {
    fn host_ranges(&self, offset: u64, length: u64) -> io::Result<Vec<HostRange>> {
        let end = offset + length;
        let ranges = match overlap(offset, length, self.missing) {
            None => vec![HostRange {
                host: Some(offset),
                length,
            }],
            Some((a, b)) => vec![
                HostRange {
                    host: Some(offset),
                    length: a - offset,
                },
                HostRange {
                    host: None,
                    length: b - a,
                },
                HostRange {
                    host: Some(b),
                    length: end - b,
                },
            ],
        };
        Ok(ranges
            .into_iter()
            .filter(|range| range.length != 0)
            .collect())
    }

    fn unconfirmed_bytes(&self, offset: u64, length: u64) -> io::Result<u64> {
        Ok(overlap(offset, length, self.uncertain).map_or(0, |(a, b)| b - a))
    }
}

fn main() -> io::Result<()> {
    let args: Vec<_> = env::args_os().skip(1).collect();
    let [input, output, fixture] = args.as_slice() else {
        return Err(io::Error::other(
            "usage: guest_file_report INPUT OUTPUT FIXTURE_JSON",
        ));
    };
    let fixture: Fixture =
        serde_json::from_str(&fixture.to_string_lossy()).map_err(io::Error::other)?;
    let mut view = View {
        image: Image::open(Path::new(input), Format::Raw)?,
        missing: fixture.missing,
        uncertain: fixture.uncertain,
    };
    let policy = Policy {
        capacity: fixture.capacity,
        stale: fixture.stale.as_deref(),
        wrap: fixture.wrap,
        extract: fixture.extract,
    };
    for line in guest_report::write(Path::new(output), 0, &mut view, policy)? {
        println!("{line}");
    }
    if fixture.deleted {
        for line in guest_report::write_deleted(Path::new(output), 0, &mut view, fixture.extract)? {
            println!("{line}");
        }
    }
    if fixture.carve {
        for line in guest_report::write_carved(Path::new(output), 0, &mut view)? {
            println!("{line}");
        }
    }
    Ok(())
}
