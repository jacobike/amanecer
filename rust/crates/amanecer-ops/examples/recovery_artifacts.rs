// SPDX-License-Identifier: GPL-3.0-or-later
//! Exercise the production artifact writer for oracle/recovery_artifacts.py.

use amanecer_ops::recovery_output::{
    write_artifacts, ArtifactLayout, ArtifactOptions, Fragment, StoredBlock, Stream, VdiDetails,
};
use serde::Serialize;
use std::{
    env,
    fs::File,
    io::{self, Read, Seek, SeekFrom},
    path::Path,
};

const BLOCK: u64 = 8 << 20;
const HEADER: u64 = 4096;

#[derive(Serialize)]
struct ReplayedDetails<'a> {
    #[serde(flatten)]
    base: VdiDetails<'a>,
    log_replay: bool,
}

fn main() -> io::Result<()> {
    let args: Vec<_> = env::args_os().skip(1).collect();
    let [input, output] = args.as_slice() else {
        return Err(io::Error::other("usage: recovery_artifacts INPUT OUTPUT"));
    };
    let path = Path::new(input);
    let mut host = File::open(path)?;
    let fragments = [
        Fragment {
            file_offset: 0,
            length: HEADER + BLOCK,
            host_offset: HEADER,
            source: "header-fragment",
            anchors_match: 8,
            anchors_mismatch: 0,
        },
        Fragment {
            file_offset: 2 * HEADER + BLOCK,
            length: BLOCK - HEADER,
            host_offset: 16 << 20,
            source: "anchor-vote",
            anchors_match: 3,
            anchors_mismatch: 1,
        },
    ];
    let layout = ArtifactLayout {
        kind: "vdi",
        header_host_offset: HEADER,
        creator: "Tést\x7f",
        virtual_size: 3 * BLOCK,
        block_size: BLOCK,
        file_size: HEADER + 2 * BLOCK,
        stored_blocks: &[
            StoredBlock {
                index: 0,
                file_offset: HEADER + BLOCK,
                length: BLOCK,
            },
            StoredBlock {
                index: 2,
                file_offset: HEADER,
                length: BLOCK,
            },
        ],
        guest_volumes: &[0],
        fragments: &fragments,
        unconfirmed: &[(16, 100)],
        notes: &["split fixture 🗂".into()],
        warnings: &[],
        format_details: ReplayedDetails {
            base: VdiDetails {
                image_type: 1,
                block_size: BLOCK,
                uuid_create: "",
                uuid_linkage: None,
                blocks_allocated: 2,
            },
            log_replay: true,
        },
    };
    let options = ArtifactOptions {
        guest_raw: true,
        write_container: true,
        replayed_size: Some(layout.file_size + 4),
        source_image: Some(path),
        amanecer_version: Some("fixture"),
        shadow_copy: None,
    };
    let mut container = |offset: u64, out: &mut [u8]| -> io::Result<()> {
        out.fill(0);
        let end = offset + out.len() as u64;
        for f in fragments {
            let first = offset.max(f.file_offset);
            let last = end.min(f.file_offset + f.length);
            if first < last {
                host.seek(SeekFrom::Start(f.host_offset + first - f.file_offset))?;
                host.read_exact(&mut out[(first - offset) as usize..(last - offset) as usize])?;
            }
        }
        Ok(())
    };
    let summary = write_artifacts(
        Path::new(output),
        &layout,
        options,
        |stream, offset, out| match stream {
            Stream::Container => container(offset, out),
            Stream::ReplayedContainer => {
                container(offset, out)?;
                overlay(offset, out, layout.file_size);
                Ok(())
            }
            Stream::Guest => match offset {
                0 => container(HEADER + BLOCK, out),
                BLOCK => {
                    out.fill(0);
                    Ok(())
                }
                offset if offset == 2 * BLOCK => {
                    container(HEADER, out)?;
                    overlay(HEADER, out, layout.file_size);
                    Ok(())
                }
                _ => Err(io::Error::other("unexpected guest range")),
            },
        },
    )?;
    assert_eq!(summary.payload_blocks_present, 2);
    assert_eq!(summary.payload_blocks_fully_mapped, 1);
    assert_eq!(summary.payload_blocks_incomplete, vec![0]);
    Ok(())
}

fn overlay(offset: u64, out: &mut [u8], file_size: u64) {
    let end = offset + out.len() as u64;
    for (at, segment) in [(HEADER - 1, b"late"), (file_size, b"tail")] {
        let first = at.max(offset);
        let last = (at + segment.len() as u64).min(end);
        if first < last {
            let data = &segment[(first - at) as usize..(last - at) as usize];
            out[(first - offset) as usize..(last - offset) as usize].copy_from_slice(data);
        }
    }
}
