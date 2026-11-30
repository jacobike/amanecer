// SPDX-License-Identifier: GPL-3.0-or-later
use super::{failed, Disk, Output, Recovery};
use crate::{
    guest_report::{GuestView, HostRange},
    recover::SummaryChain,
    recover_chain,
    scan::vmdk::{self, MAX_TEXT},
};
use amanecer_fs::recovery_vdi::vmdk::chain::{Chain, Given, Layer};
use amanecer_io::{ByteSource, Format, Image};
use amanecer_model::Error;
use std::{
    fmt::Write,
    io,
    path::{Path, PathBuf},
};

pub(super) struct Parent {
    label: String,
    given: Given,
}

pub(super) fn open_parents(paths: &[PathBuf], stdout: &mut String) -> Result<Vec<Parent>, Error> {
    let mut parents = Vec::new();
    for path in paths {
        let path_text = path.display();
        if let Some(given) = open_parent(path)? {
            let cid = &given.links().cid;
            let ids = if cid.is_empty() {
                "{}".into()
            } else {
                format!("{{'vmdk_cid': '{cid}'}}")
            };
            writeln!(stdout, "parent file {path_text}: vmdk, ids {ids}").unwrap();
            parents.push(Parent {
                label: format!("given:{path_text}"),
                given,
            });
        } else {
            writeln!(
                stdout,
                "--parent {path_text}: not a container file amanecer can read; ignored"
            )
            .unwrap();
        }
    }
    Ok(parents)
}

pub(crate) fn open_parent(path: &Path) -> Result<Option<Given>, Error> {
    let mut source = Image::open(path, Format::Raw).map_err(failed)?;
    let mut header = [0; 21];
    source.read_at(0, &mut header).map_err(failed)?;
    if header.starts_with(b"# Disk DescriptorFile") {
        let Some(descriptor) =
            vmdk::read_descriptor(&mut source, 0, &mut vec![0; MAX_TEXT]).map_err(failed)?
        else {
            return Ok(None);
        };
        let spec = super::set::specification(&descriptor)?;
        return Given::open_set(path, &spec).map(Some).map_err(failed);
    }
    if header.starts_with(b"KDMV") {
        return Given::open(path).map_err(failed);
    }
    Ok(None)
}

pub(super) fn build<'a>(
    disk: &'a Disk,
    recovered: &'a [Disk],
    parents: &'a [Parent],
) -> Option<Chain<'a>> {
    let top = layer(disk);
    if !top.has_parent() {
        return None;
    }
    let pool = recovered
        .iter()
        .map(layer)
        .chain(
            parents
                .iter()
                .map(|parent| Layer::given(&parent.given, &parent.label)),
        )
        .collect::<Vec<_>>();
    Some(Chain::build(top, &pool))
}

pub(super) fn layer(disk: &Disk) -> Layer<'_> {
    match &disk.recovery {
        Recovery::Sparse(recovery) => Layer::sparse(recovery, &disk.label),
        Recovery::Set(set) => Layer::set(&set.recovery, &set.spec.links, &disk.label),
        Recovery::Stream(stream) => Layer::stream(stream, &disk.label),
    }
}

pub(super) fn write(
    chain: &Chain<'_>,
    image: &mut Image,
    label: &str,
    options: &Output<'_>,
    stdout: &mut String,
) -> Result<SummaryChain, Error> {
    let name = format!("chain-{label}");
    let output = options.root.join(&name);
    let dir = options.argument_dir.join(&name);
    let report = chain.report(image).map_err(failed)?;
    let mut view = View { chain, image };
    let lines = recover_chain::write_view(
        report,
        &mut view,
        recover_chain::Options {
            output: &output,
            argument_dir: &dir,
            source_image: options.source,
            guest_raw: options.guest_raw,
            extract: options.extract,
            deleted: options.deleted,
            carve: options.carve,
        },
        None,
    )
    .map_err(failed)?;
    for line in lines {
        writeln!(stdout, "{line}").unwrap();
    }
    Ok(SummaryChain {
        dir,
        layers: chain
            .layers
            .iter()
            .map(|layer| layer.label.into())
            .collect(),
    })
}

struct View<'a, 'b> {
    chain: &'a Chain<'b>,
    image: &'a mut Image,
}

impl ByteSource for View<'_, '_> {
    fn capacity_view(&self) -> Option<amanecer_io::CapacityView> {
        self.image.capacity_view()
    }

    fn len(&self) -> u64 {
        self.chain.len_bytes()
    }

    fn read_at(&mut self, offset: u64, out: &mut [u8]) -> io::Result<()> {
        self.chain.read_guest(self.image, offset, out)
    }
}

impl GuestView for View<'_, '_> {
    fn host_ranges(&self, offset: u64, length: u64) -> io::Result<Vec<HostRange>> {
        Ok(self
            .chain
            .host_ranges(offset, length)?
            .into_iter()
            .map(|(length, host)| HostRange { length, host })
            .collect())
    }

    fn unconfirmed_bytes(&self, offset: u64, length: u64) -> io::Result<u64> {
        self.chain.unconfirmed_bytes(offset, length)
    }
}
