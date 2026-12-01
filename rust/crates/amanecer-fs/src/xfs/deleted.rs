// SPDX-License-Identifier: GPL-3.0-or-later
use super::{be16, be32, be64, invalid, log::Log, mode, Volume, HELD_LIMIT};
use crate::recovered::{self, times, times::Stamp, Extent, Reader};
use std::{
    collections::{HashMap, HashSet},
    io,
};

pub struct Deleted {
    pub path: String,
    pub size: u64,
    pub extents: Vec<Extent>,
    pub source: &'static str,
    pub ident: String,
    pub notes: Vec<String>,
    pub assumed: bool,
    pub times: Vec<Stamp>,
}

type Paths = HashMap<u64, String>;
type Names = HashMap<u64, (u64, String)>;

impl Volume {
    pub fn discover_deleted(&self, read: &mut Reader<'_>) -> io::Result<(Vec<Deleted>, Vec<u8>)> {
        let alloc = self.allocation(read)?;
        let (live, mut names) = self.live(read)?;
        let mut log = Log::read(self, read)?;
        let mut lognames = Names::new();
        for (id, copies) in &mut log.directories {
            copies.sort_by_key(|(sequence, _)| *sequence);
            for (_, bytes) in copies {
                for (child, name) in self.shortform(bytes) {
                    names
                        .entry(child & 0xffff_ffff)
                        .or_insert_with(|| (*id, name.clone()));
                    lognames.insert(child, (*id, name));
                }
            }
        }
        if self.v5 {
            log.blocks.sort_by_key(|(sequence, _)| *sequence);
            for (_, block) in &log.blocks {
                let owner = be64(block, 40);
                for (child, name) in self.data_entries(block) {
                    if !matches!(name.as_str(), "." | "..") {
                        lognames.insert(child, (owner, name));
                    }
                }
            }
        }
        let path = |id| path_of(id, &live, &names, &lognames, 0);
        let mut done = live.keys().copied().collect::<HashSet<_>>();
        let mut files = Vec::new();
        for (id, (lsn, size, map)) in log.inodes {
            if !done.insert(id) {
                continue;
            }
            let stamps = self.inode_times(read, id, None)?;
            files.push(Deleted {
                path: path(id),
                size,
                extents: self.extents(map, size),
                source: "log",
                ident: format!("inode:{id}"),
                notes: vec![format!(
                    "inode and extents from the log (lsn {}:{})",
                    lsn >> 32,
                    lsn as u32
                )],
                assumed: false,
                times: stamps,
            });
        }
        let mut chunks = Vec::new();
        self.tree(read, true, |ag, row| {
            let id = (ag << (self.aglog + self.inodelog)) | be32(row, 0) as u64;
            let holes = if self.sparse { be16(row, 4) } else { 0 };
            if chunks.len() >= 2_000_000 {
                return Err(invalid("XFS inode chunks exceed the scan budget"));
            }
            chunks.push((id, holes));
            Ok(())
        })?;
        for (first, holes) in chunks {
            for i in 0..64u64 {
                let Some(id) = first.checked_add(i) else {
                    continue;
                };
                if holes >> (i / 4) & 1 != 0 || done.contains(&id) {
                    continue;
                }
                let Some(inode) = self.inode(read, id)? else {
                    continue;
                };
                if !matches!(mode(&inode), 0 | 0x8000) || inode[5] != 2 {
                    continue;
                }
                let mut map = Vec::new();
                self.records(self.fork(&inode), usize::MAX, &mut map, true);
                if map.is_empty() {
                    continue;
                }
                let path = path(id);
                let mut size = be64(&inode, 56);
                let assumed = size == 0;
                let mut notes = Vec::new();
                if assumed {
                    size = map
                        .iter()
                        .map(|(start, len, _)| (start + len).saturating_mul(self.unit))
                        .max()
                        .unwrap_or(0);
                    let extents = self.extents(map.clone(), size);
                    if let Ok(Some(exact)) = recovered::length::exact(
                        &recovered::verdict::extension(&path),
                        read,
                        &extents,
                        size,
                    ) {
                        size = exact;
                        notes.push(
                            "size from the content's own structure (inode size cleared)".into(),
                        );
                    }
                    if notes.is_empty() {
                        notes.push("size rounded up to whole blocks (inode size cleared)".into());
                    }
                }
                files.push(Deleted {
                    path,
                    size,
                    extents: self.extents(map, size),
                    source: "inode",
                    ident: format!("inode:{id}"),
                    notes,
                    assumed,
                    times: self.inode_times(read, id, Some(&inode))?,
                });
            }
        }
        Ok((files, alloc))
    }

    fn live(&self, read: &mut Reader<'_>) -> io::Result<(Paths, Names)> {
        let mut paths = Paths::new();
        let mut directories = Vec::new();
        let mut stack = vec![(self.root, String::new())];
        let mut seen = HashSet::from([self.root]);
        let mut block = vec![0; self.dir_size as usize];
        let mut bytes = 0;
        while let Some((id, path)) = stack.pop() {
            if seen.len() >= 2_000_000 {
                break;
            }
            let Some(inode) = self.inode(read, id)? else {
                continue;
            };
            if mode(&inode) == 0x4000 {
                let mut add = |entries: Vec<(u64, String)>| -> io::Result<()> {
                    for (child, name) in entries {
                        if !matches!(name.as_str(), "." | "..") && seen.insert(child) {
                            bytes += (path.len() + name.len() + 1) as u64;
                            if bytes > HELD_LIMIT {
                                return Err(invalid("XFS metadata exceeds its walk budget"));
                            }
                            stack.push((child, format!("{path}/{name}")));
                        }
                    }
                    Ok(())
                };
                if inode[5] == 1 {
                    add(self.shortform(self.fork(&inode)))?;
                } else {
                    let addresses = self.directory_blocks(read, id, &inode)?;
                    for address in &addresses {
                        read(*address, &mut block)?;
                        add(self.data_entries(&block))?;
                    }
                    bytes += addresses.len() as u64 * 8;
                    if bytes > HELD_LIMIT {
                        return Err(invalid("XFS metadata exceeds its walk budget"));
                    }
                    directories.push((id, addresses));
                }
            }
            paths.insert(id, path);
        }
        let mut names = Names::new();
        for (id, addresses) in directories {
            for address in addresses {
                read(address, &mut block)?;
                self.directory_entries(
                    &block,
                    |_, _, _| {},
                    |free| self.free_names(id, free, &mut names),
                );
            }
        }
        Ok((paths, names))
    }

    /// Timestamps of inode `id` as its slot holds them now (the freed inode keeps them).
    fn inode_times(
        &self,
        read: &mut Reader<'_>,
        id: u64,
        inode: Option<&[u8]>,
    ) -> io::Result<Vec<Stamp>> {
        let slot = match inode {
            Some(inode) => Some(inode.to_vec()),
            None => self.inode(read, id)?,
        };
        Ok(match slot {
            Some(inode) => times::xfs(&inode, self.v5),
            None => ["created", "modified", "changed", "accessed"]
                .into_iter()
                .map(|field| {
                    times::absent(
                        "inode",
                        field,
                        "not recorded: the inode slot holds no inode core",
                    )
                })
                .collect(),
        })
    }

    fn free_names(&self, id: u64, bytes: &[u8], names: &mut Names) {
        let mut at = 0;
        while at + 10 <= bytes.len() {
            let child = be32(bytes, at + 4) as u64;
            let len = bytes[at + 8] as usize;
            let Some(name) = bytes.get(at + 9..at + 9 + len).filter(|name| {
                !name.is_empty() && name.iter().all(|byte| *byte >= 32 && *byte != b'/')
            }) else {
                break;
            };
            names
                .entry(child)
                .or_insert_with(|| (id, String::from_utf8_lossy(name).into_owned()));
            at += self.entry_size(len);
        }
    }
}

fn path_of(id: u64, live: &Paths, names: &Names, log: &Names, depth: u8) -> String {
    if let Some(path) = live.get(&id) {
        return path.clone();
    }
    if depth <= 64 {
        if let Some((parent, name)) = log.get(&id).or_else(|| names.get(&(id & 0xffff_ffff))) {
            return format!("{}/{name}", path_of(*parent, live, names, log, depth + 1));
        }
    }
    format!("$Orphan/inode-{id}")
}
