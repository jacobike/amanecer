// SPDX-License-Identifier: GPL-3.0-or-later
//! Deleted files on ext2/3/4: free inode slots, journal copies, directory-entry slack.
//!
//! Every block of a live directory is read for names; a block other than the first must hold a
//! whole, consistent record chain. A deleted directory whose inode still has a block map (ext2/3)
//! is read the same way. The ext2 driver clears the inode number of every entry it removes, and
//! ext3/4 clear it for the first entry of a block: such a name is reported on its own (ident
//! inode:0), as are names whose inode is free but holds no block map any more. `$Orphan/inode-N`
//! is used only when no name names the inode.
use super::{
    bit, budget, journal::Journal, le16, le32, mode, size, BlockMap, Volume, DIRECTORY, EXTENTS,
    HELD_LIMIT, INLINE, LIMIT, REGULAR,
};
use crate::recovered::{self, times, times::Stamp, within_budget, Extent, Reader};
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    io,
};

pub struct Deleted {
    pub path: String,
    pub size: u64,
    pub extents: Vec<Extent>,
    pub resident: Option<Vec<u8>>,
    pub source: &'static str,
    pub ident: String,
    pub notes: Vec<String>,
    pub assumed: bool,
    pub name_only: bool,
    pub times: Vec<Stamp>,
    pub resident_state: &'static str,
    /// False for a name whose inode number is cleared: no size is recorded.
    pub size_recorded: bool,
}

type DirectoryList = Vec<(u64, Vec<u8>)>;
type Live = HashMap<u64, String>;
type Names = HashMap<u64, Vec<(u64, String)>>;
type Inodes = BTreeMap<u64, (Vec<u8>, Option<u32>)>;
type Unpaired = Vec<(u64, String)>;
const WALK_LIMIT: usize = 2_000_000;
/// Blocks read of one deleted directory.
const DEAD_DIRECTORY_BLOCKS: usize = 256;

impl Volume {
    pub fn discover_deleted(&self, read: &mut Reader<'_>) -> io::Result<(Vec<Deleted>, Vec<u8>)> {
        let bitmap = self.allocation(read)?;
        let (live, dirs) = self.live_dirs(read)?;
        let journal = Journal::read(self, read)?;
        let mut names = Names::new();
        let mut unpaired = Unpaired::new();
        let mut mtimes = HashMap::new();
        let mut data = vec![0; self.block_size as usize];
        for (n, x) in dirs {
            mtimes.insert(n, timestamp(&x, 16, 136));
            for address in self.directory_blocks(read, n, &x)? {
                read(address, &mut data)?;
                self.slack_names(&data, Some(n), &mut names, &mut unpaired);
            }
        }
        for (_, copies) in &journal.blocks {
            for (_, bytes) in copies {
                self.slack_names(bytes, None, &mut names, &mut unpaired);
            }
        }
        let mut used = InodeUse {
            volume: self,
            cache: HashMap::new(),
        };
        let (cands, dead) = self.candidates(read, &live, &journal, &mut mtimes, &mut used)?;
        for (n, x) in dead {
            let blocks = self.directory_blocks(read, n, &x)?;
            for address in blocks.into_iter().take(DEAD_DIRECTORY_BLOCKS) {
                read(address, &mut data)?;
                self.slack_names(&data, Some(n), &mut names, &mut unpaired);
            }
        }
        let mut files = Vec::new();
        let mut claimed = HashSet::new();
        let keys: HashSet<u64> = cands.keys().copied().collect();
        for (n, (inode, seq)) in cands {
            let flags = le32(&inode, 32);
            let size = size(&inode);
            let pick = if let Some(values) = names.get(&n) {
                choose(self, read, values, &inode, &mtimes)?
            } else {
                None
            };
            let path = path_of(n, pick, &live, &names, 0);
            let source = if seq.is_some() { "journal" } else { "inode" };
            let mut notes = seq
                .map(|seq| vec![format!("inode from journal transaction {seq}")])
                .unwrap_or_default();
            let stamps = if seq.is_none() {
                times::ext(&inode)
            } else {
                self.inode(read, n)?
                    .filter(|x| x.len() >= 128)
                    .map_or_else(Vec::new, |x| times::ext(&x))
            };
            let torn = self.checksum && seq.is_none() && !self.inode_checked(n, &inode);
            let (extents, resident) = if flags & INLINE != 0 {
                if size > 60 {
                    continue;
                }
                (vec![], Some(inode[40..40 + size as usize].to_vec()))
            } else {
                if torn {
                    notes.push("inode checksum does not match".into());
                }
                if flags & EXTENTS == 0 {
                    claimed.extend(
                        [88, 92, 96]
                            .into_iter()
                            .map(|at| le32(&inode, at) as u64)
                            .filter(|block| *block != 0),
                    );
                }
                // A record whose own block map is over budget is passed over.
                let Some(map) = within_budget(self.blocks_of(read, n, &inode, Some(&journal)))?
                else {
                    continue;
                };
                (self.extents(map, size), None)
            };
            // Inline data is checked as a whole only by the inode checksum (metadata_csum).
            let resident_state = match (resident.is_some(), torn) {
                (false, _) => "",
                (true, true) => "torn",
                (true, false) if self.checksum && seq.is_none() => "",
                (true, false) => "unchecked",
            };
            files.push(Deleted {
                path,
                size,
                extents,
                resident,
                source,
                ident: format!("inode:{n}"),
                notes,
                assumed: false,
                name_only: false,
                times: stamps,
                resident_state,
                size_recorded: true,
            });
        }
        // Names whose inode is free but holds no block map, then names with a cleared inode
        // number.
        let mut paths: HashSet<String> = files.iter().map(|file| file.path.clone()).collect();
        let mut numbers: Vec<_> = names.keys().copied().collect();
        numbers.sort_unstable();
        for n in numbers {
            if keys.contains(&n) || live.contains_key(&n) || n < 11 || used.check(read, n)? {
                continue;
            }
            let Some(inode) = self.inode(read, n)?.filter(|x| x.len() >= 128) else {
                continue;
            };
            if mode(&inode) == DIRECTORY {
                continue;
            }
            for (directory, name) in &names[&n] {
                let path = child_path(*directory, name, &live, &names);
                if !paths.insert(path.clone()) {
                    continue;
                }
                files.push(Deleted {
                    path,
                    size: size(&inode),
                    extents: Vec::new(),
                    resident: None,
                    source: "dirent",
                    ident: format!("inode:{n}"),
                    notes: vec![
                        "name from a deleted directory entry; the inode holds no block map".into(),
                    ],
                    assumed: false,
                    name_only: true,
                    times: times::ext(&inode),
                    resident_state: "",
                    size_recorded: true,
                });
            }
        }
        for (directory, name) in &unpaired {
            let path = child_path(*directory, name, &live, &names);
            if !paths.insert(path.clone()) {
                continue;
            }
            files.push(Deleted {
                path,
                size: 0,
                extents: Vec::new(),
                resident: None,
                source: "dirent",
                ident: "inode:0".into(),
                notes: vec![concat!(
                    "name from a deleted directory entry whose inode number is cleared: ",
                    "size, placement and times not recorded"
                )
                .into()],
                assumed: false,
                name_only: true,
                times: Vec::new(),
                resident_state: "",
                size_recorded: false,
            });
        }
        if self.incompat & 0x40 == 0 {
            files.extend(self.orphans(read, &bitmap, &claimed)?);
        }
        Ok((files, bitmap))
    }

    fn live_dirs(&self, read: &mut Reader<'_>) -> io::Result<(Live, DirectoryList)> {
        let mut stack = vec![(2, String::new())];
        let mut seen = HashSet::from([2]);
        let mut live = Live::new();
        let mut directories = Vec::new();
        let mut block = vec![0; self.block_size as usize];
        let mut allocated = 0;
        while let Some((n, path)) = stack.pop() {
            if seen.len() >= WALK_LIMIT {
                break;
            }
            let Some(inode) = self.inode(read, n)? else {
                continue;
            };
            if mode(&inode) == DIRECTORY {
                for addr in self.directory_blocks(read, n, &inode)? {
                    read(addr, &mut block)?;
                    let mut p = 0;
                    while p + 8 <= block.len() {
                        let number = le32(&block, p) as u64;
                        let record = le16(&block, p + 4) as usize;
                        let len = if self.incompat & 2 != 0 {
                            block[p + 6] as usize
                        } else {
                            le16(&block, p + 6) as usize
                        };
                        if record < 8 || p + record > block.len() || len + 8 > record {
                            break;
                        }
                        let name = &block[p + 8..p + 8 + len];
                        if number > 0
                            && number <= self.inodes
                            && len != 0
                            && !matches!(name, b"." | b"..")
                            && seen.insert(number)
                        {
                            allocated += path.len() + name.len() + 1;
                            if allocated as u64 > HELD_LIMIT {
                                return Err(budget());
                            }
                            stack.push((
                                number,
                                format!("{path}/{}", String::from_utf8_lossy(name)),
                            ));
                        }
                        p += record;
                    }
                }
                allocated += inode.len();
                if allocated as u64 > HELD_LIMIT {
                    return Err(budget());
                }
                directories.push((n, inode));
            }
            live.insert(n, path);
        }
        Ok((live, directories))
    }

    /// Entries of one directory block, live and in rec_len slack, into `names` (inode -> (dir,
    /// name)); removed entries whose inode number is cleared go to `unpaired`. A block that does
    /// not start with "." belongs to `owner` when its record chain is whole.
    fn slack_names(
        &self,
        bytes: &[u8],
        owner: Option<u64>,
        names: &mut Names,
        unpaired: &mut Unpaired,
    ) {
        let len = bytes.len();
        let dot = len >= 24
            && bytes[6] == 1
            && bytes[8] == b'.'
            && (12..=len - 12).contains(&(le16(bytes, 4) as usize));
        let parent = match (dot, owner) {
            (true, Some(owner)) if le32(bytes, 0) as u64 != owner => return,
            (true, _) => le32(bytes, 0) as u64,
            (false, Some(owner)) if self.chain_ok(bytes) => owner,
            (false, _) => return,
        };
        let filetype = self.incompat & 2 != 0;
        let mut p = 0;
        while p + 8 <= len {
            let inode = le32(bytes, p) as u64;
            let record = le16(bytes, p + 4) as usize;
            let name_len = bytes[p + 6] as usize;
            if record < 8 || p + record > len {
                return;
            }
            let mut named = false;
            if inode != 0 && name_len != 0 && name_len + 8 <= record {
                let name = &bytes[p + 8..p + 8 + name_len];
                if !matches!(name, b"." | b"..") {
                    add(names, inode, parent, name);
                }
            } else if inode == 0 && name_len != 0 && name_len + 8 <= record {
                if let Some(name) = removed_name(bytes, p, name_len, filetype) {
                    add_unpaired(unpaired, parent, name, filetype && bytes[p + 7] == 2);
                    named = true;
                }
            }
            let real = if inode == 0 && !named {
                0
            } else {
                (8 + name_len).next_multiple_of(4)
            };
            let mut q = p + if p == 0 { real.max(12) } else { real };
            let end = p + record;
            while q + 8 <= end {
                let ino = le32(bytes, q) as u64;
                let record = le16(bytes, q + 4) as usize;
                let chars = bytes[q + 6] as usize;
                if ino != 0
                    && ino <= self.inodes
                    && chars != 0
                    && q + 8 + chars <= end
                    && record >= 8 + chars
                    && (!filetype || bytes[q + 7] <= 7)
                {
                    let name = &bytes[q + 8..q + 8 + chars];
                    if name.iter().all(|b| *b >= 32 && *b != b'/') {
                        add(names, ino, parent, name);
                        q += (8 + chars).next_multiple_of(4);
                        continue;
                    }
                }
                if ino == 0
                    && chars != 0
                    && record >= 8 + chars
                    && record.is_multiple_of(4)
                    && q + record <= end
                {
                    if let Some(name) = removed_name(bytes, q, chars, filetype) {
                        add_unpaired(unpaired, parent, name, filetype && bytes[q + 7] == 2);
                        q += (8 + chars).next_multiple_of(4);
                        continue;
                    }
                }
                q += 4;
            }
            p = end;
        }
    }

    /// Every record of the block is well formed and the records tile it exactly.
    fn chain_ok(&self, bytes: &[u8]) -> bool {
        let mut p = 0;
        while p + 8 <= bytes.len() {
            let record = le16(bytes, p + 4) as usize;
            if record < 8
                || !record.is_multiple_of(4)
                || p + record > bytes.len()
                || 8 + bytes[p + 6] as usize > record
                || le32(bytes, p) as u64 > self.inodes
            {
                return false;
            }
            p += record;
        }
        p == bytes.len()
    }

    /// Free inode slots holding a usable regular-file inode (from the table, then from journal
    /// copies), and free directory inodes that still have a block map.
    fn candidates(
        &self,
        read: &mut Reader<'_>,
        live: &Live,
        journal: &Journal,
        mtimes: &mut HashMap<u64, f64>,
        used: &mut InodeUse<'_>,
    ) -> io::Result<(Inodes, DirectoryList)> {
        let size = self.ipg * self.inode_size as u64;
        if size > LIMIT {
            return Err(budget());
        }
        let mut table = vec![0; size as usize];
        let mut table_ids = HashSet::new();
        let mut candidates = BTreeMap::new();
        let mut dead = DirectoryList::new();
        let mut memory = 0u64;
        for group in 0..self.groups {
            let t = self.table(group);
            if le16(self.descriptor(group), 18) & 1 != 0
                || t == 0
                || t >= self.blocks
                || !table_ids.insert(t)
            {
                continue;
            }
            self.address(t).checked_add(size).ok_or_else(budget)?;
            read(self.address(t), &mut table)?;
            for (i, inode) in table
                .chunks_exact(self.inode_size)
                .enumerate()
                .filter(|(_, x)| usable(x))
            {
                let number = group * self.ipg + i as u64 + 1;
                if number < 11 || live.contains_key(&number) || used.check(read, number)? {
                    continue;
                }
                memory += self.inode_size as u64;
                if memory > HELD_LIMIT {
                    return Err(budget());
                }
                candidates.insert(number, (inode.to_vec(), None));
            }
            for (i, inode) in table
                .chunks_exact(self.inode_size)
                .enumerate()
                .filter(|(_, x)| x[1] & 0xf0 == 0x40)
            {
                let number = group * self.ipg + i as u64 + 1;
                if number < 11 || live.contains_key(&number) || used.check(read, number)? {
                    continue;
                }
                if directory_usable(inode) {
                    memory += self.inode_size as u64;
                    if memory > HELD_LIMIT {
                        return Err(budget());
                    }
                    dead.push((number, inode.to_vec()));
                }
            }
        }
        let per = self.block_size / self.inode_size as u64;
        let length = self.ipg.div_ceil(per);
        let mut starts = Vec::new();
        if !journal.blocks.is_empty() {
            starts.extend(
                (0..self.groups)
                    .map(|g| (self.table(g), g))
                    .filter(|(t, _)| *t > 0 && *t < self.blocks),
            );
            starts.sort_unstable();
        }
        for (block, copies) in &journal.blocks {
            let i = starts.partition_point(|(first, _)| first <= block);
            let Some(&(first, group)) = i.checked_sub(1).and_then(|i| starts.get(i)) else {
                continue;
            };
            if *block >= first + length {
                continue;
            }
            let mut ranked = copies.iter().collect::<Vec<_>>();
            ranked.sort_by_key(|(seq, _)| *seq);
            for (seq, bytes) in ranked {
                for (slot, inode) in bytes.chunks_exact(self.inode_size).enumerate() {
                    let n = group * self.ipg + (block - first) * per + slot as u64 + 1;
                    if n < 11
                        || live.contains_key(&n)
                        || candidates.get(&n).is_some_and(|(_, seq)| seq.is_none())
                        || used.check(read, n)?
                    {
                        continue;
                    }
                    if mode(inode) == DIRECTORY {
                        let time = timestamp(inode, 16, 136);
                        mtimes
                            .entry(n)
                            .and_modify(|old| *old = old.max(time))
                            .or_insert(time);
                    }
                    if usable(inode) {
                        if !candidates.contains_key(&n) {
                            memory += self.inode_size as u64;
                        }
                        if memory > HELD_LIMIT {
                            return Err(budget());
                        }
                        candidates.insert(n, (inode.to_vec(), Some(*seq)));
                    }
                }
            }
        }
        Ok((candidates, dead))
    }

    fn orphans(
        &self,
        read: &mut Reader<'_>,
        bitmap: &[u8],
        claimed: &HashSet<u64>,
    ) -> io::Result<Vec<Deleted>> {
        let mut lists = BTreeMap::new();
        let mut examined = 0;
        let mut block = self.first;
        let mut buffer = Vec::new();
        let batch = ((4 << 20) / self.block_size).max(1);
        let mut stored = 0u64;
        while block < self.blocks && examined < 1 << 20 {
            if block.is_multiple_of(8) && bitmap.get((block / 8) as usize) == Some(&0xff) {
                block += 8;
                continue;
            }
            if bit(bitmap, block) {
                block += 1;
                continue;
            }
            let remaining = ((1 << 20) - examined).min(batch);
            let len = (0..remaining.min(self.blocks - block))
                .take_while(|i| !bit(bitmap, block + i))
                .count() as u64;
            buffer.resize((len * self.block_size) as usize, 0);
            read(self.address(block), &mut buffer)?;
            for (i, bytes) in buffer.chunks_exact(self.block_size as usize).enumerate() {
                let n = block + i as u64;
                if n < self.first.max(1) || claimed.contains(&n) {
                    continue;
                }
                if let Some(ptrs) = self.pointer_list(bitmap, n, bytes) {
                    stored += ptrs.len() as u64 * 8;
                    if stored > LIMIT {
                        return Err(budget());
                    }
                    lists.insert(n, ptrs);
                }
            }
            block += len;
            examined += len;
        }
        let doubles: HashSet<_> = lists
            .iter()
            .filter(|(_, ptrs)| ptrs.iter().all(|n| lists.contains_key(n)))
            .map(|(n, _)| *n)
            .collect();
        let children: HashSet<_> = doubles
            .iter()
            .flat_map(|n| lists[n].iter().copied())
            .collect();
        let mut files = Vec::new();
        let per = self.block_size / 4;
        let mut tail = vec![0; self.block_size as usize];
        for (n, ptrs) in &lists {
            if children.contains(n) || claimed.contains(n) {
                continue;
            }
            let double = doubles.contains(n);
            let mut map: BlockMap = if double {
                ptrs.iter()
                    .enumerate()
                    .flat_map(|(i, p)| {
                        lists[p].iter().enumerate().map(move |(j, ptr)| {
                            (12 + per + i as u64 * per + j as u64, 1, Some(*ptr))
                        })
                    })
                    .collect()
            } else {
                ptrs.iter()
                    .enumerate()
                    .map(|(i, ptr)| (12 + i as u64, 1, Some(*ptr)))
                    .collect()
            };
            let kind = if double { "double" } else { "single" };
            let mut notes = vec![format!(
                "orphaned {kind} indirect block {n}: name, size and inode not recorded"
            )];
            if !double {
                let first = ptrs[0];
                let start = first.saturating_sub(if first.checked_sub(1) == Some(*n) {
                    13
                } else {
                    12
                });
                let direct = (start..first).filter(|p| *p != *n).collect::<Vec<_>>();
                if direct.len() == 12
                    && start >= self.first.max(1)
                    && direct
                        .iter()
                        .all(|p| !bit(bitmap, *p) && !lists.contains_key(p))
                {
                    map.extend(
                        direct
                            .into_iter()
                            .enumerate()
                            .map(|(i, p)| (i as u64, 1, Some(p))),
                    );
                    notes.push(
                        "direct blocks assumed: the 12 free blocks before the first pointer".into(),
                    );
                } else {
                    notes.push("direct blocks (first 12) not located".into());
                }
            }
            let Some((logical, _, Some(last))) = map.iter().max().copied() else {
                continue;
            };
            read(self.address(last), &mut tail)?;
            let size = logical * self.block_size
                + tail.iter().rposition(|b| *b != 0).map_or(0, |i| i + 1) as u64;
            files.push(Deleted {
                path: format!("$Orphan/indirect-{n}"),
                size,
                extents: self.extents(map, size),
                resident: None,
                source: "indirect-block",
                ident: format!("block:{n}"),
                notes,
                assumed: true,
                name_only: false,
                times: Vec::new(),
                resident_state: "",
                size_recorded: true,
            });
        }
        Ok(files)
    }

    fn pointer_list(&self, bitmap: &[u8], self_block: u64, bytes: &[u8]) -> Option<Vec<u64>> {
        let words = bytes.as_chunks::<4>().0;
        if words.get(1).is_none_or(|word| *word == [0; 4]) || words[0] == [0; 4] {
            return None;
        }
        let mut pointers = Vec::new();
        let mut seen = HashSet::new();
        let mut complete = false;
        let minimum = self.first.max(1);
        for word in words {
            let p = u32::from_le_bytes(*word) as u64;
            if p == 0 {
                complete = true;
                continue;
            }
            if complete || p < minimum || p >= self.blocks || p == self_block || !seen.insert(p) {
                return None;
            }
            pointers.push(p);
        }
        let n = pointers.len();
        if n < 2
            || pointers.windows(2).filter(|p| p[1] > p[0]).count() < (n - 1) * 3 / 4
            || pointers.iter().filter(|p| !bit(bitmap, **p)).count() * 2 < n
        {
            return None;
        }
        Some(pointers)
    }
}

/// A free directory inode that still has a size and a block map.
fn directory_usable(inode: &[u8]) -> bool {
    if inode.len() < 128 || mode(inode) != DIRECTORY || size(inode) == 0 {
        return false;
    }
    let flags = le32(inode, 32);
    if flags & INLINE != 0 {
        return false;
    }
    if flags & EXTENTS != 0 {
        let entries = le16(inode, 42);
        let max = le16(inode, 44);
        return le16(inode, 40) == 0xf30a
            && entries > 0
            && entries <= max
            && max <= 4
            && le16(inode, 46) <= 5;
    }
    inode[40..100].iter().any(|byte| *byte != 0)
}

/// The name of a removed entry at `at`, if it is one: printable bytes, valid UTF-8, a file type
/// (or a zero high byte of the name length without the filetype feature).
fn removed_name(bytes: &[u8], at: usize, len: usize, filetype: bool) -> Option<String> {
    let kind = bytes[at + 7];
    if (filetype && !(1..=7).contains(&kind)) || (!filetype && kind != 0) {
        return None;
    }
    let name = &bytes[at + 8..at + 8 + len];
    if !name.iter().all(|b| *b >= 32 && *b != b'/') {
        return None;
    }
    std::str::from_utf8(name).ok().map(str::to_owned)
}

/// A cleared entry names a file unless its file type says it was a directory.
fn add_unpaired(unpaired: &mut Unpaired, directory: u64, name: String, is_directory: bool) {
    if !is_directory && !unpaired.iter().any(|(d, n)| *d == directory && *n == name) {
        unpaired.push((directory, name));
    }
}

/// The path of `name` in directory `directory`.
fn child_path(directory: u64, name: &str, live: &Live, names: &Names) -> String {
    if directory == 2 {
        format!("/{name}")
    } else {
        format!("{}/{name}", path_of(directory, None, live, names, 1))
    }
}

fn usable(inode: &[u8]) -> bool {
    if mode(inode) != REGULAR || size(inode) == 0 {
        return false;
    }
    let flags = le32(inode, 32);
    if flags & INLINE != 0 {
        return true;
    }
    if flags & EXTENTS != 0 {
        let entries = le16(inode, 42);
        let max = le16(inode, 44);
        return le16(inode, 40) == 0xf30a
            && entries > 0
            && entries <= max
            && max <= 4
            && le16(inode, 46) <= 5;
    }
    inode[40..100].iter().any(|byte| *byte != 0)
}

struct InodeUse<'a> {
    volume: &'a Volume,
    cache: HashMap<u64, (Option<Vec<u8>>, u64)>,
}

impl InodeUse<'_> {
    fn check(&mut self, read: &mut Reader<'_>, n: u64) -> io::Result<bool> {
        let (g, i) = ((n - 1) / self.volume.ipg, (n - 1) % self.volume.ipg);
        if g >= self.volume.groups {
            return Ok(true);
        }
        if !self.cache.contains_key(&g) {
            if self.cache.len() > 4096 {
                self.cache.clear();
            }
            self.cache.insert(g, self.volume.inode_bitmap(read, g)?);
        }
        let (bitmap, high) = &self.cache[&g];
        Ok(if let Some(bitmap) = bitmap {
            i >= bitmap.len() as u64 * 8 || bit(bitmap, i)
        } else {
            i < *high
        })
    }
}

fn add(names: &mut Names, inode: u64, directory: u64, bytes: &[u8]) {
    let name = String::from_utf8_lossy(bytes);
    let names = names.entry(inode).or_default();
    if !names.iter().any(|(d, n)| *d == directory && *n == name) {
        names.push((directory, name.into_owned()));
    }
}

fn choose<'a>(
    volume: &Volume,
    read: &mut Reader<'_>,
    names: &'a [(u64, String)],
    inode: &[u8],
    times: &HashMap<u64, f64>,
) -> io::Result<Option<&'a (u64, String)>> {
    if names.len() <= 1 {
        return Ok(names.first());
    }
    let time = timestamp(inode, 12, 132);
    let mut head = None;
    if le32(inode, 32) & INLINE == 0 {
        let empty = Journal::default();
        if let Some((_, _, Some(first))) =
            within_budget(volume.blocks_of(read, 0, inode, Some(&empty)))?
                .unwrap_or_default()
                .into_iter()
                .find(|(start, _, physical)| *start == 0 && physical.is_some())
        {
            let mut bytes = [0; 64];
            read(volume.address(first), &mut bytes)?;
            head = Some(bytes);
        }
    }
    let order = |(id, name): &(u64, String)| {
        let signature = head.as_ref().is_some_and(|head| {
            recovered::verdict::check_head(
                &recovered::verdict::extension(name),
                head,
                recovered::verdict::Kind::Deleted,
            )
            .0 == Some(true)
        });
        let mtime = *times.get(id).unwrap_or(&0.0);
        (signature, mtime >= time, -(mtime - time).abs())
    };
    Ok(names
        .iter()
        .rev()
        .max_by(|a, b| order(a).partial_cmp(&order(b)).expect("finite timestamps")))
}

fn timestamp(bytes: &[u8], offset: usize, extra: usize) -> f64 {
    let low = le32(bytes, offset) as f64;
    if bytes.len() >= extra + 4 && le16(bytes, 128) as usize >= extra + 4 - 128 {
        low + (le32(bytes, extra) >> 2) as f64 / 1e9
    } else {
        low
    }
}

fn path_of(
    n: u64,
    pick: Option<&(u64, String)>,
    live: &Live,
    names: &Names,
    depth: usize,
) -> String {
    if let Some(name) = live.get(&n) {
        return name.clone();
    }
    let Some((directory, name)) = pick
        .or_else(|| names.get(&n).and_then(|names| names.last()))
        .filter(|_| depth <= 64)
    else {
        return format!("$Orphan/inode-{n}");
    };
    if *directory == 2 {
        format!("/{name}")
    } else {
        format!(
            "{}/{name}",
            path_of(*directory, None, live, names, depth + 1)
        )
    }
}
