// SPDX-License-Identifier: GPL-3.0-or-later
//! Infer PST node identities from surviving property and table contexts.
use super::{
    field, invalid, tables::Heap, u16_at, u32_at, u64_at, Index, Properties, ReadAt, Subnodes,
    Value, INFERRED_MARK,
};
use serde::Serialize;
use std::{
    cmp::Reverse,
    collections::{BTreeMap, BTreeSet, BinaryHeap, HashMap, HashSet},
    io,
    ops::Bound::{Excluded, Unbounded},
};

const NID_INFERRED_FOLDER: u32 = (0x7fff0 << 5) | 2;
const MESSAGE: u32 = 4;
const FOLDER: u32 = 2;
const ATTACHMENT_TABLE: u32 = 0x671;
const RECIPIENT_TABLE: u32 = 0x692;
const CLASS: u16 = 0x001a;
const SUBJECT: u16 = 0x0037;
const DELIVERY: u16 = 0x0e06;
const MESSAGE_FLAGS: u16 = 0x0e07;
const DISPLAY_NAME: u16 = 0x3001;
const CONTENT_COUNT: u16 = 0x3602;
const ROW_ID: u16 = 0x67f2;
const HAS_ATTACH: u32 = 0x10;

type RawProps = BTreeMap<u16, (u16, u32)>;
type Candidate = (u64, RawProps);
type FoundTable = (u64, Vec<Properties>);
type Address = (u64, u64, u32);
pub type InferredNodes = Vec<(u32, [u8; 32])>;

#[derive(Serialize)]
pub struct InferenceReport {
    inferred: bool,
    data_tree_roots: usize,
    top_level_subnode_trees: usize,
    messages: usize,
    messages_with_real_nid: usize,
    messages_with_subnodes: usize,
    folders: usize,
    folders_identified: usize,
    folder_tables: FolderTables,
    recovered_without_index_folder: bool,
    folders_named: Vec<FolderNote>,
    nodes: Vec<NodeNote>,
    note: &'static str,
}

impl InferenceReport {
    pub(super) fn log_line(&self, nodes: usize) -> String {
        format!(
            "inferred {nodes} nodes from data blocks ({} messages)",
            self.messages
        )
    }

    pub fn to_json(&self) -> io::Result<String> {
        serde_json::to_string(self).map_err(io::Error::other)
    }
}

#[derive(Serialize)]
struct FolderTables {
    contents: usize,
    hierarchy: usize,
}

#[derive(Serialize)]
struct FolderNote {
    name: Cell,
    nid: u32,
    how: &'static str,
}

#[derive(Serialize)]
struct NodeNote {
    nid: u32,
    data_block: u64,
    subnode_block: u64,
    folder: u32,
    nid_from: &'static str,
    subnodes_from: String,
    folder_from: &'static str,
}

#[derive(Clone, Default, PartialEq, Eq, Hash, Serialize)]
#[serde(untagged)]
enum Cell {
    #[default]
    Missing,
    Number(u64),
    Text(String),
    Bytes(Vec<u8>),
}

impl Cell {
    fn present(&self) -> bool {
        match self {
            Self::Missing => false,
            Self::Number(n) => *n != 0,
            Self::Text(text) => !text.is_empty(),
            Self::Bytes(bytes) => !bytes.is_empty(),
        }
    }
}

struct Roots {
    data: Vec<u64>,
    subnodes: Vec<u64>,
}

#[derive(Default)]
struct Candidates {
    messages: Vec<Candidate>,
    folders: Vec<u64>,
    tables: Vec<u64>,
    special: BTreeMap<u32, u64>,
}

struct IdentifiedFolders {
    ids: HashMap<u64, u32>,
    notes: Vec<FolderNote>,
    counts: HashMap<Cell, Vec<u32>>,
}

impl Index {
    pub fn infer(&self, read: &mut ReadAt<'_>) -> io::Result<(InferredNodes, InferenceReport)> {
        let roots = self.root_blocks(read);
        let subnodes = roots
            .subnodes
            .iter()
            .filter_map(|&bid| self.subnodes(bid, 0, read).ok().map(|nodes| (bid, nodes)))
            .collect::<BTreeMap<_, _>>();
        let candidates = self.infer_candidates(&roots.data, read);
        let (pairs, why) = pair_subnodes(&candidates.messages, &subnodes);
        let (contents, hierarchy) = self.infer_tables(&candidates.tables, read)?;
        let folders = self.infer_folders(&candidates.folders, &hierarchy, read);
        let mut rows = HashMap::<(Cell, Cell), Vec<(u32, Option<u32>)>>::new();
        for (_, table) in &contents {
            let parent = folders
                .counts
                .get(&Cell::Number(table.len() as u64))
                .filter(|matches| matches.len() == 1)
                .map(|matches| matches[0]);
            for row in table {
                rows.entry(message_key(row))
                    .or_default()
                    .push((row_id(row)?, parent));
            }
        }

        let mut entries = BTreeMap::<u32, Address>::new();
        for (&bid, &nid) in &folders.ids {
            entries.insert(nid, (bid, 0, 0));
        }
        for (&nid, &bid) in &candidates.special {
            entries.insert(nid, (bid, 0, 0));
        }
        let mut inferred_notes = Vec::new();
        let mut next = 0x7f000;
        let mut unidentified = false;
        let mut real_nids = 0;
        for ((bid, _), subnodes_from) in candidates.messages.iter().zip(why) {
            let sub = pairs.get(bid).copied().unwrap_or_default();
            let matched = self
                .properties(*bid, sub, read)
                .ok()
                .map(|props| message_key(&props))
                .filter(|(subject, _)| subject.present())
                .and_then(|key| rows.get(&key))
                .filter(|hits| hits.len() == 1 && !entries.contains_key(&hits[0].0))
                .map(|hits| hits[0]);
            let (nid, parent, nid_from) = match matched {
                Some((nid, parent)) => {
                    real_nids += 1;
                    (
                        nid,
                        parent,
                        "contents-table row (subject and delivery time)",
                    )
                }
                None => {
                    while entries.contains_key(&((next << 5) | MESSAGE)) {
                        next += 1;
                    }
                    let nid = (next << 5) | MESSAGE;
                    next += 1;
                    (nid, None, "new NID (no unique contents-table row)")
                }
            };
            let folder = parent.unwrap_or_else(|| {
                unidentified = true;
                NID_INFERRED_FOLDER
            });
            let folder_from = if folder == NID_INFERRED_FOLDER {
                "unknown: put in 'Recovered without index'"
            } else {
                "contents table matched by row count"
            };
            entries.insert(nid, (*bid, sub, folder));
            inferred_notes.push(NodeNote {
                nid,
                data_block: *bid,
                subnode_block: sub,
                folder,
                nid_from,
                subnodes_from,
                folder_from,
            });
        }
        let nodes = entries
            .into_iter()
            .map(|(nid, (data, sub, parent))| {
                let mut entry = [0; 32];
                entry[..8].copy_from_slice(&u64::from(nid).to_le_bytes());
                entry[8..16].copy_from_slice(&data.to_le_bytes());
                entry[16..24].copy_from_slice(&sub.to_le_bytes());
                entry[24..28].copy_from_slice(&parent.to_le_bytes());
                entry[28..32].copy_from_slice(&INFERRED_MARK.to_le_bytes());
                (nid, entry)
            })
            .collect();
        let report = InferenceReport {
            inferred: true, data_tree_roots: roots.data.len(), top_level_subnode_trees: roots.subnodes.len(),
            messages: candidates.messages.len(), messages_with_real_nid: real_nids,
            messages_with_subnodes: pairs.len(), folders: candidates.folders.len(), folders_identified: folders.ids.len(),
            folder_tables: FolderTables { contents: contents.len(), hierarchy: hierarchy.len() },
            recovered_without_index_folder: unidentified, folders_named: folders.notes, nodes: inferred_notes,
            note: "NBT entries inferred from data blocks (no node B-tree page survived); each is marked inferred. Block contents are CRC-verified; the grouping of blocks into messages is inferred.",
        };
        Ok((nodes, report))
    }

    fn root_blocks(&self, read: &mut ReadAt<'_>) -> Roots {
        let mut blocks = self.blocks.keys().copied().collect::<Vec<_>>();
        blocks.sort_unstable();
        let mut data = HashSet::new();
        let mut subs = HashSet::new();
        let mut trees = HashSet::new();
        for &bid in blocks.iter().filter(|&&bid| bid & 2 != 0) {
            let Ok(raw) = self.raw(bid, read) else {
                continue;
            };
            let Ok([kind, level, lo, hi]) = field(&raw, 0) else {
                continue;
            };
            let count = usize::from(u16::from_le_bytes([lo, hi]));
            let entries = raw.get(8..).unwrap_or_default();
            match kind {
                1 if entries.len() >= count * 8 => {
                    data.extend(
                        entries
                            .as_chunks::<8>()
                            .0
                            .iter()
                            .take(count)
                            .map(|row| u64::from_le_bytes(*row)),
                    );
                }
                2 => {
                    trees.insert(bid);
                    if level == 0 {
                        for row in entries.as_chunks::<24>().0.iter().take(count) {
                            data.insert(u64_at(row, 8).expect("complete SLBLOCK entry"));
                            let sub = u64_at(row, 16).expect("complete SLBLOCK entry");
                            if sub != 0 {
                                subs.insert(sub);
                            }
                        }
                    } else {
                        subs.extend(
                            entries
                                .as_chunks::<16>()
                                .0
                                .iter()
                                .take(count)
                                .map(|row| u64_at(row, 8).expect("complete SIBLOCK entry")),
                        );
                    }
                }
                _ => (),
            }
        }
        let mut top = trees
            .iter()
            .filter(|bid| !subs.contains(bid))
            .copied()
            .collect::<Vec<_>>();
        top.sort_unstable();
        let data = blocks
            .into_iter()
            .filter(|bid| !data.contains(bid) && !subs.contains(bid) && !trees.contains(bid))
            .collect();
        Roots {
            data,
            subnodes: top,
        }
    }

    fn infer_candidates(&self, roots: &[u64], read: &mut ReadAt<'_>) -> Candidates {
        let mut out = Candidates::default();
        for &bid in roots {
            let Ok(heap) = self
                .data_blocks(bid, 0, read)
                .and_then(|blocks| Heap::new(blocks, self.layout.hid_shift()))
            else {
                continue;
            };
            match heap.client {
                0x7c => out.tables.push(bid),
                0xbc => {
                    let mut fields = RawProps::new();
                    if heap
                        .properties(|key, row| {
                            if key.len() != 2 || row.len() != 6 {
                                return Err(invalid("bad property context entry"));
                            }
                            fields.insert(u16_at(key, 0)?, (u16_at(row, 0)?, u32_at(row, 2)?));
                            Ok(())
                        })
                        .is_err()
                    {
                        continue;
                    }
                    if fields.contains_key(&CLASS) {
                        out.messages.push((bid, fields));
                    } else if fields.contains_key(&CONTENT_COUNT)
                        && fields.contains_key(&DISPLAY_NAME)
                    {
                        out.folders.push(bid);
                    } else if fields.contains_key(&0x0ff9) && fields.contains_key(&0x35e0) {
                        out.special.entry(0x21).or_insert(bid);
                    } else if [1, 2, 3].iter().all(|id| fields.contains_key(id)) {
                        out.special.entry(0x61).or_insert(bid);
                    }
                }
                _ => (),
            }
        }
        out
    }

    fn infer_tables(
        &self,
        candidates: &[u64],
        read: &mut ReadAt<'_>,
    ) -> io::Result<(Vec<FoundTable>, Vec<FoundTable>)> {
        let mut contents = Vec::new();
        let mut hierarchy = Vec::new();
        for &bid in candidates {
            let Ok(table) = self.table(bid, 0, read) else {
                continue;
            };
            if table.is_empty() {
                continue;
            }
            let ids = table.iter().map(row_id).collect::<io::Result<Vec<_>>>()?;
            if ids.iter().all(|nid| nid & 31 == MESSAGE)
                && table.iter().any(|row| property(row, SUBJECT).is_some())
            {
                contents.push((bid, table));
            } else if ids.iter().all(|nid| nid & 31 == FOLDER) {
                hierarchy.push((bid, table));
            }
        }
        Ok((contents, hierarchy))
    }

    fn infer_folders(
        &self,
        candidates: &[u64],
        hierarchy: &[FoundTable],
        read: &mut ReadAt<'_>,
    ) -> IdentifiedFolders {
        let mut by_id = HashMap::new();
        let mut notes = Vec::new();
        let mut taken = HashSet::new();
        let mut counts = HashMap::<_, Vec<_>>::new();
        let mut rows = HashMap::<_, HashSet<_>>::new();
        for (_, table) in hierarchy {
            for row in table {
                let key = (value(row, DISPLAY_NAME), value(row, CONTENT_COUNT));
                rows.entry(key).or_default().extend(row_id(row));
            }
        }
        for &bid in candidates {
            let Ok(props) = self.properties(bid, 0, read) else {
                continue;
            };
            let name = value(&props, DISPLAY_NAME);
            let count = value(&props, CONTENT_COUNT);
            let Some(&nid) = rows
                .get(&(name.clone(), count.clone()))
                .filter(|ids| ids.len() == 1)
                .and_then(|ids| ids.iter().next())
            else {
                continue;
            };
            if taken.insert(nid) {
                by_id.insert(bid, nid);
                counts.entry(count).or_default().push(nid);
                notes.push(FolderNote {
                    name,
                    nid,
                    how: "hierarchy-table row (name and content count)",
                });
            }
        }
        IdentifiedFolders {
            ids: by_id,
            notes,
            counts,
        }
    }
}

fn fixed(kind: u16) -> bool {
    matches!(kind, 2 | 3 | 4 | 10 | 11)
}

fn needs_subnode(kind: u16, id: u32) -> bool {
    !fixed(kind) && id & 31 != 0
}

struct Requirements {
    attached: bool,
    ids: Vec<u32>,
}

impl Requirements {
    fn for_message(props: &RawProps) -> Self {
        let attached = props
            .get(&MESSAGE_FLAGS)
            .is_some_and(|(_, flags)| flags & HAS_ATTACH != 0);
        let mut ids = props
            .values()
            .filter_map(|&(kind, id)| needs_subnode(kind, id).then_some(id))
            .collect::<Vec<_>>();
        ids.sort_unstable();
        ids.dedup();
        Self { attached, ids }
    }

    fn fits(&self, nodes: &Subnodes) -> bool {
        self.ids.iter().all(|id| nodes.contains_key(id))
    }

    fn closest(
        &self,
        bid: u64,
        available: &BTreeSet<u64>,
        subs: &BTreeMap<u64, Subnodes>,
    ) -> Option<(u128, u64)> {
        let following = available
            .range((Excluded(bid), Unbounded))
            .find(|sub| self.fits(&subs[sub]))
            .map(|&sub| (u128::from(sub - bid), sub));
        let preceding = available
            .range(..=bid)
            .rev()
            .find(|sub| self.fits(&subs[sub]))
            .map(|&sub| ((1 << 62) + u128::from(bid - sub), sub));
        following.into_iter().chain(preceding).min()
    }
}

fn pair_subnodes(
    messages: &[Candidate],
    subs: &BTreeMap<u64, Subnodes>,
) -> (HashMap<u64, u64>, Vec<String>) {
    let mut available: [BTreeSet<u64>; 2] = Default::default();
    for (&bid, nodes) in subs {
        if nodes.contains_key(&ATTACHMENT_TABLE) {
            available[1].insert(bid);
        } else if nodes.contains_key(&RECIPIENT_TABLE) {
            available[0].insert(bid);
        }
    }
    let mut order = BinaryHeap::new();
    let mut group_counts = HashMap::new();
    let requirements = messages
        .iter()
        .enumerate()
        .map(|(idx, (bid, props))| {
            let needs = Requirements::for_message(props);
            let group = &available[usize::from(needs.attached)];
            let count = *group_counts
                .entry((needs.attached, needs.ids.clone()))
                .or_insert_with(|| group.iter().filter(|sub| needs.fits(&subs[sub])).count());
            if let Some((distance, sub)) = needs.closest(*bid, group, subs) {
                order.push(Reverse((distance, *bid, sub, idx)));
            }
            (needs, count)
        })
        .collect::<Vec<_>>();

    // The nearest remaining candidate for each message suffices to reproduce
    // the greedy ordering without materializing all possible message/subnode pairs.
    let mut pairs = HashMap::new();
    while let Some(Reverse((_, bid, sub, idx))) = order.pop() {
        let needs = &requirements[idx].0;
        let group = &mut available[usize::from(needs.attached)];
        if group.remove(&sub) {
            pairs.insert(bid, sub);
        } else if let Some((distance, sub)) = needs.closest(bid, group, subs) {
            order.push(Reverse((distance, bid, sub, idx)));
        }
    }
    let why = messages
        .iter()
        .zip(requirements)
        .map(|((bid, _), (needs, count))| {
            if !pairs.contains_key(bid) {
                if needs.attached || !needs.ids.is_empty() {
                    "subnode tree not found (attachments/recipients lost)"
                } else {
                    "no subnode tree"
                }
                .into()
            } else if count == 1 {
                "only consistent subnode tree".into()
            } else {
                format!("nearest of {count} consistent subnode trees (block-ID proximity)")
            }
        })
        .collect();
    (pairs, why)
}

fn property(props: &Properties, pid: u16) -> Option<&(u16, Value)> {
    props
        .iter()
        .rev()
        .find(|(id, _)| *id == pid)
        .map(|(_, value)| value)
}

fn row_id(row: &Properties) -> io::Result<u32> {
    match property(row, ROW_ID) {
        Some((_, Value::Number(value))) => {
            u32::try_from(*value).map_err(|_| invalid("invalid PST row NID"))
        }
        None => Ok(0),
        _ => Err(invalid("invalid PST row NID")),
    }
}

fn message_key(props: &Properties) -> (Cell, Cell) {
    let when = match property(props, DELIVERY) {
        Some((_, Value::Bytes(data))) => {
            let mut truncated = [0; 8];
            let length = data.len().min(8);
            truncated[..length].copy_from_slice(&data[..length]);
            Cell::Number(u64::from_le_bytes(truncated))
        }
        _ => value(props, DELIVERY),
    };
    (value(props, SUBJECT), when)
}

fn value(props: &Properties, pid: u16) -> Cell {
    match property(props, pid) {
        Some((0x1f, Value::Bytes(data))) => {
            let (pairs, remainder) = data.as_chunks::<2>();
            let words = pairs
                .iter()
                .copied()
                .map(u16::from_le_bytes)
                .chain((!remainder.is_empty()).then_some(0xfffd));
            let text: String = char::decode_utf16(words)
                .map(|word| word.unwrap_or(char::REPLACEMENT_CHARACTER))
                .collect();
            Cell::Text(text.trim_end_matches('\0').into())
        }
        Some((0x1e, Value::Bytes(data))) => {
            let text = data.iter().copied().map(cp1252).collect::<String>();
            Cell::Text(text.trim_end_matches('\0').into())
        }
        Some((_, Value::Bytes(data))) => Cell::Bytes(data.clone()),
        Some((_, Value::Number(value))) => Cell::Number(*value),
        _ => Cell::Missing,
    }
}

pub(super) fn cp1252(byte: u8) -> char {
    const EXTENDED: [char; 32] = [
        '€', '�', '‚', 'ƒ', '„', '…', '†', '‡', 'ˆ', '‰', 'Š', '‹', 'Œ', '�', 'Ž', '�', '�', '‘',
        '’', '“', '”', '•', '–', '—', '˜', '™', 'š', '›', 'œ', '�', 'ž', 'Ÿ',
    ];
    if (0x80..=0x9f).contains(&byte) {
        EXTENDED[usize::from(byte - 0x80)]
    } else {
        char::from(byte)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn greedy_pairing_matches_complete_candidate_order() {
        for shift in [0, 1 << 62, 1 << 63] {
            let messages = (4..180)
                .step_by(4)
                .map(|bid| {
                    let props = BTreeMap::from([
                        (
                            MESSAGE_FLAGS,
                            (3, if bid % 3 == 0 { HAS_ATTACH } else { 0 }),
                        ),
                        (SUBJECT, (0x1f, 1 + (bid % 5) as u32)),
                    ]);
                    (if bid % 7 == 0 { bid + shift } else { bid }, props)
                })
                .collect::<Vec<_>>();
            let subnodes = (2..210)
                .step_by(4)
                .map(|bid| {
                    let mut nodes = Subnodes::from([(RECIPIENT_TABLE, (0, 0))]);
                    nodes.insert(1 + (bid % 5) as u32, (0, 0));
                    if bid % 3 == 0 {
                        nodes.insert(ATTACHMENT_TABLE, (0, 0));
                    }
                    if bid % 6 != 0 {
                        nodes.insert(1 + (bid % 7) as u32, (0, 0));
                    }
                    (if bid % 11 == 0 { bid + shift } else { bid }, nodes)
                })
                .collect::<BTreeMap<_, _>>();
            let mut edges = Vec::new();
            for (bid, props) in &messages {
                let needs = Requirements::for_message(props);
                for (sub, nodes) in &subnodes {
                    if needs.attached == nodes.contains_key(&ATTACHMENT_TABLE) && needs.fits(nodes)
                    {
                        let distance = if sub > bid {
                            u128::from(sub - bid)
                        } else {
                            (1 << 62) + u128::from(bid - sub)
                        };
                        edges.push((distance, *bid, *sub));
                    }
                }
            }
            edges.sort_unstable();
            let mut expected = HashMap::new();
            let mut used = HashSet::new();
            for (_, bid, sub) in edges {
                if let std::collections::hash_map::Entry::Vacant(entry) = expected.entry(bid) {
                    if used.insert(sub) {
                        entry.insert(sub);
                    }
                }
            }
            assert_eq!(pair_subnodes(&messages, &subnodes).0, expected);
        }
    }
}
