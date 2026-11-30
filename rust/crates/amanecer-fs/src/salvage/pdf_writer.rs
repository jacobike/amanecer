// SPDX-License-Identifier: GPL-3.0-or-later
//! Rebuild PDF structure from verified objects and label missing content.

use super::{fraction, pdf};
use regex::bytes::Regex;
use serde::Serialize;
use std::{
    borrow::Cow,
    cmp::Reverse,
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    io::{self, Write},
    sync::LazyLock,
};

const MAX_XREF_ENTRIES: u64 = 10_000_000;
const PLACEHOLDER_NOTE: &str = "pages whose content stream was lost; kept so page numbering survives, drawn with a visible notice and marked /AmanecerPlaceholder; not recovered content";

macro_rules! expression {
    ($name:ident, $value:literal) => {
        static $name: LazyLock<Regex> =
            LazyLock::new(|| Regex::new($value).expect("valid PDF structure pattern"));
    };
}
expression!(CATALOG, r"(?-u:/Type[\x09-\x0d ]*/Catalog\b)");
expression!(PAGE, r"(?-u:/Type[\x09-\x0d ]*/Page\b)");
expression!(PAGES, r"(?-u:/Type[\x09-\x0d ]*/Pages\b)");
expression!(
    ROOT_LINK,
    r"/Pages[\x09-\x0d ]+([0-9]+)[\x09-\x0d ]+[0-9]+[\x09-\x0d ]+R"
);
expression!(
    PARENT,
    r"/Parent[\x09-\x0d ]+([0-9]+)[\x09-\x0d ]+[0-9]+[\x09-\x0d ]+R"
);
expression!(KIDS, r"(?-u:/Kids[\x09-\x0d ]*\[([^\]]*)\])");
expression!(REFERENCE, r"([0-9]+)[\x09-\x0d ]+[0-9]+[\x09-\x0d ]+R");
expression!(
    SHORT_REFERENCE,
    r"(?-u:([0-9]{1,7})[\x09-\x0d ]+[0-9]{1,5}[\x09-\x0d ]+R\b)"
);
expression!(COUNT, r"/Count[\x09-\x0d ]+[0-9]+");
expression!(
    CONTENTS,
    r"(?-u:/Contents[\x09-\x0d ]*(\[[^\]]*\]|[0-9]+[\x09-\x0d ]+[0-9]+[\x09-\x0d ]+R))"
);
expression!(
    RESOURCES,
    r"(?-u:/Resources[\x09-\x0d ]*([0-9]+[\x09-\x0d ]+[0-9]+[\x09-\x0d ]+R|<<(?:[^<>]|<<[^<>]*>>)*>>))"
);
expression!(
    LENGTH,
    r"/Length[\x09-\x0d ]+[0-9]+([\x09-\x0d ]+[0-9]+[\x09-\x0d ]+R)?"
);
expression!(VERSION, r"\A%PDF-([0-9]\.[0-9])");
expression!(
    INFO,
    r"/Info[\x09-\x0d ]+([0-9]+)[\x09-\x0d ]+[0-9]+[\x09-\x0d ]+R"
);
expression!(EOF, r"%%EOF");

#[derive(Serialize)]
#[serde(untagged)]
pub enum PdfReport {
    Empty {
        objects_found: usize,
        objects_kept: usize,
        reason: &'static str,
        survived_fraction: f64,
    },
    Recovered {
        objects_found: usize,
        objects_kept: usize,
        lost: BTreeMap<u64, &'static str>,
        framing_checked_only: Vec<u64>,
        pages_kept: usize,
        pages_with_content: usize,
        pages_lost_listed_in_page_tree: usize,
        pages_placeholder: usize,
        placeholder_page_objects: Vec<u64>,
        placeholder_note: Option<&'static str>,
        notes: Vec<String>,
        survived_fraction: f64,
        verified_by: &'static str,
        logical_end: Option<usize>,
    },
}

impl PdfReport {
    pub fn fraction(&self) -> f64 {
        match self {
            Self::Empty {
                survived_fraction, ..
            }
            | Self::Recovered {
                survived_fraction, ..
            } => *survived_fraction,
        }
    }

    pub fn logical_end(&self) -> Option<usize> {
        match self {
            Self::Empty { .. } => None,
            Self::Recovered { logical_end, .. } => *logical_end,
        }
    }
}

struct Object<'a> {
    generation: u32,
    dictionary: Cow<'a, [u8]>,
    stream: Option<Cow<'a, [u8]>>,
}

impl Object<'_> {
    fn generated(dictionary: impl Into<Vec<u8>>, stream: Option<Vec<u8>>) -> Self {
        Self {
            generation: 0,
            dictionary: Cow::Owned(dictionary.into()),
            stream: stream.map(Cow::Owned),
        }
    }
}

#[derive(Default)]
struct Document<'a> {
    kept: BTreeMap<u64, Object<'a>>,
    order: Vec<u64>,
    seen: HashSet<u64>,
    lost: BTreeMap<u64, &'static str>,
    framing: Vec<u64>,
    notes: Vec<String>,
    next: u64,
}

fn number(digits: &[u8]) -> u64 {
    // Values too wide for an object number cannot resolve to a kept object.
    digits.iter().fold(0u64, |n, digit| {
        n.saturating_mul(10)
            .saturating_add(u64::from(*digit - b'0'))
    })
}

fn captured<'a>(re: &Regex, bytes: &'a [u8]) -> Option<&'a [u8]> {
    Some(re.captures(bytes)?.get(1)?.as_bytes())
}

fn links(bytes: &[u8]) -> impl Iterator<Item = u64> + '_ {
    REFERENCE
        .captures_iter(bytes)
        .map(|capture| number(&capture[1]))
}

fn whitespace(byte: u8) -> bool {
    matches!(byte, b'\t'..=b'\r' | b' ')
}

fn trailing_trim(bytes: &[u8]) -> &[u8] {
    let end = bytes
        .iter()
        .rposition(|&byte| !whitespace(byte))
        .map_or(0, |last| last + 1);
    &bytes[..end]
}

fn trim(bytes: &[u8]) -> &[u8] {
    let bytes = trailing_trim(bytes);
    let start = bytes
        .iter()
        .position(|&byte| !whitespace(byte))
        .unwrap_or(bytes.len());
    &bytes[start..]
}

fn pages_dictionary(kids: &[u64]) -> Vec<u8> {
    let mut out = b"<< /Type /Pages /Kids [".to_vec();
    for (index, kid) in kids.iter().enumerate() {
        if index != 0 {
            out.push(b' ');
        }
        write!(out, "{kid} 0 R").expect("write to Vec");
    }
    write!(out, "] /Count {} >>", kids.len()).expect("write to Vec");
    out
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn check_id(id: u64) -> io::Result<()> {
    if id >= MAX_XREF_ENTRIES {
        return Err(invalid("PDF reconstruction exceeds the xref entry limit"));
    }
    Ok(())
}

impl<'a> Document<'a> {
    fn insert(&mut self, id: u64, object: Object<'a>) {
        if self.kept.insert(id, object).is_none() {
            self.order.push(id);
        }
    }

    fn find(&self, re: &Regex) -> Vec<u64> {
        self.order
            .iter()
            .copied()
            .filter(|id| re.is_match(&self.kept[id].dictionary))
            .collect()
    }

    fn load(objects: Vec<pdf::PdfObject<'a>>) -> Self {
        let mut doc = Self {
            next: 1,
            ..Self::default()
        };
        for object in objects {
            let n = object.number;
            doc.seen.insert(n);
            doc.next = doc.next.max(n + 1);
            match object.value {
                Ok(value) => {
                    if value.framing_only {
                        doc.framing.push(n);
                    }
                    doc.insert(
                        n,
                        Object {
                            generation: object.generation,
                            dictionary: Cow::Borrowed(value.dictionary),
                            stream: value.stream.map(Cow::Borrowed),
                        },
                    );
                    doc.lost.remove(&n);
                }
                Err(reason) => {
                    doc.lost.insert(n, reason);
                }
            }
        }
        doc
    }

    fn rebuild_tree(&mut self, pages: &[u64], requested: Option<u64>) -> io::Result<Option<u64>> {
        if requested.is_some_and(|id| self.kept.contains_key(&id)) {
            return Ok(requested);
        }
        let mut parents = HashMap::new();
        let mut attached = BTreeSet::new();
        for (index, &page) in pages.iter().enumerate() {
            if let Some(id) = captured(&PARENT, &self.kept[&page].dictionary).map(number) {
                parents.entry(id).or_insert((0usize, index)).0 += 1;
                attached.insert(page);
            }
        }
        if !parents.is_empty() {
            let parent = requested
                .filter(|id| parents.contains_key(id))
                .unwrap_or_else(|| {
                    parents
                        .into_iter()
                        .max_by_key(|(_, (count, index))| (*count, Reverse(*index)))
                        .expect("at least one page parent")
                        .0
                });
            check_id(parent)?;
            let kids: Vec<_> = attached.into_iter().collect();
            let replacement = format!("/Parent {parent} 0 R");
            for kid in &kids {
                let object = self.kept.get_mut(kid).expect("recorded page");
                object.dictionary = Cow::Owned(
                    PARENT
                        .replace_all(&object.dictionary, replacement.as_bytes())
                        .into_owned(),
                );
            }
            self.insert(parent, Object::generated(pages_dictionary(&kids), None));
            self.notes.push(format!(
                "page tree root {parent} rebuilt from {} surviving pages",
                kids.len()
            ));
            Ok(Some(parent))
        } else if !pages.is_empty() {
            let id = self.next;
            check_id(id)?;
            self.next += 1;
            self.insert(id, Object::generated(pages_dictionary(pages), None));
            self.notes.push("page tree rebuilt".into());
            Ok(Some(id))
        } else {
            Ok(requested)
        }
    }

    fn reserve_references(&mut self) {
        for object in self.kept.values() {
            let dictionary = &object.dictionary;
            for found in SHORT_REFERENCE.captures_iter(dictionary) {
                let start = found.get(0).expect("matched reference").start();
                if start == 0 || !dictionary[start - 1].is_ascii_digit() {
                    self.next = self.next.max(number(&found[1]) + 1);
                }
            }
        }
    }

    fn placeholders(&mut self, pages: &mut Vec<u64>) -> io::Result<(Vec<u64>, usize)> {
        let page_nodes = self.find(&PAGES);
        let mut hierarchy = HashMap::new();
        let mut lost = HashSet::new();
        for id in &page_nodes {
            let kids: Vec<_> = captured(&KIDS, &self.kept[id].dictionary)
                .into_iter()
                .flat_map(links)
                .collect();
            for &kid in &kids {
                if !self.kept.contains_key(&kid) {
                    check_id(kid)?;
                    let body = format!("<< /Type /Page /Parent {id} 0 R /MediaBox [0 0 612 792] /Contents 0 0 R >>");
                    self.insert(kid, Object::generated(body, None));
                    pages.push(kid);
                    lost.insert(kid);
                }
            }
            hierarchy.insert(*id, kids);
        }
        let mut counts = HashMap::new();
        for id in page_nodes {
            let count = leaves(id, 0, &hierarchy, &self.kept, &mut counts)?;
            let object = self.kept.get_mut(&id).expect("page tree");
            let replacement = format!("/Count {count}");
            object.dictionary = Cow::Owned(
                COUNT
                    .replace_all(&object.dictionary, replacement.as_bytes())
                    .into_owned(),
            );
            // A damaged dictionary may have /Count inside /Kids. Keep the
            // following counts consistent with the order of the rewrites.
            let revised: Vec<_> = captured(&KIDS, &object.dictionary)
                .into_iter()
                .flat_map(links)
                .collect();
            if revised != hierarchy[&id] {
                hierarchy.insert(id, revised);
                counts.clear();
            }
        }
        pages.sort_unstable();
        let mut marked = Vec::new();
        for &page in pages.iter() {
            let original = &self.kept[&page];
            let dictionary = &original.dictionary;
            let Some(contents) = captured(&CONTENTS, dictionary) else {
                continue;
            };
            let complete = {
                let mut refs = links(contents).peekable();
                refs.peek().is_some()
                    && refs.all(|id| self.kept.get(&id).is_some_and(|obj| obj.stream.is_some()))
            };
            if complete {
                continue;
            }
            let content_id = self.next;
            let font_id = content_id + 1;
            check_id(font_id)?;
            self.next += 2;
            let cause = if lost.contains(&page) {
                "this page"
            } else {
                "the content of this page"
            };
            let stream = format!("BT /F1 14 Tf 40 700 Td (amanecer salvage: PLACEHOLDER - {cause} (object {page}) was lost) Tj ET");
            let removed = CONTENTS.replace_all(dictionary, &b""[..]);
            let stripped = RESOURCES.replace_all(&removed, &b""[..]);
            let stripped = trailing_trim(&stripped);
            let mut dictionary = stripped.strip_suffix(b">>").unwrap_or(stripped).to_vec();
            write!(dictionary, " /Contents {content_id} 0 R /Resources << /Font << /F1 {font_id} 0 R >> >> /AmanecerPlaceholder true >>")
                .expect("write to Vec");
            let page_object = Object {
                generation: original.generation,
                dictionary: Cow::Owned(dictionary),
                stream: original.stream.clone(),
            };
            self.insert(
                content_id,
                Object::generated(b"<< /Length 0 >>", Some(stream.into_bytes())),
            );
            self.insert(
                font_id,
                Object::generated(
                    b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
                    None,
                ),
            );
            self.insert(page, page_object);
            marked.push(page);
        }
        Ok((marked, lost.len()))
    }
}

fn leaves(
    id: u64,
    depth: u8,
    hierarchy: &HashMap<u64, Vec<u64>>,
    objects: &BTreeMap<u64, Object<'_>>,
    counts: &mut HashMap<(u64, u8), u128>,
) -> io::Result<u128> {
    let Some(kids) = hierarchy.get(&id).filter(|_| depth <= 32) else {
        return Ok(1);
    };
    if let Some(&count) = counts.get(&(id, depth)) {
        return Ok(count);
    }
    let mut count = 0u128;
    for &kid in kids {
        if objects.contains_key(&kid) {
            count = count
                .checked_add(leaves(kid, depth + 1, hierarchy, objects, counts)?)
                .ok_or_else(|| invalid("PDF page count exceeds the reconstruction limit"))?;
        }
    }
    counts.insert((id, depth), count);
    Ok(count)
}

fn write_pdf(data: &[u8], objects: &BTreeMap<u64, Object<'_>>, root: u64) -> io::Result<Vec<u8>> {
    let last = *objects.last_key_value().expect("PDF with catalog").0;
    check_id(last)?;
    let size = last + 1;
    let version = captured(&VERSION, data).unwrap_or(b"1.7");
    let mut out = b"%PDF-".to_vec();
    out.extend_from_slice(version);
    out.extend_from_slice(b"\n%\xe2\xe3\xcf\xd3\n");
    let mut offsets = Vec::with_capacity(objects.len());
    for (id, object) in objects {
        offsets.push((*id, out.len(), object.generation));
        writeln!(out, "{id} {} obj", object.generation)?;
        let body = trim(&object.dictionary);
        if let Some(stream) = &object.stream {
            let length = format!("/Length {}", stream.len());
            out.extend_from_slice(&LENGTH.replace_all(body, length.as_bytes()));
            out.extend_from_slice(b"\nstream\n");
            out.extend_from_slice(stream);
            out.extend_from_slice(b"\nendstream");
        } else {
            out.extend_from_slice(body);
        }
        out.extend_from_slice(b"\nendobj\n");
    }
    let xref = out.len();
    out.try_reserve(size as usize * 20)
        .map_err(io::Error::other)?;
    write!(out, "xref\n0 {size}\n0000000000 65535 f \n")?;
    let mut current = 1;
    for (id, offset, generation) in offsets {
        if id == 0 {
            continue;
        }
        while current < id {
            out.extend_from_slice(b"0000000000 00000 f \n");
            current += 1;
        }
        writeln!(out, "{offset:010} {generation:05} n ")?;
        current += 1;
    }
    write!(out, "trailer\n<< /Size {size} /Root {root} 0 R")?;
    if let Some(info) = captured(&INFO, data).filter(|bytes| objects.contains_key(&number(bytes))) {
        out.extend_from_slice(b" /Info ");
        out.extend_from_slice(info);
        out.extend_from_slice(b" 0 R");
    }
    write!(out, " >>\nstartxref\n{xref}\n%%EOF\n")?;
    Ok(out)
}

pub fn rebuild_pdf(data: &[u8], identify: bool) -> io::Result<(Option<Vec<u8>>, PdfReport)> {
    let objects = pdf::native_objects(data)
        .ok_or_else(|| invalid("PDF stream length exceeds the supported numeric range"))?;
    let found = objects.len();
    let mut doc = Document::load(objects);
    let root = doc.find(&CATALOG).pop();
    let mut pages = doc.find(&PAGE);
    let requested = root.and_then(|id| captured(&ROOT_LINK, &doc.kept[&id].dictionary).map(number));
    let pages_root = doc.rebuild_tree(&pages, requested)?;
    doc.reserve_references();
    let (placeholders, lost_pages) = doc.placeholders(&mut pages)?;
    let root = if let Some(root) = root {
        root
    } else if let Some(pages_root) = pages_root {
        let id = doc.next;
        check_id(id)?;
        doc.insert(
            id,
            Object::generated(
                format!("<< /Type /Catalog /Pages {pages_root} 0 R >>"),
                None,
            ),
        );
        doc.notes.push("document catalog rebuilt".into());
        id
    } else {
        return Ok((
            None,
            PdfReport::Empty {
                objects_found: found,
                objects_kept: doc.kept.len(),
                reason: "no catalog and no page survived",
                survived_fraction: fraction(doc.kept.len(), found.max(1)),
            },
        ));
    };
    let recovered = if identify {
        None
    } else {
        Some(write_pdf(data, &doc.kept, root)?)
    };
    let logical_end = EOF
        .find_iter(data)
        .last()
        .map(|marker| marker.end() + usize::from(data.get(marker.end()) == Some(&b'\n')));
    let intact = doc
        .seen
        .iter()
        .filter(|id| doc.kept.contains_key(id) && placeholders.binary_search(id).is_err())
        .count();
    Ok((
        recovered,
        PdfReport::Recovered {
            objects_found: doc.seen.len(),
            objects_kept: doc.kept.len(),
            lost: doc.lost,
            framing_checked_only: doc.framing,
            pages_kept: pages.len(),
            pages_with_content: pages.len() - placeholders.len(),
            pages_lost_listed_in_page_tree: lost_pages,
            pages_placeholder: placeholders.len(),
            placeholder_note: (!placeholders.is_empty()).then_some(PLACEHOLDER_NOTE),
            placeholder_page_objects: placeholders,
            notes: doc.notes,
            survived_fraction: fraction(intact, doc.seen.len().max(1)),
            verified_by: "object syntax; FlateDecode streams by zlib's Adler-32",
            logical_end,
        },
    ))
}
