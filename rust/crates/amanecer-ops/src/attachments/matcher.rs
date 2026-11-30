// SPDX-License-Identifier: GPL-3.0-or-later
use super::{usage, with_path};
use amanecer_adapters::output_files;
use amanecer_fs::recovered::paths::safe_parts;
use amanecer_mail::pst::{
    export::{folder_path, folders, Attachment as PstAttachment, Message},
    Index, ReadAt,
};
use amanecer_manifest::{describe_file, digest};
use amanecer_model::Error;
use regex::Regex;
use serde::{ser::SerializeMap, Serialize, Serializer};
use std::{
    cell::RefCell,
    collections::{BTreeSet, HashMap, HashSet},
    fs::{self, File},
    io::{self, Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    rc::Rc,
    sync::LazyLock,
};

pub(super) const REPORT: &str = "match-report.csv";
const CHUNK: usize = 4096;

struct Attachment {
    name: String,
    folded: String,
    size: u64,
    sha: String,
    source: String,
    location: Location,
}

enum Location {
    File(PathBuf),
    Pst(Rc<Mailbox>, (u64, u64)),
}

impl Attachment {
    fn load(&self) -> Result<Vec<u8>, Error> {
        match &self.location {
            Location::File(path) => fs::read(path).map_err(|error| with_path(error, path)),
            Location::Pst(mailbox, address) => {
                let mut file = mailbox.file.borrow_mut();
                match PstAttachment::read(&mailbox.index, *address, &mut |start, count| {
                    read_at(&mut file, start, count)
                })
                .map_err(usage)?
                {
                    PstAttachment::Binary { data, .. } => Ok(data),
                    _ => Err(usage("attachment data could not be read")),
                }
            }
        }
    }
}

fn from_directory(root: &Path, files: &[PathBuf]) -> Result<Vec<Attachment>, Error> {
    static AM: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^att\d{2,} (.+)\n?$").unwrap());
    static PFF: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^\d+_(.+)\n?$").unwrap());
    let (mut tagged, mut plain) = (Vec::new(), Vec::new());
    for path in files {
        let file = path
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or_else(|| usage("attachment file name is not Unicode"))?;
        let parent = path.parent().and_then(|parent| parent.file_name());
        let name = AM.captures(file).or_else(|| {
            if parent.is_some_and(|part| part == "Attachments") {
                PFF.captures(file)
            } else {
                None
            }
        });
        let sha = describe_file(path, &["sha256"]).map_err(|error| with_path(error, path))?;
        let data = Attachment {
            name: name
                .as_ref()
                .map_or(file, |capture| capture.get(1).unwrap().as_str())
                .to_owned(),
            folded: name
                .as_ref()
                .map_or(file, |capture| capture.get(1).unwrap().as_str())
                .to_lowercase(),
            size: sha["size"].as_u64().expect("file size"),
            sha: sha["sha256"].as_str().expect("file SHA-256").to_owned(),
            source: path
                .strip_prefix(root)
                .expect("attachment under source")
                .to_string_lossy()
                .into(),
            location: Location::File(path.to_owned()),
        };
        if name.is_some() {
            tagged.push(data);
        } else {
            plain.push(data);
        }
    }
    Ok(if tagged.is_empty() { plain } else { tagged })
}

struct Mailbox {
    file: RefCell<File>,
    index: Index,
}

fn read_at(file: &mut File, start: u64, count: usize) -> io::Result<Vec<u8>> {
    file.seek(SeekFrom::Start(start))?;
    let mut data = vec![0; count];
    file.read_exact(&mut data)?;
    Ok(data)
}

fn from_pst(path: &Path) -> Result<Vec<Attachment>, Error> {
    let metadata = fs::metadata(path).map_err(|error| with_path(error, path))?;
    if !metadata.is_file() {
        return Err(usage(format!(
            "{}: attachment source is neither a folder nor a readable PST/OST: not a regular file",
            path.display()
        )));
    }
    let mut file = File::open(path).map_err(|error| with_path(error, path))?;
    let size = metadata.len();
    let index =
        Index::open(size, &mut |start, len| read_at(&mut file, start, len)).map_err(|error| {
            let detail = if size == 0 {
                "empty or unreadable file".into()
            } else if error.to_string() == "not a Unicode PST/OST header" || size < 4 {
                "not a Unicode PST/OST header (rebuild it first: amanecer pst rebuild)".into()
            } else {
                error.to_string()
            };
            usage(format!(
                "{}: attachment source is neither a folder nor a readable PST/OST: {detail}",
                path.display()
            ))
        })?;
    let mailbox = Rc::new(Mailbox {
        file: RefCell::new(file),
        index,
    });
    let mut file = mailbox.file.borrow_mut();
    let mut read = |start, count| read_at(&mut file, start, count);
    let folders = folders(&mailbox.index, &mut read);
    let mut nodes = mailbox
        .index
        .nodes
        .iter()
        .filter(|(nid, _)| nid & 31 == 4)
        .collect::<Vec<_>>();
    nodes.sort_unstable_by_key(|(nid, _)| *nid);
    let archive_name = path.file_name().unwrap_or_default().to_string_lossy();
    let mut result = Vec::new();
    for &(_, node) in nodes {
        let Ok(message) = Message::read(&mailbox.index, node, &mut read) else {
            continue;
        };
        let source = format!(
            "{archive_name}: {} / {}",
            folder_path(node.2, &folders),
            message.subject
        );
        walk_message(&mailbox, message, &source, 0, &mut read, &mut result);
    }
    Ok(result)
}

fn walk_message(
    mailbox: &Rc<Mailbox>,
    message: Message,
    source: &str,
    depth: usize,
    read: &mut ReadAt<'_>,
    output: &mut Vec<Attachment>,
) {
    let mut ordinal = 0;
    for address in message.attachments {
        match PstAttachment::read(&mailbox.index, address, read) {
            Ok(PstAttachment::Binary { name, data }) => {
                let name = name.unwrap_or_else(|| format!("attachment{ordinal}"));
                output.push(Attachment {
                    folded: name.to_lowercase(),
                    name,
                    size: data.len() as u64,
                    sha: digest(&data),
                    source: source.to_owned(),
                    location: Location::Pst(Rc::clone(mailbox), address),
                });
            }
            Ok(PstAttachment::Embedded { name, node }) if depth < 8 => {
                let Ok(child) = Message::read(&mailbox.index, node, read) else {
                    continue;
                };
                let label = format!("{source} > {}", name.as_deref().unwrap_or("embedded"));
                walk_message(mailbox, child, &label, depth + 1, read, output);
            }
            Ok(_) => {}
            Err(_) => continue,
        }
        ordinal += 1;
    }
}

fn name_guesses<'a>(name: &'a str, strip: &[String]) -> Vec<(&'a str, String)> {
    let mut names = vec![name];
    let lower = name.to_lowercase();
    for suffix in strip {
        let units = suffix.chars().count();
        if units != 0 && lower.ends_with(&suffix.to_lowercase()) {
            if let Some(stem) = name
                .char_indices()
                .rev()
                .nth(units - 1)
                .and_then(|(at, _)| (at > 0).then_some(&name[..at]))
            {
                names.push(stem);
            }
        }
    }
    let mut tail = names[names.len() - 1];
    while tail.trim_matches('.').contains('.') {
        tail = tail.rsplit_once('.').expect("a dot remains").0;
        names.push(tail);
    }
    let mut seen = HashSet::new();
    names
        .into_iter()
        .filter_map(|name| {
            let lower = name.to_lowercase();
            seen.insert(lower.clone()).then_some((name, lower))
        })
        .collect()
}

// CPython integer set slot order breaks otherwise tied votes. Keep the mailbox
// matcher compatible without using a randomized Rust HashSet for iteration.
struct DifferenceSet {
    slots: Vec<Option<i128>>,
    len: usize,
}

impl DifferenceSet {
    fn new() -> Self {
        Self {
            slots: vec![None; 8],
            len: 0,
        }
    }

    fn put(slots: &mut [Option<i128>], value: i128) -> bool {
        let mut hash = value % ((1_i128 << 61) - 1);
        if hash == -1 {
            hash = -2;
        }
        let mut perturb = hash as u64;
        let mask = slots.len() - 1;
        let mut pos = perturb as usize & mask;
        loop {
            let extra = if pos + 9 <= mask { 9 } else { 0 };
            for slot in &mut slots[pos..=pos + extra] {
                match slot {
                    None => {
                        *slot = Some(value);
                        return true;
                    }
                    Some(existing) if *existing == value => return false,
                    _ => {}
                }
            }
            perturb >>= 5;
            pos = (pos
                .wrapping_mul(5)
                .wrapping_add(1)
                .wrapping_add(perturb as usize))
                & mask;
        }
    }

    fn insert(&mut self, value: i128) {
        if !Self::put(&mut self.slots, value) {
            return;
        }
        self.len += 1;
        if self.len * 5 >= (self.slots.len() - 1) * 3 {
            let factor = if self.len > 50_000 { 2 } else { 4 };
            let size = 8.max((self.len * factor + 1).next_power_of_two());
            let old = std::mem::replace(&mut self.slots, vec![None; size]);
            for value in old.into_iter().flatten() {
                Self::put(&mut self.slots, value);
            }
        }
    }

    fn iter(&self) -> impl Iterator<Item = i128> + '_ {
        self.slots.iter().copied().flatten()
    }
}

#[derive(Default)]
struct Counts<K> {
    positions: HashMap<K, usize>,
    ordered: Vec<(K, usize)>,
}

impl<K: std::hash::Hash + Eq + Copy> Counts<K> {
    fn add(&mut self, key: K) {
        let index = self.positions.entry(key).or_insert_with(|| {
            let index = self.ordered.len();
            self.ordered.push((key, 0));
            index
        });
        self.ordered[*index].1 += 1;
    }
}

struct Map<K>(Vec<(K, usize)>);

impl<K: Serialize> Serialize for Map<K> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(Some(self.0.len()))?;
        for (key, value) in &self.0 {
            map.serialize_entry(key, value)?;
        }
        map.end()
    }
}

#[derive(Serialize)]
struct Inference {
    method: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    votes: Option<Map<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    files: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    agreeing: Option<usize>,
}

struct Encrypted {
    path: PathBuf,
    relative: PathBuf,
    name: String,
    size: u64,
}

fn infer(
    files: &[Encrypted],
    atts: &[Attachment],
    strip: &[String],
) -> Result<(i128, Inference), Error> {
    const MAX_TRAILER: i128 = 1 << 20;
    let is_possible = |difference| (0..=MAX_TRAILER).contains(&difference);
    let mut by_name = HashMap::new();
    for attachment in atts {
        by_name
            .entry(&attachment.folded)
            .or_insert_with(DifferenceSet::new)
            .insert(attachment.size.into());
    }
    let mut votes = Counts::default();
    for file in files {
        let mut differences = DifferenceSet::new();
        for (_, name) in name_guesses(&file.name, strip) {
            if let Some(sizes) = by_name.get(&name) {
                for size in sizes.iter() {
                    differences.insert(i128::from(file.size) - size);
                }
            }
        }
        for difference in differences
            .iter()
            .filter(|&difference| is_possible(difference))
        {
            votes.add(difference);
        }
    }
    let mut method = "name";
    if votes.ordered.is_empty() {
        method = "size";
        let mut sizes = Counts::default();
        for attachment in atts {
            sizes.add(attachment.size);
        }
        for file in files {
            let mut differences = DifferenceSet::new();
            for (size, _) in &sizes.ordered {
                let difference = i128::from(file.size) - i128::from(*size);
                if is_possible(difference) {
                    differences.insert(difference);
                }
            }
            for difference in differences.iter() {
                votes.add(difference);
            }
        }
    }
    votes
        .ordered
        .sort_by_key(|&(_, count)| std::cmp::Reverse(count));
    let inferred = votes.ordered.first().copied().filter(|&(_, count)| {
        method == "name"
            || count >= 2
                && votes
                    .ordered
                    .get(1)
                    .is_none_or(|&(_, second)| count >= 2 * second)
    });
    let (trailer, agreeing) = inferred.ok_or_else(|| usage(
        "could not infer the trailer length (no name matches, no clear size difference); give --trailer",
    ))?;
    let top = votes
        .ordered
        .into_iter()
        .take(5)
        .map(|(size, count)| (size.to_string(), count))
        .collect();
    Ok((
        trailer,
        Inference {
            method,
            votes: Some(Map(top)),
            files: Some(files.len()),
            agreeing: Some(agreeing),
        },
    ))
}

fn same_chunks(path: &Path, bytes: &[u8]) -> io::Result<String> {
    let mut file = File::open(path)?;
    let mut chunk = [0; CHUNK];
    let mut same = 0;
    for part in bytes.as_chunks::<CHUNK>().0 {
        match file.read_exact(&mut chunk) {
            Ok(()) => same += usize::from(&chunk == part),
            Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => break,
            Err(error) => return Err(error),
        }
    }
    Ok(format!("{same}/{}", bytes.len() / CHUNK))
}

fn safe(name: &str) -> String {
    safe_parts(name, "").remove(0)
}

fn reserve_dir(parent: &Path, part: &std::ffi::OsStr) -> io::Result<PathBuf> {
    let subdir = parent.join(part);
    match fs::create_dir(&subdir) {
        Ok(()) => {}
        Err(error)
            if error.kind() == io::ErrorKind::AlreadyExists
                && fs::symlink_metadata(&subdir)?.is_dir() => {}
        Err(error) => return Err(error),
    }
    Ok(subdir)
}

fn create_output(
    root: &Path,
    folder: &str,
    relative: &Path,
    name: &str,
    data: &[u8],
) -> Result<String, Error> {
    let directory = relative.iter().try_fold(
        reserve_dir(root, folder.as_ref()).map_err(usage)?,
        |dir, part| reserve_dir(&dir, part).map_err(usage),
    )?;
    let name = safe(name);
    for ordinal in 1..=10_000 {
        let leaf = if ordinal == 1 {
            name.clone()
        } else if let Some((base, ext)) = name
            .rsplit_once('.')
            .filter(|(base, _)| base.bytes().any(|byte| byte != b'.'))
        {
            format!("{base} ({ordinal}).{ext}")
        } else {
            format!("{name} ({ordinal})")
        };
        let path = directory.join(leaf);
        match File::create_new(&path) {
            Ok(mut file) => {
                file.write_all(data)
                    .map_err(|error| with_path(error, &path))?;
                return Ok(path
                    .strip_prefix(root)
                    .expect("matched output is under root")
                    .to_string_lossy()
                    .into());
            }
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::AlreadyExists | io::ErrorKind::IsADirectory
                ) => {}
            Err(error) => return Err(with_path(error, &path)),
        }
    }
    Err(usage("too many colliding attachment output names"))
}

fn sources(pool: &[&Attachment]) -> String {
    pool.iter()
        .map(|a| a.source.as_str())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect::<Vec<_>>()
        .join(" | ")
        .chars()
        .take(500)
        .collect()
}

#[derive(Default)]
struct Row {
    confidence: &'static str,
    restored_as: String,
    sha: String,
    candidates: usize,
    same_chunks: String,
    sources: String,
}

fn match_one(
    file: &Encrypted,
    original: i128,
    by_size: &HashMap<u64, Vec<&Attachment>>,
    by_name: &HashMap<&str, Vec<&Attachment>>,
    strip: &[String],
    output: &Path,
    max_candidates: i64,
) -> Result<Row, Error> {
    let guesses = name_guesses(&file.name, strip);
    let names: HashSet<&str> = guesses.iter().map(|(_, name)| name.as_str()).collect();
    let same_size = u64::try_from(original)
        .ok()
        .and_then(|size| by_size.get(&size))
        .map_or(&[][..], Vec::as_slice);
    let named: Vec<_> = same_size
        .iter()
        .copied()
        .filter(|a| names.contains(a.folded.as_str()))
        .collect();
    let strong = !named.is_empty();
    let pool = if strong { &named } else { same_size };
    let mut seen = HashSet::new();
    let mut distinct: Vec<_> = pool
        .iter()
        .copied()
        .filter(|a| seen.insert(a.sha.as_str()))
        .collect();
    let mut row = Row {
        candidates: distinct.len(),
        sources: sources(pool),
        ..Row::default()
    };
    match distinct.as_slice() {
        [] => {
            let name_only: Vec<_> = names
                .iter()
                .filter_map(|name| by_name.get(name))
                .flat_map(|entries| entries.iter().copied())
                .filter(|a| i128::from(a.size) != original)
                .collect();
            row.confidence = if name_only.is_empty() {
                "no match"
            } else {
                "name only, size differs"
            };
            row.sources = sources(&name_only);
        }
        [attachment] => {
            let data = attachment.load()?;
            let hash = digest(&data);
            if hash != attachment.sha {
                row.confidence = "source changed while reading";
            } else {
                row.same_chunks =
                    same_chunks(&file.path, &data).map_err(|error| with_path(error, &file.path))?;
                let (folder, name) = if strong {
                    let name = guesses
                        .iter()
                        .find(|(_, name)| name == &attachment.folded)
                        .expect("one matching name")
                        .0;
                    row.confidence = "name+size";
                    ("restored", name)
                } else {
                    row.confidence = "size-only";
                    ("size-only", attachment.name.as_str())
                };
                row.restored_as = create_output(
                    output,
                    folder,
                    file.relative.parent().unwrap_or(Path::new("")),
                    name,
                    &data,
                )?;
                row.sha = hash;
            }
        }
        _ => {
            row.confidence = if strong {
                "multiple candidates (name+size)"
            } else {
                "multiple candidates (size-only)"
            };
            distinct.sort_unstable_by_key(|a| (&a.name, &a.sha));
            let limit = if max_candidates < 0 {
                distinct
                    .len()
                    .saturating_sub(max_candidates.unsigned_abs() as usize)
            } else {
                max_candidates as usize
            };
            let (mut restored, mut hashes) = (Vec::new(), Vec::new());
            for (index, attachment) in distinct.into_iter().take(limit).enumerate() {
                let data = attachment.load()?;
                let name = format!("candidate-{} {}", index + 1, attachment.name);
                restored.push(create_output(
                    output,
                    "ambiguous",
                    &file.relative,
                    &name,
                    &data,
                )?);
                hashes.push(digest(&data));
            }
            row.restored_as = restored.join(" | ");
            row.sha = hashes.join(" | ");
        }
    }
    Ok(row)
}

fn csv_row(writer: &mut impl Write, fields: &[&str]) -> io::Result<()> {
    for (index, value) in fields.iter().enumerate() {
        if index > 0 {
            writer.write_all(b",")?;
        }
        if value.contains([',', '"', '\n', '\r']) {
            write!(writer, "\"{}\"", value.replace('"', "\"\""))?;
        } else {
            writer.write_all(value.as_bytes())?;
        }
    }
    writer.write_all(b"\r\n")
}

#[derive(Serialize)]
pub(super) struct MatchReport {
    files: usize,
    attachments: usize,
    trailer: i128,
    trailer_inference: Inference,
    results: Map<&'static str>,
    report: PathBuf,
}

pub(super) fn run(
    encrypted: &Path,
    sources: &[PathBuf],
    output: &Path,
    trailer: Option<i128>,
    strip: &[String],
    limit: i64,
    mut note: impl FnMut(String),
) -> Result<MatchReport, Error> {
    let mut atts = Vec::new();
    for source in sources {
        if source.is_dir() {
            let files = output_files(source).map_err(|error| with_path(error, source))?;
            atts.extend(from_directory(source, &files)?);
        } else {
            atts.extend(from_pst(source)?);
        }
    }
    let unique = atts.iter().map(|a| &a.sha).collect::<HashSet<_>>().len();
    note(format!(
        "attachments: {} ({unique} distinct contents)",
        atts.len()
    ));
    let mut files = Vec::new();
    if encrypted.is_dir() {
        for path in output_files(encrypted).map_err(|error| with_path(error, encrypted))? {
            let name = path
                .file_name()
                .and_then(|name| name.to_str())
                .ok_or_else(|| usage("encrypted file name is not Unicode"))?
                .to_owned();
            let relative = path
                .strip_prefix(encrypted)
                .expect("encrypted file under source")
                .to_owned();
            let size = path
                .metadata()
                .map_err(|error| with_path(error, &path))?
                .len();
            files.push(Encrypted {
                path,
                relative,
                name,
                size,
            });
        }
    }
    let (trailer, inference) = match trailer {
        Some(value) => (
            value,
            Inference {
                method: "given",
                votes: None,
                files: None,
                agreeing: None,
            },
        ),
        None => infer(&files, &atts, strip)?,
    };
    note(format!("trailer: {trailer} bytes ({})", inference.method));
    let (mut by_size, mut by_name) = (HashMap::new(), HashMap::new());
    for a in &atts {
        by_size.entry(a.size).or_insert_with(Vec::new).push(a);
        by_name
            .entry(a.folded.as_str())
            .or_insert_with(Vec::new)
            .push(a);
    }
    fs::create_dir_all(output).map_err(|error| with_path(error, output))?;
    let mut counts = Counts::default();
    let mut rows = Vec::new();
    for file in &files {
        let original = i128::from(file.size)
            .checked_sub(trailer)
            .ok_or_else(|| usage("original size is out of range"))?;
        let row = match_one(file, original, &by_size, &by_name, strip, output, limit)?;
        counts.add(row.confidence);
        rows.push((file, original, row));
    }
    let report = output.join(REPORT);
    let mut csv = File::create_new(&report).map_err(|error| with_path(error, &report))?;
    let header = if rows.is_empty() {
        &["encrypted"][..]
    } else {
        &[
            "encrypted",
            "encrypted_size",
            "original_size",
            "confidence",
            "restored_as",
            "restored_sha256",
            "candidates",
            "same_4k_chunks",
            "sources",
        ]
    };
    csv_row(&mut csv, header).map_err(usage)?;
    for (file, original, row) in rows {
        csv_row(
            &mut csv,
            &[
                &file.relative.to_string_lossy(),
                &file.size.to_string(),
                &original.to_string(),
                row.confidence,
                &row.restored_as,
                &row.sha,
                &row.candidates.to_string(),
                &row.same_chunks,
                &row.sources,
            ],
        )
        .map_err(usage)?;
    }
    Ok(MatchReport {
        files: files.len(),
        attachments: atts.len(),
        trailer,
        trailer_inference: inference,
        results: Map(counts.ordered),
        report,
    })
}
