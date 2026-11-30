// SPDX-License-Identifier: GPL-3.0-or-later
use amanecer_manifest::describe_file;
use regex::Regex;
use serde_json::{json, Number, Value};
use std::{
    collections::BTreeMap,
    fs::{self, File},
    io::{self, BufRead, BufReader},
    path::{Path, PathBuf},
    sync::LazyLock,
};

pub(super) fn parse(
    parser: &str,
    stdout: &str,
    output: &Path,
) -> io::Result<(Vec<Value>, Vec<Value>, Value)> {
    Ok(match parser {
        "tsk-bodyfile-v1" => bodyfile(stdout),
        "mmls-text-v1" => mmls(stdout),
        "libyal-info-text-v1" => libyal(stdout),
        "ewfverify-text-v1" => ewf_verify(stdout),
        "qemu-img-info-json-v1" => qemu_info(stdout)?,
        "photorec-dir-v1"
        | "icat-v1"
        | "pffexport-dir-v1"
        | "outputs-v1"
        | "bulk-extractor-dir-v1" => files_report(parser, output)?,
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("unknown adapter parser {parser}"),
            ))
        }
    })
}

pub fn output_files(root: &Path) -> io::Result<Vec<PathBuf>> {
    let mut pending = vec![root.to_path_buf()];
    let mut files = Vec::new();
    while let Some(directory) = pending.pop() {
        let mut dirs = Vec::new();
        let mut entries = fs::read_dir(&directory)?.collect::<Result<Vec<_>, _>>()?;
        entries.sort_unstable_by_key(|entry| entry.file_name());
        for entry in entries {
            let kind = entry.file_type()?;
            if kind.is_dir() {
                dirs.push(entry.path());
            } else if kind.is_file() {
                files.push(entry.path());
            }
        }
        pending.extend(dirs.into_iter().rev());
    }
    Ok(files)
}

pub fn relative_name(root: &Path, file: &Path) -> String {
    file.strip_prefix(root)
        .expect("walked path is under the root")
        .iter()
        .map(|part| part.to_string_lossy())
        .collect::<Vec<_>>()
        .join("/")
}

fn files_report(parser: &str, root: &Path) -> io::Result<(Vec<Value>, Vec<Value>, Value)> {
    let mut files = Vec::new();
    let mut features = BTreeMap::new();
    let mut messages = 0;
    for path in output_files(root)? {
        let name = relative_name(root, &path);
        if name == "adapter-result.json"
            || (parser == "photorec-dir-v1"
                && (name.ends_with("report.xml") || name.ends_with("photorec.log")))
        {
            continue;
        }
        let hash = describe_file(&path, &["sha256"])?;
        let status = if hash["size"] == 0 {
            "lost"
        } else {
            "complete (unchecked)"
        };
        if parser == "pffexport-dir-v1"
            && (name.ends_with("Message.txt") || name.ends_with("OutlookHeaders.txt"))
        {
            messages += 1;
        }
        if parser == "bulk-extractor-dir-v1"
            && !name.contains('/')
            && !name.ends_with("_histogram.txt")
        {
            if let Some(stem) = name.strip_suffix(".txt") {
                let mut reader = BufReader::new(File::open(&path)?);
                let mut count = 0;
                let mut start = true;
                let mut has_feature = false;
                let mut comment = false;
                loop {
                    let buf = reader.fill_buf()?;
                    if buf.is_empty() {
                        break;
                    }
                    let len = buf.len();
                    for &byte in buf {
                        if byte == b'\n' {
                            count += usize::from(has_feature);
                            start = true;
                            has_feature = false;
                            comment = false;
                        } else {
                            if start {
                                comment = byte == b'#';
                            }
                            has_feature |= !comment && !byte.is_ascii_whitespace();
                            start = false;
                        }
                    }
                    reader.consume(len);
                }
                count += usize::from(has_feature);
                features.insert(stem.to_owned(), count);
            }
        }
        files
            .push(json!({"path":name,"size":hash["size"],"sha256":hash["sha256"],"status":status}));
    }
    let mut summary = json!({"files":files.len()});
    let mut records = Vec::new();
    if parser == "pffexport-dir-v1" {
        summary["messages"] = json!(messages);
    } else if parser == "bulk-extractor-dir-v1" {
        summary =
            json!({"feature_files":features.len(),"features":features.values().sum::<usize>()});
        records = features
            .into_iter()
            .map(|(name, count)| json!({"feature_file":name,"features":count}))
            .collect();
    }
    Ok((records, files, summary))
}

fn number(word: &str, blank_is_zero: bool) -> Option<Number> {
    let word = word.trim();
    if word.is_empty() {
        return blank_is_zero.then(|| 0.into());
    }
    let (minus, digits) = word
        .strip_prefix('-')
        .map(|d| (true, d))
        .unwrap_or((false, word.strip_prefix('+').unwrap_or(word)));
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let digits = digits.trim_start_matches('0');
    let text = if digits.is_empty() {
        "0".to_owned()
    } else if minus {
        format!("-{digits}")
    } else {
        digits.to_owned()
    };
    text.parse().ok()
}

fn bodyfile(text: &str) -> (Vec<Value>, Vec<Value>, Value) {
    let mut records = Vec::new();
    let mut deleted_count = 0;
    for line in text.lines().take(1_000_000) {
        let fields = line.split('|').take(12).collect::<Vec<_>>();
        let [_, name, inode, mode, _, _, size, _, mtime, _, _] = fields[..] else {
            continue;
        };
        let (Some(size), Some(mtime)) = (number(size, true), number(mtime, true)) else {
            continue;
        };
        let deleted = name.ends_with(" (deleted)") || name.ends_with("(deleted-realloc)");
        deleted_count += usize::from(deleted);
        records.push(
            json!({"name":name.replace(" (deleted)", ""),"inode":inode,"mode":mode,
            "size":size,"mtime":mtime,"deleted":deleted}),
        );
    }
    let count = records.len();
    (
        records,
        vec![],
        json!({"entries":count,"deleted":deleted_count}),
    )
}

fn mmls(text: &str) -> (Vec<Value>, Vec<Value>, Value) {
    static LINE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"^\s*\d+:\s+(\S+)\s+([0-9]+)\s+([0-9]+)\s+([0-9]+)\s+(.*)$")
            .expect("mmls pattern")
    });
    let records: Vec<_> = text.lines().take(100_000).filter_map(|line| {
        let row = LINE.captures(line)?;
        Some(json!({"slot":&row[1],"start_sector":number(&row[2],false)?,"end_sector":number(&row[3],false)?,
                    "length_sectors":number(&row[4],false)?,"description":row[5].trim()}))
    }).collect();
    let count = records.len();
    (records, vec![], json!({"partitions":count}))
}

fn libyal(text: &str) -> (Vec<Value>, Vec<Value>, Value) {
    static COLON: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"^\s*([^:\t]{1,80}?)\s*:\s*(.*)$").expect("libyal pattern"));
    static TAB: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"^\s*(.{1,80}?)\t+(.*)$").expect("libyal pattern"));
    let mut sections: Vec<(String, BTreeMap<String, String>)> = Vec::new();
    let mut lookup = BTreeMap::new();
    let mut section = "general".to_owned();
    for line in text
        .lines()
        .take(100_000)
        .filter(|line| !line.trim().is_empty())
    {
        let pair = if !line.starts_with([' ', '\t']) {
            let heading: String = line
                .trim()
                .trim_end_matches(':')
                .trim()
                .chars()
                .take(80)
                .collect();
            if !heading.is_empty() {
                section = heading;
            }
            None
        } else if let Some(p) = COLON.captures(line).or_else(|| TAB.captures(line)) {
            Some((p[1].trim().to_owned(), p[2].trim().to_owned()))
        } else {
            continue;
        };
        let i = *lookup.entry(section.clone()).or_insert_with(|| {
            sections.push((section.clone(), BTreeMap::new()));
            sections.len() - 1
        });
        if let Some((key, value)) = pair {
            sections[i].1.insert(key, value);
        }
    }
    let stores = sections
        .iter()
        .filter(|(name, _)| name.to_lowercase().starts_with("store"))
        .count();
    let count = sections.len();
    let records = sections
        .into_iter()
        .map(|(section, values)| json!({"section":section,"values":values}))
        .collect();
    (records, vec![], json!({"sections":count,"stores":stores}))
}

fn ewf_verify(text: &str) -> (Vec<Value>, Vec<Value>, Value) {
    static COMPUTED: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"md5 hash (?:calculated|computed) over data:\s*([0-9a-f]{32})")
            .expect("ewf pattern")
    });
    static STORED: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"md5 hash stored in file:\s*([0-9a-f]{32}|n/a)").expect("ewf pattern")
    });
    let text = text.to_lowercase();
    let verified = (text.contains("success") || text.contains("failure"))
        .then(|| text.contains("ewfverify: success"));
    let field = |pattern: &Regex| {
        pattern
            .captures(&text)
            .and_then(|cap| cap.get(1))
            .map(|m| m.as_str())
    };
    (
        vec![],
        vec![],
        json!({"verified":verified,"md5_computed":field(&COMPUTED),"md5_stored":field(&STORED)}),
    )
}

fn qemu_info(text: &str) -> io::Result<(Vec<Value>, Vec<Value>, Value)> {
    let file: Value = serde_json::from_str(text)
        .ok()
        .filter(Value::is_object)
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "qemu-img info did not print JSON",
            )
        })?;
    let keep = [
        "format",
        "virtual-size",
        "actual-size",
        "cluster-size",
        "dirty-flag",
        "backing-filename",
        "encrypted",
    ];
    let record: serde_json::Map<_, _> = keep
        .into_iter()
        .map(|key| (key.into(), file[key].clone()))
        .collect();
    Ok((
        vec![Value::Object(record)],
        vec![],
        json!({"format":file["format"],"virtual_size":file["virtual-size"]}),
    ))
}
