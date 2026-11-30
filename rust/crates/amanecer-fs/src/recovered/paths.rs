// SPDX-License-Identifier: GPL-3.0-or-later
//! Portable output names derived from evidence paths.

use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fmt::Write,
    fs::{self, File},
    io,
    path::{Path, PathBuf},
};

const MAX_COMPONENT_BYTES: usize = 200;

pub fn safe_parts(path: &str, separators: &str) -> Vec<String> {
    let mut parts: Vec<_> = path
        .split(|ch| separators.contains(ch))
        .filter(|part| !matches!(*part, "" | "." | ".."))
        .map(safe_component)
        .collect();
    if parts.is_empty() {
        parts.push("_".to_owned());
    }
    parts
}

fn safe_component(name: &str) -> String {
    let sanitized: String = name
        .chars()
        .map(|ch| match ch {
            '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*' | '\0'..='\x1f' | '\x7f' => '_',
            _ => ch,
        })
        .collect();
    let name = sanitized
        .trim_end_matches([' ', '.'])
        .trim_start_matches(' ');
    if name.is_empty() {
        return "_".to_owned();
    }
    let base = name
        .split('.')
        .next()
        .unwrap_or_default()
        .trim_end_matches(' ');
    let reserved = base.to_uppercase();
    let is_device = matches!(
        reserved.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
    ) || reserved
        .get(..3)
        .is_some_and(|p| matches!(p, "COM" | "LPT"))
        && matches!(
            reserved.get(3..),
            Some("1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³")
        );
    let mut output = String::new();
    if is_device {
        output.push('_');
    }
    output.push_str(name);
    cap_component(output)
}

fn cap_component(name: String) -> String {
    if name.len() <= MAX_COMPONENT_BYTES {
        return name;
    }
    let mut tag = String::from("~");
    for byte in &Sha256::digest(name.as_bytes())[..6] {
        write!(tag, "{byte:02x}").expect("writing to a String");
    }
    let (stem, extension) = match name.rfind('.') {
        Some(dot) if name.len() - dot <= 32 && name[..dot].bytes().any(|b| b != b'.') => {
            name.split_at(dot)
        }
        _ => (&*name, ""),
    };
    let room = MAX_COMPONENT_BYTES - tag.len() - extension.len();
    let cut = stem.floor_char_boundary(room);
    format!("{}{tag}{extension}", &stem[..cut])
}

pub fn parent_directory(
    root: &Path,
    parts: &[String],
    known: &mut BTreeMap<Vec<String>, PathBuf>,
) -> io::Result<PathBuf> {
    let mut parent = root.to_path_buf();
    for (i, component) in parts.iter().enumerate() {
        let key = &parts[..=i];
        if let Some(path) = known.get(key) {
            parent = path.clone();
            continue;
        }
        for n in 1..=10_000 {
            let name = if n == 1 {
                component.clone()
            } else {
                format!("{component} ({n})")
            };
            let path = parent.join(name);
            match fs::create_dir(&path) {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                    if !fs::symlink_metadata(&path)?.is_dir() {
                        continue;
                    }
                }
                Err(error) => return Err(error),
            }
            known.insert(key.to_vec(), path.clone());
            parent = path;
            break;
        }
        if !known.contains_key(key) {
            return Err(io::Error::other(
                "too many recovered directory name collisions",
            ));
        }
    }
    Ok(parent)
}

pub fn open_new(parent: &Path, name: &str) -> io::Result<(File, PathBuf)> {
    let (stem, ext) = name
        .rfind('.')
        .filter(|at| name[..*at].bytes().any(|b| b != b'.'))
        .map_or((name, ""), |at| name.split_at(at));
    for n in 1..=10_000 {
        let path = if n == 1 {
            parent.join(name)
        } else {
            parent.join(format!("{stem} ({n}){ext}"))
        };
        match File::create_new(&path) {
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::AlreadyExists | io::ErrorKind::IsADirectory
                ) => {}
            result => return result.map(|file| (file, path)),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "too many recovered filename collisions",
    ))
}
