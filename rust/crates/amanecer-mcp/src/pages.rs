// SPDX-License-Identifier: GPL-3.0-or-later
use super::tool_result;
use amanecer_ops::case::nonce;
use serde::Serialize;
use serde_json::{json, ser::Formatter, Value};
use std::{
    fs::{self, File},
    io::{self, Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
};

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

struct ResultText;

impl Formatter for ResultText {
    fn begin_array_value<W: ?Sized + Write>(
        &mut self,
        writer: &mut W,
        first: bool,
    ) -> io::Result<()> {
        if first {
            Ok(())
        } else {
            writer.write_all(b", ")
        }
    }

    fn begin_object_key<W: ?Sized + Write>(
        &mut self,
        writer: &mut W,
        first: bool,
    ) -> io::Result<()> {
        self.begin_array_value(writer, first)
    }

    fn begin_object_value<W: ?Sized + Write>(&mut self, writer: &mut W) -> io::Result<()> {
        writer.write_all(b": ")
    }
}

pub(super) fn result(
    case: &Path,
    mut payload: Value,
    cap: usize,
    is_error: bool,
) -> io::Result<Value> {
    let mut serialized = Vec::new();
    payload
        .serialize(&mut serde_json::Serializer::with_formatter(
            &mut serialized,
            ResultText,
        ))
        .map_err(io::Error::other)?;
    let total = serialized.len();
    if total <= cap {
        payload["truncated"] = json!(false);
        payload["total_bytes"] = json!(total);
        payload["next_cursor"] = Value::Null;
        payload["text_chunk"] = Value::Null;
        return Ok(tool_result(
            str::from_utf8(&serialized).map_err(io::Error::other)?,
            payload,
            is_error,
        ));
    }
    let rid = format!("r-{}", nonce::<8>()?);
    let folder = results_folder(case, true)?;
    let mut file = File::create_new(folder.join(format!("{rid}.json")))?;
    file.write_all(&serialized)?;
    drop(file);
    let mut page = page(case, &format!("{rid}:0"), cap)?;
    let step = payload["step"].take();
    page["structuredContent"]["step"] = if step.to_string().len() < 4096 {
        step
    } else {
        Value::Null
    };
    page["structuredContent"]["envelope"] = Value::Null;
    page["structuredContent"]["job"] = payload["job"].take();
    page["isError"] = json!(is_error);
    Ok(page)
}

pub(super) fn page(case: &Path, cursor: &str, cap: usize) -> io::Result<Value> {
    let (rid, offset) = cursor
        .split_once(':')
        .ok_or_else(|| invalid("invalid cursor"))?;
    if !rid.strip_prefix("r-").is_some_and(|s| {
        s.len() == 16
            && s.bytes()
                .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
    }) || offset.is_empty()
        || !offset.bytes().all(|c| c.is_ascii_digit())
    {
        return Err(invalid("invalid cursor"));
    }
    let folder = results_folder(case, false).map_err(|_| invalid("unknown or expired cursor"))?;
    let path = folder.join(format!("{rid}.json"));
    if !fs::symlink_metadata(&path).is_ok_and(|meta| meta.is_file()) {
        return Err(invalid("unknown or expired cursor"));
    }
    let mut file = File::open(path).map_err(|_| invalid("unknown or expired cursor"))?;
    let len = file.metadata()?.len();
    let offset = offset.parse::<u64>().unwrap_or(u64::MAX).min(len);
    file.seek(SeekFrom::Start(offset))?;
    let mut bytes = Vec::new();
    let cap = cap as u64;
    file.take(cap.saturating_add(1)).read_to_end(&mut bytes)?;
    let mut size = bytes.len();
    if size as u64 > cap {
        size = cap as usize;
        while size > 0 && bytes[size] & 0xc0 == 0x80 {
            size -= 1;
        }
    }
    let end = offset + size as u64;
    let next = (end < len).then(|| format!("{rid}:{end}"));
    let text = String::from_utf8_lossy(&bytes[..size]);
    Ok(tool_result(
        &text,
        json!({"truncated":next.is_some(),"total_bytes":len,"next_cursor":next,
                                "text_chunk":text}),
        false,
    ))
}

fn results_folder(case: &Path, create: bool) -> io::Result<PathBuf> {
    let case = fs::canonicalize(case)?;
    let folder = case.join("results");
    if create {
        match fs::create_dir(&folder) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error),
        }
    }
    let metadata = fs::symlink_metadata(&folder)?;
    if !metadata.is_dir() {
        return Err(invalid("case results must be a directory"));
    }
    Ok(folder)
}
