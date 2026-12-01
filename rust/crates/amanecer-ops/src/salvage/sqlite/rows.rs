// SPDX-License-Identifier: GPL-3.0-or-later
//! Rows that the current state of a SQLite database does not hold: deleted rows and older
//! versions of updated rows, from the database file, its rollback journal and its WAL.
//!
//! The same reading as `amanecer/salvage/sqlite_rows.py`, which documents the method (SQLite
//! file format, sqlite.org/fileformat2.html: b-tree pages 1.6, records 2.1, freelist 1.5, rollback
//! journal 4.1, write-ahead log 4.3). Both produce byte-identical JSON and CSV.

use amanecer_fs::recovered::report::write_csv;
use std::{
    collections::{HashMap, HashSet},
    fmt::Write as _,
    fs,
    path::{Path, PathBuf},
};

const HDR: &[u8] = b"SQLite format 3\0";
const JOURNAL_MAGIC: [u8; 8] = [0xd9, 0xd5, 0x05, 0xf9, 0x20, 0xa1, 0x63, 0xd7];
const MAX_PAYLOAD: u64 = 0x7FFF_FFFF;
const CONSTRAINT_WORDS: &[&str] = &[
    "CONSTRAINT",
    "PRIMARY",
    "NOT",
    "NULL",
    "UNIQUE",
    "CHECK",
    "DEFAULT",
    "COLLATE",
    "REFERENCES",
    "GENERATED",
    "AS",
];
const TABLE_CONSTRAINTS: &[&str] = &["CONSTRAINT", "PRIMARY", "UNIQUE", "CHECK", "FOREIGN"];
const CSV_FIELDS: [&str; 14] = [
    "table", "rowid", "state", "status", "method", "file", "offset", "page", "record", "found_in",
    "copies", "columns", "types", "values",
];

/// Bytes that do not form the structure being read.
struct Bad;

type Read<T> = Result<T, Bad>;

fn u16_at(b: &[u8], i: usize) -> usize {
    (usize::from(b[i]) << 8) | usize::from(b[i + 1])
}

fn u32_at(b: &[u8], i: usize) -> u64 {
    u64::from(u32::from_be_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]]))
}

/// SQLite varint at b[i], not reading at or past `end`.
fn varint(b: &[u8], i: usize, end: usize) -> Read<(u64, usize)> {
    let end = end.min(b.len());
    let mut v: u64 = 0;
    for k in 0..8 {
        if i + k >= end {
            return Err(Bad);
        }
        let c = b[i + k];
        v = (v << 7) | u64::from(c & 0x7F);
        if c < 0x80 {
            return Ok((v, i + k + 1));
        }
    }
    if i + 8 >= end {
        return Err(Bad);
    }
    Ok(((v << 8) | u64::from(b[i + 8]), i + 9))
}

fn varint_len(v: u64) -> usize {
    if v > 0x00FF_FFFF_FFFF_FFFF {
        return 9;
    }
    let (mut v, mut n) = (v, 1);
    while v >= 0x80 {
        v >>= 7;
        n += 1;
    }
    n
}

fn varint_bytes(v: u64) -> Vec<u8> {
    let mut out = Vec::new();
    let mut v = v;
    if v > 0x00FF_FFFF_FFFF_FFFF {
        out.push((v & 0xFF) as u8);
        v >>= 8;
        for _ in 0..8 {
            out.push(((v & 0x7F) | 0x80) as u8);
            v >>= 7;
        }
    } else {
        out.push((v & 0x7F) as u8);
        v >>= 7;
        while v != 0 {
            out.push(((v & 0x7F) | 0x80) as u8);
            v >>= 7;
        }
    }
    out.reverse();
    out
}

fn signed(v: u64) -> i64 {
    v as i64
}

fn serial_size(t: u64) -> u64 {
    match t {
        0 | 8 | 9 => 0,
        1..=4 => t,
        5 => 6,
        6 | 7 => 8,
        10 | 11 => 0,
        _ => (t - 12) / 2,
    }
}

// --- schema --------------------------------------------------------------------------------------

#[derive(Clone, PartialEq)]
enum Tok {
    Word(String),
    Name(String),
    Str(String),
    Punct(char),
}

impl Tok {
    fn text(&self) -> String {
        match self {
            Self::Word(s) | Self::Name(s) | Self::Str(s) => s.clone(),
            Self::Punct(c) => c.to_string(),
        }
    }

    fn upper(&self) -> Option<String> {
        match self {
            Self::Word(s) => Some(s.to_ascii_uppercase()),
            _ => None,
        }
    }
}

fn word_char(c: char) -> bool {
    !c.is_ascii() || c.is_ascii_alphanumeric() || c == '_' || c == '$'
}

fn tokens(sql: &str) -> Vec<Tok> {
    let s: Vec<char> = sql.chars().collect();
    let n = s.len();
    let mut out = Vec::new();
    let mut i = 0;
    let starts = |i: usize, a: char, b: char| i + 1 < n && s[i] == a && s[i + 1] == b;
    while i < n {
        let ch = s[i];
        if matches!(ch, ' ' | '\t' | '\r' | '\n' | '\x0c' | '\x0b') {
            i += 1;
        } else if starts(i, '-', '-') {
            i = (i..n).find(|&j| s[j] == '\n').map_or(n, |j| j + 1);
        } else if starts(i, '/', '*') {
            i = (i + 2..n)
                .find(|&j| starts(j, '*', '/'))
                .map_or(n, |j| j + 2);
        } else if matches!(ch, '"' | '`' | '\'' | '[') {
            let close = if ch == '[' { ']' } else { ch };
            let mut j = i + 1;
            let mut text = String::new();
            while j < n {
                if s[j] == close {
                    if close != ']' && j + 1 < n && s[j + 1] == close {
                        text.push(close);
                        j += 2;
                        continue;
                    }
                    break;
                }
                text.push(s[j]);
                j += 1;
            }
            out.push(if ch == '\'' {
                Tok::Str(text)
            } else {
                Tok::Name(text)
            });
            i = j + 1;
        } else if !word_char(ch) {
            out.push(Tok::Punct(ch));
            i += 1;
        } else {
            let mut j = i;
            while j < n && word_char(s[j]) {
                j += 1;
            }
            out.push(Tok::Word(s[i..j].iter().collect()));
            i = j;
        }
    }
    out
}

fn top_words(toks: &[Tok]) -> Vec<Option<String>> {
    let mut out = Vec::new();
    let mut depth: i64 = 0;
    for t in toks {
        match t {
            Tok::Punct('(') => depth += 1,
            Tok::Punct(')') => depth -= 1,
            _ if depth == 0 => out.push(t.upper()),
            _ => {}
        }
    }
    out
}

fn has(words: &[Option<String>], word: &str) -> bool {
    words.iter().any(|w| w.as_deref() == Some(word))
}

fn position(words: &[Option<String>], word: &str) -> Option<usize> {
    words.iter().position(|w| w.as_deref() == Some(word))
}

#[derive(Clone, Copy, PartialEq)]
enum Affinity {
    Integer,
    Text,
    Blob,
    Real,
    Numeric,
}

#[derive(Clone)]
struct Column {
    name: String,
    decl: String,
    affinity: Affinity,
    notnull: bool,
    alias: bool,
}

impl Column {
    fn new(name: &str, decl: &str, notnull: bool) -> Self {
        let d = decl.to_ascii_uppercase();
        let affinity = if d.contains("INT") {
            Affinity::Integer
        } else if d.contains("CHAR") || d.contains("CLOB") || d.contains("TEXT") {
            Affinity::Text
        } else if d.contains("BLOB") || d.is_empty() {
            Affinity::Blob
        } else if d.contains("REAL") || d.contains("FLOA") || d.contains("DOUB") {
            Affinity::Real
        } else {
            Affinity::Numeric
        };
        Self {
            name: name.to_owned(),
            decl: decl.to_owned(),
            affinity,
            notnull,
            alias: false,
        }
    }
}

struct Table {
    name: String,
    cols: Vec<Column>,
}

/// Stored columns of a rowid table from its CREATE TABLE statement, or None.
fn parse_columns(sql: &str) -> Option<Vec<Column>> {
    let toks = tokens(sql);
    let words: Vec<Option<String>> = toks.iter().map(Tok::upper).collect();
    if toks.len() < 4 || words[0].as_deref() != Some("CREATE") || !has(&words[..4], "TABLE") {
        return None;
    }
    let start = toks.iter().position(|t| *t == Tok::Punct('('))?;
    if has(&words[..start], "AS") || has(&words[..start], "VIRTUAL") {
        return None;
    }
    let mut defs: Vec<Vec<Tok>> = Vec::new();
    let mut cur = Vec::new();
    let mut depth = 0usize;
    let mut end = None;
    for (i, t) in toks.iter().enumerate().skip(start + 1) {
        if *t == Tok::Punct('(') {
            depth += 1;
        } else if *t == Tok::Punct(')') {
            if depth == 0 {
                end = Some(i);
                break;
            }
            depth -= 1;
        }
        if depth == 0 && *t == Tok::Punct(',') {
            defs.push(std::mem::take(&mut cur));
        } else {
            cur.push(t.clone());
        }
    }
    let end = end?;
    defs.push(cur);
    let tail = &words[end + 1..];
    if tail
        .windows(2)
        .any(|w| w[0].as_deref() == Some("WITHOUT") && w[1].as_deref() == Some("ROWID"))
    {
        return None;
    }
    let mut cols = Vec::new();
    let mut pk_cols: Vec<Vec<String>> = Vec::new();
    let mut alias_desc = HashSet::new();
    for d in &defs {
        let first = d.first()?;
        if first
            .upper()
            .is_some_and(|w| TABLE_CONSTRAINTS.contains(&w.as_str()))
        {
            let w: Vec<Option<String>> = d.iter().map(Tok::upper).collect();
            if has(&top_words(d), "PRIMARY") {
                let k = position(&w, "PRIMARY").expect("PRIMARY is among the words");
                let mut names: Vec<Option<String>> = Vec::new();
                let mut depth: i64 = 0;
                for t in &d[k + 1..] {
                    match t {
                        Tok::Punct('(') => depth += 1,
                        Tok::Punct(')') => depth -= 1,
                        Tok::Word(s) | Tok::Name(s)
                            if depth == 1 && names.last().is_none_or(Option::is_none) =>
                        {
                            names.push(Some(s.clone()));
                        }
                        Tok::Punct(',') if depth == 1 => names.push(None),
                        _ => {}
                    }
                }
                pk_cols.push(names.into_iter().flatten().collect());
            }
            continue;
        }
        let name = match first {
            Tok::Word(s) | Tok::Name(s) | Tok::Str(s) => s.clone(),
            Tok::Punct(_) => return None,
        };
        let mut k = 1;
        let mut decl = Vec::new();
        while k < d.len()
            && !(matches!(d[k], Tok::Word(_))
                && d[k]
                    .upper()
                    .is_some_and(|w| CONSTRAINT_WORDS.contains(&w.as_str())))
        {
            decl.push(d[k].text());
            k += 1;
        }
        let w = top_words(&d[k..]);
        let notnull = w
            .windows(2)
            .any(|p| p[0].as_deref() == Some("NOT") && p[1].as_deref() == Some("NULL"));
        let generated = has(&w, "GENERATED") || has(&w, "AS");
        if generated && !has(&w, "STORED") {
            continue;
        }
        let col = Column::new(&name, &decl.join(" "), notnull);
        if let Some(j) = position(&w, "PRIMARY") {
            pk_cols.push(vec![name.clone()]);
            if j + 2 < w.len()
                && w[j + 1].as_deref() == Some("KEY")
                && w[j + 2].as_deref() == Some("DESC")
            {
                alias_desc.insert(name.to_ascii_uppercase());
            }
        }
        cols.push(col);
    }
    if cols.is_empty() {
        return None;
    }
    if pk_cols.len() == 1 && pk_cols[0].len() == 1 {
        let key = pk_cols[0][0].to_ascii_uppercase();
        if let Some(c) = cols.iter_mut().find(|c| {
            c.name.to_ascii_uppercase() == key
                && c.decl.eq_ignore_ascii_case("INTEGER")
                && !alias_desc.contains(&key)
        }) {
            c.alias = true;
        }
    }
    Some(cols)
}

fn master_columns() -> Vec<Column> {
    vec![
        Column::new("type", "text", false),
        Column::new("name", "text", false),
        Column::new("tbl_name", "text", false),
        Column::new("rootpage", "int", false),
        Column::new("sql", "text", false),
    ]
}

// --- records -------------------------------------------------------------------------------------

#[derive(Clone)]
enum Val {
    Null,
    Int(i64),
    Real(f64),
    Text(String),
    Blob(Vec<u8>),
    BadText(Vec<u8>),
    Lost,
}

#[derive(Clone, PartialEq, Eq, Hash)]
enum Key {
    Null,
    Int(i64),
    Real(u64),
    Text(String),
    Blob(Vec<u8>),
    BadText(Vec<u8>),
    Lost,
}

impl Val {
    fn tag(&self) -> &'static str {
        match self {
            Self::Null => "null",
            Self::Int(_) => "integer",
            Self::Real(_) => "real",
            Self::Text(_) => "text",
            Self::Blob(_) => "blob",
            Self::BadText(_) => "undecodable text",
            Self::Lost => "lost",
        }
    }

    fn key(&self) -> Key {
        match self {
            Self::Null => Key::Null,
            Self::Int(v) => Key::Int(*v),
            Self::Real(v) => Key::Real(v.to_bits()),
            Self::Text(s) => Key::Text(s.clone()),
            Self::Blob(b) => Key::Blob(b.clone()),
            Self::BadText(b) => Key::BadText(b.clone()),
            Self::Lost => Key::Lost,
        }
    }

    fn lost(&self) -> bool {
        matches!(self, Self::Lost)
    }

    fn json(&self) -> J {
        match self {
            Self::Null | Self::Lost => J::Null,
            Self::Int(v) => J::Int(*v),
            Self::Real(v) if v.is_nan() => J::Str("NaN".into()),
            Self::Real(v) if v.is_infinite() => {
                J::Str(if *v > 0.0 { "Infinity" } else { "-Infinity" }.into())
            }
            Self::Real(v) => J::Real(*v),
            Self::Text(s) => J::Str(s.clone()),
            Self::Blob(b) | Self::BadText(b) => J::Str(hex(b)),
        }
    }
}

fn hex(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len() * 2);
    for byte in b {
        write!(s, "{byte:02x}").expect("write to String");
    }
    s
}

fn key_of(values: &[Val]) -> Vec<Key> {
    values.iter().map(Val::key).collect()
}

/// Equal on their common prefix; a lost value matches anything.
fn same_values(a: &[Val], b: &[Val]) -> bool {
    a.iter()
        .zip(b)
        .all(|(x, y)| x.lost() || y.lost() || x.key() == y.key())
}

fn text_ok(s: &str) -> bool {
    !s.chars()
        .any(|c| (u32::from(c) < 32 && !matches!(c, '\t' | '\n' | '\r')) || c == '\x7f')
}

fn decode_text(raw: &[u8], enc: u32) -> Option<String> {
    match enc {
        2 | 3 => {
            let (pairs, rest) = raw.as_chunks::<2>();
            if !rest.is_empty() {
                return None;
            }
            let units: Vec<u16> = pairs
                .iter()
                .map(|&pair| {
                    if enc == 2 {
                        u16::from_le_bytes(pair)
                    } else {
                        u16::from_be_bytes(pair)
                    }
                })
                .collect();
            String::from_utf16(&units).ok()
        }
        _ => std::str::from_utf8(raw).ok().map(str::to_owned),
    }
}

/// Values for serial `types` from buf[start..]; bytes at or past `avail_end` are lost.
fn decode_values(
    types: &[u64],
    buf: &[u8],
    start: usize,
    avail_end: usize,
    enc: u32,
    strict: bool,
) -> Read<Vec<Val>> {
    let mut out = Vec::with_capacity(types.len());
    let mut q = start as u64;
    for &t in types {
        let n = serial_size(t);
        if n != 0 && q + n > avail_end as u64 {
            out.push(Val::Lost);
            q += n;
            continue;
        }
        // a value of no bytes (NULL, 0, 1, empty TEXT or BLOB) is known wherever it would start
        let raw: &[u8] = if n == 0 {
            &[]
        } else {
            &buf[q as usize..(q + n) as usize]
        };
        out.push(match t {
            0 => Val::Null,
            1..=6 => {
                let mut v: i64 = if raw[0] & 0x80 != 0 { -1 } else { 0 };
                for &x in raw {
                    v = (v << 8) | i64::from(x);
                }
                Val::Int(v)
            }
            7 => Val::Real(f64::from_be_bytes(raw.try_into().expect("8 bytes of REAL"))),
            8 | 9 => Val::Int(t as i64 - 8),
            _ if t % 2 == 0 => Val::Blob(raw.to_vec()),
            _ => match decode_text(raw, enc) {
                Some(s) if !strict || text_ok(&s) => Val::Text(s),
                _ if strict => return Err(Bad),
                _ => Val::BadText(raw.to_vec()),
            },
        });
        q += n;
    }
    Ok(out)
}

fn fits(types: &[u64], cols: &[Column], exact: bool) -> bool {
    if types.is_empty() || types.len() > cols.len() || (exact && types.len() != cols.len()) {
        return false;
    }
    for (&t, c) in types.iter().zip(cols) {
        if c.alias {
            if t != 0 {
                return false;
            }
            continue;
        }
        if t == 0 {
            if c.notnull {
                return false;
            }
            continue;
        }
        let a = c.affinity;
        if t >= 12 {
            if !(a == Affinity::Blob
                || (t % 2 == 1 && matches!(a, Affinity::Text | Affinity::Numeric)))
            {
                return false;
            }
        } else if a == Affinity::Text {
            return false;
        }
    }
    true
}

// --- containers ----------------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq)]
enum Role {
    Database,
    Journal,
    Wal,
}

impl Role {
    fn name(self) -> &'static str {
        match self {
            Self::Database => "database",
            Self::Journal => "journal",
            Self::Wal => "wal",
        }
    }

    fn rank(self) -> u8 {
        match self {
            Self::Database => 0,
            Self::Journal => 1,
            Self::Wal => 2,
        }
    }
}

#[derive(Clone, Copy)]
enum Lookup {
    Main,
    Latest,
    Wal(u64),
    Journal,
}

#[derive(Clone, Copy, PartialEq)]
enum Src {
    Db,
    Frame(u64),
}

struct Frame {
    no: u64,
    page: u64,
    commit: u64,
    offset: usize,
    valid: bool,
}

struct Rec {
    no: u64,
    page: u64,
    offset: usize,
    checksum: bool,
}

struct Image<'a> {
    page: u64,
    data: &'a [u8],
    role: Role,
    base: usize,
    record: Option<u64>,
    verified: bool,
    latest: bool,
    uncommitted: bool,
    freelist: Option<&'static str>,
    superseded: bool,
    lookup: Lookup,
}

fn wal_checksum(data: &[u8], start: usize, end: usize, s: (u32, u32), big: bool) -> (u32, u32) {
    let (mut s0, mut s1) = s;
    let word = |b: [u8; 4]| {
        if big {
            u32::from_be_bytes(b)
        } else {
            u32::from_le_bytes(b)
        }
    };
    for pair in data[start..end].as_chunks::<8>().0 {
        let (a, b) = pair.split_at(4);
        s0 = s0
            .wrapping_add(word(a.try_into().expect("4 bytes")))
            .wrapping_add(s1);
        s1 = s1
            .wrapping_add(word(b.try_into().expect("4 bytes")))
            .wrapping_add(s0);
    }
    (s0, s1)
}

fn wal_info(header: &str, checkpoint: Option<u64>, frames: &[Frame]) -> Vec<(String, J)> {
    let last = frames
        .iter()
        .filter(|f| f.valid && f.commit != 0)
        .map(|f| f.no)
        .max();
    vec![
        ("header".into(), J::Str(header.into())),
        ("checkpoint_sequence".into(), J::opt_u(checkpoint)),
        ("frames".into(), J::Int(frames.len() as i64)),
        (
            "valid_frames".into(),
            J::Int(frames.iter().filter(|f| f.valid).count() as i64),
        ),
        ("committed_frames".into(), J::Int(last.unwrap_or(0) as i64)),
        ("last_commit_frame".into(), J::opt_u(last)),
    ]
}

fn read_wal(wal: &[u8], ps: usize) -> (Vec<(String, J)>, Vec<Frame>) {
    if wal.len() < 32 {
        return (wal_info("invalid", None, &[]), Vec::new());
    }
    let h: Vec<u64> = (0..8).map(|i| u32_at(wal, 4 * i)).collect();
    let (magic, wps, ckpt, salt1, salt2, c1, c2) = (h[0], h[2], h[3], h[4], h[5], h[6], h[7]);
    if !matches!(magic, 0x377F_0682 | 0x377F_0683) || wps != ps as u64 {
        return (wal_info("invalid", None, &[]), Vec::new());
    }
    let big = magic & 1 == 1;
    let (mut s0, mut s1) = wal_checksum(wal, 0, 24, (0, 0), big);
    let header_ok = (u64::from(s0), u64::from(s1)) == (c1, c2);
    let mut frames = Vec::new();
    let (mut off, mut chain_ok, mut no) = (32usize, header_ok, 0u64);
    while off + 24 + ps <= wal.len() {
        no += 1;
        let f: Vec<u64> = (0..6).map(|i| u32_at(wal, off + 4 * i)).collect();
        let mut valid = false;
        if chain_ok && f[0] != 0 && (f[2], f[3]) == (salt1, salt2) {
            let t = wal_checksum(wal, off, off + 8, (s0, s1), big);
            let t = wal_checksum(wal, off + 24, off + 24 + ps, t, big);
            if (u64::from(t.0), u64::from(t.1)) == (f[4], f[5]) {
                valid = true;
                (s0, s1) = t;
            }
        }
        if !valid {
            chain_ok = false;
        }
        frames.push(Frame {
            no,
            page: f[0],
            commit: f[1],
            offset: off + 24,
            valid,
        });
        off += 24 + ps;
    }
    let header = if header_ok {
        "valid"
    } else {
        "checksum mismatch"
    };
    (wal_info(header, Some(ckpt), &frames), frames)
}

fn journal_nonce(j: &[u8], off: usize, ps: usize) -> u32 {
    let mut sum: u32 = 0;
    let mut i = ps as i64 - 200;
    while i > 0 {
        sum = sum.wrapping_add(u32::from(j[off + 4 + i as usize]));
        i -= 200;
    }
    (u32_at(j, off + 4 + ps) as u32).wrapping_sub(sum)
}

fn journal_info(header: &str, sector: Option<usize>, recs: &[Rec]) -> Vec<(String, J)> {
    vec![
        ("header".into(), J::Str(header.into())),
        ("sector_size".into(), J::opt_u(sector.map(|s| s as u64))),
        ("records".into(), J::Int(recs.len() as i64)),
        (
            "checksums_consistent".into(),
            J::Int(recs.iter().filter(|r| r.checksum).count() as i64),
        ),
    ]
}

fn read_journal(j: &[u8], ps: usize, limit: u64) -> (Vec<(String, J)>, Vec<Rec>) {
    if j.len() < 28 {
        return (journal_info("invalid", None, &[]), Vec::new());
    }
    let plausible = |off: usize| (1..=limit).contains(&u32_at(j, off));
    let header;
    let sector;
    let mut nonce: Option<u32>;
    if j[..8] == JOURNAL_MAGIC {
        let (n, s, jps) = (u32_at(j, 12), u32_at(j, 20), u32_at(j, 24));
        if jps != ps as u64 || !(512..=65536).contains(&s) || s & (s - 1) != 0 {
            return (
                journal_info("page size or sector size mismatch", None, &[]),
                Vec::new(),
            );
        }
        header = "valid";
        sector = s as usize;
        nonce = Some(n as u32);
    } else {
        header = if j[..28].iter().all(|&b| b == 0) {
            "zeroed"
        } else {
            "invalid"
        };
        nonce = None;
        let mut best: Option<(usize, usize)> = None;
        let mut s = 512usize;
        while s <= 65536 {
            let (mut run, mut first, mut off) = (0usize, None, s);
            while off + 8 + ps <= j.len() && plausible(off) {
                let n = journal_nonce(j, off, ps);
                match first {
                    None => first = Some(n),
                    Some(f) if f != n => break,
                    _ => {}
                }
                run += 1;
                off += 8 + ps;
            }
            if run > 0 && best.is_none_or(|(r, _)| run > r) {
                best = Some((run, s));
            }
            s <<= 1;
        }
        let Some((_, s)) = best else {
            return (journal_info(header, None, &[]), Vec::new());
        };
        sector = s;
    }
    let mut recs = Vec::new();
    let (mut off, mut no) = (sector, 0u64);
    while off + 8 + ps <= j.len() {
        if off % sector == 0 && j[off..off + 8] == JOURNAL_MAGIC {
            nonce = Some(u32_at(j, off + 12) as u32);
            off += sector;
            continue;
        }
        if !plausible(off) {
            // a transaction that spilled its cache wrote another header at the next sector boundary
            let next = off.div_ceil(sector) * sector;
            if next != off && j.get(next..next + 8) == Some(&JOURNAL_MAGIC[..]) {
                off = next;
                continue;
            }
            break;
        }
        no += 1;
        let found = journal_nonce(j, off, ps);
        let expected = *nonce.get_or_insert(found);
        recs.push(Rec {
            no,
            page: u32_at(j, off),
            offset: off + 4,
            checksum: found == expected,
        });
        off += 8 + ps;
    }
    (journal_info(header, Some(sector), &recs), recs)
}

fn is_leaf(pg: &[u8], page: u64, usable: usize) -> bool {
    let h = if page == 1 { 100 } else { 0 };
    pg.len() >= h + 8 && pg[h] == 13 && h + 8 + 2 * u16_at(pg, h + 3) <= usable
}

fn is_interior(pg: &[u8], page: u64, usable: usize) -> bool {
    let h = if page == 1 { 100 } else { 0 };
    pg.len() >= h + 12 && pg[h] == 5 && h + 12 + 2 * u16_at(pg, h + 3) <= usable
}

// --- recovery ------------------------------------------------------------------------------------

/// Every page image a lookup can resolve: the database, the WAL frames, the journal records.
struct Pages<'a> {
    data: &'a [u8],
    ps: usize,
    npages: u64,
    wal: &'a [u8],
    frames: Vec<Frame>,
    frame_pages: HashMap<u64, Vec<u64>>,
    latest: HashMap<u64, Src>,
    journal: &'a [u8],
    journal_first: HashMap<u64, usize>,
}

impl<'a> Pages<'a> {
    fn main_page(&self, no: u64) -> Option<(&'a [u8], bool)> {
        (1..=self.npages).contains(&no).then(|| {
            let start = (no as usize - 1) * self.ps;
            (&self.data[start..start + self.ps], false)
        })
    }

    fn frame(&self, no: u64) -> (&'a [u8], bool) {
        let f = &self.frames[no as usize - 1];
        (&self.wal[f.offset..f.offset + self.ps], f.valid)
    }

    fn get(&self, lookup: Lookup, no: u64) -> Option<(&'a [u8], bool)> {
        match lookup {
            Lookup::Main => self.main_page(no),
            Lookup::Latest => match self.latest.get(&no)? {
                Src::Db => self.main_page(no),
                Src::Frame(f) => Some(self.frame(*f)),
            },
            Lookup::Wal(upto) => {
                let list = self.frame_pages.get(&no).map_or(&[][..], Vec::as_slice);
                let i = list.partition_point(|&f| f <= upto);
                if i > 0 {
                    Some(self.frame(list[i - 1]))
                } else {
                    self.main_page(no)
                }
            }
            Lookup::Journal => match self.journal_first.get(&no) {
                Some(&off) => Some((&self.journal[off..off + self.ps], false)),
                None => self.main_page(no),
            },
        }
    }
}

#[derive(Clone)]
struct Reading {
    rowid: Option<i64>,
    types: Vec<u64>,
    values: Vec<Val>,
    end: usize,
    table: Option<usize>,
    complete: bool,
    lost_header: usize,
    headless: bool,
    truncated: bool,
    start: usize,
    hl: usize,
    local_end: usize,
}

struct Found {
    table: Option<usize>,
    rowid: Option<i64>,
    values: Vec<Val>,
    status: &'static str,
    evidence: String,
    found_in: &'static str,
    img: usize,
    offset: usize,
}

struct Cell {
    rowid: i64,
    types: Vec<u64>,
    values: Vec<Val>,
    end: usize,
    complete: bool,
    verified: bool,
    start: usize,
    hl: usize,
    local_end: usize,
}

struct Recovery<'a> {
    pages: Pages<'a>,
    usable: usize,
    enc: u32,
    x: u64,
    m: u64,
    ambiguous: i64,
    found: Vec<Found>,
}

impl Recovery<'_> {
    fn local_size(&self, plen: u64) -> (u64, bool) {
        if plen <= self.x {
            return (plen, false);
        }
        let k = self.m + ((plen - self.m) % (self.usable as u64 - 4));
        (if k <= self.x { k } else { self.m }, true)
    }

    /// Bytes of an overflow chain: (bytes, complete, every page verified). The chain must end
    /// (next page 0) exactly on the page that completes the payload; a chain that ends early or
    /// runs on was overwritten (the pages of a freed row are reused), and gives nothing.
    fn overflow(&self, first: u64, need: u64, lookup: Lookup) -> (Vec<u8>, bool, bool) {
        let mut out = Vec::new();
        let (mut no, mut verified) = (first, true);
        let mut seen = HashSet::new();
        while no != 0 && seen.insert(no) {
            let Some((pg, ok)) = self.pages.get(lookup, no) else {
                break;
            };
            verified = verified && ok;
            out.extend_from_slice(&pg[4..self.usable]);
            no = u32_at(pg, 0);
            if out.len() as u64 >= need {
                if no != 0 {
                    break;
                }
                out.truncate(need as usize);
                return (out, true, verified);
            }
        }
        (Vec::new(), false, verified)
    }

    #[allow(clippy::too_many_arguments)]
    fn payload_values(
        &self,
        types: &[u64],
        local: Vec<u8>,
        plen: u64,
        first: Option<u64>,
        lookup: Lookup,
        strict: bool,
        hl: usize,
    ) -> Read<(Vec<Val>, bool, bool)> {
        let (mut complete, mut verified) = (true, true);
        let mut buf = local;
        if let Some(first) = first {
            let (rest, c, v) = self.overflow(first, plen - buf.len() as u64, lookup);
            (complete, verified) = (c, v);
            buf.extend_from_slice(&rest);
        }
        let vals = decode_values(types, &buf, hl, buf.len(), self.enc, strict)?;
        Ok((vals, complete, verified))
    }

    fn header_types(buf: &[u8], start: usize, hl_end: usize, end: usize) -> Read<Vec<u64>> {
        let mut types = Vec::new();
        let mut p = start;
        while p < hl_end {
            let (t, next) = varint(buf, p, hl_end.min(end))?;
            p = next;
            if t == 10 || t == 11 || t > MAX_PAYLOAD * 2 + 13 {
                return Err(Bad);
            }
            types.push(t);
        }
        if p != hl_end {
            return Err(Bad);
        }
        Ok(types)
    }

    fn cell(
        &self,
        pg: &[u8],
        cp: usize,
        lookup: Lookup,
        strict: bool,
        region_end: usize,
    ) -> Read<Cell> {
        let (plen, p) = varint(pg, cp, region_end)?;
        let (rowid, p) = varint(pg, p, region_end)?;
        if !(1..=MAX_PAYLOAD).contains(&plen) {
            return Err(Bad);
        }
        let (local, spills) = self.local_size(plen);
        let local = local as usize;
        let end = p + local + if spills { 4 } else { 0 };
        if end > region_end {
            return Err(Bad);
        }
        let (hl, q) = varint(pg, p, p + local)?;
        if hl < 2 || hl > local as u64 || hl > plen {
            return Err(Bad);
        }
        let hl = hl as usize;
        let types = Self::header_types(pg, q, p + hl, p + local)?;
        if hl as u64 + types.iter().map(|&t| serial_size(t)).sum::<u64>() != plen {
            return Err(Bad);
        }
        let first = spills.then(|| u32_at(pg, p + local));
        let (values, complete, verified) = self.payload_values(
            &types,
            pg[p..p + local].to_vec(),
            plen,
            first,
            lookup,
            strict,
            hl,
        )?;
        Ok(Cell {
            rowid: signed(rowid),
            types,
            values,
            end,
            complete,
            verified,
            start: p,
            hl,
            local_end: p + local,
        })
    }

    /// The visible bytes of the payload-size and rowid varints (S+4 up to R) agree with a
    /// payload size of `l` and a rowid of `rl` bytes.
    fn cell_header_tail(pg: &[u8], s: usize, r: usize, l: u64, vl: usize, rl: usize) -> bool {
        let enc = varint_bytes(l);
        for i in s + 4..s + vl {
            if pg[i] != enc[i - s] {
                return false;
            }
        }
        let from = (s + 4).max(s + vl).min(r);
        pg[from..r].iter().enumerate().all(|(k, &byte)| {
            let i = from + k;
            // the ninth byte of a 9-byte varint holds 8 bits; every other byte but the last
            // has its high bit set
            (rl == 9 && i == s + vl + 8) || ((i == r - 1) == (byte < 0x80))
        })
    }

    /// Readings of a freed cell at pg[s..z] whose first 4 bytes the freeblock header overwrote.
    #[allow(clippy::too_many_arguments)]
    fn headless(
        &self,
        tables: &[Table],
        pg: &[u8],
        s: usize,
        z: usize,
        cands: &[usize],
        lookup: Lookup,
        truncated: bool,
    ) -> Vec<Reading> {
        let mut out = Vec::new();
        for c in 2..19usize {
            let r = s + c;
            let k = (s + 4).saturating_sub(r);
            for &ti in cands {
                let cols = &tables[ti].cols;
                let n = cols.len();
                let (types, hl) = if k == 0 {
                    let Ok((hl, q)) = varint(pg, r, z) else {
                        continue;
                    };
                    if hl < 2 || r as u64 + hl > z as u64 {
                        continue;
                    }
                    let hl = hl as usize;
                    let Ok(types) = Self::header_types(pg, q, r + hl, z) else {
                        continue;
                    };
                    (types, hl)
                } else {
                    if k == 2 && !cols[0].alias {
                        continue;
                    }
                    let mut types = if k == 2 { vec![0] } else { Vec::new() };
                    let mut q = s + 4;
                    let mut bad = false;
                    while types.len() < n {
                        match varint(pg, q, z) {
                            Ok((v, next)) => {
                                types.push(v);
                                q = next;
                            }
                            Err(Bad) => {
                                bad = true;
                                break;
                            }
                        }
                    }
                    if bad {
                        continue;
                    }
                    let hl = q - r;
                    if hl >= 128 || types.iter().any(|&x| x == 10 || x == 11) {
                        continue;
                    }
                    (types, hl)
                };
                if types.len() != n || !fits(&types, cols, true) {
                    continue;
                }
                let l = hl as u64 + types.iter().map(|&t| serial_size(t)).sum::<u64>();
                if l > MAX_PAYLOAD {
                    continue;
                }
                let vl = varint_len(l);
                if c < vl + 1 || c - vl > 9 {
                    continue;
                }
                let rl = c - vl;
                if !Self::cell_header_tail(pg, s, r, l, vl, rl) {
                    continue;
                }
                let mut rowid = None;
                if vl >= 4 {
                    match varint(pg, s + vl, r) {
                        Ok((rv, after)) if after == r => rowid = Some(signed(rv)),
                        _ => continue,
                    }
                }
                let (local, spills) = self.local_size(l);
                let local = local as usize;
                let mut end = r + local + if spills { 4 } else { 0 };
                if (end > z) != truncated || (truncated && (spills || r + hl > z)) {
                    continue;
                }
                let mut buf = pg[r..(r + local).min(z)].to_vec();
                if k > 0 {
                    // the lost header bytes: header length, then (k == 2) the alias column's type 0
                    let mut patched = vec![hl as u8];
                    if k == 2 {
                        patched.push(0);
                    }
                    patched.extend_from_slice(&buf[k..]);
                    buf = patched;
                }
                let first = spills.then(|| u32_at(pg, r + local));
                let Ok((values, mut complete, _verified)) =
                    self.payload_values(&types, buf, l, first, lookup, true, hl)
                else {
                    continue;
                };
                if truncated {
                    if values.iter().all(|v| matches!(v, Val::Lost | Val::Null)) {
                        continue;
                    }
                    (end, complete) = (z, false);
                }
                out.push(Reading {
                    rowid,
                    types,
                    values,
                    end,
                    table: Some(ti),
                    complete,
                    lost_header: k,
                    headless: true,
                    truncated,
                    start: r,
                    hl,
                    local_end: (r + local).min(z),
                });
            }
        }
        out
    }

    fn full_candidates(
        &self,
        tables: &[Table],
        pg: &[u8],
        o: usize,
        z: usize,
        cands: &[usize],
        lookup: Lookup,
    ) -> Vec<Reading> {
        let Ok(cell) = self.cell(pg, o, lookup, true, z) else {
            return Vec::new();
        };
        if cell.rowid < 1 {
            return Vec::new();
        }
        cands
            .iter()
            .filter(|&&ti| fits(&cell.types, &tables[ti].cols, true))
            .map(|&ti| Reading {
                rowid: Some(cell.rowid),
                types: cell.types.clone(),
                values: cell.values.clone(),
                end: cell.end,
                table: Some(ti),
                complete: cell.complete,
                lost_header: 0,
                headless: false,
                truncated: false,
                start: cell.start,
                hl: cell.hl,
                local_end: cell.local_end,
            })
            .collect()
    }

    /// One reading, or None when there is none or they disagree.
    fn resolve(&mut self, cands: Vec<Reading>) -> Option<Reading> {
        if cands.is_empty() {
            return None;
        }
        let first = cands.iter().find(|c| !c.headless).unwrap_or(&cands[0]);
        let k0 = (key_of(&first.values), first.end);
        if cands.iter().any(|c| (key_of(&c.values), c.end) != k0) {
            self.ambiguous += 1;
            return None;
        }
        let one = cands.iter().all(|c| c.table == first.table);
        let mut got = first.clone();
        if !one {
            got.table = None;
        }
        Some(got)
    }

    fn emit(&mut self, img: usize, offset: usize, found_in: &'static str, f: Found) {
        self.found.push(Found {
            img,
            offset,
            found_in,
            ..f
        });
    }

    fn emit_carved(&mut self, img: usize, o: usize, found_in: &'static str, got: Reading) {
        let (mut status, mut ev) = if got.headless {
            (
                "partial",
                format!(
                    "freeblock header overwrote the cell's first 4 bytes: payload size {}{}",
                    if got.rowid.is_none() {
                        "and rowid lost"
                    } else {
                        "lost"
                    },
                    if got.lost_header == 0 {
                        ""
                    } else {
                        ", record header completed from the table's columns"
                    }
                ),
            )
        } else {
            (
                "complete (unchecked)",
                "carved cell; the record exactly fills its payload size".to_owned(),
            )
        };
        if got.truncated && got.headless {
            ev.push_str("; a newer cell overwrote the values past the freeblock end");
        } else if got.truncated {
            status = "partial";
            ev.push_str("; another cell starts inside it: the values from there on are lost");
        } else if !got.complete {
            status = "partial";
            ev.push_str("; overflow chain incomplete");
        }
        self.emit(
            img,
            o,
            found_in,
            Found {
                table: got.table,
                rowid: got.rowid,
                values: got.values,
                status,
                evidence: ev,
                found_in,
                img,
                offset: o,
            },
        );
    }

    /// Whole cells at any offset of pg[a..z], as (offset, reading).
    fn whole_cells(
        &mut self,
        tables: &[Table],
        image: &Image,
        a: usize,
        z: usize,
        cands: &[usize],
    ) -> Vec<(usize, Reading)> {
        let mut found = Vec::new();
        for o in a..z {
            let readings = self.full_candidates(tables, image.data, o, z, cands, image.lookup);
            if let Some(got) = self.resolve(readings) {
                found.push((o, got));
            }
        }
        found
    }

    #[allow(clippy::too_many_arguments)]
    fn carve(
        &mut self,
        tables: &[Table],
        img: usize,
        image: &Image,
        a: usize,
        z: usize,
        cands: &[usize],
        found_in: &'static str,
    ) {
        let found = self.whole_cells(tables, image, a, z, cands);
        self.emit_all(img, image, found, found_in);
    }

    /// Emit readings in offset order. A reading that another one starts inside keeps only the
    /// values before that start: the bytes after it were written later.
    fn emit_all(
        &mut self,
        img: usize,
        image: &Image,
        found: Vec<(usize, Reading)>,
        found_in: &'static str,
    ) {
        let pg = image.data;
        for i in 0..found.len() {
            let (o, mut got) = (found[i].0, found[i].1.clone());
            let cut = found[i + 1..]
                .iter()
                .map(|(s, _)| *s)
                .find(|&s| s < got.end);
            if let Some(cut) = cut {
                if cut < got.start + got.hl {
                    continue;
                }
                let Ok(values) = decode_values(
                    &got.types,
                    pg,
                    got.start + got.hl,
                    cut.min(got.local_end),
                    self.enc,
                    true,
                ) else {
                    continue;
                };
                if values.iter().all(|v| matches!(v, Val::Lost | Val::Null)) {
                    continue;
                }
                got.values = values;
                got.truncated = true;
                got.complete = false;
            }
            self.emit_carved(img, o, found_in, got);
        }
    }

    /// Cells of the freeblock pg[s..z]: a chain of freed cells from s (the first one headless,
    /// each next one where the previous ends or where a whole cell starts inside it), and the
    /// whole cells at any offset past the freeblock header.
    fn freeblock(
        &mut self,
        tables: &[Table],
        img: usize,
        image: &Image,
        s: usize,
        z: usize,
        cands: &[usize],
    ) {
        let pg = image.data;
        let whole = self.whole_cells(tables, image, s + 4, z, cands);
        let starts: Vec<usize> = whole.iter().map(|(o, _)| *o).collect();
        let mut found = Vec::new();
        let mut pos = s;
        while pos < z {
            let end = if let Ok(i) = starts.binary_search(&pos) {
                whole[i].1.end
            } else {
                let mut readings = if pos + 4 <= z {
                    self.headless(tables, pg, pos, z, cands, image.lookup, false)
                } else {
                    Vec::new()
                };
                if readings.is_empty() && pos + 4 <= z {
                    readings = self.headless(tables, pg, pos, z, cands, image.lookup, true);
                }
                let Some(got) = self.resolve(readings) else {
                    break;
                };
                let end = got.end;
                found.push((pos, got));
                end
            };
            let i = starts.partition_point(|&o| o <= pos);
            pos = if i < starts.len() && starts[i] < end {
                starts[i]
            } else {
                end
            };
        }
        found.extend(whole);
        found.sort_by_key(|(o, _)| *o);
        self.emit_all(img, image, found, "freeblock");
    }

    /// Cells (leaf pages), freeblocks and unallocated space of a table b-tree page image.
    fn btree_page(&mut self, tables: &[Table], img: usize, image: &Image, owner: Option<usize>) {
        let pg = image.data;
        let h = if image.page == 1 { 100 } else { 0 };
        let leaf = pg[h] == 13;
        let ncell = u16_at(pg, h + 3);
        let content = match u16_at(pg, h + 5) {
            0 => 65536,
            c => c,
        };
        let ptr_end = h + if leaf { 8 } else { 12 } + 2 * ncell;
        if ptr_end > self.usable {
            return;
        }
        let content = content.min(self.usable);
        let all: Vec<usize> = (0..tables.len()).collect();
        let carve_tables: Vec<usize> = owner.map_or_else(|| all.clone(), |o| vec![o]);
        // the cells of a current page that a table owns are the live rows themselves
        let count = if !leaf || (image.latest && owner.is_some()) {
            0
        } else {
            ncell
        };
        for k in 0..count {
            let cp = u16_at(pg, h + 8 + 2 * k);
            if cp < ptr_end || cp + 2 > self.usable {
                continue;
            }
            let Ok(cell) = self.cell(pg, cp, image.lookup, false, self.usable) else {
                continue;
            };
            let table = match owner {
                Some(o) if fits(&cell.types, &tables[o].cols, false) => Some(o),
                _ => {
                    let matched: Vec<usize> = all
                        .iter()
                        .copied()
                        .filter(|&t| fits(&cell.types, &tables[t].cols, true))
                        .collect();
                    (matched.len() == 1).then(|| matched[0])
                }
            };
            let (mut status, mut ev) = if image.verified && cell.verified && cell.complete {
                (
                    "intact (checksums)",
                    "cell pointer; WAL frame salts and checksum chain hold".to_owned(),
                )
            } else {
                (
                    "complete (unchecked)",
                    "cell pointer; the record exactly fills its payload size".to_owned(),
                )
            };
            if !cell.complete {
                status = "partial";
                ev.push_str("; overflow chain incomplete");
            }
            self.emit(
                img,
                cp,
                "cell",
                Found {
                    table,
                    rowid: Some(cell.rowid),
                    values: cell.values,
                    status,
                    evidence: ev,
                    found_in: "cell",
                    img,
                    offset: cp,
                },
            );
        }
        let (mut fb, mut prev) = (u16_at(pg, h + 1), ptr_end);
        while fb != 0 {
            if fb < prev || fb + 4 > self.usable {
                break;
            }
            let (next, size) = (u16_at(pg, fb), u16_at(pg, fb + 2));
            if size < 4 || fb + size > self.usable {
                break;
            }
            self.freeblock(tables, img, image, fb, fb + size, &carve_tables);
            if next != 0 && next < fb + size {
                break;
            }
            (prev, fb) = (fb + size, next);
        }
        if ptr_end < content {
            self.carve(
                tables,
                img,
                image,
                ptr_end,
                content,
                &carve_tables,
                "unallocated space",
            );
        }
    }
}

// --- report --------------------------------------------------------------------------------------

/// A JSON value written the way Python's json module writes it (ensure_ascii, repr of floats).
#[derive(Clone)]
enum J {
    Null,
    Int(i64),
    Real(f64),
    Str(String),
    Arr(Vec<J>),
    Obj(Vec<(String, J)>),
}

impl J {
    fn opt_u(v: Option<u64>) -> Self {
        v.map_or(Self::Null, |v| Self::Int(v as i64))
    }

    fn opt_s(v: Option<&str>) -> Self {
        v.map_or(Self::Null, |s| Self::Str(s.to_owned()))
    }

    fn pretty(&self, out: &mut String, level: usize) {
        match self {
            Self::Arr(items) if !items.is_empty() => {
                out.push_str("[\n");
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        out.push_str(",\n");
                    }
                    indent(out, level + 1);
                    item.pretty(out, level + 1);
                }
                out.push('\n');
                indent(out, level);
                out.push(']');
            }
            Self::Obj(items) if !items.is_empty() => {
                out.push_str("{\n");
                for (i, (k, v)) in items.iter().enumerate() {
                    if i > 0 {
                        out.push_str(",\n");
                    }
                    indent(out, level + 1);
                    json_str(out, k);
                    out.push_str(": ");
                    v.pretty(out, level + 1);
                }
                out.push('\n');
                indent(out, level);
                out.push('}');
            }
            _ => self.compact(out),
        }
    }

    fn compact(&self, out: &mut String) {
        match self {
            Self::Null => out.push_str("null"),
            Self::Int(v) => write!(out, "{v}").expect("write to String"),
            Self::Real(v) => out.push_str(&py_float(*v)),
            Self::Str(s) => json_str(out, s),
            Self::Arr(items) => {
                out.push('[');
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    item.compact(out);
                }
                out.push(']');
            }
            Self::Obj(items) => {
                out.push('{');
                for (i, (k, v)) in items.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    json_str(out, k);
                    out.push(':');
                    v.compact(out);
                }
                out.push('}');
            }
        }
    }
}

fn indent(out: &mut String, level: usize) {
    for _ in 0..level {
        out.push_str("  ");
    }
}

fn json_str(out: &mut String, s: &str) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\x08' => out.push_str("\\b"),
            '\x0c' => out.push_str("\\f"),
            ' '..='~' => out.push(c),
            _ => {
                for unit in c.encode_utf16(&mut [0; 2]) {
                    write!(out, "\\u{unit:04x}").expect("write to String");
                }
            }
        }
    }
    out.push('"');
}

/// Python's repr of a finite float: shortest round-trip digits, fixed notation for decimal
/// exponents from -4 to 15, otherwise d.ddde+XX.
fn py_float(v: f64) -> String {
    if v == 0.0 {
        return if v.is_sign_negative() { "-0.0" } else { "0.0" }.into();
    }
    let sci = format!("{:e}", v.abs());
    let (mantissa, exp) = sci.split_once('e').expect("exponent in {:e}");
    let digits: String = mantissa.chars().filter(char::is_ascii_digit).collect();
    let decpt = exp.parse::<i64>().expect("integer exponent") + 1;
    let sign = if v < 0.0 { "-" } else { "" };
    let n = digits.len() as i64;
    if decpt <= -4 || decpt > 16 {
        let rest = &digits[1..];
        let e = decpt - 1;
        let dot = if rest.is_empty() {
            String::new()
        } else {
            format!(".{rest}")
        };
        format!(
            "{sign}{}{dot}e{}{:02}",
            &digits[..1],
            if e < 0 { '-' } else { '+' },
            e.abs()
        )
    } else if decpt <= 0 {
        format!("{sign}0.{}{digits}", "0".repeat((-decpt) as usize))
    } else if decpt < n {
        let (a, b) = digits.split_at(decpt as usize);
        format!("{sign}{a}.{b}")
    } else {
        format!("{sign}{digits}{}.0", "0".repeat((decpt - n) as usize))
    }
}

fn where_found(img: &Image) -> String {
    match img.role {
        Role::Journal => format!("journal record {}", img.record.unwrap_or(0)),
        Role::Wal => format!(
            "WAL frame {}{}{}",
            img.record.unwrap_or(0),
            if img.uncommitted {
                " (uncommitted)"
            } else {
                ""
            },
            if img.verified {
                ""
            } else {
                " (checksum not verified)"
            }
        ),
        Role::Database => {
            if let Some(kind) = img.freelist {
                format!("freelist {kind} page")
            } else if img.superseded {
                "database page (a committed WAL frame replaces it)".into()
            } else if !img.latest {
                "database page (past the end of the current database)".into()
            } else {
                "database page".into()
            }
        }
    }
}

fn status_rank(status: &str) -> u8 {
    match status {
        "intact (checksums)" => 0,
        "complete (unchecked)" => 1,
        _ => 2,
    }
}

struct Row {
    table: Option<String>,
    rowid: Option<i64>,
    state: &'static str,
    status: &'static str,
    evidence: String,
    method: String,
    source: Role,
    file: String,
    offset: usize,
    page: u64,
    record: Option<u64>,
    found_in: &'static str,
    copies: usize,
    columns: Option<Vec<String>>,
    values: Vec<Val>,
}

type GroupKey = (Option<usize>, Option<i64>, Vec<Key>);

fn rows(
    rec: &Recovery,
    images: &[Image],
    tables: &[Table],
    live: &[HashMap<i64, Vec<Val>>],
    files: &[String; 3],
) -> Vec<Row> {
    let mut groups: HashMap<GroupKey, Vec<usize>> = HashMap::new();
    let mut order: Vec<GroupKey> = Vec::new();
    for (i, f) in rec.found.iter().enumerate() {
        let key = (f.table, f.rowid, key_of(&f.values));
        if let Some(members) = groups.get_mut(&key) {
            members.push(i);
        } else {
            groups.insert(key.clone(), vec![i]);
            order.push(key);
        }
    }
    let any_live: Vec<HashSet<Vec<Key>>> = live
        .iter()
        .map(|rows| rows.values().map(|v| key_of(v)).collect())
        .collect();
    let mut by_name: Vec<usize> = (0..tables.len()).collect();
    by_name.sort_by(|&a, &b| tables[a].name.cmp(&tables[b].name));
    let live_match = |table: Option<usize>, values: &[Val]| {
        let targets: Vec<usize> = table.map_or_else(|| by_name.clone(), |t| vec![t]);
        let k = key_of(values);
        if targets.iter().any(|&t| any_live[t].contains(&k)) {
            return true;
        }
        let partial = values.iter().any(Val::lost)
            || table.is_some_and(|t| values.len() < tables[t].cols.len());
        partial
            && targets
                .iter()
                .any(|&t| live[t].values().any(|v| same_values(values, v)))
    };
    let first_values = |key: &GroupKey| &rec.found[groups[key][0]].values;
    let has_lost = |key: &GroupKey| first_values(key).iter().any(Val::lost);
    let mut known: Vec<&GroupKey> = order
        .iter()
        .filter(|k| k.1.is_some() && !has_lost(k))
        .collect();
    known.extend(order.iter().filter(|k| k.1.is_some() && has_lost(k)));
    let uncommitted = |key: &GroupKey| {
        groups[key]
            .iter()
            .all(|&m| images[rec.found[m].img].uncommitted)
    };
    let mut kept: Vec<(&GroupKey, &'static str)> = Vec::new();
    let mut kept_values: HashSet<(Option<usize>, Vec<Key>)> = HashSet::new();
    for key in known {
        let (table, rowid) = (key.0, key.1.expect("rowid known"));
        let values = first_values(key);
        if values.iter().any(Val::lost)
            && kept.iter().any(|(k, _)| {
                k.0 == table && k.1 == Some(rowid) && same_values(values, first_values(k))
            })
        {
            continue;
        }
        let mut state = if let Some(t) = table {
            match live[t].get(&rowid) {
                Some(cur) if same_values(values, cur) => continue,
                Some(_) => "superseded",
                None => "deleted",
            }
        } else {
            if live_match(None, values) {
                continue;
            }
            "not live"
        };
        if uncommitted(key) {
            state = "uncommitted";
        }
        kept.push((key, state));
        kept_values.insert((table, key_of(values)));
        kept_values.insert((None, key_of(values)));
    }
    for key in order.iter().filter(|k| k.1.is_none()) {
        let table = key.0;
        let values = first_values(key);
        let vk = &key.2;
        if live_match(table, values)
            || kept_values.contains(&(table, vk.clone()))
            || kept_values.contains(&(None, vk.clone()))
        {
            continue;
        }
        if values.iter().any(Val::lost)
            && kept.iter().any(|(k, _)| {
                (table.is_none() || k.0 == table || k.0.is_none())
                    && same_values(values, first_values(k))
            })
        {
            continue;
        }
        let state = if uncommitted(key) {
            "uncommitted"
        } else {
            "not live"
        };
        kept.push((key, state));
        kept_values.insert((table, vk.clone()));
        kept_values.insert((None, vk.clone()));
    }
    let mut out = Vec::new();
    for (key, state) in kept {
        let best = groups[key]
            .iter()
            .map(|&m| &rec.found[m])
            .min_by_key(|m| {
                let img = &images[m.img];
                (
                    status_rank(m.status),
                    m.found_in != "cell",
                    img.role.rank(),
                    img.record.unwrap_or(0),
                    img.base + m.offset,
                )
            })
            .expect("a group has members");
        let img = &images[best.img];
        let table = key.0.map(|t| &tables[t]);
        let mut values = best.values.clone();
        if let (Some(t), Some(rowid)) = (table, best.rowid) {
            for (i, c) in t.cols.iter().take(values.len()).enumerate() {
                if c.alias && matches!(values[i], Val::Null) {
                    values[i] = Val::Int(rowid);
                }
            }
        }
        let file = Path::new(&files[img.role.rank() as usize])
            .file_name()
            .map_or_else(String::new, |n| n.to_string_lossy().into_owned());
        out.push(Row {
            table: table.map(|t| t.name.clone()),
            rowid: best.rowid,
            state,
            status: best.status,
            evidence: best.evidence.clone(),
            method: format!("{} in {}", best.found_in, where_found(img)),
            source: img.role,
            file,
            offset: img.base + best.offset,
            page: img.page,
            record: img.record,
            found_in: best.found_in,
            copies: groups[key].len(),
            columns: table.map(|t| {
                t.cols
                    .iter()
                    .take(values.len())
                    .map(|c| c.name.clone())
                    .collect()
            }),
            values,
        });
    }
    out.sort_by(|a, b| {
        (
            a.table.is_none(),
            a.table.as_deref().unwrap_or(""),
            a.rowid.is_none(),
            a.rowid.unwrap_or(0),
            a.source.rank(),
            a.record.unwrap_or(0),
            a.offset,
        )
            .cmp(&(
                b.table.is_none(),
                b.table.as_deref().unwrap_or(""),
                b.rowid.is_none(),
                b.rowid.unwrap_or(0),
                b.source.rank(),
                b.record.unwrap_or(0),
                b.offset,
            ))
    });
    out
}

impl Row {
    fn fields(&self) -> Vec<(String, J)> {
        vec![
            ("table".into(), J::opt_s(self.table.as_deref())),
            ("rowid".into(), self.rowid.map_or(J::Null, J::Int)),
            ("state".into(), J::Str(self.state.into())),
            ("status".into(), J::Str(self.status.into())),
            ("evidence".into(), J::Str(self.evidence.clone())),
            ("method".into(), J::Str(self.method.clone())),
            ("source".into(), J::Str(self.source.name().into())),
            ("file".into(), J::Str(self.file.clone())),
            ("offset".into(), J::Int(self.offset as i64)),
            ("page".into(), J::Int(self.page as i64)),
            ("record".into(), J::opt_u(self.record)),
            ("found_in".into(), J::Str(self.found_in.into())),
            ("copies".into(), J::Int(self.copies as i64)),
            (
                "columns".into(),
                self.columns.as_ref().map_or(J::Null, |c| {
                    J::Arr(c.iter().map(|n| J::Str(n.clone())).collect())
                }),
            ),
            (
                "types".into(),
                J::Arr(self.values.iter().map(|v| J::Str(v.tag().into())).collect()),
            ),
            (
                "values".into(),
                J::Arr(self.values.iter().map(Val::json).collect()),
            ),
        ]
    }
}

fn counts(rows: &[Row], field: impl Fn(&Row) -> String) -> J {
    let mut map: std::collections::BTreeMap<String, i64> = std::collections::BTreeMap::new();
    for r in rows {
        *map.entry(field(r)).or_default() += 1;
    }
    J::Obj(map.into_iter().map(|(k, v)| (k, J::Int(v))).collect())
}

/// The recovery document, ready to render.
pub struct Document {
    doc: J,
    rows: Vec<Vec<(String, J)>>,
    pub count: usize,
    pub states: Vec<(String, usize)>,
}

impl Document {
    /// (JSON text, CSV bytes) of the document.
    pub fn render(&self) -> (String, Vec<u8>) {
        let mut text = String::new();
        self.doc.pretty(&mut text, 0);
        text.push('\n');
        let mut table = vec![CSV_FIELDS
            .iter()
            .map(|f| (*f).to_owned())
            .collect::<Vec<_>>()];
        for row in &self.rows {
            table.push(
                CSV_FIELDS
                    .iter()
                    .map(|name| {
                        let (_, value) = row
                            .iter()
                            .find(|(k, _)| k == name)
                            .expect("every CSV field is a row field");
                        match value {
                            J::Null => String::new(),
                            J::Str(s) if !matches!(*name, "columns" | "types" | "values") => {
                                s.clone()
                            }
                            J::Int(v) => v.to_string(),
                            other => {
                                let mut s = String::new();
                                other.compact(&mut s);
                                s
                            }
                        }
                    })
                    .collect(),
            );
        }
        let mut csv = Vec::new();
        write_csv(&mut csv, table).expect("write to memory");
        (text, csv)
    }
}

fn read_companion(path: &Path) -> Option<Vec<u8>> {
    let meta = fs::symlink_metadata(path).ok()?;
    if !meta.is_file() {
        return None;
    }
    fs::read(path).ok()
}

fn file_facts(
    path: &Path,
    data: &[u8],
    role: &str,
    normalize: &dyn Fn(&Path) -> PathBuf,
) -> Vec<(String, J)> {
    vec![
        ("role".into(), J::Str(role.into())),
        (
            "path".into(),
            J::Str(normalize(path).to_string_lossy().into_owned()),
        ),
        ("size".into(), J::Int(data.len() as i64)),
        ("sha256".into(), J::Str(amanecer_manifest::digest(data))),
    ]
}

fn companion(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(suffix);
    PathBuf::from(name)
}

/// Rows of the SQLite database `data` (the file at `path` from byte `base`) and of its
/// `-journal` and `-wal` files beside it that the current state does not hold.
pub fn recover(
    path: &Path,
    data: &[u8],
    base: usize,
    normalize: &dyn Fn(&Path) -> PathBuf,
) -> Result<Document, &'static str> {
    if data.len() < 100 || !data.starts_with(HDR) {
        return Err("database header unreadable");
    }
    let ps = match u16_at(data, 16) {
        1 => 65536,
        p => p,
    };
    if !(512..=65536).contains(&ps) || ps & (ps - 1) != 0 {
        return Err("page size invalid");
    }
    let usable = ps - usize::from(data[20]);
    if usable < 480 {
        return Err("usable page size below 480");
    }
    let enc = match u32_at(data, 56) {
        e @ 1..=3 => e as u32,
        _ => 1,
    };
    let journal_path = companion(path, "-journal");
    let wal_path = companion(path, "-wal");
    let journal = read_companion(&journal_path);
    let wal = read_companion(&wal_path);
    let npages = (data.len() / ps) as u64;
    if npages < 1 {
        return Err("database shorter than one page");
    }
    let (wal_facts, frames) = match &wal {
        Some(w) => {
            let (info, frames) = read_wal(w, ps);
            (Some(info), frames)
        }
        None => (None, Vec::new()),
    };
    let last_commit = frames
        .iter()
        .filter(|f| f.valid && f.commit != 0)
        .map(|f| f.no)
        .max();
    let mut latest: HashMap<u64, Src> = (1..=npages).map(|no| (no, Src::Db)).collect();
    let mut size = npages;
    let mut frame_pages: HashMap<u64, Vec<u64>> = HashMap::new();
    for f in &frames {
        frame_pages.entry(f.page).or_default().push(f.no);
        if last_commit.is_some_and(|last| f.no <= last) && f.valid {
            latest.insert(f.page, Src::Frame(f.no));
            if f.commit != 0 {
                size = f.commit;
            }
        }
    }
    latest.retain(|&no, _| no <= size);
    let max_frame_page = frames.iter().map(|f| f.page).max().unwrap_or(0);
    let limit = npages.max(size).max(max_frame_page) * 2 + 16;
    let (journal_facts, recs) = match &journal {
        Some(j) => {
            let (info, recs) = read_journal(j, ps, limit);
            (Some(info), recs)
        }
        None => (None, Vec::new()),
    };
    let mut journal_first = HashMap::new();
    for r in &recs {
        journal_first.entry(r.page).or_insert(r.offset);
    }
    let empty: &[u8] = &[];
    let pages = Pages {
        data,
        ps,
        npages,
        wal: wal.as_deref().unwrap_or(empty),
        frames,
        frame_pages,
        latest,
        journal: journal.as_deref().unwrap_or(empty),
        journal_first,
    };
    let mut rec = Recovery {
        x: usable as u64 - 35,
        m: ((usable as u64 - 12) * 32 / 255) - 23,
        pages,
        usable,
        enc,
        ambiguous: 0,
        found: Vec::new(),
    };

    // schema and ownership of the current state
    let mut tables = vec![Table {
        name: "sqlite_master".into(),
        cols: master_columns(),
    }];
    let mut owner: HashMap<u64, usize> = HashMap::new();
    let mut interior: HashMap<u64, usize> = HashMap::new();
    let mut live: Vec<HashMap<i64, Vec<Val>>> = Vec::new();
    let live_rows = |root: u64,
                     t: usize,
                     owner: &mut HashMap<u64, usize>,
                     interior: &mut HashMap<u64, usize>,
                     rec: &Recovery| {
        // a page belongs to the first table that reaches it, so every page is walked once
        let mut leaves = Vec::new();
        let mut stack = vec![root];
        while let Some(no) = stack.pop() {
            if owner.contains_key(&no) || interior.contains_key(&no) {
                continue;
            }
            let Some((pg, _)) = rec.pages.get(Lookup::Latest, no) else {
                continue;
            };
            let h = if no == 1 { 100 } else { 0 };
            if pg[h] == 13 && is_leaf(pg, no, usable) {
                owner.insert(no, t);
                leaves.push(no);
            } else if pg[h] == 5 && is_interior(pg, no, usable) {
                interior.insert(no, t);
                let n = u16_at(pg, h + 3);
                let mut kids = Vec::new();
                for k in 0..n {
                    let cp = u16_at(pg, h + 12 + 2 * k);
                    if cp + 4 <= usable {
                        kids.push(u32_at(pg, cp));
                    }
                }
                kids.push(u32_at(pg, h + 8));
                stack.extend(kids.into_iter().rev());
            }
        }
        let mut rows = HashMap::new();
        for no in leaves {
            let (pg, _) = rec.pages.get(Lookup::Latest, no).expect("a walked leaf");
            let h = if no == 1 { 100 } else { 0 };
            for k in 0..u16_at(pg, h + 3) {
                let cp = u16_at(pg, h + 8 + 2 * k);
                if let Ok(cell) = rec.cell(pg, cp, Lookup::Latest, false, usable) {
                    rows.insert(cell.rowid, cell.values);
                }
            }
        }
        rows
    };
    live.push(live_rows(1, 0, &mut owner, &mut interior, &rec));
    let mut master: Vec<(i64, Vec<Val>)> = live[0].iter().map(|(k, v)| (*k, v.clone())).collect();
    master.sort_by_key(|(k, _)| *k);
    let mut seen_names: HashSet<String> = HashSet::from(["sqlite_master".to_owned()]);
    for (_, v) in master {
        if v.len() < 5 {
            continue;
        }
        let (Val::Text(kind), Val::Text(name), Val::Int(root), Val::Text(sql)) =
            (&v[0], &v[1], &v[3], &v[4])
        else {
            continue;
        };
        if kind != "table" || seen_names.contains(name) || !(*root > 1 && (*root as u64) <= size) {
            continue;
        }
        let Some(cols) = parse_columns(sql) else {
            continue;
        };
        seen_names.insert(name.clone());
        tables.push(Table {
            name: name.clone(),
            cols,
        });
        let t = tables.len() - 1;
        live.push(live_rows(*root as u64, t, &mut owner, &mut interior, &rec));
    }
    if tables.len() == 1 {
        return Err("no table in the schema");
    }

    // freelist of the current state
    let mut freelist: HashMap<u64, &'static str> = HashMap::new();
    let head = rec.pages.get(Lookup::Latest, 1).expect("page 1").0;
    let mut trunk = u32_at(head, 32);
    let mut seen = HashSet::new();
    while trunk != 0 && !seen.contains(&trunk) && trunk <= size {
        seen.insert(trunk);
        let Some((tp, _)) = rec.pages.get(Lookup::Latest, trunk) else {
            break;
        };
        freelist.insert(trunk, "trunk");
        let n = u32_at(tp, 4);
        if n > (usable / 4 - 2) as u64 {
            break;
        }
        for i in 0..n as usize {
            let leaf = u32_at(tp, 8 + 4 * i);
            if (1..=size).contains(&leaf) && !freelist.contains_key(&leaf) {
                freelist.insert(leaf, "leaf");
            }
        }
        trunk = u32_at(tp, 0);
    }

    // page images: the database, the journal records, the WAL frames
    let mut images = Vec::new();
    for no in 1..=npages {
        let start = (no as usize - 1) * ps;
        let state = rec.pages.latest.get(&no).copied();
        images.push(Image {
            page: no,
            data: &data[start..start + ps],
            role: Role::Database,
            base: base + start,
            record: None,
            verified: false,
            latest: state == Some(Src::Db),
            uncommitted: false,
            freelist: None,
            superseded: state.is_some() && state != Some(Src::Db),
            lookup: Lookup::Main,
        });
    }
    if let Some(j) = &journal {
        for r in &recs {
            images.push(Image {
                page: r.page,
                data: &j[r.offset..r.offset + ps],
                role: Role::Journal,
                base: r.offset,
                record: Some(r.no),
                verified: false,
                latest: false,
                uncommitted: false,
                freelist: None,
                superseded: false,
                lookup: Lookup::Journal,
            });
        }
    }
    if let Some(w) = &wal {
        for f in &rec.pages.frames {
            images.push(Image {
                page: f.page,
                data: &w[f.offset..f.offset + ps],
                role: Role::Wal,
                base: f.offset,
                record: Some(f.no),
                verified: f.valid,
                latest: rec.pages.latest.get(&f.page) == Some(&Src::Frame(f.no)),
                uncommitted: f.valid && last_commit.is_none_or(|last| f.no > last),
                freelist: None,
                superseded: false,
                lookup: Lookup::Wal(f.no),
            });
        }
    }
    let all: Vec<usize> = (0..tables.len()).collect();
    for (i, image) in images.iter_mut().enumerate() {
        if image.latest {
            image.freelist = freelist.get(&image.page).copied();
        }
        let image = &*image;
        if is_leaf(image.data, image.page, usable) {
            rec.btree_page(&tables, i, image, owner.get(&image.page).copied());
        } else if is_interior(image.data, image.page, usable) {
            let own = interior
                .get(&image.page)
                .or_else(|| owner.get(&image.page))
                .copied();
            rec.btree_page(&tables, i, image, own);
        } else if image.freelist == Some("trunk") {
            let n = u32_at(image.data, 4).min((usable / 4 - 2) as u64) as usize;
            rec.carve(&tables, i, image, 8 + 4 * n, usable, &all, "free page");
        } else if image.freelist == Some("leaf") {
            rec.carve(&tables, i, image, 0, usable, &all, "free page");
        }
    }

    let paths = [
        path.to_string_lossy().into_owned(),
        journal_path.to_string_lossy().into_owned(),
        wal_path.to_string_lossy().into_owned(),
    ];
    let found = rows(&rec, &images, &tables, &live, &paths);
    let mut files = vec![{
        let mut f = file_facts(path, data, "database", normalize);
        f.push(("offset".into(), J::Int(base as i64)));
        J::Obj(f)
    }];
    if let (Some(j), Some(info)) = (&journal, journal_facts) {
        let mut f = file_facts(&journal_path, j, "journal", normalize);
        f.extend(info);
        files.push(J::Obj(f));
    }
    if let (Some(w), Some(info)) = (&wal, wal_facts) {
        let mut f = file_facts(&wal_path, w, "wal", normalize);
        f.extend(info);
        files.push(J::Obj(f));
    }
    let row_fields: Vec<Vec<(String, J)>> = found.iter().map(Row::fields).collect();
    let state_counts = counts(&found, |r| r.state.to_owned());
    let states = match &state_counts {
        J::Obj(items) => items
            .iter()
            .map(|(k, v)| (k.clone(), if let J::Int(n) = v { *n as usize } else { 0 }))
            .collect(),
        _ => Vec::new(),
    };
    let summary = J::Obj(vec![
        ("rows".into(), J::Int(found.len() as i64)),
        ("states".into(), state_counts),
        ("statuses".into(), counts(&found, |r| r.status.to_owned())),
        (
            "sources".into(),
            counts(&found, |r| r.source.name().to_owned()),
        ),
        ("ambiguous_remnants".into(), J::Int(rec.ambiguous)),
    ]);
    let encoding = match enc {
        2 => "UTF-16le",
        3 => "UTF-16be",
        _ => "UTF-8",
    };
    let doc = J::Obj(vec![
        ("format".into(), J::Str("sqlite".into())),
        ("page_size".into(), J::Int(ps as i64)),
        ("usable_size".into(), J::Int(usable as i64)),
        ("encoding".into(), J::Str(encoding.into())),
        ("pages".into(), J::Int(npages as i64)),
        ("current_pages".into(), J::Int(size as i64)),
        ("files".into(), J::Arr(files)),
        ("summary".into(), summary),
        (
            "rows".into(),
            J::Arr(row_fields.iter().cloned().map(J::Obj).collect()),
        ),
    ]);
    Ok(Document {
        doc,
        rows: row_fields,
        count: found.len(),
        states,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn floats_print_like_python() {
        for (v, s) in [
            (0.99, "0.99"),
            (1.0, "1.0"),
            (-0.0, "-0.0"),
            (1e16, "1e+16"),
            (1e15, "1000000000000000.0"),
            (1.5e16, "1.5e+16"),
            (0.0001, "0.0001"),
            (0.00001, "1e-05"),
            (123.456, "123.456"),
            (-2.5e-7, "-2.5e-07"),
            (1.7976931348623157e308, "1.7976931348623157e+308"),
            (5e-324, "5e-324"),
            (14.752494990855224, "14.752494990855224"),
        ] {
            assert_eq!(py_float(v), s);
        }
    }

    #[test]
    fn columns_from_create_table() {
        let cols = parse_columns(
            "CREATE TABLE t(id INTEGER PRIMARY KEY, a TEXT NOT NULL CHECK (CAST(a AS INT) IS NOT NULL), b)",
        )
        .expect("parses");
        assert!(cols[0].alias && cols[1].notnull && !cols[2].notnull);
        assert!(parse_columns("CREATE TABLE t(a INT PRIMARY KEY, b) WITHOUT ROWID").is_none());
        let cols = parse_columns("CREATE TABLE t(id INTEGER PRIMARY KEY DESC, b)").expect("parses");
        assert!(!cols[0].alias);
        let cols = parse_columns(
            "CREATE TABLE \"x\"([Id] integer, [Name] NVARCHAR(10), PRIMARY KEY([Id]))",
        )
        .expect("parses");
        assert!(cols[0].alias && cols[1].affinity == Affinity::Text);
    }

    #[test]
    fn hostile_pages_do_not_panic() {
        // a database header and pages of every byte pattern a mutation can leave
        let mut seed: u64 = 0x2545_F491_4F6C_DD1D;
        let mut next = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        for round in 0..200 {
            let mut data = vec![0u8; 512 * 6];
            data[..16].copy_from_slice(HDR);
            data[16..18].copy_from_slice(&512u16.to_be_bytes());
            for (i, byte) in data.iter_mut().enumerate().skip(18) {
                if round % 3 != 0 || i % 7 == 0 {
                    *byte = next() as u8;
                }
            }
            data[20] = 0;
            data[100] = [13, 5, 2, 10][round % 4];
            let _ = recover(Path::new("/nonexistent/amanecer-fuzz"), &data, 0, &|p| {
                p.to_path_buf()
            });
        }
    }

    /// A database with deleted and updated rows and its journal or WAL, mutated: recovery
    /// finds the changed rows in the originals and never panics on the mutated copies.
    #[test]
    fn mutated_databases_and_companions() {
        let mut seed: u64 = 0x9E37_79B9_7F4A_7C15;
        let mut next = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        for mode in ["PERSIST", "WAL", "DELETE"] {
            let dir = tempfile::tempdir().expect("temporary folder");
            let path = dir.path().join("ledger.db");
            let db = rusqlite::Connection::open(&path).expect("open");
            db.execute_batch(&format!(
                "PRAGMA page_size=1024; PRAGMA secure_delete=OFF; PRAGMA journal_mode={mode};
                 PRAGMA wal_autocheckpoint=0;
                 CREATE TABLE ledger(id INTEGER PRIMARY KEY, alpha TEXT NOT NULL, qty INTEGER, note BLOB);"
            ))
            .expect("schema");
            db.execute_batch("BEGIN").expect("begin");
            for i in 1..=300usize {
                let note = vec![(i % 251) as u8; if i % 25 == 0 { 2500 } else { i % 9 }];
                db.execute(
                    "INSERT INTO ledger VALUES (?1, ?2, ?3, ?4)",
                    rusqlite::params![
                        i as i64,
                        format!("entry {i} {}", "x".repeat(i % 17)),
                        (i % 40) as i64,
                        note
                    ],
                )
                .expect("insert");
            }
            db.execute_batch(
                "COMMIT; BEGIN; DELETE FROM ledger WHERE id % 5 = 0;
                 UPDATE ledger SET qty = qty + 1000 WHERE id % 11 = 0; COMMIT;",
            )
            .expect("changes");
            let files: Vec<(String, Vec<u8>)> = ["", "-journal", "-wal"]
                .iter()
                .filter_map(|suffix| {
                    std::fs::read(companion(&path, suffix))
                        .ok()
                        .map(|b| ((*suffix).to_owned(), b))
                })
                .collect();
            drop(db);
            let work = dir.path().join("work");
            std::fs::create_dir(&work).expect("work folder");
            let target = work.join("ledger.db");
            for round in 0..120 {
                for (k, (suffix, bytes)) in files.iter().enumerate() {
                    let mut bytes = bytes.clone();
                    if round > 0 && round % files.len() == k {
                        for _ in 0..[1, 8, 64][round % 3] {
                            let i = next() as usize % bytes.len();
                            bytes[i] = next() as u8;
                        }
                        if round % 7 == 0 {
                            bytes.truncate(next() as usize % bytes.len());
                        }
                    }
                    std::fs::write(companion(&target, suffix), bytes).expect("write");
                }
                let data = std::fs::read(&target).expect("read");
                let got = recover(&target, &data, 0, &|p| p.to_path_buf());
                if round == 0 && mode != "DELETE" {
                    let count = got.as_ref().map_or(0, |doc| doc.count);
                    assert!(count >= 60 + 27 - 5, "{mode}: {count} rows");
                }
                if let Ok(doc) = got {
                    let _ = doc.render();
                }
            }
        }
    }
}
