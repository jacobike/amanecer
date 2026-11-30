// SPDX-License-Identifier: GPL-3.0-or-later
//! Logical Outlook objects used by the standalone export.
use super::{infer::cp1252, Index, Node, Properties, ReadAt, Value};
use std::{collections::HashMap, io};
use time::OffsetDateTime;

const INFERRED_FOLDER: u32 = (0x7fff0 << 5) | 2;
const PT_BINARY: u16 = 0x0102;
const PT_OBJECT: u16 = 0x000d;
const PT_UNICODE: u16 = 0x001f;
const PT_STRING8: u16 = 0x001e;
const PT_SYSTIME: u16 = 0x0040;

const SUBJECT: u16 = 0x0037;
const BODY: u16 = 0x1000;
const HTML: u16 = 0x1013;
const HEADERS: u16 = 0x007d;
const MESSAGE_ID: u16 = 0x1035;
const SENDER_NAME: u16 = 0x0c1a;
const SENDER_EMAIL: u16 = 0x0c1f;
const TO: u16 = 0x0e04;
const CC: u16 = 0x0e03;
const DELIVERY: u16 = 0x0e06;
const SUBMIT: u16 = 0x0039;
const DISPLAY_NAME: u16 = 0x3001;
const ATTACHMENT_NAME: u16 = 0x3704;
const ATTACHMENT_LONG_NAME: u16 = 0x3707;
const ATTACHMENT_DATA: u16 = 0x3701;
const RTF: u16 = 0x1009;
const RECIPIENT_TYPE: u16 = 0x0c15;
const EMAIL: u16 = 0x3003;
const ADDRESS_TYPE: u16 = 0x3002;
const SMTP: u16 = 0x39fe;
const RECIPIENT_TABLE: u32 = 0x692;

pub type FolderNames = HashMap<u32, (Option<String>, u32)>;

fn property(props: &Properties, id: u16) -> Option<&(u16, Value)> {
    props
        .iter()
        .rev()
        .find(|(pid, _)| *pid == id)
        .map(|(_, field)| field)
}

fn utf16(input: &[u8]) -> String {
    let (pairs, rest) = input.as_chunks::<2>();
    let words = pairs.iter().copied().map(u16::from_le_bytes);
    let trim = !rest.is_empty()
        && pairs
            .last()
            .is_some_and(|&pair| matches!(u16::from_le_bytes(pair), 0xd800..=0xdbff));
    let words = words.take(pairs.len() - usize::from(trim));
    char::decode_utf16(words.chain((!rest.is_empty()).then_some(0xfffd)))
        .map(|unit| unit.unwrap_or(char::REPLACEMENT_CHARACTER))
        .collect::<String>()
}

fn filetime(ticks: u64) -> Option<String> {
    if ticks == 0 {
        return None;
    }
    let nanos = (i128::from(ticks / 10) - 11_644_473_600_000_000) * 1000;
    let dt = OffsetDateTime::from_unix_timestamp_nanos(nanos).ok()?;
    let mut text = format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
        dt.year(),
        u8::from(dt.month()),
        dt.day(),
        dt.hour(),
        dt.minute(),
        dt.second()
    );
    if dt.microsecond() != 0 {
        use std::fmt::Write as _;
        write!(text, ".{:06}", dt.microsecond()).expect("writing to a String");
    }
    text.push_str("+00:00");
    Some(text)
}

fn string(field: &(u16, Value)) -> Option<String> {
    let text = match field {
        (PT_UNICODE, Value::Bytes(bytes)) => utf16(bytes),
        (PT_STRING8, Value::Bytes(bytes)) => bytes.iter().copied().map(cp1252).collect(),
        _ => return None,
    };
    Some(text.trim_end_matches('\0').to_owned())
}

fn display(props: &Properties, id: u16) -> Option<String> {
    let field = property(props, id)?;
    match field {
        (PT_SYSTIME, Value::Number(ticks)) => filetime(*ticks),
        (PT_SYSTIME, Value::Bytes(bytes)) if bytes.len() >= 8 => filetime(u64::from_le_bytes(
            bytes[..8].try_into().expect("eight bytes"),
        )),
        (_, Value::Number(number)) if *number != 0 => Some(number.to_string()),
        _ => string(field).filter(|text| !text.is_empty()),
    }
}

pub fn folders(index: &Index, read: &mut ReadAt<'_>) -> FolderNames {
    index
        .nodes
        .iter()
        .filter(|(nid, _)| nid & 31 == 2)
        .map(|&(nid, (data, subnodes, parent))| {
            let name = index
                .properties(data, subnodes, read)
                .ok()
                .and_then(|props| string(property(&props, DISPLAY_NAME)?));
            (nid, (name, parent))
        })
        .collect()
}

pub fn folder_path(nid: u32, folders: &FolderNames) -> String {
    let mut labels = Vec::new();
    let mut current = nid;
    for depth in 0..=33 {
        let folder = folders.get(&current);
        let name = folder
            .and_then(|(name, _)| name.as_deref())
            .filter(|name| !name.is_empty());
        let label = name.map(str::to_owned).unwrap_or_else(|| {
            if current == INFERRED_FOLDER {
                "Recovered without index (inferred)".into()
            } else {
                format!("folder-{current:x}")
            }
        });
        labels.push(label);
        let Some(parent) = folder.map(|(_, parent)| *parent) else {
            break;
        };
        if matches!(parent, 0) || parent == current || depth == 33 || !folders.contains_key(&parent)
        {
            break;
        }
        current = parent;
    }
    labels.reverse();
    labels.join("/")
}

pub struct Recipient {
    kind: String,
    name: String,
    email: String,
    address_type: String,
}

impl Recipient {
    fn new(props: &Properties) -> Self {
        let kind = match property(props, RECIPIENT_TYPE) {
            Some((_, Value::Number(1))) => "To".into(),
            Some((_, Value::Number(2))) => "Cc".into(),
            Some((_, Value::Number(3))) => "Bcc".into(),
            Some((_, Value::Number(other))) => other.to_string(),
            field => field.and_then(string).unwrap_or_else(|| "None".into()),
        };
        Self {
            kind,
            name: display(props, DISPLAY_NAME).unwrap_or_default(),
            email: display(props, SMTP)
                .or_else(|| display(props, EMAIL))
                .unwrap_or_default(),
            address_type: display(props, ADDRESS_TYPE).unwrap_or_default(),
        }
    }
}

pub struct Message {
    pub subject: String,
    pub body: Option<String>,
    pub html: Option<Vec<u8>>,
    pub rtf: Option<Vec<u8>>,
    pub recipient_errors: usize,
    pub attachments: Vec<(u64, u64)>,
    recipients: Vec<Recipient>,
    headers: Option<String>,
    sender: String,
    to: Option<String>,
    cc: Option<String>,
    date: Option<String>,
    id: Option<String>,
}

impl Message {
    pub fn read(index: &Index, node: Node, read: &mut ReadAt<'_>) -> io::Result<Self> {
        let (data, sub, _) = node;
        let props = index.properties(data, sub, read)?;
        let subject = property(&props, SUBJECT)
            .and_then(string)
            .unwrap_or_default();
        let subject = if subject.starts_with('\u{1}') && subject.chars().count() >= 2 {
            subject.chars().skip(2).collect()
        } else {
            subject
        };
        let binary = |id| match property(&props, id) {
            Some((_, Value::Bytes(data))) if !data.is_empty() => Some(data.clone()),
            _ => None,
        };
        let html = match property(&props, HTML) {
            Some((PT_BINARY, _)) => binary(HTML),
            Some((PT_UNICODE, _)) => display(&props, HTML).map(String::into_bytes),
            _ => None,
        };
        let subnodes = index.subnodes(sub, 0, read).unwrap_or_default();
        let (recipients, recipient_errors) = match subnodes.get(&RECIPIENT_TABLE) {
            Some(&(data, sub)) => match index.table(data, sub, read) {
                Ok(rows) => (rows.iter().map(Recipient::new).collect(), 0),
                Err(_) => (Vec::new(), 1),
            },
            None => (Vec::new(), 0),
        };
        let mut attachments = subnodes
            .into_iter()
            .filter(|(nid, _)| nid & 31 == 5)
            .collect::<Vec<_>>();
        attachments.sort_unstable_by_key(|(nid, _)| *nid);
        let attachments = attachments
            .into_iter()
            .map(|(_, reference)| reference)
            .collect();
        let named = |pid| display(&props, pid);
        let sender = format!(
            "{} <{}>",
            named(SENDER_NAME).unwrap_or_default(),
            named(SENDER_EMAIL).unwrap_or_default()
        );
        Ok(Self {
            subject,
            body: named(BODY),
            html,
            rtf: binary(RTF),
            recipient_errors,
            attachments,
            recipients,
            headers: named(HEADERS),
            sender,
            to: named(TO),
            cc: named(CC),
            date: named(DELIVERY).or_else(|| named(SUBMIT)),
            id: named(MESSAGE_ID),
        })
    }

    pub fn headers(&self) -> String {
        use std::fmt::Write as _;
        if let Some(headers) = &self.headers {
            return headers.clone();
        }
        let recipients = |kind| {
            let names = self
                .recipients
                .iter()
                .filter(|r| r.kind == kind)
                .map(|r| format!("{} <{}>", r.name, r.email))
                .collect::<Vec<_>>();
            (!names.is_empty()).then(|| names.join(", "))
        };
        let to = recipients("To");
        let cc = recipients("Cc");
        let bcc = recipients("Bcc");
        let fields = [
            ("Subject", Some(self.subject.as_str())),
            ("From", Some(self.sender.as_str())),
            ("To", to.as_deref().or(self.to.as_deref())),
            ("Cc", cc.as_deref().or(self.cc.as_deref())),
            ("Bcc", bcc.as_deref()),
            ("Date", self.date.as_deref()),
            ("Message-ID", self.id.as_deref()),
        ];
        let mut output = String::new();
        for (name, value) in fields {
            if let Some(value) = value.filter(|value| !value.is_empty()) {
                writeln!(output, "{name}: {value}").expect("writing to a String");
            }
        }
        output
    }

    pub fn recipients_tsv(&self) -> Option<String> {
        use std::fmt::Write as _;
        if self.recipients.is_empty() {
            return None;
        }
        let mut text = String::from("type\tname\temail\taddress_type\n");
        for recipient in &self.recipients {
            writeln!(
                text,
                "{}\t{}\t{}\t{}",
                recipient.kind, recipient.name, recipient.email, recipient.address_type
            )
            .expect("writing to a String");
        }
        Some(text)
    }
}

pub enum Attachment {
    Binary { name: Option<String>, data: Vec<u8> },
    Embedded { name: Option<String>, node: Node },
    Missing,
}

impl Attachment {
    pub fn read(index: &Index, address: (u64, u64), read: &mut ReadAt<'_>) -> io::Result<Self> {
        let (data, subnodes) = address;
        let mut props = index.properties(data, subnodes, read)?;
        let name =
            display(&props, ATTACHMENT_LONG_NAME).or_else(|| display(&props, ATTACHMENT_NAME));
        let Some(pos) = props.iter().rposition(|(id, _)| *id == ATTACHMENT_DATA) else {
            return Ok(Self::Missing);
        };
        match props.swap_remove(pos).1 {
            (PT_BINARY, Value::Bytes(data)) => Ok(Self::Binary { name, data }),
            (PT_OBJECT, Value::Bytes(data)) if data.len() >= 4 => {
                let nid = u32::from_le_bytes(data[..4].try_into().expect("four bytes"));
                let (data, sub) = index
                    .subnodes(subnodes, 0, read)?
                    .get(&nid)
                    .copied()
                    .ok_or_else(|| super::invalid("embedded message lost"))?;
                Ok(Self::Embedded {
                    name,
                    node: (data, sub, 0),
                })
            }
            _ => Ok(Self::Missing),
        }
    }
}
