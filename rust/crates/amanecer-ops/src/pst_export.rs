// SPDX-License-Identifier: GPL-3.0-or-later
//! Standalone Outlook export and evidence accounting.
use super::pst::PstRun;
use super::{
    adapter, case,
    pst::{refuse_output, refuse_overlap, usage, with_path},
    PstOptions, VERSION,
};
use amanecer_adapters::{output_files, relative_name, safety};
use amanecer_fs::recovered::paths::safe_parts;
use amanecer_mail::pst::{
    decompress_rtf,
    export::{folder_path, folders, Attachment, Message},
    extract_rtf, Index, ReadAt, RtfKind,
};
use amanecer_manifest::{describe_file, digest};
use amanecer_model::{Error, ErrorClass};
use serde::Serialize;
use serde_json::json;
use std::{
    collections::HashMap,
    fs::{self, File},
    io::{self, Read, Seek, SeekFrom, Write},
    path::{self, Path},
    time::Instant,
};
use time::{format_description::well_known::Rfc3339, OffsetDateTime};

const INDEX: &str = "export-index.csv";
const NO_MESSAGES: &str = "no readable message in the PST/OST";
const RECOVERY_NOTE: &str = "This message's node entry was INFERRED by `amanecer pst rebuild`: no node B-tree page survived. Its data blocks passed their CRCs, but which blocks form this message (its subnodes: recipients, attachments), its node ID and its folder were worked out from the blocks themselves and may be wrong. See the rebuild report (inferred_nodes).\n";

#[derive(Default, Serialize)]
struct Statistics {
    messages: usize,
    unreadable: usize,
    attachments: usize,
    attachments_missing: usize,
    attachment_errors: usize,
    embedded_messages: usize,
    rtf_bodies: usize,
    rtf_errors: usize,
    recipient_errors: usize,
    #[serde(skip_serializing_if = "is_zero")]
    inferred_messages: usize,
}

fn is_zero(value: &usize) -> bool {
    *value == 0
}

fn safe(name: &str, width: usize) -> String {
    let prefix = name.chars().take(width).collect::<String>();
    safe_parts(&prefix, "").remove(0)
}

fn ensure_folder(folder: &Path) -> io::Result<()> {
    match fs::create_dir(folder) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
            if fs::symlink_metadata(folder)?.is_dir() {
                Ok(())
            } else {
                Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "unsafe PST folder path",
                ))
            }
        }
        Err(error) => Err(error),
    }
}

fn message_folder(parent: &Path, label: &str) -> io::Result<std::path::PathBuf> {
    for n in 1..=10_000 {
        let path = if n == 1 {
            parent.join(label)
        } else {
            parent.join(format!("{label} ({n})"))
        };
        match fs::create_dir(&path) {
            Ok(()) => return Ok(path),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => (),
            Err(error) => return Err(error),
        }
    }
    Err(io::Error::other("too many colliding PST message names"))
}

fn write_file(dir: &Path, name: &str, bytes: &[u8]) -> io::Result<()> {
    for n in 1..=10_000 {
        let candidate = if n == 1 {
            dir.join(name)
        } else if let Some((base, extension)) = name
            .rsplit_once('.')
            .filter(|(base, _)| base.bytes().any(|byte| byte != b'.'))
        {
            dir.join(format!("{base} ({n}).{extension}"))
        } else {
            dir.join(format!("{name} ({n})"))
        };
        match File::create_new(&candidate) {
            Ok(mut file) => return file.write_all(bytes),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => (),
            Err(error) => return Err(error),
        }
    }
    Err(io::Error::other("too many colliding PST output names"))
}

fn write_text(dir: &Path, name: &str, text: &str) -> io::Result<()> {
    #[cfg(windows)]
    let text = text.replace('\n', "\r\n");
    write_file(dir, name, text.as_bytes())
}

struct Exporter<'a, 'b> {
    index: &'a Index,
    read: &'a mut ReadAt<'b>,
    stats: Statistics,
}

impl Exporter<'_, '_> {
    fn message(
        &mut self,
        message: Message,
        directory: &Path,
        depth: usize,
        inferred: bool,
    ) -> io::Result<()> {
        if inferred {
            write_text(directory, "RECOVERY-NOTE.txt", RECOVERY_NOTE)?;
            self.stats.inferred_messages += 1;
        }
        write_text(directory, "headers.txt", &message.headers())?;
        if let Some(tsv) = message.recipients_tsv() {
            write_text(directory, "recipients.tsv", &tsv)?;
        }
        if let Some(body) = &message.body {
            write_text(directory, "body.txt", body)?;
        }
        if let Some(html) = &message.html {
            write_file(directory, "body.html", html)?;
        }
        if let Some(rtf) = &message.rtf {
            match decompress_rtf(rtf, true) {
                Ok(body) => {
                    write_file(directory, "body.rtf", &body)?;
                    match extract_rtf(&body) {
                        Ok((kind, text)) => {
                            if kind == RtfKind::Html && message.html.is_none() {
                                write_text(directory, "body-from-rtf.html", &text)?;
                            } else if message.body.is_none() && message.html.is_none() {
                                write_text(directory, "body-from-rtf.txt", &text)?;
                            }
                            self.stats.rtf_bodies += 1;
                        }
                        Err(_) => self.stats.rtf_errors += 1,
                    }
                }
                Err(_) => self.stats.rtf_errors += 1,
            }
        }
        let mut ordinal = 0;
        for address in message.attachments {
            let label = |name: Option<String>| {
                let name = name.unwrap_or_else(|| format!("attachment{ordinal}"));
                format!("att{ordinal:02} {}", safe(&name, 60))
            };
            match Attachment::read(self.index, address, self.read) {
                Ok(Attachment::Binary { name, data }) => {
                    write_file(directory, &label(name), &data)?;
                    self.stats.attachments += 1;
                }
                Ok(Attachment::Embedded { name, node }) if depth < 8 => {
                    let Ok(child) = Message::read(self.index, node, self.read) else {
                        self.stats.attachment_errors += 1;
                        continue;
                    };
                    let nested = message_folder(directory, &format!("{}.msg", label(name)))?;
                    self.stats.embedded_messages += 1;
                    self.message(child, &nested, depth + 1, false)?;
                }
                Ok(_) => self.stats.attachments_missing += 1,
                Err(_) => {
                    self.stats.attachment_errors += 1;
                    continue;
                }
            }
            ordinal += 1;
        }
        self.stats.recipient_errors += message.recipient_errors;
        Ok(())
    }
}

fn csv_field(writer: &mut File, value: &str) -> io::Result<()> {
    if value.contains([',', '"', '\n', '\r']) {
        write!(writer, "\"{}\"", value.replace('"', "\"\""))
    } else {
        writer.write_all(value.as_bytes())
    }
}

fn index_csv(root: &Path) -> io::Result<()> {
    let files = output_files(root)?;
    let mut index = File::create_new(root.join(INDEX))?;
    index.write_all(b"message_folder,file,size,sha256\r\n")?;
    for file in files {
        let name = relative_name(root, &file);
        let hash = describe_file(&file, &["sha256"])?;
        csv_field(
            &mut index,
            name.rsplit_once('/').map_or("", |(folder, _)| folder),
        )?;
        index.write_all(b",")?;
        csv_field(&mut index, &name)?;
        write!(
            index,
            ",{},{}\r\n",
            hash["size"],
            hash["sha256"].as_str().expect("file SHA256")
        )?;
    }
    Ok(())
}

fn new_or_empty(path: &Path) -> Result<(), Error> {
    match fs::symlink_metadata(path) {
        Ok(meta) if !meta.is_dir() => Err(usage(format!(
            "output {} exists and is not a directory",
            adapter::quoted(path)
        ))),
        Ok(_) if fs::read_dir(path).map_err(usage)?.next().is_some() => Err(usage(format!(
            "output {} is not empty; give a new or empty directory",
            adapter::quoted(path)
        ))),
        Ok(_) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            if let Some(parent) = path.parent().filter(|path| !path.as_os_str().is_empty()) {
                fs::create_dir_all(parent).map_err(usage)?;
            }
            fs::create_dir(path).map_err(usage)
        }
        Err(error) => Err(usage(error)),
    }
}

fn export(
    input: &Path,
    output: &Path,
    stdout: &mut String,
    created: &mut bool,
) -> Result<(), Error> {
    refuse_overlap(output, &[input])?;
    let metadata = fs::metadata(input).map_err(|error| with_path(error, input))?;
    if !metadata.is_file() {
        return Err(usage("PST input must be a regular file"));
    }
    let mut input = File::open(input).map_err(|error| with_path(error, input))?;
    let size = metadata.len();
    let mut read = |offset: u64, count: usize| -> io::Result<Vec<u8>> {
        input.seek(SeekFrom::Start(offset))?;
        let mut bytes = vec![0; count];
        input.read_exact(&mut bytes)?;
        Ok(bytes)
    };
    let index = Index::open(size, &mut read).map_err(|error| {
        if size == 0 {
            usage("PstError: empty or unreadable file")
        } else if error.to_string() == "not a Unicode PST/OST header" {
            usage("PstError: not a Unicode PST/OST header (rebuild it first: amanecer pst rebuild)")
        } else {
            usage(format!("PstError: {error}"))
        }
    })?;
    new_or_empty(output)?;
    *created = true;
    let folders = folders(&index, &mut read);
    let mut messages = index
        .nodes
        .iter()
        .filter(|(nid, _)| nid & 31 == 4)
        .collect::<Vec<_>>();
    messages.sort_unstable_by_key(|(nid, _)| *nid);
    let mut sequences = HashMap::new();
    let mut exporter = Exporter {
        index: &index,
        read: &mut read,
        stats: Statistics::default(),
    };
    for &(nid, node) in messages {
        let message = match Message::read(&index, node, exporter.read) {
            Ok(message) => message,
            Err(_) => {
                exporter.stats.unreadable += 1;
                continue;
            }
        };
        let labels = folder_path(node.2, &folders);
        let folder = labels
            .split('/')
            .map(|label| safe(label, 40))
            .collect::<Vec<_>>();
        let mut parent = output.to_path_buf();
        for component in &folder {
            parent.push(component);
            ensure_folder(&parent).map_err(usage)?;
        }
        let sequence = sequences.entry(folder).or_insert(0);
        *sequence += 1;
        let label = format!("{sequence:06} {}", safe(&message.subject, 50));
        let directory = message_folder(&parent, &label).map_err(usage)?;
        exporter
            .message(message, &directory, 0, index.inferred.contains(&nid))
            .map_err(usage)?;
        exporter.stats.messages += 1;
        if exporter.stats.messages.is_multiple_of(5000) {
            use std::fmt::Write as _;
            writeln!(stdout, "messages {}", exporter.stats.messages).expect("writing to a String");
        }
    }
    index_csv(output).map_err(usage)?;
    let body = serde_json::to_string_pretty(&exporter.stats).map_err(usage)?;
    stdout.push_str(&case::ascii_json(&body));
    stdout.push('\n');
    if exporter.stats.messages == 0 {
        return Err(Error {
            class: ErrorClass::NothingFound,
            message: NO_MESSAGES.into(),
        });
    }
    Ok(())
}

impl PstOptions {
    pub fn run_export(
        &self,
        argv: &[String],
        json_mode: bool,
        mut emit: impl FnMut(&str),
    ) -> Result<PstRun, Error> {
        let clock = Instant::now();
        let start = OffsetDateTime::now_utc();
        let explicit = self.log.as_ref().filter(|log| !log.as_os_str().is_empty());
        let root = path::absolute(&self.output).map_err(usage)?;
        let log = if let Some(log) = explicit {
            refuse_output(log, &[&self.input])?;
            path::absolute(log).map_err(usage)?
        } else {
            root.join("amanecer-run.json")
        };
        let writable = explicit.is_some()
            || (refuse_overlap(&root, &[&self.input]).is_ok()
                && fs::symlink_metadata(&root).map_or(true, |meta| {
                    meta.is_dir()
                        && fs::read_dir(&root)
                            .ok()
                            .is_some_and(|mut entries| entries.next().is_none())
                }));
        let hashes: &[&str] = if self.extra_hashes {
            &["sha256", "md5", "sha1"]
        } else {
            &["sha256"]
        };
        let input = writable.then(|| self.input_record(hashes)).transpose()?;
        let mut status = PstRun {
            stdout: String::new(),
            error: None,
            manifest: None,
        };
        let mut stderr = Vec::new();
        let mut warn = |line: String| {
            emit(&line);
            stderr.push(line);
        };
        let mut same_device = Vec::new();
        if adapter::same_filesystem(&root, &self.input) {
            let reason = "the output is on the same file system as this input";
            let message = format!(
                "output {} and input {}: {reason}. Writing there can overwrite deleted data that is still recoverable; use a different disk.",
                 adapter::quoted(&self.output), adapter::quoted(&self.input)
            );
            if self.strict {
                status.error = Some(usage(message + " (refused because of --strict)"));
            } else {
                warn(format!("amanecer: warning: {message}"));
                same_device.push(json!({"input":self.input,"reason":reason}));
            }
        }
        let mut created = false;
        if status.error.is_none() {
            status.error =
                export(&self.input, &self.output, &mut status.stdout, &mut created).err();
        }
        if created {
            match safety::inspect(
                &self.output,
                self.read_only_outputs,
                self.scan,
                self.quarantine_archive,
                json!(same_device),
            ) {
                Ok(lines) => lines.into_iter().for_each(&mut warn),
                Err(error) => warn(format!(
                    "amanecer: warning: output safety pass failed: {error}"
                )),
            }
        }
        if let Some(error) = &status.error {
            let prefix = if error.class == ErrorClass::NothingFound {
                "amanecer: "
            } else {
                "amanecer: error: "
            };
            warn(format!("{prefix}{}", error.message));
        }
        if let Some(input) = input.filter(|_| explicit.is_some() || created) {
            let summary = run_summary_path(&log);
            let records = if created {
                output_files(&root)
                    .map_err(usage)?
                    .into_iter()
                    .filter(|file| *file != log && *file != summary)
                    .map(|file| {
                        let mut record = describe_file(&file, hashes)?;
                        record["path"] = json!(relative_name(&root, &file));
                        Ok(record)
                    })
                    .collect::<io::Result<Vec<_>>>()
                    .map_err(usage)?
            } else {
                Vec::new()
            };
            let options = json!({
                "cmd":"pst","pst_cmd":"export","input":self.input,"output":self.output,"json":json_mode,
                "debug":self.debug,"log":self.log,"strict":self.strict,"scan":self.scan,
                "quarantine_archive":self.quarantine_archive,"read_only_outputs":self.read_only_outputs,
                "extra_hashes":self.extra_hashes,"no_hash_inputs":self.no_hash_inputs,
                "no_run_summary":self.no_run_summary,"verify_stored_hash":self.verify_stored_hash,
            });
            let deterministic = json!({
                "software":{"amanecer_version":VERSION,"implementation":"rust","native":true,
                  "platform":format!("{}-{}",std::env::consts::OS,std::env::consts::ARCH),
                  "git_commit":null,"python":null,"native_extension":null},
                "command":"pst export","argv":argv,"options":options,"inputs":[input],
                "output_kind":"dir","output_root":root,"outputs":records,"hash_algorithms":hashes,
                "facts":{},"stdout":{"bytes":status.stdout.len(),"sha256":digest(status.stdout.as_bytes())},
                "stderr":stderr,"warnings":[],
                "errors":status.error.iter().map(|error|&error.message).collect::<Vec<_>>(),
                "exit_code":status.error.as_ref().map_or(0,Error::exit_code),
            });
            let timing = json!({
                "started_utc":start.format(&Rfc3339).map_err(usage)?,
                "ended_utc":OffsetDateTime::now_utc().format(&Rfc3339).map_err(usage)?,
                "duration_seconds":(clock.elapsed().as_secs_f64()*1000.0).round()/1000.0,
            });
            let result = self.write_log(&log, &deterministic, &timing).and_then(|hash| {
                let outputs = records.iter().map(|file| json!({"path":file["path"],"size":file["size"],"sha256":file["sha256"]}))
                    .collect::<Vec<_>>();
                status.manifest = Some(json!({"path":log,"output_root":root,"deterministic_sha256":hash,"outputs":outputs}));
                self.write_run_summary(&log, &deterministic, &timing, &hash)
            });
            if let Err(error) = result {
                let message = with_path(error, &log).message;
                emit(&format!(
                    "amanecer: error: run manifest not written: {message}"
                ));
                status.error.get_or_insert_with(|| usage("exit code 2"));
            }
        }
        Ok(status)
    }
}

pub(super) fn run_summary_path(log: &Path) -> std::path::PathBuf {
    let mut summary = log.with_extension("txt");
    if summary == log {
        summary.set_extension("txt.txt");
    }
    summary
}
