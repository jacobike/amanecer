// SPDX-License-Identifier: GPL-3.0-or-later
//! Post-process adapter outputs as untrusted files.
use super::{output_files, process, relative_name};
use regex::bytes::Regex;
use serde_json::{json, Map, Value};
use std::{
    fs::{self, File},
    io::{self, Read, Seek},
    path::{Path, PathBuf},
    process::Command,
    sync::LazyLock,
    time::Duration,
};

pub const REPORT: &str = "output-safety.json";
const ARCHIVE: &str = "QUARANTINE-untrusted-recovered-files-DO-NOT-OPEN-ON-A-WORKSTATION.zip";

pub fn inspect(
    output: &Path,
    read_only: bool,
    scan: bool,
    quarantine: bool,
    warnings: Value,
) -> io::Result<Vec<String>> {
    let mut files = output_files(output)?;
    files.retain(|path| path.file_name().is_some_and(|name| name != REPORT));
    let mut flagged = Vec::new();
    for path in &files {
        protect(path, read_only)?;
        let why = classify(path)?;
        if !why.is_empty() {
            flagged.push((relative_name(output, path), why));
        }
    }
    let mut report = json!({"note":"Every output is untrusted data from evidence. Nothing was opened or executed. See docs/handling-recovered-files.md.",
        "file_mode":if read_only {"0444"} else {"0644"},"files":files.len(),
        "same_device_warnings":warnings});
    let mut lines = Vec::new();
    if !flagged.is_empty() {
        lines.push(format!("amanecer: {} output(s) flagged potentially dangerous (executables, scripts, macros, PDF JavaScript, shortcuts): see {REPORT}", flagged.len()));
    }
    if scan {
        let result = clamav(output, &files);
        lines.push(scan_line(&result, files.len()));
        report["clamav"] = result;
    }
    if quarantine {
        files.retain(|path| {
            path.parent() != Some(output)
                || !matches!(
                    extension(path).as_str(),
                    "json" | "csv" | "txt" | "log" | "md"
                )
        });
        report["archive"] = archive(output, &files, read_only)?;
        lines.push(format!(
            "amanecer: {} recovered file(s) moved into {}",
            files.len(),
            report["archive"]["path"].as_str().unwrap_or_default()
        ));
    }
    let path = output.join(REPORT);
    let mut file = File::create_new(&path)?;
    // Preserve the reference's report field order so equivalent runs verify the same file.
    use serde::{ser::SerializeMap, Serializer};
    let mut json = Vec::new();
    let mut serializer = serde_json::Serializer::pretty(&mut json);
    let order = [
        "note",
        "file_mode",
        "files",
        "potentially_dangerous",
        "same_device_warnings",
        "clamav",
        "archive",
    ];
    let mut writer = serializer.serialize_map(None).map_err(io::Error::other)?;
    for key in order {
        if key == "potentially_dangerous" {
            writer
                .serialize_entry(key, &Flagged(&flagged))
                .map_err(io::Error::other)?;
        } else if let Some(value) = report.get(key) {
            writer
                .serialize_entry(key, value)
                .map_err(io::Error::other)?;
        }
    }
    writer.end().map_err(io::Error::other)?;
    let mut ascii = String::with_capacity(json.len());
    for ch in std::str::from_utf8(&json).expect("JSON is UTF-8").chars() {
        use std::fmt::Write as _;
        match ch {
            '\n' if cfg!(windows) => ascii.push_str("\r\n"),
            ch if ch < '\x7f' => ascii.push(ch),
            ch => {
                for unit in ch.encode_utf16(&mut [0; 2]) {
                    write!(ascii, "\\u{unit:04x}").expect("writing to a String");
                }
            }
        }
    }
    use std::io::Write as _;
    file.write_all(ascii.as_bytes())?;
    protect(&path, read_only)?;
    Ok(lines)
}

struct Flagged<'a>(&'a [(String, Vec<String>)]);

impl serde::Serialize for Flagged<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_map(self.0.iter().map(|(path, flags)| (path, flags)))
    }
}

pub fn inspect_file(file: &Path, read_only: bool, scan: bool) -> io::Result<Vec<String>> {
    protect(file, read_only)?;
    let mut lines = Vec::new();
    let reasons = classify(file)?;
    if !reasons.is_empty() {
        lines.push("amanecer: 1 output(s) flagged potentially dangerous (executables, scripts, macros, PDF JavaScript, shortcuts): see the list below".into());
        lines.push(format!("  {}: {}", file.display(), reasons.join(", ")));
    }
    if scan {
        let result = clamav(Path::new(""), &[file.to_owned()]);
        lines.push(scan_line(&result, 1));
    }
    Ok(lines)
}

fn scan_line(result: &Value, file_count: usize) -> String {
    if result["status"] == "not available" {
        return format!(
            "amanecer: --scan: {}",
            result["message"].as_str().unwrap_or_default()
        );
    }
    let infected = result["infected"].as_object().map_or(0, Map::len);
    let infected = if infected == 0 {
        String::new()
    } else {
        format!(", {infected} infected")
    };
    format!(
        "amanecer: ClamAV scan of {file_count} file(s): {}{infected}",
        result["status"].as_str().unwrap_or_default()
    )
}

pub fn protect(path: &Path, read_only: bool) -> io::Result<()> {
    let meta = fs::symlink_metadata(path)?;
    if !meta.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "adapter output must be a regular file",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if meta.nlink() != 1 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "adapter output has external hard links",
            ));
        }
        fs::set_permissions(
            path,
            fs::Permissions::from_mode(if read_only { 0o444 } else { 0o644 }),
        )
    }
    #[cfg(not(unix))]
    {
        let mut permissions = meta.permissions();
        permissions.set_readonly(read_only);
        fs::set_permissions(path, permissions)
    }
}

fn extension(path: &Path) -> String {
    if path
        .file_name()
        .is_some_and(|name| name.to_string_lossy().trim_start_matches('.').contains('.'))
    {
        path.extension()
            .unwrap_or_default()
            .to_string_lossy()
            .to_lowercase()
    } else {
        String::new()
    }
}

fn classify(path: &Path) -> io::Result<Vec<String>> {
    let extension = extension(path);
    let mut file = File::open(path)?;
    let mut head = Vec::new();
    (&mut file).take(4096).read_to_end(&mut head)?;
    let mut reasons = Vec::new();
    let mut add = |why: &str| reasons.push(why.to_owned());
    if head.starts_with(b"MZ") {
        let pe = head
            .get(60..64)
            .map(|x| u32::from_le_bytes(x.try_into().expect("four bytes")) as usize);
        if pe.is_some_and(|p| head.get(p..).is_some_and(|x| x.starts_with(b"PE\0\0"))) {
            add("Windows executable (PE)");
        } else {
            add("DOS/Windows executable (MZ)");
        }
    }
    match head.get(..4) {
        Some(b"\x7fELF") => add("ELF executable"),
        Some(
            b"\xfe\xed\xfa\xce" | b"\xfe\xed\xfa\xcf" | b"\xce\xfa\xed\xfe" | b"\xcf\xfa\xed\xfe",
        ) => add("Mach-O executable"),
        Some(b"\xca\xfe\xba\xbe") => add("Mach-O universal binary or Java class"),
        _ => {}
    }
    if head.starts_with(b"#!") {
        add("script (#! interpreter line)");
    }
    if head.starts_with(b"\x4c\0\0\0\x01\x14\x02\0\0\0\0\0\xc0\0\0\0\0\0\0\x46") {
        add("Windows shortcut (LNK)");
    }
    if reasons.is_empty()
        && [
            "ps1",
            "psm1",
            "vbs",
            "vbe",
            "js",
            "jse",
            "wsf",
            "wsh",
            "bat",
            "cmd",
            "hta",
            "scr",
            "sh",
            "bash",
            "zsh",
            "py",
            "pl",
            "rb",
            "php",
            "jar",
            "msi",
            "msp",
            "reg",
            "com",
            "cpl",
            "inf",
            "application",
            "appref-ms",
            "url",
            "scf",
            "iqy",
            "xll",
            "lnk",
        ]
        .contains(&extension.as_str())
    {
        reasons.push(format!("script or launcher by name (.{extension})"));
    }
    let office = [
        "docm", "dotm", "xlsm", "xltm", "xlsb", "xlam", "pptm", "potm", "ppsm", "ppam",
    ]
    .contains(&extension.as_str());
    if office || head.starts_with(b"PK\x03\x04") {
        if let Ok(zip) = zip::ZipArchive::new(&mut file) {
            let names = zip
                .file_names()
                .take(20_000)
                .filter_map(Result::ok)
                .map(|name| name.to_lowercase())
                .collect::<Vec<_>>();
            if names.iter().any(|name| name.ends_with("vbaproject.bin")) {
                reasons.push("Office document with macros (vbaProject.bin)".into());
            }
            if names
                .iter()
                .filter_map(|name| Path::new(name).extension().and_then(|ext| ext.to_str()))
                .any(|ext| {
                    matches!(
                        ext,
                        "exe" | "dll" | "scr" | "js" | "vbs" | "ps1" | "lnk" | "hta" | "bat"
                    )
                })
            {
                reasons.push("archive containing executables or scripts".into());
            }
        } else if office {
            reasons.push(format!("macro-enabled Office type by name (.{extension})"));
        }
    }
    let ole = head.starts_with(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1");
    let contains =
        |data: &[u8], value: &[u8]| data.windows(value.len()).any(|bytes| bytes == value);
    let pdf = contains(&head[..head.len().min(1024)], b"%PDF-")
        || head
            .iter()
            .position(|byte| !byte.is_ascii_whitespace())
            .is_some_and(|i| head[i..].starts_with(b"%PDF-"));
    if ole || pdf {
        file.rewind()?;
        let mut body = Vec::new();
        file.take(64 << 20).read_to_end(&mut body)?;
        if ole
            && (contains(
                &body,
                b"_\x00V\x00B\x00A\x00_\x00P\x00R\x00O\x00J\x00E\x00C\x00T",
            ) || (contains(&body, b"VBA") && contains(&body, b"Attribut")))
        {
            reasons.push("legacy Office document with macros (VBA project)".into());
        }
        if pdf {
            static JS: LazyLock<Regex> = LazyLock::new(|| {
                Regex::new(r"(?-u:/JS|/JavaScript)[\s/<(\[]").expect("PDF markers")
            });
            static LAUNCH: LazyLock<Regex> =
                LazyLock::new(|| Regex::new(r"/Launch[\s/<(\[]").expect("PDF markers"));
            static EMBED: LazyLock<Regex> =
                LazyLock::new(|| Regex::new(r"/EmbeddedFile[\s/<(\[]").expect("PDF markers"));
            for (matcher, reason) in [
                (&*JS, "PDF with JavaScript"),
                (&*LAUNCH, "PDF with a Launch action"),
                (&*EMBED, "PDF with embedded files"),
            ] {
                if matcher.is_match(&body) {
                    reasons.push(reason.into());
                }
            }
        }
    }
    Ok(reasons)
}

fn clamav(root: &Path, files: &[PathBuf]) -> Value {
    let Some(exe) = process::which("clamdscan").or_else(|| process::which("clamscan")) else {
        return json!({"status":"not available","engine":null,"infected":{},
           "message":"ClamAV is not installed (clamscan / clamdscan not on PATH); outputs were NOT scanned. Install ClamAV (e.g. apt install clamav, brew install clamav) and run freshclam."});
    };
    let mut cmd = Command::new(&exe);
    cmd.arg("--version");
    let engine = process::run(cmd, Duration::from_secs(60))
        .map(|(_, text, _)| String::from_utf8_lossy(&text).trim().to_owned())
        .unwrap_or_else(|_| exe.to_string_lossy().into_owned());
    let mut errors = Vec::new();
    let mut bad = false;
    let mut infected = Map::new();
    for chunk in files.chunks(200) {
        let mut cmd = Command::new(&exe);
        cmd.args(["--no-summary", "--stdout"]);
        if exe.ends_with("clamdscan") {
            cmd.arg("--fdpass");
        }
        cmd.arg("--").args(chunk);
        match process::run(cmd, Duration::from_secs(3600)) {
            Ok((status, stdout, _)) => {
                bad |= !matches!(status.code(), Some(0 | 1));
                for line in String::from_utf8_lossy(&stdout).lines() {
                    if let Some((path, signature)) = line
                        .strip_suffix(" FOUND")
                        .and_then(|line| line.rsplit_once(": "))
                    {
                        let key = Path::new(path)
                            .strip_prefix(root)
                            .map(|_| relative_name(root, Path::new(path)))
                            .unwrap_or_else(|_| path.into());
                        infected.insert(key, json!(signature));
                    } else if line.ends_with(" ERROR") {
                        errors.push(line.to_owned());
                    }
                }
            }
            Err(error) => errors.push(error.to_string()),
        }
    }
    let status = if !infected.is_empty() {
        "infected"
    } else if bad || !errors.is_empty() {
        "error"
    } else {
        "clean"
    };
    errors.truncate(50);
    json!({"status":status,"engine":engine,"infected":infected,"errors":errors,"files_scanned":files.len()})
}

fn archive(output: &Path, files: &[PathBuf], read_only: bool) -> io::Result<Value> {
    let path = output.join(ARCHIVE);
    let file = File::create_new(&path)?;
    let mut archive = zip::ZipWriter::new(file);
    archive.set_comment("Untrusted files recovered from evidence by amanecer. Not password-protected. Open only in an isolated analysis environment.").map_err(io::Error::other)?;
    let options = zip::write::SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Deflated)
        .unix_permissions(0o644);
    for member in files {
        let name = relative_name(output, member);
        archive.start_file(
            &name,
            options.large_file(member.metadata()?.len() >= (1 << 32)),
        )?;
        io::copy(&mut File::open(member)?, &mut archive)?;
    }
    archive.finish()?.sync_all()?;
    for member in files {
        fs::remove_file(member)?;
    }
    for member in files {
        let mut parent = member.parent();
        while let Some(directory) = parent.filter(|path| *path != output) {
            if fs::remove_dir(directory).is_err() {
                break;
            }
            parent = directory.parent();
        }
    }
    protect(&path, read_only)?;
    Ok(json!({"path":path,"members":files.len(),"password":null,
        "note":"password-less ZIP: the name, not encryption, is the warning; extract only in an isolated VM"}))
}
