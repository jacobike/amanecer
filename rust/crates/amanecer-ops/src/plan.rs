// SPDX-License-Identifier: GPL-3.0-or-later
//! Deterministic, read-only planning from the shared operation schemas.

use crate::{case::ascii_json, schema};
use amanecer_manifest::digest;
use amanecer_model::Error;
use regex::Regex;
use serde::Deserialize;
use serde_json::{json, Map, Value};
use std::{
    env,
    fmt::Write as _,
    fs,
    path::{self, Component, Path, PathBuf},
    sync::LazyLock,
};

const WANTS: [&str; 12] = [
    "inspect",
    "deleted-files",
    "carve",
    "containers",
    "mail",
    "mail-export",
    "shadows",
    "capacity",
    "verify",
    "convert",
    "salvage",
    "verify-output",
];
const RULES: [(&str, &str); 12] = [
    (
        "verify-output",
        r"\b(verify|check)\b.*\b(output|recovered|results?)\b|\bverify-output\b",
    ),
    (
        "mail-export",
        r"\b(export|extract)\b.*\b(pst|ost|outlook|e-?mails?|messages)\b",
    ),
    ("mail", r"\b(pst|ost|outlook|mailbox|e-?mails?)\b"),
    (
        "salvage",
        r"\b(ransom\w*|intermittent(ly)? encrypted|encrypted files|\.locked|lockbit|blackcat|play)\b",
    ),
    (
        "containers",
        r"\b(vhdx?|vmdk|qcow2?|vdi|virtual (disk|machine)|vm image|hyper-?v|container)s?\b",
    ),
    (
        "shadows",
        r"\b(shadow cop(y|ies)|vss|volume shadow|previous versions?|snapshots?)\b",
    ),
    (
        "capacity",
        r"\b(counterfeit|fake|bogus)\b.*\b(capacity|drive|usb|sd|card|stick)\b|\bcapacity\b",
    ),
    ("convert", r"\b(convert|to raw|raw image|dd image)\b"),
    (
        "verify",
        r"\b(verify|check)\b.*\b(image|e01|hash|acquisition)\b",
    ),
    (
        "carve",
        r"\b(carv\w+|photos?|pictures?|jpe?g|png|signatures?|formatted|unallocated|raw recovery)\b",
    ),
    (
        "deleted-files",
        r"\b(deleted|undelete|lost|erased|removed|recover\w*|restore)\b.*\b(files?|documents?|folders?)?\b",
    ),
    (
        "inspect",
        r"\b(what|inspect|probe|identify|look|layers?|partitions?|file ?systems?)\b",
    ),
];
const LARGE_WRITE_DEFAULT: u64 = 10 << 30;

static MATCH_RULES: LazyLock<Vec<(&str, Regex)>> = LazyLock::new(|| {
    RULES
        .into_iter()
        .map(|(want, rule)| (want, regex(rule)))
        .collect()
});
static BITLOCKER: LazyLock<Regex> = LazyLock::new(|| regex(r"\bbitlocker\b"));
static LUKS: LazyLock<Regex> = LazyLock::new(|| regex(r"\bluks\b"));
static TYPES: LazyLock<Regex> =
    LazyLock::new(|| regex(r"\b(jpe?g|png|pdf|docx?|xlsx?|zip|mp4|mov|gif)\b"));
static EXTRA_WORD: LazyLock<Regex> = LazyLock::new(|| regex(r"[\w--[\pL\pN_]]"));
static MISSING_WORD: LazyLock<Regex> = LazyLock::new(|| regex(r"[[\pL\pN_]--\w]"));
static GOAL_SCHEMA: LazyLock<Value> = LazyLock::new(|| {
    let path = json!({"type":"string","minLength":1,"maxLength":4096,"pattern":r"^[^\x00]*$"});
    json!({
        "type":"object", "required":["want"], "additionalProperties":false,
        "properties": {
            "want":{"enum":WANTS}, "text":{"type":"string","maxLength":4096},
            "from":{"anyOf":[path, {"type":"array","items":path,"maxItems":1024}]},
            "into":path, "key_file":path, "key_type":{"type":"string","maxLength":64},
            "unlock":{"enum":["auto","bitlocker","luks"]},
            "filter":{"type":"object","additionalProperties":false,"properties":{
                "types":{"type":"string","pattern":"^[a-z0-9,]{1,200}$"}
            }}
        }
    })
});

fn regex(pattern: &str) -> Regex {
    Regex::new(pattern).expect("static planner regular expression")
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PlanOptions {
    pub goal: Option<String>,
    pub goal_file: Option<String>,
    pub source: Vec<String>,
    pub into: Option<String>,
}

impl PlanOptions {
    pub fn run(self) -> Result<Value, Error> {
        let goal = if let Some(file) = self.goal_file.filter(|file| !file.is_empty()) {
            let text = fs::read_to_string(&file).map_err(|error| {
                let message = error.to_string();
                Error::usage(format!(
                    "{}: {file}",
                    message.split(" (os error ").next().unwrap_or(&message)
                ))
            })?;
            serde_json::from_str(&text).map_err(|err| Error::usage(err.to_string()))?
        } else {
            Value::String(
                self.goal
                    .ok_or_else(|| Error::usage("give a goal (text) or --goal-file"))?,
            )
        };
        let source = match self.source.as_slice() {
            [] => Value::Null,
            [source] => json!(source),
            _ => json!(self.source),
        };
        plan(goal, source, self.into.map_or(Value::Null, Value::String))
    }
}

/// Compute approval requirements from the source schema and current filesystem.
pub fn needs(
    op: &str,
    params: &Map<String, Value>,
    threshold: Option<u64>,
) -> Result<(Vec<&'static str>, u64), Error> {
    let effects = &schema::operation(op)?["effects"];
    let source = ["image", "input", "inputs", "container"]
        .into_iter()
        .find_map(|key| params.get(key).filter(|value| truthy(value)));
    let mut estimate = 0u64;
    if matches!(
        effects["writes"].as_str(),
        Some("output_file" | "output_dir")
    ) {
        if let Some(source) = source {
            estimate = match source {
                Value::Array(paths) => paths.iter().map(file_size).fold(0, u64::saturating_add),
                path => file_size(path),
            };
        }
        if matches!(op, "salvage" | "recover" | "carve") {
            estimate = estimate
                .saturating_add(estimate / 10)
                .saturating_add(1 << 20);
        }
    }
    let mut approvals = Vec::new();
    if effects["needs_secret"] == "always"
        || [
            "key_file",
            "passphrase_file",
            "unlock",
            "key_stdin",
            "key_prompt",
        ]
        .into_iter()
        .any(|key| params.get(key).is_some_and(truthy))
    {
        approvals.push("needs-secret");
    }
    if estimate != 0
        && estimate
            > threshold.unwrap_or_else(|| {
                large_write_threshold(params.get("output").and_then(Value::as_str))
            })
    {
        approvals.push("large-write");
    }
    Ok((approvals, estimate))
}

pub fn large_write_threshold(output: Option<&str>) -> u64 {
    if let Ok(setting) = env::var("AMANECER_LARGE_WRITE_BYTES") {
        if !setting.is_empty() && setting.bytes().all(|byte| byte.is_ascii_digit()) {
            return setting.parse().unwrap_or(u64::MAX);
        }
    }
    output
        .filter(|name| !name.is_empty())
        .and_then(|name| path::absolute(name).ok())
        .map(|path| normalize_components(&path))
        .and_then(|path| {
            path.ancestors()
                .find(|path| path.exists())
                .and_then(|path| fs4::available_space(path).ok())
        })
        .map_or(LARGE_WRITE_DEFAULT, |free| {
            LARGE_WRITE_DEFAULT.min(free / 2)
        })
}

fn normalize_components(path: &Path) -> PathBuf {
    let mut result = PathBuf::new();
    for component in path.components() {
        if component == Component::ParentDir {
            result.pop();
        } else {
            result.push(component);
        }
    }
    result
}

fn file_size(value: &Value) -> u64 {
    value
        .as_str()
        .and_then(|path| fs::metadata(path).ok())
        .filter(fs::Metadata::is_file)
        .map_or(0, |metadata| metadata.len())
}

fn truthy(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::Bool(value) => *value,
        Value::Number(value) => value.as_f64() != Some(0.0),
        Value::String(value) => !value.is_empty(),
        Value::Array(value) => !value.is_empty(),
        Value::Object(value) => !value.is_empty(),
    }
}

/// Mirrors Python's sorted, compact, ASCII-escaped JSON step identity.
pub fn step_id(op: &str, params: &Map<String, Value>) -> String {
    let identity = json!({"op":op, "params":params});
    let canonical = canonical_json(&identity, true);
    format!("s-{}", &digest(canonical.as_bytes())[..16])
}

fn make_step(op: &str, mut params: Map<String, Value>, why: &str) -> Result<Value, Error> {
    params.retain(|_, value| !value.is_null());
    let (approvals, estimate) = needs(op, &params, None)?;
    let effects = &schema::operation(op)?["effects"];
    Ok(
        json!({"step_id":step_id(op, &params), "op":op, "params":params, "why":why, "tool":"amanecer",
        "writes":effects["writes"], "est_write_bytes":estimate, "approvals_needed":approvals,
        "long_running":effects["long_running"]}),
    )
}

fn validate_goal(goal: &Value) -> Result<(), Error> {
    let errors = schema::validate(goal, &GOAL_SCHEMA);
    if errors.is_empty() {
        return Ok(());
    }
    Err(Error::usage(format!(
        "invalid goal: {}",
        errors[..errors.len().min(3)].join("; ")
    )))
}

fn normalise(mut goal: Value) -> Result<(Value, Vec<String>), Error> {
    if let Some(text) = goal.as_str() {
        let text =
            text.trim_matches(|ch: char| ch.is_whitespace() || matches!(ch, '\u{1c}'..='\u{1f}'));
        if let Some(structured) = text
            .starts_with('{')
            .then(|| serde_json::from_str::<Value>(text).ok())
            .flatten()
            .filter(Value::is_object)
        {
            goal = structured;
        } else {
            let lower: String = text.to_lowercase().chars().take(4096).collect();
            // Python counts letters, numbers and underscore as word characters.
            let lower = MISSING_WORD.replace_all(&lower, "字");
            let lower = EXTRA_WORD.replace_all(&lower, "�");
            let mut matched: Vec<String> = MATCH_RULES
                .iter()
                .filter(|(_, pattern)| pattern.is_match(&lower))
                .map(|(want, _)| (*want).to_owned())
                .collect();
            let want = matched.first().map_or("inspect", String::as_str);
            let mut goal = json!({"want":want, "text":text.chars().take(4096).collect::<String>()});
            if BITLOCKER.is_match(&lower) {
                goal["unlock"] = json!("bitlocker");
            } else if LUKS.is_match(&lower) {
                goal["unlock"] = json!("luks");
            }
            if let Some(kind) = TYPES
                .find(&lower)
                .filter(|_| want == "carve")
                .map(|hit| hit.as_str())
            {
                goal["filter"] = json!({"types":if kind.starts_with("jp") { "jpg" } else { kind }});
            }
            if matched.is_empty() {
                matched.push("default: inspect".into());
            }
            return Ok((goal, matched));
        }
    }
    if !goal.is_object() {
        return Err(Error::usage("goal must be text or an object"));
    }
    validate_goal(&goal)?;
    let want = goal["want"].as_str().expect("validated want");
    let matched = vec![format!("structured: {want}")];
    Ok((goal, matched))
}

pub fn plan(goal: Value, source: Value, into: Value) -> Result<Value, Error> {
    let (goal, matched) = normalise(goal)?;
    let source = goal.get("from").unwrap_or(&source);
    let into = goal.get("into").unwrap_or(&into);
    let mut validation = goal.clone();
    let checked = validation.as_object_mut().expect("normalized goal object");
    checked.insert("from".into(), source.clone());
    checked.insert("into".into(), into.clone());
    checked.retain(|_, value| !value.is_null());
    validate_goal(&validation)?;

    let want = goal["want"].as_str().expect("validated want");
    let mut notes = Vec::new();
    if !truthy(source) {
        notes.push(
            "no input given (--from): steps use the placeholder {input}; fill it in before run"
                .into(),
        );
    }
    let first = source
        .as_array()
        .and_then(|paths| paths.first())
        .unwrap_or(source)
        .as_str()
        .unwrap_or("{input}");
    let into = into.as_str();
    let out = |name: &str| {
        into.map_or_else(
            || format!("{{into}}/{name}"),
            |dir| Path::new(dir).join(name).to_string_lossy().into_owned(),
        )
    };
    if into.is_none()
        && !matches!(
            want,
            "inspect" | "shadows" | "capacity" | "verify" | "verify-output"
        )
    {
        notes.push("no output folder given (--into): steps use the placeholder {into}".into());
    }
    let mut unlock = Map::new();
    if truthy(&goal["unlock"]) || truthy(&goal["key_file"]) {
        for (key, default) in [
            ("unlock", "auto"),
            ("key_file", "{key_file}"),
            ("key_type", "{key_type}"),
        ] {
            unlock.insert(
                key.into(),
                goal.get(key).cloned().unwrap_or_else(|| json!(default)),
            );
        }
        if !truthy(&goal["key_file"]) {
            notes.push("encrypted volume: give the key in a file (key_file); the step needs a human approval (`amanecer approve STEP_ID`)".into());
        }
    }
    let mut steps = Vec::new();
    let mut add = |op, params: Value, why, with_unlock| -> Result<(), Error> {
        let mut params = params
            .as_object()
            .expect("planner parameters object")
            .clone();
        if with_unlock {
            params.extend(unlock.clone());
        }
        steps.push(make_step(op, params, why)?);
        Ok(())
    };
    if !matches!(want, "mail" | "mail-export" | "salvage" | "verify-output") {
        add(
            "probe",
            json!({"image":first}),
            "identify the layers before choosing a method",
            false,
        )?;
    }
    match want {
        "deleted-files" => {
            add(
                "undelete",
                json!({"image":first,"output":out("undelete")}),
                "list and extract deleted files from the file system",
                true,
            )?;
            add(
                "carve",
                json!({"image":first,"output":out("carve")}),
                "carve by signature what the file system no longer references",
                true,
            )?;
        }
        "carve" => add(
            "carve",
            json!({"image":first,"output":out("carve"),"types":goal["filter"]["types"]}),
            "carve files by signature",
            true,
        )?,
        "containers" => {
            add(
                "scan",
                json!({"image":first}),
                "list container headers",
                true,
            )?;
            add(
                "recover",
                json!({"image":first,"output":out("recover")}),
                "reassemble deleted virtual disks and their guest files",
                true,
            )?;
        }
        "shadows" => add(
            "shadows.list",
            json!({"image":first}),
            "list Volume Shadow Copies",
            true,
        )?,
        "capacity" => add(
            "capacity",
            json!({"image":first}),
            "infer the real capacity of the medium",
            false,
        )?,
        "verify" => add(
            "image.verify",
            json!({"image":first}),
            "recompute the stored media hash",
            false,
        )?,
        "convert" => add(
            "image.convert",
            json!({"image":first,"output":out("image.raw")}),
            "write the media as a raw image",
            false,
        )?,
        "mail" => add(
            "pst.rebuild",
            json!({"input":first,"output":out("rebuilt.pst")}),
            "rebuild a PST/OST whose header or tables are damaged",
            false,
        )?,
        "mail-export" => add(
            "pst.export",
            json!({"input":first,"output":out("export")}),
            "export messages and attachments",
            false,
        )?,
        "salvage" => {
            let inputs = if source.is_array() {
                source.clone()
            } else {
                json!([first])
            };
            add(
                "salvage",
                json!({"inputs":inputs,"output":out("salvage")}),
                "recover the unencrypted parts of intermittently encrypted files",
                false,
            )?;
        }
        "verify-output" => add(
            "verify-output",
            json!({"target":first}),
            "recheck outputs against the manifest",
            false,
        )?,
        "inspect" => {}
        _ => unreachable!("validated want"),
    }
    if into.is_some() {
        for step in &steps {
            if let Some(output) = step["params"]["output"]
                .as_str()
                .filter(|path| fs::symlink_metadata(path).is_ok())
            {
                let id = step["step_id"].as_str().expect("step ID");
                notes.push(format!(
                    "{id}: output {output} already exists; the step will refuse it unless empty"
                ));
            }
        }
    }
    Ok(
        json!({"goal":goal,"matched_rules":matched,"steps":steps,"notes":notes,"executes_nothing":true}),
    )
}

pub fn human(result: &Value) -> String {
    let goal = result["goal"]["want"].as_str().unwrap_or_default();
    let rules = list(&result["matched_rules"]);
    let mut lines = vec![format!("goal: {goal}  (rules: {rules})")];
    for (index, step) in result["steps"].as_array().into_iter().flatten().enumerate() {
        let id = step["step_id"].as_str().unwrap_or_default();
        let op = step["op"].as_str().unwrap_or_default();
        let why = step["why"].as_str().unwrap_or_default();
        let approvals = list(&step["approvals_needed"]);
        let mut params = String::new();
        write_python_json(&step["params"], true, ", ", ": ", &mut params);
        let suffix = if approvals.is_empty() {
            String::new()
        } else {
            format!("  approval: {approvals}")
        };
        lines.push(format!("{}. {id}  {op}  {params}{suffix}", index + 1));
        lines.push(format!("   {why}"));
    }
    lines.extend(
        result["notes"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .map(|note| format!("note: {note}")),
    );
    lines.join("\n")
}

fn list(value: &Value) -> String {
    value
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect::<Vec<_>>()
        .join(", ")
}

/// Compact sorted JSON used by Python plans, case records and approvals.
pub fn canonical_json(value: &Value, ensure_ascii: bool) -> String {
    let mut output = String::new();
    write_python_json(value, ensure_ascii, ",", ":", &mut output);
    output
}

fn write_python_json(value: &Value, ascii: bool, comma: &str, colon: &str, output: &mut String) {
    match value {
        Value::Array(entries) => {
            output.push('[');
            for (index, entry) in entries.iter().enumerate() {
                if index != 0 {
                    output.push_str(comma);
                }
                write_python_json(entry, ascii, comma, colon, output);
            }
            output.push(']');
        }
        Value::Object(entries) => {
            output.push('{');
            for (index, (key, value)) in entries.iter().enumerate() {
                if index != 0 {
                    output.push_str(comma);
                }
                let key = serde_json::to_string(key).expect("string JSON");
                write_string_literal(&key, ascii, output);
                output.push_str(colon);
                write_python_json(value, ascii, comma, colon, output);
            }
            output.push('}');
        }
        Value::Number(number) => {
            let text = number.to_string();
            if text.contains(['.', 'e', 'E']) {
                write_float_literal(text.parse::<f64>().expect("JSON number"), output);
            } else {
                output.push_str(if text == "-0" { "0" } else { &text });
            }
        }
        Value::String(_) => write_string_literal(&value.to_string(), ascii, output),
        _ => output.push_str(&value.to_string()),
    }
}

fn write_string_literal(literal: &str, ascii: bool, output: &mut String) {
    if ascii {
        output.push_str(&ascii_json(literal));
    } else {
        output.push_str(literal);
    }
}

fn write_float_literal(value: f64, output: &mut String) {
    if value.is_infinite() {
        output.push_str(if value.is_sign_negative() {
            "-Infinity"
        } else {
            "Infinity"
        });
        return;
    }
    let text = format!("{value:?}");
    if let Some((mantissa, exponent)) = text.split_once('e') {
        let exponent: i32 = exponent.parse().expect("float exponent");
        write!(output, "{mantissa}e{exponent:+03}").expect("write to String");
    } else {
        output.push_str(&text);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonicalizes_python_numbers_and_unicode_for_step_hashes() {
        let value: Value = serde_json::from_str(
            r#"{"z": [5e-6, 1e20, 1.234e-7, -0.0, 0.0001, 1e15, 18446744073709551616], "é": "🐋"}"#,
        )
        .unwrap();
        let expected = r#"{"z":[5e-06,1e+20,1.234e-07,-0.0,0.0001,1000000000000000.0,18446744073709551616],"é":"🐋"}"#;
        assert_eq!(canonical_json(&value, false), expected);
        assert_eq!(canonical_json(&value, true), ascii_json(expected));
    }
}
