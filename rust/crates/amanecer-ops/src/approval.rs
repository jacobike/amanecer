// SPDX-License-Identifier: GPL-3.0-or-later
//! Human approval records and admission for case operations.

pub(crate) mod storage;

use crate::{case, evidence, plan, schema};
use amanecer_manifest::digest;
use amanecer_model::Error;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::{fs, io, io::IsTerminal, path::Path, sync::LazyLock};
use storage::Directory;
use time::{format_description::well_known::Rfc3339, OffsetDateTime};

pub const CLIENT_ENV: &str = "AMANECER_CLIENT_CHANNEL";
const APPROVED_BY: &str = "interactive terminal";

#[derive(Debug, Deserialize, Serialize)]
pub struct CheckedStep {
    pub step_id: String,
    pub op: String,
    pub params: Map<String, Value>,
}

pub fn checked_step(value: &Value) -> Result<CheckedStep, Error> {
    static STEP_SCHEMA: LazyLock<Value> = LazyLock::new(|| {
        json!({
            "type": "object", "required": ["op", "params"],
            "properties": {
                "step_id": {"type": "string", "pattern": "^s-[0-9a-f]{16}$"},
                "op": {"type":"string"}, "params": {"type":"object"}
            }
        })
    });
    let errors = schema::validate(value, &STEP_SCHEMA);
    if !errors.is_empty() {
        return Err(Error::usage(format!("invalid step: {}", errors.join("; "))));
    }
    let op = value["op"].as_str().expect("validated operation");
    let definition = schema::operation(op)?;
    if definition["steppable"] == false {
        return Err(Error::usage(format!("{op} can't run as a step")));
    }
    let mut params = value["params"]
        .as_object()
        .expect("validated params")
        .clone();
    static PLACEHOLDER: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"\{[a-z_]+\}").expect("step placeholder regex"));
    for param in params.values() {
        let items = param
            .as_array()
            .map_or_else(|| std::slice::from_ref(param), Vec::as_slice);
        for text in items.iter().filter_map(Value::as_str) {
            if PLACEHOLDER.is_match(text) {
                return Err(Error::usage(format!(
                    "step parameter still holds a placeholder: {}",
                    schema::repr_string(text)
                )));
            }
        }
    }
    let errors = schema::validate(&value["params"], &definition["input"]);
    if !errors.is_empty() {
        return Err(Error::usage(format!(
            "{op}: invalid parameters: {}",
            errors[..errors.len().min(5)].join("; ")
        )));
    }
    params.retain(|_, value| !value.is_null());
    let step_id = plan::step_id(op, &params);
    if let Some(id) = value["step_id"].as_str().filter(|id| *id != step_id) {
        return Err(Error::usage(format!(
            "step_id {id} does not match its operation and parameters ({step_id})"
        )));
    }
    Ok(CheckedStep {
        step_id,
        op: op.to_owned(),
        params,
    })
}

pub fn step_sha(step: &CheckedStep) -> String {
    digest(plan::canonical_json(&json!({"op":step.op,"params":step.params}), false).as_bytes())
}

#[derive(Serialize)]
struct Pending {
    step: CheckedStep,
    approvals_needed: Vec<String>,
    est_write_bytes: u64,
}

#[derive(Deserialize)]
struct PendingRequirements {
    approvals_needed: Vec<String>,
    est_write_bytes: u64,
}

#[derive(Deserialize, Serialize)]
pub struct Approval {
    pub step_id: String,
    pub step_sha256: String,
    pub approved_by: String,
    pub approvals: Vec<String>,
    pub nonce: String,
    pub approved_utc: String,
}

#[derive(Serialize)]
pub struct ApprovalEvidence {
    pub approvals: Vec<&'static str>,
    pub step_sha256: String,
}

#[derive(Serialize)]
pub struct ApprovalRequired {
    pub step_id: String,
    pub status: &'static str,
    pub approvals_needed: Vec<&'static str>,
    pub est_write_bytes: u64,
    pub exit_code: u8,
    pub message: String,
}

pub enum Decision {
    Allowed(Option<ApprovalEvidence>),
    Required(ApprovalRequired),
}

fn valid_hex(text: &str, length: usize) -> bool {
    text.len() == length
        && text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn valid_id(text: &str) -> bool {
    text.strip_prefix("s-")
        .is_some_and(|suffix| valid_hex(suffix, 16))
}

fn approval_record(case: &Path, step: &CheckedStep) -> Option<Approval> {
    if !valid_id(&step.step_id) {
        return None;
    }
    let dir = Directory::open(case, "approvals", false).ok()?;
    let raw = dir.read(&format!("{}.json", step.step_id)).ok()?;
    let record: Approval = serde_json::from_slice(&raw).ok()?;
    (record.step_id == step.step_id
        && record.step_sha256 == step_sha(step)
        && record.approved_by == APPROVED_BY
        && valid_hex(&record.nonce, 32)
        && OffsetDateTime::parse(&record.approved_utc, &Rfc3339).is_ok())
    .then_some(record)
}

pub fn approval_ok(case: &Path, step: &CheckedStep) -> bool {
    approval_record(case, step).is_some()
}

fn validate_case(case: &Path, step: &CheckedStep) -> Result<(), Error> {
    let canonical = case::canonical_candidate(case).map_err(usage)?;
    let definition = schema::operation(&step.op)?;
    for key in definition["evidence_params"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
    {
        let Some(item) = step.params.get(key) else {
            continue;
        };
        let items = item
            .as_array()
            .map_or_else(|| std::slice::from_ref(item), Vec::as_slice);
        for text in items
            .iter()
            .filter_map(Value::as_str)
            .filter(|s| !s.is_empty())
        {
            let input = Path::new(text);
            match fs::canonicalize(input) {
                Ok(input) if canonical.starts_with(&input) || input.starts_with(&canonical) => {
                    return Err(Error::usage(format!(
                        "output {} overlaps input {}; give a separate location",
                        schema::repr_string(&case.to_string_lossy()),
                        schema::repr_string(text)
                    )));
                }
                Ok(_) => {}
                Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                Err(err) => return Err(usage(err)),
            }
        }
    }
    Ok(())
}

/// Recompute approval requirements for an actual step. User-supplied approval claims are ignored.
pub fn admit(case: &Path, step: &CheckedStep) -> Result<Decision, Error> {
    let step = checked_step(&serde_json::to_value(step).map_err(usage)?)?;
    // A caller representing automation cannot obtain a secret from the terminal.
    if ["key_stdin", "key_prompt"]
        .iter()
        .any(|key| step.params.get(*key) == Some(&Value::Bool(true)))
        || step.params.get("key_file").and_then(Value::as_str) == Some("-")
    {
        return Err(Error::usage(
            "a client can't pass a key on stdin or a prompt: give key_file",
        ));
    }
    let case = evidence::normalize(case).map_err(usage)?;
    validate_case(&case, &step)?;
    fs::create_dir_all(&case).map_err(usage)?;
    let (needed, est_write_bytes) = plan::needs(&step.op, &step.params, None)?;
    if needed.is_empty() {
        return Ok(Decision::Allowed(None));
    }
    if let Some(record) = approval_record(&case, &step) {
        if needed
            .iter()
            .all(|reason| record.approvals.iter().any(|approved| approved == *reason))
        {
            return Ok(Decision::Allowed(Some(ApprovalEvidence {
                approvals: needed,
                step_sha256: record.step_sha256,
            })));
        }
    }
    let message = format!("needs a human approval ({}): a person runs `amanecer approve {} --case {}` at a terminal, then the step is run again",
        needed.join(", "), step.step_id, case.display());
    let step_id = step.step_id.clone();
    let pending = Pending {
        step,
        approvals_needed: needed.iter().map(|reason| (*reason).to_owned()).collect(),
        est_write_bytes,
    };
    Directory::open(&case, "pending", true)
        .and_then(|dir| dir.replace(&format!("{step_id}.json"), &pending))
        .map_err(usage)?;
    Ok(Decision::Required(ApprovalRequired {
        step_id,
        status: "approval_required",
        approvals_needed: needed,
        est_write_bytes,
        exit_code: 2,
        message,
    }))
}

/// Inspect and approve a pending action by asking a human to confirm the short step ID.
pub fn approve(
    case_path: &Path,
    step_id: &str,
    mut show: impl FnMut(&str) -> io::Result<()>,
    ask: impl FnOnce(&str) -> io::Result<String>,
) -> Result<Approval, Error> {
    if !(io::stdin().is_terminal() && io::stdout().is_terminal())
        || std::env::var_os(CLIENT_ENV).is_some_and(|value| !value.is_empty())
    {
        return Err(Error::usage(
            "approve must be run by a person at an interactive terminal",
        ));
    }
    if !valid_id(step_id) {
        return Err(Error::usage("STEP must be a step id (s-...)"));
    }
    let missing = || {
        Error::usage(format!(
            "no pending step {step_id} in {}",
            case_path.display()
        ))
    };
    let case = fs::canonicalize(case_path).map_err(|err| {
        if err.kind() == io::ErrorKind::NotFound {
            missing()
        } else {
            usage(err)
        }
    })?;
    let dir = Directory::open(&case, "pending", false).map_err(|err| {
        if err.kind() == io::ErrorKind::NotFound {
            missing()
        } else {
            usage(err)
        }
    })?;
    let file = format!("{step_id}.json");
    let bytes = dir.read(&file).map_err(|err| {
        if err.kind() == io::ErrorKind::NotFound {
            missing()
        } else {
            usage(err)
        }
    })?;
    let value: Value = serde_json::from_slice(&bytes).map_err(usage)?;
    let step = checked_step(&value["step"])?;
    if step.step_id != step_id {
        return Err(Error::usage("pending step does not match its file name"));
    }
    validate_case(&case, &step)?;
    let pending: PendingRequirements = serde_json::from_value(value).map_err(usage)?;
    let needed = pending.approvals_needed;
    if !matches!(
        needed
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>()
            .as_slice(),
        ["needs-secret"] | ["large-write"] | ["needs-secret", "large-write"]
    ) {
        return Err(Error::usage("invalid approval kinds in pending step"));
    }
    let (requirements, estimate) = plan::needs(&step.op, &step.params, Some(u64::MAX))?;
    if pending.est_write_bytes != estimate
        || requirements.contains(&"needs-secret")
            != needed.iter().any(|reason| reason == "needs-secret")
        || (estimate == 0 && needed.iter().any(|reason| reason == "large-write"))
    {
        return Err(Error::usage(
            "pending approval requirements changed; run the step again",
        ));
    }
    let params = serde_json::to_string_pretty(&step.params).map_err(usage)?;
    show(&format!("Step {step_id}: {}", step.op)).map_err(usage)?;
    show(&case::ascii_json(&params)).map_err(usage)?;
    show(&format!(
        "needs: {}; estimated write {} bytes",
        needed.join(", "),
        pending.est_write_bytes
    ))
    .map_err(usage)?;
    let suffix = &step_id[step_id.len() - 6..];
    let typed = ask(&format!(
        "Type the last 6 characters of the step id ({suffix}) to approve: "
    ))
    .map_err(usage)?;
    if typed.trim() != suffix {
        return Err(Error::usage("not approved"));
    }
    if fs::canonicalize(case_path).map_err(usage)? != case {
        return Err(Error::usage("case folder changed during confirmation"));
    }
    let current = Directory::open(&case, "pending", false)
        .and_then(|dir| dir.read(&file))
        .map_err(usage)?;
    if current != bytes {
        return Err(Error::usage("pending step changed during confirmation"));
    }
    validate_case(&case, &step)?;
    let now = OffsetDateTime::now_utc()
        .replace_nanosecond(0)
        .expect("valid nanoseconds");
    let approval = Approval {
        step_id: step_id.to_owned(),
        step_sha256: step_sha(&step),
        approved_by: APPROVED_BY.into(),
        approvals: needed,
        nonce: case::nonce::<16>().map_err(usage)?,
        approved_utc: now.format(&Rfc3339).map_err(usage)?,
    };
    Directory::open(&case, "approvals", true)
        .and_then(|dir| dir.replace(&file, &approval))
        .map_err(usage)?;
    Ok(approval)
}

fn usage(error: impl std::fmt::Display) -> Error {
    Error::usage(error.to_string())
}
