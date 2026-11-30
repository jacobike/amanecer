// SPDX-License-Identifier: GPL-3.0-or-later
#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{collections::BTreeMap, env, error::Error, fs, io, path::Path, process::ExitCode};

const MCP_PROTOCOL: &str = "2026-07-28";
const UTCP_VERSION: &str = "1.0.1";
// Public version of the command manual.
const MANUAL_VERSION: &str = "0.2.0-alpha.0";

#[derive(Deserialize)]
struct Operation {
    id: String,
    summary: String,
    input: Value,
    output: Value,
    cli: Cli,
    effects: Effects,
    approval: Vec<String>,
    expose: Expose,
    #[serde(default)]
    steppable: bool,
}

#[derive(Deserialize)]
struct Cli {
    positional: Vec<String>,
}

#[derive(Deserialize)]
struct Expose {
    mcp: bool,
    utcp: bool,
}

#[derive(Deserialize, Serialize)]
struct Effects {
    reads_evidence: bool,
    writes: String,
    long_running: bool,
    network: bool,
    #[serde(flatten)]
    other: BTreeMap<String, Value>,
}

impl Operation {
    fn description(&self) -> Result<String, String> {
        let e = &self.effects;
        let mut result = self.summary.trim_end_matches('.').to_owned();
        result.push_str(if e.reads_evidence {
            ". Reads evidence (read-only)."
        } else {
            ". Does not read evidence."
        });
        result.push_str(match e.writes.as_str() {
            "none" => " Writes nothing.",
            "output_file" => " Writes one new output file.",
            "output_dir" => " Writes into a new or empty output folder.",
            "case_dir" => " Writes only to the case folder.",
            unknown => return Err(format!("{}: unknown writes effect {unknown}", self.id)),
        });
        if !self.approval.is_empty() {
            result.push_str(&format!(
                " May need a human approval ({}) given at a terminal.",
                self.approval.join(", ")
            ));
        }
        if e.long_running {
            result.push_str(" Can be long-running.");
        }
        Ok(result)
    }

    fn client_input(&self) -> Value {
        let mut input = self.input.clone();
        for name in ["case", "job_id", "log"] {
            if self.cli.positional.iter().any(|position| position == name) {
                continue;
            }
            if let Some(properties) = input["properties"].as_object_mut() {
                properties.remove(name);
            }
            if let Some(required) = input["required"].as_array_mut() {
                required.retain(|key| key != name);
            }
        }
        input
    }

    fn mcp_tool(&self, description: &str) -> Value {
        let mut input = self.client_input();
        if self.steppable && self.effects.long_running {
            input["properties"]["background"] = json!({"type":"boolean","default":false,
                "description":"start as a job and return its id; poll with job.status"});
        }
        let title: String = self.summary.chars().take(80).collect();
        let read_only = self.effects.writes == "none";
        json!({
            "name": self.id, "title": title, "description": description, "inputSchema": input,
            "outputSchema": {
                "type":"object","required":["truncated","total_bytes"],"additionalProperties":false,
                "properties":{
                    "envelope":{"anyOf":[{"type":"null"},self.output]},
                    "step":{"type":["object","null"],"description":"step id, status and step-log entry for steps that read evidence"},
                    "job":{"type":["object","null"],"description":"the background job, when background was set"},
                    "truncated":{"type":"boolean"},"total_bytes":{"type":"integer","minimum":0},
                    "next_cursor":{"type":["string","null"],"description":"pass to result.page for the rest"},
                    "text_chunk":{"type":["string","null"],"description":"this page of the serialised result, when truncated"}
                }
            },
            "annotations":{"title":title,"readOnlyHint":read_only,"destructiveHint":false,
                           "idempotentHint":read_only,"openWorldHint":self.effects.network},
            "_meta":{"amanecer/effects":self.effects,"amanecer/approval":self.approval}
        })
    }

    fn utcp_tool(&self, description: &str) -> Value {
        let write_tag = if self.effects.writes == "none" {
            "read-only".to_owned()
        } else {
            format!("writes-{}", self.effects.writes)
        };
        let mut tags = vec!["amanecer", "forensics", &write_tag];
        if self.effects.reads_evidence {
            tags.push("reads-evidence");
        }
        if !self.approval.is_empty() {
            tags.push("may-need-approval");
        }
        json!({
            "name":self.id,"description":description,"tags":tags,
            "inputs":{"type":"object","required":["params","case"],"additionalProperties":false,
                      "properties":{"params":self.client_input(),"case":{"type":"string",
                          "description":"case folder for the step log, outside the evidence"}}},
            "outputs":{"type":"object","required":["step","result"],"properties":{
                "step":{"type":["object","null"]},"result":self.output["properties"]["result"]}},
            "tool_call_template":{"name":"amanecer","call_template_type":"cli","commands":[{
                "command":format!("amanecer call {} UTCP_ARG_params_UTCP_END --case UTCP_ARG_case_UTCP_END --json",self.id),
                "append_to_final_output":true}]}
        })
    }
}

fn page_tool() -> Value {
    let title = "Next page of a long result";
    json!({
        "name":"result.page","title":title,
        "description":"Return the next page of a tool result that was truncated (pass the next_cursor it gave).",
        "inputSchema":{"type":"object","required":["cursor"],"additionalProperties":false,
            "properties":{"cursor":{"type":"string","pattern":"^r-[0-9a-f]{16}:[0-9]+$"}}},
        "outputSchema":{"type":"object","required":["truncated","total_bytes"],"properties":{
            "truncated":{"type":"boolean"},"total_bytes":{"type":"integer"},
            "next_cursor":{"type":["string","null"]},"text_chunk":{"type":["string","null"]}}},
        "annotations":{"title":title,"readOnlyHint":true,"destructiveHint":false,
            "idempotentHint":true,"openWorldHint":false}
    })
}

fn generate(root: &Path, check: bool) -> Result<(), Box<dyn Error>> {
    let directory = root.join("schemas/ops");
    let mut paths = fs::read_dir(&directory)?
        .map(|entry| entry.map(|entry| entry.path()))
        .collect::<io::Result<Vec<_>>>()?;
    paths.retain(|path| path.extension().is_some_and(|ext| ext == "json"));
    paths.sort();
    if paths.is_empty() {
        return Err(format!("no operation schemas under {}", directory.display()).into());
    }
    let mut mcp = Vec::new();
    let mut utcp = Vec::new();
    for path in paths {
        let op: Operation = serde_json::from_slice(&fs::read(&path)?)
            .map_err(|error| format!("{}: {error}", path.display()))?;
        if path.file_stem().and_then(|stem| stem.to_str()) != Some(&op.id) {
            return Err(
                format!("{}: file name differs from id {:?}", path.display(), op.id).into(),
            );
        }
        if op.expose.mcp || op.expose.utcp {
            let description = op.description()?;
            if op.expose.mcp {
                mcp.push(op.mcp_tool(&description));
            }
            if op.expose.utcp {
                utcp.push(op.utcp_tool(&description));
            }
        }
    }
    mcp.push(page_tool());
    let directory = root.join("generated");
    let documents = [
        (
            "mcp-tools.json",
            json!({"protocolVersion":MCP_PROTOCOL,"tools":mcp}),
        ),
        (
            "utcp-manual.json",
            json!({"manual_version":MANUAL_VERSION,"utcp_version":UTCP_VERSION,"tools":utcp}),
        ),
    ];
    let mut drift = Vec::new();
    for (name, value) in documents {
        let text = serde_json::to_string_pretty(&value)? + "\n";
        let path = directory.join(name);
        match fs::read_to_string(&path) {
            Ok(current) if current.replace("\r\n", "\n").replace('\r', "\n") == text => continue,
            Ok(_) => (),
            Err(error) if error.kind() == io::ErrorKind::NotFound => (),
            Err(error) => return Err(error.into()),
        }
        drift.push(name);
        if !check {
            fs::create_dir_all(&directory)?;
            fs::write(path, text)?;
        }
    }
    if check && !drift.is_empty() {
        return Err(format!(
            "generated files differ from schemas/ops: {} (run cargo xtask gen)",
            drift.join(", ")
        )
        .into());
    }
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<_> = env::args().skip(1).collect();
    if args != ["gen"] && args != ["gen", "--check"] {
        eprintln!("usage: cargo xtask gen [--check]");
        return ExitCode::from(2);
    }
    match generate(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../..")
            .as_path(),
        args.len() == 2,
    ) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{error}");
            ExitCode::FAILURE
        }
    }
}
