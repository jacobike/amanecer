// SPDX-License-Identifier: GPL-3.0-or-later
#![forbid(unsafe_code)]

mod pages;

use amanecer_model::Error;
use amanecer_ops::{case::client_operation, jobs, schema, VERSION};
use serde_json::{json, Value};
use std::{
    io::{self, BufRead, Read, Write},
    path::{Path, PathBuf},
};

const TOOLS: &str = include_str!("../../../../generated/mcp-tools.json");
const LEGACY: [&str; 2] = ["2025-11-25", "2025-06-18"];
const PV: &str = "io.modelcontextprotocol/protocolVersion";
const CC: &str = "io.modelcontextprotocol/clientCapabilities";
const INFO: &str = "io.modelcontextprotocol/serverInfo";
const MAX_LINE: usize = 4 << 20;
const INSTRUCTIONS: &str = "amanecer recovers data from damaged or deleted containers and file systems. Start with probe on an image, then plan with a goal, then run the proposed steps one by one. Inputs are only read. Steps that need a key or a large write wait for a person to approve them at a terminal.";

struct RpcError(i32, String, Option<Value>);

impl RpcError {
    fn invalid(message: impl Into<String>) -> Self {
        Self(-32602, message.into(), None)
    }

    fn response(self, id: &Value) -> Value {
        let Self(code, message, data) = self;
        let mut error = json!({"code":code,"message":message});
        if let Some(data) = data {
            error["data"] = data;
        }
        json!({"jsonrpc":"2.0","id":id,"error":error})
    }
}

pub type ToolOutcome = (Value, Option<Value>, Option<Value>);
type ToolRun = dyn FnMut(&Path, &str, Value) -> Result<ToolOutcome, Error>;

struct Server {
    case: PathBuf,
    response_limit: usize,
    protocol: String,
    legacy: Option<&'static str>,
    definitions: Vec<Value>,
    tools: Vec<Value>,
    info: Value,
}

impl Server {
    fn new(case: &Path, response_limit: usize, allow_writes: bool) -> io::Result<Self> {
        let case = std::path::absolute(case)?;
        std::fs::create_dir_all(&case)?;
        let mut generated: Value = serde_json::from_str(TOOLS).map_err(io::Error::other)?;
        let definitions = generated["tools"]
            .take()
            .as_array()
            .cloned()
            .ok_or_else(|| io::Error::other("missing generated MCP definitions"))?;
        let protocol = generated["protocolVersion"]
            .as_str()
            .ok_or_else(|| io::Error::other("missing generated MCP protocol version"))?
            .to_owned();
        let tools = definitions
            .iter()
            .filter_map(|tool| {
                let name = tool["name"].as_str()?;
                if !matches!(name, "result.page" | "run" | "job.status")
                    && client_operation(name).is_none()
                    && !(allow_writes && jobs::native_command(name).is_some())
                {
                    return None;
                }
                Some(tool.clone())
            })
            .collect();
        Ok(Self {
            case,
            response_limit: response_limit.max(1024),
            protocol,
            legacy: None,
            definitions,
            tools,
            info: json!({"name":"amanecer","version":VERSION}),
        })
    }

    fn handle(&mut self, data: &[u8], run: &mut ToolRun) -> Option<Value> {
        let request = match parse(data) {
            Ok(request) => request,
            Err(error) => return Some(error.response(&Value::Null)),
        };
        let method = request["method"].as_str()?;
        let id = request.get("id");
        if method.starts_with("notifications/") {
            return id.map(|id| json!({"jsonrpc":"2.0","id":id,"result":null}));
        }
        let id = id?;
        match self.dispatch(method, &request["params"], run) {
            Ok(result) => Some(json!({"jsonrpc":"2.0","id":id,"result":result})),
            Err(error) => Some(error.response(id)),
        }
    }

    fn dispatch(
        &mut self,
        method: &str,
        params: &Value,
        run: &mut ToolRun,
    ) -> Result<Value, RpcError> {
        let capabilities = || json!({"tools":{"listChanged":false}});
        if method == "initialize" {
            let version = LEGACY
                .into_iter()
                .find(|version| Some(*version) == params["protocolVersion"].as_str())
                .unwrap_or(LEGACY[0]);
            self.legacy = Some(version);
            return Ok(
                json!({"protocolVersion":version,"capabilities":capabilities(),
                            "serverInfo":self.info,"instructions":INSTRUCTIONS}),
            );
        }
        let versions = || json!([self.protocol, LEGACY[0], LEGACY[1]]);
        let modern = if let Some(version) = params["_meta"].get(PV) {
            if version != &self.protocol {
                return Err(RpcError(
                    -32022,
                    "Unsupported protocol version".into(),
                    Some(json!({"supported":versions(),"requested":version})),
                ));
            }
            if !params["_meta"][CC].is_object() {
                return Err(RpcError::invalid(format!("_meta['{CC}'] is required")));
            }
            true
        } else if self.legacy.is_some() {
            false
        } else {
            return Err(RpcError::invalid(format!("_meta['{PV}'] is required (this server speaks {}; legacy clients send initialize first)",self.protocol)));
        };
        let mut result = match method {
            "server/discover" => {
                json!({"supportedVersions":versions(),"capabilities":capabilities(),
                                       "instructions":INSTRUCTIONS})
            }
            "ping" => json!({}),
            "tools/list" => self.list(&params["cursor"])?,
            "tools/call" => self.call(params, run)?,
            _ => {
                return Err(RpcError(
                    -32601,
                    format!("method not found: {method}"),
                    None,
                ))
            }
        };
        if modern {
            result["resultType"] = json!("complete");
            result["_meta"] = json!({INFO:self.info});
        }
        Ok(result)
    }

    fn list(&self, cursor: &Value) -> Result<Value, RpcError> {
        let offset = if cursor.is_null() {
            0
        } else {
            cursor
                .as_str()
                .and_then(|cursor| cursor.strip_prefix('t'))
                .filter(|digits| {
                    (1..=6).contains(&digits.len()) && digits.bytes().all(|b| b.is_ascii_digit())
                })
                .and_then(|digits| digits.parse::<usize>().ok())
                .ok_or_else(|| RpcError::invalid("invalid cursor"))?
        };
        let mut result =
            json!({"tools":self.tools.iter().skip(offset).take(50).collect::<Vec<_>>()});
        if offset + 50 < self.tools.len() {
            result["nextCursor"] = json!(format!("t{}", offset + 50));
        }
        Ok(result)
    }

    fn call(&self, params: &Value, run: &mut ToolRun) -> Result<Value, RpcError> {
        let Some(name) = params["name"].as_str() else {
            return Err(RpcError::invalid("Unknown tool: None"));
        };
        let Some(tool) = self.tools.iter().find(|tool| tool["name"] == name) else {
            let suffix = if self.definitions.iter().any(|tool| {
                tool["name"] == name
                    && !matches!(
                        tool["_meta"]["amanecer/effects"]["writes"].as_str(),
                        Some("none" | "case_dir")
                    )
            }) {
                " (it writes output files; write approvals are unavailable in the Rust preview)"
            } else {
                ""
            };
            return Err(RpcError::invalid(format!("Unknown tool: {name}{suffix}")));
        };
        let args = match &params["arguments"] {
            Value::Null => json!({}),
            args if args.is_object() => args.clone(),
            _ => return Err(RpcError::invalid("arguments must be an object")),
        };
        if name == "result.page" {
            if let Some(cursor) = args["cursor"]
                .as_str()
                .filter(|_| args.as_object().is_some_and(|args| args.len() == 1))
            {
                return Ok(pages::page(&self.case, cursor, self.response_limit)
                    .unwrap_or_else(|error| tool_error(&error.to_string())));
            }
            return Ok(tool_error("invalid arguments: cursor is required"));
        }
        let errors = schema::validate(&args, &tool["inputSchema"]);
        if !errors.is_empty() {
            return Ok(tool_error(&format!(
                "invalid arguments: {}",
                errors.into_iter().take(5).collect::<Vec<_>>().join("; ")
            )));
        }
        match run(&self.case, name, args) {
            Ok((envelope, step, job)) => {
                let error = (!envelope.is_null() && envelope["ok"] != true)
                    || step.as_ref().is_some_and(|step| {
                        step["exit_code"].as_u64().is_some_and(|code| code != 0)
                    });
                let result = json!({"envelope":envelope,"step":step,"job":job});
                Ok(
                    pages::result(&self.case, result, self.response_limit, error)
                        .unwrap_or_else(|error| tool_error(&error.to_string())),
                )
            }
            Err(error) => Ok(tool_error(&error.message)),
        }
    }
}

fn parse(data: &[u8]) -> Result<Value, RpcError> {
    let invalid = |message: &str| RpcError(-32600, message.into(), None);
    let text = str::from_utf8(data).map_err(|_| RpcError(-32700, "not UTF-8".into(), None))?;
    let request: Value =
        serde_json::from_str(text).map_err(|_| RpcError(-32700, "parse error".into(), None))?;
    if !request.is_object() {
        return Err(invalid(
            "a message must be a JSON object (batches are not supported)",
        ));
    }
    if request["jsonrpc"] != "2.0" {
        return Err(invalid("jsonrpc must be \"2.0\""));
    }
    if let Some(method) = request.get("method") {
        if !method.is_string() {
            return Err(invalid("method must be a string"));
        }
        if request.get("id").is_some_and(|id| {
            !(id.is_string()
                || id
                    .as_number()
                    .is_some_and(|n| !n.to_string().contains(['.', 'e', 'E'])))
        }) {
            return Err(invalid("id must be a string or an integer"));
        }
        if request
            .get("params")
            .is_some_and(|params| !params.is_object())
        {
            return Err(invalid("params must be an object"));
        }
    } else if request.get("result").is_none() && request.get("error").is_none() {
        return Err(invalid("neither a request nor a response"));
    }
    Ok(request)
}

fn tool_error(message: &str) -> Value {
    tool_result(
        message,
        json!({"envelope":null,"step":null,"job":null,"truncated":false,
                                "total_bytes":0,"next_cursor":null,"text_chunk":message}),
        true,
    )
}

fn tool_result(text: &str, structured: Value, is_error: bool) -> Value {
    json!({"content":[{"type":"text","text":text}],"structuredContent":structured,"isError":is_error})
}

pub fn serve(
    case: &Path,
    response_limit: usize,
    allow_writes: bool,
    mut input: impl BufRead,
    mut output: impl Write,
    mut run: impl FnMut(&Path, &str, Value) -> Result<ToolOutcome, Error> + 'static,
) -> io::Result<()> {
    let mut server = Server::new(case, response_limit, allow_writes)?;
    let mut line = Vec::new();
    loop {
        line.clear();
        // Allow the CRLF delimiter outside the same payload budget used by Python.
        if (&mut input)
            .take((MAX_LINE + 3) as u64)
            .read_until(b'\n', &mut line)?
            == 0
        {
            return Ok(());
        }
        let had_delimiter = line.ends_with(b"\n");
        while matches!(line.last(), Some(b'\r' | b'\n')) {
            line.pop();
        }
        let oversized = line.len() > MAX_LINE || (!had_delimiter && !input.fill_buf()?.is_empty());
        let reply = if oversized {
            if !had_delimiter {
                input.skip_until(b'\n')?;
            }
            Some(RpcError(-32700, "message too long".into(), None).response(&Value::Null))
        } else if line.iter().all(u8::is_ascii_whitespace) {
            None
        } else {
            server.handle(&line, &mut run)
        };
        if let Some(reply) = reply {
            serde_json::to_writer(&mut output, &reply).map_err(io::Error::other)?;
            output.write_all(b"\n")?;
            output.flush()?;
        }
    }
}
