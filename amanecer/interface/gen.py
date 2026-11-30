"""Generate the MCP tool list and the UTCP manual from schemas/ops (the single definition).

  python -m amanecer.interface.gen           # rewrite generated/mcp-tools.json and generated/utcp-manual.json
  python -m amanecer.interface.gen --check   # exit 1 if the checked-in files differ (CI and tests)

MCP: specification revision 2026-07-28 (modelcontextprotocol.io/specification/2026-07-28; tools,
`inputSchema`, `outputSchema`, `structuredContent`, `annotations`, `server/discover`), with the
legacy `initialize` handshake of 2025-11-25 also answered (a dual-era server).
UTCP: specification v1.0 (github.com/universal-tool-calling-protocol/utcp-specification); manual
fields `manual_version`, `utcp_version`, `tools[]` with `name`, `description`, `inputs`, `outputs`,
`tags`, `tool_call_template`; the CLI call template of the `utcp-cli` plugin (python-utcp,
plugins/communication_protocols/cli): `call_template_type: "cli"`, `commands[]` of
{`command`, `append_to_final_output`}, `env_vars`, `working_dir`, placeholders UTCP_ARG_<name>_UTCP_END.
"""
from __future__ import annotations

import copy
import json
import os
import sys

from . import registry

MCP_PROTOCOL = "2026-07-28"
MCP_LEGACY = ("2025-11-25", "2025-06-18")
UTCP_VERSION = "1.0.1"
MANUAL_VERSION = "0.2.0-alpha.0"  # version of the command manual, shared with the Rust generator
GEN_DIR = os.path.join(registry.DATA, "generated")
SERVER_SUPPLIED = ("case", "job_id", "log")     # options the server fixes; a client can't set them


def _strip(d: dict) -> dict:
    s = copy.deepcopy(d["input"])
    for k in SERVER_SUPPLIED:
        if k in d["cli"]["positional"]:
            continue
        s.get("properties", {}).pop(k, None)
        if k in s.get("required", []):
            s["required"].remove(k)
    return s


def mcp_input(d: dict) -> dict:
    s = _strip(d)
    if d.get("steppable") and d["effects"]["long_running"]:
        s["properties"]["background"] = dict(type="boolean", default=False,
                                              description="start as a job and return its id; poll with job.status")
    return s


def mcp_output(d: dict) -> dict:
    return dict(type="object", required=["truncated", "total_bytes"], additionalProperties=False, properties=dict(
        envelope={"anyOf": [{"type": "null"}, d["output"]]},
        step={"type": ["object", "null"], "description": "step id, status and step-log entry for steps that read evidence"},
        job={"type": ["object", "null"], "description": "the background job, when background was set"},
        truncated={"type": "boolean"}, total_bytes={"type": "integer", "minimum": 0},
        next_cursor={"type": ["string", "null"], "description": "pass to result.page for the rest"},
        text_chunk={"type": ["string", "null"], "description": "this page of the serialised result, when truncated"}))


def annotations(d: dict) -> dict:
    w = d["effects"]["writes"]
    return dict(title=d["summary"][:80], readOnlyHint=w == "none", destructiveHint=False,
                idempotentHint=w == "none", openWorldHint=d["effects"]["network"])


PAGE_TOOL = dict(
    name="result.page", title="Next page of a long result",
    description="Return the next page of a tool result that was truncated (pass the next_cursor it gave).",
    inputSchema=dict(type="object", required=["cursor"], additionalProperties=False,
                     properties=dict(cursor=dict(type="string", pattern="^r-[0-9a-f]{16}:[0-9]+$"))),
    outputSchema=dict(type="object", required=["truncated", "total_bytes"], properties=dict(
        truncated={"type": "boolean"}, total_bytes={"type": "integer"}, next_cursor={"type": ["string", "null"]},
        text_chunk={"type": ["string", "null"]})),
    annotations=dict(title="Next page of a long result", readOnlyHint=True, destructiveHint=False,
                     idempotentHint=True, openWorldHint=False))


def _describe(d):
    e = d["effects"]
    bits = [d["summary"].rstrip(".") + "."]
    bits.append("Reads evidence (read-only)." if e["reads_evidence"] else "Does not read evidence.")
    bits.append({"none": "Writes nothing.", "output_file": "Writes one new output file.",
                 "output_dir": "Writes into a new or empty output folder.",
                 "case_dir": "Writes only to the case folder."}[e["writes"]])
    if d["approval"]:
        bits.append("May need a human approval (" + ", ".join(d["approval"]) + ") given at a terminal.")
    if e["long_running"]:
        bits.append("Can be long-running.")
    return " ".join(bits)


def mcp_tools() -> list[dict]:
    tools = []
    for oid, d in sorted(registry.load().items()):
        if not d["expose"]["mcp"]:
            continue
        tools.append(dict(name=oid, title=d["summary"][:80], description=_describe(d), inputSchema=mcp_input(d),
                          outputSchema=mcp_output(d), annotations=annotations(d),
                          _meta={"amanecer/effects": d["effects"], "amanecer/approval": d["approval"]}))
    return tools + [PAGE_TOOL]


def utcp_manual() -> dict:
    tools = []
    for oid, d in sorted(registry.load().items()):
        if not d["expose"]["utcp"]:
            continue
        e = d["effects"]
        tags = ["amanecer", "forensics", "read-only" if e["writes"] == "none" else "writes-" + e["writes"]]
        if e["reads_evidence"]:
            tags.append("reads-evidence")
        if d["approval"]:
            tags.append("may-need-approval")
        tools.append(dict(
            name=oid, description=_describe(d),
            inputs=dict(type="object", required=["params", "case"], additionalProperties=False, properties=dict(
                params=_strip(d),
                case=dict(type="string", description="case folder for the step log, outside the evidence"))),
            outputs=dict(type="object", required=["step", "result"],
                         properties=dict(step={"type": ["object", "null"]}, result=d["output"]["properties"]["result"])),
            tags=tags,
            tool_call_template=dict(
                name="amanecer", call_template_type="cli",
                commands=[dict(command=f"amanecer call {oid} UTCP_ARG_params_UTCP_END "
                                       "--case UTCP_ARG_case_UTCP_END --json", append_to_final_output=True)])))
    return dict(manual_version=MANUAL_VERSION, utcp_version=UTCP_VERSION, tools=tools)


def render() -> dict:
    return {"mcp-tools.json": dict(protocolVersion=MCP_PROTOCOL, tools=mcp_tools()),
            "utcp-manual.json": utcp_manual()}


def dumps(obj) -> str:
    return json.dumps(obj, indent=2, sort_keys=True, ensure_ascii=False) + "\n"


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    check = "--check" in argv
    drift = []
    for name, obj in render().items():
        p = os.path.join(GEN_DIR, name)
        text = dumps(obj)
        cur = None
        if os.path.exists(p):
            with open(p, encoding="utf-8") as f:
                cur = f.read()
        if cur != text:
            drift.append(name)
            if not check:
                os.makedirs(GEN_DIR, exist_ok=True)
                with open(p, "w", encoding="utf-8") as f:
                    f.write(text)
    if check and drift:
        print("generated files differ from schemas/ops: " + ", ".join(drift) +
              " (run python -m amanecer.interface.gen)", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
