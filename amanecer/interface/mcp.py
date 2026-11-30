"""`amanecer mcp`: a Model Context Protocol server on stdin/stdout, implemented directly (JSON-RPC 2.0,
one message per line, no extra packages).

Protocol: revision 2026-07-28 (every request carries `_meta["io.modelcontextprotocol/protocolVersion"]`
and `clientCapabilities`; `server/discover`; results carry `resultType`). A legacy client that opens
with `initialize` (2025-11-25 or 2025-06-18) is served under that revision for the life of the process.

Tools come from generated/mcp-tools.json (generated from schemas/ops). Safety:
  * read-only by default: tools that write output files are neither listed nor callable unless the
    server was started with --allow-writes;
  * every tool that reads evidence runs as a step: child process, all CLI invariants, run manifest,
    hash-chained step log in the case folder;
  * steps that need a secret or a large write return "approval required"; approvals are made by a
    person at a terminal (`amanecer approve`), never through this channel;
  * per-call timeout; results over --max-output-bytes are paged (truncated flag + result.page);
  * evidence can be registered once (evidence.register) and then passed as its id (ev-...).
"""
from __future__ import annotations

import json
import os
import re
import secrets
import sys

from . import registry, steps
from .gen import GEN_DIR, MCP_LEGACY, MCP_PROTOCOL

MAX_LINE = 4 << 20
PV = "io.modelcontextprotocol/protocolVersion"
CC = "io.modelcontextprotocol/clientCapabilities"

PARSE_ERROR, INVALID_REQUEST, METHOD_NOT_FOUND, INVALID_PARAMS, INTERNAL = -32700, -32600, -32601, -32602, -32603
UNSUPPORTED_VERSION = -32022


class RpcError(Exception):
    def __init__(self, code, message, data=None):
        super().__init__(message)
        self.code, self.message, self.data = code, message, data


def parse_message(line: bytes | str):
    """One JSON-RPC message from one line; RpcError on anything malformed. Fuzzed (tests/fuzz)."""
    if isinstance(line, bytes):
        if len(line) > MAX_LINE:
            raise RpcError(PARSE_ERROR, "message too long")
        try:
            line = line.decode("utf-8")
        except UnicodeDecodeError:
            raise RpcError(PARSE_ERROR, "not UTF-8") from None
    if len(line) > MAX_LINE:
        raise RpcError(PARSE_ERROR, "message too long")
    try:
        msg = json.loads(line, parse_constant=_no_constant)
    except (ValueError, RecursionError):
        raise RpcError(PARSE_ERROR, "parse error") from None
    if not isinstance(msg, dict):
        raise RpcError(INVALID_REQUEST, "a message must be a JSON object (batches are not supported)")
    if msg.get("jsonrpc") != "2.0":
        raise RpcError(INVALID_REQUEST, "jsonrpc must be \"2.0\"")
    if "method" in msg:
        if not isinstance(msg["method"], str):
            raise RpcError(INVALID_REQUEST, "method must be a string")
        if "id" in msg and (msg["id"] is None or isinstance(msg["id"], bool) or not isinstance(msg["id"], (str, int))):
            raise RpcError(INVALID_REQUEST, "id must be a string or an integer")
        if "params" in msg and not isinstance(msg["params"], dict):
            raise RpcError(INVALID_REQUEST, "params must be an object")
    elif "result" not in msg and "error" not in msg:
        raise RpcError(INVALID_REQUEST, "neither a request nor a response")
    return msg


def _no_constant(c):
    raise ValueError(f"{c} is not JSON")


class Server:
    def __init__(self, case: str, allow_writes: bool = False, timeout: float = 600.0,
                 max_output_bytes: int = 65536, tools: list | None = None):
        from .. import __version__
        self.case = os.path.abspath(case)
        os.makedirs(self.case, exist_ok=True)
        self.allow_writes, self.timeout, self.cap = allow_writes, timeout, max(1024, max_output_bytes)
        if tools is None:
            with open(os.path.join(GEN_DIR, "mcp-tools.json"), encoding="utf-8") as f:
                tools = json.load(f)["tools"]
        self.all_tools = tools
        self.tools = [t for t in tools if self._allowed(t)]
        self.legacy = None                  # the negotiated legacy revision after `initialize`
        self.info = dict(name="amanecer", version=__version__)

    def _allowed(self, t):
        if t["name"] == "result.page":
            return True
        w = registry.get(t["name"])["effects"]["writes"]
        return self.allow_writes or w in ("none", "case_dir")

    # -- dispatch --------------------------------------------------------------------------------
    def handle(self, msg: dict):
        """The response object for a request, or None for a notification / response."""
        if "method" not in msg:
            return None
        mid, method, params = msg.get("id"), msg["method"], msg.get("params") or {}
        is_note = "id" not in msg
        try:
            res = self._dispatch(method, params, is_note)
        except RpcError as e:
            if is_note:
                return None
            err = dict(code=e.code, message=e.message)
            if e.data is not None:
                err["data"] = e.data
            return dict(jsonrpc="2.0", id=mid, error=err)
        except Exception as e:  # noqa: BLE001 - never let the server die on one request
            if is_note:
                return None
            return dict(jsonrpc="2.0", id=mid, error=dict(code=INTERNAL, message=f"{type(e).__name__}: {e}"))
        if is_note:
            return None
        return dict(jsonrpc="2.0", id=mid, result=res)

    def _version(self, method, params):
        meta = params.get("_meta") if isinstance(params.get("_meta"), dict) else {}
        if PV in meta:
            v = meta[PV]
            if v != MCP_PROTOCOL:
                raise RpcError(UNSUPPORTED_VERSION, "Unsupported protocol version",
                               dict(supported=[MCP_PROTOCOL, *MCP_LEGACY], requested=v))
            if not isinstance(meta.get(CC), dict):
                raise RpcError(INVALID_PARAMS, f"_meta[{CC!r}] is required")
            return MCP_PROTOCOL
        if self.legacy:
            return self.legacy
        raise RpcError(INVALID_PARAMS, f"_meta[{PV!r}] is required (this server speaks {MCP_PROTOCOL}; "
                                       f"legacy clients send initialize first)")

    def _dispatch(self, method, params, is_note):
        if method == "initialize":
            want = params.get("protocolVersion")
            self.legacy = want if want in MCP_LEGACY else MCP_LEGACY[0]
            return dict(protocolVersion=self.legacy, capabilities=dict(tools=dict(listChanged=False)),
                        serverInfo=self.info, instructions=INSTRUCTIONS)
        if method.startswith("notifications/"):
            return None
        version = self._version(method, params)
        modern = version == MCP_PROTOCOL
        if method == "server/discover":
            r = dict(supportedVersions=[MCP_PROTOCOL, *MCP_LEGACY], capabilities=dict(tools=dict(listChanged=False)),
                     instructions=INSTRUCTIONS)
        elif method == "ping":
            r = {}
        elif method == "tools/list":
            r = self._list(params)
        elif method == "tools/call":
            r = self._call(params)
        else:
            raise RpcError(METHOD_NOT_FOUND, f"method not found: {method}")
        if modern:
            r = dict(r, resultType="complete")
            r["_meta"] = {"io.modelcontextprotocol/serverInfo": self.info}
        return r

    def _list(self, params, page=50):
        cur = params.get("cursor")
        start = 0
        if cur is not None:
            if not (isinstance(cur, str) and re.fullmatch(r"t[0-9]{1,6}", cur)):
                raise RpcError(INVALID_PARAMS, "invalid cursor")
            start = int(cur[1:])
        tools = self.tools[start:start + page]
        r = dict(tools=tools)
        if start + page < len(self.tools):
            r["nextCursor"] = f"t{start + page}"
        return r

    # -- tools/call ------------------------------------------------------------------------------
    def _call(self, params):
        name, args = params.get("name"), params.get("arguments") or {}
        tool = next((t for t in self.tools if t["name"] == name), None)
        if tool is None:
            hidden = any(t["name"] == name for t in self.all_tools)
            raise RpcError(INVALID_PARAMS, f"Unknown tool: {name}" + (
                " (it writes output files; the server is read-only unless started with --allow-writes)"
                if hidden else ""))
        if not isinstance(args, dict):
            raise RpcError(INVALID_PARAMS, "arguments must be an object")
        errs = registry.validate(args, tool["inputSchema"])
        if errs:
            return _tool_error("invalid arguments: " + "; ".join(errs[:5]))
        try:
            if name == "result.page":
                return self._page(args["cursor"])
            return self._run(name, args)
        except (ValueError, OSError) as e:
            return _tool_error(str(e))

    def _run(self, name, args):
        d = registry.get(name)
        args = dict(args)
        background = bool(args.pop("background", False))
        args = {k: steps.resolve_evidence(self.case, v) for k, v in args.items()}
        if name == "run":
            step = json.loads(args["step"]) if isinstance(args.get("step"), str) else None
            if not isinstance(step, dict):
                raise ValueError("step must be a JSON object (from plan)")
            step = {k: step[k] for k in ("step_id", "op", "params") if k in step}
            inner = registry.get(step.get("op", ""))
            if not inner["expose"]["mcp"] or not inner.get("steppable"):
                raise ValueError(f"{step.get('op')} can't be run by a client")
            if inner["effects"]["writes"] not in ("none", "case_dir") and not self.allow_writes:
                raise ValueError("this step writes output files; the server is read-only unless started with "
                                 "--allow-writes")
            step["params"] = {k: steps.resolve_evidence(self.case, v) for k, v in step.get("params", {}).items()}
            background = background or bool(args.get("background"))
            return self._step(step, background)
        if d.get("steppable"):
            return self._step(dict(op=name, params=args), background)
        if "case" in d["input"]["properties"]:
            args["case"] = self.case
        code, env, _ = steps.exec_cli(registry.argv_for(name, args), self.timeout, client=True)
        return self._result(dict(envelope=env, step=None, job=None), not env.get("ok"))

    def _step(self, step, background):
        if background:
            job = steps.start_job(step, self.case, client=True, timeout=self.timeout)
            return self._result(dict(envelope=None, step=None, job=job), False)
        r = steps.run_step(step, self.case, client=True, timeout=self.timeout)
        env = r.pop("result", None)
        return self._result(dict(envelope=env, step=r, job=None), r["exit_code"] != 0)

    def _result(self, sc, is_error):
        text = json.dumps(sc, sort_keys=True, ensure_ascii=False, default=str)
        b = text.encode("utf-8")
        sc = dict(sc, truncated=False, total_bytes=len(b), next_cursor=None, text_chunk=None)
        if len(b) <= self.cap:
            return dict(content=[dict(type="text", text=text)], structuredContent=sc, isError=is_error)
        rid = "r-" + secrets.token_hex(8)
        d = os.path.join(self.case, "results")
        os.makedirs(d, exist_ok=True)
        with open(os.path.join(d, rid + ".json"), "xb") as f:
            f.write(b)
        page = self._page(f"{rid}:0")
        page["structuredContent"].update(step=sc.get("step") if len(json.dumps(sc.get("step"))) < 4096 else None,
                                         envelope=None, job=sc.get("job"))
        page["isError"] = is_error
        return page

    def _page(self, cursor):
        rid, _, off = cursor.partition(":")
        if not re.fullmatch(r"r-[0-9a-f]{16}", rid) or not off.isdigit():
            raise ValueError("invalid cursor")
        try:
            with open(os.path.join(self.case, "results", rid + ".json"), "rb") as f:
                b = f.read()
        except OSError:
            raise ValueError("unknown or expired cursor") from None
        off = int(off)
        end = min(len(b), off + self.cap)
        while end < len(b) and (b[end] & 0xC0) == 0x80:     # don't split a UTF-8 sequence
            end -= 1
        chunk = b[off:end].decode("utf-8", "replace")
        nxt = f"{rid}:{end}" if end < len(b) else None
        sc = dict(truncated=nxt is not None, total_bytes=len(b), next_cursor=nxt, text_chunk=chunk)
        return dict(content=[dict(type="text", text=chunk)], structuredContent=sc, isError=False)


def _tool_error(msg):
    sc = dict(envelope=None, step=None, job=None, truncated=False, total_bytes=0, next_cursor=None, text_chunk=msg)
    return dict(content=[dict(type="text", text=msg)], structuredContent=sc, isError=True)


INSTRUCTIONS = ("amanecer recovers data from damaged or deleted containers and file systems. Start with probe on "
                "an image, then plan with a goal, then run the proposed steps one by one. Inputs are only read. "
                "Steps that need a key or a large write wait for a person to approve them at a terminal.")


def serve(case: str, allow_writes=False, timeout=600.0, max_output_bytes=65536, stdin=None, stdout=None) -> int:
    srv = Server(case, allow_writes, timeout, max_output_bytes)
    inp = stdin or sys.stdin.buffer
    out = stdout or sys.stdout.buffer
    for line in inp:
        if not line.strip():
            continue
        try:
            msg = parse_message(line.rstrip(b"\r\n") if isinstance(line, bytes) else line.rstrip("\r\n"))
            resp = srv.handle(msg)
        except RpcError as e:
            resp = dict(jsonrpc="2.0", id=None, error=dict(code=e.code, message=e.message))
        if resp is not None:
            data = json.dumps(resp, ensure_ascii=False, separators=(",", ":"), default=str).encode("utf-8") + b"\n"
            out.write(data)
            out.flush()
    return 0
