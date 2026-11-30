#!/usr/bin/env python3
"""Mutation fuzzer for the interface layer: the MCP JSON-RPC parser and dispatcher, and plan().
Pure Python, no extra packages, nothing executed (tools/call is answered without running a step).

  python3 tests/fuzz/fuzz_interfaces.py [--target jsonrpc|plan|all] [--seconds 60] [--seed 1]

A finding is any exception other than the declared ones (mcp.RpcError from the parser, ValueError
from plan), a dispatcher that returns something that is not a JSON-RPC response, a plan that is not
deterministic, or a plan step whose approvals differ from what the runner computes.
"""
import argparse
import json
import os
import random
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, ROOT)
from amanecer.interface import mcp, plan  # noqa: E402

META = {"io.modelcontextprotocol/protocolVersion": "2026-07-28", "io.modelcontextprotocol/clientCapabilities": {}}
RPC_SEEDS = [
    {"jsonrpc": "2.0", "id": 1, "method": "server/discover", "params": {"_meta": META}},
    {"jsonrpc": "2.0", "id": "a", "method": "tools/list", "params": {"_meta": META, "cursor": "t50"}},
    {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"_meta": META, "name": "plan",
                                                                  "arguments": {"goal": "carve photos"}}},
    {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"_meta": META, "name": "result.page",
                                                                  "arguments": {"cursor": "r-0123456789abcdef:0"}}},
    {"jsonrpc": "2.0", "id": 4, "method": "initialize", "params": {"protocolVersion": "2025-11-25"}},
    {"jsonrpc": "2.0", "method": "notifications/initialized"},
    {"jsonrpc": "2.0", "id": 5, "result": {}},
]
PLAN_SEEDS = ["recover deleted files from the ext4 image", "carve jpeg photos", "rebuild a damaged outlook pst",
              "deleted vhdx on a hyper-v host", "fake capacity usb stick", "bitlocker drive deleted documents",
              '{"want": "carve", "filter": {"types": "pdf"}}', '{"want": "salvage", "from": ["a", "b"]}']
TOKENS = ['"', "\\", "{", "}", "[", "]", ":", ",", "null", "true", "1e999", "-0", "\u0000", "\ud800", "NaN",
          '"_meta"', '"id"', '"method"', '"params"', '"arguments"', "9" * 30, " " * 3]


def mutate_text(R, s: str) -> str:
    b = list(s)
    for _ in range(R.randint(1, 6)):
        op = R.randrange(5)
        i = R.randint(0, len(b))
        if op == 0 and b:
            del b[R.randrange(len(b))]
        elif op == 1:
            b[i:i] = list(R.choice(TOKENS))
        elif op == 2 and b:
            j = R.randrange(len(b))
            b[j] = chr(R.randrange(0x20, 0x7F))
        elif op == 3 and len(b) > 2:
            j = R.randrange(len(b))
            b[j:j] = b[j:j + R.randint(1, 30)]
        else:
            del b[i:]
    return "".join(b)


def mutate_obj(R, o, depth=0):
    if isinstance(o, dict):
        o = dict(o)
        k = R.choice(list(o) + ["x"]) if o else "x"
        o[k] = mutate_obj(R, o.get(k), depth + 1) if depth < 4 and R.random() < 0.7 else R.choice(
            [None, 0, -1, True, "", "t" * 5000, [], {}, 2 ** 70, 1.5, "s-0000000000000000", "ev-0000000000000000"])
        return o
    if isinstance(o, list):
        return [mutate_obj(R, x, depth + 1) for x in o] + ([None] if R.random() < 0.3 else [])
    return R.choice([None, 0, "", "x", {}, [], True, "{input}", "-rf", "../../etc"])


class Finding(Exception):
    pass


def target_jsonrpc(R, srv):
    seed = R.choice(RPC_SEEDS)
    line = mutate_text(R, json.dumps(seed)) if R.random() < 0.5 else json.dumps(mutate_obj(R, seed))
    try:
        msg = mcp.parse_message(line.encode("utf-8", "surrogatepass"))
    except mcp.RpcError:
        return
    if isinstance(msg.get("params"), dict) and msg.get("method") == "tools/call":
        name = msg["params"].get("name")
        if name not in ("plan", "result.page", "tools.list", "adapter.list"):
            msg["params"]["name"] = "result.page"     # never execute a step while fuzzing
    resp = srv.handle(msg)
    if resp is None:
        if "id" in msg and "method" in msg:
            raise Finding("request without a response")
        return
    json.dumps(resp)
    if resp.get("jsonrpc") != "2.0" or ("result" in resp) == ("error" in resp):
        raise Finding(f"malformed response {resp!r:.200}")
    if "error" in resp and resp["error"]["code"] == mcp.INTERNAL:
        raise Finding(f"internal error: {resp['error']['message']}")


def target_plan(R, _srv):
    seed = R.choice(PLAN_SEEDS)
    if seed.startswith("{") and R.random() < 0.5:
        goal = mutate_obj(R, json.loads(seed))
    else:
        goal = mutate_text(R, seed)
    src, into = R.choice([None, "/nonexistent/img", ["a", "b"]]), R.choice([None, "/nonexistent/out"])
    try:
        a = plan.plan(goal, src, into)
    except ValueError:
        return
    if json.dumps(a, sort_keys=True) != json.dumps(plan.plan(goal, src, into), sort_keys=True):
        raise Finding("plan is not deterministic")
    for s in a["steps"]:
        if s["step_id"] != plan.step_id(s["op"], s["params"]):
            raise Finding("step id does not match the step")
        if plan.needs(s["op"], s["params"])[0] != s["approvals_needed"]:
            raise Finding("approvals differ from the runner's")


TARGETS = {"jsonrpc": target_jsonrpc, "plan": target_plan}


def fuzz(names, seconds=10.0, seed=1, iterations=None):
    R = random.Random(seed)
    case = tempfile.mkdtemp(prefix="amanecer-fuzz-if-")
    srv = mcp.Server(case)
    found, n, t_end = [], 0, time.time() + seconds
    while (iterations is None and time.time() < t_end) or (iterations is not None and n < iterations):
        name = R.choice(names)
        state = R.getstate()
        try:
            TARGETS[name](R, srv)
        except Finding as e:
            found.append((name, str(e), state))
        except (RecursionError, MemoryError) as e:
            found.append((name, f"{type(e).__name__}", state))
        except Exception as e:  # noqa: BLE001 - anything undeclared is a finding
            found.append((name, f"{type(e).__name__}: {e}", state))
        n += 1
    return n, found


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--target", default="all", choices=["all", *TARGETS])
    ap.add_argument("--seconds", type=float, default=60)
    ap.add_argument("--seed", type=int, default=1)
    a = ap.parse_args()
    names = list(TARGETS) if a.target == "all" else [a.target]
    n, found = fuzz(names, a.seconds, a.seed)
    print(f"{n} inputs, {len(found)} findings")
    seen = set()
    for name, msg, _ in found:
        if (name, msg[:80]) not in seen:
            seen.add((name, msg[:80]))
            print(f"FINDING {name}: {msg}")
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
