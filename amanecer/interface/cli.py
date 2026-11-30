"""Commands of the interface layer: probe, capabilities, plan, run, job status, replay, approve,
evidence register, call, mcp, adapter list/check/run, tools list/check/install/stale/refresh."""
from __future__ import annotations

import io
import json
import os
import sys


def _out(a, result, text=None, code=0):
    a._result = result
    if not getattr(a, "json", False) and text != "":
        print(text if text is not None else json.dumps(result, indent=2, sort_keys=True, default=str))
    return code


def _case(a):
    c = getattr(a, "case", None) or os.environ.get("AMANECER_CASE")
    if not c:
        raise ValueError("give --case DIR (or set AMANECER_CASE): the folder for the step log, "
                         "approvals and jobs, outside the evidence")
    return c


def cmd_probe(a):
    from ..core.errors import require_data
    from ..core.image import Image
    from .probe import human, probe
    with Image(a.image, a.image_format) as img:
        require_data(img)
    r = probe(a.image, a.image_format, containers=not a.quick)
    return _out(a, r, human(r))


def cmd_capabilities(a):
    from .toolsdb import capabilities
    r = capabilities(a.image, a.image_format, a.include_reference)
    t = [f"native: {c['op']}  {c['operation']} {c['format']} ({c.get('damage', '')})" for c in r["native"]]
    t += [f"{c['tier']}: {c['tool']}  {c['operation']} {c['format']} ({c.get('damage') or ''})"
          + ("" if c["adapter_installed"] is None else "  installed" if c["adapter_installed"] else "  not installed")
          for c in r["external"]]
    if r["formats"] is not None:
        t.insert(0, "layers: " + ", ".join(r["formats"]))
    return _out(a, r, "\n".join(t))


def cmd_plan(a):
    from .plan import human, plan
    goal = a.goal
    if a.goal_file:
        with open(a.goal_file, encoding="utf-8") as f:
            goal = json.load(f)
    if goal is None:
        raise ValueError("give a goal (text) or --goal-file")
    src = a.source if not a.source or len(a.source) > 1 else a.source[0]
    r = plan(goal, src, a.into)
    return _out(a, r, human(r))


def _load_step(arg):
    if arg == "-":
        return json.load(sys.stdin)
    if os.path.isfile(arg):
        with open(arg, encoding="utf-8") as f:
            return json.load(f)
    return json.loads(arg)


def cmd_run(a):
    from . import steps
    case = _case(a)
    step = _load_step(a.step)
    if isinstance(step, dict) and "steps" in step:        # a whole plan: pick one step
        if not a.step_id:
            raise ValueError("this is a plan: give --step-id to choose the step to run")
        step = next((s for s in step["steps"] if s["step_id"] == a.step_id), None)
        if step is None:
            raise ValueError(f"no step {a.step_id} in the plan")
    step = {k: step[k] for k in ("step_id", "op", "params") if k in step}
    if a.background:
        r = steps.start_job(step, case, timeout=a.timeout)
        return _out(a, r, f"job {r['job_id']} started; poll: {r['poll']}")
    r = steps.run_step(step, case, client=True, timeout=a.timeout, job_id=a.job_id)
    text = r.get("message") or f"{r['step_id']}: {r['status']} (exit {r['exit_code']})" + (
        f"; step log entry {r['seq']} {r['log_entry_sha256']}" if r.get("seq") is not None else "")
    return _out(a, r, text, 0 if r["exit_code"] == 0 else 1 if r.get("status") == "failed" else 2)


def cmd_job(a):
    from . import steps
    r = steps.job_status(_case(a), a.job_id)
    return _out(a, r, f"{r['job_id']}: {r.get('state')}")


def cmd_replay(a):
    from . import steps
    r = steps.replay(a.log_file, a.into, a.timeout)
    t = [f"chain: {'ok' if not r['chain_errors'] else '; '.join(r['chain_errors'])}"]
    t += [f"{s['seq']:4d} {s['op']}: {'match' if s['match'] else 'DIFFERS: ' + '; '.join(s['differences'])}"
          for s in r["steps"]]
    t.append("replay verified" if r["verified"] else "replay found differences")
    return _out(a, r, "\n".join(t), 0 if r["verified"] else 1)


def cmd_approve(a):
    from . import steps
    if getattr(a, "json", False):
        raise ValueError("approve is interactive only (no --json)")
    rec = steps.approve(_case(a), a.step_id)
    print(f"approved {rec['step_id']} ({', '.join(rec['approvals'])})")
    return 0


def cmd_evidence(a):
    from . import steps
    r = steps.register_evidence(_case(a), a.path)
    return _out(a, r, f"{r['id']}  {r['path']}  sha256 {r['sha256']}")


def cmd_call(a):
    """`call OP PARAMS_JSON`: one operation from a JSON object of parameters (the UTCP form)."""
    import ast
    from . import registry, steps
    try:
        params = json.loads(a.params)
    except ValueError:
        try:
            params = ast.literal_eval(a.params)
        except (ValueError, SyntaxError):
            raise ValueError("PARAMS must be a JSON object") from None
    if not isinstance(params, dict):
        raise ValueError("PARAMS must be a JSON object")
    d = registry.get(a.op)
    if not d["expose"]["utcp"]:
        raise ValueError(f"{a.op} is not offered to automation clients")
    case = a.case or os.environ.get("AMANECER_CASE")
    if not case:
        raise ValueError("give --case DIR (or set AMANECER_CASE)")
    params = {k: steps.resolve_evidence(case, v) for k, v in params.items()}
    if d.get("steppable", True):
        r = steps.run_step(dict(op=a.op, params=params), case, client=True, timeout=a.timeout)
        env = r.get("result") or {}
        res = dict(step=r, result=env.get("result"))
        return _out(a, res, json.dumps(res, indent=2, sort_keys=True), 0 if r["exit_code"] == 0 else 1)
    code, env, _ = steps.exec_cli(registry.argv_for(a.op, params), a.timeout, client=True)
    return _out(a, dict(step=None, result=env.get("result")), None, code)


def cmd_mcp(a):
    from . import mcp
    transcript = io.BytesIO() if getattr(a, "json", False) else None
    code = mcp.serve(case=_case(a), allow_writes=a.allow_writes, timeout=a.timeout,
                     max_output_bytes=a.max_output_bytes, stdout=transcript)
    if transcript is not None:
        a._result = {"lines": [line.decode("utf-8") for line in transcript.getvalue().splitlines()]}
    return code


def cmd_adapter(a):
    from . import adapters
    if a.adapter_cmd == "list":
        r = [dict(id=x["id"], catalogue=x.get("catalogue"), summary=x.get("summary"),
                  operations=sorted(x["operations"])) for x in adapters.load_all().values()]
        return _out(a, dict(adapters=r), "\n".join(f"{x['id']:16s} {', '.join(x['operations'])}  {x['summary']}" for x in r))
    if a.adapter_cmd == "check":
        ids = a.ids or sorted(adapters.load_all())
        r = [adapters.check(i) for i in ids]
        t = [f"{c['id']:16s} {'installed' if c['installed'] else 'missing'}  sandbox: {c['sandbox']}  " +
             ", ".join(f"{b['name']} {b['version'] or ''} {b['pin']}" for b in c["binaries"]) for c in r]
        return _out(a, dict(adapters=r), "\n".join(t))
    params = {}
    for kv in a.param or []:
        k, sep, v = kv.partition("=")
        if not sep:
            raise ValueError("--param takes NAME=VALUE")
        params[k] = v
    r = adapters.run(a.id, a.operation, a.input, a.output, params, unsandboxed=a.unsandboxed, timeout=a.timeout,
                     log=(lambda m: None) if getattr(a, "json", False) else print)
    return _out(a, r, "")


def cmd_tools(a):
    from . import toolsdb
    c = a.tools_cmd
    if c == "list":
        r = toolsdb.list_tools(a.tier, a.format, a.operation)
        return _out(a, dict(tools=r), "\n".join(f"{t['id']:40s} {t['tier']:10s} {t['licence']}" for t in r))
    if c == "check":
        r = toolsdb.check(a.ids)
        return _out(a, dict(tools=r), "\n".join(
            f"{t['id']:20s} {t.get('adapter') or '-':16s} " +
            ("catalogued only" if t["installed"] is None else "installed" if t["installed"] else "missing") for t in r))
    if c == "install":
        r = toolsdb.install_command(a.id)
        return _out(a, r, r["suggested"] or "no install recipe in the catalogue")
    if c == "stale":
        r = toolsdb.stale(a.days)
        return _out(a, dict(days=a.days, tools=r), "\n".join(
            f"{t['id']:40s} {t['status']:10s} last commit {t['last_commit'] or 'unknown'}" for t in r))
    r = toolsdb.refresh(offline=not a.online, run=a.run)
    return _out(a, r, "\n".join(r["commands"]) + ("" if a.run else "\n(printed only; add --run to execute)"))


def register(sp):
    from ..core.image import add_image_arg
    p = sp.add_parser("probe", help="detect the layers of an input: format, partitions, encryption, file systems, "
                                    "containers, damage hints")
    add_image_arg(p)
    p.add_argument("--quick", action="store_true", help="skip the container header scan (reads the whole image)")
    p.set_defaults(fn=cmd_probe)

    p = sp.add_parser("capabilities", help="what amanecer and the catalogued tools can do, optionally for one input")
    p.add_argument("--image", help="narrow to the layers found in this input (probed read-only)")
    p.add_argument("--image-format", default="auto", choices=("auto", "raw", "split", "ewf", "aff4", "vdisk"),
                   help="force the input image format")
    p.add_argument("--include-reference", action="store_true", help="also list catalogued tools that are not integrated")
    p.set_defaults(fn=cmd_capabilities)

    p = sp.add_parser("plan", help="turn a goal into proposed steps (executes nothing)")
    p.add_argument("goal", nargs="?", help='free text, e.g. "recover deleted photos", or a JSON object')
    p.add_argument("--goal-file", help="a structured goal as a JSON file")
    p.add_argument("--from", dest="source", action="append", metavar="PATH", help="the input (repeatable)")
    p.add_argument("--into", help="the folder under which each step gets its output")
    p.set_defaults(fn=cmd_plan)

    p = sp.add_parser("run", help="execute one step (from plan) under every invariant, and log it")
    p.add_argument("step", help="step JSON, a file holding it (or a whole plan with --step-id), or - for stdin")
    p.add_argument("--case", help="case folder (step log, manifests, approvals, jobs); default $AMANECER_CASE")
    p.add_argument("--step-id", help="the step to run when STEP is a whole plan")
    p.add_argument("--background", action="store_true", help="start it as a job and return its id at once")
    p.add_argument("--timeout", type=float, help="seconds before the step is stopped")
    p.add_argument("--job-id", help="(internal) the job this run reports to")
    p.set_defaults(fn=cmd_run)

    p = sp.add_parser("job", help="background steps")
    q = p.add_subparsers(dest="job_cmd", required=True)
    s = q.add_parser("status", help="state and result of a background step")
    s.add_argument("job_id")
    s.add_argument("--case", help="case folder; default $AMANECER_CASE")
    s.set_defaults(fn=cmd_job)

    p = sp.add_parser("replay", help="check a step log's hash chain, re-run every step and compare")
    p.add_argument("log_file", metavar="LOG", help="amanecer-steps.jsonl")
    p.add_argument("--into", required=True, help="new or empty folder for the re-run outputs")
    p.add_argument("--timeout", type=float, help="seconds per step")
    p.set_defaults(fn=cmd_replay)

    p = sp.add_parser("approve", help="(a person, at a terminal) approve a step that needs a secret or a large write")
    p.add_argument("step_id", metavar="STEP")
    p.add_argument("--case", help="case folder; default $AMANECER_CASE")
    p.set_defaults(fn=cmd_approve)

    p = sp.add_parser("evidence", help="evidence ids: hash an input once, then refer to it as ev-...")
    q = p.add_subparsers(dest="evidence_cmd", required=True)
    s = q.add_parser("register", help="hash an input and give it an id")
    s.add_argument("path")
    s.add_argument("--case", help="case folder; default $AMANECER_CASE")
    s.set_defaults(fn=cmd_evidence)

    p = sp.add_parser("call", help="run one operation from a JSON object of parameters (UTCP form)")
    p.add_argument("op", help="operation id, e.g. image.info (see schemas/ops)")
    p.add_argument("params", help="JSON object of parameters")
    p.add_argument("--case", help="case folder; default $AMANECER_CASE")
    p.add_argument("--timeout", type=float, help="seconds before the step is stopped")
    p.set_defaults(fn=cmd_call)

    p = sp.add_parser("mcp", help="serve the operations as MCP tools on stdin/stdout (read-only by default)")
    p.add_argument("--case", help="case folder; default $AMANECER_CASE")
    p.add_argument("--allow-writes", action="store_true", help="also offer operations that write output files")
    p.add_argument("--timeout", type=float, default=600.0, help="seconds per tool call (default 600)")
    p.add_argument("--max-output-bytes", type=int, default=65536,
                   help="bytes of result per response; longer results are paged (default 65536)")
    p.set_defaults(fn=cmd_mcp)

    p = sp.add_parser("adapter", help="external tools run sandboxed: list, check, run")
    q = p.add_subparsers(dest="adapter_cmd", required=True)
    s = q.add_parser("list", help="adapter manifests (adapters/*.json)")
    s.set_defaults(fn=cmd_adapter)
    s = q.add_parser("check", help="installed binaries, versions, SHA-256, pins, sandbox")
    s.add_argument("ids", nargs="*")
    s.set_defaults(fn=cmd_adapter)
    s = q.add_parser("run", help="run one adapter operation on an input into a new or empty folder")
    s.add_argument("id")
    s.add_argument("operation")
    s.add_argument("input")
    s.add_argument("output")
    s.add_argument("--param", action="append", metavar="NAME=VALUE", help="a declared, typed parameter")
    s.add_argument("--unsandboxed", action="store_true",
                   help="run without a sandbox when none is available (recorded in the manifest)")
    s.add_argument("--timeout", type=float, help="seconds before the tool is stopped")
    s.set_defaults(fn=cmd_adapter)

    p = sp.add_parser("tools", help="the capability catalogue: list, check, install, stale, refresh")
    q = p.add_subparsers(dest="tools_cmd", required=True)
    s = q.add_parser("list", help="catalogued tools")
    s.add_argument("--tier", choices=("absorbed", "adapter", "reference", "absorb-candidate"))
    s.add_argument("--format", help="capability format prefix, e.g. fs/ntfs")
    s.add_argument("--operation", help="capability operation, e.g. carve")
    s.set_defaults(fn=cmd_tools)
    s = q.add_parser("check", help="which adapter tools are installed")
    s.add_argument("ids", nargs="*")
    s.set_defaults(fn=cmd_tools)
    s = q.add_parser("install", help="print the install command for a tool (never runs it)")
    s.add_argument("id")
    s.set_defaults(fn=cmd_tools)
    s = q.add_parser("stale", help="integrated tools whose upstream looks unmaintained")
    s.add_argument("--days", type=int, default=365, help="no commit for this many days (default 365)")
    s.set_defaults(fn=cmd_tools)
    s = q.add_parser("refresh", help="print (or --run) the catalogue enrichment scripts")
    s.add_argument("--run", action="store_true", help="execute them")
    s.add_argument("--online", action="store_true", help="let enrich.py query the public APIs")
    s.set_defaults(fn=cmd_tools)
