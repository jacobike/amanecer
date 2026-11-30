"""run(step), the hash-chained step log, replay, approvals, background jobs and evidence ids.

A case folder holds everything the interface layer itself writes (never next to the evidence):

  CASE/amanecer-steps.jsonl     one entry per executed step, hash-chained (prev_sha256 / entry_sha256)
  CASE/manifests/NNNN-ID.json   the run manifest of each step (amanecer-run.json format)
  CASE/pending/ID.json          steps waiting for a human approval
  CASE/approvals/ID.json        approvals, written only by `amanecer approve` on a terminal
  CASE/jobs/JOB.json            status of background steps (poll with `amanecer job status`)
  CASE/evidence.json            evidence ids: each input hashed once, then referenced as ev-...
  CASE/results/ID.json          full results the MCP server returned in pages

A step runs the ordinary command line (`python -m amanecer ... --json`) in a child process, so every
invariant of the CLI applies unchanged: read-only inputs, new-or-empty outputs outside the evidence,
run manifest with hashes, output safety.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import subprocess
import sys
import time

STEPLOG = "amanecer-steps.jsonl"
CLIENT_ENV = "AMANECER_CLIENT_CHANNEL"     # set for every child started on behalf of a client
GENESIS = "0" * 64


def canonical(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def _mk(case: str, *sub) -> str:
    d = os.path.join(case, *sub)
    os.makedirs(d, exist_ok=True)
    return d


def _write_new(path: str, obj) -> None:
    with open(path, "x", encoding="utf-8") as f:
        f.write(json.dumps(obj, sort_keys=True, indent=2, ensure_ascii=False) + "\n")


def _replace(path: str, obj) -> None:
    tmp = f"{path}.{os.getpid()}.tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write(json.dumps(obj, sort_keys=True, indent=2, ensure_ascii=False) + "\n")
    os.replace(tmp, path)


def check_case(case: str, inputs: list[str]) -> str:
    """The case folder is written to, so it must not be, contain or lie inside an input."""
    from ..core.safepath import refuse_overlap
    case = os.path.abspath(case)
    refuse_overlap(case, [i for i in inputs if isinstance(i, str) and os.path.exists(i)])
    os.makedirs(case, exist_ok=True)
    return case


# -- step validation ---------------------------------------------------------------------------------

STEP_SCHEMA = {
    "type": "object", "required": ["op", "params"],
    "properties": {"step_id": {"type": "string", "pattern": "^s-[0-9a-f]{16}$"}, "op": {"type": "string"},
                   "params": {"type": "object"}},
}

_PLACEHOLDER = re.compile(r"\{[a-z_]+\}")


def checked_step(step: dict) -> dict:
    from . import plan, registry
    errs = registry.validate(step, STEP_SCHEMA)
    if errs:
        raise ValueError("invalid step: " + "; ".join(errs))
    op, params = step["op"], step["params"]
    d = registry.get(op)
    if not d.get("steppable", True):
        raise ValueError(f"{op} can't run as a step")
    for v in params.values():
        for x in (v if isinstance(v, list) else [v]):
            if isinstance(x, str) and _PLACEHOLDER.search(x):
                raise ValueError(f"step parameter still holds a placeholder: {x!r}")
    errs = registry.validate(params, d["input"])
    if errs:
        raise ValueError(f"{op}: invalid parameters: " + "; ".join(errs[:5]))
    sid = plan.step_id(op, {k: v for k, v in sorted(params.items()) if v is not None})
    if step.get("step_id") not in (None, sid):
        raise ValueError(f"step_id {step['step_id']} does not match its operation and parameters ({sid})")
    return dict(step_id=sid, op=op, params={k: v for k, v in sorted(params.items()) if v is not None})


def _inputs(op: dict, params: dict) -> list[str]:
    names = op.get("evidence_params", [])
    out = []
    for n in names:
        v = params.get(n)
        out += v if isinstance(v, list) else [v] if v else []
    return out


# -- approvals ---------------------------------------------------------------------------------------

def step_sha(step: dict) -> str:
    return sha(canonical(dict(op=step["op"], params=step["params"])))


def approval_ok(case: str, step: dict) -> bool:
    p = os.path.join(case, "approvals", step["step_id"] + ".json")
    try:
        with open(p, encoding="utf-8") as f:
            a = json.load(f)
    except (OSError, ValueError):
        return False
    return a.get("step_sha256") == step_sha(step) and a.get("approved_by") == "interactive terminal"


def approve(case: str, sid: str, ask=input, isatty=None) -> dict:
    """Write an approval for a pending step. Only from an interactive terminal, never from a client
    channel: refused when stdin or stdout is not a terminal or the client-channel marker is set."""
    isatty = isatty or (lambda: sys.stdin.isatty() and sys.stdout.isatty())
    if os.environ.get(CLIENT_ENV) or not isatty():
        raise ValueError("approve must be run by a person at an interactive terminal")
    if not re.fullmatch(r"s-[0-9a-f]{16}", sid):
        raise ValueError("STEP must be a step id (s-...)")
    p = os.path.join(case, "pending", sid + ".json")
    try:
        with open(p, encoding="utf-8") as f:
            pend = json.load(f)
    except OSError:
        raise ValueError(f"no pending step {sid} in {case}") from None
    step = checked_step(pend["step"])
    print(f"Step {sid}: {step['op']}")
    print(json.dumps(step["params"], indent=2, sort_keys=True))
    print(f"needs: {', '.join(pend.get('approvals_needed', []))}; estimated write {pend.get('est_write_bytes', 0)} bytes")
    typed = ask(f"Type the last 6 characters of the step id ({sid[-6:]}) to approve: ").strip()
    if typed != sid[-6:]:
        raise ValueError("not approved")
    rec = dict(step_id=sid, step_sha256=step_sha(step), approved_by="interactive terminal",
               approvals=pend.get("approvals_needed", []), nonce=secrets.token_hex(16),
               approved_utc=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()))
    _mk(case, "approvals")
    path = os.path.join(case, "approvals", sid + ".json")
    if os.path.exists(path):
        os.remove(path)
    _write_new(path, rec)
    return rec


# -- the step log ------------------------------------------------------------------------------------

def read_log(path: str) -> list[dict]:
    with open(path, encoding="utf-8") as f:
        return [json.loads(ln) for ln in f if ln.strip()]


def verify_chain(entries: list[dict]) -> list[str]:
    errs, prev = [], GENESIS
    for i, e in enumerate(entries):
        body = {k: v for k, v in e.items() if k != "entry_sha256"}
        if e.get("prev_sha256") != prev:
            errs.append(f"entry {i}: prev_sha256 does not match the previous entry")
        if sha(canonical(body)) != e.get("entry_sha256"):
            errs.append(f"entry {i}: entry_sha256 does not match its content")
        if e.get("seq") != i:
            errs.append(f"entry {i}: seq {e.get('seq')} out of order")
        prev = e.get("entry_sha256")
    return errs


def _append(case: str, entry: dict) -> dict:
    path = os.path.join(case, STEPLOG)
    fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_APPEND, 0o644)
    with os.fdopen(fd, "r+", encoding="utf-8") as f:
        try:
            import fcntl
            fcntl.flock(f, fcntl.LOCK_EX)
        except (ImportError, OSError):
            pass
        f.seek(0)
        lines = [ln for ln in f.read().splitlines() if ln.strip()]
        prev = json.loads(lines[-1])["entry_sha256"] if lines else GENESIS
        entry = dict(entry, seq=len(lines), prev_sha256=prev)
        entry["entry_sha256"] = sha(canonical(entry))
        f.write(json.dumps(entry, sort_keys=True, ensure_ascii=False) + "\n")
        f.flush()
        os.fsync(f.fileno())
    return entry


def _next_seq(case: str) -> int:
    try:
        with open(os.path.join(case, STEPLOG), encoding="utf-8") as f:
            return sum(1 for ln in f if ln.strip())
    except OSError:
        return 0


# -- run ---------------------------------------------------------------------------------------------

def _child_env(client: bool) -> dict:
    env = dict(os.environ)
    if client:
        env[CLIENT_ENV] = "1"
    root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    env["PYTHONPATH"] = root + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
    return env


def exec_cli(argv: list[str], timeout: float | None, client: bool) -> tuple[int, dict, str]:
    """Run `amanecer ARGV --json` in a child; (exit code, parsed JSON envelope, stderr)."""
    cmd = [sys.executable, "-m", "amanecer", *_json_first(argv)]
    try:
        r = subprocess.run(cmd, capture_output=True, timeout=timeout, env=_child_env(client),
                           stdin=subprocess.DEVNULL)
    except subprocess.TimeoutExpired:
        return 124, dict(ok=False, exit_code=124, error={"class": "timeout", "message": f"timed out after {timeout} s"},
                         result=None, manifest=None), ""
    out = r.stdout.decode("utf-8", "replace").strip().splitlines()
    try:
        env = json.loads(out[-1]) if out else None
    except ValueError:
        env = None
    if not isinstance(env, dict):
        env = dict(ok=False, exit_code=r.returncode, error={"class": "failed", "message": "no JSON result"},
                   result=None, manifest=None)
    return r.returncode, env, r.stderr.decode("utf-8", "replace")


def _json_first(argv):
    # `--json` must come before a `--` that ends the options
    if "--" in argv:
        i = argv.index("--")
        return argv[:i] + ["--json"] + argv[i:]
    return argv + ["--json"]


def run_step(step: dict, case: str, client: bool = True, timeout: float | None = None,
             job_id: str | None = None) -> dict:
    """Execute one step under every CLI invariant and append it to the step log.
    `client`: the request came from an automation client (MCP, UTCP, `amanecer run`); approvals
    are then only read from CASE/approvals, never accepted in the request."""
    from . import plan, registry
    step = checked_step(step)
    op = registry.get(step["op"])
    params = step["params"]
    if client and (params.get("key_stdin") or params.get("key_prompt")):
        raise ValueError("a client can't pass a key on stdin or a prompt: give key_file")
    case = check_case(case, _inputs(op, params))
    appr, est = plan.needs(step["op"], params)
    if appr and not approval_ok(case, step):
        _mk(case, "pending")
        _replace(os.path.join(case, "pending", step["step_id"] + ".json"),
                 dict(step=step, approvals_needed=appr, est_write_bytes=est))
        return dict(step_id=step["step_id"], status="approval_required", approvals_needed=appr,
                    est_write_bytes=est, exit_code=2,
                    message=f"needs a human approval ({', '.join(appr)}): a person runs "
                            f"`amanecer approve {step['step_id']} --case {case}` at a terminal, then the "
                            "step is run again")
    argv = registry.argv_for(step["op"], params)
    logged = op.get("steppable", False)
    mpath = None
    if logged and op.get("manifest", False):
        _mk(case, "manifests")
        mpath = os.path.join(case, "manifests", f"{_next_seq(case):04d}-{step['step_id']}-{secrets.token_hex(3)}.json")
        argv = argv[:len(op["cli"]["path"])] + [f"--log={mpath}"] + argv[len(op["cli"]["path"]):]
    if job_id:
        _job_update(case, job_id, state="running", step_id=step["step_id"], pid=os.getpid())
    t0 = time.time()
    code, env, stderr = exec_cli(argv, timeout, client)
    res = dict(step_id=step["step_id"], status="done" if code == 0 else "failed", exit_code=code, result=env,
               duration_seconds=round(time.time() - t0, 3))
    if logged:
        man = None
        if mpath and os.path.isfile(mpath):
            with open(mpath, "rb") as f:
                man = json.loads(f.read())
        det = (man or {}).get("deterministic", {})
        entry = dict(step=step, argv=["amanecer", *argv], exit_code=code,
                     inputs=[dict(path=i.get("path"), size=i.get("size"), sha256=i.get("sha256"))
                             for i in det.get("inputs", [])],
                     outputs=[dict(path=o["path"], size=o["size"], sha256=o["sha256"]) for o in det.get("outputs", [])],
                     output_root=det.get("output_root"),
                     manifest=os.path.relpath(mpath, case) if man else None,
                     manifest_deterministic_sha256=(man or {}).get("deterministic_sha256"),
                     result_sha256=sha(canonical(env.get("result"))),
                     approval=(dict(approvals=appr, step_sha256=step_sha(step)) if appr else None))
        entry = _append(case, entry)
        res["log_entry_sha256"], res["seq"] = entry["entry_sha256"], entry["seq"]
    if job_id:
        _job_update(case, job_id, state=res["status"], result=res)
    return res


# -- background jobs ---------------------------------------------------------------------------------

def _job_path(case, job_id):
    if not re.fullmatch(r"j-[0-9a-f]{16}", job_id or ""):
        raise ValueError("job id must look like j-<16 hex digits>")
    return os.path.join(case, "jobs", job_id + ".json")


def _job_update(case, job_id, **kw):
    p = _job_path(case, job_id)
    cur = {}
    if os.path.exists(p):
        with open(p, encoding="utf-8") as f:
            cur = json.load(f)
    cur.update(kw, job_id=job_id, updated_utc=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()))
    _replace(p, cur)


def start_job(step: dict, case: str, client: bool = True, timeout: float | None = None) -> dict:
    step = checked_step(step)
    case = os.path.abspath(case)
    _mk(case, "jobs")
    job_id = "j-" + secrets.token_hex(8)
    sp = os.path.join(case, "jobs", job_id + ".step.json")
    _write_new(sp, step)
    _job_update(case, job_id, state="queued", step_id=step["step_id"])
    cmd = [sys.executable, "-m", "amanecer", "run", sp, "--case", case, "--job-id", job_id, "--json"]
    if timeout:
        cmd += ["--timeout", str(timeout)]
    log = open(os.path.join(case, "jobs", job_id + ".out"), "xb")
    subprocess.Popen(cmd, stdout=log, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
                     env=_child_env(client), start_new_session=True)
    log.close()
    return dict(job_id=job_id, state="queued", step_id=step["step_id"],
                poll=f"amanecer job status {job_id} --case {case}")


def job_status(case: str, job_id: str) -> dict:
    p = _job_path(case, job_id)
    try:
        with open(p, encoding="utf-8") as f:
            return json.load(f)
    except OSError:
        raise ValueError(f"no job {job_id} in {case}") from None


# -- replay ------------------------------------------------------------------------------------------

def replay(log_path: str, into: str, timeout: float | None = None) -> dict:
    """Check the chain, re-run every step (outputs redirected under INTO) and compare inputs, exit
    codes, output hashes and, for steps without outputs, the result."""
    from . import registry
    entries = read_log(log_path)
    res = dict(log=os.path.abspath(log_path), entries=len(entries), chain_errors=verify_chain(entries), steps=[])
    from ..core.safepath import new_or_empty_dir
    new_or_empty_dir(into)
    case = os.path.join(into, "case")
    for e in entries:
        step = dict(op=e["step"]["op"], params=dict(e["step"]["params"]))
        op = registry.get(step["op"])
        if "output" in step["params"]:
            step["params"]["output"] = os.path.join(into, f"{e['seq']:04d}-" + os.path.basename(
                step["params"]["output"].rstrip("/\\")))
        r = run_step(step, case, client=False, timeout=timeout)
        last = read_log(os.path.join(case, STEPLOG))[-1] if r.get("seq") is not None else {}
        diffs = []
        if r["exit_code"] != e["exit_code"]:
            diffs.append(f"exit code {r['exit_code']} != {e['exit_code']}")
        if [(i["sha256"], i["size"]) for i in last.get("inputs", [])] != [(i["sha256"], i["size"]) for i in e["inputs"]]:
            diffs.append("inputs differ (hash or size)")
        # a file output is renamed under INTO, so only a folder's relative paths are compared
        key = (lambda o: (o["path"], o["sha256"])) if op["effects"]["writes"] == "output_dir" else \
            (lambda o: (o["size"], o["sha256"]))
        if [key(o) for o in last.get("outputs", [])] != [key(o) for o in e["outputs"]]:
            diffs.append("outputs differ")
        if op["effects"]["writes"] == "none" and last.get("result_sha256") != e.get("result_sha256"):
            diffs.append("result differs")
        if r.get("status") == "approval_required":
            diffs = ["step needs an approval; not replayed"]
        res["steps"].append(dict(seq=e["seq"], step_id=e["step"].get("step_id"), op=step["op"],
                                 match=not diffs, differences=diffs))
    res["verified"] = not res["chain_errors"] and all(s["match"] for s in res["steps"])
    return res


# -- evidence ids ------------------------------------------------------------------------------------

def register_evidence(case: str, path: str) -> dict:
    """Hash an input once and give it an id (ev-<first 16 hex of SHA-256>)."""
    from ..core.provenance import hash_file
    case = check_case(case, [path])
    p = os.path.join(case, "evidence.json")
    reg = {}
    if os.path.exists(p):
        with open(p, encoding="utf-8") as f:
            reg = json.load(f)
    ap = os.path.abspath(path)
    st = os.stat(ap)
    for k, v in reg.items():
        if v["path"] == ap and v["size"] == st.st_size and v["mtime_ns"] == st.st_mtime_ns:
            return dict(v, id=k, already_registered=True)
    h = hash_file(ap)
    ev = "ev-" + h["sha256"][:16]
    reg[ev] = dict(path=ap, size=st.st_size, mtime_ns=st.st_mtime_ns, sha256=h["sha256"])
    _replace(p, reg)
    return dict(reg[ev], id=ev, already_registered=False)


def resolve_evidence(case: str, value):
    """ev-... ids in parameters become the registered path, after checking size and mtime."""
    if isinstance(value, list):
        return [resolve_evidence(case, v) for v in value]
    if not (isinstance(value, str) and re.fullmatch(r"ev-[0-9a-f]{16}", value)):
        return value
    try:
        with open(os.path.join(case, "evidence.json"), encoding="utf-8") as f:
            ent = json.load(f)[value]
    except (OSError, ValueError, KeyError):
        raise ValueError(f"unknown evidence id {value}") from None
    st = os.stat(ent["path"])
    if st.st_size != ent["size"] or st.st_mtime_ns != ent["mtime_ns"]:
        raise ValueError(f"{value}: {ent['path']} changed since it was registered")
    return ent["path"]
