"""Exercise native case approvals in a terminal and exchange records with Python."""

import argparse
import errno
import hashlib
import json
import os
from pathlib import Path
import platform
import select
import statistics
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from amanecer.interface import steps  # noqa: E402
from amanecer.interface.mcp import CC, MCP_PROTOCOL, PV  # noqa: E402


def terminal(command, env, typed=None, on_prompt=None):
    import pty

    master, slave = pty.openpty()
    output = bytearray()
    started = time.perf_counter()
    proc = subprocess.Popen(command, stdin=slave, stdout=slave, stderr=slave, env=env, cwd=ROOT)
    os.close(slave)
    try:
        sent = False
        while True:
            remaining = 20 - (time.perf_counter() - started)
            assert remaining > 0 and select.select([master], [], [], remaining)[0], output
            try:
                data = os.read(master, 65536)
            except OSError as error:
                if error.errno != errno.EIO:
                    raise
                break
            if not data:
                break
            output.extend(data)
            if typed is not None and not sent and b") to approve: " in output:
                if on_prompt is not None:
                    on_prompt()
                os.write(master, typed.encode() + b"\n")
                sent = True
        status = proc.wait(timeout=5)
        return status, output.decode().replace("\r\n", "\n"), (time.perf_counter() - started) * 1000
    finally:
        os.close(master)
        if proc.poll() is None:
            proc.kill()
            proc.wait()


def json_step(command, env, case, step):
    run = subprocess.run([*command, "run", json.dumps(step), "--case", str(case), "--json"],
                         cwd=ROOT, env=env, capture_output=True, timeout=20)
    result = json.loads(run.stdout)
    assert run.returncode == result["exit_code"], (result, run.stderr)
    return result


def stage(command, env, case, step):
    result = json_step(command, env, case, step)
    assert result["exit_code"] == 2, result
    row = result["result"]
    assert row["status"] == "approval_required" and row["approvals_needed"] == ["large-write"], result
    sid = row["step_id"]
    pending = case / "pending" / f"{sid}.json"
    expected = {"step": dict(step, step_id=sid), "approvals_needed": ["large-write"],
                "est_write_bytes": row["est_write_bytes"]}
    assert json.loads(pending.read_bytes()) == expected
    assert not Path(step["params"]["output"]).exists()
    return sid, pending, expected


def check_record(case, step, sid):
    path = case / "approvals" / f"{sid}.json"
    assert steps.approval_ok(str(case), dict(step, step_id=sid))
    record = json.loads(path.read_bytes())
    assert record["approvals"] == ["large-write"] and record["step_id"] == sid
    assert record["approved_by"] == "interactive terminal"
    assert len(bytes.fromhex(record["nonce"])) == 16
    time.strptime(record["approved_utc"], "%Y-%m-%dT%H:%M:%SZ")
    return path


def check_direct_secret_clients(root, commands, env):
    sys.path.insert(0, str(ROOT / "tests" / "crypto"))
    from luks_gen import luks1

    secret = b"synthetic direct-client passphrase"
    plain = bytes(65536)
    image = root / "direct-secret.raw"
    image.write_bytes(luks1(plain, secret, stripes=100)[0])
    key = root / "direct.key"
    key.write_bytes(secret)
    case = root / "direct-secret"
    base = dict(image=str(image), unlock="luks", key_type="passphrase")
    params = dict(base, key_file=str(key))
    op = "image.info"

    def call(mode, arguments):
        result = subprocess.run([*commands[mode], "call", op, json.dumps(arguments),
                                 "--case", str(case), "--json"], cwd=ROOT, env=env,
                                capture_output=True, timeout=20)
        assert secret not in result.stdout + result.stderr
        doc = json.loads(result.stdout)
        assert result.returncode == doc["exit_code"]
        return doc

    def mcp(mode, arguments):
        request = dict(jsonrpc="2.0", id=1, method="tools/call",
                       params={"_meta": {PV: MCP_PROTOCOL, CC: {}}, "name": op, "arguments": arguments})
        result = subprocess.run([*commands[mode], "mcp", "--case", str(case)],
                                input=json.dumps(request).encode() + b"\n", cwd=ROOT, env=env,
                                capture_output=True, check=True, timeout=20)
        assert secret not in result.stdout + result.stderr
        return json.loads(result.stdout)["result"]

    denied = "a client can't pass a key on stdin or a prompt: give key_file"
    pending_by_mode = {}
    for mode in commands:
        for option in ("key_stdin", "key_prompt"):
            refused = call(mode, dict(base, **{option: True}))
            assert refused["exit_code"] == 2 and refused["error"]["message"] == denied, refused
            refused = mcp(mode, dict(base, **{option: True}))
            assert refused["isError"] and refused["structuredContent"]["text_chunk"] == denied, refused
        malformed = mcp(mode, dict(params, key_file=True))
        assert malformed["isError"] and malformed["structuredContent"]["text_chunk"].startswith(
            "invalid arguments: "), malformed
        assert not (case / "pending").exists()

        refused = call(mode, params)
        assert refused["exit_code"] == 1 and refused["result"]["result"] is None, refused
        pending = refused["result"]["step"]
        assert pending["status"] == "approval_required" and pending["approvals_needed"] == ["needs-secret"]
        refused = mcp(mode, params)
        assert refused["isError"] and refused["structuredContent"]["envelope"] is None, refused
        assert refused["structuredContent"]["step"] == pending, refused
        pending_by_mode[mode] = pending
        assert not (case / steps.STEPLOG).exists()
        (case / "pending" / f"{pending['step_id']}.json").unlink()
        (case / "pending").rmdir()
    assert pending_by_mode["python"] == pending_by_mode["rust"]

    pending = call("rust", params)["result"]["step"]
    sid = pending["step_id"]
    status, output, _ = terminal([*commands["python"], "approve", sid, "--case", str(case)], env, sid[-6:])
    assert status == 0, output
    expected = None
    for mode in commands:
        reply = call(mode, params)
        assert reply["ok"] and reply["result"]["step"]["status"] == "done", reply
        data = reply["result"]["result"]
        assert data["size"] == len(plain) and data["encryption"]["unlocked_with"] == "key slot 0", data
        if expected is None:
            expected = data
        assert data == expected
        reply = mcp(mode, params)
        assert not reply["isError"] and reply["structuredContent"]["step"]["status"] == "done", reply
        assert reply["structuredContent"]["envelope"]["result"] == expected, reply
    entries = steps.read_log(case / steps.STEPLOG)
    assert len(entries) == 4 and not steps.verify_chain(entries)
    expected_approval = {"approvals": ["needs-secret"], "step_sha256": steps.step_sha(dict(op=op, params=params))}
    assert all(entry["approval"] == expected_approval for entry in entries)
    expected_stdout = None
    for entry in entries:
        manifest = json.loads((case / entry["manifest"]).read_text())["deterministic"]
        assert manifest["inputs"][0]["sha256"] == hashlib.sha256(image.read_bytes()).hexdigest()
        if expected_stdout is None:
            expected_stdout = manifest["stdout"]
        assert manifest["stdout"] == expected_stdout
    assert secret not in (case / steps.STEPLOG).read_bytes()
    print("Direct MCP and UTCP-form calls enforce secret approval and then read the same unlocked image")


def run(binary, repeats, output):
    if os.name != "posix":
        raise SystemExit("the approval oracle requires a POSIX pseudoterminal")
    commands = {"python": [sys.executable, "-m", "amanecer"], "rust": [str(binary)]}
    env = dict(os.environ, AMANECER_LARGE_WRITE_BYTES="1")
    env.pop(steps.CLIENT_ENV, None)
    with tempfile.TemporaryDirectory(prefix="amanecer-approval-") as temp:
        root = Path(temp)
        evidence = root / "media-café.raw"
        data = b"amanecer approval fixture" * 128
        evidence.write_bytes(data)
        step = dict(op="image.convert", params={"image": str(evidence), "output": str(root / "copied.raw")})
        case = root / "case"
        sid, pending, expectation = stage(commands["python"], env, case, step)
        rust_sid, rust_pending, rust_expectation = stage(commands["rust"], env, case, step)
        assert (rust_sid, rust_pending, rust_expectation) == (sid, pending, expectation)
        path = case / "approvals" / f"{sid}.json"

        def approve_args(mode, in_case=case, step_id=sid):
            return [*commands[mode], "approve", step_id, "--case", str(in_case)]

        rust = approve_args("rust")
        piped = subprocess.run(rust, env=env, cwd=ROOT, capture_output=True,
                               input=(sid[-6:] + "\n").encode(), timeout=20)
        assert piped.returncode == 2 and b"interactive terminal" in piped.stderr
        status, message, _ = terminal(rust, dict(env, AMANECER_CLIENT_CHANNEL="1"), sid[-6:])
        assert status == 2 and "interactive terminal" in message and "to approve:" not in message
        status, message, _ = terminal([*rust, "--json"], env, sid[-6:])
        assert status == 2 and "interactive only (no --json)" in message
        status, message, _ = terminal(rust, env, "wrong")
        assert status == 2 and "not approved" in message and not path.exists()

        stale = dict(expectation, est_write_bytes=0)
        pending.write_text(json.dumps(stale), encoding="utf-8")
        status, message, _ = terminal(rust, env, sid[-6:])
        assert status == 2 and "requirements changed" in message and not path.exists()
        pending.write_text(json.dumps(expectation), encoding="utf-8")
        status, message, _ = terminal(rust, env, sid[-6:], lambda: pending.write_text(json.dumps(stale)))
        assert status == 2 and "changed during confirmation" in message and not path.exists()
        pending.write_text(json.dumps(expectation), encoding="utf-8")

        incorrect = "s-" + "0" * 16
        incorrect_pending = pending.with_name(f"{incorrect}.json")
        incorrect_pending.write_bytes(pending.read_bytes())
        status, message, _ = terminal(approve_args("rust", step_id=incorrect), env, incorrect[-6:])
        assert status == 2 and "does not match its file name" in message
        attack_case = root / "linked-case"
        attack_case.mkdir()
        (attack_case / "pending").symlink_to(pending.parent)
        status, message, _ = terminal(approve_args("rust", attack_case), env, sid[-6:])
        assert status == 2 and "to approve:" not in message and not (attack_case / "approvals").exists()
        (attack_case / "pending").unlink()
        (attack_case / "pending").mkdir()
        (attack_case / "pending" / pending.name).symlink_to(pending)
        status, message, _ = terminal(approve_args("rust", attack_case), env, sid[-6:])
        assert status == 2 and "to approve:" not in message and not (attack_case / "approvals").exists()

        samples = {mode: [] for mode in commands}
        for i in range(repeats + 1):
            transcripts = {}
            for mode in commands if i % 2 == 0 else reversed(commands):
                status, message, elapsed = terminal(approve_args(mode), env, sid[-6:])
                assert status == 0, message
                path = check_record(case, step, sid)
                transcripts[mode] = message
                if i:
                    samples[mode].append(round(elapsed, 4))
            assert transcripts["python"] == transcripts["rust"], transcripts

        record = json.loads(path.read_bytes())
        for changed in (dict(record, step_sha256="0" * 64), dict(record, approvals=[])):
            path.write_text(json.dumps(changed), encoding="utf-8")
            result = json_step(commands["rust"], env, case, step)
            assert result["result"]["status"] == "approval_required", result
            assert not Path(step["params"]["output"]).exists()
        overlapping = json_step(commands["rust"], env, evidence, step)
        assert overlapping["exit_code"] == 2 and "overlaps input" in overlapping["error"]["message"]
        assert evidence.read_bytes() == data

        secret_case = root / "secret-case"
        with_key = dict(step, params=dict(step["params"], unlock="luks", key_file=str(root / "key-file")))
        requirements = {}
        for mode, prefix in commands.items():
            result = json_step(prefix, env, secret_case, with_key)
            assert result["result"]["status"] == "approval_required", result
            requirements[mode] = result["result"]
        assert requirements["python"] == requirements["rust"]
        assert requirements["rust"]["approvals_needed"] == ["needs-secret", "large-write"]
        piped_key = dict(step, params=dict(step["params"], unlock="luks", key_stdin=True))
        refused = json_step(commands["rust"], env, secret_case, piped_key)
        assert refused["exit_code"] == 2 and "client can't pass a key" in refused["error"]["message"]

        # Consume a freshly confirmed Python approval in Rust, and a Rust approval in Python.
        for first, second in (("python", "rust"), ("rust", "python")):
            path.unlink()
            status, message, _ = terminal(approve_args(first), env, sid[-6:])
            assert status == 0, message
            path = check_record(case, step, sid)
            result = json_step(commands[second], env, case, step)
            assert result["ok"], result
            dest = Path(step["params"]["output"])
            assert dest.read_bytes() == data
            dest.unlink()

        entries = steps.read_log(str(case / steps.STEPLOG))
        assert len(entries) == 2 and not steps.verify_chain(entries), entries
        assert all(entry["approval"] == {"approvals": ["large-write"],
                                          "step_sha256": steps.step_sha(step)} for entry in entries)
        print("Python and Rust interoperate on terminal approvals, pending files and the audited step log")
        check_direct_secret_clients(root, commands, env)
        if repeats:
            medians = {mode: statistics.median(values) for mode, values in samples.items()}
            print("Terminal approval medians in ms", medians)
            if output:
                report = dict(platform=platform.platform(), python=platform.python_version(), repeats=repeats,
                              operation=step["op"], input_bytes=len(data),
                              median_ms=medians, samples_ms=samples)
                output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rust", type=lambda path: Path(path).resolve(), required=True)
    parser.add_argument("--repeats", default=0, type=int)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if args.repeats < 0 or (args.output and not args.repeats):
        parser.error("sample output requires positive --repeats")
    run(args.rust, args.repeats, args.output)
