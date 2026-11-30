"""Compare native case runs and background jobs with Python, including concurrent runs."""

import argparse
import json
import os
from pathlib import Path
import platform
import re
import shutil
import statistics
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from amanecer.interface import plan, steps


def command(launcher, args, *, data=None, code=0, env=None):
    start = time.perf_counter()
    done = subprocess.run([*launcher, *map(str, args)], input=data, text=True, capture_output=True,
                          timeout=30, cwd=ROOT, env=env)
    elapsed = (time.perf_counter() - start) * 1000
    assert done.returncode == code, (done.args, done.returncode, done.stdout, done.stderr)
    response = json.loads(done.stdout.splitlines()[-1])
    assert response["exit_code"] == code
    return elapsed, response


def snapshot(reply):
    assert reply["op"] == "run"
    status = reply["result"]
    envelope = status["result"]
    manifest = envelope.pop("manifest", None)
    if manifest:
        deterministic = json.loads(Path(manifest["path"]).read_text())["deterministic"]
        deterministic.pop("software")
        deterministic["argv"] = [i for i in deterministic["argv"] if not i.startswith("--log=")]
        deterministic["options"].pop("log")
        envelope["deterministic"] = deterministic
    envelope.pop("amanecer_version", None)
    envelope.pop("op", None)
    return {k: status[k] for k in ("step_id", "status", "exit_code", "seq", "result")}


def run_step(launcher, step, case, **options):
    elapsed, reply = command(launcher, ["run", step, "--case", case, "--json", *options.pop("flags", ())], **options)
    entries = steps.read_log(case / "amanecer-steps.jsonl")
    assert not steps.verify_chain(entries)
    assert reply["result"]["log_entry_sha256"] == entries[-1]["entry_sha256"]
    return elapsed, snapshot(reply)


def wait_for_job(launcher, case, job):
    limit = time.monotonic() + 20
    while True:
        _, reply = command(launcher, ["job", "status", job, "--case", case, "--json"])
        result = reply["result"]
        if result["state"] not in ("running", "queued"):
            return result
        assert time.monotonic() < limit, result
        time.sleep(0.01)


def queue(launcher, step, case, *, env=None):
    _, reply = command(launcher, ["run", step, "--case", case, "--background", "--json"], env=env)
    result = reply["result"]
    assert result["state"] == "queued" and re.fullmatch(r"j-[0-9a-f]{16}", result["job_id"])
    assert result["poll"] == f"amanecer job status {result['job_id']} --case {case}"
    return result


def check_writes(root, image, reference, native):
    output = root / "converted copy.raw"
    case = root / "write-case"
    step = json.dumps({"op": "image.convert", "params": {"image": str(image), "output": str(output)}})
    expected = None
    for launcher in (reference, native):
        _, actual = run_step(launcher, step, case)
        assert output.read_bytes() == image.read_bytes()
        entry = steps.read_log(case / "amanecer-steps.jsonl")[0]
        assert entry["outputs"][0]["sha256"] and entry["approval"] is None
        if expected is None:
            expected = actual
        else:
            assert actual == expected
        output.unlink()
        shutil.rmtree(case)

    forbidden = case / "manifests" / "converted.raw"
    for destination in (image, forbidden):
        blocked = json.dumps({"op": "image.convert", "params": {"image": str(image), "output": str(destination)}})
        _, rejection = command(native, ["run", blocked, "--case", case, "--json"], code=2)
        assert "overlaps" in rejection["error"]["message"]
    assert not forbidden.exists() and image.read_bytes() == bytes(range(256)) * 5
    case.mkdir(exist_ok=True)
    log = case / "amanecer-steps.jsonl"
    log.write_text('{}\n')
    _, corrupted = command(native, ["run", step, "--case", case, "--json"], code=1)
    assert "hash-chain verification" in corrupted["error"]["message"]
    assert not output.exists() and log.read_text() == '{}\n'
    shutil.rmtree(case)
    job = queue(native, step, case, env=dict(os.environ, AMANECER_LARGE_WRITE_BYTES="1"))
    pending = wait_for_job(native, case, job["job_id"])
    assert pending["state"] == "approval_required" and pending["result"]["approvals_needed"] == ["large-write"]
    assert not output.exists() and not (case / "amanecer-steps.jsonl").exists()
    saved = json.loads((case / "pending" / (job["step_id"] + ".json")).read_text())
    assert saved["step"]["params"]["output"] == str(output)


def check_clients(root, image, read_step, native):
    case = root / "client-case"
    output = root / "client-output.raw"
    write_step = {"op": "image.convert", "params": {"image": str(image), "output": str(output)}}

    def mcp(requests, *flags):
        rpc = [{"method": "initialize", "params": {"protocolVersion": "2025-11-25"}}]
        rpc.extend({"method": "tools/call", "params": {"name": name, "arguments": arguments}}
                   for name, arguments in requests)
        messages = [dict(request, id=i, jsonrpc="2.0") for i, request in enumerate(rpc)]
        response = subprocess.run([*native, "mcp", "--case", str(case), *flags],
                                  input="".join(json.dumps(message) + "\n" for message in messages),
                                  text=True, capture_output=True, check=True, timeout=30, cwd=ROOT)
        replies = list(map(json.loads, response.stdout.splitlines()))
        assert [reply["id"] for reply in replies] == list(range(len(rpc)))
        return [reply.get("result", reply.get("error")) for reply in replies[1:]]

    (job, refused) = mcp([("run", {"step": read_step, "background": True}),
                          ("run", {"step": json.dumps(write_step)})])
    job = job["structuredContent"]["job"]
    assert job["state"] == "queued"
    assert refused["isError"] and "read-only" in refused["structuredContent"]["text_chunk"]
    assert not output.exists()
    wait_for_job(native, case, job["job_id"])
    (job_readback,) = mcp([("job.status", {"job_id": job["job_id"]})])
    assert job_readback["structuredContent"]["envelope"]["result"]["state"] == "done"
    _, utcp = command(native, ["call", "job.status", json.dumps({"job_id": job["job_id"]}), "--case", case, "--json"])
    assert utcp["result"]["result"] == job_readback["structuredContent"]["envelope"]["result"]
    (allowed,) = mcp([("run", {"step": json.dumps(write_step)})], "--allow-writes")
    assert not allowed["isError"], allowed
    assert output.read_bytes() == image.read_bytes()
    entries = steps.read_log(case / "amanecer-steps.jsonl")
    assert [entry["step"]["op"] for entry in entries] == ["image.info", "image.convert"]
    assert not steps.verify_chain(entries)


def compare(root, reference, native):
    image = root / "evidence-café.raw"
    image.write_bytes(bytes(range(256)) * 5)
    step = {"op": "image.info", "params": {"image": str(image)}}
    step_id = plan.step_id(step["op"], step["params"])
    document = json.dumps(step)
    case = root / "test case"
    expected = None
    for launcher in (reference, native):
        _, report = run_step(launcher, document, case)
        assert report["status"] == "done" and report["step_id"] == step_id
        if expected is not None:
            assert expected == report
        else:
            expected = report
        shutil.rmtree(case)

    selects = root / "input-plan.json"
    selects.write_text(json.dumps({"steps": [dict(step, step_id=step_id, why="inspect")]}))
    _, select = run_step(native, selects, case, flags=["--step-id", step_id])
    assert select == expected
    shutil.rmtree(case)
    _, via_stdin = run_step(native, "-", case, data=document)
    assert via_stdin == expected
    shutil.rmtree(case)
    for bad in (dict(step, step_id="s-0000000000000000"), dict(step, params={"image": "{input}"}),
                {"op": "tools.list", "params": {}}):
        _, reply = command(native, ["run", json.dumps(bad), "--case", case, "--json"], code=2)
        assert reply["result"] is None and not case.exists()

    _, timeout = run_step(native, document, case, code=1, flags=["--timeout", "0"])
    assert timeout["status"] == "failed" and timeout["result"]["error"]["class"] == "timeout"
    shutil.rmtree(case)

    for launcher in (reference, native):
        job = queue(launcher, document, case)
        completed = wait_for_job(native, case, job["job_id"])
        assert completed["step_id"] == step_id and completed["pid"] > 0
        assert completed["state"] == "done"
        _, python_readback = command(reference, ["job", "status", job["job_id"], "--case", case, "--json"])
        assert python_readback["result"] == completed
        assert snapshot({"op": "run", "result": completed["result"]}) == expected
        shutil.rmtree(case)

    jobs = [queue(native, document, case) for _ in range(3)]
    outcomes = [wait_for_job(native, case, job["job_id"]) for job in jobs]
    assert [outcome["state"] for outcome in outcomes] == ["done"] * 3
    entries = steps.read_log(case / "amanecer-steps.jsonl")
    assert len(entries) == 3 and not steps.verify_chain(entries)
    assert {o["result"]["log_entry_sha256"] for o in outcomes} == {e["entry_sha256"] for e in entries}

    # Simulate a native worker whose process quit before publishing its result.
    failed_job = "j-0123456789abcdef"
    record = case / "jobs" / f"{failed_job}.json"
    saved = {"job_id": failed_job, "pid": 9999999, "state": "running", "step_id": step_id}
    record.write_text(json.dumps(saved))
    record.with_suffix(".lease").touch()
    _, failure = command(native, ["job", "status", failed_job, "--case", case, "--json"])
    assert failure["result"]["state"] == "failed"
    assert json.loads(record.read_text()) == saved

    refuse = root / "alias case"
    target = root / "alias-target"
    target.mkdir()
    refuse.mkdir()
    if os.name != "nt":
        (refuse / "jobs").symlink_to(target, target_is_directory=True)
        command(native, ["run", document, "--case", refuse, "--background", "--json"], code=2)
        assert not list(target.iterdir())
    check_writes(root, image, reference, native)
    check_clients(root, image, document, native)
    print("Native foreground and concurrent background steps matched Python results and validated log chains")
    return document, expected


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rust", type=Path, required=True)
    parser.add_argument("--repeats", type=int, default=0)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if args.repeats < 0 or (args.output and not args.repeats):
        parser.error("--output requires positive --repeats")
    commands = {"python": [sys.executable, "-m", "amanecer"], "rust": [str(args.rust.resolve())]}
    with tempfile.TemporaryDirectory(prefix="amanecer-jobs-") as directory:
        root = Path(directory).resolve()
        document, expected = compare(root, commands["python"], commands["rust"])
        if args.repeats:
            case = root / "benchmark"
            samples = {mode: [] for mode in commands}
            for i in range(args.repeats + 1):
                for mode in commands if i % 2 == 0 else reversed(commands):
                    elapsed, report = run_step(commands[mode], document, case)
                    assert report == expected
                    shutil.rmtree(case)
                    if i:
                        samples[mode].append(round(elapsed, 4))
            medians = {mode: statistics.median(values) for mode, values in samples.items()}
            print("Foreground run median in ms", medians)
            if args.output:
                result = dict(platform=platform.platform(), python=platform.python_version(),
                              repeats=args.repeats, median_ms=medians, samples_ms=samples)
                args.output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
