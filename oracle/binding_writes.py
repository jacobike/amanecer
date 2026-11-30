"""Compare in-process wheel writes against checked native CLI steps on the same evidence."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import random
import shutil
import subprocess
import sys
import tempfile
import time
from unittest.mock import patch

import amanecer_engine
from approvals import terminal
from match_attachments import fixtures as mail_fixtures
from ntfs_mft import fixture as ntfs_fixture
from recover_vhd import fixtures as vhd_fixtures
from repair import setup_image
from vss_views import fixture as vss_fixture

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
from test_carve_fragments import png  # noqa: E402


def examples(inputs):
    volume, *_ = ntfs_fixture(inputs)
    vhd = next(iter(vhd_fixtures(inputs)))
    damaged, *_ = setup_image(inputs, lost=None)
    shadow = inputs / "shadow.raw"
    shadow.write_bytes(vss_fixture()[0])
    mail_fixtures(inputs)
    archive = inputs / "512.ost"
    picture = inputs / "image.bin"
    picture.write_bytes(bytes(512) + png(random.Random(7), 320))
    text = inputs / "text.txt"
    text.write_text("amanecer recovery check.\n" * 150, encoding="utf-8")
    return [
        ("image.convert", dict(image=volume)),
        ("undelete", dict(image=volume, volume_offset="0x0")),
        ("recover", dict(image=vhd.image, format="vhd", only=hex(vhd.offset), no_headerless=True)),
        ("shadows.extract", dict(image=shadow, index=0)),
        ("salvage", dict(inputs=[text], format="text")),
        ("carve", dict(image=picture, types="png", all_space=True)),
        ("repair", dict(container=damaged, format="vhdx")),
        ("pst.rebuild", dict(input=archive)),
        ("pst.export", dict(input=archive)),
        ("match-attachments", dict(encrypted=inputs / "encrypted", source=[inputs / "export"])),
        ("adapter.run", dict(id="bulk_extractor", operation="scan", input=text,
                             unsandboxed=True, param=["threads=2"])),
    ]


def snapshot(binary, reply, output, op):
    assert reply["ok"], reply
    report = reply["result"]
    document = json.loads(Path(reply["manifest"]["path"]).read_bytes())
    assert reply["manifest"]["deterministic_sha256"] == document["deterministic_sha256"]
    check = subprocess.run([binary, "verify-output", reply["manifest"]["path"], "--json"],
                           capture_output=True, timeout=120)
    verified = json.loads(check.stdout)
    assert check.returncode == 0 and verified["result"]["manifest_self_consistent"], verified
    manifest = document["deterministic"]
    for entry in manifest["outputs"]:
        path = Path(manifest["output_root"]) / entry["path"]
        data = path.read_bytes()
        assert len(data) == entry["size"] and hashlib.sha256(data).hexdigest() == entry["sha256"], path
    if op == "adapter.run":
        assert report == json.loads((output / "adapter-result.json").read_bytes())
        report.pop("duration_seconds")
        manifest["facts"]["adapter"].pop("duration_seconds")
        # The result includes elapsed time and the safety inventory hashes that file.
        manifest["outputs"] = [entry for entry in manifest["outputs"]
                               if entry["path"] not in ("adapter-result.json", "output-safety.json")]
    fields = ("command", "exit_code", "inputs", "outputs", "facts", "stdout", "stderr")
    return report, {field: manifest[field] for field in fields}


def compare(binary, root, op, params):
    output = root / "output"
    case = root / (op + "-case")
    step = dict(op=op, params={**params, "output": output, "no_run_summary": True})
    command = [str(binary), "run", "--case", str(case), json.dumps(step, default=str), "--json"]
    cli = subprocess.run(command, capture_output=True, timeout=120)
    step_reply = json.loads(cli.stdout)
    assert cli.returncode == 0 and step_reply["result"]["status"] == "done", step_reply
    expected = snapshot(binary, step_reply["result"]["result"], output, op)
    if output.is_dir():
        shutil.rmtree(output)
    else:
        output.unlink()

    request = json.dumps({**step, "case": case}, default=str)
    actual = json.loads(amanecer_engine.call(request))
    assert snapshot(binary, actual, output, op) == expected, op
    log = [json.loads(line) for line in (case / "amanecer-steps.jsonl").read_text().splitlines()]
    assert len(log) == 2 and log[1]["prev_sha256"] == log[0]["entry_sha256"], op
    assert log[1]["manifest_deterministic_sha256"] == actual["manifest"]["deterministic_sha256"]
    if output.is_dir():
        shutil.rmtree(output)
    else:
        output.unlink()
    print(op, "matched CLI results, recovered output records and case manifests")


def check_conversion_approval(binary, root):
    case = root / "approval-case"
    image, output = root / "approval.raw", root / "approved-copy.raw"
    image.write_bytes(bytes(range(64)))
    request = {"op": "image.convert", "case": str(case),
               "params": {"image": str(image), "output": str(output)}}
    with patch.dict(os.environ, {"AMANECER_LARGE_WRITE_BYTES": "1"}):
        pending = json.loads(amanecer_engine.call(json.dumps(request)))
        assert pending["exit_code"] == 2 and pending["result"]["approvals_needed"] == ["large-write"]
        assert not output.exists() and not (case / "amanecer-steps.jsonl").exists()
        if os.name == "nt":
            return  # The terminal fixture uses a POSIX PTY.
        step_id = pending["result"]["step_id"]
        code, response, _ = terminal([str(binary), "approve", step_id, "--case", str(case)],
                                     os.environ.copy(), typed=step_id[-6:])
        assert code == 0, response
        completed = json.loads(amanecer_engine.call(json.dumps(request)))
        assert completed["ok"] and output.read_bytes() == image.read_bytes(), completed
        entry = json.loads((case / "amanecer-steps.jsonl").read_bytes())
        assert entry["approval"]["approvals"] == ["large-write"]
    print("Binding conversion honored the large-write approval and recorded its CLI confirmation")


def check_job_status(binary, root):
    case = root / "jobs-case"
    image = root / "job.raw"
    image.write_bytes(b"job evidence")
    step = json.dumps({"op": "image.info", "params": {"image": str(image)}})
    queued = subprocess.check_output(
        [str(binary), "run", step, "--case", str(case), "--background", "--json"],
        timeout=30,
    )
    job = json.loads(queued)["result"]["job_id"]
    deadline = time.monotonic() + 30
    for job_id in (job, "j-" + "0" * 16):
        while True:
            reply = json.loads(amanecer_engine.call(json.dumps(
                {"op": "job.status", "params": {"case": str(case), "job_id": job_id}}
            )))
            if job_id != job:
                break
            assert reply["ok"], reply
            if reply["result"]["state"] not in ("queued", "running"):
                break
            assert time.monotonic() < deadline, reply
            time.sleep(0.025)
        cli = subprocess.run([str(binary), "job", "status", job_id, "--case", str(case), "--json"],
                             capture_output=True, timeout=30)
        assert reply == json.loads(cli.stdout) and cli.returncode == reply["exit_code"], reply
        if job_id == job:
            assert reply["result"]["result"]["status"] == "done", reply
        else:
            assert reply["exit_code"] == 2
    print("job.status matched CLI envelopes for a completed background job and a missing job")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rust", type=lambda name: Path(name).resolve(strict=True), required=True)
    parser.add_argument("--adapter-fixture", type=lambda name: Path(name).resolve(strict=True), required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="amanecer-binding-") as directory:
        root = Path(directory)
        check_conversion_approval(args.rust, root)
        check_job_status(args.rust, root)
        inputs = root / "inputs"
        inputs.mkdir()
        tools = root / "tools"
        tools.mkdir()
        executable = "bulk_extractor.exe" if os.name == "nt" else "bulk_extractor"
        shutil.copy2(args.adapter_fixture, tools / executable)
        for op, params in examples(inputs):
            env = {"PATH": str(tools), "AMANECER_ADAPTER_IMAGES": "{}"} if op == "adapter.run" else {}
            with patch.dict(os.environ, env):
                compare(args.rust, root, op, params)


if __name__ == "__main__":
    main()
