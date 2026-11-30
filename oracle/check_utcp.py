"""Exercise the generated manual with the Python UTCP client and CLI plugin."""

import asyncio
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import shlex
import shutil
import statistics
import subprocess
import sys
import tempfile
import time

from utcp.utcp_client import UtcpClient

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from amanecer.interface import steps  # noqa: E402


def executable_path(root, rust):
    if rust is None:
        return
    # Keep the published manual byte-for-byte unchanged. Put the selected binary
    # first on PATH for the UTCP plugin's CLI subprocess.
    binary = root / ("amanecer.exe" if os.name == "nt" else "amanecer")
    shutil.copy2(rust, binary)
    os.environ["PATH"] = str(root) + os.pathsep + os.environ.get("PATH", "")


def compare_reference(image, reference, result, case, rust):
    args = {"image": str(image), "no_hash_inputs": True}
    cmd = [sys.executable, "-m", "amanecer", "call", "image.info", json.dumps(args),
           "--case", str(reference), "--json"]
    py = json.loads(subprocess.check_output(cmd, cwd=ROOT))
    assert py["result"]["result"] == result["result"]["result"]
    assert py["result"]["step"]["step_id"] == result["result"]["step"]["step_id"]
    rust_log = steps.read_log(str(case / steps.STEPLOG))
    py_log = steps.read_log(str(reference / steps.STEPLOG))
    assert not steps.verify_chain(rust_log)
    left, right = rust_log[0], py_log[0]
    for key in ("step", "seq", "inputs", "outputs", "output_root", "exit_code", "result_sha256"):
        assert left[key] == right[key], (key, left[key], right[key])
    manifest = case / left["manifest"]
    assert manifest.with_suffix(".txt").is_file()
    native_doc = json.loads(manifest.read_bytes())
    python_doc = json.loads((reference / right["manifest"]).read_bytes())
    for doc in (native_doc, python_doc):
        assert hashlib.sha256(json.dumps(doc["deterministic"], ensure_ascii=False, sort_keys=True,
                                         indent=2).encode()).hexdigest() == doc["deterministic_sha256"]
    for doc in (native_doc, python_doc):
        det = doc["deterministic"]
        det.pop("software")
        det["options"].pop("log")
        det["argv"] = [arg for arg in det["argv"] if not arg.startswith("--log=")]
    assert native_doc["deterministic"] == python_doc["deterministic"], (native_doc, python_doc)
    assert json.loads(subprocess.check_output([rust, "verify-output", str(manifest), "--json"])
                      )["result"]["manifest_self_consistent"]
    for operation, params in (
        ("image.verify", {"image": str(image), "no_hash_inputs": True}),
        ("probe", {"image": str(image), "quick": True, "no_hash_inputs": True}),
        ("capacity", {"image": str(image), "host_offset": 0, "no_hash_inputs": True}),
        ("verify-output", {"target": str(manifest)}),
        ("tools.list", {"format": "fs/ntfs"}),
        ("tools.check", {"ids": ["autopsy", "qemu-img"]}),
        ("capabilities", {"image": str(image)}),
    ):
        native = json.loads(subprocess.check_output([
            rust, "call", operation, json.dumps(params), "--case", str(case.with_name("other-ops")), "--json"]))
        expected = json.loads(subprocess.check_output(
            [*cmd[:4], operation, json.dumps(params), "--case", str(reference.with_name("other-reference")), "--json"],
            cwd=ROOT))
        assert native["result"]["result"] == expected["result"]["result"], operation

    args = {"image": str(image), "no_hash_inputs": True, "no_run_summary": True}
    command = [rust, "call", "image.info", json.dumps(args), "--case", str(case), "--json"]
    commands = [subprocess.Popen(command, stdout=subprocess.PIPE) for _ in range(3)]
    for process in commands:
        stdout, _ = process.communicate(timeout=15)
        assert process.returncode == 0 and json.loads(stdout)["ok"]
    entries = steps.read_log(str(case / steps.STEPLOG))
    assert len(entries) == 4 and not steps.verify_chain(entries)
    assert len({entry["manifest"] for entry in entries}) == 4
    assert steps.replay(str(case / steps.STEPLOG), str(reference.parent / "replay"))["verified"]
    command[command.index(str(case))] = str(reference)
    assert json.loads(subprocess.check_output(command))["ok"]
    mixed_entries = steps.read_log(str(reference / steps.STEPLOG))
    assert len(mixed_entries) == 2 and not steps.verify_chain(mixed_entries)
    assert not (reference / mixed_entries[-1]["manifest"]).with_suffix(".txt").exists()
    altered = reference / steps.STEPLOG
    damaged = altered.read_bytes().replace(b'"exit_code": 0', b'"exit_code": 1', 1)
    altered.write_bytes(damaged)
    failed = subprocess.run(command, capture_output=True)
    assert failed.returncode != 0 and altered.read_bytes() == damaged
    assert "fails hash-chain verification" in json.loads(failed.stdout)["error"]["message"]

    evidence = image.read_bytes()
    denied = subprocess.run([rust, "call", "image.info", json.dumps(args), "--case",
                             str(image.parent), "--json"], capture_output=True)
    assert denied.returncode == 2 and "overlaps evidence" in json.loads(denied.stdout)["error"]["message"]
    if os.name != "nt":
        other = case / "linked-case"
        other.mkdir()
        (other / steps.STEPLOG).symlink_to(image)
        linked = subprocess.run([rust, "call", "image.info", json.dumps(args),
                                 "--case", str(other), "--json"], capture_output=True)
        assert linked.returncode != 0 and image.read_bytes() == evidence


def benchmark(root, image, rust, repeats):
    modes = {"python": [sys.executable, "-m", "amanecer"], "rust": [str(rust)]}
    values = {mode: [] for mode in modes}
    params = json.dumps({"image": str(image), "no_hash_inputs": True})
    expected = {"kind": "raw", "path": str(image), "size": image.stat().st_size}
    for i in range(repeats + 1):
        for mode in (("python", "rust") if i % 2 == 0 else ("rust", "python")):
            case = root / f"bench-{i}-{mode}"
            cmd = [*modes[mode], "call", "image.info", params, "--case", str(case), "--json"]
            start = time.perf_counter()
            stdout = subprocess.check_output(cmd, cwd=ROOT)
            elapsed = (time.perf_counter() - start) * 1000
            result = json.loads(stdout)["result"]
            assert result["result"] == expected and result["step"]["status"] == "done"
            log = steps.read_log(str(case / steps.STEPLOG))
            assert len(log) == 1 and not steps.verify_chain(log)
            manifest = case / log[0]["manifest"]
            assert manifest.is_file() and manifest.with_suffix(".txt").is_file()
            if i:
                values[mode].append(round(elapsed, 4))
    medians = {mode: statistics.median(samples) for mode, samples in values.items()}
    print("Case-logged image.info call", medians, "ms")
    return dict(platform=platform.platform(), python=platform.python_version(), repeats=repeats,
                median_ms=medians, samples_ms=values)


def compare_evidence(root, image, rust):
    case = root / "shared registry"
    python = [sys.executable, "-m", "amanecer"]
    native = [str(rust)]

    def register(command, image):
        argv = [*command, "evidence", "register", "--case", str(case), "--json", "--", str(image)]
        return json.loads(subprocess.check_output(argv, cwd=ROOT))["result"]

    first = register(python, image)
    cached = register(native, image)
    assert not first["already_registered"] and cached["already_registered"]
    assert first == dict(cached, already_registered=False)
    extra = root / "evidence-②.raw"
    extra.write_bytes(b"another piece of evidence")
    added = register(native, extra)
    assert added["mtime_ns"] == extra.stat().st_mtime_ns
    assert added["id"] == f"ev-{hashlib.sha256(extra.read_bytes()).hexdigest()[:16]}"
    assert register(python, extra) == dict(added, already_registered=True)
    assert [steps.resolve_evidence(case, id) for id in (first["id"], added["id"])] == [str(image), str(extra)]

    files = [root / f"evidence-{i}.raw" for i in range(4)]
    for i, path in enumerate(files):
        path.write_bytes(bytes([i]))
    commands = [subprocess.Popen([rust, "evidence", "register", str(path), "--case", str(case), "--json"],
                                 stdout=subprocess.PIPE) for path in files]
    for command in commands:
        stdout, _ = command.communicate(timeout=20)
        assert command.returncode == 0 and json.loads(stdout)["ok"]
    registry = json.loads((case / "evidence.json").read_bytes())
    assert {record["path"] for record in registry.values()} == {str(path) for path in (image, extra, *files)}

    def inspect(evidence_id):
        return subprocess.run([rust, "call", "image.info", json.dumps({"image": evidence_id}),
                               "--case", str(case), "--json", "--timeout=10"],
                              capture_output=True, cwd=ROOT, timeout=15)

    observation = inspect(added["id"])
    assert observation.returncode == 0
    output = json.loads(observation.stdout)["result"]
    assert output["result"] == {"kind": "raw", "path": str(extra), "size": extra.stat().st_size}
    assert steps.read_log(case / steps.STEPLOG)[0]["step"]["params"]["image"] == str(extra)
    unknown = inspect("ev-0000000000000000")
    assert unknown.returncode != 0 and "unknown evidence id" in json.loads(unknown.stdout)["error"]["message"]
    extra.write_bytes(b"changed length")
    stale = inspect(added["id"])
    assert stale.returncode != 0
    assert "changed since it was registered" in json.loads(stale.stdout)["error"]["message"]
    print("Python and Rust shared evidence IDs, rejected stale records, and preserved concurrent registrations")


def compare_shadow_steps(root, shadow, no_shadow, rust):
    engines = {"python": [sys.executable, "-m", "amanecer"], "rust": [str(rust)]}
    for image, exit_code in ((shadow, 0), (no_shadow, 3)):
        observations = {}
        for mode, command in engines.items():
            case = root / f"shadows-{exit_code}-{mode}"
            params = json.dumps({"image": str(image), "no_hash_inputs": True})
            outcome = subprocess.run(
                [*command, "call", "shadows.list", params, "--case", str(case), "--json"],
                cwd=ROOT, capture_output=True, timeout=20)
            assert outcome.returncode == int(exit_code != 0), (mode, outcome.stdout, outcome.stderr)
            log = steps.read_log(case / steps.STEPLOG)
            assert len(log) == 1 and not steps.verify_chain(log)
            entry = log[0]
            assert entry["exit_code"] == exit_code
            manifest = json.loads((case / entry["manifest"]).read_bytes())["deterministic"]
            manifest.pop("software")
            manifest["options"].pop("log")
            manifest["argv"] = [arg for arg in manifest["argv"] if not arg.startswith("--log=")]
            observations[mode] = (json.loads(outcome.stdout)["result"]["result"],
                                  entry["result_sha256"], manifest)
        assert observations["rust"] == observations["python"], observations


async def main(rust, repeats, output):
    manual = (ROOT / "generated/utcp-manual.json").read_text(encoding="utf-8")
    if rust is None:
        # The installed amanecer command runs Rust. Select the reference interpreter
        # explicitly while retaining every generated argument and placeholder.
        document = json.loads(manual)
        interpreter = (subprocess.list2cmdline([sys.executable]) if os.name == "nt"
                       else shlex.quote(sys.executable))
        for tool in document["tools"]:
            for entry in tool["tool_call_template"]["commands"]:
                program, arguments = entry["command"].split(" ", 1)
                assert program == "amanecer"
                entry["command"] = f"{interpreter} -m amanecer {arguments}"
        manual = json.dumps(document)
    with tempfile.TemporaryDirectory(prefix="amanecer utcp ") as folder:
        image = Path(folder) / "evidence café.img"
        image.write_bytes(b"fixture")
        case = Path(folder) / "case space"
        executable_path(Path(folder), rust)
        client = await UtcpClient.create(config={"manual_call_templates": [{
            "name": "amanecer",
            "call_template_type": "text",
            "content": manual,
            "allowed_communication_protocols": ["cli"],
        }]})
        try:
            result = await client.call_tool("amanecer.image.info", {
                "params": {"image": str(image), "no_hash_inputs": True},
                "case": str(case),
            })
            assert result["ok"], result
            if rust is None:
                from amanecer import __version__
                assert result["amanecer_version"] == __version__
            assert result["result"]["result"] == {"kind": "raw", "path": str(image), "size": 7}
            assert result["result"]["step"]["status"] == "done"
            assert (case / "amanecer-steps.jsonl").is_file()
            if rust is not None:
                compare_reference(image, Path(folder) / "reference", result, case, rust)
                print("Rust case steps and manifests matched Python, including concurrent appends and replay")
                compare_evidence(Path(folder), image, rust)
                registered = await client.call_tool("amanecer.evidence.register", {
                    "params": {"path": str(image)}, "case": str(case)})
                assert registered["ok"] and registered["result"]["step"] is None
                evidence_id = registered["result"]["result"]["id"]
                reused = await client.call_tool("amanecer.image.info", {
                    "params": {"image": evidence_id, "no_hash_inputs": True}, "case": str(case)})
                assert reused["ok"] and reused["result"]["result"] == result["result"]["result"]
                adapters = await client.call_tool("amanecer.adapter.check", {
                    "params": {"ids": ["qemu-img"]}, "case": str(case)})
                assert adapters["ok"] and adapters["result"]["result"]["adapters"][0]["id"] == "qemu-img"
                capacity = await client.call_tool("amanecer.capacity", {
                    "params": {"image": str(image), "no_hash_inputs": True}, "case": str(case)})
                assert capacity["ok"] and capacity["result"]["result"]["mode"] == "genuine"
                capability = await client.call_tool("amanecer.capabilities", {
                    "params": {"image": str(image)}, "case": str(case)})
                assert capability["ok"] and capability["result"]["result"]["formats"] == ["image/raw"]
                from scan import client_fixture as scan_fixture
                scan, expected, stdout = scan_fixture(Path(folder))
                scanned = await client.call_tool("amanecer.scan", {
                    "params": {"image": str(scan), "image_format": "raw", "format": "qcow2", "no_hash_inputs": True},
                    "case": str(case)})
                assert scanned["ok"] and scanned["result"]["result"] == expected
                scan_step = scanned["result"]["step"]
                assert scan_step["status"] == "done"
                scan_record = next(entry for entry in steps.read_log(case / steps.STEPLOG)
                                   if entry["seq"] == scan_step["seq"])
                scan_manifest = case / scan_record["manifest"]
                assert json.loads(scan_manifest.read_bytes())["deterministic"]["stdout"] == stdout
                from vss_views import fixture as shadow_fixture
                shadow = Path(folder) / "shadow host.raw"
                shadow.write_bytes(shadow_fixture()[0])
                listed = await client.call_tool("amanecer.shadows.list", {
                    "params": {"image": str(shadow), "no_hash_inputs": True}, "case": str(case)})
                assert listed["ok"] and listed["result"]["step"]["status"] == "done"
                reference = json.loads(subprocess.check_output(
                    [sys.executable, "-m", "amanecer", "shadows", "list", str(shadow), "--json"],
                    cwd=ROOT, env=dict(os.environ, AMANECER_IMPL="python"), timeout=60))
                assert listed["result"]["result"] == reference["result"]
                compare_shadow_steps(Path(folder), shadow, image, rust)
                print("UTCP listed VSS stores through native read-only case execution")
            print("UTCP imported the manual and ran image.info through the case step log")
        finally:
            await client.close()
        if repeats:
            report = benchmark(Path(folder), image, rust, repeats)
            if output:
                output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rust", type=lambda path: Path(path).resolve())
    parser.add_argument("--repeats", type=int, default=0)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if args.repeats < 0 or (args.repeats and not args.rust) or (args.output and not args.repeats):
        parser.error("benchmarking requires --rust and positive --repeats")
    asyncio.run(main(args.rust, args.repeats, args.output))
