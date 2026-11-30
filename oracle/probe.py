"""Compare full native probe with Python, including scanner findings and provenance."""

import argparse
import importlib.util
import json
import os
from pathlib import Path
import platform
import statistics
import subprocess
import sys
import tempfile
import time

from scan import fixture, qcow2_cases


ROOT = Path(__file__).resolve().parents[1]


def launch(command, args, request=None):
    started = time.perf_counter()
    process = subprocess.run([*command, *args], cwd=ROOT, env={**os.environ, "AMANECER_IMPL": "python"},
                             input=request, capture_output=True, timeout=60)
    return process, round((time.perf_counter() - started) * 1000, 4)


def read_reply(process):
    envelope = json.loads(process.stdout)
    envelope.pop("amanecer_version")
    assert envelope["exit_code"] == process.returncode, envelope
    return envelope


def deterministic(path):
    doc = json.loads(path.read_bytes())["deterministic"]
    doc.pop("software")
    return doc


def compare(commands, args, code=0, log=None):
    replies = []
    for command in commands.values():
        process, _ = launch(command, args)
        assert process.returncode == code, (command, process.stdout, process.stderr)
        result = read_reply(process) if "--json" in args else process.stdout
        provenance = None
        if log:
            provenance = deterministic(log)
            log.unlink()
            log.with_suffix(".txt").unlink()
            if isinstance(result, dict):
                result["manifest"].pop("deterministic_sha256")
        replies.append((result, process.stderr, provenance))
    assert replies[0] == replies[1], (args, replies)
    return replies[0][0]


def compare_clients(commands, root, image, expected):
    params = {"image": str(image), "no_hash_inputs": True}
    protocol = json.loads((ROOT / "generated" / "mcp-tools.json").read_text(encoding="utf-8"))["protocolVersion"]
    meta = {"io.modelcontextprotocol/protocolVersion": protocol, "io.modelcontextprotocol/clientCapabilities": {}}
    request = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
               "params": {"_meta": meta, "name": "probe", "arguments": params}}
    docs = []
    for mode, command in commands.items():
        case = root / f"{mode}-call"
        process, _ = launch(command, ["call", "probe", json.dumps(params), "--case", str(case), "--json"])
        reply = read_reply(process)["result"]
        assert reply["result"] == expected and reply["step"]["status"] == "done", reply
        log = case / "amanecer-steps.jsonl"
        step = json.loads(log.read_text(encoding="utf-8"))
        manifest = deterministic(case / step["manifest"])
        manifest["options"].pop("log")
        manifest["argv"] = [arg for arg in manifest["argv"] if not arg.startswith("--log=")]
        docs.append(manifest)

        case = root / f"{mode}-mcp"
        process, _ = launch(command, ["mcp", "--case", str(case)], json.dumps(request).encode() + b"\n")
        assert process.returncode == 0, process.stderr
        result = json.loads(process.stdout)["result"]
        assert not result["isError"], result
        result = result["structuredContent"]
        assert result["envelope"]["result"] == expected and result["step"]["status"] == "done", result
    assert docs[0] == docs[1], docs


def measure(commands, image, expected, repeats):
    samples = {mode: [] for mode in commands}
    for iteration in range(repeats):
        for mode in commands if iteration % 2 == 0 else reversed(commands):
            process, elapsed = launch(commands[mode], ["probe", str(image), "--json"])
            assert read_reply(process) == expected and not process.stderr
            samples[mode].append(elapsed)
    return dict(platform=platform.platform(), python=platform.python_version(), repeats=repeats,
                workload="full probe of a 128 MiB raw image with five embedded container formats",
                median_ms={mode: statistics.median(values) for mode, values in samples.items()},
                samples_ms=samples)


def check_unlocked(commands, root, log):
    if importlib.util.find_spec("cryptography") is None:
        return
    sys.path.insert(0, str(ROOT / "tests" / "crypto"))
    from luks_gen import luks1

    _, qcow, summary = next(qcow2_cases())
    offset = 4096
    plain = (bytes(offset) + qcow).ljust(64 << 10, b"\0")
    secret = b"synthetic probe passphrase"
    ciphertext, _ = luks1(plain, secret, iters=1000, stripes=19)
    image = root / "embedded.luks"
    image.write_bytes(ciphertext)
    key = root / "passphrase.txt"
    key.write_bytes(secret)
    args = ["probe", str(image), "--log", str(log), "--unlock", "luks", "--key-type", "passphrase",
            "--key-file", str(key), "--json"]
    result = compare(commands, args, log=log)["result"]
    assert result["image"]["kind"] == "luks (unlocked, read-only)"
    assert result["containers"] == [{"format": "qcow2", "offset": offset, "summary": summary}]


def run(commands, repeats, output):
    with tempfile.TemporaryDirectory(prefix="amanecer-probe-") as directory:
        root = Path(directory)
        image, anchors = fixture(root)
        log = root / "probe.json"
        args = ["probe", str(image)]
        envelope = compare(commands, [*args, "--json"])
        result = envelope["result"]
        assert list(dict.fromkeys(row["format"] for row in result["containers"])) == list(anchors)
        assert any("\n" in row["summary"] for row in result["containers"] if row["format"] == "qcow2")
        assert [entry["op"] for entry in result["next"]] == ["recover", "carve"]
        quick = compare(commands, [*args, "--quick", "--json"])["result"]
        assert not quick["containers"] and [entry["op"] for entry in quick["next"]] == ["carve"]
        compare(commands, args)
        compare(commands, [*args, "--log", str(log), "--no-hash-inputs", "--json"], log=log)
        compare(commands, [*args, "--log", str(log), "--no-hash-inputs"], log=log)
        compare_clients(commands, root, image, result)

        raw = root / "blank.raw"
        raw.write_bytes(bytes(1025))
        blank = compare(commands, ["probe", str(raw), "--json"])["result"]
        assert not blank["containers"] and [entry["op"] for entry in blank["next"]] == ["carve"]
        raw.write_bytes(b"")
        compare(commands, ["probe", str(raw), "--log", str(log), "--json"], code=3, log=log)
        compare(commands, ["probe", str(root / "missing.raw"), "--json"], code=2)
        compare(commands, ["probe", str(root / "missing.raw"), "--log", str(log), "--json"], code=2, log=log)
        check_unlocked(commands, root, log)
        print("Full and quick probe results, human output, manifests, call and MCP matched Python")

        if repeats:
            results = measure(commands, image, envelope, repeats)
            print("Full probe medians in ms", results["median_ms"])
            if output:
                output.write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rust", type=Path, required=True)
    parser.add_argument("--repeats", type=int, default=0)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if args.repeats < 0 or (args.output and not args.repeats):
        parser.error("sample output requires positive --repeats")
    commands = {"python": [sys.executable, "-m", "amanecer"], "rust": [str(args.rust.resolve())]}
    run(commands, args.repeats, args.output)


if __name__ == "__main__":
    main()
