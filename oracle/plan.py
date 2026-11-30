"""Compare the standalone planner with Python, including identifiers and side effects."""

import argparse
import json
import os
from pathlib import Path
import platform
import statistics
import subprocess
import sys
import tempfile
import time


ROOT = Path(__file__).resolve().parents[1]
WANTS = ("inspect", "deleted-files", "carve", "containers", "mail", "mail-export",
         "shadows", "capacity", "verify", "convert", "salvage", "verify-output")


def invoke(command, args, env):
    started = time.perf_counter()
    result = subprocess.run([*command, *args], cwd=ROOT, env=env, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, check=False, timeout=30)
    elapsed = (time.perf_counter() - started) * 1000
    stdout = result.stdout
    options = args[:args.index("--")] if "--" in args else args
    if "--json" in options:
        stdout = json.loads(stdout)
        stdout.pop("amanecer_version")
    return (result.returncode, stdout, result.stderr), elapsed


def compare(commands, args, env, expected=0):
    observations = [invoke(command, args, env)[0] for command in commands.values()]
    assert observations[0] == observations[1], (args, observations)
    assert observations[0][0] == expected, (args, observations[0])
    return observations[0][1]


def snapshot(root):
    return {str(path.relative_to(root)): (path.is_symlink(), path.stat().st_size if path.is_file() else None)
            for path in root.rglob("*")}


def compare_mcp(commands, root, params, expected, env):
    protocol = json.loads((ROOT / "generated" / "mcp-tools.json").read_text(encoding="utf-8"))["protocolVersion"]
    meta = {"io.modelcontextprotocol/protocolVersion": protocol, "io.modelcontextprotocol/clientCapabilities": {}}
    request = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
               "params": {"_meta": meta, "name": "plan", "arguments": params}}
    for mode, command in commands.items():
        case = root / f"{mode} mcp case"
        run = subprocess.run([*command, "mcp", "--case", str(case)], cwd=ROOT, env=env,
                             input=json.dumps(request).encode() + b"\n", capture_output=True,
                             check=True, timeout=30)
        reply = json.loads(run.stdout)["result"]
        content = reply["structuredContent"]
        assert not reply["isError"] and content["step"] is None
        assert content["envelope"]["result"] == expected
        assert not (case / "amanecer-steps.jsonl").exists()


def run(commands, repeats):
    with tempfile.TemporaryDirectory(prefix="amanecer-plan-") as folder:
        root = Path(folder)
        first = root / "café 🐋.raw"
        second = root / "a raw.dd"
        first.write_bytes(bytes(132))
        second.write_bytes(bytes(47))
        output = root / "case outputs"
        output.mkdir()
        (output / "undelete").mkdir()
        if os.name != "nt":
            (output / "carve").symlink_to(root / "no-target")
        goal_file = root / "plan.json"
        goal_file.write_text(json.dumps({"want": "salvage", "from": [str(first), str(second)],
                                        "into": str(output)}), encoding="utf-8")
        baseline = snapshot(root)
        env = {**os.environ, "AMANECER_LARGE_WRITE_BYTES": "132"}

        for want in WANTS:
            request = json.dumps({"want": want, "from": [str(first), str(second)], "into": str(output),
                                  "key_file": "key input", "unlock": "bitlocker", "key_type": "recovery-password",
                                  "filter": {"types": "jpg,pdf"}})
            args = ["plan", request, "--from", str(second), "--into", str(root / "ignored")]
            plan = compare(commands, [*args, "--json"], env)["result"]
            assert plan["executes_nothing"] and plan["matched_rules"] == [f"structured: {want}"]
            compare(commands, args, env)

        for text in ("undecidable", "recover deleted files", "carve JPG photos and deleted files",
                     "export PST messages", "repair my PST", "check recovered output files",
                     "what fake USB drive capacity", "verify E01 acquisition hash", "convert to raw image",
                     "extract virtual machine snapshots", "previous versions on LUKS", "ransomware on ntfs",
                     "carve JPEG\u0301", "what² is being scanned", "vhd²", "A" * 4096 + " export PST"):
            args = ["plan", "--from", str(first), "--from", str(second), "--into", str(output), text]
            compare(commands, [*args, "--json"], env)

        compare(commands, ["plan", "--goal-file", str(goal_file), "--json", "ignored goal"], env)
        compare(commands, ["plan", "--json", "--", "--json"], env)
        for goal in ({"want": "salvage", "from": []}, {"want": "mail"}, {"want": "carve"}):
            compare(commands, ["plan", json.dumps(goal), "--json"], env)
        for goal in ({}, {"want": "unknown"}, {"want": "inspect", "extra": 1},
                     {"want": "carve", "filter": {"types": "PDF"}}, {"want": "inspect", "from": "\0"}):
            compare(commands, ["plan", json.dumps(goal), "--json"], env, expected=2)
        compare(commands, ["plan", "--json"], env, expected=2)
        compare(commands, ["plan", "--from", "--json"], env, expected=2)

        case = root / "absent case"
        params = {"goal": "recover deleted files", "source": [str(first)], "into": str(output)}
        call = compare(commands, ["call", "plan", json.dumps(params), "--case", str(case), "--json"], env)
        assert snapshot(root) == baseline, "planning must leave source, output and case paths untouched"
        compare_mcp(commands, root, params, call["result"]["result"], env)
        print("Plan IDs, approval estimates, rule order, human output and no-write behavior matched Python")

        args = ["plan", "recover deleted files", "--from", str(first), "--into", str(output), "--json"]
        expected = compare(commands, args, env)
        samples = {mode: [] for mode in commands}
        for iteration in range(repeats):
            for mode in commands if iteration % 2 == 0 else reversed(commands):
                (exit_code, stdout, stderr), elapsed = invoke(commands[mode], args, env)
                assert exit_code == 0 and stdout == expected and not stderr
                samples[mode].append(round(elapsed, 4))
        return dict(platform=platform.platform(), python=platform.python_version(), repeats=repeats,
                    workload="deleted-file plan with two proposed output operations",
                    median_ms={mode: statistics.median(values) for mode, values in samples.items()} if repeats else {},
                    samples_ms=samples)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rust", type=Path, required=True)
    parser.add_argument("--repeats", type=int, default=0)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if args.repeats < 0 or (args.output and not args.repeats):
        parser.error("sample output requires positive --repeats")
    commands = {"python": [sys.executable, "-m", "amanecer"], "rust": [str(args.rust.resolve())]}
    results = run(commands, args.repeats)
    if args.repeats:
        print("Planner medians in ms", results["median_ms"])
    if args.output:
        args.output.write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
