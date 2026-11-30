"""Compare the standalone Rust PST/OST rebuild command with the Python reference."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import stat
import statistics
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "tests" / "gen")]
import pstgen
from tests.test_pst_infer import zero_btree_pages


def metadata(path):
    return json.loads(path.read_text(encoding="utf-8"))


def run(command, args, env):
    start = time.perf_counter()
    proc = subprocess.run([*command, *args], cwd=ROOT, env=env, capture_output=True,
                          encoding="utf-8", errors="strict")
    return proc, round((time.perf_counter() - start) * 1000, 3)


def capture(command, args, env, output, log, read_only):
    proc, elapsed = run(command, args, env)
    assert proc.returncode == 0, (proc.args, proc.returncode, proc.stdout, proc.stderr)
    doc = metadata(log)
    report = doc["deterministic"]
    assert report["stdout"]["bytes"] > 0
    assert report["exit_code"] == 0
    assert report["software"]["amanecer_version"]
    del report["software"]
    output_digest = hashlib.sha256(output.read_bytes()).hexdigest()
    assert report["outputs"][0]["sha256"] == output_digest
    if "--json" in args:
        stdout = json.loads(proc.stdout)
        del stdout["amanecer_version"]
        manifest = stdout["manifest"]
        assert manifest["deterministic_sha256"] == doc["deterministic_sha256"]
        del manifest["deterministic_sha256"]
    else:
        stdout = proc.stdout
    if "--no-run-summary" not in args:
        summary = log.with_suffix(".txt")
        text = summary.read_text(encoding="utf-8")
        assert f"sha256 {output_digest}" in text
        assert doc["deterministic_sha256"] in text
    else:
        assert not log.with_suffix(".txt").exists()
    for path in (output, log, log.with_suffix(".txt")):
        if path.exists():
            if os.name != "nt":
                assert stat.S_IMODE(path.stat().st_mode) == (0o444 if read_only else 0o644)
            if read_only:
                path.chmod(0o644)
            path.unlink()
    return (stdout, proc.stderr, report, output_digest), elapsed


def validate_failures(python, rust, env, source, output):
    log = output.with_name(output.name + ".amanecer-run.json")
    base = ["pst", "rebuild", str(source), str(output), "--json", "--no-run-summary"]
    for flag in (["--strip-tail", "-1"], ["--strip-tail", str(source.stat().st_size)], ["--strict"]):
        results = []
        for mode in (python, rust):
            proc, _ = run(mode, base + flag, env)
            assert proc.returncode == 2 and not output.exists(), (proc.args, proc.stdout, proc.stderr)
            result = json.loads(proc.stdout)
            assert not result["ok"] and result["result"] == {"lines": []}
            doc = metadata(log)
            assert result["manifest"]["deterministic_sha256"] == doc["deterministic_sha256"]
            deterministic = doc["deterministic"]
            del deterministic["software"]
            results.append((result["error"], proc.stderr, deterministic))
            log.unlink()
        assert results[0] == results[1], flag
    initial = source.read_bytes()
    for flags in (["--crypt", "bad"], ["--crypt", "3"], ["--layout", "ansi"], ["--scan=false"]):
        envelopes = []
        for mode in (python, rust):
            proc, _ = run(mode, base + flags, env)
            assert proc.returncode == 2 and not output.exists() and not log.exists()
            result = json.loads(proc.stdout)
            del result["amanecer_version"]
            envelopes.append(result)
        assert envelopes[0] == envelopes[1], (flags, envelopes)
    output.write_bytes(b"do not overwrite")
    for target in (output, source):
        proc, _ = run(rust, ["pst", "rebuild", str(source), str(target), "--json"], env)
        assert proc.returncode == 2, proc.stdout
        assert json.loads(proc.stdout)["error"]["class"] == "usage"
        assert output.read_bytes() == b"do not overwrite" and source.read_bytes() == initial
        assert not log.exists()
    output.unlink()
    if os.name != "nt":
        for alias in (output.hardlink_to, output.symlink_to):
            alias(source)
            proc, _ = run(rust, base, env)
            assert proc.returncode == 2 and not log.exists(), proc.stdout
            assert source.read_bytes() == initial
            output.unlink()
    proc, _ = run(rust, base + ["--log", str(source)], env)
    assert proc.returncode == 2 and not output.exists() and source.read_bytes() == initial
    # Sidecar collisions must leave prior reports untouched.
    summary = log.with_suffix(".txt")
    summary.write_text("existing report", encoding="utf-8")
    for mode in (python, rust):
        argv = [arg for arg in base if arg != "--no-run-summary"]
        proc, _ = run(mode, argv, env)
        response = json.loads(proc.stdout)
        assert proc.returncode == 2 and response["manifest"], (proc.stdout, proc.stderr)
        assert summary.read_text(encoding="utf-8") == "existing report"
        output.unlink()
        log.unlink()
    summary.unlink()
    # Reuse the generic verifier and confirm it can consume this command's file manifest.
    proc, _ = run(rust, base, env)
    assert proc.returncode == 0, proc.stderr
    proc, _ = run(rust, ["verify-output", str(log), "--json"], env)
    assert proc.returncode == 0 and json.loads(proc.stdout)["result"]["verified"]
    output.unlink()
    log.unlink()


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--rust", required=True, type=Path)
    cli.add_argument("--messages", type=int, default=20)
    cli.add_argument("--heap-block", type=int, default=400)
    cli.add_argument("--repeats", type=int, default=0)
    cli.add_argument("--output", type=Path)
    args = cli.parse_args()
    if args.messages < 2 or args.repeats < 0 or (args.output and not args.repeats):
        cli.error("at least two messages and positive repetitions for benchmark output")
    python = (sys.executable, "-m", "amanecer")
    rust = (str(args.rust.resolve()),)
    workloads = []
    with tempfile.TemporaryDirectory(prefix="amanecer-pst-rebuild-") as temp:
        root = Path(temp)
        imports = root / "imports"
        imports.mkdir()
        # The standard-library scanner runs without NumPy and without the compiled scan kernel.
        (imports / "sitecustomize.py").write_text("import sys\nsys.modules['numpy'] = None\n")
        env = dict(os.environ, AMANECER_IMPL="python", AMANECER_NATIVE="0",
                   PYTHONPATH=os.pathsep.join([str(imports), str(ROOT)]), PYTHONUTF8="1")
        output = root / "rebuilt.pst"
        log = output.with_name(output.name + ".amanecer-run.json")
        for name, layout, encoding, compression in (
            ("512-permute", "512", 1, False), ("4k-cyclic-zlib", "4k", 2, "all"),
        ):
            source = root / f"{name}.pst"
            pstgen.sample(str(source), layout, encoding, compression, messages=args.messages,
                          seed=5, heap_block=args.heap_block)
            data = source.read_bytes()
            damaged = root / f"damaged-{name}.pst"
            damaged.write_bytes(bytes(564) + zero_btree_pages(data, layout)[564:])
            argv = ["pst", "rebuild", str(damaged), str(output), "--crypt", str(encoding),
                    "--json", "--no-run-summary"]
            expected, _ = capture(python, argv, env, output, log, False)
            result, _ = capture(rust, argv, env, output, log, False)
            assert result == expected, name
            rows = result[0]["result"]["lines"]
            assert json.loads("\n".join(rows[rows.index("{"):]))["inferred_nodes"]["inferred"]
            samples = {"python": [], "rust": []}
            for repeat in range(args.repeats):
                pair = [("python", python), ("rust", rust)]
                for mode, command in pair if repeat % 2 == 0 else reversed(pair):
                    result, elapsed = capture(command, argv, env, output, log, False)
                    assert result == expected, name
                    samples[mode].append(elapsed)
            if args.repeats:
                medians = {mode: statistics.median(values) for mode, values in samples.items()}
                workloads.append(dict(workload=name, messages=args.messages, input_bytes=damaged.stat().st_size,
                                      median_ms=medians, samples_ms=samples))
                print(f"{name} median milliseconds {medians}")
            print(f"{name} damaged rebuild bytes, CLI output and manifest match")

            tail = b"custom trailer"
            source.write_bytes(data + tail)
            customs = root / "manifest files" / "custom.json"
            argv = ["--no-hash-inputs", "pst", "rebuild", str(source), str(output),
                    "--crypt", str(encoding), "--layout", layout, "--strip-tail", str(len(tail)),
                    "--extra-hashes", "--log", str(customs), "--quarantine-archive", "--read-only-outputs"]
            expected, _ = capture(python, argv, env, output, customs, True)
            result, _ = capture(rust, argv, env, output, customs, True)
            assert result == expected, name
            assert source.read_bytes() == data + tail
            print(f"{name} preserved index, tail stripping, plain text, sidecars and output modes match")
        validate_failures(python, rust, env, source, output)
        print("PST rebuild refusals, no-overwrite protections and manifest verification pass")
    if args.output:
        args.output.write_text(json.dumps(dict(
            platform=platform.platform(), python=platform.python_version(), repeats=args.repeats,
            python_backend="standard library scanner (NumPy and native extension disabled)",
            workloads=workloads,
        ), indent=2) + "\n")


if __name__ == "__main__":
    main()
