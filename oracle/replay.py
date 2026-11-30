"""Compare read-only and write-step case replay results from the Python and Rust CLIs."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import random
import statistics
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests" / "gen"))
from amanecer.interface import steps
from approvals import json_step, stage, terminal
from carve_samples import png


def main(rust, repeats, output):
    commands = {"python": [sys.executable, "-m", "amanecer"], "rust": [str(rust)]}
    env = dict(os.environ, AMANECER_LARGE_WRITE_BYTES=str(10 << 30))

    def record(mode, operation, params, case):
        result = subprocess.run([*commands[mode], "call", operation, json.dumps(params),
                                 "--case", str(case), "--json"], cwd=ROOT, env=env,
                                capture_output=True, timeout=20)
        assert result.returncode == 0, (mode, operation, result.stdout, result.stderr)

    with tempfile.TemporaryDirectory(prefix="amanecer-replay-") as directory:
        root = Path(directory)
        image = root / "media-é.raw"
        image.write_bytes(b"evidence" * 65536)
        case = root / "source"
        log = case / steps.STEPLOG
        for operation, flags in (("image.info", {}), ("image.verify", {}), ("probe", {"quick": True})):
            record("python", operation, {"image": str(image), **flags}, case)

        def replay(mode, source, into, flags=(), replay_env=env):
            start = time.perf_counter()
            result = subprocess.run([*commands[mode], "replay", str(source), "--into", str(into),
                                     "--json", *flags], cwd=ROOT, env=replay_env,
                                    capture_output=True, timeout=30)
            elapsed = (time.perf_counter() - start) * 1000
            doc = json.loads(result.stdout)
            assert result.returncode == doc["exit_code"], result
            doc.pop("amanecer_version")
            return doc, elapsed

        for fixture in ("fx.E01", "fx2.Ex01"):
            ewf = ROOT / "tests" / "fixtures" / fixture
            observed = {}
            for mode, command in commands.items():
                stdout = subprocess.check_output(
                    [*command, "image", "info", str(ewf)], cwd=ROOT, env=env, timeout=20)
                observed[mode] = stdout
                expected = dict(bytes=len(stdout), sha256=hashlib.sha256(stdout).hexdigest())
                manifest = root / f"{fixture}-{mode}.json"
                subprocess.run([*command, "image", "info", str(ewf), "--log", str(manifest), "--json"],
                               cwd=ROOT, env=env, capture_output=True, check=True, timeout=20)
                provenance = json.loads(manifest.read_bytes())["deterministic"]
                assert provenance["stdout"] == expected
                ewf_case = root / f"{fixture}-case-{mode}"
                record(mode, "image.info", {"image": str(ewf)}, ewf_case)
                entry, = steps.read_log(ewf_case / steps.STEPLOG)
                provenance = json.loads((ewf_case / entry["manifest"]).read_bytes())["deterministic"]
                assert provenance["stdout"] == expected
            assert observed["python"] == observed["rust"], fixture

        samples = {mode: [] for mode in commands}
        for trial in range(repeats + 1):
            results = {}
            for mode in commands if trial % 2 == 0 else reversed(commands):
                into = root / f"replay-{trial}-{mode}"
                results[mode], elapsed = replay(mode, log, into)
                entries = steps.read_log(into / "case" / steps.STEPLOG)
                assert len(entries) == 3 and not steps.verify_chain(entries)
                if trial:
                    samples[mode].append(round(elapsed, 4))
            assert results["python"] == results["rust"], results
            assert results["rust"]["result"]["verified"]

        timed, _ = replay("rust", log, root / "timed", ("--timeout", "10"))
        assert timed["result"]["verified"]
        image.write_bytes(b"changed")
        left, _ = replay("python", log, root / "changed-python")
        right, _ = replay("rust", log, root / "changed-rust")
        assert left == right, (left, right)
        assert not right["ok"] and "inputs differ (hash or size)" in right["result"]["steps"][0]["differences"]

        damaged = root / "damaged.jsonl"
        damaged.write_bytes(log.read_bytes().replace(b'"exit_code": 0', b'"exit_code": 1', 1))
        refused = root / "refused"
        result, _ = replay("rust", damaged, refused)
        assert result["result"]["chain_errors"] == ["entry 0: entry_sha256 does not match its content"]
        assert not result["ok"] and not result["result"]["steps"] and not refused.exists()

        sample = png(random.Random(42), w=24, h=24)
        image.write_bytes(bytes(4096) + sample + bytes(4096))
        originals = {}
        for mode in commands:
            source = root / f"write-source-{mode}"
            converted = root / f"converted-{mode}.raw"
            carved = root / f"carved-{mode}"
            record(mode, "image.convert", {"image": str(image), "output": str(converted)}, source)
            record(mode, "carve", {"image": str(image), "output": str(carved) + "/",
                                  "types": "png", "all_space": True, "no_text": True,
                                  "no_fragments": True}, source)
            entries = steps.read_log(source / steps.STEPLOG)
            assert len(entries) == 2 and not steps.verify_chain(entries)
            paths = [Path(record["path"]) for record in entries[1]["outputs"]]
            assert any((carved / path).read_bytes() == sample for path in paths)
            originals[mode] = source, converted, carved, paths

        for source_mode, (source, converted, carved, paths) in originals.items():
            responses = {}
            for mode in commands:
                into = root / f"write-replay-{source_mode}-{mode}"
                responses[mode], _ = replay(mode, source / steps.STEPLOG, into, ("--timeout", "10"))
                assert responses[mode]["result"]["verified"], responses[mode]
                assert (into / f"0000-{converted.name}").read_bytes() == image.read_bytes()
                for path in paths:
                    assert (into / f"0001-{carved.name}" / path).read_bytes() == (carved / path).read_bytes()
                entries = steps.read_log(into / "case" / steps.STEPLOG)
                assert len(entries) == 2 and not steps.verify_chain(entries)
            assert responses["python"] == responses["rust"], responses
            assert converted.read_bytes() == image.read_bytes()

        source, converted, carved, _ = originals["python"]
        responses = {}
        for mode in commands:
            into = root / f"approval-replay-{mode}"
            responses[mode], _ = replay(mode, source / steps.STEPLOG, into,
                                         replay_env=dict(env, AMANECER_LARGE_WRITE_BYTES="1"))
            assert sorted(path.name for path in into.iterdir()) == ["case"]
            pending = list((into / "case" / "pending").glob("*.json"))
            assert len(pending) == 2 and not (into / "case" / steps.STEPLOG).exists()
            for path in pending:
                request = json.loads(path.read_text())
                assert request["approvals_needed"] == ["large-write"]
                assert Path(request["step"]["params"]["output"]).parent == into
        assert responses["python"] == responses["rust"], responses
        assert [step["differences"] for step in responses["rust"]["result"]["steps"]] == [
            ["step needs an approval; not replayed"], ["step needs an approval; not replayed"]
        ]

        if os.name == "posix":
            approval_env = dict(env, AMANECER_LARGE_WRITE_BYTES="1")
            approval_env.pop(steps.CLIENT_ENV, None)
            approved_case = root / "approved-source"
            approved_output = root / "approved.raw"
            step = dict(op="image.convert", params={"image": str(image), "output": str(approved_output)})
            sid, _, _ = stage(commands["python"], approval_env, approved_case, step)
            status, transcript, _ = terminal([*commands["python"], "approve", sid, "--case",
                                              str(approved_case)], approval_env, sid[-6:])
            assert status == 0, transcript
            result = json_step(commands["python"], approval_env, approved_case, step)
            assert result["ok"] and approved_output.read_bytes() == image.read_bytes()
            entries = steps.read_log(approved_case / steps.STEPLOG)
            assert entries[0]["approval"]["approvals"] == ["large-write"]
            for mode in commands:
                into = root / f"approved-replay-{mode}"
                result, _ = replay(mode, approved_case / steps.STEPLOG, into, replay_env=approval_env)
                assert result["result"]["steps"][0]["differences"] == ["step needs an approval; not replayed"]
                assert not (into / f"0000-{approved_output.name}").exists()
                pending, = (into / "case" / "pending").glob("*.json")
                assert pending.stem != sid and not (into / "case" / "approvals").exists()

        write_samples = {mode: [] for mode in commands}
        for trial in range(repeats):
            for mode in commands if trial % 2 == 0 else reversed(commands):
                result, elapsed = replay(mode, source / steps.STEPLOG, root / f"write-bench-{trial}-{mode}")
                assert result["result"]["verified"], result
                write_samples[mode].append(round(elapsed, 4))

        image.write_bytes(bytes(4096) + sample + b"modified" + bytes(4096))
        left, _ = replay("python", source / steps.STEPLOG, root / "write-changed-python")
        right, _ = replay("rust", source / steps.STEPLOG, root / "write-changed-rust")
        assert left == right, (left, right)
        assert "outputs differ" in right["result"]["steps"][0]["differences"]
        assert converted.read_bytes() == bytes(4096) + sample + bytes(4096)
        assert carved.is_dir()
        print("Case replay matched Python for reads, relocated file and directory writes, changed evidence and approval requirements")
        if repeats:
            medians = {mode: statistics.median(values) for mode, values in samples.items()}
            write_medians = {mode: statistics.median(values) for mode, values in write_samples.items()}
            print("Three-step case replay median, ms", medians)
            print("Two-write case replay median, ms", write_medians)
            if output:
                output.write_text(json.dumps(dict(platform=platform.platform(), python=platform.python_version(),
                                                  repeats=repeats, median_ms=medians, samples_ms=samples,
                                                  write_median_ms=write_medians, write_samples_ms=write_samples),
                                             indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rust", required=True, type=lambda value: Path(value).resolve())
    parser.add_argument("--repeats", default=0, type=int)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if args.repeats < 0 or (args.output and not args.repeats):
        parser.error("sample output requires positive --repeats")
    main(args.rust, args.repeats, args.output)
