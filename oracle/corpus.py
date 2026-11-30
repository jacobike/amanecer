#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Run `recover` from both CLIs over the synthetic recovery matrix (tests/run_cases.py).

  python3 oracle/corpus.py WORKDIR --rust rust/target/release/amanecer [CASE ...]

Each case is built once in Docker. Both CLIs read the same host image variants. Every output
file is compared by SHA-256 (JSON reports after dropping version, path and timing fields), and
guest files are scored against the generator's own digests. Wall time and peak memory are
recorded for each run. Hosts and outputs are deleted after each case unless --keep is given.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
sys.path.insert(0, str(ROOT))
import run_cases  # noqa: E402

VARIANTS = ("host.raw", "host-nomft.raw", "host-discard.raw", "host-wrap.raw")
DROPPED = {"amanecer_version", "seconds", "elapsed", "elapsed_seconds", "duration_ms",
           "created", "started", "finished", "timestamp"}
SKIPPED = {"amanecer-run.json", "amanecer-run.txt"}


def build(work, name):
    case = work / name
    if not (case / "truth.json").exists():
        spec = run_cases.CASES[name]
        script = "/gen/make_real_case.py" if spec.startswith("real:") else "/gen/make_case.py"
        done = run_cases.docker(["python3", script, "--out", f"/w/{name}"]
                                + spec.replace("real:", "").split(), str(work))
        if not (case / "truth.json").exists():
            raise RuntimeError(f"{name}: generator failed: {done.stderr[-800:]}")
        if (case / "nomft-records.json").exists():
            (case / "host-nomft.raw").unlink(missing_ok=True)
    return case, json.loads((case / "truth.json").read_text())


def materialize(case, variant):
    """Return a real file for a host variant, writing derived ones sparsely."""
    path = case / variant
    if path.exists():
        return path, False
    if not run_cases.variant_exists(str(case), variant):
        return None, False
    with run_cases.open_variant(str(case), variant) as image, path.open("xb") as out:
        for offset in range(0, image.size, 1 << 20):
            block = image.read(offset, min(1 << 20, image.size - offset))
            if block.count(0) != len(block):
                out.seek(offset)
                out.write(block)
        out.truncate(image.size)
    run_cases._WRAP.clear()
    return path, True


def execute(command, log, timeout):
    started = time.perf_counter()
    with log.open("wb") as stream:
        child = subprocess.Popen(command, cwd=ROOT, stdout=stream, stderr=subprocess.STDOUT,
                                 env=dict(os.environ, PYTHONPATH=str(ROOT), PYTHONDONTWRITEBYTECODE="1"))
        while True:
            pid, status, usage = os.wait4(child.pid, os.WNOHANG)
            if pid:
                child.returncode = os.waitstatus_to_exitcode(status)
                break
            if time.perf_counter() - started > timeout:
                child.kill()
                os.wait4(child.pid, 0)
                child.returncode = "timeout"
                return dict(exit="timeout", seconds=timeout)
            time.sleep(0.01)
    scale = 1 if sys.platform == "darwin" else 1024
    return dict(exit=child.returncode, seconds=round(time.perf_counter() - started, 3),
                peak_mib=round(usage.ru_maxrss * scale / (1 << 20), 1))


def scrub(value, output):
    if isinstance(value, dict):
        return {k: scrub(v, output) for k, v in value.items() if k not in DROPPED}
    if isinstance(value, list):
        return [scrub(v, output) for v in value]
    if isinstance(value, str):
        return value.replace(str(output), "<output>")
    return value


def digests(output):
    """Relative path -> (comparison digest, raw content digest)."""
    found = {}
    for path in sorted(output.rglob("*")):
        if not path.is_file() or path.name in SKIPPED:
            continue
        with path.open("rb") as stream:
            raw = hashlib.file_digest(stream, "sha256").hexdigest()
        key = raw
        if path.suffix == ".json" and path.stat().st_size < 64 << 20 and "files" not in path.parts:
            try:
                value = scrub(json.loads(path.read_bytes()), output)
                if path.name == "output-safety.json":
                    value = _without_report_hashes(value)
                key = hashlib.sha256(json.dumps(value, sort_keys=True).encode()).hexdigest()
            except ValueError:
                pass
        found[path.relative_to(output).as_posix()] = (key, raw)
    return found


def _without_report_hashes(value):
    """The safety inventory repeats the hashes of the reports, which name the software version."""
    if isinstance(value, dict):
        if str(value.get("path", value.get("name", ""))).endswith(".json"):
            value = {k: v for k, v in value.items() if k not in ("sha256", "size")}
        return {k: _without_report_hashes(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_without_report_hashes(v) for v in value]
    return value


def truth_digests(truth):
    files = truth.get("files") or {}
    values = files.values() if isinstance(files, dict) else files
    found = []
    for item in values:
        if isinstance(item, str):
            found.append(item)
        elif isinstance(item, dict) and "sha256" in item:
            found.append(item["sha256"])
    return found


def wrong_verdicts(output, truth):
    """Files a CLI vouched for (`intact`, `complete (unchecked)`) whose bytes are not the truth's."""
    files = truth.get("files")
    if not isinstance(files, dict):
        return 0
    wrong = 0
    # A view without the container's log or child layer holds the earlier version of a file,
    # byte-exact. That is an older version, counted apart from a wrong verdict.
    older = truth.get("files_before") or {}
    # A chain's truth is the child's disk: only the merged view is held to it. The parent's own
    # listing rightly vouches for the versions the parent holds.
    differencing = "chain" in truth or {"parent", "child"} <= set(truth.get("set") or ())
    pattern = "chain-*/files-*-extracted.json" if differencing else "*/files-*-extracted.json"
    for listing in output.glob(pattern):
        for item in json.loads(listing.read_bytes()):
            name = item.get("path", "").lstrip("/")
            expected = files.get(name)
            if (item.get("status") in ("intact", "complete (unchecked)") and expected is not None
                    and item.get("sha256") != expected and item.get("sha256") != older.get(name)):
                wrong += 1
    return wrong


def run_variant(args, case, truth, image, variant):
    results, trees = {}, {}
    flags = ["--extract", "--no-run-summary", *args.extra]
    if variant in ("host-discard.raw", "host-wrap.raw"):
        flags += ["--capacity", "auto"]
    if truth.get("passphrase"):
        key = case / "passphrase.txt"
        key.write_text(truth["passphrase"])
        flags += ["--passphrase-file", str(key)]
    commands = {"python": [sys.executable, "-m", "amanecer"], "rust": [str(args.rust)]}
    for side in ("python", "rust"):
        output = case / f"out-{side}"
        shutil.rmtree(output, ignore_errors=True)
        log = args.work / "logs" / f"{case.name}-{variant}-{side}.log"
        results[side] = execute([*commands[side], "recover", str(image), "-o", str(output), *flags],
                                log, args.timeout)
        trees[side] = digests(output) if output.exists() else {}
        present = {raw for _, raw in trees[side].values()}
        results[side]["truth_files_exact"] = sum(d in present for d in truth_digests(truth))
        results[side]["outputs"] = len(trees[side])
        results[side]["wrong_verdicts"] = wrong_verdicts(output, truth) if output.exists() else 0
        shutil.rmtree(output, ignore_errors=True)
    py, rs = trees["python"], trees["rust"]
    difference = dict(
        only_python=sorted(py.keys() - rs.keys()), only_rust=sorted(rs.keys() - py.keys()),
        changed=sorted(n for n in py.keys() & rs.keys() if py[n][0] != rs[n][0]))
    match = results["python"]["exit"] == results["rust"]["exit"] and not any(difference.values())
    return dict(match=match, truth_total=len(truth_digests(truth)), **results,
                difference={k: v[:20] for k, v in difference.items()},
                difference_counts={k: len(v) for k, v in difference.items()})


def main():
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("work", type=Path)
    parser.add_argument("cases", nargs="*")
    parser.add_argument("--rust", type=Path, required=True)
    parser.add_argument("--variants", default=",".join(VARIANTS))
    parser.add_argument("--timeout", type=int, default=1800)
    parser.add_argument("--keep", action="store_true")
    parser.add_argument("--extra", default="",
                        help="more recover switches for both CLIs, comma separated (headerless,deleted,carve)")
    args = parser.parse_args()
    args.work = args.work.resolve()
    args.extra = ["--" + name for name in args.extra.split(",") if name]
    args.rust = args.rust.resolve()
    (args.work / "logs").mkdir(parents=True, exist_ok=True)
    subprocess.run(["docker", "build", "-q", "-t", run_cases.IMG, str(ROOT / "tests/gen")],
                   check=True, capture_output=True)
    report_path = args.work / "corpus-parity.json"
    report = json.loads(report_path.read_text()) if report_path.exists() else {}
    for name in args.cases or list(run_cases.CASES):
        try:
            case, truth = build(args.work, name)
            for variant in args.variants.split(","):
                image, derived = materialize(case, variant)
                if image is None:
                    continue
                row = report[f"{name}/{variant}"] = run_variant(args, case, truth, image, variant)
                print(f"{'MATCH ' if row['match'] else 'DIFFER'} {name:24s} {variant:16s} "
                      f"exit {row['python']['exit']}/{row['rust']['exit']}  exact "
                      f"{row['python']['truth_files_exact']}/{row['rust']['truth_files_exact']} of "
                      f"{row['truth_total']}  {row['python']['seconds']}s/{row['rust']['seconds']}s  "
                      f"{row['difference_counts']}  wrong-verdicts "
                      f"{row['python']['wrong_verdicts']}/{row['rust']['wrong_verdicts']}", flush=True)
                if derived:
                    image.unlink()
                report_path.write_text(json.dumps(report, indent=1) + "\n")
        except (OSError, RuntimeError, ValueError, KeyError) as error:
            report[f"{name}/error"] = str(error)
            report_path.write_text(json.dumps(report, indent=1) + "\n")
            print(f"ERROR  {name}: {error}", flush=True)
        finally:
            if not args.keep:
                shutil.rmtree(args.work / name, ignore_errors=True)
    rows = [v for v in report.values() if isinstance(v, dict) and "match" in v]
    matched = sum(v["match"] for v in rows)
    errors = sum(k.endswith("/error") for k in report)
    print(f"{matched}/{len(rows)} variants matched, {errors} case errors")
    return int(matched != len(rows) or errors > 0)


if __name__ == "__main__":
    sys.exit(main())
