#!/usr/bin/env python3
"""Compare the Python and standalone Rust CLIs on captured Windows ReFS hosts."""

import argparse
import csv
import hashlib
import json
import os
import shutil
import statistics
from pathlib import Path
import subprocess
import sys
import tempfile
import time

from import_case import HOSTFILE, extents, load_out

ROOT = Path(__file__).resolve().parents[2]
REFS_HOSTS = {label: HOSTFILE[label] for label in ("REFS4K", "REFS64K", "DEVDRV")}
CHUNK = 8 << 20


def read_json(path):
    with path.open(encoding="utf-8-sig") as stream:
        return json.load(stream)


def sha256(path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for data in iter(lambda: stream.read(CHUNK), b""):
            digest.update(data)
    return digest.hexdigest()


def file_id(path):
    info = path.stat()
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns


def within(root, path):
    resolved = (root / path).resolve(strict=True)
    if not resolved.is_relative_to(root.resolve()):
        raise ValueError(f"reported output is outside its recovery directory: {path}")
    return resolved


def truth_names(records, *, basename=False):
    result = {}
    for path, digest in records.items():
        key = path.replace("\\", "/").strip("/").lower()
        if basename:
            key = key.rsplit("/", 1)[-1]
        if key in result:
            raise ValueError(f"ambiguous Windows truth path: {path}")
        result[key] = digest.lower()
    return result


def csv_rows(path):
    if not path.exists():
        return []
    with path.open(newline="", encoding="utf-8-sig") as stream:
        return list(csv.DictReader(stream))


def score(truth, observed):
    exact = []
    missing = []
    wrong = []
    false_intact = []
    for key, expected in sorted(truth.items()):
        status, actual = observed.get(key, (None, None))
        if actual == expected:
            exact.append(key)
        elif actual is None:
            missing.append(key)
        else:
            wrong.append(key)
        if actual != expected and (status or "").startswith("intact"):
            false_intact.append(key)
    return dict(
        expected=len(truth), exact=len(exact), missing=missing, wrong=wrong,
        false_intact=false_intact,
    )


def manifest_snapshot(output):
    manifest = read_json(output / "amanecer-run.json")["deterministic"]
    manifest.pop("software", None)
    artifacts = {}
    original_hashes = {}
    for record in manifest["outputs"]:
        name = record["path"]
        path = within(output, name)
        actual = sha256(path)
        if path.stat().st_size != record["size"] or actual != record["sha256"]:
            raise ValueError(f"output bytes differ from the run manifest: {name}")
        original_hashes[name] = actual
        if len(Path(name).parts) == 2 and path.name in ("report.json", "chain.json"):
            report = read_json(path)
            if "amanecer_version" in report:
                del report["amanecer_version"]
                normalized = json.dumps(report, ensure_ascii=True, indent=2).encode("ascii")
                record["sha256"] = hashlib.sha256(normalized).hexdigest()
                record["size"] = len(normalized)
        artifacts[name] = record["sha256"]
    actual_paths = {p.relative_to(output).as_posix() for p in output.rglob("*") if p.is_file()}
    if actual_paths - {"amanecer-run.json", "amanecer-run.txt"} != artifacts.keys():
        raise ValueError("run manifest and output directory list different artifacts")
    return manifest, artifacts, original_hashes


def recover_check(output, case, anchor, original_hashes, reply):
    live = case["live"]
    lines = (reply.get("result") or {}).get("lines", [])
    skipped = any("a live (allocated) file; skipped" in line for line in lines)
    summary_path = output / "summary.json"
    summaries = read_json(summary_path) if summary_path.exists() else []
    if live:
        if reply["exit_code"] != 3 or summaries or not skipped:
            raise ValueError("the Windows-recorded live container was not skipped")
        return dict(skipped_live=True)
    if skipped:
        raise ValueError("the Windows-recorded deleted container was classified as live")
    expected = truth_names(case["files"])
    if not summaries and reply["exit_code"] == 3:
        return dict(skipped_live=False, guest=score(expected, {}), container_sha256=None)
    matches = [row for row in summaries if row["header"] == anchor and row["format"] == case["kind"]]
    if len(matches) != 1 or reply["exit_code"] != 0:
        raise ValueError(f"expected one {case['kind']} result at host offset {anchor:#x}")
    report = within(output, matches[0]["report"])
    guest_offset = int(case["partition_offset"])
    observed = {}
    for row in csv_rows(report.parent / f"files-{guest_offset:x}.csv"):
        key = row["path"].replace("\\", "/").strip("/").lower()
        if key not in expected:
            continue
        name = row.get("extracted_as")
        digest = None
        if name:
            artifact = within(report.parent, name).relative_to(output.resolve()).as_posix()
            digest = original_hashes.get(artifact)
            if not digest or digest != row.get("sha256"):
                raise ValueError(f"guest file hash differs from the verdict CSV: {name}")
        if key in observed:
            raise ValueError(f"ambiguous recovered guest path: {row['path']}")
        observed[key] = row["status"], digest
    container = report.parent / f"recovered.{case['kind']}"
    digest = original_hashes.get(container.relative_to(output.resolve()).as_posix())
    if not digest or read_json(report).get("sha256_recovered_container") != digest:
        raise ValueError("recovered container hash differs from the recovery report")
    return dict(skipped_live=False, guest=score(expected, observed), container_sha256=digest,
                container_exact=digest == case["sha256"].lower())


def undelete_check(output, expected, offset, artifact_hashes, reply):
    if reply["exit_code"] != 0:
        raise ValueError("undelete failed on the recorded ReFS partition")
    folder = f"deleted-{offset:x}"
    extracted = {}
    for name, digest in artifact_hashes.items():
        path = Path(name)
        if path.parts[0] == folder and path.name.lower() in expected:
            key = path.name.lower()
            if key in extracted:
                raise ValueError(f"ambiguous extracted deleted file basename: {path.name}")
            extracted[key] = digest
    observed = {}
    for row in csv_rows(output / f"{folder}.csv"):
        key = row["path"].replace("\\", "/").rsplit("/", 1)[-1].lower()
        if key in expected:
            if key in observed:
                raise ValueError(f"ambiguous deleted verdict basename: {key}")
            observed[key] = row["status"], extracted.get(key)
    return dict(deleted=score(expected, observed))


def invoke(launcher, operation, image, output, options, timeout, check):
    start = time.perf_counter()
    run = subprocess.run(
        [*launcher, *operation.split(), str(image), "-o", str(output), "--image-format", "raw",
         "--no-hash-inputs", "--json", *options],
        cwd=ROOT, capture_output=True, timeout=timeout,
        env=dict(os.environ, AMANECER_IMPL="python", AMANECER_NATIVE="0"),
    )
    elapsed = round(time.perf_counter() - start, 4)
    stderr = run.stderr.decode("utf-8", "replace")
    try:
        reply = json.loads(run.stdout)
    except (UnicodeDecodeError, json.JSONDecodeError) as err:
        raise ValueError(f"{operation} produced no JSON reply (exit {run.returncode}): {stderr.strip()}") from err
    if run.returncode != reply["exit_code"] or run.returncode not in (0, 3):
        raise ValueError(f"{operation} exit {run.returncode}: {reply.get('error')}; {stderr.strip()}")
    manifest, artifacts, actual = manifest_snapshot(output)
    result = check(output, actual, reply)
    comparison = {
        "result": reply.get("result"), "error": reply.get("error"), "stderr": stderr,
        "manifest": manifest, "artifacts": artifacts, "truth": result,
    }
    return comparison, {"wall_seconds": elapsed, "exit_code": run.returncode, **result}


def run_pair(launchers, job, image, work, timeout, check, operation, options, recorded=None, pairs=1):
    observations = {}
    compared = {}
    problems = []
    with tempfile.TemporaryDirectory(prefix="refs-cli-", dir=work) as folder:
        output = Path(folder) / "output"
        timings = {name: [] for name in launchers}
        for index in range(pairs):
            order = list(launchers) if index % 2 == 0 else list(reversed(launchers))
            for name in order:
                try:
                    snapshot, result = invoke(
                        launchers[name], operation, image, output, options, timeout, check
                    )
                    if name in compared and snapshot != compared[name]:
                        problems.append(f"{name}: outputs changed in pair {index + 1}")
                    else:
                        compared[name] = snapshot
                    observations[name] = result
                    timings[name].append(result["wall_seconds"])
                except (ValueError, OSError, KeyError, subprocess.TimeoutExpired) as err:
                    problems.append(f"{name}: {err}")
                finally:
                    if output.exists():
                        shutil.rmtree(output)
            if problems:
                break
        for name, result in observations.items():
            result["samples_seconds"] = timings[name]
            result["wall_seconds"] = statistics.median(timings[name])
    record = recorded or {}
    minimum = record.get("extracted_correct")
    different_artifacts = []
    if len(compared) == 2:
        for key, value in compared["python"].items():
            if value != compared["rust"][key]:
                problems.append(f"Python and Rust differ in {key}")
        for name, result in observations.items():
            by_truth = result.get("guest", result.get("deleted", {}))
            if by_truth.get("false_intact"):
                problems.append(f"{name}: false intact for {', '.join(by_truth['false_intact'])}")
            if minimum is not None and by_truth["exact"] < minimum:
                problems.append(f"{name}: {by_truth['exact']} exact files is below the recorded {minimum}")
            if record.get("identical") and not result.get("container_exact"):
                problems.append(f"{name}: container hash differs from the recorded exact result")
        python, rust = (compared[name]["artifacts"] for name in ("python", "rust"))
        different_artifacts = sorted(path for path in python.keys() | rust.keys()
                                     if python.get(path) != rust.get(path))
    print(f"{job}: {'; '.join(problems) if problems else 'Python and Rust match'}", flush=True)
    return dict(job=job, operation=operation, options=options, modes=observations,
                recorded_minimum=minimum, different_artifacts=different_artifacts,
                parity=not problems, problems=problems)


def host_anchor(record, host):
    kind = record["format"]
    if kind not in ("vhd", "vhd-dynamic", "vhd-fixed", "vhdx"):
        raise ValueError(f"unexpected ReFS case container format: {kind}")
    target = int(record["size"]) - 512 if kind == "vhd-fixed" else 0
    for item in extents(record["extents"], int(host["cluster"]), int(host["partition_offset"])):
        first = item["file_offset"]
        if first <= target < first + item["length"]:
            return item["host_offset"] + target - first
    raise ValueError(f"Windows did not record a physical anchor for {record['path']}")


def capture_arg(text):
    label, separator, path = text.partition("=")
    if label not in REFS_HOSTS or not separator or not path:
        raise argparse.ArgumentTypeError("expected REFS4K, REFS64K or DEVDRV followed by =PATH")
    return label, Path(path)


def archived_hashes(truth_dir):
    path = truth_dir / "host-images.sha256"
    if not path.exists():
        return {}
    records = {}
    for line in path.read_text(encoding="utf-8-sig").splitlines():
        if line.strip():
            digest, filename = line.split(maxsplit=1)
            records[filename.lstrip("*")] = digest.lower()
    return records


def read_history(truth_dir):
    results = truth_dir / "results.json"
    validation = truth_dir / "validation.json"
    recovery = read_json(results).get("after", {}) if results.exists() else {}
    deleted = {}
    if validation.exists():
        for host in read_json(validation):
            deleted[host["label"]] = sum(
                bool(row.get("undelete_sha256_ok"))
                for row in host["files_with_truth"] if "/del/" in row["name"].lower()
            )
    return recovery, deleted


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("truth_dir", type=Path, help="Windows OUT records or tests/realwin/refs")
    parser.add_argument("hosts_dir", type=Path, help="directory containing exported raw ReFS host disks")
    parser.add_argument("--rust", required=True, type=Path, help="standalone Rust executable")
    parser.add_argument("--capture", action="append", type=capture_arg,
                        help="label=raw-path for explicit captures; selects just these labels")
    parser.add_argument("--work-dir", type=Path, help="scratch volume for temporary CLI files")
    parser.add_argument("--pairs", type=int, default=3, help="paired runs per job, alternating CLI order")
    parser.add_argument("--timeout", type=int, default=1200, help="seconds allowed per CLI call")
    parser.add_argument("--json", required=True, type=Path, help="new JSON parity report")
    args = parser.parse_args()
    if args.pairs < 1:
        parser.error("--pairs must be positive")
    if args.timeout <= 0:
        parser.error("--timeout must be positive")
    if not args.rust.is_file() or not os.access(args.rust, os.X_OK):
        parser.error("--rust must name the standalone executable")
    if args.json.exists() or args.json.is_symlink():
        parser.error("JSON result must be a new file")
    args.truth_dir = args.truth_dir.resolve()
    records = load_out(args.truth_dir)
    if not records["cases"] and (args.truth_dir / "truth-raw.json").is_file():
        records = read_json(args.truth_dir / "truth-raw.json")
    captures = dict(args.capture or [
        (label, args.hosts_dir / name) for label, name in REFS_HOSTS.items()
    ])
    if args.capture and len(captures) != len(args.capture):
        parser.error("supply each capture label once")
    expected_hashes = archived_hashes(args.truth_dir)
    recovery_history, deleted_history = read_history(args.truth_dir)
    evidence = {}
    for label, path in captures.items():
        host = records["host"].get(label)
        plain_path = args.truth_dir / f"plain-{label}.json"
        if not (host and path.is_file() and plain_path.is_file()):
            parser.error(f"missing raw capture or recorded ReFS host/plain-file truth for {label}: {path}")
        source = path.resolve()
        identity = file_id(source)
        if identity[2] != int(host["disk_size"]):
            parser.error(f"{label} capture size differs from Windows record: {source}")
        digest = sha256(source)
        want = expected_hashes.get(REFS_HOSTS[label])
        if want and digest != want:
            parser.error(f"{label} SHA-256 differs from the archived capture: {source}")
        rows = read_json(plain_path)
        plain = truth_names({row["path"]: row["sha256"] for row in rows
                             if "/del/" in row["path"].replace("\\", "/").lower()},
                            basename=True)
        cases = [(key, case) for key, case in records["cases"].items() if case["host"] == label]
        if not cases:
            parser.error(f"missing Windows container truth for {label}")
        evidence[label] = source, identity, digest, host, plain, cases, bool(want)

    launchers = {"python": [sys.executable, "-m", "amanecer"], "rust": [str(args.rust.resolve())]}
    captured = {}
    for label, (source, identity, digest, host, plain, cases, archived) in evidence.items():
        jobs = []
        host_offset = int(host["partition_offset"])
        for key, raw in cases:
            anchor = host_anchor(raw, host)
            kind = "vhdx" if raw["format"] == "vhdx" else "vhd"
            case = dict(raw, kind=kind, live=key.endswith("-live"))
            previous = recovery_history.get(f"{key}/host.raw", {}) if archived else {}
            jobs.append(run_pair(
                launchers, key, source, args.work_dir, args.timeout,
                lambda output, hashes, reply: recover_check(output, case, anchor, hashes, reply),
                "recover", ["--format", kind, "--only", str(anchor), "--host-offset", str(host_offset),
                            "--capacity", "none", "--shadows", "none", "--no-headerless",
                            "--no-guest", "--extract"],
                previous, pairs=args.pairs,
            ))
        jobs.append(run_pair(
            launchers, f"{label} deleted ReFS files", source, args.work_dir, args.timeout,
            lambda output, hashes, reply: undelete_check(output, plain, host_offset, hashes, reply),
            "undelete", ["--volume-offset", str(host_offset)],
            {"extracted_correct": deleted_history.get(label)} if archived else None, pairs=args.pairs,
        ))
        if file_id(source) != identity:
            raise ValueError(f"{label} input changed during the comparison")
        captured[label] = dict(path=str(source), sha256=digest, size=identity[2], jobs=jobs)
    ok = all(job["parity"] for capture in captured.values() for job in capture["jobs"])
    with args.json.open("x", encoding="utf-8") as report:
        json.dump(dict(ok=ok, pairs=args.pairs, python=sys.version, rust_sha256=sha256(args.rust),
                       windows=records.get("windows"), captures=captured), report, indent=2)
        report.write("\n")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
