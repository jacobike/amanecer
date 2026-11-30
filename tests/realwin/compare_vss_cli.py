#!/usr/bin/env python3
"""Compare shadow listings, extracted volume bytes and Windows pre-deletion file hashes."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import uuid

from compare_refs_cli import CHUNK, ROOT, file_id, read_json, run_pair, sha256
from import_case import clip, extents, load_out


def windows_file_hash(volume, record, cluster):
    """Hash logical file bytes using ranges recorded by fsutil file queryextents."""
    size = int(record["size"])
    runs = clip(extents(record["extents"], cluster, 0), size)
    if size <= 0 or not runs:
        raise ValueError(f"missing Windows size or allocated extents for {record['path']}")
    volume_size = os.fstat(volume.fileno()).st_size
    digest = hashlib.sha256()
    pos = 0
    for run in sorted(runs, key=lambda item: item["file_offset"]):
        offset, length, physical = run["file_offset"], run["length"], run["host_offset"]
        if offset < pos or physical + length > volume_size:
            raise ValueError(f"invalid recorded extent for {record['path']}")
        while pos < offset:
            count = min(CHUNK, offset - pos)
            digest.update(bytes(count))
            pos += count
        volume.seek(physical)
        while length:
            chunk = volume.read(min(CHUNK, length))
            if not chunk:
                raise ValueError(f"incomplete snapshot extent for {record['path']}")
            digest.update(chunk)
            pos += len(chunk)
            length -= len(chunk)
    while pos < size:
        count = min(CHUNK, size - pos)
        digest.update(bytes(count))
        pos += count
    return digest.hexdigest()


def check_output(output, actual, reply, guid, records, cluster):
    if not reply["ok"]:
        raise ValueError(f"shadow extraction failed: {reply['error']}")
    stores = read_json(output / "shadows.json")
    if len(stores) != 1 or uuid.UUID(stores[0]["shadow_copy_id"]) != guid:
        raise ValueError("exported store differs from the Windows snapshot ID")
    paths = [name for name in actual if Path(name).suffix == ".raw"]
    if len(paths) != 1:
        raise ValueError("expected exactly one extracted raw volume")
    with (output / paths[0]).open("rb") as volume:
        recovered = {name: windows_file_hash(volume, record, cluster)
                     for name, record in records.items()}
    wrong = [name for name, digest in recovered.items() if digest != records[name]["sha256"].lower()]
    return dict(volume_sha256=actual[paths[0]], volume_size=stores[0]["size"],
                recovered_file_sha256=recovered, wrong_files=wrong)


def list_stores(launcher, image, timeout):
    run = subprocess.run([*launcher, "shadows", "list", str(image), "--no-hash-inputs", "--json"],
                         cwd=ROOT, env=dict(os.environ, AMANECER_IMPL="python", AMANECER_NATIVE="0"),
                         capture_output=True, timeout=timeout, check=True)
    reply = json.loads(run.stdout)
    if not reply["ok"] or reply["exit_code"]:
        raise ValueError(f"shadow listing failed: {reply['error']}")
    return json.loads("\n".join(reply["result"]["lines"]))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("truth_dir", type=Path, help="Windows OUT directory made by media/run.ps1")
    parser.add_argument("host_image", type=Path, help="preserved hostntfs.raw")
    parser.add_argument("--rust", type=Path, required=True)
    parser.add_argument("--json", type=Path, required=True, help="new result file")
    parser.add_argument("--pairs", type=int, default=3)
    parser.add_argument("--work-dir", type=Path)
    parser.add_argument("--timeout", type=int, default=1800)
    args = parser.parse_args()
    if args.pairs < 1 or args.timeout < 1:
        parser.error("pairs and timeout must be positive")
    if args.json.exists():
        parser.error("result file already exists")

    truth = load_out(args.truth_dir)
    shadow = truth["shadow"]
    if shadow["return"] != 0:
        raise ValueError("Windows reported a failed VSS capture")
    guid = uuid.UUID(shadow["id"])
    host = truth["host"]["HOSTNTFS"]
    records = {name: record for name, record in truth["cases"].items() if record["host"] == "HOSTNTFS"}
    if not records:
        raise ValueError("no Windows file truth records for HOSTNTFS")

    image, rust = args.host_image.resolve(), args.rust.resolve()
    identity, input_hash = file_id(image), sha256(image)
    launchers = {"python": [sys.executable, "-m", "amanecer"], "rust": [str(rust)]}
    listings = {name: list_stores(cli, image, args.timeout) for name, cli in launchers.items()}
    report = dict(windows=truth.get("windows"), python=sys.version, input_sha256=input_hash,
                  rust_sha256=sha256(rust), windows_shadow_id=str(guid), pairs=args.pairs,
                  windows_file_sha256={name: record["sha256"] for name, record in records.items()},
                  listings=listings)
    stores = [store for volume in listings["python"] if volume["volume_offset"] == host["partition_offset"]
              for store in volume["shadow_copies"] if uuid.UUID(store["shadow_copy_id"]) == guid]
    problems = []
    if listings["python"] != listings["rust"]:
        problems.append("shadow listings differ")
    if len(stores) != 1:
        problems.append("recorded Windows snapshot was missing or ambiguous")
    if not problems:
        result = run_pair(
            launchers, "Windows VSS snapshot", image, args.work_dir, args.timeout,
            lambda output, actual, reply: check_output(output, actual, reply, guid, records, host["cluster"]),
            "shadows extract", ["--volume-offset", str(host["partition_offset"]),
                                "--index", str(stores[0]["index"])], pairs=args.pairs)
        report["extraction"] = result
        problems.extend(result["problems"])
        for name, mode in result["modes"].items():
            if mode["wrong_files"]:
                problems.append(f"{name}: snapshot file hashes differ for {mode['wrong_files']}")
    if file_id(image) != identity:
        problems.append("input changed during comparison")
    report.update(ok=not problems, problems=problems)
    with args.json.open("x", encoding="utf-8") as stream:
        json.dump(report, stream, indent=2)
        stream.write("\n")
    for problem in problems:
        print(problem, file=sys.stderr)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
