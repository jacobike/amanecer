"""Compare native VDI chain recovery, artifacts, and provenance with Python."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
from uuid import UUID

from differencing_views import MIB, write_vdi
from ntfs_mft import ROOT, file_outputs, fixture


def given_and_same_host(root):
    paths = [root / name for name in ("parent.vdi", "middle layer café.vdi", "child.vdi")]
    parent, middle, child = paths
    base_ids, middle_ids = (UUID(int=21), UUID(int=22)), (UUID(int=23), UUID(int=24))
    write_vdi(parent, tuple(bytes([letter]) * MIB for letter in b"ABCD"), *base_ids)
    write_vdi(middle, (None, 0, b"M" * MIB, None), *middle_ids, parent=base_ids)
    write_vdi(child, (b"T" * MIB, None, None, None), UUID(int=25), UUID(int=26), parent=middle_ids)
    expected = b"T" * MIB + bytes(MIB) + b"M" * MIB + b"D" * MIB
    given = (["--parent", str(parent), "--parent", str(middle)], child, "chain-vdi00_0", expected)
    stacked = root / "same-host.raw"
    with stacked.open("wb") as output:
        for offset, path in zip((MIB, 3 * MIB, 5 * MIB), reversed(paths)):
            output.seek(offset)
            output.write(path.read_bytes())
    same_host = ([], stacked, "chain-vdi00_100000", expected)
    dangling = (["--parent", str(middle), "--no-guest"], child, "chain-vdi00_0", None)
    missing = ([], child, "chain-vdi00_0", b"T" * MIB + bytes(3 * MIB))
    return {"given": given, "same-host": same_host, "dangling": dangling, "missing": missing}


def inherited_ntfs(root):
    ntfs, *_ = fixture(root)
    guest = ntfs.read_bytes()
    parent, child = root / "ntfs-parent.vdi", root / "ntfs-child.vdi"
    ids = UUID(int=100), UUID(int=101)
    write_vdi(parent, tuple(guest[i:i + MIB] for i in range(0, len(guest), MIB)), *ids)
    changed = [None] * (len(guest) // MIB)
    changed[-1] = b"C" * MIB
    write_vdi(child, changed, UUID(int=102), UUID(int=103), parent=ids)
    return (["--parent", str(parent), "--extract", "--deleted", "--carve"], child,
            "chain-vdi00_0", guest[:-MIB] + b"C" * MIB)


def capture(root, launcher, workload):
    extra, image, label, expected = workload
    destination = root / "output"
    args = ["recover", str(image), "-o", str(destination), "--format", "vdi", "--image-format", "raw",
            "--no-host-fs", "--no-headerless", "--capacity", "none", "--json", *extra]
    env = dict(os.environ, AMANECER_IMPL="python", AMANECER_NATIVE="1")
    start = time.perf_counter()
    process = subprocess.run([*launcher, *args], cwd=ROOT, env=env,
                             capture_output=True, timeout=60, check=False)
    elapsed = (time.perf_counter() - start) * 1000
    assert process.returncode == 0, (process.stdout, process.stderr)
    envelope = json.loads(process.stdout)
    assert envelope["ok"]
    assert (destination / label / "chain.json").is_file()
    merged = destination / label / "guest.raw"
    if expected is None:
        assert not merged.exists()
    else:
        assert merged.read_bytes() == expected
        chain = json.loads((destination / label / "chain.json").read_bytes())
        assert chain["sha256_guest_raw"] == hashlib.sha256(expected).hexdigest()
    manifest = json.loads((destination / "amanecer-run.json").read_bytes())["deterministic"]
    manifest.pop("software")
    hashes = file_outputs(destination)
    for report in manifest["outputs"]:
        if Path(report["path"]).name not in ("report.json", "chain.json"):
            continue
        payload = (destination / report["path"]).read_bytes()
        assert report["size"] == len(payload)
        assert report["sha256"] == hashlib.sha256(payload).hexdigest()
        # The report identifies the running CLI version.
        document = json.loads(payload)
        document.pop("amanecer_version")
        normalized = json.dumps(document, ensure_ascii=True, indent=2).encode()
        assert payload.replace(json.dumps(envelope["amanecer_version"]).encode(), b'"version"', 1) == (
            json.dumps(dict(document, amanecer_version="version"), ensure_ascii=True, indent=2)
            .replace("\n", "\r\n" if os.name == "nt" else "\n").encode()
        ), report["path"]
        report.update(sha256=hashlib.sha256(normalized).hexdigest(), size=len(normalized))
        hashes[report["path"]] = report["sha256"]
    shutil.rmtree(destination)
    return elapsed, (envelope["result"], manifest, hashes)


def same(left, right, label):
    for stream, a, b in zip(("stdout", "manifest", "artifact hashes"), left, right):
        if stream == "manifest" and a != b:
            differences = {key: (a[key], b[key]) for key in a.keys() & b.keys() if a[key] != b[key]}
            assert a == b, (label, stream, differences)
        assert a == b, (label, stream, a, b)


def check_damaged_block_count(root, launchers):
    """A block count far beyond the file names stored blocks millions of times over. Both CLIs list
    the first such entries, count the rest, and recover the other container on the host."""
    import struct
    from recover_vhd import candidate_host, candidates_agree
    path = root / "block-count.vdi"
    write_vdi(path, tuple(bytes([letter]) * MIB for letter in b"AB"), UUID(int=31), UUID(int=32))
    good = path.read_bytes()
    damaged = bytearray(good)
    struct.pack_into("<I", damaged, 0x180, 0x7fffffff)
    notes = candidates_agree(root, launchers, "VDI block count beyond the file",
                             candidate_host(root, "block-count.raw", good, bytes(damaged)))
    listed = max(notes.values(), key=len)
    assert len(notes) == 2 and len(listed) >= 1001, (len(notes), len(listed))
    assert listed[999].endswith("implausible; skipped"), listed[999]
    assert listed[1000].endswith("more block map entries point to implausible stored blocks; skipped"), listed[1000]
    print("VDI with a damaged block count: entries listed up to a bound, the rest counted; reports match")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rust", required=True, type=lambda path: Path(path).resolve())
    parser.add_argument("--repeats", type=int, default=0)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if args.repeats < 0 or (args.output and args.repeats == 0):
        parser.error("sample output requires positive --repeats")
    results = []
    with tempfile.TemporaryDirectory(prefix="amanecer-vdi-chain-oracle-") as folder:
        root = Path(folder)
        workloads = given_and_same_host(root)
        workloads["inherited NTFS"] = inherited_ntfs(root)
        launchers = ([sys.executable, "-m", "amanecer"], [str(args.rust)])
        for name, workload in workloads.items():
            _, reference = capture(root, launchers[0], workload)
            _, rust = capture(root, launchers[1], workload)
            same(reference, rust, name)
            print(f"VDI chain {name}: output bytes, reports, and manifest match")
            if args.repeats:
                samples = {"python": [], "rust": []}
                for i in range(args.repeats):
                    for j in (i % 2, 1 - i % 2):
                        ms, snapshot = capture(root, launchers[j], workload)
                        same(reference, snapshot, name)
                        samples[("python", "rust")[j]].append(round(ms, 4))
                medians = {key: statistics.median(values) for key, values in samples.items()}
                print(medians)
                results.append(dict(workload=name, merged_bytes=len(workload[-1] or b""),
                                    median_ms=medians, samples_ms=samples))
        check_damaged_block_count(root, launchers)
    if args.output:
        report = dict(platform=platform.platform(), python=platform.python_version(),
                      repeats=args.repeats, workloads=results)
        args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
