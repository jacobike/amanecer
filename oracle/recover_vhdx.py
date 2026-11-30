"""Compare standalone VHDX recovery, log replay, and manifest with Python."""

import argparse
from contextlib import redirect_stdout
from dataclasses import dataclass
import hashlib
import io
import json
import os
from pathlib import Path
import platform
import shutil
import statistics
import struct
import subprocess
import sys
import tempfile
import time
from types import SimpleNamespace
from uuid import UUID

from ntfs_mft import COMPRESSED, DECODED, LIVE_NAME, NAME, PAYLOAD, ROOT, file_outputs, fixture
from diffgen import MiB, cmd_vhdxlog, write_vhdx


@dataclass
class Workload:
    name: str
    source: Path
    switches: list
    guest: bytes
    container: bytes
    replayed: bool | None = None
    merged_guest: bytes | None = None
    parent_match: str | None = None
    only_child: bool = True
    unknown_bitmap: bool = False


def fixtures(root):
    old, volume, *_ = fixture(root)
    media = old.read_bytes()
    image = root / "known.vhdx"
    payload = {i // MiB: (media[i:i + MiB], None) for i in range(0, len(media), MiB)}
    write_vhdx(image, len(media), MiB, payload)
    known = image.read_bytes()
    backup = bytearray(known)
    backup[:4096] = bytes(4096)
    backup[192 << 10:256 << 10] = bytes(64 << 10)

    new = root / "changed-ntfs.img"
    changed = bytearray(media)
    free, length = next((start, length) for start, length in volume.free_extents()
                        if length >= 8 * volume.cluster)
    offset = ((free + length - 2 * volume.cluster) // 4096) * 4096
    changed[offset:offset + 16] = b"logged NTFS data"
    new.write_bytes(changed)
    dirty = root / "known-dirty.vhdx"
    with redirect_stdout(io.StringIO()):
        cmd_vhdxlog(SimpleNamespace(seed=2, inp=image, old=old, new=new, out=dirty))
    dirty_media = dirty.read_bytes()
    lost = bytearray(dirty_media)
    lost[MiB:2 * MiB] = bytes(MiB)
    sparse_disk = root / "sparse-bat.vhdx"
    changed_sparse = root / "appended-ntfs.img"
    dirty_sparse = root / "appended-bat.vhdx"
    append = bytearray(media)
    assert not any(media[2 * MiB:3 * MiB])
    append[2 * MiB:2 * MiB + 4096] = b"new VHDX payload block".ljust(4096, b"\0")
    changed_sparse.write_bytes(append)
    write_vhdx(sparse_disk, len(media), MiB, {i: data for i, data in payload.items() if i != 2})
    with redirect_stdout(io.StringIO()):
        cmd_vhdxlog(SimpleNamespace(seed=3, inp=sparse_disk, old=old, new=changed_sparse, out=dirty_sparse))
    dirty_sparse_media = dirty_sparse.read_bytes()
    child_path = root / "child.avhdx"
    child_payload = dict(payload)
    absent = 64 << 10
    assert not any(media[absent:absent + 4096])
    first = bytearray(media[:MiB])
    first[absent:absent + 4096] = b"outside the sector bitmap".ljust(4096, b"\0")
    child_payload[0] = (first, [(0, absent), (absent + 4096, MiB)])
    del child_payload[2]
    guid = UUID("0c0613e9-27ee-4a10-a09b-ccafc9494731")
    write_vhdx(child_path, len(media), MiB, child_payload, has_parent=True,
               locator={"relative_path": ".\\Parent café.vhdx",
                        "parent_linkage": f"{{{guid}}}"})
    child = bytearray(child_path.read_bytes())
    struct.pack_into("<Q", child, 3 * MiB + 2 * 8, 2)
    parent_payload = dict(payload)
    inherited = b"this sector is inherited from the parent".ljust(4096, b"\0")
    parent_payload[0] = (media[:absent] + inherited + media[absent + 4096:MiB], None)
    parent_payload[2] = (b"suppressed by explicit child zero".ljust(MiB, b"\0"), None)
    given_guid, given_name = root / "other-name.vhdx", root / "Parent café.vhdx"
    write_vhdx(given_guid, len(media), MiB, parent_payload, dwg=guid)
    write_vhdx(given_name, len(media), MiB, parent_payload, dwg=UUID(int=9))
    merged = media[:absent] + inherited + media[absent + 4096:]

    def embedded(name, payload):
        path = root / (name + ".raw")
        path.write_bytes(bytes(MiB) + payload + bytes(MiB))
        return path

    yield Workload("known BAT with NTFS", embedded("known-bat", known), [], media, known)
    yield Workload("backup header and region table", embedded("backup", backup), [], media, backup)
    host = embedded("dirty", dirty_media)
    yield Workload("active log", host, [], changed, dirty_media, True)
    yield Workload("active log restores BAT entry", embedded("appended-bat", dirty_sparse_media),
                   [], append, dirty_sparse_media, True)
    yield Workload("replay disabled", host, ["--no-log-replay"], media, dirty_media, False)
    yield Workload("missing log sequence", embedded("lost", lost), [], media, lost, False)
    host = embedded("child", child)
    yield Workload("standalone child sector bitmap", host, ["--no-chain"], media, child)
    missing_bitmap = bytearray(child)
    missing_bitmap[-MiB:] = bytes(MiB)
    guessed = bytes(first) + media[MiB:]
    yield Workload("unreadable sector bitmap", embedded("unknown-bitmap", missing_bitmap),
                   ["--no-chain"], guessed, missing_bitmap, unknown_bitmap=True)
    yield Workload("checkpoint chain without its parent", host, [], media, child, merged_guest=media)
    yield Workload("checkpoint chain matched by GUID", host, ["--parent", str(given_guid)],
                   media, child, merged_guest=merged, parent_match="vhdx_data_write_guid")
    yield Workload("checkpoint chain matched by locator name", host, ["--parent", str(given_name)],
                   media, child, merged_guest=merged, parent_match="name")
    same_host = root / "same-host.raw"
    with same_host.open("wb") as output:
        output.seek(MiB)
        output.write(child)
        output.seek(MiB, os.SEEK_CUR)
        output.write(given_guid.read_bytes())
    yield Workload("checkpoint parent on the same host", same_host, [],
                   media, child, merged_guest=merged, parent_match="vhdx_data_write_guid",
                   only_child=False)


def capture(root, launcher, workload):
    name, replayed = workload.name, workload.replayed
    destination = root / "output"
    args = [
        "recover", str(workload.source), "-o", str(destination), "--format", "vhdx", "--image-format", "raw",
        "--no-host-fs", "--no-headerless", "--capacity", "none", "--extract",
        "--deleted", "--json", *workload.switches,
    ]
    if workload.only_child:
        args.extend(("--only", str(MiB)))
    env = dict(os.environ, AMANECER_IMPL="python", AMANECER_NATIVE="1")
    start = time.perf_counter()
    result = subprocess.run([*launcher, *args], cwd=ROOT, capture_output=True, timeout=60, env=env)
    elapsed = (time.perf_counter() - start) * 1000
    assert result.returncode == 0, (name, result.returncode, result.stdout, result.stderr)
    body = json.loads(result.stdout)
    assert body["ok"], result.stdout
    label = "vhdx00_100000"
    folder = destination / label
    assert (folder / "guest.raw").read_bytes() == workload.guest, name
    assert (folder / "recovered.vhdx").read_bytes() == workload.container, name
    chain = destination / f"chain-{label}"
    assert chain.exists() == (workload.merged_guest is not None)
    if workload.merged_guest is not None:
        assert (chain / "guest.raw").read_bytes() == workload.merged_guest, name
        chain_report = json.loads((chain / "chain.json").read_bytes())
        if workload.parent_match is not None:
            assert chain_report["layers"][1]["matched_by"] == workload.parent_match
            assert chain_report["bytes_explicit_zero"] == MiB
    extracted = chain if workload.parent_match is not None else folder
    assert (extracted / "files-0" / LIVE_NAME[1:]).read_bytes() == PAYLOAD
    assert (extracted / "files-0" / COMPRESSED[1:]).read_bytes() == DECODED
    assert (extracted / "deleted-0" / NAME).read_bytes() == PAYLOAD
    patched = folder / "recovered-replayed.vhdx"
    assert patched.exists() == bool(replayed), name
    if replayed:
        media = patched.read_bytes()
        for header in (64 << 10, 128 << 10):
            assert media[header + 48:header + 64] == bytes(16)
    manifest = json.loads((destination / "amanecer-run.json").read_bytes())["deterministic"]
    manifest.pop("software")
    hashes = file_outputs(destination)
    marker = b'"amanecer_version": ' + json.dumps(body["amanecer_version"]).encode()
    for output in manifest["outputs"]:
        output_path = destination / output["path"]
        if output_path.name not in ("report.json", "chain.json"):
            continue
        report = output_path.read_bytes()
        assert output["size"] == len(report)
        assert output["sha256"] == hashlib.sha256(report).hexdigest()
        assert report.count(marker) == 1, (marker, report)
        report = report.replace(marker, b'"amanecer_version": "version"')
        hashes[output["path"]] = hashlib.sha256(report).hexdigest()
        output.update(sha256=hashes[output["path"]], size=len(report))
    report = (folder / "report.json").read_bytes().replace(marker, b'"amanecer_version": "version"')
    details = json.loads(report)["format_details"]
    assert ("newer_version_may_exist" in details) == (replayed is False), (name, details)
    if workload.unknown_bitmap:
        assert details["bitmap_unknown"] == [0], (name, details)
        assert {"file_offset": 4 * MiB, "length": MiB} in json.loads(report)["unconfirmed_file_ranges"]
    summary = (destination / "summary.json").read_bytes()
    shutil.rmtree(destination)
    return elapsed, (body["result"], manifest, hashes, report, summary)


def compare(reference, actual, name):
    for part, expected, found in zip(("stdout", "manifest", "hashes", "report", "summary"), reference, actual):
        if part == "manifest" and expected != found:
            changes = {key: (expected.get(key), found.get(key))
                       for key in expected.keys() | found.keys() if expected.get(key) != found.get(key)}
            assert not changes, (name, part, changes)
        assert expected == found, (name, part, expected, found)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rust", required=True, type=lambda path: Path(path).resolve())
    parser.add_argument("--repeats", type=int, default=0)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if args.repeats < 0 or (args.output and not args.repeats):
        parser.error("sample output requires positive repeats")
    launchers = ([sys.executable, "-m", "amanecer"], [str(args.rust)])
    results = []
    with tempfile.TemporaryDirectory(prefix="amanecer-vhdx-oracle-") as folder:
        root = Path(folder)
        for workload in fixtures(root):
            name = workload.name
            _, reference = capture(root, launchers[0], workload)
            _, native = capture(root, launchers[1], workload)
            compare(reference, native, name)
            print(f"VHDX {name}: recovery media, reports, and manifest match")
            if args.repeats:
                samples = {"python": [], "rust": []}
                for i in range(args.repeats):
                    for j in (i % 2, 1 - i % 2):
                        elapsed, snapshot = capture(root, launchers[j], workload)
                        compare(reference, snapshot, name)
                        samples[("python", "rust")[j]].append(round(elapsed, 4))
                medians = {key: statistics.median(values) for key, values in samples.items()}
                print(medians)
                results.append(dict(workload=name, guest_bytes=len(workload.guest),
                                    median_ms=medians, samples_ms=samples))
    if args.output:
        data = dict(platform=platform.platform(), python=platform.python_version(),
                    repeats=args.repeats, workloads=results)
        args.output.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
