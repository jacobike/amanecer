"""Compare standalone VHD recovery and differencing chains against Python."""

import argparse
import hashlib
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
from dataclasses import dataclass, field
from uuid import UUID

from differencing_views import MIB, fixed_vhd
from diffgen import vhd_cks
from ntfs_mft import COMPRESSED, DECODED, LIVE_NAME, NAME, PAYLOAD, ROOT, file_outputs, fixture
from recover_vhdx import compare


def dynamic_vhd(guest, *, parent=None, padding=0, uuid=120, parent_uuid=121, absent=(), omitted=()):
    """Create an independently generated VHD with one MiB blocks and a copied footer."""
    assert len(guest) % MIB == 0
    footer = bytearray(512)
    footer[:8] = b"conectix"
    struct.pack_into(">IIQ", footer, 8, 2, 0x10000, 512)
    footer[28:32] = b"orcl"
    struct.pack_into(">QQ", footer, 40, len(guest), len(guest))
    struct.pack_into(">I", footer, 60, 4 if parent else 3)
    footer[68:84] = UUID(int=uuid).bytes
    struct.pack_into(">I", footer, 64, vhd_cks(footer, 64))
    header = bytearray(1024)
    header[:8] = b"cxsparse"
    struct.pack_into(">QQIIII", header, 8, 0xffffffffffffffff, 1536, 0x10000, len(guest) // MIB, MIB, 0)
    if parent:
        header[40:56] = UUID(int=parent_uuid).bytes
        encoded = parent.encode("utf-16-be")
        header[64:64 + len(encoded)] = encoded
        header[576:580] = b"W2ru"
    struct.pack_into(">I", header, 36, vhd_cks(header, 36))
    bat = bytearray(2048)
    payload = bytearray()
    for index, offset in enumerate(range(0, len(guest), MIB)):
        if index in omitted:
            struct.pack_into(">I", bat, index * 4, 0xffffffff)
            continue
        struct.pack_into(">I", bat, index * 4, (3584 + len(payload)) // 512)
        if parent:
            bitmap = bytearray(b"\xff" * 256 + bytes(256))
            for block, sector in absent:
                if index == block:
                    bitmap[sector // 8] &= ~(0x80 >> (sector % 8))
        else:
            bitmap = bytes(512)
        payload += bitmap + guest[offset:offset + MIB]
    return footer + header + bat + payload + bytes(padding) + footer


@dataclass
class Workload:
    name: str
    image: Path
    offset: int
    switches: list
    guest: bytes
    container: bytes
    volume: int | None
    merged: bytes | None = None
    inherited: list = field(default_factory=list)
    absent: int = 0
    only: bool = True


def fixtures(root):
    volume, *_ = fixture(root)
    guest = volume.read_bytes()
    embedded_at = MIB

    def embedded(name, container, cut=None):
        path = root / (name + ".raw")
        with path.open("wb") as out:
            out.seek(embedded_at)
            if cut is None:
                out.write(container)
            else:
                out.write(container[:cut])
                out.seek(4 * MIB)
                out.write(container[cut:])
        return path

    dynamic = dynamic_vhd(guest)
    yield Workload("dynamic", embedded("dynamic", dynamic), embedded_at, [], guest, dynamic, 0)
    damaged = bytearray(dynamic)
    damaged[:8] = b"damaged!"
    yield Workload("damaged leading footer", embedded("damaged", damaged), embedded_at, [], guest, damaged, 0)
    padded = dynamic_vhd(guest, padding=3584)
    yield Workload("Windows-style padded footer", embedded("padded", padded), embedded_at, [], guest, padded, 0)
    fragmented = embedded("fragmented", dynamic, cut=4096 + 24576)
    yield Workload("fragmented dynamic", fragmented, embedded_at, [], guest, dynamic, 0)
    last = len(guest) // MIB - 1
    partial = dynamic_vhd(guest, parent="base café.vhd", absent=[(last, 2047)])
    zero_tail = guest[:-512] + bytes(512)
    yield Workload("differencing no-chain", embedded("partial", partial), embedded_at, ["--no-chain"],
                   zero_tail, partial, 0)
    yield Workload("missing parent", embedded("missing", partial), embedded_at, [], zero_tail, partial, 0,
                   merged=zero_tail, absent=512)
    # the sector bitmaps of every block after the first lie in the second piece
    yield Workload("fragmented differencing", embedded("fragmented-partial", partial, cut=4096 + 24576),
                   embedded_at, [], zero_tail, partial, 0, merged=zero_tail, absent=512)

    base = root / "base café.vhd"
    base_guest = guest[:-512] + b"P" * 512
    parent_container = dynamic_vhd(base_guest, uuid=121)
    base.write_bytes(parent_container)
    child_guest = guest[:-1024] + b"C" * 512 + b"X" * 512
    child = dynamic_vhd(child_guest, parent=base.name, absent=[(0, 0), (last, 2047)])
    child_only = bytes(512) + child_guest[512:-512] + bytes(512)
    merged = base_guest[:512] + child_guest[512:-512] + base_guest[-512:]
    yield Workload("given parent and inherited NTFS", embedded("given", child), embedded_at,
                   ["--parent", str(base)], child_only, child, 0, merged=merged,
                   inherited=[(f"given:{base}", "vhd_uuid", 1024)])
    same = embedded("same-host", child)
    parent_offset = embedded_at + len(child) + MIB
    with same.open("r+b") as out:
        out.seek(parent_offset)
        out.write(parent_container)
    yield Workload("same-host parent", same, embedded_at, [], child_only, child, 0, merged=merged,
                   inherited=[(f"vhd01_{parent_offset:x}", "vhd_uuid", 1024)], only=False)

    alternate = root / "name fallback.vhd"
    fixed_vhd(alternate, base_guest, UUID(int=124))
    by_name = dynamic_vhd(child_guest, parent="directory\\Name FALLBACK.vhd", absent=[(0, 0), (last, 2047)])
    yield Workload("fixed parent matched by filename", embedded("name", by_name), embedded_at,
                   ["--parent", str(alternate)], child_only, by_name, 0, merged=merged,
                   inherited=[(f"given:{alternate}", "name", 1024)])

    intermediate = root / "intermediate.vhd"
    middle_guest = base_guest[:-1024] + b"M" * 512 + base_guest[-512:]
    intermediate.write_bytes(dynamic_vhd(middle_guest, parent=base.name, uuid=125, absent=[(last, 2047)]))
    top = dynamic_vhd(child_guest, parent=intermediate.name, parent_uuid=125, omitted=[last])
    first_bytes = last * MIB
    yield Workload("three layers with an absent block", embedded("third", top), embedded_at,
                   ["--parent", str(base), "--parent", str(intermediate)],
                   child_guest[:first_bytes] + bytes(MIB), top, 0,
                   merged=child_guest[:first_bytes] + middle_guest[first_bytes:],
                   inherited=[(f"given:{intermediate}", "vhd_uuid", MIB - 512),
                              (f"given:{base}", "vhd_uuid", 512)])
    yield Workload("dangling parent chain", embedded("dangling", top), embedded_at,
                   ["--parent", str(intermediate)], child_guest[:first_bytes] + bytes(MIB), top, 0,
                   merged=child_guest[:first_bytes] + middle_guest[first_bytes:-512] + bytes(512),
                   inherited=[(f"given:{intermediate}", "vhd_uuid", MIB - 512)], absent=512)

    partition = bytearray(MIB)
    partition[510:512] = b"\x55\xaa"
    partition[450] = 7
    struct.pack_into("<II", partition, 454, MIB // 512, len(guest) // 512)
    fixed_guest = bytes(partition) + guest
    path = root / "fixed.vhd"
    fixed_vhd(path, fixed_guest, UUID(int=122))
    fixed = path.read_bytes()
    yield Workload("fixed with partition table", embedded("fixed", fixed), embedded_at + len(fixed_guest),
                   [], fixed_guest, fixed, MIB)
    path = root / "unlocated.vhd"
    fixed_vhd(path, b"U" * (2 * MIB), UUID(int=123))
    unlocated = embedded("unlocated", path.read_bytes())
    yield Workload("fixed footer without a valid disk start", unlocated, 3 * MIB, [],
                   bytes(2 * MIB), bytes(2 * MIB + 512), None)


def capture(root, launcher, workload):
    name, offset, volume = workload.name, workload.offset, workload.volume
    destination = root / "output"
    args = ["recover", str(workload.image), "-o", str(destination), "--format", "vhd", "--image-format", "raw",
            "--no-host-fs", "--no-headerless", "--capacity", "none",
            "--extract", "--deleted", "--json", *workload.switches]
    if workload.only:
        args += ["--only", str(offset)]
    env = dict(os.environ, AMANECER_IMPL="python", AMANECER_NATIVE="1")
    start = time.perf_counter()
    result = subprocess.run([*launcher, *args], cwd=ROOT, capture_output=True, timeout=60, env=env)
    elapsed = (time.perf_counter() - start) * 1000
    assert result.returncode == 0, (name, result.returncode, result.stdout, result.stderr)
    body = json.loads(result.stdout)
    assert body["ok"], result.stdout
    label = f"vhd00_{offset:x}"
    folder = destination / label
    assert (folder / "guest.raw").read_bytes() == workload.guest, (name, folder)
    assert (folder / "recovered.vhd").read_bytes() == workload.container, name
    chain_folder = destination / f"chain-{label}"
    if workload.merged is not None:
        assert (chain_folder / "guest.raw").read_bytes() == workload.merged, name
        chain = json.loads((chain_folder / "chain.json").read_bytes())
        assert [(row["label"], row["matched_by"], row["bytes_served"]) for row in chain["layers"][1:]] == workload.inherited, chain
        assert chain["bytes_in_no_layer"] == workload.absent, chain
    else:
        assert not chain_folder.exists(), name
    files_folder = chain_folder if workload.inherited else folder
    if volume is not None:
        assert (files_folder / f"files-{volume:x}" / LIVE_NAME[1:]).read_bytes() == PAYLOAD, name
        assert (files_folder / f"files-{volume:x}" / COMPRESSED[1:]).read_bytes() == DECODED, name
        assert (files_folder / f"deleted-{volume:x}" / NAME).read_bytes() == PAYLOAD, name
    manifest = json.loads((destination / "amanecer-run.json").read_bytes())["deterministic"]
    manifest.pop("software")
    hashes = file_outputs(destination)
    report_key = f"{label}/report.json"
    reports = {}
    marker = b'"amanecer_version": ' + json.dumps(body["amanecer_version"]).encode()
    for output in manifest["outputs"]:
        key = output["path"]
        if not key.endswith(("/report.json", "/chain.json")):
            continue
        report = (destination / key).read_bytes()
        assert output["size"] == len(report)
        assert output["sha256"] == hashlib.sha256(report).hexdigest()
        assert report.count(marker) == 1, (marker, report)
        report = report.replace(marker, b'"amanecer_version": "version"')
        hashes[key] = hashlib.sha256(report).hexdigest()
        output.update(sha256=hashes[key], size=len(report))
        reports[key] = report
    if "fragmented" in name:
        placements = json.loads(reports[report_key])["fragments"]
        assert [(item["file_offset"], item["host_offset"]) for item in placements] == [(0, MIB), (28672, 4 * MIB)], placements
    summary = (destination / "summary.json").read_bytes()
    shutil.rmtree(destination)
    return elapsed, (body["result"], manifest, hashes, reports, summary)


def without_version(value):
    if isinstance(value, dict):
        return {key: without_version(item) for key, item in value.items() if key != "amanecer_version"}
    if isinstance(value, list):
        return [without_version(item) for item in value]
    return value


def candidate_host(root, name, *containers):
    """A host image with the containers one after another, a megabyte or more apart."""
    image = root / name
    with image.open("wb") as out:
        position = MIB
        for container in containers:
            out.seek(position)
            out.write(container)
            position = (position + len(container) + 2 * MIB - 1) // MIB * MIB
        out.truncate(position)
    return image


def candidates(root, launcher, image, flags=()):
    """Recover every candidate on a host: stdout, each output file's digest (reports without the
    version) and the notes of each candidate."""
    destination = root / "candidates-output"
    result = subprocess.run([*launcher, "recover", str(image), "-o", str(destination), "--image-format", "raw",
                             "--no-host-fs", "--no-headerless", "--capacity", "none", "--no-run-summary",
                             "--no-guest", *flags], cwd=ROOT, capture_output=True, timeout=180,
                            env=dict(os.environ, AMANECER_IMPL="python", AMANECER_NATIVE="1"))
    assert result.returncode == 0, (launcher, image.name, result.returncode, result.stdout, result.stderr)
    hashes, notes = {}, {}
    for path in sorted(destination.rglob("*")):
        if not path.is_file() or path.name in ("amanecer-run.json", "output-safety.json"):
            continue
        data = path.read_bytes()
        if path.suffix == ".json":
            value = json.loads(data.replace(str(destination).encode(), b"<output>"))
            data = json.dumps(without_version(value), sort_keys=True).encode()
            if path.name == "report.json":
                notes[path.parent.name] = value["notes"]
        hashes[str(path.relative_to(destination))] = hashlib.sha256(data).hexdigest()
    stdout = result.stdout.replace(str(destination).encode(), b"<output>")
    shutil.rmtree(destination)
    return stdout, hashes, notes


def candidates_agree(root, launchers, name, image, flags=()):
    """Both CLIs finish the host and agree on everything written; returns the notes per candidate."""
    reference = candidates(root, launchers[0], image, flags)
    native = candidates(root, launchers[1], image, flags)
    for part, expected, found in zip(("stdout", "outputs", "notes"), reference, native):
        assert expected == found, (name, part, expected, found)
    return reference[2]


def check_candidates(root, launchers):
    """A candidate that cannot be assembled is reported, and the others on the host are recovered."""
    guest = b"".join(bytes([index + 1]) * MIB for index in range(2))
    good = dynamic_vhd(guest)
    path = root / "empty.vhd"
    fixed_vhd(path, b"", UUID(int=77))
    notes = candidates_agree(root, launchers, "fixed footer of an empty disk",
                             candidate_host(root, "empty-fixed.raw", good, path.read_bytes()))
    assert len(notes) == 2 and [
        "fixed VHD footer found, but no partition table that fits it; nothing assembled"] in notes.values(), notes
    odd = bytearray(good)
    struct.pack_into(">II", odd, 512 + 32, 513, 0)
    struct.pack_into(">I", odd, 512 + 36, vhd_cks(odd[512:1536], 36))
    notes = candidates_agree(root, launchers, "block size of no whole sectors",
                             candidate_host(root, "odd-block.raw", good, bytes(odd)))
    assert len(notes) == 2 and any(
        found[:1] == ["dynamic header has no usable block size"] for found in notes.values()), notes
    print("VHD candidates that cannot be assembled are reported; the others are recovered", flush=True)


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
    with tempfile.TemporaryDirectory(prefix="amanecer-vhd-oracle-") as folder:
        root = Path(folder)
        for workload in fixtures(root):
            name = workload.name
            _, reference = capture(root, launchers[0], workload)
            _, native = capture(root, launchers[1], workload)
            compare(reference, native, name)
            print(f"VHD {name}: recovery media, reports, and manifest match", flush=True)
            if args.repeats:
                samples = {"python": [], "rust": []}
                for i in range(args.repeats):
                    for j in (i % 2, 1 - i % 2):
                        elapsed, snapshot = capture(root, launchers[j], workload)
                        compare(reference, snapshot, name)
                        samples[("python", "rust")[j]].append(round(elapsed, 4))
                medians = {key: statistics.median(values) for key, values in samples.items()}
                print(medians, flush=True)
                results.append(dict(workload=name, guest_bytes=len(workload.guest),
                                    merged_bytes=len(workload.merged or b""),
                                    median_ms=medians, samples_ms=samples))
        check_candidates(root, launchers)
    if args.output:
        data = dict(platform=platform.platform(), python=platform.python_version(),
                    repeats=args.repeats, workloads=results)
        args.output.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
