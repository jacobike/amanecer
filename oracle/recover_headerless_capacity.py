"""Verify non-NTFS headerless recovery under counterfeit capacity emulation."""

import csv
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import time

from amanecer.core.image import CappedImage, RawImage
from recover_ext_guest import guest_image as ext_image
from recover_headerless_fat import exfat_image, fat32_image
from recover_qcow2 import MIB, ROOT, normalized_outputs
from xfs_fixtures import guest_fixture as xfs_image


@dataclass
class Medium:
    name: str
    image: Path
    kind: str
    mode: str
    capacity: int
    start: int
    raw: bytes
    files: dict[str, bytes]
    lost: frozenset[str]


def images(root):
    raw, name, payload = fat32_image()
    yield "FAT32", "fat32", bytes(raw), {name: payload}, 28 << 10, 56 << 10, set()
    raw, name, payload, _ = exfat_image(root)
    yield "exFAT", "exfat", bytes(raw), {name: payload}, 64 << 10, 64 << 10, {name}
    for version in (2, 3, 4):
        raw, _, files = ext_image(f"ext{version}")
        yield f"ext{version}", "ext4", raw, files, 2 * MIB, 2 * MIB, {"photo.png", "same.png"}
    for version in (4, 5):
        raw, _, files = xfs_image(root, version)
        yield f"XFS v{version}", "xfs", bytes(raw), files, 2 * MIB, 2 * MIB, {
            "photo.png", "duplicate.png", "sparse.bin",
        }


def media(root):
    for label, kind, raw, files, seam, kept, lost in images(root):
        for mode in ("discard", "wrap"):
            capacity, cut = (4 * MIB, kept) if mode == "discard" else (16 * MIB, seam)
            image = root / f"{label.replace(' ', '-')}-{mode}.raw"
            start = write(image, mode, capacity, cut, raw)
            tail = raw[cut:] if mode == "wrap" else bytes(len(raw) - cut)
            yield Medium(f"headerless {label} on {mode}", image, kind, mode, capacity, start,
                         raw[:cut] + tail + bytes(MIB), files,
                         frozenset(lost) if mode == "discard" else frozenset())
        # A structure's signature starts at a logical sector but crosses this physical byte boundary.
        odd_cut = {"FAT32": 85, "exFAT": 8, "ext4": 1081, "XFS v5": 2}.get(label)
        if odd_cut is not None:
            start = 16 * MIB - (1024 if label == "ext4" else 0)
            capacity = start + odd_cut
            image = root / f"{label.replace(' ', '-')}-byte-seam.raw"
            write(image, "wrap", capacity, odd_cut, raw)
            yield Medium(f"headerless {label} signature crosses a byte-level wrapping seam",
                         image, kind, "wrap", capacity, start, raw + bytes(MIB), files, frozenset())


def write(image, mode, capacity, cut, raw):
    start = capacity - cut
    with image.open("wb") as stream:
        if mode == "wrap":
            stream.write(raw[cut:])
        stream.seek(start)
        stream.write(raw if mode == "discard" else raw[:cut])
        stream.truncate(2 * capacity)
    return start


def execute(launcher, output, medium):
    args = [*launcher, "recover", str(medium.image), "-o", str(output), "--image-format", "raw",
            "--capacity", f"{medium.mode}:{medium.capacity}", "--no-host-fs", "--shadows", "none",
            "--headerless", "--extract", "--verbose", "--json"]
    start = time.perf_counter()
    process = subprocess.run(args, cwd=ROOT, env=dict(os.environ, AMANECER_IMPL="python", AMANECER_NATIVE="1"),
                             timeout=90, capture_output=True)
    return (time.perf_counter() - start) * 1000, process, json.loads(process.stdout)


def capture(root, launcher, medium):
    output = root / "result"
    elapsed, process, envelope = execute(launcher, output, medium)
    assert process.returncode == 0 and envelope["ok"], (medium.name, envelope, process.stderr)
    summary = json.loads((output / "summary.json").read_bytes())
    [primary] = [item for item in summary if item["header"] == medium.start and item["format"] == "guest"]
    directory = Path(primary["dir"])
    assert (directory / "guest.raw").read_bytes() == medium.raw, (medium.name, primary)
    report = json.loads((directory / "report.json").read_bytes())
    details = report["format_details"]
    assert details["guest_fs"] == medium.kind and details["anchor_host"] == medium.start, report
    note = "medium wraps every" if medium.mode == "wrap" else "medium stores only"
    assert any(line.startswith(note) for line in report["notes"]), report["notes"]
    with (directory / "files-0.csv").open(encoding="utf-8", newline="") as stream:
        files = {row["path"]: row for row in csv.DictReader(stream)}
    for name, payload in medium.files.items():
        path = directory / "files-0" / name
        if name in medium.lost:
            assert not path.exists() or path.read_bytes() != payload, (medium.name, name)
            row = files.get(f"/{name}")
            assert row is None or not row["status"].startswith("intact"), (medium.name, row)
        else:
            assert path.read_bytes() == payload, (medium.name, name)
    manifest = json.loads((output / "amanecer-run.json").read_bytes())["deterministic"]
    manifest.pop("software")
    with medium.image.open("rb") as stream:
        assert manifest["inputs"][0]["sha256"] == hashlib.file_digest(stream, "sha256").hexdigest()
    artifacts = normalized_outputs(output, manifest)
    hashes = {name: hashlib.sha256(raw).hexdigest() for name, raw in artifacts.items()}
    shutil.rmtree(output)
    return elapsed, (envelope["result"], summary, manifest, hashes)


def check_shifted_alignment(root):
    """One period shifts which physical offsets become sector-aligned logical hits."""
    image = root / "shifted-alignment.raw"
    period = 1025
    data = bytearray(3 * period)
    data[511:516] = b"ALIGN"
    image.write_bytes(data)
    with RawImage(str(image)) as raw:
        view = CappedImage(raw, period, "wrap")
        assert list(view.find_all(b"ALIGN", 512)) == [1536]
        assert list(view.find_all(b"ALIGN", 512, 1536, 1540)) == []
        assert list(view.find_all(b"ALIGN", 512, 1536, 1541)) == [1536]
