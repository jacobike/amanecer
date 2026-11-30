"""Compare native placement decisions and fragmented VDI recovery with Python."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import random
import shutil
import statistics
import struct
import subprocess
import sys
import tempfile
import time
from types import SimpleNamespace
from unittest.mock import patch

from ntfs_mft import (LIVE_NAME, PAYLOAD, ROOT, file_outputs, filename_value, fixture,
                      mapped_attr, mapping_pair, mft_record, nonresident_attr, resident_attr)
from recover_vhd import MIB, dynamic_vhd
from encrypted_volumes import PASSWORD, luks1
from amanecer.containers.common.assemble import Assembler, Evidence
from amanecer.core.mapping import Extent
from amanecer.fs.anchors import Anchor
from amanecer.fs import ntfs

OBSERVE = """
import os, runpy
from pathlib import Path
import amanecer_engine
Native = amanecer_engine.PlacementEvidence
scores = bounds = confidence = stats = 0
class Observed:
    def __init__(self, *args):
        self.placement = Native(*args)
    def score(self, *args):
        global scores
        score = self.placement.score(*args)
        scores += score[0] > 0
        return score
    def fragment_end(self, *args):
        global bounds
        bounds += 1
        return self.placement.fragment_end(*args)
    def unconfirmed(self, *args):
        global confidence
        confidence += 1
        return self.placement.unconfirmed(*args)
    def fragment_stats(self, *args):
        global stats
        stats += 1
        return self.placement.fragment_stats(*args)
amanecer_engine.PlacementEvidence = Observed
try:
    runpy.run_module('amanecer', run_name='__main__')
finally:
    Path(os.environ['AMANECER_ORACLE_PLACEMENT']).write_text(f'{scores} {bounds} {confidence} {stats}')
"""


class FixtureAssembler(Assembler):
    def _clip(self, pivot, lo, hi, base):
        return max(lo, pivot // 256 * 256), min(hi, (pivot // 256 + 1) * 256)

    def _check_at_host(self, evidence, host):
        if host < 0 or host + evidence.anchor.length > self.img.size:
            return None
        return (False, True, True, None)[(host * 193 ^ evidence.anchor.key) % 4]

    def _multiplicity(self, evidence):
        return 1 + evidence.anchor.key % 4

    def _edge_fixed(self, first, second):
        return first.host_offset + first.length == second.host_offset


def check_candidates():
    image = SimpleNamespace(size=2048)
    free = [(64, 128), (448, 512), (1024, 0), (1280, 1024)]
    with patch.dict(os.environ, AMANECER_IMPL="python", AMANECER_NATIVE="1"):
        python = FixtureAssembler(image, 0, None, free, 16)
    with patch.dict(os.environ, AMANECER_IMPL="rust", AMANECER_NATIVE="1"):
        rust = FixtureAssembler(image, 0, None, free, 16)
    assert rust._placement_type is not None
    rng = random.Random(9271)
    evidence = []
    for i in range(250):
        f = rng.randint(0, 1500)
        weight = rng.choice([0.5, 1.0, 3.5, 5.0])
        anchor = Anchor(f, rng.randrange(1, 30), None, weight,
                        rng.choice(["text", "mft"]), key=i, weak=rng.randrange(5) == 0)
        evidence.append(Evidence(f, weight, anchor))
    evidence.sort(key=lambda e: e.f)
    for i in range(250):
        first = rng.randint(0, 1000)
        limit = rng.randint(0, 1000)
        base = rng.randint(-700, 1400)
        settings = (bool(i & 1), bool(i & 2))
        window = rng.randrange(12)
        for assembler in (python, rust):
            assembler.require_free = bool(i & 4)
            assembler._min_accept = 1.5 if i & 8 else 2.5
        assert rust._fragment_end(first, first + base, limit, evidence, window) == \
            python._fragment_end(first, first + base, limit, evidence, window)
        assert rust._score(first, first + limit, base, evidence, *settings) == \
            python._score(first, first + limit, base, evidence, *settings)
        placements = []
        end = 0
        for j in range(6):
            start = end + rng.choice((0, 0, 4))
            length = rng.randrange(8, 200)
            host = rng.randrange(2000)
            if j and i % 5 == 0:
                host = placements[-1].host_offset + placements[-1].length
            source = rng.choice(("header-fragment", "located", "anchor-vote", "continuation-weak"))
            placements.append(Extent(start, length, host, source))
            end = start + length
        fmap = SimpleNamespace(extents=placements)
        python.wrap = rust.wrap = rng.choice((None, None, 512, 1024))
        assert rust._unconfirmed(fmap, evidence) == python._unconfirmed(fmap, evidence)
        assert rust._fragment_stats(fmap, evidence) == python._fragment_stats(fmap, evidence)
    print("Placement bounds, scores, fragment statistics and confidence matched on 250 generated cases")


def fragmented_vdi(root):
    volume, *_ = fixture(root)
    guest = volume.read_bytes()
    header = bytearray(4096)
    struct.pack_into("<IIII", header, 0x40, 0xBEDA107F, 0x10001, 384, 1)
    struct.pack_into("<II", header, 0x154, 512, len(header))
    struct.pack_into("<QIIII", header, 0x170, len(guest), len(guest), 0, 1, 1)
    first, second, cut = 1 << 20, 4 << 20, len(header) + 24576
    container = header + guest
    host = root / "fragmented.raw"
    with host.open("wb") as stream:
        stream.seek(first)
        stream.write(container[:cut])
        stream.seek(second)
        stream.write(container[cut:])
    return host, guest, (first, second, cut)


def check_ntfs_host(root, binary):
    path, *_ = fixture(root)
    media = bytearray(path.read_bytes())
    volume = ntfs.GuestVolume(lambda offset, count: bytes(media[offset:offset + count]).ljust(count, b"\0"), 0)
    offset, _ = next(pair for pair in volume.free_extents() if pair[1] >= 4096)
    header = bytearray(4096)
    struct.pack_into("<IIII", header, 0x40, 0xBEDA107F, 0x10001, 384, 1)
    struct.pack_into("<II", header, 0x154, 512, len(header))
    struct.pack_into("<QIIII", header, 0x170, 1 << 20, 1 << 20, 0, 1, 0)
    struct.pack_into("<I", header, 512, 0xffffffff)
    media[offset:offset + len(header)] = header
    slot = volume.mft_offset(24)
    attrs = (resident_attr(ntfs.AT_FILE_NAME, filename_value("deleted.vdi", 5, len(header)), 0)
             + nonresident_attr(ntfs.AT_DATA, "", 0, offset // volume.cluster, len(header)))
    media[slot:slot + volume.boot.record_size] = mft_record(24, volume.boot.record_size,
                                                           volume.boot.bytes_per_sector, attrs)
    # Stale records beside it: one whose run starts before the volume, one with nine-byte mapping
    # pair fields that starts at the same header and goes on before the volume. Neither ends the search.
    lcn = offset // volume.cluster
    for number, name, pairs in ((25, "before.vdi", mapping_pair(1, -9)),
                                (26, "wide.vdi", mapping_pair(1, lcn, 9, 9) + mapping_pair(1, -lcn - 7, 1, 8))):
        slot = volume.mft_offset(number)
        attrs = (resident_attr(ntfs.AT_FILE_NAME, filename_value(name, 5, 2 * volume.cluster), 0)
                 + mapped_attr(pairs, 2 * volume.cluster))
        media[slot:slot + volume.boot.record_size] = mft_record(number, volume.boot.record_size,
                                                               volume.boot.bytes_per_sector, attrs)
    image = root / "host-with-ntfs.raw"
    image.write_bytes(media)
    output = root / "host-output"
    env = dict(os.environ, AMANECER_IMPL="python", AMANECER_NATIVE="1")
    args = ["recover", str(image), "-o", str(output), "--format", "vdi", "--no-headerless",
            "--shadows", "none", "--host-offset", "0", "--no-guest", "--json"]
    results = []
    for launcher in ([sys.executable, "-m", "amanecer"], [str(binary)]):
        proc = subprocess.run([*launcher, *args], cwd=ROOT, env=env, capture_output=True, timeout=60, check=True)
        envelope = json.loads(proc.stdout)
        directory, = output.glob("vdi*")
        assert (directory / "recovered.vdi").read_bytes() == header
        report = json.loads((directory / "report.json").read_bytes())
        report.pop("amanecer_version")
        results.append((envelope["result"], report))
        shutil.rmtree(output)
    assert results[0] == results[1], results
    assert any("deleted.vdi" in line for line in results[0][0]["lines"]), results
    print("Standalone VDI used matching NTFS host allocation and the surviving file record")


def recover(root, host, guest, layout, engine, observe=False, binary=None, flags=(), standalone=False,
            select_format=True):
    first, second, cut = layout
    destination = root / "outputs"
    marker = root / "native-placement"
    env = dict(os.environ, AMANECER_IMPL=engine, AMANECER_NATIVE="1", AMANECER_ORACLE_PLACEMENT=str(marker))
    launcher = [sys.executable, "-c", OBSERVE] if observe else [sys.executable, "-m", "amanecer"]
    if binary is not None:
        launcher = [str(binary)]
    format_args = ["--format", "vdi"] if select_format else []
    args = ["recover", str(host), "-o", str(destination), *format_args, "--only", str(first),
            "--no-host-fs", "--no-headerless", "--capacity", "none", "--extract", "--json", *flags]
    start = time.perf_counter()
    process = subprocess.run([*launcher, *args], env=env, cwd=ROOT, capture_output=True, timeout=60, check=True)
    elapsed = (time.perf_counter() - start) * 1000
    envelope = json.loads(process.stdout)
    assert envelope["ok"]
    if observe:
        assert all(int(value) > 0 for value in marker.read_text().split()), marker.read_text()
    directory = destination / f"vdi00_{first:x}"
    if "--no-guest" in flags:
        assert not (directory / "guest.raw").exists()
    else:
        assert (directory / "guest.raw").read_bytes() == guest
    assert (directory / "files-0" / LIVE_NAME[1:]).read_bytes() == PAYLOAD
    report_path = directory / "report.json"
    report = json.loads(report_path.read_bytes())
    assert [(f["file_offset"], f["host_offset"], f["source"]) for f in report["fragments"]] == [
        (0, first, "header-fragment"), (cut, second, "anchor-vote")]
    manifest = json.loads((destination / "amanecer-run.json").read_bytes())["deterministic"]
    software = manifest.pop("software")
    if binary is not None:
        assert software["executable_sha256"] == hashlib.sha256(binary.read_bytes()).hexdigest()
    hashes = file_outputs(destination)
    if standalone:
        report.pop("amanecer_version")
        relative = str(report_path.relative_to(destination))
        record = next(record for record in manifest["outputs"] if record["path"] == relative)
        assert record["sha256"] == hashlib.sha256(report_path.read_bytes()).hexdigest()
        assert record["size"] == report_path.stat().st_size
        normalized = json.dumps(report, ensure_ascii=True, indent=2).encode()
        record.update(sha256=hashlib.sha256(normalized).hexdigest(), size=len(normalized))
        hashes[relative] = record["sha256"]
    snapshot = envelope["result"], manifest, hashes
    shutil.rmtree(destination)
    return elapsed, snapshot


def check_mixed_formats(root, host, guest, layout, binary):
    mixed = root / "mixed.raw"
    shutil.copyfile(host, mixed)
    vhd_offset = (mixed.stat().st_size // MIB + 2) * MIB
    vhd_guest = b"V" * MIB
    vhd = dynamic_vhd(vhd_guest)
    with mixed.open("r+b") as source:
        source.seek(vhd_offset)
        source.write(vhd)
    destination = root / "mixed"
    flags = ["-o", str(destination), "--no-host-fs", "--no-headerless", "--capacity", "none", "--json"]

    def snapshot(launcher, evidence, unlock=()):
        process = subprocess.run([*launcher, "recover", str(evidence), *flags, *unlock], cwd=ROOT,
                                 capture_output=True, timeout=60, env=dict(os.environ, AMANECER_IMPL="python"))
        assert PASSWORD not in process.stdout + process.stderr
        assert process.returncode == 0, (process.stdout, process.stderr)
        body = json.loads(process.stdout)
        summary = json.loads((destination / "summary.json").read_bytes())
        assert [(item["format"], item["header"]) for item in summary] == [
            ("vhd", vhd_offset), ("vdi", layout[0])]
        for item, expected in zip(summary, (vhd_guest, guest), strict=True):
            assert (Path(item["dir"]) / "guest.raw").read_bytes() == expected
        assert (Path(summary[0]["dir"]) / "recovered.vhd").read_bytes() == vhd
        raw_manifest = (destination / "amanecer-run.json").read_bytes()
        assert PASSWORD not in raw_manifest
        manifest = json.loads(raw_manifest)["deterministic"]
        manifest.pop("software")
        assert manifest["inputs"][0]["sha256"] == hashlib.sha256(evidence.read_bytes()).hexdigest()
        for output in manifest["outputs"]:
            if not output["path"].endswith("/report.json"):
                continue
            original = (destination / output["path"]).read_bytes()
            assert output["sha256"] == hashlib.sha256(original).hexdigest()
            assert output["size"] == len(original)
            report = json.loads(original)
            report.pop("amanecer_version")
            normalized = json.dumps(report, ensure_ascii=True, indent=2).encode()
            output.update(sha256=hashlib.sha256(normalized).hexdigest(), size=len(normalized))
        shutil.rmtree(destination)
        return body["result"], summary, manifest

    commands = [sys.executable, "-m", "amanecer"], [str(binary)]
    expected, actual = [snapshot(command, mixed) for command in commands]
    assert actual == expected, (expected[0], actual[0])
    print("Automatic mixed VHD and VDI recovery matched known bytes, output order, and manifests")

    locked = root / "mixed-luks.raw"
    ciphertext, _ = luks1(mixed.read_bytes(), PASSWORD, stripes=19)
    locked.write_bytes(ciphertext)
    key = root / "recovery-passphrase.txt"
    key.write_bytes(PASSWORD)
    unlock = ("--unlock=luks", "--key-type=passphrase", "--key-file", str(key))
    expected, actual = [snapshot(command, locked, unlock) for command in commands]
    assert actual == expected, [(name, expected[2][name], actual[2][name])
                                for name in expected[2] if expected[2][name] != actual[2][name]]
    assert actual[2]["facts"]["unlock"]["key_file"] == str(key)
    key.write_bytes(b"wrong passphrase")
    for command in commands:
        failed = subprocess.run([*command, "recover", str(locked), *flags, *unlock], cwd=ROOT,
                                capture_output=True, timeout=60,
                                env=dict(os.environ, AMANECER_IMPL="python"))
        assert failed.returncode == 2 and not destination.exists(), failed
    print("Mixed container recovery inside LUKS1 matched output bytes and ciphertext provenance")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repeats", type=int, default=0)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--rust", type=lambda value: Path(value).resolve())
    args = parser.parse_args()
    if args.repeats < 0 or (args.output and not args.repeats):
        parser.error("sample output requires positive --repeats")
    check_candidates()
    with tempfile.TemporaryDirectory(prefix="amanecer-placement-") as folder:
        root = Path(folder)
        host, guest, layout = fragmented_vdi(root)
        _, reference = recover(root, host, guest, layout, "python")
        _, native = recover(root, host, guest, layout, "rust", observe=True)
        assert native == reference
        print("Fragmented VDI bytes, placement, file verdicts and manifests matched")
        if args.rust:
            for flags in ((), ("--no-guest", "--deleted"), ("--carve",)):
                _, expected = recover(root, host, guest, layout, "python", flags=flags, standalone=True)
                _, actual = recover(root, host, guest, layout, "rust", binary=args.rust, flags=flags, standalone=True)
                assert actual == expected, difference(expected, actual)
            print("Standalone fragmented VDI matched Python, including guest deleted-file extraction")
            _, expected = recover(root, host, guest, layout, "python", standalone=True, select_format=False)
            _, actual = recover(root, host, guest, layout, "rust", binary=args.rust, standalone=True, select_format=False)
            assert actual == expected, difference(expected, actual)
            check_ntfs_host(root, args.rust)
            check_mixed_formats(root, host, guest, layout, args.rust)
        if args.repeats:
            samples = {mode: [] for mode in ("python", "rust")}
            if args.rust:
                samples["standalone"] = []
                _, reference = recover(root, host, guest, layout, "python", standalone=True)
            for i in range(args.repeats):
                for mode in samples if i % 2 == 0 else reversed(samples):
                    launcher = args.rust if mode == "standalone" else None
                    elapsed, result = recover(root, host, guest, layout, mode, binary=launcher, standalone=bool(args.rust))
                    assert result == reference, difference(reference, result)
                    samples[mode].append(round(elapsed, 4))
            medians = {mode: statistics.median(values) for mode, values in samples.items()}
            print("Fragmented VDI recovery medians in ms", medians)
            if args.output:
                report = dict(platform=platform.platform(), python=platform.python_version(), repeats=args.repeats,
                              evidence_bytes=host.stat().st_size, recovered_bytes=len(guest),
                              median_ms=medians, samples_ms=samples)
                args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")


def difference(expected, actual):
    left, right = expected[1], actual[1]
    changed = {key: (left.get(key), right.get(key)) for key in left.keys() | right.keys() if left.get(key) != right.get(key)}
    return dict(result=(expected[0], actual[0]), manifest_differences=changed,
                changed_files=[path for path in expected[2].keys() | actual[2].keys()
                               if expected[2].get(path) != actual[2].get(path)])


if __name__ == "__main__":
    main()
