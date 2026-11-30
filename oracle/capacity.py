"""Compare counterfeit-capacity reports through the Python and standalone CLIs."""
import argparse
import json
import os
from pathlib import Path
import platform
import statistics
import struct
import subprocess
import sys
import tempfile
import time
import uuid

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from amanecer.core.capacity import detect
from amanecer.core.image import Image
from ntfs_mft import mft_record, nonresident_attr
from refs_gen import CL, build as build_refs

MIB = 1 << 20


def fixture(root):
    # Use a nonconstant period, and a separate sparse disk with a constant tail.
    rows = bytearray(64 * MIB)
    for i in range(64):
        data = (bytes([i]) + bytes(range(256))) * 4096
        rows[i * MIB:(i + 1) * MIB] = data[:MIB]
    wrap = root / "wrap.raw"
    with wrap.open("wb") as out:
        out.write(rows)
        out.write(rows)
    tail = root / "constant-tail.raw"
    with tail.open("wb") as out:
        out.write(rows[:32 * MIB])
        out.truncate(128 * MIB)
    genuine = root / "genuine.raw"
    genuine.write_bytes(rows[:8 * MIB])
    return (wrap, "wrap", 64 * MIB, ()), (tail, "unknown", None, ()), (genuine, "genuine", None, ())


def ntfs_fixture(root, source, name, partition=None, allocated=True):
    base = MIB if partition else 0
    path = root / f"{name}.raw"
    with source.open("rb") as example, path.open("wb") as out:
        out.write(example.read(32 * MIB))
        out.truncate(128 * MIB)
        disk = bytearray(1536)
        disk[510:512] = b"\x55\xaa"
        if partition == "gpt":
            disk[450] = 0xee
            struct.pack_into("<II", disk, 454, 1, 128 * MIB // 512 - 1)
            disk[512:520] = b"EFI PART"
            struct.pack_into("<QII", disk, 584, 2, 1, 128)
            disk[1024:1040] = uuid.UUID("EBD0A0A2-B9E5-4433-87C0-68B6B72699C7").bytes_le
            struct.pack_into("<QQ", disk, 1056, base // 512, 128 * MIB // 512 - 1)
        elif partition == "mbr":
            disk[450] = 0x07
            struct.pack_into("<II", disk, 454, base // 512, (128 * MIB - base) // 512)
        if partition:
            out.seek(0)
            out.write(disk)
        boot = bytearray(512)
        boot[3:11] = b"NTFS    "
        struct.pack_into("<HB", boot, 11, 512, 8)
        struct.pack_into("<QQ", boot, 40, (128 * MIB - base) // 512, 4)
        boot[64], boot[68] = 246, 1
        boot[510:512] = b"\x55\xaa"
        out.seek(base)
        out.write(boot)
        out.seek(base + 4 * 4096)
        out.write(bytes(16 * 4096))
        out.seek(base + 4 * 4096 + 6 * 1024)
        attr = nonresident_attr(0x80, "", 0, 32, 4096)
        out.write(mft_record(6, 1024, 512, attr, flags=1))
        bitmap = bytearray(4096)
        if allocated:
            begin = (64 * MIB - base) // 4096 // 8
            length = 32 * MIB // 4096 // 8
            bitmap[begin:begin + length] = b"\xff" * length
        out.seek(base + 32 * 4096)
        out.write(bitmap)
    return path


def refs_fixture(root):
    image, _ = build_refs()
    # The primary checkpoint and allocator survive below 8 MiB. Mark the
    # remainder allocated, then leave only zero bytes in the discarded tail.
    data = bytearray(image[:8 * MIB])
    alloc, = (start for start in range(0, len(data), CL) if data[start:start + 4] == b"MSB+"
              and struct.unpack_from("<Q", data, start + 0x48)[0] == 0x21)
    header = alloc + 0x50 + struct.unpack_from("<I", data, alloc + 0x50)[0]
    table, count = struct.unpack_from("<II", data, header + 16)
    for i in range(count):
        record = header + (struct.unpack_from("<I", data, header + table + i * 4)[0] & 0xffff)
        value = record + struct.unpack_from("<H", data, record + 10)[0]
        data[value + 18] |= 4
    # Give the fixture an exact data edge after the surviving metadata.
    data[-2:] = b"XY"
    path = root / "discard-refs.raw"
    with path.open("wb") as out:
        out.write(data)
        out.truncate(len(image))
    return path


def checked_cli(path, engine, options=(), binary=None, log=None, expected=0, json_mode=True):
    env = dict(os.environ, AMANECER_IMPL=engine, AMANECER_NATIVE="1")
    launcher = [str(binary)] if engine == "rust" and binary else [sys.executable, "-m", "amanecer"]
    args = [*launcher, "capacity", str(path), *options]
    if json_mode:
        args.append("--json")
    start = time.perf_counter()
    p = subprocess.run(args, cwd=ROOT, env=env, capture_output=True, timeout=60)
    took = (time.perf_counter() - start) * 1000
    assert p.returncode == expected, (args, p.stdout, p.stderr)
    if not json_mode:
        return took, (p.stdout, p.stderr)
    result = json.loads(p.stdout)
    assert result["ok"] == (expected == 0) and result["exit_code"] == expected, (p.stdout, p.stderr)
    assert result.pop("amanecer_version")
    if log:
        manifest = json.loads(log.read_bytes())
        recorded = result["manifest"]
        assert recorded == dict(path=str(log), deterministic_sha256=manifest["deterministic_sha256"],
                                output_root=None, outputs=[])
        manifest = manifest["deterministic"]
        manifest.pop("software")
        result["manifest"] = manifest
        log.unlink()
        log.with_suffix(".txt").unlink(missing_ok=True)
    return took, (result, p.stderr)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rust", type=Path, help="standalone Rust binary for CLI parity and timing")
    parser.add_argument("--repeats", type=int, default=0)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if args.repeats < 0 or (args.output and not args.repeats):
        parser.error("sample output requires positive --repeats")
    import amanecer_engine
    binary = args.rust.resolve() if args.rust else None
    with tempfile.TemporaryDirectory(prefix="amanecer-capacity-") as directory:
        root = Path(directory)
        fixtures = list(fixture(root))
        _, (source, _, _, _), _ = fixtures
        ntfs = ntfs_fixture(root, source, "discard-ntfs", "mbr")
        gpt = ntfs_fixture(root, source, "discard-gpt", "gpt")
        free = ntfs_fixture(root, source, "free-ntfs", allocated=False)
        refs = refs_fixture(root)
        fixtures += [(ntfs, "discard", 32 * MIB, ()), (gpt, "discard", 32 * MIB, ()),
                     (free, "unknown", None, ()), (refs, "discard", 8 * MIB, ()),
                     (ntfs, "discard", 32 * MIB, ("--host-offset", str(MIB))),
                     (ntfs, "unknown", None, ("--host-offset", str(2 * MIB)))]
        results = []
        for path, mode, real, options in fixtures:
            with Image(str(path), "raw") as image:
                allocated = [(64 * MIB, 32 * MIB)] if mode == "unknown" else []
                os.environ["AMANECER_IMPL"] = "python"
                reference = detect(image, allocated)
                got = amanecer_engine.detect_capacity(image.read, image.size, allocated, 65536, 512)
                assert got == (reference.real_capacity, reference.mode, reference.evidence)
                if allocated:
                    assert (reference.mode, reference.real_capacity) == ("discard", 32 * MIB)
            _, py = checked_cli(path, "python", options)
            _, rs = checked_cli(path, "rust", options, binary)
            assert py == rs, (path, options, py, rs)
            assert not rs[1]
            result = rs[0]["result"]
            assert (result["mode"], result["real_capacity"]) == (mode, real)
            print(f"{path.name}: capacity verdict, evidence, and stdout matched")
            if args.repeats and not options:
                samples = {"python": [], "rust": []}
                for trial in range(args.repeats):
                    for engine in (("python", "rust") if trial % 2 == 0 else ("rust", "python")):
                        ms, result = checked_cli(path, engine, options, binary)
                        assert result == py
                        samples[engine].append(round(ms, 4))
                medians = {engine: statistics.median(points) for engine, points in samples.items()}
                print(medians, "ms")
                results.append(dict(workload=path.name, input_bytes=path.stat().st_size, median_ms=medians,
                                    samples_ms=samples))
        if binary:
            empty = root / "empty.raw"
            empty.touch()
            log = root / "capacity.json"
            for engine in ("python", "rust"):
                _, text = checked_cli(ntfs, engine, binary=binary, json_mode=False)
                _, recorded = checked_cli(ntfs, engine, ("--log", str(log), "--extra-hashes"), binary, log)
                _, no_data = checked_cli(empty, engine, ("--log", str(log),), binary, log, expected=3)
                if engine == "python":
                    baseline = text, recorded, no_data
                else:
                    assert baseline == (text, recorded, no_data), (baseline, text, recorded, no_data)
            print("plain-text and manifest parity matched for known NTFS capacity and empty input")
        if args.output:
            result = dict(python=platform.python_version(), platform=platform.platform(), repeats=args.repeats,
                          rust_path="standalone" if binary else "Python CLI with Rust capacity kernel",
                          workloads=results)
            args.output.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
