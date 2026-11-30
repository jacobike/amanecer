#!/usr/bin/env python3
"""Compare an installed Python reference with optimized Rust builds on matching work."""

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

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests" / "gen"))
from diffgen import write_vhdx  # noqa: E402

PYTHON_READER = """
from amanecer.core.image import Image
import hashlib, sys
h = hashlib.sha256()
with Image(sys.argv[1]) as image:
    for offset in range(0, image.size, 65536):
        h.update(image.read(offset, min(65536, image.size - offset)))
print(h.hexdigest())
"""
PYTHON_ID = """
from amanecer import __version__
from amanecer.core import native
import json, platform
from importlib.metadata import version
print(json.dumps(dict(version=__version__, distribution_version=version("amanecer"),
                      python=platform.python_version(), native=native.enabled())))
"""


def sha256_file(path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def run(cmd, cwd, env):
    start = time.perf_counter()
    proc = subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, timeout=120)
    elapsed = time.perf_counter() - start
    if proc.returncode:
        raise RuntimeError(f"{cmd} exited {proc.returncode}: {proc.stderr.decode(errors='replace')}")
    return elapsed, proc.stdout


def compare(name, cmd, cwd, env, repeats, normalize, expected=None, size=None):
    # One warm-up per implementation. Alternate process order across timed rounds.
    warm = [normalize(run(command, cwd, env)[1]) for command in cmd]
    assert warm[0] == warm[1] and (expected is None or warm[0] == expected), name
    points = [[], []]
    for rep in range(repeats):
        for index in ((0, 1) if rep % 2 == 0 else (1, 0)):
            elapsed, output = run(cmd[index], cwd, env)
            assert normalize(output) == warm[index], name
            points[index].append(round(elapsed * 1000, 3))
    before, after = map(statistics.median, points)
    item = dict(workload=name, python_ms=before, rust_ms=after, speedup=round(before / after, 3),
                python_samples_ms=points[0], rust_samples_ms=points[1])
    if size is not None:
        item.update(media_bytes=size, python_mib_s=round(size / (1 << 20) * 1000 / before, 1),
                    rust_mib_s=round(size / (1 << 20) * 1000 / after, 1))
    return item


def command_result(output):
    doc = json.loads(output)
    del doc["amanecer_version"]
    return doc


def media(root, mib):
    block = 1 << 20
    rng = random.Random(5401)
    hashes = hashlib.sha256()
    data = {}
    raw = root / "input.raw"
    with raw.open("wb") as f:
        for n in range(mib):
            piece = rng.randbytes(block) if n % 2 == 0 else bytes(block)
            if n % 2 == 0:
                data[n] = (piece, None)
            f.write(piece)
            hashes.update(piece)
    vhdx = root / "input.vhdx"
    write_vhdx(vhdx, mib * block, block, data)
    return raw, vhdx, hashes.hexdigest().encode()


def compressed_qcow2(root, mib, qemu, env):
    raw = root / "qcow2-source.raw"
    disk = root / "input-zstd.qcow2"
    cluster = 64 << 10
    count = (mib << 20) // cluster
    rng = random.Random(5401)
    digest = hashlib.sha256()
    with raw.open("wb") as out:
        for index in range(count):
            content = rng.randbytes(4096) * (cluster // 4096) if index % 4 != 0 else bytes(cluster)
            out.write(content)
            digest.update(content)
    run([qemu, "convert", "-f", "raw", "-O", "qcow2", "-o", "compression_type=zstd,cluster_size=65536",
         "-c", str(raw), str(disk)], root, env)
    check = json.loads(run([qemu, "check", "--output=json", str(disk)], root, env)[1])
    assert check["compressed-clusters"] == count * 3 // 4, check
    return disk, digest.hexdigest().encode(), raw.stat().st_size, check["compressed-clusters"]


def compare_conversion(name, path, digest, size, py, rust, root, env, repeats):
    conversion = root / "benchmark-converted.raw"
    log = conversion.with_suffix(".raw.amanecer-run.json")

    def converted_result(output):
        value = command_result(output)
        manifest = json.loads(log.read_bytes())["deterministic"]
        manifest.pop("software")
        value["manifest"].pop("deterministic_sha256")
        assert sha256_file(conversion).encode() == digest
        log.unlink()
        conversion.unlink()
        return value, manifest

    command = ["image", "convert", str(path), str(conversion), "--no-run-summary", "--json"]
    return compare(name, ([*py, "-m", "amanecer", *command], [*rust, *command]),
                   root, env, repeats, converted_result, size=size)


def run_suite(args, root):
    env = {key: value for key, value in os.environ.items() if not key.startswith(("PYTHON", "AMANECER_"))}
    py = [str(args.python.absolute()), "-I"]
    rust = [str(args.rust.resolve())]
    reader = str(args.reader.resolve())
    baseline = json.loads(run([*py, "-c", PYTHON_ID], root, env)[1])
    if baseline["distribution_version"] != baseline["version"]:
        raise ValueError(f"--python must select an interpreter with amanecer installed: {baseline}")
    rust_version = run([*rust, "--version"], root, env)[1].decode().strip()
    metadata = dict(baseline=baseline, rust_version=rust_version, platform=platform.platform(),
                    rust_cli_sha256=sha256_file(args.rust), rust_reader_sha256=sha256_file(args.reader),
                    repeats=args.repeats, media_mib=args.mib)
    if args.qcow2_zstd:
        qemu = args.qcow2_zstd
        path, digest, size, clusters = compressed_qcow2(root, args.mib, qemu, env)
        rows = [
            compare("sequential read + SHA-256, qcow2 zstd",
                    ([*py, "-c", PYTHON_READER, str(path)], [reader, str(path), "--sha256"]),
                    root, env, args.repeats, bytes.strip, digest, size),
            compare_conversion("image convert, qcow2 zstd + manifest", path, digest, size,
                               py, rust, root, env, args.repeats),
        ]
        return dict(metadata, qemu_version=run([qemu, "--version"], root, env)[1].decode().splitlines()[0],
                    compressed_clusters=clusters, input_bytes=path.stat().st_size, workloads=rows)
    raw, vhdx, digest = media(root, args.mib)
    converted = root / "output.raw"
    run([*py, "-m", "amanecer", "image", "convert", str(raw), str(converted), "--no-hash-inputs",
         "--no-run-summary"], root, env)
    manifest = converted.with_suffix(".raw.amanecer-run.json")
    ex01 = ROOT / "tests" / "fixtures" / "fx2.Ex01"
    rows = []
    for name, flags in (
        ("image info, raw", ["image", "info", str(raw)]),
        ("image info, sparse VHDX", ["image", "info", str(vhdx)]),
        ("image verify, Ex01", ["image", "verify", str(ex01)]),
        ("probe --quick, sparse VHDX", ["probe", str(vhdx), "--quick"]),
        ("verify-output, large raw", ["verify-output", str(manifest)]),
        ("tools list, full index", ["tools", "list"]),
    ):
        command = [*flags, "--json"]
        rows.append(compare(name, ([*py, "-m", "amanecer", *command], [*rust, *command]),
                            root, env, args.repeats, command_result))
    for path in (raw, vhdx):
        rows.append(compare(f"sequential read + SHA-256, {path.suffix[1:]}",
                            ([*py, "-c", PYTHON_READER, str(path)], [reader, str(path), "--sha256"]),
                            root, env, args.repeats, bytes.strip, digest, raw.stat().st_size))
    rows.append(compare_conversion("image convert, sparse VHDX + manifest", vhdx, digest,
                                   raw.stat().st_size, py, rust, root, env, args.repeats))
    return dict(metadata, workloads=rows)


def main():
    suffix = ".exe" if os.name == "nt" else ""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--python", type=Path, required=True, help="Python in a separate environment with the reference installed")
    parser.add_argument("--rust", type=Path, default=ROOT / f"rust/target/release/amanecer{suffix}")
    parser.add_argument("--reader", type=Path, default=ROOT / f"rust/target/release/examples/read_media{suffix}")
    parser.add_argument("--repeats", type=int, default=11)
    parser.add_argument("--mib", type=int, default=64)
    parser.add_argument("--qcow2-zstd", metavar="QEMU_IMG", help="benchmark QEMU-generated qcow2 zstd")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if args.repeats < 3 or args.mib < 1:
        parser.error("use at least three repeats and at least one MiB")
    with tempfile.TemporaryDirectory(prefix="amanecer-bench-") as path:
        report = run_suite(args, Path(path))
    answer = json.dumps(report, indent=2) + "\n"
    if args.output:
        args.output.write_text(answer, encoding="utf-8")
    else:
        print(answer, end="")


if __name__ == "__main__":
    main()
