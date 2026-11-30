"""Compare mapped guest reads and recover outputs through both engines."""

import argparse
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
from unittest.mock import patch
import zlib

from differencing_views import cases as differencing_cases, MIB
from ntfs_mft import ROOT, file_outputs
from qcow2_views import fixture as qcow2_fixture
from amanecer.containers.common.assemble import make_vreader
from amanecer.containers.common import codec
from amanecer.containers.common.layout import Layout
from amanecer.core.image import Image
from amanecer.core.mapping import Extent, FileMap

# The instrumented parity run proves the binding served bytes inside the CLI.
OBSERVE = """
import os, runpy, sys
from pathlib import Path
import amanecer_engine
Inner = amanecer_engine.RecoveryDisk
served = 0
inflated = 0
decrypted = 0
native_inflate = amanecer_engine.inflate_container
NativeCipher = amanecer_engine.SectorDecryptor
class ObservedCipher:
    def __init__(self, *args):
        self.cipher = NativeCipher(*args)
    def decrypt(self, *args):
        global decrypted
        result = self.cipher.decrypt(*args)
        decrypted += len(result)
        return result
def observe_inflate(*args):
    global inflated
    result = native_inflate(*args)
    if result is not None:
        inflated += len(result)
    return result
class Observed:
    def __init__(self, *args):
        self.disk = Inner(*args)
    def read(self, *args):
        global served
        data = self.disk.read(*args)
        if data is not None:
            served += len(data)
        return data
amanecer_engine.RecoveryDisk = Observed
amanecer_engine.inflate_container = observe_inflate
amanecer_engine.SectorDecryptor = ObservedCipher
try:
    runpy.run_module("amanecer", run_name="__main__")
finally:
    Path(os.environ["AMANECER_ORACLE_NATIVE_BYTES"]).write_text(f"{served} {inflated} {decrypted}")
"""


def mapped_reads(root):
    image_path = root / "mapped.bin"
    image_path.write_bytes(b"abcd" + b"EFGH")
    with Image(str(image_path), "raw") as image:
        fmap = FileMap(image, [Extent(4, 4, 0, "fixture"), Extent(12, 4, 4, "fixture")])
        layout = Layout("fixture", 32, 8, {0: 0, 2: 12}, 20, partial={0: [(4, 8)], 2: [(0, 4)]},
                        zero={1}, zero_partial={2: [(4, 6)]}, overlay=[(5, b"XY")])
        expected = b"PPPPaXYd" + bytes(8) + b"EFGH" + bytes(2) + b"P" * 10
        readers = []
        for mode in ("python", "rust"):
            os.environ.update(AMANECER_IMPL=mode, AMANECER_NATIVE="1")
            readers.append(make_vreader(fmap, layout, lambda _o, n: b"P" * n))
        assert readers[1].__name__ == "native_read"
        for start in range(len(expected) + 1):
            for end in range(start, len(expected) + 1):
                assert all(read(start, end - start) == expected[start:end] for read in readers)


def compressed_reads(root):
    content = b"small valid stream"
    encoded = zlib.compress(content)
    source = root / "compressed.bin"
    source.write_bytes(b"marker" + struct.pack("<I", len(encoded)) + encoded)
    length = 4 + len(encoded)
    for mode in ("python", "rust"):
        os.environ.update(AMANECER_IMPL=mode, AMANECER_NATIVE="1")
        assert codec.inflate(encoded, "zlib", 32) == content
        assert codec.inflate(encoded, "zlib", 32, exact=True) is None
        assert codec.inflate(encoded, "zlib", len(content) - 1) is None
        assert codec.inflate(encoded[:-1], "zlib", 32) is None
        assert codec.inflate(encoded[:-1] + bytes([encoded[-1] ^ 1]), "zlib", 32) is None
        with Image(str(source), "raw") as image:
            fmap = FileMap(image, [Extent(0, image.size, 0, "fixture")])
            layout = Layout("fixture", 96, 32, {}, image.size, partial={0: [(3, 32)]},
                            compressed={0: (6, length, "vmdk-grain", b"marker"),
                                        1: (6, length, "vmdk-grain", b"wrong!")})
            expected = b"P" * 3 + content[3:].ljust(29, b"\0") + bytes(32) + b"P" * 32
            read = make_vreader(fmap, layout, lambda _o, n: b"P" * n)
            assert read.__name__ == ("native_read" if mode == "rust" else "vread")
            assert read(0, len(expected)) == expected
    if codec.HAVE_ZSTD:
        try:
            from compression.zstd import compress
        except ImportError:
            from zstandard import compress
        packed = compress(b"A" * 1024) + compress(b"B" * 1024)
        for mode in ("python", "rust"):
            os.environ["AMANECER_IMPL"] = mode
            assert codec.inflate(packed + b"sector suffix", "zstd", 2048, exact=True) == b"A" * 1024 + b"B" * 1024
            assert codec.inflate(packed[:-1], "zstd", 2048) is None
        with patch.object(codec, "HAVE_ZSTD", False), patch.object(codec, "_ZSTD", None):
            assert codec.can_decode_zstd()
            assert codec.inflate(packed, "zstd", 2048, exact=True) == b"A" * 1024 + b"B" * 1024


def compressed_qcow2(path, zstd):
    cluster = 65536
    count = 128
    data = bytearray(cluster * 5)
    struct.pack_into(">4sIQIIQIIQQIIQ", data, 0, b"QFI\xfb", 3, 0, 0, 16,
                     count * cluster, 0, 1, 3 * cluster, cluster, 1, 0, 0)
    struct.pack_into(">II", data, 96, 4, 112 if zstd else 104)
    if zstd:
        try:
            from compression.zstd import compress
        except ImportError:
            from zstandard import compress
        struct.pack_into(">Q", data, 72, 8)
        data[104] = 1
    else:
        def compress(content):
            encoder = zlib.compressobj(wbits=-12)
            return encoder.compress(content) + encoder.flush()
    struct.pack_into(">Q", data, cluster, 2 * cluster)
    struct.pack_into(">5H", data, 2 * cluster, *([1] * 5))
    struct.pack_into(">Q", data, 3 * cluster, (1 << 63) | 4 * cluster)
    known = bytearray()
    for i in range(count):
        content = bytes([i + 1]) * cluster
        known += content
        packed = compress(content)
        sectors = (len(packed) + 511) // 512
        struct.pack_into(">Q", data, 4 * cluster + i * 8, (1 << 62) | ((sectors - 1) << 54) | len(data))
        data += packed.ljust(sectors * 512, b"\0")
    path.write_bytes(bytes(MIB) + data)
    return bytes(known)


def run_recover(root, image, options, expected, mode, observe=False, compressed=False, encrypted=False):
    output = root / "outputs"
    env = dict(os.environ, AMANECER_IMPL=mode, AMANECER_NATIVE="1")
    command = [sys.executable, "-m", "amanecer"]
    if observe:
        stamp = root / "native-read-bytes"
        env["AMANECER_ORACLE_NATIVE_BYTES"] = str(stamp)
        command = [sys.executable, "-c", OBSERVE]
    args = ["recover", str(image), "-o", str(output), "--no-hash-inputs", "--capacity", "none",
            "--no-host-fs", "--no-headerless", "--json", *options]
    start = time.perf_counter()
    proc = subprocess.run([*command, *args], cwd=ROOT, env=env, capture_output=True, timeout=120)
    elapsed = (time.perf_counter() - start) * 1000
    reply = json.loads(proc.stdout)
    assert proc.returncode == 0 and reply["ok"], (reply, proc.stderr)
    if observe:
        served, inflated, decrypted = map(int, stamp.read_text().split())
        assert served >= sum(map(len, expected.values()))
        if compressed:
            assert inflated >= sum(map(len, expected.values()))
        if encrypted:
            assert decrypted >= sum(map(len, expected.values()))
    for relative, raw in expected.items():
        assert (output / relative).read_bytes() == raw, relative
    manifest = json.loads(Path(reply["manifest"]["path"]).read_bytes())["deterministic"]
    manifest.pop("software")
    result = reply["result"], manifest, file_outputs(output)
    shutil.rmtree(output)
    return elapsed, result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repeats", type=int, default=0)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if args.repeats < 0 or (args.output and not args.repeats):
        parser.error("sample output requires positive --repeats")
    with tempfile.TemporaryDirectory(prefix="amanecer-recover-views-") as temp:
        root = Path(temp)
        mapped_reads(root)
        compressed_reads(root)
        (root / "chain").mkdir()
        (root / "qcow").mkdir()
        vhdx = next(case for case in differencing_cases(root / "chain") if case[0] == "three-layer VHDX")
        _, child, parents, merged, _ = vhdx
        host = root / "host.raw"
        host.write_bytes(bytes(MIB) + child.read_bytes())
        opts = ["--format", "vhdx", "--only", str(MIB)]
        for parent in parents:
            opts += ["--parent", str(parent)]
        workloads = [("recover --parent", host, opts, {"chain-vhdx00_100000/guest.raw": merged})]

        top, _, _ = qcow2_fixture(root / "qcow")
        snapshot_host = root / "snapshot-host.raw"
        snapshot_host.write_bytes(bytes(MIB) + top.read_bytes())
        opts = ["--format", "qcow2", "--only", str(MIB), "--snapshot", "old", "--no-chain"]
        snapshot = bytes(2 * 16_384) + b"H" * 16_384
        workloads.append(("recover --snapshot", snapshot_host, opts, {"qcow200_100000-snapshot1/guest.raw": snapshot}))
        summaries = []
        for algorithm in ("deflate", "zstd"):
            if algorithm == "zstd" and not codec.HAVE_ZSTD:
                continue
            path = root / f"host-{algorithm}.raw"
            recovered = compressed_qcow2(path, algorithm == "zstd")
            opts = ["--format", "qcow2", "--only", str(MIB)]
            workloads.append((f"recover qcow2 {algorithm}", path, opts, {"qcow200_100000/guest.raw": recovered}))
        for name, image, options, expected in workloads:
            _, reference = run_recover(root, image, options, expected, "python")
            _, native = run_recover(root, image, options, expected, "rust", observe=True,
                                    compressed=name.startswith("recover qcow2 "))
            assert native == reference, name
            print(name, "matched expected guest bytes, reports, stdout, and manifests")
            if args.repeats:
                run_recover(root, image, options, expected, "rust")
                samples = {engine: [] for engine in ("python", "rust")}
                for i in range(args.repeats):
                    modes = ("python", "rust") if i % 2 == 0 else ("rust", "python")
                    for mode in modes:
                        elapsed, actual = run_recover(root, image, options, expected, mode)
                        assert actual == reference
                        samples[mode].append(round(elapsed, 4))
                medians = {mode: statistics.median(series) for mode, series in samples.items()}
                print(medians, "ms")
                summaries.append(dict(workload=name, recovered_bytes=sum(map(len, expected.values())),
                                      median_ms=medians, samples_ms=samples))
        if args.output:
            doc = dict(platform=platform.platform(), python=platform.python_version(),
                       repeats=args.repeats, workloads=summaries)
            args.output.write_text(json.dumps(doc, indent=2) + "\n")


if __name__ == "__main__":
    main()
