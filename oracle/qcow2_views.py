"""Verify qcow2 snapshots and explicit backing layers against Python and QEMU."""

import argparse
from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path
import platform
import random
import statistics
import struct
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from amanecer.containers.common.assemble import make_vreader
from amanecer.core.image import Image
from amanecer.core.mapping import Extent, FileMap
from run import command_pair


def fixture(root):
    cluster = 1 << 14
    sub = cluster // 32
    data = bytearray(10 * cluster)
    struct.pack_into(">4sIQIIQIIQQIIQ", data, 0, b"QFI\xfb", 3, 256, 0, 14,
                     cluster * 4, 0, 1, cluster, 0, 0, 2, 9 * cluster)
    struct.pack_into(">Q", data, 72, 16)
    struct.pack_into(">II", data, 96, 4, 104)
    name = b"base'parent.raw"
    struct.pack_into(">I", data, 16, len(name))
    data[256:256 + len(name)] = name
    for l1, l2 in ((1, 2), (3, 4), (7, 8)):
        struct.pack_into(">Q", data, l1 * cluster, l2 * cluster)
    struct.pack_into(">2Q", data, 2 * cluster, cluster * 5, (1 << 33) | (1 << 2) | 1)
    struct.pack_into(">2Q", data, 2 * cluster + 16, 0, 0xFFFFFFFF00000000)
    struct.pack_into(">2Q", data, 4 * cluster + 32, cluster * 6, 0xFFFFFFFF)
    data[5 * cluster:6 * cluster] = b"T" * cluster
    data[6 * cluster:7 * cluster] = b"H" * cluster

    entries = bytearray()
    for l1, ident, label, size in ((3, b"1", b"old", 3 * cluster), (7, b"2", b"1", 4 * cluster)):
        entry = (struct.pack(">QIHHIIQII", l1 * cluster, 1, len(ident), len(label), 0, 0, 0, 0, 16)
                 + struct.pack(">QQ", 0, size) + ident + label)
        entries += entry + bytes(-len(entry) % 8)
    data[9 * cluster:9 * cluster + len(entries)] = entries
    top = root / "views.qcow2"
    top.write_bytes(data)
    base = root / name.decode()
    base.write_bytes(b"".join(bytes((byte,)) * cluster for byte in b"ABCD"))
    active = b"T" * sub + bytes(sub) + b"T" * sub + b"A" * (cluster - 3 * sub)
    return top, base, (
        (None, active + bytes(cluster) + b"C" * cluster + b"D" * cluster),
        ("old", b"A" * cluster + b"B" * cluster + b"H" * cluster),
        ("1", b"A" * cluster + b"B" * cluster + b"H" * cluster),
        ("2", base.read_bytes()),
    )


def damaged(path):
    """(name, bytes) of the fixture with damage both readers must take alike: chosen cases, then
    seeded changes to header fields, table entries and the file's length."""
    good = path.read_bytes()
    cluster = 1 << 14

    def edit(*fields, cut=None):
        data = bytearray(good)
        for layout, at, *values in fields:
            struct.pack_into(layout, data, at, *values)
        return bytes(data[:cut])

    yield "unknown incompatible feature bits", edit((">Q", 72, 16 | 4 | 1 << 40))
    yield "dirty, corrupt and no extended L2", edit((">Q", 72, 3))
    yield "compression type without its feature bit", edit((">I", 100, 112), ("B", 104, 9))
    yield "zstd type without its feature bit", edit((">I", 100, 112), ("B", 104, 1))
    yield "compression feature bit without a type", edit((">Q", 72, 16 | 8))
    yield "version 2", edit((">I", 4, 2))
    yield "512-byte clusters with extended L2", edit((">I", 20, 9), (">I", 36, 4), (">Q", 40, 512),
                                                     (">Q", 512, 2 * cluster))
    yield "backing name past the end", edit((">Q", 8, len(good) - 5))
    yield "reserved L1 bits", edit((">Q", cluster, 2 * cluster | 1 << 57 | 3))
    yield "L2 table past the end", edit((">Q", cluster, 64 * cluster))
    yield "L2 table inside the header", edit((">Q", cluster, 512))
    yield "malformed L2 entry", edit((">2Q", 2 * cluster + 32, 5 * cluster | 2, 0xFFFFFFFF))
    yield "unaligned data cluster", edit((">2Q", 2 * cluster + 32, 5 * cluster + 512, 0xFFFFFFFF))
    yield "subclusters both allocated and zero", edit((">Q", 2 * cluster + 8, 0b110 << 32 | 0b111))
    yield "all subclusters zero and some allocated", edit((">Q", 2 * cluster + 8, 0xFFFFFFFF << 32 | 0b101))
    yield "allocated subclusters without a cluster", edit((">2Q", 2 * cluster + 16, 0, 0xFF))
    yield "zero flag in an extended entry", edit((">2Q", 2 * cluster + 32, 6 * cluster | 1, 0xFFFFFFFF))
    yield "data cluster past the end", edit((">2Q", 2 * cluster + 32, 64 * cluster, 0xFFFFFFFF))
    yield "compressed descriptor past the end", edit((">2Q", 2 * cluster + 32, 1 << 62 | 64 * cluster, 0))
    yield "compressed cluster that does not decode", edit((">2Q", 2 * cluster + 32, 1 << 62 | 5 * cluster, 7))
    yield "refcount order 200", edit((">I", 96, 200))
    yield "refcount table of data", edit((">QI", 48, 5 * cluster, 1))
    yield "refcount blocks counting nothing", edit((">QI", 48, 2 * cluster, 1), (">I", 96, 0))
    yield "snapshot table cut short", edit(cut=9 * cluster + 30)
    yield "snapshot table past the end", edit((">Q", 64, 64 * cluster))
    yield "snapshot table at an odd offset", edit((">Q", 64, 9 * cluster + 4))
    yield "snapshot L1 offset out of range", edit((">Q", 9 * cluster, 1 << 44))
    yield "header length past the cluster", edit((">I", 100, 1 << 24))
    yield "extension running past the cluster", edit((">II", 104, 0xE2792ACA, 1 << 20), ("3s", 112, b"raw"))
    yield "encryption header extension cut short", edit((">I", 100, cluster - 16),
                                                        (">II", cluster - 16, 0x0537BE77, 64))
    yield "unknown encryption method", edit((">I", 32, 77))
    yield "L1 table past the end", edit((">Q", 40, 64 * cluster))
    yield "L1 table too small", edit((">I", 36, 0))
    yield "cluster bits out of range", edit((">I", 20, 22))
    yield "file cut inside the L1 table", edit(cut=cluster + 4)
    yield "file cut after the L1 table", edit(cut=cluster + 8)

    rng = random.Random(4127)
    fields = ((4, 4), (8, 8), (16, 4), (20, 4), (24, 8), (32, 4), (36, 4), (40, 8), (48, 8), (56, 4), (60, 4),
              (64, 8), (72, 8), (96, 4), (100, 4), (104, 1))
    tables = [n * cluster for n in (1, 2, 3, 4, 7, 8, 9)]
    for index in range(160):
        data = bytearray(good)
        for _ in range(rng.choice((1, 1, 2, 3))):
            style = rng.randrange(8)
            if style == 7:
                del data[rng.randrange(len(data)):]
                continue
            at, width = rng.choice(fields) if style < 3 else (rng.choice(tables) + 8 * rng.randrange(8), 8)
            if at + width > len(data):
                continue
            old = int.from_bytes(data[at:at + width], "big")
            top = (1 << 8 * width) - 1
            new = rng.choice((old ^ 1 << rng.randrange(8 * width), top, 0, top >> 1, rng.randrange(top + 1),
                              rng.randrange(40), rng.randrange(12) * cluster, old | 1 << 62, old ^ 1,
                              (old + rng.choice((-8, 8, 512, cluster))) & top))
            data[at:at + width] = (new & top).to_bytes(width, "big")
        yield f"seeded change {index}", bytes(data)


def compare_damaged(reader, rust, root, path):
    """The same damaged file gives the same disk, or is refused, in both readers."""
    from amanecer.core.imageformats.vdisk import VDiskImage

    keys = ("kind", "size", "block_size", "stored_blocks", "notes")
    bad = root / "damaged.qcow2"
    read = refused = 0
    for name, data in damaged(path):
        bad.write_bytes(data)
        try:
            with VDiskImage(str(bad)) as image:
                expected = {key: image.info()[key] for key in keys}
                # A header can claim any size: read the whole guest only when it is small.
                guest = image.read(0, image.size) if image.size <= 16 << 20 else None
        except ValueError:
            expected = None
        shown = subprocess.run([rust, "image", "info", str(bad), "--json"], capture_output=True, timeout=60)
        if expected is None:
            assert shown.returncode not in (0, 101) and not json.loads(shown.stdout)["ok"], name
            refused += 1
            continue
        assert shown.returncode == 0, (name, shown.stdout)
        result = json.loads(shown.stdout)["result"]
        assert {key: result[key] for key in keys} == expected, (name, expected, result)
        if guest is not None:
            assert subprocess.check_output([reader, str(bad)], timeout=60) == guest, name
        read += 1
    assert read >= 100 and refused >= 20, (read, refused)
    print(f"damaged qcow2 files: {read} read alike (size, stored blocks, notes, guest bytes), {refused} refused by both")


def python_reader(path, snapshot, parents, stack):
    base = None
    for index, layer in reversed(list(enumerate([path, *parents]))):
        image = stack.enter_context(Image(str(layer), "raw"))
        head = image.read(0, 8)
        if head[:4] == b"QFI\xfb":
            from amanecer.containers.qcow2 import plugin
            layout = plugin.file_layout(image.read, image.size, snapshot=snapshot if index == 0 else None)
        elif head == b"vhdxfile":
            from amanecer.containers.vhdx import plugin
            layout = plugin.file_layout(image.read, image.size)
        elif head == b"conectix" or image.read(image.size - 512, 8) == b"conectix":
            from amanecer.containers.vhd import plugin
            layout = plugin.file_layout(image.read, image.size)
        elif image.read(0x40, 4) == b"\x7f\x10\xda\xbe":
            from amanecer.containers.vdi import plugin
            layout = plugin.file_layout(image.read, image.size)
        elif head[:4] == b"KDMV":
            from amanecer.containers.vmdk import plugin
            layout = plugin.file_layout(image.read, image.size)
        elif head == b"# Disk D" and image.read(0, 21) == b"# Disk DescriptorFile":
            from amanecer.containers.vmdk.extentset import open_set
            result, extent_image = open_set(str(layer))
            stack.callback(extent_image.close)
            size = result.virtual_size
            base = make_vreader(result.fmap, result.layout, base)
            continue
        else:
            size, base = image.size, image.read
            continue
        assert layout is not None
        mapping = FileMap(image, [Extent(0, image.size, 0, "file")])
        size, base = layout.virtual_size, make_vreader(mapping, layout, base)
    return size, base


def options(path, snapshot, parents):
    argv = [str(path)]
    if snapshot is not None:
        argv += ["--snapshot", snapshot]
    for parent in parents:
        argv += ["--parent", str(parent)]
    return argv


def compare(reader, path, snapshot, parents, expected):
    with ExitStack() as stack:
        size, read = python_reader(path, snapshot, parents, stack)
        assert size == len(expected) and read(0, size) == expected
    result = subprocess.check_output([reader, *options(path, snapshot, parents)], timeout=60)
    assert result == expected


def digest(argv):
    parser = argparse.ArgumentParser()
    parser.add_argument("path", type=Path)
    parser.add_argument("--snapshot")
    parser.add_argument("--parent", type=Path, action="append", default=[])
    args = parser.parse_args(argv)
    with ExitStack() as stack:
        size, read = python_reader(args.path, args.snapshot, args.parent, stack)
        sha = hashlib.sha256()
        for offset in range(0, size, 65_536):
            sha.update(read(offset, min(65_536, size - offset)))
    print(sha.hexdigest())


def qemu_cases(root, qemu, qemu_io):
    def run(*args):
        subprocess.run(args, check=True, cwd=root, capture_output=True, timeout=90)

    base = root / "qemu-base.raw"
    base.write_bytes(random.Random(731).randbytes(8 << 20))
    parent = root / "qemu-middle.qcow2"
    child = root / "qemu-top.qcow2"
    run(qemu, "create", "-f", "qcow2", "-F", "raw", "-b", base.name, parent.name)
    run(qemu_io, "-f", "qcow2", "-c", "write -P 0xa5 0 64k", parent.name)
    run(qemu, "create", "-f", "qcow2", "-o", "extended_l2=on", "-F", "qcow2", "-b", parent.name, child.name)
    run(qemu_io, "-f", "qcow2", "-c", "write -P 0xbb 0 2k", "-c", "write -z 2k 2k", child.name)
    # QEMU refuses internal snapshots on backing files on some releases.
    # Exercise saved views separately on an independent image.
    # The expected bytes come from QEMU's own raw exports.
    raw_child = root / "qemu-top.raw"
    run(qemu, "convert", "-f", "qcow2", "-O", "raw", child.name, raw_child.name)
    yield "three-layer qcow2 view", child, None, (parent, base), raw_child.read_bytes()

    disk = root / "qemu-snapshot.qcow2"
    run(qemu, "convert", "-f", "raw", "-O", "qcow2", base.name, disk.name)
    run(qemu, "snapshot", "-c", "original", disk.name)
    run(qemu_io, "-f", "qcow2", "-c", "write -P 0xcd 1M 1M", disk.name)
    raw_active = root / "qemu-active.raw"
    run(qemu, "convert", "-f", "qcow2", "-O", "raw", disk.name, raw_active.name)
    raw_snapshot = root / "qemu-original.raw"
    run(qemu, "convert", "-f", "qcow2", "-O", "raw", "-l", "snapshot.name=original",
        disk.name, raw_snapshot.name)
    assert raw_snapshot.read_bytes() == base.read_bytes()
    yield "QEMU active view", disk, None, (), raw_active.read_bytes()
    yield "QEMU internal snapshot", disk, "original", (), raw_snapshot.read_bytes()


def timing(reader, path, snapshot, parents, expected, repeats):
    argv = options(path, snapshot, parents)
    commands = {"python": [sys.executable, str(Path(__file__).resolve()), "--digest", *argv],
                "rust": [reader, *argv, "--sha256"]}
    samples = {mode: [] for mode in commands}
    expected = hashlib.sha256(expected).hexdigest().encode()
    for iteration in range(repeats + 1):
        for mode in (("python", "rust") if iteration % 2 == 0 else ("rust", "python")):
            start = time.perf_counter()
            result = subprocess.check_output(commands[mode], cwd=ROOT, timeout=90).strip()
            elapsed = (time.perf_counter() - start) * 1000
            assert result == expected
            if iteration:
                samples[mode].append(round(elapsed, 4))
    return dict(median_ms={mode: statistics.median(series) for mode, series in samples.items()},
                samples_ms=samples)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    suffix = ".exe" if os.name == "nt" else ""
    parser.add_argument("--reader", type=Path, default=ROOT / f"rust/target/debug/examples/read_media{suffix}")
    parser.add_argument("--rust", type=Path, default=ROOT / f"rust/target/debug/amanecer{suffix}")
    parser.add_argument("--qemu-img")
    parser.add_argument("--qemu-io")
    parser.add_argument("--repeats", type=int, default=0)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if bool(args.qemu_img) != bool(args.qemu_io):
        parser.error("provide both QEMU paths or neither")
    if args.repeats < 0 or (args.output and (not args.repeats or not args.qemu_img)):
        parser.error("sample output requires QEMU and positive --repeats")
    reader = str(args.reader.resolve())
    os.environ.update(AMANECER_NATIVE="0", AMANECER_IMPL="python")
    with tempfile.TemporaryDirectory(prefix="amanecer-qcow2-views-") as temp:
        root = Path(temp)
        path, base, cases = fixture(root)
        for snapshot, expected in cases:
            compare(reader, path, snapshot, (base,), expected)
        head = subprocess.check_output([reader, str(path)], timeout=60)
        assert head == b"T" * 512 + bytes(512) + b"T" * 512 + bytes(4 * 16_384 - 1536)
        for command in (["image", "info", str(path)], ["image", "verify", str(path)],
                        ["probe", str(path), "--quick"]):
            command_pair(sys.executable, args.rust.resolve(), command, os.environ)
        unknown = subprocess.run([reader, *options(path, "missing", ())], capture_output=True, timeout=60)
        assert unknown.returncode and not unknown.stdout and b"not found" in unknown.stderr
        compare_damaged(reader, str(args.rust.resolve()), root, path)
        print("synthetic qcow2 snapshot selection, inherited bytes, stored bytes and explicit zeros matched")
        workloads = []
        if args.qemu_img:
            for name, path, snapshot, parents, expected in qemu_cases(root, args.qemu_img, args.qemu_io):
                compare(reader, path, snapshot, parents, expected)
                print(name, "matched QEMU raw bytes")
                if args.repeats and (snapshot is not None or parents):
                    row = timing(reader, path, snapshot, parents, expected, args.repeats)
                    workloads.append(dict(workload=name, bytes=len(expected), **row))
        if args.output:
            qemu = subprocess.check_output([args.qemu_img, "--version"], text=True, timeout=30).splitlines()[0]
            report = dict(platform=platform.platform(), python=platform.python_version(),
                          qemu=qemu, repeats=args.repeats, workloads=workloads)
            args.output.write_text(json.dumps(report, indent=2) + "\n")


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "--digest":
        digest(sys.argv[2:])
    else:
        main()
