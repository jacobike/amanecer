"""Check VMDK parent reads against Python, known bytes and optional QEMU exports."""

import argparse
import json
import os
from pathlib import Path
import platform
import struct
import subprocess
import sys
import tempfile

from qcow2_views import ROOT, compare, options, timing
from run import command_pair

GRAIN = 64 << 10
CAPACITY = 4 << 20


def write_sparse(path, grains, cid, parent=None):
    head = bytearray(GRAIN)
    struct.pack_into("<4sIIQQQQIQQQ", head, 0, b"KDMV", 1, 5, len(grains) * (GRAIN // 512),
                     GRAIN // 512, 1, 1, 128, 0, 2, GRAIN // 512)
    head[73:77] = b"\n \r\n"
    if cid:
        desc = f'# Disk DescriptorFile\nCID={cid}\nparentCID={parent[0] if parent else "ffffffff"}\n'
        if parent:
            desc += f'parentFileNameHint="{parent[1]}"\n'
        head[512:512 + len(desc)] = desc.encode()
    else:
        struct.pack_into("<QQ", head, 28, 0, 0)
    struct.pack_into("<I", head, 1024, 3)
    raw = bytearray()
    for i, data in enumerate(grains):
        sector = (len(head) + len(raw)) // 512 if isinstance(data, bytes) else int(data == 0)
        struct.pack_into("<I", head, 1536 + i * 4, sector)
        if isinstance(data, bytes):
            raw += data
    path.write_bytes(head + raw)


def fixture(root):
    base = root / "base.vmdk"
    wrong = root / "wrong.vmdk"
    middle = root / "middle.vmdk"
    top = root / "top.vmdk"
    grains = [bytes([i + 1]) * GRAIN for i in range(CAPACITY // GRAIN)]
    write_sparse(base, grains, "12345678")
    write_sparse(wrong, grains, "01234567")
    change = [None] * len(grains)
    change[1], change[3] = 0, b"x" * GRAIN
    write_sparse(middle, change, "abcdef12", ("12345678", base.name))
    change = [None] * len(grains)
    change[31], change[33] = b"y" * GRAIN, 0
    parts = (root / "disk-1.vmdk", root / "disk-2.vmdk")
    write_sparse(parts[0], change[:32], None)
    write_sparse(parts[1], change[32:], None)
    top.write_text('# Disk DescriptorFile\nversion=1\nCID=01234568\nparentCID=abcdef12\n'
                   'createType="twoGbMaxExtentSparse"\nparentFileNameHint="middle.vmdk"\n'
                   'RW 4096 SPARSE "disk-1.vmdk"\nRW 4096 SPARSE "disk-2.vmdk"\n', encoding="utf-8")
    grains[1], grains[3], grains[31], grains[33] = bytes(GRAIN), b"x" * GRAIN, b"y" * GRAIN, bytes(GRAIN)
    return top, (middle, base), b"".join(grains), wrong


def hostile_sets(root):
    """Descriptor sets whose extents are of unread types, missing, cut short, mislabelled or overlong."""
    folder = root / "hostile"
    folder.mkdir()
    write_sparse(folder / "a.vmdk", [bytes([i + 1]) * GRAIN for i in range(4)], None)
    write_sparse(folder / "b.vmdk", [None, b"q" * GRAIN, 0, None], None)
    (folder / "flat.vmdk").write_bytes(b"f" * (GRAIN + 512))
    compressed = bytearray((folder / "a.vmdk").read_bytes())
    struct.pack_into("<I", compressed, 8, 0x10005)
    (folder / "s.vmdk").write_bytes(compressed)
    twice = bytearray((folder / "a.vmdk").read_bytes())
    struct.pack_into("<QI", twice, 12, 2 * 128 * 128, 128)          # two grain tables, both entries name one
    struct.pack_into("<II", twice, 1024, 3, 3)
    (folder / "twice.vmdk").write_bytes(twice)
    sets = {
        "types": 'RW 512 SPARSE "a.vmdk"\nRW 128 VMFSSPARSE "x-delta.vmdk"\nRW 128 VMFSRDM "raw"\n'
                 'RW 128 SESPARSE "se.vmdk"\nRW 128 ZERO\n',
        "missing": 'RW 512 SPARSE "gone.vmdk"\nRW 256 FLAT "nothere.vmdk" 0\nRW 512 SPARSE "a.vmdk"\nRW 128 FLAT\n',
        "short": 'RW 256 FLAT "flat.vmdk" 1\nRW 512 SPARSE "b.vmdk"\n',
        "capacity": 'RW 256 SPARSE "a.vmdk"\nRW 128 VMFSRAW "r"\nRW 1024 SPARSE "b.vmdk" 7\n',
        "header": 'RW 512 SPARSE "flat.vmdk"\nRW 512 SPARSE "s.vmdk"\nRW 12 junk\nRW 32768 SPARSE "twice.vmdk"\n',
    }
    for name, extents in sets.items():
        path = folder / f"{name}.vmdk"
        path.write_text('# Disk DescriptorFile\nversion=1\nCID=0123abcd\nparentCID=ffffffff\n'
                        'createType="twoGbMaxExtentSparse"\n' + extents, encoding="utf-8")
        yield name, path


def qemu_cases(root, qemu, qemu_io):
    def run(*args):
        subprocess.run(args, check=True, cwd=root, capture_output=True, timeout=90)

    base = root / "qemu-base.vmdk"
    run(qemu, "create", "-f", "vmdk", base.name, "8M")
    run(qemu_io, "-f", "vmdk", "-c", "write -P 0x41 0 8M", base.name)
    middle = root / "qemu-mid.vmdk"
    run(qemu, "create", "-f", "vmdk", "-F", "vmdk", "-b", base.name, "-o", "zeroed_grain=on", middle.name)
    run(qemu_io, "-f", "vmdk", "-c", "write -z 1M 64k", "-c", "write -P 0x42 2M 64k", middle.name)
    for kind in ("monolithicSparse", "twoGbMaxExtentSparse"):
        top = root / f"{kind}.vmdk"
        run(qemu, "create", "-f", "vmdk", "-F", "vmdk", "-b", middle.name,
            "-o", f"zeroed_grain=on,subformat={kind}", top.name)
        run(qemu_io, "-f", "vmdk", "-c", "write -z 3M 64k", "-c", "write -P 0x43 4M 64k", top.name)
        raw = root / f"{kind}.raw"
        run(qemu, "convert", "-f", "vmdk", "-O", "raw", top.name, raw.name)
        expected = bytearray(b"A" * (8 << 20))
        for index, byte in ((1, 0), (2, 0x42), (3, 0), (4, 0x43)):
            start = index << 20
            expected[start:start + GRAIN] = bytes([byte]) * GRAIN
        assert raw.read_bytes() == expected
        yield kind, top, (middle, base), bytes(expected)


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
    if args.repeats < 0 or (args.output and not (args.qemu_img and args.repeats)):
        parser.error("sample output requires QEMU and positive --repeats")
    reader = str(args.reader.resolve())
    os.environ.update(AMANECER_NATIVE="0", AMANECER_IMPL="python")
    with tempfile.TemporaryDirectory(prefix="amanecer-vmdk-views-") as temp:
        root = Path(temp)
        top, parents, expected, wrong = fixture(root)
        compare(reader, top, None, parents, expected)
        descendant = root / "descendant.vmdk"
        write_sparse(descendant, [None] * (CAPACITY // GRAIN), "01234569", ("01234568", top.name))
        compare(reader, descendant, None, (top, *parents), expected)
        mismatch = subprocess.run([reader, *options(top, None, (wrong,))], capture_output=True, timeout=60)
        assert mismatch.returncode and not mismatch.stdout and b"recorded CID" in mismatch.stderr
        standalone = subprocess.check_output([reader, str(top)], timeout=60)
        assert standalone == bytes(31 * GRAIN) + b"y" * GRAIN + bytes(32 * GRAIN)
        for path in (top, parents[0]):
            for op in ("info", "verify"):
                command_pair(sys.executable, args.rust.resolve(), ["image", op, str(path)], os.environ)
        print("two-extent VMDK chain matched expected bytes and Python, wrong parent rejected")
        from amanecer.core.image import Image
        for name, path in hostile_sets(root):
            with Image(str(path), "vdisk") as image:
                expected = image.read(0, image.size)
            assert subprocess.check_output([reader, str(path)], timeout=60) == expected, name
            command_pair(sys.executable, args.rust.resolve(), ["image", "info", str(path)], os.environ)
        print("damaged VMDK descriptor sets matched Python: bytes and notes")
        if args.qemu_img:
            rows = []
            for kind, path, parents, expected in qemu_cases(root, args.qemu_img, args.qemu_io):
                compare(reader, path, None, parents, expected)
                print(kind, "matched Python and QEMU raw bytes")
                if args.repeats:
                    row = timing(reader, path, None, parents, expected, args.repeats)
                    rows.append(dict(workload=kind, media_bytes=len(expected), **row))
            if args.output:
                qemu = subprocess.check_output([args.qemu_img, "--version"], text=True, timeout=30).splitlines()[0]
                report = dict(platform=platform.platform(), python=platform.python_version(),
                              qemu=qemu, repeats=args.repeats, workloads=rows)
                args.output.write_text(json.dumps(report, indent=2) + "\n")


if __name__ == "__main__":
    main()
