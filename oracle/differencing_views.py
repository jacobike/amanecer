"""Check explicit VHD, VHDX and VDI parents against the Python recovery readers."""

import argparse
import json
import os
from pathlib import Path
import platform
import struct
import subprocess
import sys
import tempfile
from types import SimpleNamespace
from uuid import UUID

from qcow2_views import ROOT, compare, options, timing
from diffgen import cmd_vhddiff, vhd_cks, write_vhdx

MIB = 1 << 20


def fixed_vhd(path, data, ident):
    footer = bytearray(512)
    footer[:8] = b"conectix"
    struct.pack_into(">IIQ", footer, 8, 2, 0x10000, 0xffffffffffffffff)
    struct.pack_into(">QQ", footer, 40, len(data), len(data))
    struct.pack_into(">I", footer, 60, 2)
    footer[68:84] = ident.bytes
    struct.pack_into(">I", footer, 64, vhd_cks(footer, 64))
    path.write_bytes(data + footer)


def write_vdi(path, blocks, ident, modified, parent=None):
    header = bytearray(1024)
    kind = 4 if parent else 1
    struct.pack_into("<IIII", header, 0x40, 0xbeda107f, 0x10001, 384, kind)
    struct.pack_into("<II", header, 0x154, 512, 1024)
    struct.pack_into("<QI", header, 0x170, len(blocks) * MIB, MIB)
    struct.pack_into("<II", header, 0x180, len(blocks), sum(isinstance(block, bytes) for block in blocks))
    header[0x188:0x1a8] = ident.bytes_le + modified.bytes_le
    if parent:
        header[0x1a8:0x1c8] = b"".join(guid.bytes_le for guid in parent)
    stored = []
    for i, block in enumerate(blocks):
        if isinstance(block, bytes):
            entry = len(stored)
            stored.append(block)
        else:
            entry = 0xfffffffe if block == 0 else 0xffffffff
        struct.pack_into("<I", header, 512 + i * 4, entry)
    path.write_bytes(header + b"".join(stored))


def cases(root):
    base = b"".join(bytes([letter]) * MIB for letter in b"ABCD")
    original = root / "old.raw"
    original.write_bytes(base)

    parent = root / "base.vhd"
    fixed_vhd(parent, base, UUID(int=1))
    wrong = root / "wrong.vhd"
    fixed_vhd(wrong, base, UUID(int=2))
    middle = root / "middle.vhd"
    latest = root / "top.vhd"
    first_change = bytearray(base)
    first_change[512:1024] = bytes(512)
    first_change[1536:2048] = b"E" * 512
    second_change = bytearray(first_change)
    second_change[1536:2048] = b"F" * 512
    second_change[2 * MIB:2 * MIB + 512] = b"G" * 512
    first_raw, second_raw = root / "mid.raw", root / "top.raw"
    first_raw.write_bytes(first_change)
    second_raw.write_bytes(second_change)
    cmd_vhddiff(SimpleNamespace(parent=parent, old=original, new=first_raw, out=middle,
                               seed=11, fill_absent=False))
    cmd_vhddiff(SimpleNamespace(parent=middle, old=first_raw, new=second_raw, out=latest,
                               seed=12, fill_absent=False))
    yield "three-layer VHD", latest, (middle, parent), bytes(second_change), wrong

    parent_id = UUID("da044b0d-dbbf-43b8-8295-88574db02bf7")
    middle_id = UUID("7f488c37-f2b8-4332-b47b-5c3fae1167bb")
    parent = root / "base.vhdx"
    wrong = root / "wrong.vhdx"
    write_vhdx(parent, len(base), MIB, {i: (base[i * MIB:(i + 1) * MIB], None) for i in range(4)}, dwg=parent_id)
    write_vhdx(wrong, len(base), MIB, {}, dwg=UUID(int=3))
    middle = root / "middle.avhdx"
    write_vhdx(middle, len(base), MIB,
               {0: (b"J" * MIB, [(512, 1024)]), 2: (b"K" * MIB, None)},
               has_parent=True, locator={"relative_path": ".\\base.vhdx",
                                         "parent_linkage": "{" + str(parent_id).upper() + "}"},
               dwg=middle_id)
    child = root / "top.avhdx"
    write_vhdx(child, len(base), MIB, {0: (b"L" * MIB, [(0, 512), (2048, 2560)])},
               has_parent=True, locator={"parent_linkage": str(UUID(int=4)),
                                         "parent_linkage2": str(middle_id),
                                         "relative_path": ".\\middle.avhdx"})
    data = bytearray(child.read_bytes())
    struct.pack_into("<Q", data, 3 * MIB + 8, 2)   # whole payload zero overrides the parent
    child.write_bytes(data)
    expected = bytearray(base)
    expected[:1024] = b"L" * 512 + b"J" * 512
    expected[2048:2560] = b"L" * 512
    expected[MIB:2 * MIB] = bytes(MIB)
    expected[2 * MIB:3 * MIB] = b"K" * MIB
    yield "three-layer VHDX", child, (middle, parent), bytes(expected), wrong

    parent = root / "base.vdi"
    wrong = root / "changed.vdi"
    middle = root / "middle.vdi"
    child = root / "top.vdi"
    ids = (UUID(int=21), UUID(int=22))
    middle_ids = (UUID(int=23), UUID(int=24))
    blocks = [base[i * MIB:(i + 1) * MIB] for i in range(4)]
    write_vdi(parent, blocks, *ids)
    write_vdi(middle, (None, 0, b"N" * MIB, None), *middle_ids, parent=ids)
    write_vdi(child, (b"O" * MIB, None, None, None), UUID(int=25), UUID(int=26), parent=middle_ids)
    write_vdi(wrong, (None, 0, b"N" * MIB, None), middle_ids[0], UUID(int=27), parent=ids)
    expected = b"O" * MIB + bytes(MIB) + b"N" * MIB + b"D" * MIB
    yield "three-layer VDI", child, (middle, parent), expected, wrong


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    suffix = ".exe" if os.name == "nt" else ""
    parser.add_argument("--reader", type=Path, default=ROOT / f"rust/target/debug/examples/read_media{suffix}")
    parser.add_argument("--repeats", type=int, default=0)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if args.repeats < 0 or (args.output and not args.repeats):
        parser.error("sample output requires positive --repeats")
    reader = str(args.reader.resolve())
    os.environ.update(AMANECER_NATIVE="0", AMANECER_IMPL="python")
    with tempfile.TemporaryDirectory(prefix="amanecer-vhd-views-") as work:
        samples = []
        for title, path, parents, expected, wrong in cases(Path(work)):
            compare(reader, path, None, parents, expected)
            incorrect = subprocess.run([reader, *options(path, None, (wrong,))],
                                       capture_output=True, timeout=60)
            assert incorrect.returncode and not incorrect.stdout and b"does not match" in incorrect.stderr
            print(title, "matched Python and expected raw bytes, wrong parent rejected")
            if args.repeats:
                row = timing(reader, path, None, parents, expected, args.repeats)
                samples.append(dict(workload=title, media_bytes=len(expected), **row))
        if args.output:
            result = dict(platform=platform.platform(), python=platform.python_version(),
                          repeats=args.repeats, workloads=samples)
            args.output.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
