"""Check GPT, NTFS boot, and MFT seeding in an out-of-order VHDX."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
import zlib
from uuid import UUID

from ntfs_mft import LIVE_NAME, PAYLOAD, ROOT, fixture
from diffgen import MiB, write_vhdx


def fragmented(root):
    ntfs_path, volume, *_ = fixture(root)
    ntfs = bytearray(ntfs_path.read_bytes())
    start = MiB - 8192
    assert start < MiB < start + volume.mft_offset(0)
    backup = volume.boot.volume_size
    for sector in (0, backup):
        struct.pack_into("<I", ntfs, sector + 28, start // 512)
    disk = bytearray(10 * MiB)
    disk[start:start + len(ntfs)] = ntfs
    disk[450] = 0xEE
    struct.pack_into("<II", disk, 454, 1, len(disk) // 512 - 1)
    disk[510:512] = b"\x55\xaa"
    table = bytearray(512)
    table[:16] = UUID("ebd0a0a2-b9e5-4433-87c0-68b6b72699c7").bytes_le
    table[16:32] = UUID(int=1).bytes_le
    struct.pack_into("<QQ", table, 32, start // 512, (start + len(ntfs)) // 512 - 1)
    disk[1024:1536] = table
    gpt = bytearray(512)
    struct.pack_into("<8sIIIIQQQQ16sQIII", gpt, 0, b"EFI PART", 0x10000, 92, 0, 0, 1,
                     len(disk) // 512 - 1, 34, len(disk) // 512 - 34,
                     UUID(int=2).bytes_le, 2, 4, 128, zlib.crc32(table))
    struct.pack_into("<I", gpt, 16, zlib.crc32(gpt[:92]))
    disk[512:1024] = gpt
    original = root / "original.vhdx"
    write_vhdx(original, len(disk), MiB,
               {i // MiB: (disk[i:i + MiB], None) for i in range(0, len(disk), MiB)})
    container = original.read_bytes()
    host = root / "out-of-order.raw"
    with host.open("wb") as stream:
        stream.seek(MiB)
        stream.write(container[:4 * MiB])
        stream.seek(3 * MiB, os.SEEK_CUR)
        stream.write(container[4 * MiB:])
        stream.seek(MiB, os.SEEK_CUR)
        stream.write(b"\0")
    return host, start


def capture(root, launcher, source, start):
    out = root / "result"
    proc = subprocess.run(
        [*launcher, "recover", str(source), "--output", str(out), "--format", "vhdx",
         "--image-format", "raw", "--no-host-fs", "--no-headerless", "--capacity", "none",
         "--shadows", "none", "--no-hash-inputs", "--only", str(MiB), "--extract", "--no-guest",
         "--json"], cwd=ROOT, capture_output=True, timeout=60,
        env=dict(os.environ, AMANECER_IMPL="python", AMANECER_NATIVE="1"),
    )
    assert proc.returncode == 0, (proc.stdout, proc.stderr)
    report_root = out / "vhdx00_100000"
    report = json.loads((report_root / "report.json").read_bytes())
    assert report["guest_ntfs_volumes"] == [start], proc.stdout
    assert "guest file system located by host-wide search (blocks out of virtual order)" in report["notes"]
    labels = {fragment["source"] for fragment in report["fragments"]}
    assert {"seed-gpt", "seed-mft", "seed-ntfs-backup-boot"} <= labels, report["fragments"]
    assert (report_root / f"files-{start:x}" / LIVE_NAME[1:]).read_bytes() == PAYLOAD
    outputs = {str(path.relative_to(report_root)): hashlib.sha256(path.read_bytes()).hexdigest()
               for path in report_root.rglob("*") if path.is_file() and path.name != "report.json"}
    report.pop("amanecer_version")
    shutil.rmtree(out)
    return report, outputs


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rust", required=True, type=lambda path: Path(path).resolve())
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="amanecer-vhdx-seeding-") as folder:
        root = Path(folder)
        source, start = fragmented(root)
        reference = capture(root, [sys.executable, "-m", "amanecer"], source, start)
        native = capture(root, [str(args.rust)], source, start)
        assert native == reference, (reference, native)
    print("VHDX GPT, backup boot, and MFT seeding matched Python and restored known NTFS bytes")


if __name__ == "__main__":
    main()
