"""Check guest files, CSV verdicts, and NTFS extraction bytes against Python."""

import argparse
import contextlib
import hashlib
import io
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
import zlib
from unittest.mock import patch

from ntfs_mft import (
    COMPRESSED, DECODED, LIVE_NAME, PAYLOAD, file_outputs, filename_value, fixture,
    mft_record, nonresident_attr, ntfs, resident_attr,
)
from amanecer.containers.cli import GUEST_EXTRAS, _file_outputs


def overlap(offset, length, span):
    if span is not None:
        a, b = max(offset, span[0]), min(offset + length, span[1])
        if a < b:
            return (a, b)
    return None


class View:
    guest_volumes = [0]

    def __init__(self, data, config):
        self.data = data
        self.virtual_size = len(data)
        self.config = config
        self.layout = type("Layout", (), {"details": {"newer_version_may_exist": config["stale"]}})()

    def virtual_reader(self):
        def read(offset, n):
            result = bytearray(self.data[offset:offset + n].ljust(n, b"\0"))
            missing = overlap(offset, n, self.config["missing"])
            if missing:
                a, b = missing
                result[a - offset:b - offset] = bytes(b - a)
            return bytes(result)
        return read

    def host_ranges(self, offset, length):
        missing = overlap(offset, length, self.config["missing"])
        if not missing:
            return [(offset, length, offset)]
        a, b = missing
        return [(v, n, h) for v, n, h in
                [(offset, a - offset, offset), (a, b - a, None), (b, offset + length - b, b)] if n]

    def unconfirmed_bytes(self, offset, length):
        hold = overlap(offset, length, self.config["uncertain"])
        return hold[1] - hold[0] if hold else 0


def png_fixture():
    def chunk(kind, body):
        return struct.pack(">I", len(body)) + kind + body + struct.pack(">I", zlib.crc32(kind + body))
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", 1, 1, 8, 0, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(b"\0\x7f")) + chunk(b"IEND", b""))


def build(root):
    source, _, *_ = fixture(root)
    raw = bytearray(source.read_bytes())
    volume = ntfs.GuestVolume(lambda o, n: bytes(raw[o:o+n]).ljust(n, b"\0"), 0)
    cluster = volume.cluster
    free = next(start for start, length in reversed(volume.free_extents()) if length >= 8 * cluster)
    size, sector = volume.boot.record_size, volume.boot.bytes_per_sector
    for i, (name, body) in enumerate((("same*.bin", b"first"), ("same?.bin", b"second")), 24):
        attributes = (resident_attr(ntfs.AT_FILE_NAME, filename_value(name, 5, len(body)), 0)
                      + resident_attr(ntfs.AT_DATA, body, 1))
        start = volume.mft_offset(i)
        raw[start:start+size] = mft_record(i, size, sector, attributes, flags=1)
    logical = 130 << 20
    name = "overclaimed.bin"
    attributes = (resident_attr(ntfs.AT_FILE_NAME, filename_value(name, 5, logical), 0)
                  + nonresident_attr(ntfs.AT_DATA, "", 0, free // cluster, logical))
    start = volume.mft_offset(26)
    raw[start:start+size] = mft_record(26, size, sector, attributes, flags=1)
    raw[free:free + cluster] = b"A" * cluster
    body = b"Raw final unit.\n"
    name = "raw-unit.bin"
    allocated = free + 2 * cluster
    attr = nonresident_attr(ntfs.AT_DATA, "", 0, allocated // cluster, len(body), compressed=True)
    mapping_start, = struct.unpack_from("<H", attr, 32)
    attr[mapping_start + 1] = 2
    attr[mapping_start + 4] = 0
    attributes = resident_attr(ntfs.AT_FILE_NAME, filename_value(name, 5, len(body)), 0) + attr
    start = volume.mft_offset(27)
    raw[start:start+size] = mft_record(27, size, sector, attributes, flags=1)
    raw[allocated:allocated + len(body)] = body
    bitmap = next(attr for attr in volume.record(0).attrs if attr.type == ntfs.AT_BITMAP)
    raw[bitmap.runs[0][1] * cluster + 3] |= 0x0f
    allocation = volume.record(6).data_attr().runs[0][1] * cluster
    png = png_fixture()
    png_free, png_used = free + 4 * cluster, free + 6 * cluster
    for start in (png_free, png_used):
        raw[start:start + len(png)] = png
    used_cluster = png_used // cluster
    raw[allocation + used_cluster // 8] |= 1 << (used_cluster % 8)
    source.write_bytes(raw)
    compressed = next(f for f in volume.files() if f.path == COMPRESSED)
    cstart = compressed.extents[0][2]
    return source, body, (cstart, cstart + cluster), png, (png_free, png_used), (allocation, allocation + cluster)


def ext_fixtures(root):
    """Two ext2 volumes of 1 KiB blocks: one whose superblock names no blocks per group, and one
    whose root directory claims over a million blocks after the one that holds its entry."""
    extents, run = 33, 32768

    def superblock(blocks, per_group):
        raw = bytearray(1024)
        struct.pack_into("<II", raw, 0, 8192 * -(-blocks // 8192), blocks)
        struct.pack_into("<II", raw, 20, 1, 0)
        struct.pack_into("<I", raw, 32, per_group)
        struct.pack_into("<I", raw, 40, 8192)
        struct.pack_into("<H", raw, 56, 0xef53)
        struct.pack_into("<I", raw, 96, 2)
        return raw

    def inode(mode, size, flags, block_map):
        raw = bytearray(128)
        struct.pack_into("<HHI", raw, 0, mode, 0, size & 0xffffffff)
        struct.pack_into("<H", raw, 26, 1)
        struct.pack_into("<I", raw, 32, flags)
        struct.pack_into("<I", raw, 108, size >> 32)
        raw[40:40 + len(block_map)] = block_map
        return raw

    def node(depth, entries):
        return struct.pack("<HHHH4x", 0xf30a, len(entries), max(4, len(entries)), depth) + b"".join(entries)

    damaged = root / "ext-no-groups.raw"
    damaged.write_bytes(bytes(1024) + superblock(4096, 0) + bytes(62 << 10))

    blocks = extents * run + 100
    disk = bytearray(128 << 10)
    disk[1024:2048] = superblock(blocks, 8192)
    struct.pack_into("<I", disk, 2048 + 8, 20)                   # inode table of group 0
    table = 20 * 1024
    index = struct.pack("<IIH2x", 0, 50, 0)
    disk[table + 128:table + 256] = inode(0x41ed, extents * run * 1024, 0x80000, node(1, [index]))
    leaf = node(0, [struct.pack("<IHHI", i * run, run, 0, 60 + i * run) for i in range(extents)])
    disk[50 * 1024:50 * 1024 + len(leaf)] = leaf
    name = b"a.txt"
    disk[60 * 1024:60 * 1024 + 8 + len(name)] = struct.pack("<IHBB", 12, 1024, len(name), 1) + name
    body = b"hello"
    disk[table + 11 * 128:table + 12 * 128] = inode(0x81a4, len(body), 0, struct.pack("<I", 70))
    disk[70 * 1024:70 * 1024 + len(body)] = body
    crowded = root / "ext-huge-directory.raw"
    crowded.write_bytes(disk)
    return damaged, crowded, body


def reference(source, output, config):
    from types import SimpleNamespace
    capacity = (SimpleNamespace(mode="wrap" if config["wrap"] else "discard", real_capacity=config["capacity"])
                if config["wrap"] or config["capacity"] is not None else None)
    with patch.dict(GUEST_EXTRAS, deleted=config["deleted"], carve=config["carve"]):
        _file_outputs(View(source.read_bytes(), config), str(output), capacity, config["extract"])


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--rust", required=True, type=Path)
    ap.add_argument("--repeats", type=int, default=0)
    ap.add_argument("--output", type=Path)
    ap.add_argument("--bench-carve", action="store_true", help="time guest carving and reports instead of live extraction")
    ap.add_argument("--reference", nargs=3, metavar=("INPUT", "OUTPUT", "FIXTURE_JSON"), help=argparse.SUPPRESS)
    args = ap.parse_args()
    os.environ["AMANECER_IMPL"] = "python"
    binary = args.rust.resolve()
    if args.reference:
        source, output, config = args.reference
        reference(Path(source), Path(output), json.loads(config))
        return
    if args.repeats < 0 or (args.output and not args.repeats):
        ap.error("sample output requires positive --repeats")
    with tempfile.TemporaryDirectory(prefix="amanecer-guest-report-") as temp:
        root = Path(temp)
        source, body, occupied, png, png_locations, allocation = build(root)
        config = dict(extract=True, deleted=False, carve=False, wrap=False,
                      missing=None, uncertain=None, capacity=None, stale=None)
        out = root / "reports"
        ntfs_source = source
        def run(engine, cfg, source=ntfs_source):
            outs = io.StringIO()
            out.mkdir()
            if engine == "python" and not args.repeats:
                with contextlib.redirect_stdout(outs):
                    reference(source, out, cfg)
                elapsed = 0
            else:
                launch = [str(binary)] if engine == "rust" else [sys.executable, __file__, "--rust", str(binary), "--reference"]
                start = time.perf_counter()
                proc = subprocess.run([*launch, str(source), str(out), json.dumps(cfg)],
                                      check=True, capture_output=True, timeout=60)
                elapsed = (time.perf_counter() - start) * 1000
                outs.write(proc.stdout.decode().replace("\r\n", "\n"))
            if cfg == config and source == ntfs_source:
                folder = out / "files-0"
                assert (folder / LIVE_NAME[1:]).read_bytes() == PAYLOAD
                assert (folder / COMPRESSED[1:]).read_bytes() == DECODED
                assert (folder / "raw-unit.bin").read_bytes() == body
                assert (folder / "same_.bin").read_bytes() == b"first"
                assert (folder / "same_ (2).bin").read_bytes() == b"second"
                assert set((folder / "overclaimed.bin").read_bytes()) == {65}
            if cfg["carve"] and source == ntfs_source:
                pngs = {int(p.stem, 16): p.read_bytes()
                        for p in (out / "carved-0" / "carved" / "png").glob("*.png")}
                wanted = png_locations if cfg["missing"] == allocation else png_locations[:1]
                assert pngs == dict.fromkeys(wanted, png), pngs
            result = (outs.getvalue(), file_outputs(out))
            shutil.rmtree(out)
            return elapsed, result

        cases = [config, config | {"extract": False, "missing": occupied},
                 config | {"capacity": (occupied[0] + occupied[1]) // 2},
                 config | {"uncertain": occupied}, config | {"wrap": True},
                 config | {"stale": "pending journal writes"}, config | {"deleted": True},
                 config | {"extract": False, "deleted": True},
                 config | {"extract": False, "carve": True},
                 config | {"extract": False, "carve": True, "missing": allocation}]
        for case in cases:
            _, expected = run("python", case)
            _, observed = run("rust", case)
            assert observed == expected, (case, observed, expected)
        print("NTFS guest file verdicts, stdout, CSV, extraction JSON, recovered and carved bytes matched")
        # Damaged ext volumes: one that cannot be read at all is reported in a line and gets no
        # reports; one hostile directory does not end the listing of the files beside it.
        damaged, crowded, body = ext_fixtures(root)
        for image, case in ((damaged, config | {"deleted": True, "carve": True}), (crowded, config)):
            _, expected = run("python", case, image)
            _, observed = run("rust", case, image)
            assert observed == expected, (image.name, observed, expected)
            if image == damaged:
                assert observed == ("   guest volume 0x0: not readable from this container alone "
                                    "(implausible ext geometry)\n", {}), observed
            else:
                assert observed[1][str(Path("files-0", "a.txt"))] == hashlib.sha256(body).hexdigest()
        print("damaged ext guest volumes: stdout, CSV, extraction JSON and recovered bytes matched")
        if args.repeats:
            workload = config | {"carve": True, "extract": False} if args.bench_carve else config
            samples = {engine: [] for engine in ("python", "rust")}
            _, expected = run("python", workload)
            for i in range(args.repeats):
                for engine in samples if i % 2 == 0 else reversed(samples):
                    elapsed, observed = run(engine, workload)
                    assert observed == expected
                    samples[engine].append(round(elapsed, 4))
            medians = {engine: statistics.median(values) for engine, values in samples.items()}
            label = "guest carving and live reports" if args.bench_carve else "guest live reports and extraction"
            print(f"{label} medians in ms", medians)
            if args.output:
                data = dict(workload=label, platform=platform.platform(), python=platform.python_version(), repeats=args.repeats,
                            evidence_bytes=source.stat().st_size, median_ms=medians, samples_ms=samples)
                args.output.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
