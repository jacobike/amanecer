"""Compare standalone Rust undelete with the Python reference."""

import argparse
import gzip
import hashlib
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
import uuid

from ntfs_mft import NAME, ROOT, damaged, file_outputs, fixture, sparse
from deleted_report import exfat_names, ext2_removed_names, fat32_names, ntfs_resident
from recovered_content import png_chunk, png_image
from refs_fixtures import fixture as refs_fixture
from xfs_fixtures import fixture as xfs_fixture
from amanecer.fs.fat import entry_set_checksum, lfn_checksum


def partitions(root, media):
    prefix = 2048 * 512
    mbr, gpt = bytearray(prefix), bytearray(prefix)
    for header, code in ((mbr, 0x07), (gpt, 0xee)):
        header[510:512] = b"\x55\xaa"
        header[450] = code
        struct.pack_into("<II", header, 454, 2048 if code == 7 else 1, len(media) // 512)
    gpt[512:520] = b"EFI PART"
    struct.pack_into("<QII", gpt, 512 + 72, 2, 128, 128)
    gpt[1024:1040] = uuid.UUID("EBD0A0A2-B9E5-4433-87C0-68B6B72699C7").bytes_le
    struct.pack_into("<QQ", gpt, 1024 + 32, 2048, 2048 + len(media) // 512 - 1)
    for filename, head in (("mbr.raw", mbr), ("gpt.raw", gpt)):
        path = root / filename
        path.write_bytes(head + media)
        yield path


def damaged_beside_sound(root, sound):
    """An MBR disk of two volumes: an ext volume whose superblock names no blocks per group,
    then a sound volume. The first is reported in a line; the second is still recovered."""
    damaged = bytearray(1 << 20)
    struct.pack_into("<H", damaged, 1024 + 56, 0xef53)
    prefix = bytearray(2048 * 512)
    prefix[510:512] = b"\x55\xaa"
    start = 2048
    for slot, media in enumerate((damaged, sound)):
        prefix[446 + 16 * slot + 4] = 0x07
        struct.pack_into("<II", prefix, 446 + 16 * slot + 8, start, len(media) // 512)
        start += len(media) // 512
    path = root / "damaged-then-sound.raw"
    path.write_bytes(prefix + damaged + sound)
    return path


def fat32_fixture(root):
    disk = bytearray(4 << 20)
    disk[510:512] = b"\x55\xaa"
    disk[82:90] = b"FAT32   "
    struct.pack_into("<HBHB", disk, 11, 512, 1, 32, 2)
    struct.pack_into("<III", disk, 32, len(disk) // 512, 64, 0)
    struct.pack_into("<I", disk, 44, 2)
    heap = (32 + 2 * 64) * 512

    def position(cluster):
        return heap + (cluster - 2) * 512

    def dirent(name, cluster, length, attrs=32, deleted=False):
        entry = bytearray(32)
        entry[:11] = name
        if deleted:
            entry[0] = 0xe5
        entry[11] = attrs
        struct.pack_into("<H", entry, 20, cluster >> 16)
        struct.pack_into("<HI", entry, 26, cluster & 0xffff, length)
        return entry

    def deleted_lfn(name, short):
        raw = (name + "\0").encode("utf-16-le")
        raw += b"\xff" * ((-len(raw)) % 26)
        checksum = lfn_checksum(short)
        return b"".join(b"\xe5" + part[:10] + bytes((15, 0, checksum)) + part[10:22] + b"\0\0" + part[22:]
                        for part in reversed([raw[i:i + 26] for i in range(0, len(raw), 26)]))

    chart = png_image(png_chunk(b"tEXt", b"note\0" + b"a" * 700))
    other = b"notes recovered from a directory\n"
    short = b"CHART~1 PNG"
    root_dir = (dirent(b"ACTIVE     ", 5, 0, attrs=16)
                + dirent(b"OLD        ", 10, 0, attrs=16, deleted=True)
                + deleted_lfn("Nested résumé.png", short)
                + dirent(short, 30, len(chart), deleted=True)
                + dirent(b"MISSING TXT", 0, 14, deleted=True))
    disk[position(2):position(2) + len(root_dir)] = root_dir
    contents = dirent(b"NOTES   TXT", 81, len(other), deleted=True)
    disk[position(10):position(10) + 32] = contents
    disk[position(5):position(5) + 32] = dirent(b"EMPTY   TXT", 0, 0, deleted=True)
    disk[position(30):position(30) + len(chart)] = chart
    disk[position(81):position(81) + len(other)] = other
    # The main FAT reads as zeros. The second FAT locates the live directories
    # and proves that the first cluster of the deleted PNG was reallocated.
    for cluster in (2, 5, 30):
        struct.pack_into("<I", disk, (32 + 64) * 512 + cluster * 4, 0x0fffffff)
    filename = root / "fat32-deleted.raw"
    filename.write_bytes(disk)
    return filename, hashlib.sha256(chart).hexdigest()


def fat1216_fixture(root, kind, ptype=None):
    """A FAT12 or FAT16 volume (tests/gen/fatgen.py), whole-disk or in an MBR partition of type
    ptype: deleted files with long and short names in the root region, a subdirectory and a deleted
    subdirectory, a live fragmented file, and a deleted fragmented PNG whose assumed clusters belong
    to a live file. Returns the image and the SHA-256 of the recoverable deleted files."""
    import fatgen
    v = fatgen.FatVolume(kind, hidden=2048 if ptype else 0)
    text = fatgen.sample_payloads()
    chart = png_image(png_chunk(b"tEXt", b"note\0" + b"b" * 5000))
    alpha = v.mkdir("ALPHA")
    v.add("LEDGER.TXT", text["ledger"], parent=alpha)
    n = -(-len(text["ledger"]) // v.cluster)
    v.add("Quarterly ledger.txt", text["ledger"], clusters=[301 + 2 * i for i in range(n)])
    v.add("Chart of accounts.png", chart, deleted=True)
    v.add("NOTES.TXT", text["notes"], parent=alpha, deleted=True)
    old = v.mkdir("Old ledgers", deleted=True)
    v.add("alpha.txt", text["alpha"], parent=old, deleted=True)
    m = -(-len(chart) // v.cluster)
    v.add("Bravo chart.png", chart, clusters=[900] + list(range(940, 940 + m - 1)), deleted=True)
    v.add("BRAVO.TXT", text["bravo"], clusters=list(range(901, 901 + -(-len(text["bravo"]) // v.cluster))))
    raw = v.build()
    name = f"{kind}-deleted.raw"
    if ptype:
        raw = fatgen.mbr(raw, ptype=ptype)
        name = f"{kind}-mbr-{ptype:02x}.raw"
    filename = root / name
    filename.write_bytes(raw)
    digest = hashlib.sha256
    return filename, {"Chart of accounts.png": digest(chart).hexdigest(),
                      str(Path("Old ledgers", "alpha.txt")): digest(text["alpha"]).hexdigest(),
                      str(Path("ALPHA", "_OTES.TXT")): digest(text["notes"]).hexdigest()}


def exfat_fixture(root):
    disk = bytearray(4 << 20)
    disk[3:11] = b"EXFAT   "
    disk[510:512] = b"\x55\xaa"
    disk[108:111] = bytes((9, 0, 1))
    heap = 88 * 512
    units = (len(disk) - heap) // 512
    struct.pack_into("<QIIIII", disk, 72, len(disk) // 512, 24, 64, 88, units, 2)

    def position(cluster):
        return heap + (cluster - 2) * 512

    def deleted_set(name, first, count, contiguous, valid=True):
        entries = bytearray(96)
        entries[:2] = b"\x85\x02"
        entries[32:36] = bytes((0xc0, 2 if contiguous else 0, 0, len(name)))
        struct.pack_into("<IQ", entries, 32 + 20, first, count)
        entries[64] = 0xc1
        encoded = name.encode("utf-16-le")
        entries[66:66 + len(encoded)] = encoded
        struct.pack_into("<H", entries, 2, entry_set_checksum(entries) ^ int(not valid))
        for i in (0, 32, 64):
            entries[i] &= 0x7f
        return entries

    bitmap = bytearray(32)
    bitmap[0] = 0x81
    struct.pack_into("<IQ", bitmap, 20, 3, (units + 7) // 8)
    body = (bitmap + deleted_set("chain.bin", 30, 700, False)
            + deleted_set("none.bin", 40, 700, True)
            + deleted_set("assumed.bin", 50, 700, False)
            + deleted_set("rejected.bin", 60, 700, False, valid=False))
    disk[position(2):position(2) + len(body)] = body
    for cluster, nxt in ((2, 0x0fffffff), (30, 35), (35, 0x0fffffff)):
        struct.pack_into("<I", disk, 24 * 512 + cluster * 4, nxt)
    disk[position(30):position(31)] = b"A" * 512
    disk[position(35):position(35) + 188] = b"B" * 188
    disk[position(40):position(40) + 700] = b"C" * 700
    disk[position(50):position(50) + 700] = b"D" * 700
    for cluster in (2, 3, 35):
        index = cluster - 2
        disk[position(3) + index // 8] |= 1 << (index % 8)
    filename = root / "exfat-chains.raw"
    filename.write_bytes(disk)
    return filename, {
        "chain.bin": b"A" * 512 + b"B" * 188,
        "none.bin": b"C" * 700,
        "assumed.bin": b"D" * 700,
    }


def deleted_file(path):
    """For `run`: the status reported for one deleted file and the bytes recovered for it."""
    def inspect(output):
        rows = json.loads((output / "deleted.json").read_bytes())["0x0"]
        row = next((row for row in rows if row["path"] == path), None)
        file = output / "deleted-0" / path[1:]
        return row and row["status"], file.read_bytes() if file.is_file() else None
    return inspect


def report_rows(output):
    """For `run`: every row of deleted.json as (path, ident, size, status, block_size, extents, times)."""
    rows = json.loads((output / "deleted.json").read_bytes())["0x0"]
    return [(r["path"], r["ident"], r["size"], r["status"], r["block_size"], r["extents"], r["times"]) for r in rows]


def run(exe, source, output, flags, inspect=None):
    args = ["undelete", str(source), "--output", str(output), "--json", *flags]
    env = dict(os.environ, AMANECER_IMPL="python", AMANECER_NATIVE="1")
    start = time.perf_counter()
    proc = subprocess.run([*exe, *args], cwd=ROOT, env=env, capture_output=True, timeout=120)
    elapsed = (time.perf_counter() - start) * 1000
    reply = json.loads(proc.stdout)
    assert proc.returncode == 0 and reply["ok"], (reply, proc.stderr)
    manifest_path = Path(reply["manifest"]["path"])
    document = json.loads(manifest_path.read_bytes())
    manifest = document["deterministic"]
    assert reply["manifest"]["deterministic_sha256"] == document["deterministic_sha256"]
    manifest.pop("software")
    result = reply["result"], manifest, file_outputs(output)
    if inspect is not None:
        result += (inspect(output),)
    shutil.rmtree(output)
    return elapsed, result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rust", required=True, type=lambda path: str(Path(path).resolve()))
    parser.add_argument("--volume-image", type=Path, action="append", default=[])
    parser.add_argument("--repeats", type=int, default=0)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--fat-output", type=Path)
    parser.add_argument("--ext-output", type=Path)
    parser.add_argument("--xfs-output", type=Path)
    parser.add_argument("--refs-output", type=Path)
    parser.add_argument("--python-baseline", type=Path, help="Python with the reference wheel installed for benchmarks")
    args = parser.parse_args()
    output_files = (args.output, args.fat_output, args.ext_output, args.xfs_output, args.refs_output)
    if args.repeats < 0 or (any(output_files) and not args.repeats):
        parser.error("--output requires positive --repeats")
    commands = {"python": [sys.executable, "-m", "amanecer"], "rust": [args.rust]}
    with tempfile.TemporaryDirectory(prefix="amanecer-standalone-") as temp:
        root = Path(temp)
        image, *_ = fixture(root)
        output = root / "same recovered output"
        mbr, gpt = partitions(root, image.read_bytes())
        fat32, chart_hash = fat32_fixture(root)
        mixed = damaged_beside_sound(root, fat32.read_bytes())
        chains, chain_files = exfat_fixture(root)
        small = dict(fat1216_fixture(root, kind, ptype) for kind, ptype in
                     (("fat12", None), ("fat16", None), ("fat12", 0x01), ("fat16", 0x06), ("fat16", 0x0E)))
        xfs =dict(xfs_fixture(root, version) for version in (4, 5))
        refs, refs_bad, refs_used, refs_unavailable, (refs_64k, refs_64k_hash), refs_hash = refs_fixture(root)
        refs_dir = root / "refs-partition"
        refs_dir.mkdir()
        _, refs_part = partitions(refs_dir, refs.read_bytes())
        mkfs = root / "xfs-mkfs.raw"
        length, segments = sparse.unpack((ROOT / "tests/fuzz/corpus/xfs.raw.seed").read_bytes())
        with mkfs.open("wb") as out:
            out.truncate(length)
            for offset, content in segments:
                out.seek(offset)
                out.write(content)
        directory = root / "xfs-partition"
        directory.mkdir()
        part, _ = partitions(directory, next(reversed(xfs)).read_bytes())
        exfat = root / "exfat-deleted.raw"
        with gzip.open(ROOT / "tests/fixtures/deleted/exfat-deleted.img.gz", "rb") as stream, exfat.open("wb") as out:
            shutil.copyfileobj(stream, out)
        ext_images = []
        for kind in ("ext2", "ext2kept", "ext3", "ext4"):
            image_path = root / f"{kind}-deleted.raw"
            with gzip.open(ROOT / "tests/fixtures/deleted" / f"{kind}-deleted.img.gz", "rb") as stream, image_path.open("wb") as out:
                shutil.copyfileobj(stream, out)
            ext_images.append(image_path)
        scenarios = [
            (image, []),
            (mbr, []),
            (gpt, ["--list-only", "--no-hash-inputs"]),
            (gpt, ["--list-only", "--volume-offset=0x100000", "--extra-hashes", "--no-run-summary"]),
            (gpt, ["--volume-offset=0x80000", "--no-hash-inputs"]),
            (fat32, []),
            (mixed, ["--no-hash-inputs"]),
            (exfat, []),
            (chains, []),
            *[(path, []) for path in small],
            *[(path, ["--list-only", "--no-hash-inputs"]) for path in small],
            *[(path, []) for path in ext_images],
            *[(path, []) for path in xfs],
            (part, ["--no-hash-inputs"]),
            (mkfs, ["--list-only", "--no-hash-inputs"]),
            (refs, []),
            (refs_64k, ["--no-hash-inputs"]),
            (refs_part, ["--no-hash-inputs"]),
            (refs_bad, ["--no-hash-inputs"]),
            (refs_used, ["--no-hash-inputs"]),
            (refs_unavailable, ["--no-hash-inputs"]),
            *[(path, ["--list-only", "--no-hash-inputs"]) for path in args.volume_image],
        ]
        expected = None
        fat_expected = {}
        ext_expected = {}
        xfs_expected = {}
        refs_expected = {}
        payload_hash = hashlib.sha256(b"".join(
            hashlib.sha256(b"amanecer-fixture-%d" % i).digest() for i in range(1280))).hexdigest()
        note_hash = hashlib.sha256(b"deleted fixture note\n" * 200).hexdigest()
        for source, flags in scenarios:
            _, reference = run(commands["python"], source, output, flags)
            _, native = run(commands["rust"], source, output, flags)
            for a, b in zip(reference, native):
                assert a == b, (source, flags, a, b)
            if expected is None:
                expected = reference
            if source == fat32:
                assert native[2][str(Path("deleted-0", "Nested résumé.png"))] == chart_hash
            if source == mixed:
                assert native[0]["lines"][0] == "   volume 0x100000: implausible ext geometry"
                assert native[2][str(Path("deleted-200000", "Nested résumé.png"))] == chart_hash
            if source == chains:
                assert {name: native[2][str(Path("deleted-0", name))] for name in chain_files} == {
                    name: hashlib.sha256(data).hexdigest() for name, data in chain_files.items()}
                assert str(Path("deleted-0", "rejected.bin")) not in native[2]
            if source in small and "--list-only" not in flags:
                folder = "deleted-0" if source.name.endswith("-deleted.raw") else "deleted-100000"
                kind = source.name[:5]
                # the fragmented PNG read as contiguous fails its checks; only the contiguous one is intact
                assert native[0]["lines"][0] == (f"   volume 0x{folder[8:]} ({kind}): 4 deleted entries "
                                                 "{'complete': 2, 'intact (checksums)': 1, 'damaged': 1}"), \
                    native[0]["lines"]
                assert {name: native[2].get(str(Path(folder, name))) for name in small[source]} == small[source]
            if source in (fat32, exfat) or source in small and not flags:
                fat_expected[source] = reference
            if source in ext_images:
                ext_expected[source] = reference
                payloads = {Path(path).name: digest for path, digest in native[2].items()
                            if Path(path).parts[0] == "deleted-0"}
                assert payloads == ({"indirect-290": payload_hash} if source == ext_images[0] else
                                    {"payload.bin": payload_hash, "note.txt": note_hash})
            if source in xfs:
                xfs_expected[source] = reference
                payloads = {Path(path).name: digest for path, digest in native[2].items()
                            if Path(path).parts[0] == "deleted-0"}
                assert payloads == xfs[source]
            if source in (refs, refs_64k, refs_part, refs_bad, refs_used):
                partition = "deleted-100000" if source == refs_part else "deleted-0"
                expected_hash = refs_64k_hash if source == refs_64k else refs_hash
                assert native[2][str(Path(partition, "vm", "gone.vhd"))] == expected_hash
                assert ("no trustworthy allocation map" in native[0]["lines"][0]) == (source == refs_bad)
                if source == refs_used:
                    assert "{'partial': 1}" in native[0]["lines"][0]
                if source in (refs, refs_64k):
                    refs_expected[source] = reference, flags
            if source == refs_unavailable:
                assert native[0]["lines"] == ["   volume 0x0: no ReFS checkpoint"]
                assert "deleted-0.csv" not in native[2]
            print(source.name, flags, "recovered files, verdicts, stdout, and deterministic manifest matched")
        # Names from several scripts, names whose inode number is cleared, placement and timestamps.
        for build in (ext2_removed_names, fat32_names, exfat_names, ntfs_resident):
            volume, wanted = build()
            source = root / f"{build.__name__}.raw"
            source.write_bytes(volume)
            flags = ["--no-hash-inputs"]
            _, reference = run(commands["python"], source, output, flags, report_rows)
            _, native = run(commands["rust"], source, output, flags, report_rows)
            assert reference == native, (build.__name__, reference, native)
            got = {path: (ident, size) for path, ident, size, *_ in native[3]}
            assert got == {path: want[:2] for path, want in wanted.items()}, (build.__name__, got)
            print(source.name, "names, placement and timestamps: report, recovered files and manifest matched")
        # One stale or damaged record among the others: both give the same report, and go on.
        for name, (source, path, status, content) in damaged(root, image).items():
            flags = ["--no-hash-inputs"]
            _, reference = run(commands["python"], source, output, flags, deleted_file(path))
            _, native = run(commands["rust"], source, output, flags, deleted_file(path))
            assert reference == native, (name, reference, native)
            assert native[3] == (status, content), (name, native[3])
            assert ("no trustworthy allocation map" in native[0]["lines"][0]) == (status is None), name
            assert next(row for row in native[2] if row.endswith(NAME))
            print(source.name, "damaged record: report, recovered files and manifest matched")
        bench_commands = dict(commands)
        benchmark_python = platform.python_version()
        baseline_version = None
        if args.python_baseline:
            baseline = [str(args.python_baseline.absolute()), "-I"]
            baseline_version, benchmark_python = subprocess.check_output([
                *baseline, "-c",
                "from importlib.metadata import version; import platform; "
                "print(version('amanecer'), platform.python_version())",
            ], text=True, timeout=30).split()
            bench_commands["python"] = [*baseline, "-m", "amanecer"]

        def benchmark(source, target, flags=()):
            samples = {mode: [] for mode in bench_commands}
            if args.python_baseline:
                _, observed = run(bench_commands["python"], source, output, flags)
                assert observed == target
            for i in range(args.repeats):
                for mode in (("python", "rust") if i % 2 == 0 else ("rust", "python")):
                    elapsed, observed = run(bench_commands[mode], source, output, flags)
                    assert observed == target
                    samples[mode].append(round(elapsed, 4))
            medians = {mode: statistics.median(values) for mode, values in samples.items()}
            print(source.name, medians, "ms")
            return dict(image=source.name, image_bytes=source.stat().st_size, median_ms=medians, samples_ms=samples)

        if args.repeats:
            metadata = dict(platform=platform.platform(), python=benchmark_python, repeats=args.repeats)
            if baseline_version:
                metadata["python_amanecer"] = baseline_version
            if args.output or not any(output_files):
                result = benchmark(image, expected)
                if args.output:
                    report = dict(metadata, **result)
                    args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
            if args.fat_output:
                result = dict(metadata, workloads=[benchmark(source, target) for source, target in fat_expected.items()])
                args.fat_output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
            if args.ext_output:
                result = dict(metadata, workloads=[benchmark(source, target) for source, target in ext_expected.items()])
                args.ext_output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
            if args.xfs_output:
                result = dict(metadata, workloads=[benchmark(source, target) for source, target in xfs_expected.items()])
                args.xfs_output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
            if args.refs_output:
                result = dict(metadata, workloads=[
                    dict(benchmark(source, target, flags), flags=flags)
                    for source, (target, flags) in refs_expected.items()
                ])
                args.refs_output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
