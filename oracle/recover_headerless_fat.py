"""Compare FAT12, FAT16, FAT32 and exFAT headerless recovery against reference artifacts."""

import argparse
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
from uuid import UUID

from ntfs_mft import file_outputs, fixture as ntfs_fixture
from recover_fat_guest import guest_image, small_guest_image
from recover_qcow2 import MIB, ROOT, normalized_outputs
from recover_qcow2_placement import QCOW2_CLUSTER, sparse_qcow2
from recovered_content import png_image
from amanecer.fs.fat import boot_checksum


def fat32_image():
    fat = bytearray(4 * MIB)
    fat[:3] = b"\xeb\x58\x90"
    fat[510:512] = b"\x55\xaa"
    fat[82:90] = b"FAT32   "
    struct.pack_into("<HBHB", fat, 11, 512, 8, 32, 2)
    struct.pack_into("<II", fat, 32, len(fat) // 512, 8)
    struct.pack_into("<IHH", fat, 44, 2, 1, 6)
    fat[6 * 512:7 * 512] = fat[:512]
    for sector in (1, 7):
        start = sector * 512
        fat[start:start + 4] = b"RRaA"
        fat[start + 484:start + 488] = b"rrAa"
        fat[start + 510:start + 512] = b"\x55\xaa"
    for sector in (32, 40):
        struct.pack_into("<IIII", fat, sector * 512, 0x0ffffff8, 0x0fffffff, 0x0fffffff, 0x0fffffff)
    image = png_image()
    root_dir = 48 * 512
    fat[root_dir:root_dir + 11] = b"PHOTO   PNG"
    fat[root_dir + 11] = 32
    struct.pack_into("<HI", fat, root_dir + 26, 3, len(image))
    fat[root_dir + 4096:root_dir + 4096 + len(image)] = image
    return fat, "PHOTO.PNG", image


def exfat_image(root):
    exfat, name, payload, carve_at = guest_image(root, "exfat")
    exfat = bytearray(exfat)
    exfat[:3] = b"\xeb\x76\x90"
    checksum = boot_checksum(exfat[:12 * 512], 512)
    exfat[11 * 512:12 * 512] = struct.pack("<I", checksum) * 128
    exfat[12 * 512:24 * 512] = exfat[:12 * 512]
    return exfat, name, payload, carve_at


def fixtures(root):
    fat, fat_name, image = fat32_image()
    host = root / "fat32.raw"
    host.write_bytes(bytes(MIB) + fat + bytes(MIB))
    yield "FAT32 boot with backup and two allocation tables", host, "fat32", fat + bytes(MIB), fat_name, image, 0, False

    exfat, name, payload, carve_at = exfat_image(root)
    host = root / "exfat.raw"
    host.write_bytes(bytes(MIB) + exfat + bytes(MIB))
    yield "contiguous exFAT with a backup boot region", host, "exfat", exfat + bytes(MIB), name, payload, 0, False

    host = root / "split-exfat.raw"
    cut = 64 << 10
    with host.open("wb") as stream:
        stream.seek(MIB)
        stream.write(exfat[:cut])
        stream.seek(7 * MIB + cut)
        stream.write(exfat[cut:])
        stream.write(bytes(MIB))
    yield "fragmented exFAT with independently placed file content", host, "exfat", exfat + bytes(MIB), name, payload, 0, "anchor-vote"


    root_guest = bytearray(exfat)
    root_guest[carve_at:carve_at + len(payload)] = bytes(len(payload))
    old_heap = 88 * 512
    shift = cut - old_heap
    root_guest[old_heap:] = bytes(shift) + root_guest[old_heap:-shift]
    clusters = (len(root_guest) - cut) // 512
    struct.pack_into("<II", root_guest, 88, cut // 512, clusters)
    struct.pack_into("<Q", root_guest, cut + 24, (clusters + 7) // 8)
    checksum = boot_checksum(root_guest[:12 * 512], 512)
    root_guest[11 * 512:12 * 512] = struct.pack("<I", checksum) * 128
    root_guest[12 * 512:24 * 512] = root_guest[:12 * 512]
    host = root / "split-exfat-root.raw"
    with host.open("wb") as stream:
        stream.seek(MIB)
        stream.write(root_guest[:cut])
        stream.seek(7 * MIB + cut)
        stream.write(root_guest[cut:])
        stream.write(bytes(MIB))
    yield "exFAT root independently seeded from the allocation entry", host, "exfat", root_guest + bytes(MIB), name, payload, 0, "seed-exfat-root"

    disk = partition_image(6 * MIB, [("ebd0a0a2-b9e5-4433-87c0-68b6b72699c7", MIB, exfat)])
    host = root / "gpt-exfat.raw"
    host.write_bytes(bytes(MIB) + disk + bytes(MIB))
    yield "exFAT data partition placed by GPT", host, "exfat", disk, name, payload, MIB, False

    for kind in ("fat12", "fat16"):
        small, name, payload, _carve_at = small_guest_image(kind)
        host = root / f"{kind}.raw"
        host.write_bytes(bytes(MIB) + small + bytes(MIB))
        yield (f"{kind.upper()} boot sector located by its label", host, kind, small + bytes(MIB), name, payload,
               0, False)

    small, name, payload, _carve_at = small_guest_image("fat16")
    host = root / "split-fat16.raw"
    cut = 128 << 10                     # after the FAT16 root region and directories, before PHOTO.PNG
    with host.open("wb") as stream:
        stream.seek(MIB)
        stream.write(small[:cut])
        stream.seek(7 * MIB + cut)
        stream.write(small[cut:])
        stream.write(bytes(MIB))
    yield ("fragmented FAT16 with independently placed file content", host, "fat16", small + bytes(MIB), name,
           payload, 0, "anchor-vote-weak")


def partition_image(size, partitions):
    disk = bytearray(size)
    disk[450] = 0xee
    struct.pack_into("<II", disk, 454, 1, len(disk) // 512 - 1)
    disk[510:512] = b"\x55\xaa"
    disk[512:520] = b"EFI PART"
    struct.pack_into("<Q", disk, 512 + 32, len(disk) // 512 - 1)
    struct.pack_into("<QII", disk, 512 + 72, 2, 4, 128)
    for index, (kind, start, contents) in enumerate(partitions):
        entry = 1024 + index * 128
        disk[entry:entry + 16] = UUID(kind).bytes_le
        struct.pack_into("<QQ", disk, entry + 32, start // 512, (start + len(contents)) // 512 - 1)
        disk[start:start + len(contents)] = contents
    return disk


def container_fixture(root, specs):
    fat = bytearray(specs[0][3][:MIB])
    for sector in (0, 6):
        struct.pack_into("<II", fat, sector * 512 + 28, MIB // 512, len(fat) // 512)
    exfat, name, payload = specs[1][3:6]
    offset = 8 * MIB
    disk = partition_image(13 * MIB, [
        ("c12a7328-f81f-11d2-ba4b-00a0c93ec93b", MIB, fat),
        ("ebd0a0a2-b9e5-4433-87c0-68b6b72699c7", offset, exfat[:-MIB]),
    ])
    container = sparse_qcow2(disk)
    raw, volume, *_ = ntfs_fixture(root)
    first, second = 6 * MIB, 1478656
    cut = 7 * QCOW2_CLUSTER
    media = bytearray(raw.read_bytes())
    bitmap = volume.record(6).data_attr().runs[0][1] * volume.cluster
    bit = (first + cut) // volume.cluster
    assert all(any(start == at and length >= size for start, length in volume.free_extents())
               for at, size in ((first, cut + volume.cluster), (second, len(container) - cut)))
    media[bitmap + bit // 8] |= 1 << (bit % 8)
    media[first:first + cut] = container[:cut]
    media[second:second + len(container) - cut] = container[cut:]
    host = root / "fragmented-qcow2.raw"
    host.write_bytes(media)
    expected = {
        "guest.raw": disk,
        "recovered.qcow2": container,
        "files-100000/PHOTO.PNG": specs[0][5],
        f"files-{offset:x}/{name}": payload,
    }
    return host, first, second, offset, expected


def run_container(launcher, host, output, first, second, offset, expected):
    elapsed, result = invoke(
        launcher, host, output,
        ["--format", "qcow2", "--only", str(first), "--host-offset", "0",
         "--no-headerless", "--no-mft-hint"],
    )
    label = f"qcow200_{first:x}"
    directory = output / label
    for path, content in expected.items():
        assert (directory / path).read_bytes() == content, path
    report = json.loads((directory / "report.json").read_bytes())
    assert report["guest_ntfs_volumes"] == [MIB, offset], report
    assert any(row["source"] == "seed-exfat-boot" and row["host_offset"] == second
               for row in report["fragments"]), report["fragments"]
    manifest = json.loads((output / "amanecer-run.json").read_bytes())["deterministic"]
    manifest.pop("software")
    artifacts = normalized_outputs(output, manifest)
    shutil.rmtree(output)
    return elapsed, (result["result"], manifest, artifacts)


def invoke(launcher, source, output, flags):
    start = time.perf_counter()
    command = subprocess.run(
        [*launcher, "recover", str(source), "--output", str(output), "--image-format", "raw",
         "--shadows", "none", "--capacity", "none", "--no-hash-inputs",
         "--extract", "--verbose", "--json", *flags],
        cwd=ROOT, capture_output=True, timeout=120,
        env=dict(os.environ, AMANECER_IMPL="python", AMANECER_NATIVE="1"),
    )
    assert command.returncode == 0, (command.stdout, command.stderr)
    return (time.perf_counter() - start) * 1000, json.loads(command.stdout)


def run(launcher, source, output, fs, guest, name, payload, volume, split):
    elapsed, envelope = invoke(launcher, source, output, ["--no-host-fs", "--headerless"])
    summary = (output / "summary.json").read_bytes()
    [item] = json.loads(summary)
    assert item["format"] == "guest" and item["header"] == MIB + volume, item
    directory = Path(item["dir"])
    report = (directory / "report.json").read_bytes()
    content = json.loads(report)
    details = content["format_details"]
    assert details["guest_fs"] == fs and details["mft0_host"] is None and details["anchor_host"] == MIB + volume
    assert content["mode"] == "headerless" and content["guest_ntfs_volumes"] == [volume]
    if volume:
        assert any(fragment["source"] == "seed-gpt" for fragment in content["fragments"])
    if split:
        assert any(fragment["source"] == split and fragment["host_offset"] >= 7 * MIB
                   for fragment in content["fragments"]), content["fragments"]
    assert (directory / "guest.raw").read_bytes() == guest
    assert (directory / f"files-{volume:x}" / name).read_bytes() == payload
    hashes = file_outputs(output)
    manifest = json.loads((output / "amanecer-run.json").read_bytes())["deterministic"]
    manifest.pop("software")
    marker = b'"amanecer_version": ' + json.dumps(envelope["amanecer_version"]).encode()
    assert report.count(marker) == 1
    report = report.replace(marker, b'"amanecer_version": "version"')
    relative = str((directory / "report.json").relative_to(output))
    hashes[relative] = hashlib.sha256(report).hexdigest()
    for record in manifest["outputs"]:
        if record["path"] == relative:
            record.update(size=len(report), sha256=hashes[relative])
    shutil.rmtree(output)
    return elapsed, (envelope["result"], summary, hashes, report, manifest)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rust", required=True, type=lambda value: Path(value).resolve())
    parser.add_argument("--repeats", default=0, type=int)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if args.repeats < 0 or (args.output and not args.repeats):
        parser.error("sample output requires positive --repeats")
    launchers = {"python": [sys.executable, "-m", "amanecer"], "rust": [str(args.rust)]}
    rows = []
    with tempfile.TemporaryDirectory(prefix="amanecer-headerless-fat-") as folder:
        root = Path(folder)
        headerless = list(fixtures(root))
        host, *spec = container_fixture(root, headerless)
        cases = [(label, source, run, args) for label, source, *args in headerless]
        cases.append(("QCOW2 with readable FAT32 EFI and disconnected exFAT data partition",
                      host, run_container, spec))
        for label, source, check, spec in cases:
            samples = {mode: [] for mode in launchers}
            for trial in range(args.repeats + 1):
                results = {}
                for mode in launchers if trial % 2 == 0 else reversed(launchers):
                    elapsed, results[mode] = check(launchers[mode], source, root / "output", *spec)
                    if trial:
                        samples[mode].append(round(elapsed, 3))
                if results["rust"] != results["python"]:
                    fields = (("stdout", "summary", "hashes", "report", "manifest") if check is run
                              else ("stdout", "manifest", "artifact bytes"))
                    mismatches = [field for field, reference, native
                                  in zip(fields, results["python"], results["rust"]) if reference != native]
                    raise AssertionError((label, mismatches, results["python"][0], results["rust"][0]))
            print(label, "matched recovered bytes, extracted PNG, report, and manifest")
            if args.repeats:
                medians = {mode: statistics.median(times) for mode, times in samples.items()}
                print(medians)
                rows.append(dict(workload=label, input_bytes=source.stat().st_size, median_ms=medians, samples_ms=samples))
    if args.output:
        report = dict(platform=platform.platform(), python=platform.python_version(), repeats=args.repeats, workloads=rows)
        args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
