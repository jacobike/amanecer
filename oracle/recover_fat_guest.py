"""Check FAT12, FAT16, FAT32 and exFAT guest files inside recovered QCOW2 containers."""

import argparse
import json
from pathlib import Path
import platform
import statistics
import struct
import sys
import tempfile

from ntfs_mft import fixture as ntfs_fixture
from amanecer.fs.fat import boot_checksum, entry_set_checksum
from recover_qcow2 import MIB, difference, run
from recover_qcow2_placement import QCOW2_CLUSTER, sparse_qcow2
from recovered_content import png_image
from undelete import exfat_fixture, fat32_fixture


def small_guest_image(kind, hidden=0):
    """A FAT12 or FAT16 volume (tests/gen/fatgen.py) holding PHOTO.PNG, a fragmented live ledger and
    a deleted file with a long name, with a further PNG in a free cluster to carve. `hidden`: the
    partition start the boot sector records, in sectors."""
    import fatgen
    v = fatgen.FatVolume(kind, hidden=hidden)
    image = png_image()
    text = fatgen.sample_payloads()
    v.add("PHOTO.PNG", image, clusters=list(range(120, 120 + -(-len(image) // v.cluster))))
    n = -(-len(text["ledger"]) // v.cluster)
    v.add("Quarterly ledger.txt", text["ledger"], clusters=[40 + 2 * i for i in range(n)])
    v.add("NOTES.TXT", text["notes"], parent=v.mkdir("ALPHA"))
    v.add("Old ledger.txt", text["alpha"], deleted=True)
    data = bytearray(v.build())
    carve_at = v.offset(250)
    data[carve_at:carve_at + len(image)] = image
    return bytes(data), "PHOTO.PNG", image, carve_at


def guest_image(root, kind):
    if kind in ("fat12", "fat16"):
        return small_guest_image(kind, 2048 if kind == "fat16" else 0)     # FAT16: partitioned at 1 MiB (workload)
    if kind == "fat32":
        raw, _ = fat32_fixture(root)
        data = bytearray(raw.read_bytes())
        first, second, heap = 32 * 512, 96 * 512, 160 * 512
        struct.pack_into("<HH", data, 48, 1, 12)
        data[12 * 512:13 * 512] = data[:512]
        for sector in (1, 13):
            pos = 512 * sector
            data[pos:pos + 4] = b"RRaA"
            data[pos + 484:pos + 488] = b"rrAa"
            data[pos + 510:pos + 512] = b"\x55\xaa"
        for table in (first, second):
            for cluster in (2, 5, 30, 120):
                struct.pack_into("<I", data, table + cluster * 4, 0x0fffffff)
        entry = bytearray(32)
        entry[:11] = b"PHOTO   PNG"
        entry[11] = 32
        struct.pack_into("<H", entry, 26, 120)
        target = next(i for i in range(heap, heap + 512, 32) if data[i] == 0)
        name = "PHOTO.PNG"
    else:
        raw, _ = exfat_fixture(root)
        data = bytearray(raw.read_bytes())
        heap = 88 * 512
        entry = bytearray(96)
        entry[:2] = b"\x85\x02"
        entry[32:36] = bytes((0xc0, 2, 0, 9))
        struct.pack_into("<I", entry, 52, 120)
        entry[64] = 0xc1
        name = "photo.png"
        entry[66:84] = name.encode("utf-16-le")
        data[heap + 512 + (120 - 2) // 8] |= 1 << ((120 - 2) % 8)
        target = heap + 32 + 4 * 96
        csum = boot_checksum(data[:12 * 512], 512)
        data[11 * 512:12 * 512] = struct.pack("<I", csum) * 128
        data[12 * 512:24 * 512] = data[:12 * 512]
    image = png_image()
    carve_at = heap + (250 - 2) * 512
    data[carve_at:carve_at + len(image)] = image
    if kind == "fat32":
        struct.pack_into("<I", entry, 28, len(image))
    else:
        struct.pack_into("<QQ", entry, 40, len(image), 0)
        struct.pack_into("<IQ", entry, 52, 120, len(image))
        struct.pack_into("<H", entry, 2, entry_set_checksum(entry))
    data[target:target + len(entry)] = entry
    offset = heap + (120 - 2) * 512
    data[offset:offset + len(image)] = image
    return bytes(data), name, image, carve_at


def workload(root, kind, fragmented):
    guest, name, image, carve_at = guest_image(root, kind)
    offset = 0
    if kind in ("exfat", "fat16"):
        offset = MIB
        mbr = bytearray(offset)
        mbr[510:512] = b"\x55\xaa"
        mbr[450] = 7 if kind == "exfat" else 6
        struct.pack_into("<II", mbr, 454, offset // 512, len(guest) // 512)
        guest = bytes(mbr) + guest
    container = sparse_qcow2(guest)
    host = root / "acquisition.raw"
    flags = ["--extract", "--deleted"]
    carve = not fragmented and kind not in ("fat12", "fat16")   # FAT12/16 guests: listing and --deleted only
    if carve:
        flags.append("--carve")
    if not fragmented:
        first = MIB
        host.write_bytes(bytes(first) + container)
    else:
        raw, volume, *_ = ntfs_fixture(root)
        first, second = 6 * MIB, 1478656
        cut = (6 if kind in ("exfat", "fat16") else 5) * QCOW2_CLUSTER + 4096
        media = bytearray(raw.read_bytes())
        bitmap = volume.record(6).data_attr().runs[0][1] * volume.cluster
        bit = (first + cut) // volume.cluster
        assert all(any(o == at and length >= size for o, length in volume.free_extents())
                   for at, size in ((first, cut + volume.cluster), (second, len(container) - cut)))
        media[bitmap + bit // 8] |= 1 << (bit % 8)
        media[first:first + cut] = container[:cut]
        media[second:second + len(container) - cut] = container[cut:]
        host.write_bytes(media)
        flags += ["--host-offset", "0", "--shadows", "none", "--no-mft-hint"]
    label = f"qcow200_{first:x}"
    expected = {f"{label}/guest.raw": guest, f"{label}/recovered.qcow2": bytes(container),
                f"{label}/files-{offset:x}/{name}": image}
    if carve:
        expected[f"{label}/carved-{offset:x}/carved/png/{offset + carve_at:012x}.png"] = image

    def recover(command):
        elapsed, result = run(command, host, root / "recovery", flags, expected,
                              header_offset=first, no_host_fs=not fragmented)
        report = json.loads(result[2][f"{label}/report.json"])
        assert report["guest_ntfs_volumes"] == [offset]
        assert len(report["fragments"]) == (2 if fragmented else 1)
        return elapsed, result

    return host, recover


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rust", required=True, type=lambda value: Path(value).resolve())
    parser.add_argument("--repeats", default=0, type=int)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if args.repeats < 0 or (args.output and not args.repeats):
        parser.error("sample output requires positive --repeats")
    commands = {"python": [sys.executable, "-m", "amanecer"], "rust": [str(args.rust)]}
    rows = []
    with tempfile.TemporaryDirectory(prefix="amanecer-fat-guest-") as folder:
        for name, kind, fragmented in [("fat32", "fat32", False), ("exfat-mbr", "exfat", False),
                                       ("fat32-fragmented", "fat32", True), ("exfat-fragmented", "exfat", True),
                                       ("fat12", "fat12", False), ("fat16-mbr", "fat16", False),
                                       ("fat12-fragmented", "fat12", True), ("fat16-fragmented", "fat16", True)]:
            root = Path(folder) / name
            root.mkdir()
            host, recover = workload(root, kind, fragmented)
            _, reference = recover(commands["python"])
            _, actual = recover(commands["rust"])
            assert actual == reference, (name, difference(reference, actual))
            print(name, "matched recovered bytes, files, verdicts, and manifest")
            if args.repeats:
                samples = {mode: [] for mode in commands}
                for index in range(args.repeats):
                    for mode in commands if index % 2 == 0 else reversed(commands):
                        elapsed, actual = recover(commands[mode])
                        assert actual == reference, (name, difference(reference, actual))
                        samples[mode].append(round(elapsed, 4))
                medians = {mode: statistics.median(times) for mode, times in samples.items()}
                print(medians)
                rows.append(dict(workload=name, input_bytes=host.stat().st_size, median_ms=medians, samples_ms=samples))
    if args.output:
        result = dict(platform=platform.platform(), python=platform.python_version(), repeats=args.repeats, workloads=rows)
        args.output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
