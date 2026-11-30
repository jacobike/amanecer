"""Verify file extraction and placement for ext2/3/4 guests inside QCOW2."""

import argparse
import gzip
import json
import os
from pathlib import Path
import platform
import statistics
import struct
import shutil
import subprocess
import sys
import tempfile
import time
import uuid

from ntfs_mft import ROOT, fixture as ntfs_fixture
from amanecer.fs.ext4 import Volume, crc32c_raw
from recover_qcow2 import MIB, difference, normalized_outputs, run
from recover_qcow2_placement import QCOW2_CLUSTER, sparse_qcow2
from recovered_content import png_image


def guest_image(kind):
    source = ROOT / "tests" / "fixtures" / "deleted" / f"{kind}-deleted.img.gz"
    disk = bytearray(gzip.decompress(source.read_bytes()))
    volume = Volume(lambda at, size: bytes(disk[at:at + size]).ljust(size, b"\0"))
    desc = bytearray(volume.desc(0))
    assert volume.groups == 1 and volume.bs == 1024
    block_bitmap = struct.unpack_from("<I", desc, 0)[0] * volume.bs
    inode_bitmap = struct.unpack_from("<I", desc, 4)[0] * volume.bs
    allocated = volume.inodes_in_use()
    choices = iter(n for n in range(16, volume.inodes_count) if n not in allocated)
    file_number = next(choices)
    target = volume.blocks - 4
    image = png_image()
    entries = [(file_number, b"photo.png"), (file_number, b"same.png")]
    payloads = {"photo.png": image, "same.png": image}

    def put_inode(number, data, inline, links):
        inode = bytearray(volume.isz)
        struct.pack_into("<HI", inode, 0, 0x81a4, 0)
        struct.pack_into("<I", inode, 4, len(data))
        struct.pack_into("<H", inode, 26, links)
        if inline:
            struct.pack_into("<I", inode, 32, 0x10000000)
            inode[40:40 + len(data)] = data
        else:
            struct.pack_into("<I", inode, 28, 2)
            if volume.csum:
                struct.pack_into("<I", inode, 32, 0x80000)
                struct.pack_into("<HHHHI", inode, 40, 0xf30a, 1, 4, 1, 0)
                struct.pack_into("<IIHH", inode, 52, 0, target - 1, 0, 0)
                tree = bytearray(volume.bs)
                maximum = (volume.bs - 16) // 12
                struct.pack_into("<HHHHI", tree, 0, 0xf30a, 1, maximum, 0, 0)
                struct.pack_into("<IHHI", tree, 12, 0, 1, 0, target)
                tail = 12 + 12 * maximum
                struct.pack_into("<I", tree, tail, crc32c_raw(volume.inode_seed(number, 0), tree[:tail]))
                disk[(target - 1) * volume.bs:target * volume.bs] = tree
            else:
                struct.pack_into("<I", inode, 40, target)
            disk[target * volume.bs:target * volume.bs + len(data)] = data
        if volume.csum:
            struct.pack_into("<H", inode, 128, 32)
            checksum = crc32c_raw(volume.inode_seed(number, 0), inode)
            struct.pack_into("<H", inode, 124, checksum & 0xffff)
            struct.pack_into("<H", inode, 130, checksum >> 16)
        offset = volume.inode_offset(number)
        disk[offset:offset + len(inode)] = inode
        disk[inode_bitmap + (number - 1) // 8] |= 1 << ((number - 1) % 8)

    put_inode(file_number, image, False, 2)
    if volume.csum:
        inline_number = next(choices)
        inline = b"inline ext4 guest file\n"
        put_inode(inline_number, inline, True, 1)
        entries.append((inline_number, b"inline.txt"))
        payloads["inline.txt"] = inline

    for block in ([target - 1, target] if volume.csum else [target]):
        bit = block - volume.first_data_block
        disk[block_bitmap + bit // 8] |= 1 << (bit % 8)
    root = volume.inode(2)
    _, _, at = volume.extents(volume.block_map(2, root), volume.size_of(root))[0]
    limit = volume.bs - (12 if volume.csum else 0)
    pos = 0
    while True:
        length = struct.unpack_from("<H", disk, at + pos + 4)[0]
        if pos + length == limit:
            break
        assert length >= 8
        pos += length
    short = (8 + disk[at + pos + 6] + 3) & ~3
    struct.pack_into("<H", disk, at + pos + 4, short)
    pos += short
    for i, (inode, name) in enumerate(entries):
        length = (8 + len(name) + 3) & ~3 if i + 1 < len(entries) else limit - pos
        struct.pack_into("<IHBB", disk, at + pos, inode, length, len(name), int(bool(volume.incompat & 2)))
        disk[at + pos + 8:at + pos + 8 + len(name)] = name
        pos += length
    if volume.csum:
        seed = volume.inode_seed(2, struct.unpack_from("<I", root, 100)[0])
        struct.pack_into("<I", disk, at + volume.bs - 4, crc32c_raw(seed, disk[at:at + limit]))
        for offset, size, low, high in [(block_bitmap, volume.cpg // 8, 24, 56),
                                         (inode_bitmap, volume.ipg // 8, 26, 58)]:
            crc = crc32c_raw(volume.seed, disk[offset:offset + size])
            struct.pack_into("<H", desc, low, crc & 0xffff)
            if len(desc) >= 64:
                struct.pack_into("<H", desc, high, crc >> 16)
        gdt = volume.gdt_block * volume.bs
        disk[gdt:gdt + len(desc)] = desc
    return bytes(disk), target * volume.bs, payloads


def workload(root, kind, fragmented):
    guest, data_offset, files = guest_image(kind)
    container = sparse_qcow2(guest)
    image = root / "host.raw"
    flags = ["--extract", "--deleted"]
    if fragmented:
        host, volume, *_ = ntfs_fixture(root)
        media = bytearray(host.read_bytes())
        l2 = 4 * QCOW2_CLUSTER
        cut = struct.unpack_from(">Q", container, l2 + data_offset // QCOW2_CLUSTER * 8)[0]
        first, second = 6 * MIB, 1478656
        assert cut > l2 and all(any(o == at and length >= size for o, length in volume.free_extents())
                               for at, size in ((first, cut + volume.cluster), (second, len(container) - cut)))
        bitmap = volume.record(6).data_attr().runs[0][1] * volume.cluster
        bit = (first + cut) // volume.cluster
        media[bitmap + bit // 8] |= 1 << (bit % 8)
        media[first:first + cut] = container[:cut]
        media[second:second + len(container) - cut] = container[cut:]
        image.write_bytes(media)
        flags += ["--host-offset", "0", "--shadows", "none", "--no-mft-hint"]
    else:
        first = MIB
        image.write_bytes(bytes(first) + container)
    label = f"qcow200_{first:x}"
    expected = {f"{label}/guest.raw": guest, f"{label}/recovered.qcow2": bytes(container)}
    expected.update({f"{label}/files-0/{name}": content for name, content in files.items()})

    def recover(command):
        elapsed, result = run(command, image, root / "recovery", flags, expected, header_offset=first, no_host_fs=not fragmented)
        report = json.loads(result[2][f"{label}/report.json"])
        assert report["guest_ntfs_volumes"] == [0]
        assert len(report["fragments"]) == (2 if fragmented else 1)
        return elapsed, result

    return image, recover


def discovery_workload(root, headerless):
    guest, _, files = guest_image("ext4")
    image = root / "ext-acquisition.raw"
    destination = root / "recovery"
    if headerless:
        image.write_bytes(bytes(MIB) + guest + bytes(2 * MIB))
        label = "guest00_100000"
        flags = ["--headerless"]
        known = {"guest.raw": guest + bytes(MIB)}
    else:
        root_offset = MIB
        gpt = bytearray(root_offset)
        gpt[450] = 0xee
        gpt[510:512] = b"\x55\xaa"
        struct.pack_into("<II", gpt, 454, 1, (root_offset + len(guest)) // 512 - 1)
        gpt[512:520] = b"EFI PART"
        struct.pack_into("<Q", gpt, 512 + 32, (root_offset + len(guest)) // 512 - 1)
        struct.pack_into("<QII", gpt, 512 + 72, 2, 128, 128)
        gpt[1024:1040] = uuid.UUID("0fc63daf-8483-4772-8e79-3d69d8477de4").bytes_le
        struct.pack_into("<QQ", gpt, 1024 + 32, root_offset // 512, (root_offset + len(guest)) // 512 - 1)
        guest = bytes(gpt) + guest
        container = sparse_qcow2(guest)
        cut = 5 * QCOW2_CLUSTER
        with image.open("xb") as host:
            host.seek(MIB)
            host.write(container[:cut])
            host.seek(4 * MIB)
            host.write(container[cut:])
            host.write(bytes(MIB))
        label = "qcow200_100000"
        flags = ["--format", "qcow2", "--only", str(MIB), "--no-headerless", "--deleted"]
        known = {"guest.raw": guest, "recovered.qcow2": bytes(container)}
    volume = 0 if headerless else root_offset
    known.update({f"files-{volume:x}/{name}": payload for name, payload in files.items()})

    def recover(command):
        arguments = ["recover", str(image), "-o", str(destination), "--extract", "--verbose",
                     "--no-host-fs", "--shadows", "none", "--capacity", "none", "--no-hash-inputs", "--json", *flags]
        start = time.perf_counter()
        result = subprocess.run([*command, *arguments], cwd=ROOT, capture_output=True, timeout=120,
                                env=dict(os.environ, AMANECER_IMPL="python", AMANECER_NATIVE="0" if headerless else "1"))
        elapsed = (time.perf_counter() - start) * 1000
        envelope = json.loads(result.stdout)
        assert result.returncode == 0 and envelope["ok"], (envelope, result.stderr)
        recovered = destination / label
        for name, payload in known.items():
            assert (recovered / name).read_bytes() == payload
        report = json.loads((recovered / "report.json").read_bytes())
        if headerless:
            assert report["format_details"]["guest_fs"] == "ext4"
            assert report["format_details"]["anchor_host"] == MIB
        else:
            assert any(row["source"] == "seed-ext-superblock" and row["host_offset"] == 4 * MIB + QCOW2_CLUSTER
                       for row in report["fragments"])
        doc = json.loads((destination / "amanecer-run.json").read_bytes())["deterministic"]
        doc.pop("software")
        outputs = normalized_outputs(destination, doc)
        shutil.rmtree(destination)
        return elapsed, (envelope["result"], doc, outputs)

    return image, recover


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rust", type=lambda value: Path(value).resolve(), required=True)
    parser.add_argument("--repeats", type=int, default=0)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if args.repeats < 0 or (args.output and not args.repeats):
        parser.error("sample output requires positive --repeats")
    commands = {"python": [sys.executable, "-m", "amanecer"], "rust": [str(args.rust)]}
    rows = []
    with tempfile.TemporaryDirectory(prefix="amanecer-ext-guest-") as folder:
        cases = [("ext2", False), ("ext3", False), ("ext4", False), ("ext4", True),
                 ("ext4-headerless", False), ("ext4-seeded", False)]
        for kind, fragmented in cases:
            name = f"{kind}-fragmented" if fragmented else kind
            root = Path(folder) / name
            root.mkdir()
            if kind in ("ext4-headerless", "ext4-seeded"):
                image, recover = discovery_workload(root, kind == "ext4-headerless")
            else:
                image, recover = workload(root, kind, fragmented)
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
                rows.append(dict(workload=name, input_bytes=image.stat().st_size, median_ms=medians, samples_ms=samples))
    if args.output:
        result = dict(platform=platform.platform(), python=platform.python_version(), repeats=args.repeats, workloads=rows)
        args.output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
