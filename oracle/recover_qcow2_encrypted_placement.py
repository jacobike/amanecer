"""Check encrypted QCOW2 fragment placement, guest bytes, and reports against Python."""

import argparse
import json
from pathlib import Path
import platform
import statistics
import struct
import subprocess
import sys
import tempfile

from ntfs_mft import (COMPRESSED, DECODED, LIVE_NAME, NAME, PAYLOAD, filename_value,
                      fixture, mft_record, ntfs, resident_attr)
from amanecer.containers.qcow2.crypto import legacy_aes, parse_luks
from amanecer.containers.qcow2.format import parse
from recover_qcow2 import MIB, difference, run, stored_clusters
from recover_qcow2_placement import HOST_CLUSTER, QCOW2_CLUSTER, deleted_runlist, sparse_qcow2


def stored_offsets(container, guest_size):
    mask = 0x00FF_FFFF_FFFF_FE00
    l1 = struct.unpack_from(">Q", container, 40)[0]
    l2 = struct.unpack_from(">Q", container, l1)[0] & mask
    for guest in range(0, guest_size, QCOW2_CLUSTER):
        file = struct.unpack_from(">Q", container, l2 + guest // QCOW2_CLUSTER * 8)[0] & mask
        if file:
            yield guest, file


def aes_images(guest, key):
    cluster = QCOW2_CLUSTER
    cipher = legacy_aes(key).cipher
    dense = stored_clusters(len(guest), ((offset // cluster, cipher.encrypt(guest[offset:offset + cluster],
                            offset // 512)) for offset in range(0, len(guest), cluster)), encryption=1)
    sparse = sparse_qcow2(guest)
    struct.pack_into(">I", sparse, 32, 1)
    for offset, at in stored_offsets(sparse, len(guest)):
        sparse[at:at + cluster] = cipher.encrypt(sparse[at:at + cluster], offset // 512)
    return dense, bytes(sparse)


def luks_image(root, raw, keyfile, qemu, *, dense=True):
    target = root / ("luks-dense.qcow2" if dense else "luks-sparse.qcow2")
    subprocess.run([qemu, "convert", "-q", *(["-S", "0"] if dense else []), "-f", "raw", "-O", "qcow2",
                    "--object", f"secret,id=fixture,file={keyfile}", "-o",
                    "cluster_size=65536,encrypt.format=luks,encrypt.key-secret=fixture,encrypt.iter-time=10",
                    str(raw), str(target)], check=True, capture_output=True, timeout=60)
    return target.read_bytes()


def fragmented(path, container, guest, volume, method):
    guest_boot, at = next(stored_offsets(container, len(guest)))
    assert guest_boot == 0
    cut = at + 24576
    if method == "anchor-vote":
        first, second = MIB, 12 * MIB + MIB // 4
        with path.open("xb") as output:
            output.seek(first)
            output.write(container[:cut])
            output.seek(second)
            output.write(container[cut:])
        flags = []
    else:
        first, second = 6 * MIB, 1478656
        pieces = ((first, cut), (second, len(container) - cut))
        free = volume.free_extents()
        assert all(any(start == host and length >= size for start, length in free) for host, size in pieces)
        media = bytearray(guest)
        bitmap = volume.record(6).data_attr().runs[0][1] * HOST_CLUSTER
        bit = (first + cut) // HOST_CLUSTER
        media[bitmap + bit // 8] |= 1 << (bit % 8)
        media[first:first + cut] = container[:cut]
        media[second:second + len(container) - cut] = container[cut:]
        flags = ["--host-offset", "0", "--shadows", "none"]
        if method == "host-mft-record":
            slot = volume.mft_offset(24)
            attrs = resident_attr(ntfs.AT_FILE_NAME, filename_value("deleted.qcow2", 5, len(container)), 0)
            attrs += deleted_runlist(len(container), pieces)
            record = mft_record(24, volume.boot.record_size, volume.boot.bytes_per_sector, attrs)
            media[slot:slot + len(record)] = record
        else:
            flags.append("--no-mft-hint")
        path.write_bytes(media)
    return first, second, cut, flags


def recovery_case(path, output, keyfile, guest, container, volume, method, basis):
    if method == "split-key-material":
        first, flags, placements = split_key_material(path, container, guest, volume)
    else:
        first, second, cut, flags = fragmented(path, container, guest, volume, method)
        placements = [(0, cut, first, "host-mft-record" if method == "host-mft-record" else "header-fragment"),
                      (cut, len(container) - cut, second, method)]
    prefix = f"qcow200_{first:x}"
    expected = {f"{prefix}/guest.raw": guest, f"{prefix}/recovered.qcow2": container,
                f"{prefix}/files-0/{LIVE_NAME[1:]}": PAYLOAD, f"{prefix}/files-0/{COMPRESSED[1:]}": DECODED,
                f"{prefix}/deleted-0/{NAME}": PAYLOAD}

    def recover(command):
        elapsed, result = run(command, path, output, ["--extract", "--deleted", "--passphrase-file",
                              str(keyfile), *flags], expected, header_offset=first, no_host_fs=not flags)
        report = json.loads(result[2][f"{prefix}/report.json"])
        assert report["format_details"]["iv_sectors"] == basis
        geometry = [(row["file_offset"], row["length"], row["host_offset"], row["source"])
                    for row in report["fragments"]]
        assert geometry == placements, geometry
        return elapsed, result

    return recover


def split_key_material(path, container, guest, volume):
    info = parse(lambda at, n: container[at:at + n].ljust(n, b"\0"))
    header, _ = info.crypto_header
    luks = parse_luks(container[header:header + 4096])
    slot = next(slot for slot in luks["slots"] if slot["active"])
    key = header + slot["key_offset"] * 512
    cut = (key // HOST_CLUSTER + 1) * HOST_CLUSTER
    assert key < cut < key + slot["stripes"] * luks["key_bytes"]
    first, second, third = 45056, 1478656, 6 * MIB
    room = dict(volume.free_extents())
    next_cut = len(container) - room[third]
    assert next_cut % HOST_CLUSTER == 0 and cut < next_cut
    pieces = [(first, cut), (second, next_cut - cut), (third, len(container) - next_cut)]
    assert all(length <= room[at] for at, length in pieces)
    media = bytearray(guest)
    bitmap = volume.record(6).data_attr().runs[0][1] * HOST_CLUSTER
    bit = (first + cut) // HOST_CLUSTER
    media[bitmap + bit // 8] |= 1 << (bit % 8)
    placements = []
    for file, (at, length) in zip((0, cut, next_cut), pieces):
        media[at:at + length] = container[file:file + length]
        placements.append((file, length, at, "host-mft-record"))
    slot = volume.mft_offset(24)
    attrs = resident_attr(ntfs.AT_FILE_NAME, filename_value("deleted.qcow2", 5, len(container)), 0)
    attrs += deleted_runlist(len(container), pieces)
    record = mft_record(24, volume.boot.record_size, volume.boot.bytes_per_sector, attrs)
    media[slot:slot + len(record)] = record
    path.write_bytes(media)
    return first, ["--host-offset", "0", "--shadows", "none"], placements


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rust", type=lambda value: Path(value).resolve())
    parser.add_argument("--qemu-img", help="qemu-img executable for the LUKS1 case")
    parser.add_argument("--repeats", type=int, default=0)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if args.repeats < 0 or (args.repeats and not args.rust) or (args.output and not args.repeats):
        parser.error("paired samples require --rust and positive --repeats")
    commands = {"python": [sys.executable, "-m", "amanecer"]}
    if args.rust:
        commands["rust"] = [str(args.rust)]

    rows = []
    with tempfile.TemporaryDirectory(prefix="amanecer-qcow2-encrypted-placement-") as folder:
        root = Path(folder)
        raw, volume, *_ = fixture(root)
        guest = raw.read_bytes()
        keyfile = root / "test-key"
        keyfile.write_bytes(b"qcow2-fit-key")
        dense, sparse = aes_images(guest, keyfile.read_bytes())
        workloads = [("aes", "anchor-vote", "guest offset", dense),
                     ("aes", "free-extent-start", "guest offset", sparse),
                     ("aes", "host-mft-record", "guest offset", sparse)]
        if args.qemu_img:
            workloads.append(("luks", "anchor-vote", "host file offset", luks_image(root, raw, keyfile, args.qemu_img)))
            workloads.append(("luks", "split-key-material", "host file offset", luks_image(root, raw, keyfile, args.qemu_img, dense=False)))
        for kind, method, basis, container in workloads:
            name = f"{kind}-{method}"
            path = root / f"{name}.raw"
            recover = recovery_case(path, root / "recover output", keyfile, guest, container, volume, method, basis)
            _, reference = recover(commands["python"])
            if args.rust:
                _, actual = recover(commands["rust"])
                assert actual == reference, (name, difference(reference, actual))
            print(name, "confirmed encrypted container placement, decrypted bytes, verdicts, and manifest")
            if args.repeats:
                samples = {mode: [] for mode in commands}
                for index in range(args.repeats):
                    for launch in commands if index % 2 == 0 else reversed(commands):
                        elapsed, actual = recover(commands[launch])
                        assert actual == reference, (name, difference(reference, actual))
                        samples[launch].append(round(elapsed, 4))
                medians = {mode: statistics.median(values) for mode, values in samples.items()}
                print(medians)
                rows.append(dict(workload=name, median_ms=medians, samples_ms=samples, guest_bytes=len(guest),
                                 container_bytes=len(container), input_bytes=path.stat().st_size))
            path.unlink()
    if args.output:
        qemu = (subprocess.check_output([args.qemu_img, "--version"], text=True).splitlines()[0]
                if args.qemu_img else None)
        report = dict(platform=platform.platform(), python=platform.python_version(), qemu=qemu,
                      repeats=args.repeats, workloads=rows)
        args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
