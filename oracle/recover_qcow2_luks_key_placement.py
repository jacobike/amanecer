"""Verify when fragmented QCOW2 LUKS1 key material can be recovered without a runlist."""

import argparse
import json
from pathlib import Path
import sys
import tempfile

from ntfs_mft import COMPRESSED, DECODED, LIVE_NAME, NAME, PAYLOAD, fixture
from amanecer.containers.qcow2.crypto import parse_luks
from amanecer.containers.qcow2.format import parse
from recover_qcow2 import MIB, difference, run
from recover_qcow2_encrypted_placement import luks_image, stored_offsets
from recover_qcow2_placement import HOST_CLUSTER, QCOW2_CLUSTER


NO_KEY = "no LUKS key slot opens with the given key: the guest is unreadable ciphertext"


def qcow2_fixture(root, qemu):
    source, volume, *_ = fixture(root)
    host = source.read_bytes()
    guest = bytearray(host)
    # Remove the synthetic $LogFile payload so the sparse QCOW2 fits in two
    # of the host's existing free extents. Guest NTFS structure stays intact.
    for count, lcn in volume.record(2).data_attr().runs:
        if lcn is not None:
            guest[lcn * volume.cluster:(lcn + count) * volume.cluster] = bytes(count * volume.cluster)
    raw = root / "compact-guest.raw"
    raw.write_bytes(guest)
    key = root / "key"
    key.write_bytes(b"local-qcow2-luks-fixture-key")
    container = luks_image(root, raw, key, qemu, dense=False)
    info = parse(lambda offset, length: container[offset:offset + length].ljust(length, b"\0"))
    header, header_length = info.crypto_header
    luks = parse_luks(container[header:header + 4096])
    slot_index, slot = next((index, slot) for index, slot in enumerate(luks["slots"]) if slot["active"])
    material = header + slot["key_offset"] * 512
    end = material + slot["stripes"] * luks["key_bytes"]
    cut = (material // HOST_CLUSTER + 1) * HOST_CLUSTER
    assert material < cut < cut + HOST_CLUSTER <= end <= header + header_length
    return host, bytes(guest), volume, container, key, cut, slot_index


def free_extents_image(path, host, volume, container, cut):
    first, second = 45056, 1478656
    tail = len(container) - cut
    original_free = dict(volume.free_extents())
    assert volume.cluster == HOST_CLUSTER
    assert original_free[first] >= cut + HOST_CLUSTER
    assert original_free[second] >= tail + HOST_CLUSTER
    media = bytearray(host)
    bitmap = volume.record(6).data_attr().runs[0][1] * HOST_CLUSTER
    # Both placements are independently bounded by the host $Bitmap.
    # No MFT record is supplied for this recovered image.
    for end in (first + cut, second + tail):
        assert end % HOST_CLUSTER == 0
        bit = end // HOST_CLUSTER
        media[bitmap + bit // 8] |= 1 << (bit % 8)
    media[first:first + cut] = container[:cut]
    media[second:second + tail] = container[cut:]
    path.write_bytes(media)
    return first, second


def opaque_key_fragment(path, container, cut):
    end = cut + HOST_CLUSTER
    relocated = container[cut:end]
    assert any(relocated)
    torn = container[:cut] + bytes(HOST_CLUSTER) + container[end:]
    # Relocate only the opaque key material. LUKS metadata, L1/L2, and all
    # encrypted payload bytes remain at their stated container offsets.
    with path.open("xb") as stream:
        stream.seek(MIB)
        stream.write(torn)
        stream.seek(12 * MIB)
        stream.write(relocated)
    return torn


def verify(root, commands, qemu):
    host, guest, volume, container, key, cut, slot = qcow2_fixture(root, qemu)
    positive = root / "host-free-only.raw"
    first, second = free_extents_image(positive, host, volume, container, cut)
    base = ["--passphrase-file", str(key), "--extract", "--deleted"]
    filesystem = ["--host-offset", "0", "--shadows", "none", "--no-mft-hint"]
    prefix = f"qcow200_{first:x}"
    known = {
        f"{prefix}/guest.raw": guest,
        f"{prefix}/recovered.qcow2": container,
        f"{prefix}/files-0/{LIVE_NAME[1:]}": PAYLOAD,
        f"{prefix}/files-0/{COMPRESSED[1:]}": DECODED,
        f"{prefix}/deleted-0/{NAME}": PAYLOAD,
    }
    negative = root / "isolated-key-fragment.raw"
    torn = opaque_key_fragment(negative, container, cut)
    ciphertext = bytearray(len(guest))
    for offset, file in stored_offsets(container, len(guest)):
        ciphertext[offset:offset + QCOW2_CLUSTER] = container[file:file + QCOW2_CLUSTER]
    assert ciphertext != guest
    unknown = {
        "qcow200_100000/guest.raw": ciphertext,
        "qcow200_100000/recovered.qcow2": torn,
        "qcow200_100000/files-0.csv": None,
        "qcow200_100000/deleted-0.csv": None,
    }
    output = root / "recovered"
    references = None
    for mode, command in commands.items():
        _, success = run(command, positive, output, [*base, *filesystem], known,
                         header_offset=first, no_host_fs=False)
        report = json.loads(success[2][f"{prefix}/report.json"])
        assert report["format_details"]["decrypted"]
        assert report["format_details"]["key_slot"] == slot
        assert report["format_details"]["iv_sectors"] == "host file offset"
        assert report["guest_ntfs_volumes"] == [0]
        assert report["payload_blocks_fully_mapped"] == report["payload_blocks_present"] > 0
        fragments = report["fragments"]
        assert (fragments[0]["file_offset"], fragments[0]["length"], fragments[0]["host_offset"]) == (0, cut, first)
        cursor = cut
        for fragment in fragments[1:]:
            assert fragment["file_offset"] == cursor
            assert fragment["host_offset"] == second + cursor - cut
            cursor += fragment["length"]
        assert cursor == len(container)
        assert any(row["source"] == "free-extent-start" for row in fragments)
        print(mode, "recovered the split slot, guest, container, and NTFS files with only free-space metadata")

        _, locked = run(command, negative, output, base, unknown)
        report = json.loads(locked[2]["qcow200_100000/report.json"])
        details = report["format_details"]
        assert details["decrypted"] is False and "key_slot" not in details
        assert details["luks"]["active_slots"] == [slot]
        assert report["payload_blocks_fully_mapped"] == report["payload_blocks_present"] > 0
        assert NO_KEY in report["warnings"] and report["guest_ntfs_volumes"] == []
        print(mode, "exported only ciphertext when an isolated key fragment had no placement evidence")

        if references is None:
            references = success, locked
        else:
            for reference, actual in zip(references, (success, locked)):
                assert actual == reference, difference(reference, actual)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qemu-img", required=True)
    parser.add_argument("--rust", type=lambda value: Path(value).resolve())
    args = parser.parse_args()
    commands = {"python": [sys.executable, "-m", "amanecer"]}
    if args.rust:
        commands["rust"] = [str(args.rust)]
    with tempfile.TemporaryDirectory(prefix="amanecer-qcow2-split-key-") as folder:
        verify(Path(folder), commands, args.qemu_img)


if __name__ == "__main__":
    main()
