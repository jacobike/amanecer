"""Compare QCOW2 snapshot recovery when saved metadata is fragmented."""

import argparse
import json
from pathlib import Path
import platform
import statistics
import struct
import sys
import tempfile

from ntfs_mft import fixture as ntfs_fixture
from qcow2_views import fixture as qcow2_fixture
from recover_qcow2 import MIB, difference, header, run


FIRST = 6 * MIB
SECOND = 1478656
CLUSTER = 1 << 14
CASES = ("snapshot-directory", "directory-with-saved-l1", "split-saved-l1", "duplicate-saved-l1-entry",
         "short-saved-l1")


def rearrange(container, case):
    directory = 9 * CLUSTER
    saved_l1, other_l1 = 3 * CLUSTER, 7 * CLUSTER
    if case == "snapshot-directory":
        return directory, directory + 192, directory + 122, "located"
    if case == "directory-with-saved-l1":
        saved_table = container[saved_l1:saved_l1 + 8]
        container[saved_l1:saved_l1 + 8] = container[other_l1:other_l1 + 8]
        container[other_l1:other_l1 + 8] = saved_table
        struct.pack_into(">Q", container, directory, other_l1)
        struct.pack_into(">Q", container, directory + 64, saved_l1)
        return other_l1, directory + 192, directory + 122, "located"

    cut = 8 * CLUSTER
    container[cut:cut + 8] = container[saved_l1:saved_l1 + 8]
    struct.pack_into(">Q", container, saved_l1, directory)
    container[other_l1:other_l1 + 128] = container[directory:directory + 128]
    container[directory:directory + 128] = bytes(128)
    struct.pack_into(">Q", container, 64, other_l1)
    struct.pack_into(">Q", container, other_l1, cut)
    struct.pack_into(">Q", container, other_l1 + 64, saved_l1)
    return cut, cut + 8, cut + 8, "free-extent-start"


def recovery_case(root, host, volume, disk, case):
    container = bytearray(disk)
    cut, active_end, saved_end, source = rearrange(container, case)
    image = root / f"{case}.raw"
    media = bytearray(host)
    bitmap = volume.record(6).data_attr().runs[0][1] * volume.cluster
    assert all(any(start == at and length >= size for start, length in volume.free_extents())
               for at, size in ((FIRST, cut + volume.cluster), (SECOND, len(container) - cut)))
    bit = (FIRST + cut) // volume.cluster
    media[bitmap + bit // 8] |= 1 << (bit % 8)
    media[FIRST:FIRST + cut] = container[:cut]
    media[SECOND:SECOND + len(container) - cut] = container[cut:]
    image.write_bytes(media)

    active = f"qcow200_{FIRST:x}"
    saved = f"{active}-snapshot1"
    active_container = bytes(container[:active_end])
    if case == "split-saved-l1":
        # The active view has no anchor for a separately stored saved L1.
        active_container = active_container[:cut] + bytes(active_end - cut)
    expected = {
        f"{active}/guest.raw": b"T" * 512 + bytes(512) + b"T" * 512 + bytes(4 * CLUSTER - 1536),
        f"{saved}/guest.raw": bytes(2 * CLUSTER) + b"H" * CLUSTER,
        f"{active}/recovered.qcow2": active_container,
        f"{saved}/recovered.qcow2": bytes(container[:saved_end]),
    }
    flags = ["--host-offset", "0", "--shadows", "none", "--no-mft-hint", "--snapshot", "old", "--no-chain"]

    def recover(command):
        elapsed, result = run(command, image, root / "recovered output", flags, expected,
                              header_offset=FIRST, no_host_fs=False)
        for label in (active, saved):
            report = json.loads(result[2][f"{label}/report.json"])
            details = report["format_details"]
            assert details["pending"] == 0
            assert [entry["id"] for entry in details["snapshots"]] == ["1", "2"]
            if label == saved:
                assert details["snapshot"]["id"] == "1"
                assert any(fragment["source"] == source and fragment["host_offset"] == SECOND
                           for fragment in report["fragments"])
        return elapsed, result

    return image, recover


def damaged_saved_l1(root, case):
    cluster = 512
    guest_size = 128 * cluster
    container = bytearray(9 * cluster)
    header(container, guest_size, 9, cluster)
    struct.pack_into(">I", container, 36, 2)
    directory = 8 * cluster
    struct.pack_into(">IQ", container, 60, 1, directory)
    struct.pack_into(">Q", container, cluster, 2 * cluster)
    struct.pack_into(">Q", container, 2 * cluster, 6 * cluster)
    if case == "duplicate-saved-l1-entry":
        # The second saved L1 entry repeats the first L2 address.
        saved_l1_count, second = 2, 4 * cluster
    else:
        # The saved L1 covers half the virtual disk. Its trailing sector bytes
        # contain a valid-looking pointer to the active L2 beyond its bounds.
        saved_l1_count, second = 1, 2 * cluster
    struct.pack_into(">2Q", container, 3 * cluster, 4 * cluster, second)
    struct.pack_into(">Q", container, 4 * cluster, 5 * cluster)
    container[5 * cluster:6 * cluster] = b"S" * cluster
    container[6 * cluster:7 * cluster] = b"A" * cluster
    entry = struct.pack(">QIHHIIQIIQQ", 3 * cluster, saved_l1_count, 1, 3, 0, 0, 0, 0, 16, 0, guest_size) + b"1old"
    container[directory:directory + len(entry)] = entry
    image = root / f"{case}.raw"
    image.write_bytes(bytes(MIB) + container)
    recovered = bytes(container[:directory + len(entry)])
    active, saved = "qcow200_100000", "qcow200_100000-snapshot1"
    expected = {
        f"{active}/guest.raw": b"A" * cluster + bytes(guest_size - cluster),
        f"{saved}/guest.raw": b"S" * cluster + bytes(guest_size - cluster),
        f"{active}/recovered.qcow2": recovered,
        f"{saved}/recovered.qcow2": recovered,
    }

    def recover(command):
        elapsed, result = run(command, image, root / "recovered output", ["--snapshot", "old", "--no-chain"], expected)
        report = json.loads(result[2][f"{saved}/report.json"])
        assert report["format_details"]["snapshot"]["id"] == "1"
        assert report["format_details"]["snapshot"]["l1_size"] == saved_l1_count
        assert report["format_details"]["l2_tables"] == 1
        assert report["format_details"]["pending"] == 0
        assert report["payload_blocks_present"] == report["payload_blocks_fully_mapped"] == 1
        return elapsed, result

    return image, recover


def check_snapshot_id(root, disk, commands):
    """A snapshot whose ID cannot name a directory is passed over; the active state and the other
    snapshot are still written, and nothing is written outside the output directory."""
    from recover_vhd import candidate_host, candidates
    container = bytearray(disk)
    entry = 9 * CLUSTER + 56
    assert container[entry:entry + 1] == b"1"
    container[entry:entry + 1] = b"/"
    image = candidate_host(root, "snapshot-id.raw", bytes(container))
    flags = ["--format", "qcow2", "--snapshot", "all", "--no-chain"]
    results = [candidates(root, command, image, flags) for command in commands.values()]
    for stdout, hashes, _notes in results:
        assert b"internal snapshot '/': its ID cannot name an output directory; skipped" in stdout, stdout
        assert {name.split("/")[0] for name in hashes} == {
            "summary.json", f"qcow200_{MIB:x}", f"qcow200_{MIB:x}-snapshot2"}, sorted(hashes)
        assert results[0] == (stdout, hashes, _notes), difference(results[0][1], hashes)
    print("snapshot with an ID that cannot name a directory: passed over, the rest written")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rust", type=lambda value: Path(value).resolve())
    parser.add_argument("--repeats", type=int, default=0)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if args.repeats < 0 or (args.repeats and not args.rust) or (args.output and not args.repeats):
        parser.error("paired samples require --rust and positive --repeats")
    commands = {"python": [sys.executable, "-m", "amanecer"]}
    if args.rust:
        commands["rust"] = [str(args.rust)]
    rows = []
    with tempfile.TemporaryDirectory(prefix="amanecer-qcow2-snapshot-placement-") as folder:
        root = Path(folder)
        host, volume, *_ = ntfs_fixture(root)
        top, *_ = qcow2_fixture(root)
        for case in CASES:
            if case in ("duplicate-saved-l1-entry", "short-saved-l1"):
                image, recover = damaged_saved_l1(root, case)
            else:
                image, recover = recovery_case(root, host.read_bytes(), volume, top.read_bytes(), case)
            _, reference = recover(commands["python"])
            if args.rust:
                _, actual = recover(commands["rust"])
                assert actual == reference, (case, difference(reference, actual))
            print(case, "matched known container and guest bytes, reports, and manifest")
            if args.repeats:
                samples = {mode: [] for mode in commands}
                for index in range(args.repeats):
                    for launch in commands if index % 2 == 0 else reversed(commands):
                        elapsed, actual = recover(commands[launch])
                        assert actual == reference, (case, difference(reference, actual))
                        samples[launch].append(round(elapsed, 4))
                medians = {mode: statistics.median(values) for mode, values in samples.items()}
                print(medians)
                rows.append(dict(workload=case, input_bytes=image.stat().st_size, median_ms=medians, samples_ms=samples))
        check_snapshot_id(root, top.read_bytes(), commands)
        if args.output:
            result = dict(platform=platform.platform(), python=platform.python_version(), repeats=args.repeats, workloads=rows)
            args.output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
