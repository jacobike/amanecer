"""Compare standalone recovery of XFS guest paths and placement with the Python reference."""

import argparse
import json
from pathlib import Path
import platform
import statistics
import struct
import sys
import tempfile

from ntfs_mft import fixture as ntfs_fixture
from recover_qcow2 import MIB, difference, run
from recover_qcow2_placement import QCOW2_CLUSTER, sparse_qcow2
from xfs_fixtures import guest_fixture


def workload(root, version, fragmented, partitioned=False):
    media, target, files = guest_fixture(root, version)
    volume_offset = 0
    if partitioned:
        volume_offset = MIB
        mbr = bytearray(volume_offset)
        mbr[510:512] = b"\x55\xaa"
        mbr[450] = 0x83
        struct.pack_into("<II", mbr, 454, volume_offset // 512, len(media) // 512)
        media = bytes(mbr) + media
        target += volume_offset
    container = sparse_qcow2(media)
    image = root / "xfs-acquisition.raw"
    flags = ["--extract", "--deleted"]
    first = MIB
    if fragmented:
        host, volume, *_ = ntfs_fixture(root)
        acquisition = bytearray(host.read_bytes())
        table = 4 * QCOW2_CLUSTER
        cut = struct.unpack_from(">Q", container, table + target // QCOW2_CLUSTER * 8)[0]
        first, second = 6 * MIB, 1478656
        free = volume.free_extents()
        assert target > 0 and cut > table
        for at, size in ((first, cut + volume.cluster), (second, len(container) - cut)):
            assert any(start == at and length >= size for start, length in free)
        bitmap = volume.record(6).data_attr().runs[0][1] * volume.cluster
        bit = (first + cut) // volume.cluster
        acquisition[bitmap + bit // 8] |= 1 << (bit % 8)
        acquisition[first:first + cut] = container[:cut]
        acquisition[second:second + len(container) - cut] = container[cut:]
        image.write_bytes(acquisition)
        flags += ["--host-offset", "0", "--shadows", "none", "--no-mft-hint"]
    else:
        image.write_bytes(bytes(first) + container)
    label = f"qcow200_{first:x}"
    expected = {f"{label}/guest.raw": media, f"{label}/recovered.qcow2": bytes(container)}
    expected.update({f"{label}/files-{volume_offset:x}/{name}": data for name, data in files.items()})

    def recover(command):
        elapsed, result = run(command, image, root / "recovery", flags, expected,
                              header_offset=first, no_host_fs=not fragmented)
        report = json.loads(result[2][f"{label}/report.json"])
        assert report["guest_ntfs_volumes"] == [volume_offset]
        assert len(report["fragments"]) == (2 if fragmented else 1), report["fragments"]
        csv = result[2][f"{label}/files-{volume_offset:x}.csv"].decode()
        assert "résumé.txt" in csv and "sparse.bin" in csv and "ignore-link" not in csv
        return elapsed, result

    return image, recover


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rust", type=lambda path: Path(path).resolve(), required=True)
    parser.add_argument("--repeats", type=int, default=0)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if args.repeats < 0 or (args.output and not args.repeats):
        parser.error("sample output requires positive --repeats")
    commands = {"python": [sys.executable, "-m", "amanecer"], "rust": [str(args.rust)]}
    rows = []
    with tempfile.TemporaryDirectory(prefix="amanecer-xfs-guest-") as folder:
        for version, layout in [(4, "contiguous"), (4, "fragmented"), (5, "contiguous"),
                                (5, "fragmented"), (5, "partitioned")]:
            name = f"XFS v{version} {layout}"
            root = Path(folder) / name
            root.mkdir()
            image, recover = workload(root, version, layout == "fragmented", layout == "partitioned")
            _, reference = recover(commands["python"])
            _, actual = recover(commands["rust"])
            assert actual == reference, (name, difference(reference, actual))
            print(name, "matched recovered bytes, paths, verdicts, and manifest")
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
