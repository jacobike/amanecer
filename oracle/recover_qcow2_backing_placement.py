"""Compare QCOW2 chain recovery when a child or parent is fragmented."""

import argparse
import json
from pathlib import Path
import platform
import statistics
import sys
import tempfile

from ntfs_mft import COMPRESSED, DECODED, LIVE_NAME, NAME, PAYLOAD, fixture
from recover_qcow2 import MIB, difference, run, stored_clusters
from recover_qcow2_placement import HOST_CLUSTER, QCOW2_CLUSTER, fragmented


def fixture_files(root):
    source, *_ = fixture(root)
    guest = source.read_bytes()
    parent = fragmented(root, guest, "anchor-vote")
    # Place the child within the parent's nominal contiguous footprint, in a
    # host range where neither of the actual parent fragments resides.
    child_header = 5 * MIB
    changed = 4 * MIB
    payload = b"C" * QCOW2_CLUSTER
    child = stored_clusters(len(guest), [(changed // QCOW2_CLUSTER, payload)], b"parent.qcow2")
    with parent.image.open("r+b") as host:
        host.seek(child_header)
        host.write(child)
    base = f"qcow200_{parent.header_offset:x}"
    top = f"qcow201_{child_header:x}"
    merged = f"chain-{top}"
    expected = {
        f"{base}/recovered.qcow2": parent.container,
        f"{base}/guest.raw": guest,
        f"{top}/recovered.qcow2": child,
        f"{merged}/guest.raw": guest[:changed] + payload + guest[changed + QCOW2_CLUSTER:],
        f"{merged}/files-0/{LIVE_NAME[1:]}": PAYLOAD,
        f"{merged}/files-0/{COMPRESSED[1:]}": DECODED,
        f"{merged}/deleted-0/{NAME}": PAYLOAD,
    }
    return parent.image, expected, f"{merged}/chain.json", [top, base], {}


def fragmented_child(root):
    root.mkdir()
    source, volume, *_ = fixture(root)
    media = bytearray(source.read_bytes())
    guest = bytes(media)
    cluster = QCOW2_CLUSTER
    mirror = volume.boot.mftmirr_lcn * HOST_CLUSTER
    changed = mirror // cluster * cluster
    payload = bytearray(guest[changed:changed + cluster])
    mft = volume.mft_offset(0)
    payload[mirror - changed:mirror - changed + HOST_CLUSTER] = guest[mft:mft + HOST_CLUSTER]
    payload[:512] = b"C" * 512
    backing = root / "parent.qcow2"
    backing.write_bytes(stored_clusters(len(guest), enumerate(guest[i:i + cluster]
                        for i in range(0, len(guest), cluster))))
    child = stored_clusters(len(guest), [(changed // cluster, payload)], backing.name.encode())
    first, second, cut = 6 * MIB, 1478656, 3 * cluster
    assert len(child) == cut + cluster
    assert all(any(start == host and length >= size for start, length in volume.free_extents())
               for host, size in ((first, cut + HOST_CLUSTER), (second, cluster)))
    bitmap = volume.record(6).data_attr().runs[0][1] * HOST_CLUSTER
    bit = (first + cut) // HOST_CLUSTER
    media[bitmap + bit // 8] |= 1 << (bit % 8)
    media[first:first + cut] = child[:cut]
    media[second:second + cluster] = child[cut:]
    acquisition = root / "child-fragmented.raw"
    acquisition.write_bytes(media)
    top = f"qcow200_{first:x}"
    merged = f"chain-{top}"
    expected = {
        f"{top}/recovered.qcow2": child,
        f"{merged}/guest.raw": guest[:changed] + payload + guest[changed + cluster:],
        f"{merged}/files-0/{LIVE_NAME[1:]}": PAYLOAD,
        f"{merged}/files-0/{COMPRESSED[1:]}": DECODED,
        f"{merged}/deleted-0/{NAME}": PAYLOAD,
    }
    return acquisition, expected, f"{merged}/chain.json", [top, f"given:{backing}"], {
        "extra": ["--host-offset", "0", "--shadows", "none", "--no-mft-hint", "--parent", str(backing)],
        "header_offset": first, "no_host_fs": False,
    }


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
    with tempfile.TemporaryDirectory(prefix="amanecer-qcow2-backing-placement-") as folder:
        root = Path(folder)
        workloads = [("fragmented-same-host-parent", fixture_files(root)),
                     ("fragmented-child-with-given-parent", fragmented_child(root / "child"))]
        rows = []
        for name, (image, expected, chain, labels, options) in workloads:
            extra = options.pop("extra", [])

            def recover(command):
                elapsed, result = run(command, image, root / "recover output", ["--extract", "--deleted", *extra],
                                      expected, **({"header_offset": None} | options))
                report = json.loads(result[2][chain])
                assert [layer["label"] for layer in report["layers"]] == labels
                assert report["layers"][0]["bytes_served"] == QCOW2_CLUSTER
                return elapsed, result

            _, reference = recover(commands["python"])
            if args.rust:
                _, actual = recover(commands["rust"])
                assert actual == reference, (name, difference(reference, actual))
            print(name, "matched known container bytes, merged guest bytes, and extracted files")
            if args.repeats:
                samples = {mode: [] for mode in commands}
                for index in range(args.repeats):
                    for launch in commands if index % 2 == 0 else reversed(commands):
                        elapsed, actual = recover(commands[launch])
                        assert actual == reference, (name, difference(reference, actual))
                        samples[launch].append(round(elapsed, 4))
                medians = {mode: statistics.median(values) for mode, values in samples.items()}
                print(medians)
                rows.append(dict(workload=name, input_bytes=image.stat().st_size, median_ms=medians, samples_ms=samples))
        if args.output:
            result = dict(platform=platform.platform(), python=platform.python_version(), repeats=args.repeats, workloads=rows)
            args.output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
