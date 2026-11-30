"""Compare QCOW2 chains using different-format parents from the same acquisition."""

import argparse
import hashlib
import json
from pathlib import Path
import platform
import statistics
import sys
import tempfile
from uuid import UUID

from differencing_views import write_vdi
from diffgen import write_vhdx
from ntfs_mft import COMPRESSED, DECODED, LIVE_NAME, NAME, PAYLOAD, fixture
from recover_qcow2 import MIB, difference, run, stored_clusters
from recover_vhd import dynamic_vhd
from recover_vmdk import write_stream
from vmdk_views import write_sparse


CLUSTER = 1 << 16
CHILD = "qcow200_100000"
CHAIN = f"chain-{CHILD}"


def workloads(root):
    raw, *_ = fixture(root)
    guest = raw.read_bytes()
    size = len(guest)
    parent = root / "parent.vdi"
    write_vdi(parent, tuple(guest[offset:offset + MIB] for offset in range(0, size, MIB)),
              UUID(int=91), UUID(int=92))
    offset = 4 * MIB
    payload = b"C" * CLUSTER
    child = stored_clusters(size, [(offset // CLUSTER, payload)], parent.name.encode())
    child_only = bytes(offset) + payload + bytes(size - offset - len(payload))
    merged = guest[:offset] + payload + guest[offset + CLUSTER:]

    def embed(name, layers):
        path = root / (name + ".raw")
        with path.open("wb") as output:
            for offset, contents in layers:
                output.seek(offset)
                output.write(contents)
        return path

    same_host = embed("unique", [(MIB, child), (3 * MIB, parent.read_bytes())])
    known = {f"{CHILD}/recovered.qcow2": child, f"{CHILD}/guest.raw": child_only}
    inherited_files = {
        f"{CHAIN}/files-0/{LIVE_NAME[1:]}": PAYLOAD,
        f"{CHAIN}/files-0/{COMPRESSED[1:]}": DECODED,
        f"{CHAIN}/deleted-0/{NAME}": PAYLOAD,
    }
    yield "unique same-size VDI parent with NTFS", same_host, None, ["--extract", "--deleted"], {
        **known, **inherited_files, "vdi00_300000/guest.raw": guest, f"{CHAIN}/guest.raw": merged,
    }, [("qcow2", "top"), ("vdi", "name+size")]

    decoy = b"Y" * size
    vhd = dynamic_vhd(decoy)
    several = embed("ambiguous", [(MIB, child), (3 * MIB, parent.read_bytes()), (16 * MIB, vhd)])
    yield "same-size VDI and VHD candidates are ambiguous", several, None, [], {
        **known, "vdi00_300000/guest.raw": guest, "vhd00_1000000/guest.raw": decoy,
        f"{CHAIN}/guest.raw": child_only,
    }, [("qcow2", "top")]

    yield "selected QCOW2 excludes other formats", same_host, "qcow2", [], {
        **known, "vdi00_300000/guest.raw": None, f"{CHAIN}/guest.raw": child_only,
    }, [("qcow2", "top")]

    letters = b"A" * MIB + b"B" * MIB
    vhd, vhdx, vmdk, stream, footer = (
        root / name for name in ("base.vhd", "base.vhdx", "base.vmdk", "stream.vmdk", "footer.vmdk")
    )
    vhd.write_bytes(dynamic_vhd(letters))
    write_vhdx(vhdx, len(letters), MIB, {0: (letters[:MIB], None), 1: (letters[MIB:], None)})
    grains = [letters[offset:offset + CLUSTER] for offset in range(0, len(letters), CLUSTER)]
    write_sparse(vmdk, grains, "01234567")
    write_stream(stream, grains, False, "01234567")
    write_stream(footer, grains, True, "01234567")
    for path, kind in ((vhd, "vhd"), (vhdx, "vhdx"), (vmdk, "vmdk"), (stream, "vmdk"), (footer, "vmdk")):
        child = stored_clusters(len(letters), [(0, payload)], path.name.encode())
        acquisition = embed(path.name, [(MIB, child), (3 * MIB, path.read_bytes())])
        yield f"acquired {path.name} parent", acquisition, None, [], {
            f"{CHILD}/recovered.qcow2": child, f"{CHAIN}/guest.raw": payload + letters[CLUSTER:],
        }, [("qcow2", "top"), (kind, "name+size")]

    # Two independent streams have the same disk geometry and CID. Only their physical
    # footer aliases can be discarded, leaving two genuine candidates for the QCOW2 child.
    independent = root / "other.vmdk"
    second_guest = b"X" * len(letters)
    write_stream(independent, [b"X" * CLUSTER] * len(grains), True, "01234567")
    child = stored_clusters(len(letters), [(0, payload)], footer.name.encode())
    acquisition = embed("independent-streams", [
        (MIB, child), (3 * MIB, footer.read_bytes()), (6 * MIB, independent.read_bytes()),
    ])
    yield "independent footer-table streams remain ambiguous", acquisition, None, [], {
        f"vmdk00_300000/guest.raw": letters,
        f"vmdk02_600000/guest.raw": second_guest,
        f"{CHAIN}/guest.raw": payload + bytes(len(letters) - CLUSTER),
    }, [("qcow2", "top")]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rust", required=True, type=lambda value: Path(value).resolve())
    parser.add_argument("--repeats", type=int, default=0)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if args.repeats < 0 or (args.output and not args.repeats):
        parser.error("sample output requires positive --repeats")
    commands = {"python": [sys.executable, "-m", "amanecer"], "rust": [str(args.rust)]}
    rows = []
    with tempfile.TemporaryDirectory(prefix="amanecer-qcow2-acquired-") as folder:
        root = Path(folder)
        for name, image, selected, options, known, layers in workloads(root):
            def capture(mode):
                elapsed, result = run(commands[mode], image, root / "output", options, known,
                                      header_offset=None, container_format=selected)
                report = json.loads(result[2][f"{CHAIN}/chain.json"])
                assert [(row["container"], row["matched_by"]) for row in report["layers"]] == layers
                return elapsed, result

            _, reference = capture("python")
            _, native = capture("rust")
            assert native == reference, (name, difference(reference, native))
            print(name, "matches recovered bytes, chain, reports and manifest", flush=True)
            if args.repeats:
                samples = {mode: [] for mode in commands}
                for index in range(args.repeats):
                    for mode in commands if index % 2 == 0 else reversed(commands):
                        elapsed, native = capture(mode)
                        assert native == reference, (name, difference(reference, native))
                        samples[mode].append(round(elapsed, 4))
                medians = {mode: statistics.median(values) for mode, values in samples.items()}
                rows.append(dict(workload=name, merged_bytes=len(known[f"{CHAIN}/guest.raw"]),
                                 median_ms=medians, samples_ms=samples))
                print(medians, flush=True)
    if args.output:
        result = dict(platform=platform.platform(), python=platform.python_version(),
                      repeats=args.repeats, workloads=rows,
                      cli_sha256=hashlib.sha256(args.rust.read_bytes()).hexdigest())
        args.output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
