"""Compare standalone recovery of VMDK descriptor sets with the Python reference."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import statistics
import subprocess
import sys
import tempfile
import time

from ntfs_mft import (ROOT, file_outputs, filename_value, fixture as ntfs_fixture,
                      mft_record, nonresident_attr, resident_attr)
from recover_vdi_chain import same
from vmdk_views import GRAIN, write_sparse
from amanecer.fs import ntfs


def write_descriptor(kind, entries):
    return ('# Disk DescriptorFile\nversion=1\nCID=1234aabb\nparentCID=ffffffff\n'
            f'createType="{kind}"\n\n' + '\n'.join(entries) + '\n').encode()


def fixtures(root):
    ntfs_path, ntfs_volume, *_ = ntfs_fixture(root)
    guest = ntfs_path.read_bytes()
    desc_host = 1 << 16
    flat_host = 1 << 20
    desc = write_descriptor("monolithicFlat", [f'RW {len(guest) // 512} FLAT "flat.vmdk" 0'])
    flat = root / "flat-host.raw"
    with flat.open("wb") as host:
        host.seek(desc_host)
        host.write(desc)
        host.seek(flat_host)
        host.write(guest)
    yield ("monolithic flat descriptor", flat, desc_host, guest,
           {"recovered.vmdk": desc.replace(b'"flat.vmdk"', b'"recovered-flat.vmdk"'),
            "recovered-flat.vmdk": guest}, ["--no-host-fs", "--extract", "--deleted"])

    for split, named in ((6 << 20, False), (4 << 20, False), (4 << 20, True)):
        segments = [guest[:split], guest[split:]]
        desc = write_descriptor("twoGbMaxExtentSparse", [
            f'RW {len(data) // 512} SPARSE "{name}.vmdk"'
            for name, data in zip(("first", "second"), segments)
        ])
        media = bytearray(guest)
        frees = [part for part in ntfs_volume.free_extents() if part[1] >= 4096]
        desc_host = frees[0][0]
        media[desc_host:desc_host + len(desc)] = desc
        files = {"recovered.vmdk": desc.replace(b'"first.vmdk"', b'"recovered-first.vmdk"')
                                    .replace(b'"second.vmdk"', b'"recovered-second.vmdk"')}
        slots = frees[2:4]
        if split == 4 << 20:
            slots.reverse()  # The lower-offset header belongs to the second extent.
        for index, (name, data, (offset, room)) in enumerate(zip(("first", "second"), segments, slots)):
            path = root / f"{name}.vmdk"
            chunks = [data[i:i + GRAIN] for i in range(0, len(data), GRAIN)]
            write_sparse(path, [chunk if any(chunk) else None for chunk in chunks], None)
            stored = path.read_bytes()
            assert len(stored) < room
            media[offset:offset + len(stored)] = stored
            files[f"recovered-{name}.vmdk"] = stored
            if named:
                record = 24 + index
                cluster = ntfs_volume.cluster
                rs = ntfs_volume.boot.record_size
                attrs = (resident_attr(ntfs.AT_FILE_NAME, filename_value(f"{name}.vmdk", 5, len(stored)), 0)
                         + nonresident_attr(ntfs.AT_DATA, "", 0, offset // cluster, len(stored)))
                start = ntfs_volume.mft_offset(record)
                media[start:start + rs] = mft_record(record, rs, ntfs_volume.boot.bytes_per_sector, attrs)
        split_host = root / f"split-sparse-host-{split}-{named}.raw"
        split_host.write_bytes(media)
        if named:
            label = "equal-size sparse extent order from NTFS filenames"
        elif split == 4 << 20:
            label = "equal-size sparse extent order inferred"
        else:
            label = "split sparse descriptor on NTFS"
        yield (label, split_host, desc_host, guest, files, ["--host-offset", "0", "--extract", "--deleted"])

    lost = root / "missing-extent.raw"
    desc = write_descriptor("twoGbMaxExtentSparse", ['RW 128 SPARSE "missing.vmdk"'])
    lost.write_bytes(bytes(1 << 16) + desc)
    yield ("descriptor with missing extent", lost, 1 << 16, bytes(GRAIN),
           {"recovered.vmdk": desc.replace(b'"missing.vmdk"', b'"recovered-missing.vmdk"'),
            "recovered-missing.vmdk": b''}, ["--no-host-fs"])


def capture(root, command, image, offset, expected, artifacts, extra):
    destination = root / "output"
    env = dict(os.environ, AMANECER_IMPL="python", AMANECER_NATIVE="1")
    args = ["recover", str(image), "-o", str(destination), "--format", "vmdk", "--only", str(offset),
            "--capacity", "none", "--shadows", "none", "--no-headerless", "--json", *extra]
    start = time.perf_counter()
    process = subprocess.run([*command, *args], cwd=ROOT, env=env, capture_output=True, timeout=60, check=True)
    elapsed = (time.perf_counter() - start) * 1000
    envelope = json.loads(process.stdout)
    assert envelope["ok"]
    disk, = destination.glob("vmdk*")
    assert (disk / "guest.raw").read_bytes() == expected
    for name, data in artifacts.items():
        if name == "recovered.vmdk" and sys.platform == "win32":
            data = data.replace(b"\n", b"\r\n")
        assert (disk / name).read_bytes() == data, name
    manifest = json.loads((destination / "amanecer-run.json").read_bytes())["deterministic"]
    manifest.pop("software")
    hashes = file_outputs(destination)
    for record in manifest["outputs"]:
        if Path(record["path"]).name != "report.json":
            continue
        payload = (destination / record["path"]).read_bytes()
        assert record["size"] == len(payload)
        assert record["sha256"] == hashlib.sha256(payload).hexdigest()
        report = json.loads(payload)
        assert report["sha256_guest_raw"] == hashlib.sha256(expected).hexdigest()
        assert report["sha256_recovered_extents"] == {
            name: hashlib.sha256(data).hexdigest() for name, data in artifacts.items() if name != "recovered.vmdk"
        }
        assert report.pop("amanecer_version") == envelope["amanecer_version"]
        canonical = json.dumps(report, ensure_ascii=True, indent=2).encode()
        record.update(sha256=hashlib.sha256(canonical).hexdigest(), size=len(canonical))
        hashes[record["path"]] = record["sha256"]
    shutil.rmtree(destination)
    return elapsed, (envelope["result"], manifest, hashes)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rust", required=True, type=lambda path: Path(path).resolve())
    parser.add_argument("--repeats", type=int, default=0)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if args.repeats < 0 or (args.output and not args.repeats):
        parser.error("sample output requires positive --repeats")
    reports = []
    commands = {"python": [sys.executable, "-m", "amanecer"], "rust": [str(args.rust)]}
    with tempfile.TemporaryDirectory(prefix="amanecer-vmdk-set-") as folder:
        root = Path(folder)
        for name, *workload in fixtures(root):
            _, reference = capture(root, commands["python"], *workload)
            _, actual = capture(root, commands["rust"], *workload)
            same(reference, actual, name)
            print(f"VMDK {name}: extent files, guest, reports, and manifest match")
            if args.repeats:
                samples = {mode: [] for mode in commands}
                for i in range(args.repeats):
                    for mode in commands if i % 2 == 0 else reversed(commands):
                        elapsed, actual = capture(root, commands[mode], *workload)
                        same(reference, actual, name)
                        samples[mode].append(round(elapsed, 4))
                medians = {mode: statistics.median(values) for mode, values in samples.items()}
                print(medians)
                reports.append(dict(workload=name, input_bytes=workload[0].stat().st_size, guest_bytes=len(workload[2]),
                                    median_ms=medians, samples_ms=samples))
    if args.output:
        report = dict(platform=platform.platform(), python=platform.python_version(),
                      repeats=args.repeats, workloads=reports)
        args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
