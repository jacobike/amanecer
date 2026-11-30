"""Known-answer virtual disk recovery through historical NTFS snapshots."""

import argparse
from contextlib import redirect_stdout
import hashlib
import io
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
from types import SimpleNamespace
from uuid import UUID

from ntfs_mft import (COMPRESSED, DECODED, LIVE_NAME, NAME, PAYLOAD, ROOT, file_outputs,
                      filename_value, fixture, mft_record, nonresident_attr, resident_attr)
from amanecer.fs import ntfs
from diffgen import cmd_vhdxlog, write_vhdx
from recover_vhd import dynamic_vhd
from recover_qcow2 import encrypted, stored_clusters
from recover_qcow2_compressed_placement import compressed_image
from recover_vmdk import GRAIN, stream_prefix, write_sparse, write_stream
from recover_vmdk_set import write_descriptor
from vss_views import BLOCK, MIB, SIZE, write_vss


def evidence(root, format, container, current_container=None, companions=()):
    path, volume, _, _, record_size, sector_size = fixture(root)
    historical = bytearray(path.read_bytes().ljust(SIZE, b"\0"))
    struct.pack_into("<Q", historical, 40, SIZE // 512)
    def place(slot, filename, offset, contents):
        mft = volume.mft_offset(slot)
        name = resident_attr(ntfs.AT_FILE_NAME, filename_value(filename, 5, len(contents)), 0)
        data = nonresident_attr(ntfs.AT_DATA, "", 0, offset // volume.cluster, len(contents))
        clusters = (len(contents) + volume.cluster - 1) // volume.cluster
        struct.pack_into("<Q", data, 24, clusters - 1)
        struct.pack_into("<Q", data, 40, clusters * volume.cluster)
        run, = struct.unpack_from("<H", data, 32)
        data[run:run + 6] = b"\x22" + struct.pack("<Hh", clusters, offset // volume.cluster) + b"\0"
        attrs = name + data
        historical[mft:mft + record_size] = mft_record(slot, record_size, sector_size, attrs, flags=1)
        historical[offset:offset + len(contents)] = contents
        return mft, mft_record(slot, record_size, sector_size, attrs)

    offset = 2 * MIB
    mft, deleted = place(24, f"old.{format}", offset, container)
    companion_files = [(place(25 + i, name, at, data), at, len(data))
                       for i, (name, at, data) in enumerate(companions)]
    current = bytearray(historical)
    current[mft:mft + record_size] = deleted if current_container is None else bytes(record_size)
    assert current_container is None or len(current_container) == len(container)
    current[offset:offset + len(container)] = bytes(len(container)) if current_container is None else current_container
    for ((record, deleted), at, length) in companion_files:
        current[record:record + record_size] = deleted
        current[at:at + length] = bytes(length)
    write_vss(current, [bytes(historical)], [set(range(SIZE // BLOCK))], [(8 * MIB, MIB)],
              [(9 * MIB, 6 * MIB)], [133000000000000000], exclude={0})
    path = root / f"shadow-{format}.raw"
    path.write_bytes(current)
    return path, offset


def capture(root, path, offset, format, container, guest, binary, mode, *, current=None,
            parent=None, merged=None, replayed=False, capacity="none", automatic=False,
            recovered_container=None, members=None, extract=False, extra=()):
    out = root / "recovered"
    launcher = [str(binary)] if mode == "standalone" else [sys.executable, "-m", "amanecer"]
    flags = ["recover", str(path), "-o", str(out), *([] if automatic else ["--format", format]), "--only", str(offset),
             "--capacity", capacity, "--no-headerless", "--no-hash-inputs", "--json"]
    if parent:
        flags += ["--parent", str(parent)]
    if extract:
        flags += ["--extract", "--deleted"]
    flags.extend(extra)
    start = time.perf_counter()
    result = subprocess.run([*launcher, *flags], cwd=ROOT, capture_output=True, timeout=120,
                            env=dict(os.environ, AMANECER_IMPL="python" if mode == "python" else "rust"))
    elapsed = (time.perf_counter() - start) * 1000
    reply = json.loads(result.stdout)
    assert result.returncode == 0 and reply["ok"], (mode, reply, result.stderr)
    label = f"{format}00_{offset:x}"
    directory = out / f"shadow00_{label}"
    assert (directory / "guest.raw").read_bytes() == guest
    assert (directory / f"recovered.{format}").read_bytes() == (container if recovered_container is None else recovered_container)
    for name, contents in (members or {}).items():
        assert (directory / name).read_bytes() == contents
    if current:
        assert (out / label / f"recovered.{format}").read_bytes() == current
        assert (out / f"chain-{label}" / "guest.raw").read_bytes() == merged
        lines = reply["result"]["lines"]
        parent_line = next(i for i, ln in enumerate(lines) if ln.startswith("parent file "))
        shadow_line = next(i for i, ln in enumerate(lines) if ln.startswith("host volume has "))
        discovery_line = next(i for i, ln in enumerate(lines) if ln.startswith(f"== {format} #"))
        assert parent_line < shadow_line < discovery_line
        assert any("an older host file-system record" in line for line in lines)
        assert not (out / f"chain-shadow00_{label}").exists()
    patch = directory / "recovered-replayed.vhdx"
    assert patch.exists() == replayed
    if replayed:
        media = patch.read_bytes()
        for header in (64 << 10, 128 << 10):
            assert media[header + 48:header + 64] == bytes(16)
    report_path = directory / "report.json"
    report_bytes = report_path.read_bytes()
    report = json.loads(report_bytes)
    assert report["shadow_copy"]["index"] == 0
    assert "content as of shadow copy 0, created 2022-06-18T04:26:40+00:00" in report["notes"]
    manifests = json.loads(Path(reply["manifest"]["path"]).read_bytes())["deterministic"]
    manifests.pop("software")
    hashes = {name.replace(os.sep, "/"): sha for name, sha in file_outputs(out).items()}
    marker = b'"amanecer_version": ' + json.dumps(reply["amanecer_version"]).encode()
    for record in manifests["outputs"]:
        member = out / record["path"]
        if member.name not in ("report.json", "chain.json"):
            continue
        data = member.read_bytes()
        assert record["sha256"] == hashlib.sha256(data).hexdigest() and record["size"] == len(data)
        assert data.count(marker) == 1
        normalized = data.replace(marker, b'"amanecer_version": "version"')
        record.update(sha256=hashlib.sha256(normalized).hexdigest(), size=len(normalized))
        hashes[record["path"]] = record["sha256"]
    shutil.rmtree(out)
    return elapsed, (reply["result"], result.stderr, manifests, hashes)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rust", type=lambda value: Path(value).resolve())
    parser.add_argument("--repeats", type=int, default=0)
    parser.add_argument("--format", choices=("vhd", "vhdx", "vmdk", "qcow2"), action="append")
    parser.add_argument("--qemu-img", help="also exercise a QEMU-generated encrypted QCOW2")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if args.repeats < 0 or (args.repeats and not args.rust) or (args.output and not args.repeats):
        parser.error("sample output requires --rust and positive --repeats")
    rows = []
    guest = bytes(4096) + hashlib.shake_256(b"VSS historic container artwork").digest(MIB - 4096)
    with tempfile.TemporaryDirectory(prefix="amanecer-vss-formats-") as folder:
        root = Path(folder)
        vhdx = root / "generation.vhdx"
        write_vhdx(vhdx, MIB, MIB, {0: (guest, None)})
        def check(label, format, container, known, *, companions=(), **options):
            if args.format and format not in args.format:
                return
            path, offset = evidence(root, format, container, options.get("current"), companions)
            _, reference = capture(root, path, offset, format, container, known, args.rust, "python", **options)
            modes = ("rust", "standalone") if args.rust else ("rust",)
            for mode in modes:
                _, actual = capture(root, path, offset, format, container, known, args.rust, mode, **options)
                assert actual == reference, next((a, b) for a, b in zip(reference, actual) if a != b)
            print(f"{label} matched guest, container, reports and deterministic manifest")
            if args.repeats:
                samples = {"python": [], "rust": []}
                for trial in range(args.repeats):
                    for mode in ("python", "rust") if trial % 2 == 0 else ("rust", "python"):
                        elapsed, result = capture(root, path, offset, format, container, known, args.rust,
                                                  "standalone" if mode == "rust" else mode, **options)
                        assert result == reference
                        samples[mode].append(round(elapsed, 4))
                medians = {engine: statistics.median(points) for engine, points in samples.items()}
                print(medians, "ms")
                rows.append(dict(workload=label, host_bytes=path.stat().st_size, guest_bytes=len(known),
                                 median_ms=medians, samples_ms=samples))

        check("VHD snapshot", "vhd", bytes(dynamic_vhd(guest)), guest)
        check("VHDX snapshot", "vhdx", vhdx.read_bytes(), guest)
        check("VHDX snapshot bypasses current capacity view", "vhdx", vhdx.read_bytes(), guest,
              capacity="discard:1M")
        current = guest[:8192] + b"new snapshot data" + guest[8192 + len(b"new snapshot data"):]
        old, new, dirty = root / "old.raw", root / "new.raw", root / "dirty.vhdx"
        old.write_bytes(guest)
        new.write_bytes(current)
        with redirect_stdout(io.StringIO()):
            cmd_vhdxlog(SimpleNamespace(seed=2, inp=vhdx, old=old, new=new, out=dirty))
        check("VHDX snapshot with log replay", "vhdx", dirty.read_bytes(), current, replayed=True)

        parent_guest = b"P" * 4096 + bytes(MIB - 4096)
        merged = parent_guest[:4096] + current[4096:]
        parent = root / "parent.vhd"
        parent.write_bytes(dynamic_vhd(parent_guest, uuid=121))
        child = dict(parent=parent.name, absent=tuple((0, n) for n in range(8)))
        check("VHD historical snapshot and current chain", "vhd", bytes(dynamic_vhd(guest, **child)), guest,
              current=dynamic_vhd(current, **child), parent=parent, merged=merged)
        parent = root / "parent.vhdx"
        identifier = UUID(int=123)
        write_vhdx(parent, MIB, MIB, {0: (parent_guest, None)}, dwg=identifier)
        locator = {"parent_linkage": "{" + str(identifier) + "}", "relative_path": parent.name}
        write_vhdx(vhdx, MIB, MIB, {0: (guest, [(4096, MIB)])}, has_parent=True, locator=locator)
        older = vhdx.read_bytes()
        write_vhdx(vhdx, MIB, MIB, {0: (current, [(4096, MIB)])}, has_parent=True, locator=locator)
        check("VHDX historical snapshot and current chain", "vhdx", older, guest,
              current=vhdx.read_bytes(), parent=parent, merged=merged)
        qcow_cluster = 1 << 16
        qcow_blocks = lambda data: enumerate(data[i:i + qcow_cluster] for i in range(0, len(data), qcow_cluster))
        qcow = stored_clusters(len(guest), qcow_blocks(guest))
        check("QCOW2 snapshot with automatic format selection", "qcow2", qcow, guest, automatic=True)
        parent = root / "parent.qcow2"
        parent.write_bytes(stored_clusters(len(guest), [(0, b"P" * qcow_cluster)]))
        old_child = stored_clusters(len(guest), ((i, data) for i, data in qcow_blocks(guest) if i), parent.name.encode())
        shifted = current[:qcow_cluster] + b"updated cluster" + current[qcow_cluster + len(b"updated cluster"):]
        new_child = stored_clusters(len(guest), ((i, data) for i, data in qcow_blocks(shifted) if i), parent.name.encode())
        check("QCOW2 historical snapshot and current chain", "qcow2", old_child, bytes(qcow_cluster) + guest[qcow_cluster:],
              current=new_child, parent=parent, merged=b"P" * qcow_cluster + shifted[qcow_cluster:])
        guest_root = root / "guest"
        guest_root.mkdir()
        ntfs_guest, *_ = fixture(guest_root)
        ntfs_bytes = ntfs_guest.read_bytes()
        compressed, _ = compressed_image(ntfs_bytes, "deflate")
        check("QCOW2 shadow with compressed NTFS files", "qcow2", compressed, ntfs_bytes, extract=True,
              members={f"files-0/{LIVE_NAME[1:]}": PAYLOAD, f"files-0/{COMPRESSED[1:]}": DECODED,
                       f"deleted-0/{NAME}": PAYLOAD})
        if not args.format or "qcow2" in args.format:
            for label, host, flags, files in encrypted(root, qemu=args.qemu_img):
                if "wrong passphrase" in label:
                    continue
                known, = files.values()
                check(f"QCOW2 shadow with {label}", "qcow2", host.read_bytes()[MIB:], known, extra=flags)

        vmdk = root / "old.vmdk"
        grains = [guest[i:i + GRAIN] for i in range(0, len(guest), GRAIN)]
        write_sparse(vmdk, grains, "45671234")
        sparse = vmdk.read_bytes()
        check("VMDK sparse snapshot", "vmdk", sparse, guest)
        descriptor = write_descriptor("twoGbMaxExtentSparse", [f'RW {len(guest) // 512} SPARSE "part.vmdk"'])
        rewritten = descriptor.replace(b'"part.vmdk"', b'"recovered-part.vmdk"')
        check("VMDK descriptor and named sparse extent in shadow", "vmdk", descriptor, guest,
              companions=[("part.vmdk", 4 * MIB, sparse)], recovered_container=rewritten,
              members={"recovered-part.vmdk": sparse})
        write_stream(vmdk, grains, True)
        container = vmdk.read_bytes()
        check("VMDK stream-optimized snapshot", "vmdk", container, guest, recovered_container=stream_prefix(container))
        parent = root / "parent.vmdk"
        write_sparse(parent, [b"P" * GRAIN] + [None] * (len(grains) - 1), "12345678")
        link = ("12345678", parent.name)
        write_sparse(vmdk, [None, *grains[1:]], "45671234", link)
        historical = vmdk.read_bytes()
        write_sparse(vmdk, [None] + [shifted[i:i + GRAIN] for i in range(GRAIN, len(guest), GRAIN)],
                     "45671234", link)
        check("VMDK historical snapshot and current chain", "vmdk", historical, bytes(GRAIN) + guest[GRAIN:],
              current=vmdk.read_bytes(), parent=parent, merged=b"P" * GRAIN + shifted[GRAIN:])
    if args.output:
        data = dict(platform=platform.platform(), python=platform.python_version(), repeats=args.repeats,
                    workloads=rows)
        args.output.write_text(json.dumps(data, indent=2) + "\n")


if __name__ == "__main__":
    main()
