"""Compare ReFS host metadata and standalone recovery with the Python CLI."""

import argparse
import hashlib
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
import uuid

from ntfs_mft import ROOT, file_outputs
from diffgen import vhd_cks
from refs_gen import CL, build
from scan import footer as vhd_footer, vhd_header, vmdk_header
from amanecer.core.host import free_map, host_volume, is_live, runlist_hint
from amanecer.core.image import Image
from amanecer.fs.refs import RefsVolume, parse_node


def fixture(root):
    image, truth = build()
    image = bytearray(image)
    deleted = truth["deleted"][0]
    (_, body_length, body_host), (_, _, footer_host) = deleted["extents"]
    guest = bytearray(hashlib.shake_256(b"fixed VHD guest body").digest(body_length))
    guest[:1024] = bytes(1024)
    guest[510:512] = b"\x55\xaa"
    guest[450] = 0x0c
    struct.pack_into("<II", guest, 454, 1, body_length // 512 - 1)
    guest[515:523] = b"MSDOS5.0"
    footer = bytearray(512)
    footer[:8] = b"conectix"
    struct.pack_into(">IIQ", footer, 8, 2, 0x10000, 0xffffffffffffffff)
    footer[28:32] = b"amnc"
    struct.pack_into(">QQ", footer, 40, body_length, body_length)
    struct.pack_into(">I", footer, 60, 2)
    footer[68:84] = bytes(range(16))
    struct.pack_into(">I", footer, 64, vhd_cks(footer, 64))
    image[body_host:body_host + len(guest)] = guest
    image[footer_host:footer_host + 512] = footer
    old_page = truth["older_page"] * CL
    old = bytes(image[old_page:old_page + 4 * CL])
    value = next(value for key, value, _ in parse_node(old).records
                 if key[4:].decode("utf-16-le") == "gone.vhd")
    struct.pack_into("<Q", image, old_page + old.index(value) + 0x58, len(guest) + 512)
    path = root / "refs-fixed-vhd.raw"
    path.write_bytes(image)
    live_host = truth["files"][0]["extents"][0][2]
    return path, body_host, footer_host, live_host, bytes(guest), bytes(footer)


def check_host(path, body_host, footer_host, live_host):
    modes = ("python", "rust")
    out = {}
    for mode in modes:
        os.environ["AMANECER_IMPL"] = mode
        with Image(str(path)) as img:
            vol = host_volume(img)
            probes = (live_host, body_host, footer_host, 0)
            results = (free_map(vol), [is_live(vol, off) for off in probes],
                       [runlist_hint(vol, off) for off in probes])
            if mode == "rust":
                assert vol._reference is None  # all lookups used the Rust binding
            else:
                assert isinstance(vol, RefsVolume)
            out[mode] = results
    assert out["rust"] == out["python"]
    free, live, hints = out["rust"]
    assert free and live == [True, False, False, False]
    assert hints[1] == hints[2] and hints[2][0][0] == "gone.vhd" and hints[3] == []


def recover(root, path, footer_host, guest, footer, mode, *, binary=None, normalize=False,
            flags=(), code=0, hint=True, message=None, format="vhd"):
    output = root / "recover"
    env = dict(os.environ, AMANECER_IMPL=mode, AMANECER_NATIVE="1")
    launcher = [str(binary)] if mode == "standalone" else [sys.executable, "-m", "amanecer"]
    args = [*launcher, "recover", str(path), "-o", str(output),
            "--format", format, "--only", str(footer_host), "--capacity", "none",
            "--shadows", "none", "--no-headerless", "--no-hash-inputs", "--json", *flags]
    start = time.perf_counter()
    proc = subprocess.run(args, cwd=ROOT, env=env, capture_output=True, timeout=60)
    elapsed_ms = (time.perf_counter() - start) * 1000
    reply = json.loads(proc.stdout)
    assert proc.returncode == reply["exit_code"] == code and reply["ok"] == (code == 0), (reply, proc.stderr)
    if message:
        assert any(message in line for line in reply["result"]["lines"]), reply
    manifest = json.loads(Path(reply["manifest"]["path"]).read_bytes())["deterministic"]
    manifest.pop("software")
    hashes = {name.replace(os.sep, "/"): digest for name, digest in file_outputs(output).items()}
    if code == 0:
        folder = output / f"vhd00_{footer_host:x}"
        assert (folder / "guest.raw").read_bytes() == guest
        assert (folder / "recovered.vhd").read_bytes() == guest + footer
        report_path = folder / "report.json"
        stored = report_path.read_bytes()
        report = json.loads(stored)
        assert any("record 'gone.vhd' of the deleted file survives" in note
                   for note in report["notes"]) == hint, report
        if normalize:
            relative = report_path.relative_to(output).as_posix()
            row = next(record for record in manifest["outputs"] if record["path"] == relative)
            assert row["sha256"] == hashlib.sha256(stored).hexdigest() and row["size"] == len(stored)
            report.pop("amanecer_version")
            normalized = json.dumps(report, ensure_ascii=True, indent=2).encode()
            if b"\r\n" in stored:
                normalized = normalized.replace(b"\n", b"\r\n")
            row.update(sha256=hashlib.sha256(normalized).hexdigest(), size=len(normalized))
            hashes[relative] = row["sha256"]
    snapshot = reply["result"], reply["error"], proc.stderr, manifest, hashes
    shutil.rmtree(output)
    return elapsed_ms, snapshot


def compare_cases(root, path, body_host, footer_host, live_host, guest, footer, binary):
    def check(path, anchor, **options):
        arguments = dict(binary=binary, normalize=bool(binary), **options)
        _, python = recover(root, path, anchor, guest, footer, "python", **arguments)
        _, rust = recover(root, path, anchor, guest, footer, "standalone" if binary else "rust", **arguments)
        assert rust == python, next((reference, native) for reference, native in zip(python, rust) if reference != native)

    data = path.read_bytes()
    base = 1 << 20
    mbr = bytearray(base)
    mbr[450] = 7
    struct.pack_into("<II", mbr, 454, base // 512, len(data) // 512)
    mbr[510:512] = b"\x55\xaa"
    partition = root / "refs-partition.raw"
    partition.write_bytes(mbr + data)
    check(partition, base + footer_host, message="host: ReFS 3.14,")
    check(partition, base + footer_host, flags=("--host-offset", str(base)), message="host: ReFS 3.14,")

    gpt = root / "refs-gpt.raw"
    mbr[450] = 0xee
    struct.pack_into("<II", mbr, 454, 1, (base + len(data)) // 512 - 1)
    mbr[512:520] = b"EFI PART"
    struct.pack_into("<QII", mbr, 512 + 72, 2, 1, 128)
    mbr[1024:1040] = uuid.UUID("EBD0A0A2-B9E5-4433-87C0-68B6B72699C7").bytes_le
    struct.pack_into("<QQ", mbr, 1024 + 32, base // 512, (base + len(data)) // 512 - 1)
    gpt.write_bytes(mbr + data)
    check(gpt, base + footer_host, message="host: ReFS 3.14,")

    live = root / "refs-live-anchor.raw"
    live_data = bytearray(data)
    dynamic = vhd_footer(3, 1 << 20, b"live") + vhd_header(1, 1 << 20)
    live_data[live_host:live_host + len(dynamic)] = dynamic
    live.write_bytes(live_data)
    check(live, live_host, code=3, message="a live (allocated) file; skipped")
    vmdk = vmdk_header(0, 2)
    live_data[live_host:live_host + len(vmdk)] = vmdk
    live.write_bytes(live_data)
    check(live, live_host, format="vmdk", flags=("--no-mft-hint",), code=3,
          message="a live (allocated) file; skipped")

    bad_map = root / "refs-bad-allocation.raw"
    bad_map_data = bytearray(data)
    alloc, = (start for start in range(0, len(data), CL) if data[start:start + 4] == b"MSB+"
              and struct.unpack_from("<Q", data, start + 0x48)[0] == 0x21)
    header = alloc + 0x50 + struct.unpack_from("<I", data, alloc + 0x50)[0]
    offsets, = struct.unpack_from("<I", data, header + 16)
    rec = header + (struct.unpack_from("<I", data, header + offsets)[0] & 0xffff)
    key = rec + struct.unpack_from("<H", data, rec + 4)[0]
    struct.pack_into("<Q", bad_map_data, key + 8, 0)
    bad_map.write_bytes(bad_map_data)
    check(bad_map, footer_host, message="free-space map fails its consistency check")

    damaged = root / "refs-damaged.raw"
    damaged_data = bytearray(data)
    damaged_data[64:72] = bytes(8)
    damaged_data[footer_host:footer_host + 512] = bytes(512)
    contiguous_footer = body_host + len(guest)
    damaged_data[contiguous_footer:contiguous_footer + len(footer)] = footer
    damaged.write_bytes(damaged_data)
    check(damaged, contiguous_footer, hint=False, message="ReFS container size missing or not a power of two")
    print("ReFS matched MBR/GPT discovery, live exclusion, and damaged allocation/metadata handling")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repeats", type=int, default=0)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--rust", type=lambda path: Path(path).resolve())
    args = parser.parse_args()
    if args.repeats < 0 or (args.output and not args.repeats):
        parser.error("--output requires positive --repeats")
    with tempfile.TemporaryDirectory(prefix="amanecer-refs-host-") as temp:
        root = Path(temp)
        path, body_host, footer_host, live_host, guest, footer = fixture(root)
        check_host(path, body_host, footer_host, live_host)
        modes = ("python", "rust", "standalone") if args.rust else ("python", "rust")
        options = dict(binary=args.rust, normalize=bool(args.rust), message="host: ReFS 3.14,")
        observed = [recover(root, path, footer_host, guest, footer, mode, **options)[1] for mode in modes]
        for outcome in observed[1:]:
            assert outcome == observed[0], next((a, b) for a, b in zip(observed[0], outcome) if a != b)
        print("ReFS free extents, live-file checks, footer hints, recovered VHD and guest, reports and manifests matched")
        compare_cases(root, path, body_host, footer_host, live_host, guest, footer, args.rust)
        if args.repeats:
            samples = {mode: [] for mode in modes}
            for i in range(args.repeats):
                for mode in modes if i % 2 == 0 else reversed(modes):
                    elapsed, output = recover(root, path, footer_host, guest, footer, mode, **options)
                    assert output == observed[0]
                    samples[mode].append(round(elapsed, 4))
            medians = {mode: statistics.median(samples[mode]) for mode in modes}
            print(medians, "ms")
            if args.output:
                result = dict(platform=platform.platform(), python=platform.python_version(), repeats=args.repeats,
                              host_bytes=path.stat().st_size, guest_bytes=len(guest),
                              median_ms=medians, samples_ms=samples)
                args.output.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
