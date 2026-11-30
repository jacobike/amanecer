"""Compare standalone container anchor scans with the Python CLI."""

import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import platform
import statistics
import struct
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
MIB = 1 << 20
KIB = 1 << 10
sys.path.insert(0, str(ROOT / "tests" / "gen"))

from diffgen import G, vhdx_header, write_vhdx


def line(format, offset, description):
    return f"{format:6s} {offset:#014x} ({offset / MIB:10.3f} MiB)  {description}"


def checksum(data, offset):
    struct.pack_into(">I", data, offset, ~(sum(data) - sum(data[offset:offset + 4])) & 0xffffffff)


def footer(kind, size, creator):
    data = bytearray(512)
    data[:8] = b"conectix"
    struct.pack_into(">Q", data, 16, 0xffffffffffffffff if kind == 2 else 512)
    data[28:32] = creator
    struct.pack_into(">QI", data, 48, size, 0)
    struct.pack_into(">I", data, 60, kind)
    checksum(data, 64)
    return data


def vhd_header(entries, block):
    data = bytearray(1024)
    data[:8] = b"cxsparse"
    struct.pack_into(">QI", data, 8, 0xffffffffffffffff, 0)
    struct.pack_into(">QIII", data, 16, 1536, 0x10000, entries, block)
    checksum(data, 36)
    return data


def vdi(kind, count, allocated):
    data = bytearray(512)
    struct.pack_into("<IIII", data, 0x40, 0xBEDA107F, 0x10001, 384, kind)
    struct.pack_into("<II", data, 0x154, 512, 1024)
    struct.pack_into("<QIIII", data, 0x170, count * MIB, MIB, 0, count, allocated)
    return data


def vhdx_cases(root):
    path = root / "generated.vhdx"
    linkage = "{12345678-1234-1234-1234-123456789abc}"
    write_vhdx(path, 8 * MIB, 2 * MIB, {}, has_parent=True, locator={"parent_linkage": linkage})
    data = bytearray(path.read_bytes())
    creator = "VHDX café\u200b 🗂"
    text = creator.encode("utf-16-le")
    data[8:520] = text.ljust(512, b"\0")
    data[64 * KIB + 4] ^= 1
    data[128 * KIB:132 * KIB] = vhdx_header(22, G(int=31), G(int=42), G(int=44))
    data[192 * KIB + 4] ^= 1
    yield 34 * MIB, data, (f"differencing (checkpoint) parent={linkage} creator={creator!r} block=2097152 "
                           "virtual=8 MiB; log is not empty (unreplayed writes may be missing)")
    write_vhdx(path, 10 * MIB, MIB, {})
    data = bytearray(path.read_bytes())
    yield 50 * MIB, data[:140 * KIB], ("creator='amanecer test generator' block=0 virtual=0 MiB; "
                                       "region table failed its CRC-32C check")
    data[:132 * KIB] = bytes(132 * KIB)
    parameters = 2 * MIB + 32 + 3 * 32
    logical, = struct.unpack_from("<I", data, parameters + 16)
    struct.pack_into("<I", data, 2 * MIB + logical, 999)
    yield 42 * MIB, data, ("creator='' block=1048576 virtual=10 MiB; no header passed its CRC-32C check; "
                           "implausible logical sector size 999 (512 assumed)")


def qcow2_cases():
    data = bytearray(12 * KIB)
    backing = "père'\u2028base.qcow2"
    filename = backing.encode()
    struct.pack_into(">4sIQIIQIIQQIIQ", data, 0, b"QFI\xfb", 3, 128, len(filename), 12,
                     16 * MIB, 2, 16, 4096, 0, 0, 6, 8192)
    struct.pack_into(">Q", data, 72, 1 << 4)
    struct.pack_into(">II", data, 96, 4, 104)
    data[128:128 + len(filename)] = filename
    names = ["pre-é", "name\n  \n Warning: snapshot text\rnew line", "三", "fourth", "fifth (counted but omitted)"]
    pos = 8192
    for i, name in enumerate(names, 1):
        filename = name.encode()
        struct.pack_into(">QIHHIIQII", data, pos, 4096, 16, 1, len(filename), 0, 0, 0, 0, 8)
        data[pos + 48:pos + 49 + len(filename)] = str(i).encode() + filename
        pos += (49 + len(filename) + 7) // 8 * 8
    struct.pack_into(">Q", data, pos, 9999)
    yield 55 * MIB, data, (f"v3 cluster=4096 virtual=16 MiB extended-L2 backing={backing!r} encrypted=luks "
                           f"snapshots=5 ({', '.join(names[:4])})")
    for i, kind in enumerate(("aes", "?")):
        data = bytearray(4096)
        struct.pack_into(">4sIQIIQIIQQIIQ", data, 0, b"QFI\xfb", 2, 0, 0, 12,
                         2 * MIB, 1 if kind == "aes" else 99, 1, 4096, 0, 0, 0, 0)
        yield (68 + 3 * i) * MIB, data, f"v2 cluster=4096 virtual=2 MiB encrypted={kind}"


def vmdk_header(flags, gd, *, grain=128):
    data = bytearray(512)
    struct.pack_into("<4sIIQQQQIQQQ", data, 0, b"KDMV", 3, flags, 8192, grain, 1, 1, 512, 0, gd, 128)
    return data


def resident_descriptor(descriptor, record_offset):
    data = bytearray(1024)
    data[:4] = b"FILE"
    struct.pack_into("<HH", data, 4, 48, 3)
    data[48:50] = b"!R"
    data[record_offset:record_offset + len(descriptor)] = descriptor
    for i in range(1, 3):
        trail = i * 512 - 2
        data[48 + i * 2:50 + i * 2] = data[trail:trail + 2]
        data[trail:trail + 2] = b"!R"
    return data


def fixture(root):
    path = root / "anchors.raw"
    dynamic, differencing = 16 * MIB - 512, 19 * MIB
    fixed, damaged, fallback = 10 * MIB, 3 * MIB, 8 * MIB
    fixed_creator, differencing_creator = b"Q'\xe9\xa0", b"d'\"f"
    vdi_offsets = (5120, 12 * MIB, 18 * MIB, 31 * MIB)
    vmdk_sparse, vmdk_stream = 24 * MIB, 25 * MIB
    standalone, resident, boundary = 29 * MIB + 17, 32 * MIB + 480, 64 * MIB - 12
    descriptor = ('# Disk DescriptorFile\ncreateType="twoGbMaxExtentFlat"\nparentCID=ABCDEF12\n'
                  'RW ٤٠٩٦ FLAT "stored \"space\".img" 0\n'  # invalid extent with embedded quotes
                  'RW ٤٠٩٦ FLAT "stored space.img" 0\nNOACCESS 2048 ZERO\n').encode() + b"\0"
    vhdx_data = sorted(vhdx_cases(root))
    qcow2_data = list(qcow2_cases())
    with path.open("wb") as out:
        out.truncate(128 * MIB)

        def put(offset, data):
            out.seek(offset)
            out.write(data)

        put(fixed, footer(2, 6 * MIB, fixed_creator))
        put(dynamic, footer(3, 7 * MIB, b"dyn!"))
        put(dynamic + 512, vhd_header(4, 2 * MIB))
        put(differencing, footer(4, 1 * MIB, differencing_creator))
        damaged_sum = vhd_header(1, MIB)
        damaged_sum[36] ^= 1
        put(differencing + 512, damaged_sum)
        put(damaged, b"invalid footer")
        put(damaged + 512, vhd_header(3, MIB))
        # An earlier matching end footer must lose to the later matching one.
        put(2 * MIB, footer(3, 3 * MIB, b"prev"))
        put(fallback - 1024, footer(3, 9 * MIB, b"skip"))
        put(fallback, footer(3, 3 * MIB, b"last"))
        wrong_checksum = footer(2, 5 * MIB, b"bad!")
        wrong_checksum[65] ^= 1
        put(512, wrong_checksum)
        put(513 + 12 * 512, footer(2, 5 * MIB, b"algn"))
        for index, offset in enumerate(vdi_offsets):
            put(offset, vdi(index + 1, index + 3, index + 2))
        put(21 * MIB + 1, vdi(1, 5, 5))
        put(22 * MIB, vdi(0, 6, 3))
        invalid = vdi(1, 2, 3)
        struct.pack_into("<Q", invalid, 0x170, 3 * MIB)
        put(23 * MIB, invalid)
        for start, data, _ in (*vhdx_data, *qcow2_data):
            put(start, data)
        put(vmdk_sparse, vmdk_header(0, 2))
        put(vmdk_sparse + 512, b'# Disk DescriptorFile\nRW 4096 FLAT "embedded.img" 0\n\0')
        put(vmdk_stream - 512 + 257, b"ustar")
        put(vmdk_stream, vmdk_header(1 << 16, 0xffffffffffffffff))
        put(26 * MIB, vmdk_header(0, 2, grain=0))
        put(standalone, descriptor)
        put(standalone + 4096, descriptor)
        put(30 * MIB, b'# Disk DescriptorFile\ncreateType="monolithicSparse"\nRW 2048 SPARSE "dup.vmdk"\n\0')
        put(32 * MIB, resident_descriptor(b'# Disk DescriptorFile\nRW 4096 FLAT "resident.img" 0\n\0', 480))
        put(boundary, b'# Disk DescriptorFile\ncreateType="vmfsThin"\nRDONLY 4096 VMFS "boundary.img"\n\0')

    return path, {
        "vhdx": [line("vhdx", start, summary) for start, _, summary in vhdx_data],
        "vhd": [line("vhd", fixed, f"fixed (footer) creator={fixed_creator.decode('latin-1')!r} virtual=6 MiB"),
                line("vhd", dynamic, "dynamic creator='dyn!' block=2097152 virtual=7 MiB"),
                line("vhd", differencing, f"differencing creator={differencing_creator.decode('latin-1')!r} "
                     "block=1048576 virtual=1 MiB"),
                line("vhd", damaged, "dynamic (footer copy at offset 0 damaged; end footer at host 8.000 MiB) "
                     "block=1048576 virtual=3 MiB")],
        "vmdk": [line("vmdk", vmdk_sparse, "sparse v3 grain=65536 virtual=4 MiB"),
                 line("vmdk", vmdk_stream, "stream-optimized (tables at end) in a tar/OVA archive v3 grain=65536 "
                      "virtual=4 MiB"),
                 line("vmdk", standalone, "descriptor createType=twoGbMaxExtentFlat extents=2 (FLAT/ZERO) "
                      "virtual=3 MiB parentCID=abcdef12"),
                 line("vmdk", resident, "descriptor createType=? extents=1 (FLAT) virtual=2 MiB"),
                 line("vmdk", boundary, "descriptor createType=vmfsThin extents=1 (VMFS) virtual=2 MiB")],
        "qcow2": [ln for start, _, summary in qcow2_data for ln in line("qcow2", start, summary).splitlines() if ln.strip()],
        "vdi": [line("vdi", off, f"{kind} block=1048576 virtual={i + 3} MiB allocated={i + 2}/{i + 3}")
                for i, (off, kind) in enumerate(zip(vdi_offsets, ("dynamic", "fixed", "undo", "differencing")))],
    }


def client_fixture(root):
    _, data, summary = next(qcow2_cases())
    path = root / "client-scan.raw"
    path.write_bytes(data)
    text = line("qcow2", 0, summary) + "\n"
    lines = [row for row in text.splitlines() if row.strip()]
    raw = text.encode("utf-8")
    return path, {"lines": lines}, {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def compare_case(launchers, root):
    path, expected, stdout = client_fixture(root)
    empty = {"bytes": 0, "sha256": hashlib.sha256(b"").hexdigest()}
    for selected, code, lines, digest, warnings in (
        (None, 0, expected, stdout, ["Warning: snapshot text"]),
        ("vhd", 3, {"lines": []}, empty, []),
    ):
        results = {}
        for name in ("python", "rust"):
            launcher, _ = launchers[name]
            case = root / f"scan-case-{name}-{code}"
            args = dict(image=str(path), image_format="raw", no_hash_inputs=True)
            if selected is not None:
                args["format"] = selected
            proc = subprocess.run([*launcher, "call", "scan", json.dumps(args), "--case", str(case), "--json"],
                                  env=dict(os.environ, AMANECER_IMPL="python", AMANECER_NATIVE="0"),
                                  cwd=ROOT, capture_output=True, timeout=30)
            assert proc.returncode == int(code != 0), (name, proc.stdout, proc.stderr)
            response = json.loads(proc.stdout)["result"]
            assert response["result"] == lines and response["step"]["exit_code"] == code
            entry = json.loads((case / "amanecer-steps.jsonl").read_bytes())
            data = json.loads((case / entry["manifest"]).read_bytes())["deterministic"]
            assert data["stdout"] == digest and data["warnings"] == warnings
            data.pop("software")
            data["options"].pop("log")
            data["argv"] = [arg for arg in data["argv"] if not arg.startswith("--log=")]
            results[name] = (entry["result_sha256"], data)
        assert results["python"] == results["rust"], results
    print("case calls matched structured results and raw multiline stdout digests")


def compare_qemu(launchers, root, qemu_img, qemu_io):
    host = root / "qemu-host.raw"
    formats = ("vhdx", "vpc", "vmdk", "qcow2", "vdi")
    with host.open("wb") as writer:
        for index, format in enumerate(formats, 1):
            path = root / f"qemu.{format}"
            subprocess.run([qemu_img, "create", "-q", "-f", format, str(path), "8M"],
                           capture_output=True, check=True, timeout=30)
            if format == "qcow2":
                subprocess.run([qemu_io, "-f", format, "-c", "write -P 0x41 0 64k", str(path)],
                               capture_output=True, check=True, timeout=30)
                subprocess.run([qemu_img, "snapshot", "-c", "QEMU snapshot", str(path)],
                               capture_output=True, check=True, timeout=30)
            writer.seek(index * 12 * MIB)
            writer.write(path.read_bytes())
    reference = invoke(launchers["python"], host, None)[1]
    assert reference == invoke(launchers["rust"], host, None)[1]
    lines = reference[0]["result"]["lines"]
    assert [row.split()[0] for row in lines] == ["vhdx", "vhd", "vmdk", "qcow2", "vdi"]
    assert "snapshots=1 (QEMU snapshot)" in lines[3]
    print("mixed host with five QEMU-generated containers matched")


def invoke(launcher, path, format, *, expected=0, log=None, json_mode=True):
    command, native = launcher
    flags = ["scan", str(path), "--image-format", "raw", "--no-hash-inputs"]
    if format is not None:
        flags += ["--format", format]
    if log:
        flags += ["--log", str(log)]
    if json_mode:
        flags.append("--json")
    start = time.perf_counter()
    proc = subprocess.run([*command, *flags],
                          env=dict(os.environ, AMANECER_IMPL="python", AMANECER_NATIVE="1" if native else "0"),
                          cwd=ROOT, capture_output=True, timeout=120)
    ms = (time.perf_counter() - start) * 1000
    assert proc.returncode == expected, (flags, proc.returncode, proc.stdout, proc.stderr)
    if not json_mode:
        return ms, (proc.stdout, proc.stderr)
    result = json.loads(proc.stdout)
    assert result.pop("amanecer_version") and result["op"] == "scan"
    assert result["exit_code"] == expected and result["ok"] == (expected == 0)
    if log:
        manifest = json.loads(log.read_bytes())
        assert result["manifest"] == {"path": str(log), "deterministic_sha256": manifest["deterministic_sha256"],
                                      "output_root": None, "outputs": []}
        result["manifest"] = manifest["deterministic"]
        result["manifest"].pop("software")
        log.unlink()
        log.with_suffix(".txt").unlink()
    return ms, (result, proc.stderr)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rust", type=Path, required=True)
    parser.add_argument("--repeats", type=int, default=0)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--qemu-img")
    parser.add_argument("--qemu-io")
    args = parser.parse_args()
    if args.repeats < 0 or (args.output and not args.repeats):
        parser.error("--output requires a positive --repeats")
    if bool(args.qemu_img) != bool(args.qemu_io):
        parser.error("provide both QEMU tools or neither")
    python = [sys.executable, "-m", "amanecer"]
    launchers = {"python": (python, False), "rust": ([str(args.rust.resolve())], False)}
    if importlib.util.find_spec("amanecer_native") is not None:
        launchers["python_native"] = (python, True)
    results = []
    with tempfile.TemporaryDirectory(prefix="amanecer-scan-") as directory:
        root = Path(directory)
        path, truth = fixture(root)
        truth[None] = [line for lines in truth.values() for line in lines]
        for format, lines in truth.items():
            label = format or "all"
            reference = invoke(launchers["python"], path, format)[1]
            for engine, launcher in launchers.items():
                if engine != "python":
                    assert reference == invoke(launcher, path, format)[1]
            assert reference[0]["result"]["lines"] == lines, reference
            for flags in (dict(json_mode=False), dict(log=root / f"{label}.json")):
                assert invoke(launchers["python"], path, format, **flags)[1] == \
                    invoke(launchers["rust"], path, format, **flags)[1]
            print(f"{label}: matched expected anchors, text output and provenance")
            if args.repeats:
                samples = {engine: [] for engine in launchers}
                for i in range(args.repeats):
                    for engine in (launchers if i % 2 == 0 else reversed(launchers)):
                        ms, actual = invoke(launchers[engine], path, format)
                        assert actual == reference
                        samples[engine].append(round(ms, 4))
                medians = {engine: statistics.median(points) for engine, points in samples.items()}
                print(medians, "ms")
                results.append(dict(format=label, bytes=path.stat().st_size, median_ms=medians, samples_ms=samples))
        compare_case(launchers, root)
        if args.qemu_img:
            compare_qemu(launchers, root, args.qemu_img, args.qemu_io)
        blank = root / "empty-of-anchors.raw"
        blank.write_bytes(bytes(1024))
        log = root / "absent.json"
        assert invoke(launchers["python"], blank, "vhd", expected=3, log=log)[1] == \
            invoke(launchers["rust"], blank, "vhd", expected=3, log=log)[1]
        empty = root / "empty.raw"
        empty.touch()
        assert invoke(launchers["python"], empty, "vdi", expected=3)[1] == \
            invoke(launchers["rust"], empty, "vdi", expected=3)[1]
        assert invoke(launchers["python"], path, "unknown", expected=3)[1] == \
            invoke(launchers["rust"], path, "unknown", expected=3)[1]
    if args.output:
        data = dict(platform=platform.platform(), python=platform.python_version(), repeats=args.repeats,
                    workloads=results)
        args.output.write_text(json.dumps(data, indent=2) + "\n")


if __name__ == "__main__":
    main()
