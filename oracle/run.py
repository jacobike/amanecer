"""Compare supported Rust image operations and media bytes with the Python reference."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import zipfile
import zlib

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests" / "gen"))

from amanecer.core.image import Image  # noqa: E402
from diffgen import cmd_vhddiff, cmd_vhdxlog, with_crc, write_vhdx  # noqa: E402
from types import SimpleNamespace  # noqa: E402


def case_images(directory):
    root = Path(directory)
    raw = root / "raw-café-😀.img"
    data = bytes(range(256)) * 4
    raw.write_bytes(data)
    empty = root / "empty.img"
    empty.touch()
    for index, segment in enumerate((data[:500], b"", data[500:]), start=1):
        (root / f"split.{index:03}").write_bytes(segment)
    (root / "alpha.aa").write_bytes(data[:17])
    (root / "alpha.ab").write_bytes(data[17:])
    footer = bytearray(512)
    footer[:8] = b"conectix"
    struct.pack_into(">Q", footer, 16, 2**64 - 1)
    struct.pack_into(">QII", footer, 48, len(data), 0, 2)
    struct.pack_into(">I", footer, 64, ~sum(footer) & 0xffffffff)
    vhd = root / "fixed.vhd"
    vhd.write_bytes(data + footer)
    vdi = root / "sparse.vdi"
    header = bytearray(1024)
    struct.pack_into("<IIII", header, 0x40, 0xBEDA107F, 0x10001, 384, 1)
    struct.pack_into("<II", header, 0x154, 512, 1024)
    struct.pack_into("<QIIII", header, 0x170, 1536, 512, 0, 3, 2)
    struct.pack_into("<III", header, 512, 1, 0xffffffff, 0)
    vdi.write_bytes(header + data)
    vhdx = root / "dynamic.vhdx"
    write_vhdx(vhdx, 4 << 20, 1 << 20, {0: (data, None), 2: (data[::-1], None)})
    dirty = root / "dirty.vhdx"
    original = bytearray(4 << 20)
    original[:len(data)] = data
    original[2 << 20:(2 << 20) + len(data)] = data[::-1]
    old_log_data = root / "before-log.raw"
    old_log_data.write_bytes(original)
    original[:4096] = bytes(4096)
    original[1 << 20:(1 << 20) + len(data)] = data
    original[(2 << 20) + 4096:(2 << 20) + 4096 + len(data)] = data
    new_log_data = root / "after-log.raw"
    new_log_data.write_bytes(original)
    cmd_vhdxlog(SimpleNamespace(inp=vhdx, old=old_log_data, new=new_log_data, out=dirty, seed=1))
    wrapped = root / "dirty-wrapped.vhdx"
    f = bytearray(dirty.read_bytes())
    log_offset = 1 << 20
    length, = struct.unpack_from("<I", f, log_offset + 8)
    entry = f[log_offset:log_offset + length]
    tail = (1 << 20) - 4096
    struct.pack_into("<I", entry, 12, tail)
    entry = with_crc(entry)
    f[log_offset:log_offset + (1 << 20)] = bytes(1 << 20)
    f[log_offset + tail:log_offset + (1 << 20)] = entry[:4096]
    f[log_offset:log_offset + length - 4096] = entry[4096:]
    wrapped.write_bytes(f)
    dynamic_vhd = root / "dynamic.vhd"
    footer[:8] = b"conectix"
    struct.pack_into(">Q", footer, 16, 512)
    struct.pack_into(">QII", footer, 48, 4 << 20, 0, 3)
    struct.pack_into(">I", footer, 64, 0)
    struct.pack_into(">I", footer, 64, ~sum(footer) & 0xffffffff)
    descriptor = bytearray(1024)
    descriptor[:8] = b"cxsparse"
    struct.pack_into(">QIII", descriptor, 16, 1536, 0x10000, 2, 2 << 20)
    struct.pack_into(">I", descriptor, 36, ~sum(descriptor) & 0xffffffff)
    table = struct.pack(">II", 4, 0xffffffff).ljust(512, b"\xff")
    payload = data.ljust(2 << 20, b"\0")
    dynamic_vhd.write_bytes(footer + descriptor + table + bytes(512) + payload + footer)
    child_vhd = root / "child.vhd"
    parent_raw = root / "parent.raw"
    parent_data = bytes([0x43]) * (4 << 20)
    parent_raw.write_bytes(parent_data)
    updated_raw = root / "updated.raw"
    updated = bytearray(parent_data)
    updated[512:1024] = bytes(512)
    updated[1536:2560] = data
    updated_raw.write_bytes(updated)
    cmd_vhddiff(SimpleNamespace(parent=dynamic_vhd, old=parent_raw, new=updated_raw,
                               out=child_vhd, seed=1, fill_absent=True))
    child_vhdx = root / "child.avhdx"
    write_vhdx(child_vhdx, 4 << 20, 1 << 20,
               {0: (updated[:1 << 20], [(512, 1024), (1536, 2560)]),
                2: (data[::-1], None)},
               has_parent=True, locator={"relative_path": ".\\dynamic.vhdx"})
    qcow2 = root / "sparse.qcow2"
    cluster = 4096
    sparse = bytearray(6 * cluster)
    struct.pack_into(">4sIQIIQIIQQIIQ", sparse, 0, b"QFI\xfb", 3, 0, 0, 12,
                     3 * cluster, 0, 1, 3 * cluster, cluster, 1, 0, 0)
    struct.pack_into(">II", sparse, 96, 4, 104)
    struct.pack_into(">Q", sparse, cluster, 2 * cluster)
    struct.pack_into(">6H", sparse, 2 * cluster, *([1] * 6))
    struct.pack_into(">Q", sparse, 3 * cluster, (1 << 63) | (4 * cluster))
    struct.pack_into(">3Q", sparse, 4 * cluster, (1 << 63) | (5 * cluster), 0, 1)
    sparse[5 * cluster:5 * cluster + len(data)] = data
    qcow2.write_bytes(sparse)
    compressed_qcow2 = root / "compressed.qcow2"
    compressor = zlib.compressobj(wbits=-12)
    compressed = compressor.compress(data.ljust(cluster, b"\0")) + compressor.flush()
    shift = 62 - (12 - 8)
    sectors = (len(compressed) + 511) // 512
    struct.pack_into(">Q", sparse, 4 * cluster + 8,
                     (1 << 62) | ((sectors - 1) << shift) | (6 * cluster))
    struct.pack_into(">H", sparse, 2 * cluster + 12, 1)
    compressed_qcow2.write_bytes(sparse + compressed.ljust(sectors * 512, b"\0"))
    from amanecer.containers.common import codec
    if codec.HAVE_ZSTD:
        try:
            from compression.zstd import compress as zstd_compress
        except ImportError:
            from zstandard import compress as zstd_compress
        zstd_qcow2 = root / "compressed-zstd.qcow2"
        decoded = data.ljust(cluster, b"\0")
        first = zstd_compress(decoded)
        # A cluster can contain multiple frames. Pack the second cluster at an
        # unaligned host offset inside the first one's final sector.
        last = zstd_compress(decoded[::-1][:2048]) + zstd_compress(decoded[::-1][2048:])
        assert codec.inflate(last, "zstd", cluster, exact=True) == decoded[::-1]
        struct.pack_into(">Q", sparse, 72, 8)
        struct.pack_into(">I", sparse, 100, 112)
        sparse[104] = 1
        start = 6 * cluster
        for index, blob in enumerate((first, last), 1):
            sectors = (start % 512 + len(blob) + 511) // 512
            struct.pack_into(">Q", sparse, 4 * cluster + index * 8,
                             (1 << 62) | ((sectors - 1) << shift) | start)
            start += len(blob)
        zstd_qcow2.write_bytes(sparse + (first + last).ljust((start - len(sparse) + 511) // 512 * 512, b"\0"))
        yield zstd_qcow2
        with Image(str(zstd_qcow2)) as img:
            assert img.read(0, img.size) == decoded * 2 + decoded[::-1]
    extended_qcow2 = root / "extended.qcow2"
    cluster = 1 << 14
    sparse = bytearray(6 * cluster)
    struct.pack_into(">4sIQIIQIIQQIIQ", sparse, 0, b"QFI\xfb", 3, 0, 0, 14,
                     2 * cluster, 0, 1, 3 * cluster, cluster, 1, 0, 0)
    struct.pack_into(">Q", sparse, 72, 16)
    struct.pack_into(">II", sparse, 96, 4, 104)
    struct.pack_into(">Q", sparse, cluster, 2 * cluster)
    struct.pack_into(">6H", sparse, 2 * cluster, *([1] * 6))
    struct.pack_into(">Q", sparse, 3 * cluster, (1 << 63) | (4 * cluster))
    struct.pack_into(">2Q", sparse, 4 * cluster,
                     (1 << 63) | (5 * cluster), (1 << 33) | (1 << 2) | 1)
    sparse[5 * cluster:6 * cluster] = data * (cluster // len(data))
    extended_qcow2.write_bytes(sparse[:5 * cluster + 3 * (cluster // 32)])
    vmdk = root / "sparse.vmdk"
    sparse = bytearray(16 * 512)
    struct.pack_into("<4sIIQQQQIQQQ", sparse, 0, b"KDMV", 1, 1, 24, 8, 1, 1, 128, 0, 2, 8)
    sparse[73:77] = b"\n \r\n"
    desc = b'# Disk DescriptorFile\nparentCID=ffffffff\ncreateType="monolithicSparse"\n'
    sparse[512:512 + len(desc)] = desc
    struct.pack_into("<I", sparse, 1024, 3)
    struct.pack_into("<III", sparse, 1536, 0, 8, 0)
    sparse[4096:4096 + len(data)] = data
    vmdk.write_bytes(sparse)
    stream_vmdk = root / "stream.vmdk"
    stream = bytearray(sparse[:1024])
    struct.pack_into("<I", stream, 8, (1 << 16) | (1 << 17) | 1)
    struct.pack_into("<QQ", stream, 56, (1 << 64) - 1, 2)
    struct.pack_into("<H", stream, 77, 1)
    marker = zlib.compress(data.ljust(4096, b"\0"))
    item = struct.pack("<QI", 8, len(marker)) + marker
    stream_vmdk.write_bytes(stream + item.ljust(512, b"\0") + bytes(512))
    vmdk_set = root / "extent set.vmdk"
    (root / "first file.flat").write_bytes(bytes(512) + data)
    vmdk_set.write_text('# Disk DescriptorFile\nversion=1\nparentCID=ffffffff\n'
                        'createType="twoGbMaxExtentFlat"\nRW 2 FLAT "first file.flat" 1\n'
                        'RW 24 SPARSE "sparse.vmdk"\nRW 3 ZERO\n', encoding="utf-8")
    fixtures = ROOT / "tests" / "fixtures"
    for path in (raw, empty, root / "split.001", root / "alpha.aa", vhd, dynamic_vhd, child_vhd, vhdx,
                 child_vhdx, dirty, wrapped, vdi, qcow2, compressed_qcow2, extended_qcow2,
                 vmdk, stream_vmdk, vmdk_set,
                 fixtures / "fx.E01", fixtures / "fx2.Ex01", *sorted(fixtures.glob("*.aff4"))):
        yield path


def command_pair(python, rust, command, env, expected_code=0):
    args = [*command, "--json"]
    outcomes = [
        subprocess.run([*prefix, *args], cwd=ROOT, env=env, capture_output=True, timeout=30)
        for prefix in ([python, "-m", "amanecer"], [str(rust)])
    ]
    for outcome in outcomes:
        assert outcome.returncode == expected_code, outcome.stderr.decode(errors="replace") or outcome.stdout
        assert json.loads(outcome.stdout)["ok"] == (expected_code == 0), outcome.stdout
        if expected_code != 3:
            assert not outcome.stderr, outcome.stderr.decode(errors="replace")
    assert outcomes[0].stderr == outcomes[1].stderr, [outcome.stderr for outcome in outcomes]
    expected, actual = (outcome.stdout for outcome in outcomes)
    # The Python reference and the Rust executable report their own package versions.
    version = rb'("amanecer_version": )"[^"]+"'
    actual = re.sub(version, lambda match: match[1] + b'"implementation-version"', actual, count=1)
    expected = re.sub(version, lambda match: match[1] + b'"implementation-version"', expected, count=1)
    assert actual == expected, (command, expected, actual)


def manifests(python, rust, directory, env):
    destination = Path(directory) / "converted.raw"
    evidence = Path(directory) / "raw-café-😀.img"
    subprocess.run([python, "-m", "amanecer", "image", "convert", str(evidence), str(destination),
                    "--extra-hashes", "--no-run-summary"],
                   check=True, cwd=ROOT, env=env, capture_output=True, timeout=30)
    manifest = destination.with_name(destination.name + ".amanecer-run.json")
    command = ["verify-output", str(manifest)]
    command_pair(python, rust, command, env)
    destination.write_bytes(b"updated")
    command_pair(python, rust, command, env, expected_code=1)

    source = Path(directory) / "text.txt"
    source.write_text("Meeting minutes and action items.\n" * 200, encoding="utf-8")
    output = Path(directory) / "salvaged"
    salvaged = subprocess.run([python, "-m", "amanecer", "salvage", str(source), "-o", str(output),
                               "--format", "text", "--extra-hashes"],
                              cwd=ROOT, env=env, capture_output=True, timeout=30)
    assert salvaged.returncode == 0, salvaged.stderr.decode(errors="replace")
    command = ["verify-output", str(output)]
    command_pair(python, rust, command, env)
    manifest = json.loads((output / "amanecer-run.json").read_bytes())
    files = manifest["deterministic"]["outputs"]
    assert files
    (output / files[0]["path"]).unlink()
    (output / "unlisted.txt").write_text("extra output", encoding="utf-8")
    command_pair(python, rust, command, env, expected_code=1)
    print("verify-output: clean, modified, missing and extra outputs match")


def conversions(python, rust, directory, env):
    root = Path(directory)
    evidence = root / "raw-café-😀.img"
    output = root / "rust-output.raw"
    log = root / "conversion.json"
    summary = root / "conversion.txt"
    argv = ["image", "convert", str(evidence), str(output), "--log", str(log), "--extra-hashes", "--json"]
    results = []
    for prefix in ([python, "-m", "amanecer"], [str(rust)]):
        converted = subprocess.run([*prefix, *argv], check=True, cwd=ROOT, env=env, capture_output=True)
        envelope = json.loads(converted.stdout)
        assert output.read_bytes() == evidence.read_bytes()
        assert summary.is_file()
        command_pair(python, rust, ["verify-output", str(log)], env)
        log_doc = json.loads(log.read_bytes())
        assert envelope["manifest"]["deterministic_sha256"] == log_doc["deterministic_sha256"]
        deterministic = log_doc["deterministic"]
        del deterministic["software"]
        results.append((envelope["result"], deterministic))
        for path in (summary, log, output):
            path.unlink()
    assert results[0] == results[1], results
    for collision in (evidence, log, summary):
        old = evidence.read_bytes()
        output_for_call = collision if collision == evidence else output
        if collision != evidence:
            collision.write_bytes(old)
        args = ["image", "convert", str(evidence), str(output_for_call), "--log", str(log)]
        result = subprocess.run([str(rust), *args], cwd=ROOT, env=env, capture_output=True)
        assert result.returncode == 2 and not output.exists(), result
        assert collision.read_bytes() == old
        if collision != evidence:
            collision.unlink()
            assert not (log if collision == summary else summary).exists()
    print("image convert: output bytes and deterministic records match, destinations remain exclusive")

def damaged_acquisitions(directory):
    """Acquisition files with one damaged structure that both readers pass over."""
    root = Path(directory)
    fixtures = ROOT / "tests" / "fixtures"
    e01 = bytearray((fixtures / "fx.E01").read_bytes())
    offset = 13
    while True:
        kind = bytes(e01[offset:offset + 16]).rstrip(b"\0")
        following, = struct.unpack_from("<Q", e01, offset + 16)
        if kind == b"table":
            # a section size too small for the entries its table counts
            struct.pack_into("<Q", e01, offset + 24, 100)
            struct.pack_into("<I", e01, offset + 72, zlib.adler32(bytes(e01[offset:offset + 72])))
            break
        assert kind not in (b"next", b"done") and following > offset
        offset = following
    path = root / "short-table.E01"
    path.write_bytes(e01)
    yield path
    path = root / "damaged-statement.aff4"
    with zipfile.ZipFile(fixtures / "py_lz4.aff4") as source, zipfile.ZipFile(path, "w") as target:
        target.comment = source.comment
        for item in source.infolist():
            data = source.read(item)
            if item.filename == "information.turtle":
                data += b'\n<aff4://damaged/statement> aff4:size "12 ;\n'
            target.writestr(item, data)
    yield path


def compare_media(reader, path):
    digest = hashlib.sha256()
    with Image(str(path)) as image:
        for offset in range(0, image.size, 65536):
            digest.update(image.read(offset, min(65536, image.size - offset)))
    rust = subprocess.run([str(reader), str(path)], capture_output=True, check=True, timeout=30)
    assert hashlib.sha256(rust.stdout).digest() == digest.digest(), path.name
    if path.name in ("dirty.vhdx", "dirty-wrapped.vhdx"):
        assert rust.stdout == path.with_name("after-log.raw").read_bytes()


def partition_images(directory):
    root = Path(directory)
    ntfs = bytearray(512)
    ntfs[3:11] = b"NTFS    "
    struct.pack_into("<HB", ntfs, 11, 512, 1)
    ntfs[64] = 246
    ntfs[68] = 246
    ntfs[510:512] = b"\x55\xaa"
    mbr = bytearray(16 << 10)
    mbr[510:512] = b"\x55\xaa"
    mbr[450] = 7
    struct.pack_into("<II", mbr, 454, 8, 8)
    mbr[4096:4608] = ntfs
    path = root / "mbr.img"
    path.write_bytes(mbr)
    yield path
    gpt = bytearray(32 << 10)
    gpt[:512] = mbr[:512]
    gpt[450] = 0xee
    gpt[512:520] = b"EFI PART"
    struct.pack_into("<Q", gpt, 544, 63)
    struct.pack_into("<QII", gpt, 584, 2, 4, 128)
    gpt[1024:1040] = bytes.fromhex("af3dc60f838472478e793d69d8477de4")
    struct.pack_into("<QQ", gpt, 1056, 8, 19)
    name = "Données".encode("utf-16-le")
    gpt[1080:1080 + len(name)] = name
    gpt[5176:5178] = b"\x53\xef"
    path = root / "gpt.img"
    path.write_bytes(gpt)
    yield path


def main():
    # Test file names include characters outside the Windows console code page.
    sys.stdout.reconfigure(encoding="utf-8", errors="backslashreplace")
    parser = argparse.ArgumentParser(description=__doc__)
    suffix = ".exe" if os.name == "nt" else ""
    cli = parser.add_mutually_exclusive_group()
    cli.add_argument("--rust", type=Path, default=ROOT / f"rust/target/debug/amanecer{suffix}")
    cli.add_argument("--installed", action="store_true", help="test the amanecer executable on PATH")
    parser.add_argument("--reader", type=Path, default=ROOT / f"rust/target/debug/examples/read_media{suffix}")
    args = parser.parse_args()
    if args.installed:
        binary = shutil.which("amanecer")
        if binary is None:
            parser.error("no installed amanecer executable found on PATH")
        args.rust = Path(binary)
        with open(binary, "rb") as stream:
            if stream.read(2) == b"#!":
                parser.error("installed amanecer is a Python entry-point script, not the Rust executable")
    env = dict(os.environ, AMANECER_IMPL="python", AMANECER_NATIVE="0")
    with tempfile.TemporaryDirectory(prefix="amanecer-oracle-") as directory:
        for path in case_images(directory):
            for operation in ("info", "verify"):
                command_pair(sys.executable, args.rust.resolve(), ["image", operation, str(path)], env)
            compare_media(args.reader.resolve(), path)
            command_pair(sys.executable, args.rust.resolve(), ["probe", str(path), "--quick"], env,
                         expected_code=3 if path.name == "empty.img" else 0)
            print(f"{path.name}: info, verify and media match")
        for path in damaged_acquisitions(directory):
            command_pair(sys.executable, args.rust.resolve(), ["image", "info", str(path)], env)
            compare_media(args.reader.resolve(), path)
            print(f"{path.name}: info and media match")
        for path in partition_images(directory):
            command_pair(sys.executable, args.rust.resolve(), ["probe", str(path), "--quick"], env)
            print(f"{path.name}: partition and file system discovery match")
        manifests(sys.executable, args.rust.resolve(), directory, env)
        conversions(sys.executable, args.rust.resolve(), directory, env)
        for options in ([], ["--tier", "adapter"], ["--format", "fs/ntfs", "--operation", "carve"]):
            command_pair(sys.executable, args.rust.resolve(), ["tools", "list", *options], env)
        print("tools list: full and filtered catalogue match")


if __name__ == "__main__":
    try:
        main()
    except subprocess.CalledProcessError as error:
        # The captured output of the failed command is the only record of why it failed.
        for stream in (error.stdout, error.stderr):
            print((stream or b"").decode(errors="replace"), file=sys.stderr)
        raise
