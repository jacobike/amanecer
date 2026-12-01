"""Check recovered VMDK parent chains against Python and known guest bytes."""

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

from ntfs_mft import ROOT, file_outputs, fixture as ntfs_fixture
from recover_vdi_chain import same
from recover_vmdk import write_stream
from vmdk_views import GRAIN, write_sparse


def fixtures(root):
    a, b, c, d = (bytes([code]) * GRAIN for code in b"abcd")
    changed = b"M" * GRAIN
    top_data = b"T" * GRAIN
    zero = bytes(GRAIN)
    base = root / "base.vmdk"
    middle = root / "middle.vmdk"
    top = root / "top.vmdk"
    write_sparse(base, [a, b, c, d], "01234567")
    write_sparse(middle, [None, 0, changed, None], "89abcd01", ("01234567", base.name))
    write_sparse(top, [top_data, None, None, None], "89abcd02", ("89abcd01", middle.name))
    expected = top_data + zero + changed + d
    common = ["--image-format", "raw"]
    yield ("two supplied sparse parents", top,
           [*common, "--parent", str(base), "--parent", str(middle)], "chain-vmdk00_0", expected)
    yield ("missing parent", top, common, "chain-vmdk00_0", top_data + zero * 3)
    yield ("incomplete supplied chain", top, [*common, "--parent", str(middle), "--no-guest"],
           "chain-vmdk00_0", None)
    yield ("chain explicitly disabled", top, [*common, "--no-chain"], None, top_data + zero * 3)

    stacked = root / "same-host.raw"
    with stacked.open("wb") as host:
        for index, layer in enumerate((top, middle, base)):
            host.seek((index + 1) << 20)
            host.write(layer.read_bytes())
    yield ("parents recovered from the same host", stacked, [], "chain-vmdk00_100000", expected)

    # qemu-img writes CIDs without leading zeros; the parent here is also one grain larger
    short_base = root / "short-cid-base.vmdk"
    short_top = root / "short-cid-top.vmdk"
    write_sparse(short_base, [a, b, c, d, b"e" * GRAIN], "97186d5")
    write_sparse(short_top, [top_data, None, None, None], "af8ba551", ("97186D5", short_base.name))
    short_host = root / "short-cid-host.raw"
    with short_host.open("wb") as host:
        for index, layer in enumerate((short_top, short_base)):
            host.seek((index + 1) << 20)
            host.write(layer.read_bytes())
    yield ("seven-digit parent CID recovered from the same host", short_host, [], "chain-vmdk00_100000",
           top_data + b + c + d)

    compressed_base = root / "base-stream.vmdk"
    compressed_child = root / "child-stream.vmdk"
    stream_over_plain = root / "stream-over-plain.vmdk"
    write_stream(compressed_base, [a, b, c, d], True, "01234567")
    write_stream(compressed_child, [top_data, 0, None, None], False, "89abcd03",
                 ("01234567", compressed_base.name))
    write_stream(stream_over_plain, [None, None, changed, None], True, "89abcd04",
                 ("01234567", base.name))
    yield ("supplied footer stream parent", middle, [*common, "--parent", str(compressed_base)],
           "chain-vmdk00_0", a + zero + changed + d)
    yield ("header-table stream child with an explicit zero", compressed_child,
           [*common, "--parent", str(compressed_base)], "chain-vmdk00_0", top_data + zero + c + d)
    yield ("footer stream child over a sparse parent", stream_over_plain,
           [*common, "--parent", str(base), "--only", "0"], "chain-vmdk00_0", a + b + changed + d)
    yield ("stream child with a missing parent", compressed_child, common,
           "chain-vmdk00_0", top_data + zero * 3)
    yield ("stream chain disabled", compressed_child, [*common, "--no-chain"], None, top_data + zero * 3)
    stream_host = root / "stream-same-host.raw"
    header_base = root / "base-header-stream.vmdk"
    write_stream(header_base, [a, b, c, d], False, "01234567")
    with stream_host.open("wb") as host:
        for index, layer in enumerate((compressed_child, header_base)):
            host.seek((index + 1) << 20)
            host.write(layer.read_bytes())
    yield ("stream parent recovered on the same host", stream_host, [],
           "chain-vmdk00_100000", top_data + zero + c + d)

    for label, source in (("tables", header_base), ("markers", compressed_base)):
        partial = root / f"prefix-{label}.vmdk"
        partial.write_bytes(source.read_bytes()[:-512])
        yield (f"supplied stream parent without EOS ({label})", middle,
               [*common, "--parent", str(partial)], "chain-vmdk00_0", a + zero + changed + d)

    narrower = root / "narrow-stream.vmdk"
    half = GRAIN // 2
    write_stream(narrower, [None, b"N" * half] + [None] * 6, False, "89abcd05",
                 ("01234567", base.name), grain_size=half)
    yield ("stream child and sparse parent with different grain sizes", narrower,
           [*common, "--parent", str(base)], "chain-vmdk00_0", b"a" * half + b"N" * half + b + c + d)

    flat_desc = root / "flat-descriptor.vmdk"
    flat_desc.write_text('# Disk DescriptorFile\nversion=1\nCID=01234567\nparentCID=ffffffff\n'
                         'createType="monolithicFlat"\nRW 512 FLAT "flat.vmdk" 0\n',
                         encoding="utf-8")
    (root / "flat.vmdk").write_bytes(a + b + c + d)
    yield ("supplied flat descriptor parent", middle, [*common, "--parent", str(flat_desc)],
           "chain-vmdk00_0", a + zero + changed + d)

    desc = ('# Disk DescriptorFile\nversion=1\nCID=78901234\nparentCID=01234567\n'
            'createType="twoGbMaxExtentSparse"\nparentFileNameHint="base.vmdk"\n'
            'RW 256 SPARSE "first.vmdk"\nRW 128 ZERO\nRW 128 SPARSE "last.vmdk"\n').encode()
    first, last = (root / name for name in ("first.vmdk", "last.vmdk"))
    write_sparse(first, [None, changed], None)
    write_sparse(last, [None], None)
    child_set = root / "descriptor-child.raw"
    with child_set.open("wb") as host:
        for off, data in ((65536, desc), (1 << 20, first.read_bytes()), (2 << 20, last.read_bytes())):
            host.seek(off)
            host.write(data)
    yield ("recovered descriptor delta", child_set, ["--parent", str(base), "--only", "65536"],
           "chain-vmdk00_10000", a + changed + zero + d)

    ntfs, *_ = ntfs_fixture(root)
    guest = ntfs.read_bytes()
    ntfs_base = root / "ntfs-base.vmdk"
    ntfs_child = root / "ntfs-child.vmdk"
    grains = [guest[pos:pos + GRAIN] for pos in range(0, len(guest), GRAIN)]
    write_sparse(ntfs_base, [value if any(value) else None for value in grains], "abcdef12")
    write_sparse(ntfs_child, [None] * (len(grains) - 1) + [b"X" * GRAIN], "44444444",
                 ("abcdef12", ntfs_base.name))
    yield ("inherited NTFS", ntfs_child, [*common, "--parent", str(ntfs_base), "--extract", "--deleted", "--carve"],
           "chain-vmdk00_0", guest[:-GRAIN] + b"X" * GRAIN)


def invoke(root, launcher, image, extra):
    destination = root / "output"
    args = ["recover", str(image), "-o", str(destination), "--format", "vmdk",
            "--no-host-fs", "--no-headerless", "--capacity", "none", "--json", *extra]
    env = dict(os.environ, AMANECER_IMPL="python", AMANECER_NATIVE="1")
    start = time.perf_counter()
    process = subprocess.run([*launcher, *args], cwd=ROOT, env=env, capture_output=True, timeout=60)
    elapsed = (time.perf_counter() - start) * 1000
    assert process.returncode == 0, (process.stdout, process.stderr)
    envelope = json.loads(process.stdout)
    assert envelope["ok"]
    return elapsed, destination, envelope


def capture(root, launcher, image, extra, label, expected):
    elapsed, destination, envelope = invoke(root, launcher, image, extra)
    if label is not None:
        chain_path = destination / label / "chain.json"
        assert chain_path.is_file()
        if expected is not None:
            chain = json.loads(chain_path.read_bytes())
            assert chain["sha256_guest_raw"] == hashlib.sha256(expected).hexdigest()
        merged = destination / label / "guest.raw"
        if expected is None:
            assert not merged.exists()
        else:
            assert merged.read_bytes() == expected
    else:
        assert not list(destination.glob("chain-*"))
        guest, = destination.glob("vmdk*/guest.raw")
        assert guest.read_bytes() == expected
    manifest = json.loads((destination / "amanecer-run.json").read_bytes())["deterministic"]
    manifest.pop("software")
    hashes = file_outputs(destination)
    for record in manifest["outputs"]:
        if Path(record["path"]).name not in ("report.json", "chain.json"):
            continue
        payload = (destination / record["path"]).read_bytes()
        assert record["size"] == len(payload)
        assert record["sha256"] == hashlib.sha256(payload).hexdigest()
        report = json.loads(payload)
        assert report.pop("amanecer_version") == envelope["amanecer_version"]
        canonical = json.dumps(report, ensure_ascii=True, indent=2).encode()
        record.update(sha256=hashlib.sha256(canonical).hexdigest(), size=len(canonical))
        hashes[record["path"]] = record["sha256"]
    shutil.rmtree(destination)
    return elapsed, (envelope["result"], manifest, hashes)


def check_mismatch(root, launcher):
    wrong = root / "unrelated" / "middle.vmdk"
    wrong.parent.mkdir(exist_ok=True)
    write_sparse(wrong, [b"Q" * GRAIN] * 4, "99887766")
    _, destination, _ = invoke(root, launcher, root / "top.vmdk",
                               ["--image-format", "raw", "--parent", str(wrong)])
    chain = json.loads((destination / "chain-vmdk00_0" / "chain.json").read_bytes())
    assert len(chain["layers"]) == 1 and chain["bytes_in_no_layer"] == 3 * GRAIN
    assert (destination / "chain-vmdk00_0" / "guest.raw").read_bytes() == b"T" * GRAIN + bytes(3 * GRAIN)
    shutil.rmtree(destination)


def check_footer(root, launcher):
    image = root / "footer-same-host.raw"
    with image.open("wb") as host:
        for index, name in enumerate(("stream-over-plain.vmdk", "base-stream.vmdk")):
            host.seek((index + 1) << 20)
            host.write((root / name).read_bytes())
    _, destination, _ = invoke(root, launcher, image, [])
    chain = json.loads((destination / "chain-vmdk00_100000" / "chain.json").read_bytes())
    assert len(chain["layers"]) == 2
    assert (destination / "chain-vmdk00_100000" / "guest.raw").read_bytes() == (
        b"a" * GRAIN + b"b" * GRAIN + b"M" * GRAIN + b"d" * GRAIN
    )
    folders = sorted(path.name for path in destination.glob("vmdk*") if path.is_dir())
    assert folders == ["vmdk00_100000", "vmdk02_200000"], folders
    shutil.rmtree(destination)


def check_zero_only(root, launcher):
    child = root / "zero-only-stream.vmdk"
    base = root / "base.vmdk"
    write_stream(child, [0, None, None, None], False, "89abcd06", ("01234567", base.name))
    _, destination, _ = invoke(root, launcher, child, ["--image-format", "raw", "--parent", str(base)])
    chain = destination / "chain-vmdk00_0"
    assert json.loads((chain / "chain.json").read_bytes())["bytes_explicit_zero"] == GRAIN
    assert (chain / "guest.raw").read_bytes() == bytes(GRAIN) + b"b" * GRAIN + b"c" * GRAIN + b"d" * GRAIN
    shutil.rmtree(destination)


def check_damaged_parent(root, launcher):
    parent = root / "damaged-stream.vmdk"
    data = bytearray((root / "base-stream.vmdk").read_bytes())
    data[GRAIN + 12] ^= 0xFF
    parent.write_bytes(data)
    destination = root / "damaged-output"
    process = subprocess.run([
        *launcher, "recover", str(root / "middle.vmdk"), "-o", str(destination),
        "--format", "vmdk", "--image-format", "raw", "--no-host-fs",
        "--no-headerless", "--capacity", "none", "--json", "--parent", str(parent),
    ], cwd=ROOT, capture_output=True, timeout=60)
    result = json.loads(process.stdout)
    assert process.returncode != 0 and "unverified grain" in result["error"]["message"], (result, process.stderr)
    assert not destination.exists(), result


def check_partial_child(root, launcher):
    parent = root / "partial-parent.vmdk"
    write_sparse(parent, [b"P" * GRAIN, b"Q" * GRAIN, b"R" * GRAIN], "123456ab")
    for footer in (False, True):
        child = root / "partial-child.vmdk"
        write_stream(child, [b"A" * GRAIN, b"B" * GRAIN, None], footer, "123456ac",
                     ("123456ab", parent.name))
        child.write_bytes(child.read_bytes()[:GRAIN + 512 + 16])
        _, destination, _ = invoke(root, launcher, child, ["--image-format", "raw", "--parent", str(parent)])
        path = destination / "chain-vmdk00_0"
        expected = b"A" * GRAIN + bytes(GRAIN) + (bytes(GRAIN) if footer else b"R" * GRAIN)
        assert (path / "guest.raw").read_bytes() == expected
        report = json.loads((path / "chain.json").read_bytes())
        assert report["bytes_in_no_layer"] == GRAIN * (2 if footer else 1)
        assert any("parent data withheld" in note for note in report["notes"]), report["notes"]
        shutil.rmtree(destination)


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
    with tempfile.TemporaryDirectory(prefix="amanecer-vmdk-chain-") as folder:
        root = Path(folder)
        for name, *workload in fixtures(root):
            _, reference = capture(root, commands["python"], *workload)
            _, actual = capture(root, commands["rust"], *workload)
            same(reference, actual, name)
            print(f"VMDK {name}: recovered guest, chain reports, and manifests match")
            if args.repeats:
                samples = {mode: [] for mode in commands}
                for i in range(args.repeats):
                    for mode in commands if i % 2 == 0 else reversed(commands):
                        elapsed, result = capture(root, commands[mode], *workload)
                        same(reference, result, name)
                        samples[mode].append(round(elapsed, 4))
                medians = {mode: statistics.median(values) for mode, values in samples.items()}
                print(medians)
                reports.append(dict(workload=name, input_bytes=workload[0].stat().st_size, guest_bytes=len(workload[-1] or b""),
                                    median_ms=medians, samples_ms=samples))
        for command in commands.values():
            check_footer(root, command)
        print("VMDK footer-based chains report only their actual layers")
        check_zero_only(root, commands["rust"])
        print("VMDK explicit zero grains suppress parent data even in a zero-only layer")
        check_damaged_parent(root, commands["rust"])
        print("VMDK damaged supplied grains cause recovery to stop before writing")
        check_partial_child(root, commands["rust"])
        print("VMDK incomplete children withhold parent bytes from unverified allocations")
        for command in commands.values():
            check_mismatch(root, command)
        print("VMDK matching filenames do not override a mismatched parent CID")
    if args.output:
        report = dict(platform=platform.platform(), python=platform.python_version(),
                      repeats=args.repeats, workloads=reports)
        args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
