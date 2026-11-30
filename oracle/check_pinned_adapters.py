"""Compare both amanecer CLIs using independently verified local adapter binaries.

Build a local image from tests/forensic/Dockerfile.pinned-adapters. Pass its tag
with --image. The actual adapter runs use the image ID with pulling disabled by
the Rust executor and mount only known synthetic inputs.
"""

import argparse
import gzip
import hashlib
import json
import os
from pathlib import Path
import platform
import random
import re
import statistics
import struct
import subprocess
import sys
import tempfile

from check_adapters import ROOT, compare_run

sys.path.insert(0, str(ROOT / "tests" / "gen"))
import carve_samples  # noqa: E402
import pstgen  # noqa: E402
from amanecer.interface.adapters import get  # noqa: E402
from vss_views import BASE, fixture as vss_fixture  # noqa: E402


ADAPTERS = ("libewf", "libvshadow", "libpff", "sleuthkit", "photorec", "qemu-img")
DOCKER = ("docker", "run", "--rm", "--pull=never", "--network", "none", "--read-only",
          "--cap-drop", "ALL", "--security-opt", "no-new-privileges")
MIB = 1 << 20


def local_pins(reference):
    description = json.loads(subprocess.check_output(
        ["docker", "image", "inspect", "--format", "{{json .}}", reference], timeout=20))
    image = description["Id"]
    assert re.fullmatch(r"sha256:[0-9a-f]{64}", image), image
    assert (description["Os"], description["Architecture"]) == ("linux", "arm64")
    assert not description["Config"].get("Entrypoint"), "fixture image must have no entrypoint wrapper"

    rows = []
    for adapter in ADAPTERS:
        for name, spec in get(adapter)["binaries"].items():
            script = 'set -eu; path=$(command -v "$1"); sha256sum "$path"; shift; exec "$@"'
            command = [*DOCKER, "--entrypoint", "/bin/sh", image, "-c", script, "sh", name,
                       *spec["version_cmd"]]
            result = subprocess.run(command, capture_output=True, check=True, timeout=20, text=True)
            first, _, version_output = result.stdout.partition("\n")
            sha256, binary = first.split(maxsplit=1)
            version = re.search(spec["version_regex"], version_output + "\n" + result.stderr)
            expected = spec["pinned"]
            assert sha256 == expected["sha256"]["linux-aarch64"], (adapter, name, first)
            assert version and version[1] == expected["version"]["linux-aarch64"], (adapter, name, result)
            rows.append(dict(adapter=adapter, name=name, path=binary, sha256=sha256, version=version[1]))
    return image, rows


def cases(root, image):
    payload = b"".join(hashlib.sha256(f"amanecer-fixture-{i}".encode()).digest() for i in range(1280))
    ext2_data = gzip.decompress((ROOT / "tests/fixtures/deleted/ext2kept-deleted.img.gz").read_bytes())
    mbr = bytearray(MIB)
    mbr[450] = 0x83
    struct.pack_into("<II", mbr, 454, MIB // 512, len(ext2_data) // 512)
    mbr[510:512] = b"\x55\xaa"
    disk = root / "partitions.raw"
    disk.write_bytes(mbr + ext2_data)
    snapshots = root / "vss.raw"
    snapshots.write_bytes(vss_fixture()[0])
    mail = root / "mail.pst"
    pstgen.sample(str(mail), "4k", 1, False, 4)
    carved = root / "carve.raw"
    picture = carve_samples.png(random.Random(4), 32, 32)
    carved.write_bytes(bytes(MIB) + picture + bytes(MIB))
    raw = root / "media.raw"
    guest = b"amanecer" * 4096 + bytes(MIB)
    raw.write_bytes(guest)
    qcow = root / "media.qcow2"
    subprocess.run([*DOCKER, "--user", f"{os.getuid()}:{os.getgid()}", "--entrypoint", "/usr/bin/qemu-img",
                    "-v", f"{raw}:/source.raw:ro", "-v", f"{root}:/fixture:rw", image,
                    "convert", "-O", "qcow2", "/source.raw", "/fixture/media.qcow2"], check=True, timeout=20)
    return [
        ("libewf", "info", ROOT / "tests/fixtures/fx.E01", [], "sections", 5, None),
        ("libewf", "verify", ROOT / "tests/fixtures/fx.E01", [], "verified", True, None),
        ("libvshadow", "list", snapshots, ["offset=" + str(BASE)], "stores", 2, None),
        ("libpff", "export", mail, [], "messages", 10, None),
        ("sleuthkit", "partitions", disk, [], "partitions", 3, None),
        ("sleuthkit", "list", disk, ["offset=2048"], "deleted", 2, None),
        ("sleuthkit", "extract", disk, ["offset=2048", "inode=12"], "files", 1, payload),
        ("photorec", "carve", carved, [], "files", 1, picture),
        ("qemu-img", "info", qcow, ["format=qcow2"], "virtual_size", len(guest), None),
        ("qemu-img", "convert", qcow, ["format=qcow2"], None, None, guest),
    ]


def known_answers(adapter, operation, result, contents, metric, expected, payload):
    if metric is not None:
        assert result["summary"][metric] == expected, (adapter, operation, result["summary"])
    if (adapter, operation) == ("libewf", "verify"):
        assert result["summary"]["md5_computed"] == "f8d309dbe337460385163ce048b712f8"
    if (adapter, operation) == ("sleuthkit", "partitions"):
        assert any(row["start_sector"] == 2048 and row["length_sectors"] == 8192 for row in result["records"])
    if (adapter, operation) == ("sleuthkit", "list"):
        assert any(row["deleted"] and row["name"] == "/payload.bin" for row in result["records"])
    if adapter == "libpff":
        assert len(contents) == 24 and any(b"inner body" in data for name, data in contents.items()
                                          if name.endswith("/Message.txt"))
    if payload is not None:
        assert list(contents.values()) == [payload], (adapter, operation, list(contents))
        assert result["files"][0]["status"] == "complete (unchecked)"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rust", required=True, type=lambda path: Path(path).resolve())
    parser.add_argument("--image", required=True)
    parser.add_argument("--repeats", default=0, type=int)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if args.repeats < 0:
        parser.error("--repeats must be nonnegative")
    image, pins = local_pins(args.image)
    pinned = {row["name"]: row for row in pins}
    print(f"Verified sha256 and version for {len(pins)} binaries in {image}", flush=True)
    env = dict(os.environ, AMANECER_ADAPTER_IMAGES=json.dumps(dict.fromkeys(ADAPTERS, image)))
    workloads = []
    with tempfile.TemporaryDirectory(prefix="amanecer-pinned-adapters-") as directory:
        root = Path(directory)
        for adapter, operation, evidence, params, metric, expected, payload in cases(root, image):
            input_hash = hashlib.sha256(evidence.read_bytes()).hexdigest()
            flags = [item for parameter in params for item in ("--param", parameter)]
            volatile = ("photorec.log", "recup.1/report.xml") if adapter == "photorec" else ()
            samples = {mode: [] for mode in ("python", "rust")}
            for i in range(args.repeats + 1):
                output = root / f"{adapter}-{operation}-{i}"
                (result, _, contents, _), elapsed = compare_run(args.rust, evidence, output,
                    adapter, operation, flags, env, volatile_outputs=volatile, rust_first=bool(i % 2),
                    separate_outputs=True)
                known_answers(adapter, operation, result, contents, metric, expected, payload)
                assert result["sandbox"] == "docker" and result["binaries"]["container_image"] == image
                binary = result["binaries"]["binary"]
                assert binary["pin"] == "match" and result["binaries"]["container_platform"] == "linux-aarch64"
                for key in ("name", "path", "version", "sha256"):
                    assert binary[key] == pinned[binary["name"]][key], (key, binary)
                command = result["sandboxed_argv"]
                assert "--pull=never" in command
                assert command[command.index("--network") + 1] == "none"
                assert command[command.index("--cap-drop") + 1] == "ALL" and "--read-only" in command
                assert f"{evidence}:/evidence/{evidence.name}:ro" in command
                assert hashlib.sha256(evidence.read_bytes()).hexdigest() == input_hash
                if i:
                    for mode in samples:
                        samples[mode].append(round(elapsed[mode], 4))
            row = dict(adapter=adapter, operation=operation, input_sha256=input_hash,
                       input_bytes=evidence.stat().st_size, summary=result["summary"],
                       payload_sha256={name: hashlib.sha256(raw).hexdigest() for name, raw in contents.items()})
            if args.repeats:
                row["samples_ms"] = samples
                row["median_ms"] = {mode: statistics.median(series) for mode, series in samples.items()}
            workloads.append(row)
            print(f"{adapter} {operation} matched known answers and Python", flush=True)
    if args.output:
        report = dict(platform=platform.platform(), python=platform.python_version(), image=image,
                      cli_sha256=hashlib.sha256(args.rust.read_bytes()).hexdigest(),
                      pins=pins, repeats=args.repeats, workloads=workloads)
        args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
