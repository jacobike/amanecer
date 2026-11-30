"""Verify Rust qcow2 sector decryption against Python and QEMU-created images."""

import argparse
import json
import os
from pathlib import Path
import platform
import random
import statistics
import struct
import subprocess
import sys
import tempfile
from unittest.mock import patch

from recover_views import MIB, run_recover
from run import command_pair, compare_media
from amanecer.containers.qcow2 import crypto, plugin
from amanecer.core.image import Image

SECRET = b"local-test-only"


def cipher_vectors():
    rng = random.Random(193)
    for mode, length in (("cbc-plain", 24), ("cbc-plain64", 16), ("cbc-essiv:sha256", 32),
                         ("xts-plain64", 32), ("xts-plain64", 64)):
        key = rng.randbytes(length)
        clear = rng.randbytes(2048)
        sector = (1 << 32) - 1  # exercise the 32-bit plain IV wrap
        os.environ.update(AMANECER_IMPL="python", AMANECER_NATIVE="1")
        python = crypto.SectorCipher("aes", mode, key)
        encrypted = python.encrypt(clear, sector)
        os.environ["AMANECER_IMPL"] = "rust"
        with patch.object(crypto, "_backend", side_effect=AssertionError("selected Python cipher")):
            native = crypto.SectorCipher("aes", mode, key)
            assert crypto.available()
            assert native.alg is None
            assert native.decrypt(encrypted + b"tail", sector) == clear + bytes(4)


def guest(size):
    raw = bytearray(random.Random(46).randbytes(size))
    raw[:4096] = bytes(4096)
    return bytes(raw)


def legacy_fixture(root, clear):
    cluster = 1 << 16
    count = len(clear) // cluster
    image = bytearray(5 * cluster)
    struct.pack_into(">4sIQIIQIIQQIIQ", image, 0, b"QFI\xfb", 2, 0, 0, 16,
                     len(clear), 1, 1, 3 * cluster, cluster, 1, 0, 0)
    struct.pack_into(">Q", image, cluster, 2 * cluster)
    struct.pack_into(">Q", image, 3 * cluster, (1 << 63) | (4 * cluster))
    os.environ["AMANECER_IMPL"] = "python"
    cipher = crypto.legacy_aes(SECRET).cipher
    for i in range(count):
        struct.pack_into(">Q", image, 4 * cluster + i * 8, (1 << 63) | len(image))
        image += cipher.encrypt(clear[i * cluster:(i + 1) * cluster], i * (cluster // 512))
    path = root / "synthetic-aes.qcow2"
    path.write_bytes(image)
    return path


def qemu_fixtures(root, qemu, raw, key):
    for kind in ("aes", "luks"):
        path = root / f"qemu-{kind}.qcow2"
        extra = ",encrypt.iter-time=10" if kind == "luks" else ""
        subprocess.run([
            qemu, "convert", "-q", "-f", "raw", "-O", "qcow2",
            "--object", f"secret,id=fixture,file={key}",
            "-o", f"encrypt.format={kind},encrypt.key-secret=fixture{extra}",
            str(raw), str(path)
        ], cwd=root, check=True, capture_output=True, timeout=60)
        yield f"QEMU {kind}", path


def check_rejected_keys(path):
    for mode in ("python", "rust"):
        os.environ["AMANECER_IMPL"] = mode
        with Image(str(path), "raw") as image:
            for keys in ((), (b"incorrect",)):
                layout = plugin.file_layout(image.read, image.size, secrets=keys)
                assert layout.decrypt is None and not layout.details["decrypted"]
                assert "incorrect" not in str(layout.details)
                note = "no key given" if not keys else "unreadable ciphertext"
                assert any(note in warning for warning in layout.warnings), layout.warnings


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qemu-img")
    parser.add_argument("--rust", type=Path)
    parser.add_argument("--reader", type=Path)
    parser.add_argument("--repeats", type=int, default=0)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if args.repeats < 0 or (args.output and not args.repeats):
        parser.error("sample output requires positive --repeats")
    cipher_vectors()
    with tempfile.TemporaryDirectory(prefix="amanecer-qcow2-crypto-") as directory:
        root = Path(directory)
        clear = guest(8 * MIB if args.qemu_img else MIB)
        secret = root / "fixture-key"
        secret.write_bytes(SECRET)
        if args.qemu_img:
            raw = root / "original.raw"
            raw.write_bytes(clear)
            workloads = qemu_fixtures(root, args.qemu_img, raw, secret)
        else:
            workloads = [("synthetic legacy AES", legacy_fixture(root, clear))]

        rows = []
        for name, disk in workloads:
            check_rejected_keys(disk)
            if args.rust:
                for op in ("info", "verify"):
                    command_pair(sys.executable, args.rust.resolve(), ["image", op, str(disk)], os.environ)
            if args.reader:
                compare_media(args.reader.resolve(), disk)
            host = root / "encrypted-host.raw"
            host.write_bytes(bytes(MIB) + disk.read_bytes())
            flags = ["--format", "qcow2", "--only", str(MIB), "--passphrase-file", str(secret)]
            expected = {"qcow200_100000/guest.raw": clear}
            _, reference = run_recover(root, host, flags, expected, "python")
            _, native = run_recover(root, host, flags, expected, "rust", observe=True, encrypted=True)
            assert native == reference
            assert SECRET.decode() not in json.dumps(native)
            print(name, "matched expected plaintext, report, stdout, and manifest")
            if args.repeats:
                run_recover(root, host, flags, expected, "rust")
                samples = {mode: [] for mode in ("python", "rust")}
                for i in range(args.repeats):
                    modes = ("python", "rust") if i % 2 == 0 else ("rust", "python")
                    for mode in modes:
                        elapsed, actual = run_recover(root, host, flags, expected, mode)
                        assert actual == reference
                        samples[mode].append(round(elapsed, 4))
                medians = {mode: statistics.median(series) for mode, series in samples.items()}
                print(medians, "ms")
                rows.append(dict(workload=name, recovered_bytes=len(clear), median_ms=medians, samples_ms=samples))
        if args.output:
            report = dict(platform=platform.platform(), python=platform.python_version(),
                          repeats=args.repeats, workloads=rows)
            if args.qemu_img:
                report["qemu"] = subprocess.check_output([args.qemu_img, "--version"], text=True).splitlines()[0]
            args.output.write_text(json.dumps(report, indent=2) + "\n")


if __name__ == "__main__":
    main()
