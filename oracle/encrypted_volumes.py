#!/usr/bin/env python3
"""Compare Rust and Python read-only volume unlock and conversion on synthetic media."""

import argparse
import base64
import gzip
import hashlib
import json
import os
from pathlib import Path
import platform
import random
import shutil
import statistics
import struct
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests" / "crypto"))
from luks_gen import L, luks1, luks2
from bitlocker_gen import build as bitlocker, recovery_password

PASSWORD = b"oracle synthetic passphrase"


def update_luks2(blob, password, key, plain):
    """Rewrite both metadata copies and encrypt independent Argon2id material."""
    from cryptography.hazmat.primitives.kdf.argon2 import Argon2id

    result = bytearray(blob)
    metadata = json.loads(result[4096:16384].split(b"\0", 1)[0])
    slot = metadata["keyslots"]["0"]
    kdf = slot["kdf"]
    area = int(slot["area"]["offset"])
    stripes = slot["af"]["stripes"]
    length = len(key)
    material_bytes = (length * stripes + 511) // 512 * 512
    salt = base64.b64decode(kdf["salt"])
    old_slot_key = hashlib.pbkdf2_hmac("sha256", password, salt, kdf["iterations"], length)
    old_cipher = L.SectorCipher("aes", "xts-plain64", old_slot_key)
    material = old_cipher.decrypt_area(bytes(result[area:area + material_bytes]))
    memory, iterations, lanes = 8192, 3, 2
    new_key = Argon2id(salt=salt, length=length, iterations=iterations, lanes=lanes, memory_cost=memory).derive(password)
    new_cipher = L.SectorCipher("aes", "xts-plain64", new_key)
    result[area:area + material_bytes] = b"".join(
        new_cipher.encrypt(i // 512, material[i:i + 512]) for i in range(0, material_bytes, 512))
    slot["kdf"] = dict(type="argon2id", memory=memory, time=iterations, cpus=lanes, salt=kdf["salt"])
    segment = metadata["segments"]["0"]
    segment.update(iv_tweak="1234", size=str(len(plain) - 512))
    data_at, unit = int(segment["offset"]), segment["sector_size"]
    data_cipher = L.SectorCipher("aes", "xts-plain64", key, unit)
    result[data_at:] = b"".join(
        data_cipher.encrypt(i // 512 + 1234, plain[i:i + unit]) for i in range(0, len(plain), unit))
    encoded = json.dumps(metadata).encode()
    for at in (0, 16384):
        header = result[at:at + 16384]
        header[4096:] = encoded.ljust(12288, b"\0")
        header[0x1c0:0x200] = bytes(64)
        header[0x1c0:0x1e0] = hashlib.sha256(header).digest()
        result[at:at + 16384] = header
    result[0x1c0] ^= 0x80
    return result


def partitioned(payload, scheme):
    start = 2048
    prefix = bytearray(start * 512)
    prefix[510:512] = b"\x55\xaa"
    count = len(payload) // 512
    if scheme == "mbr":
        prefix[450] = 0x83
        struct.pack_into("<II", prefix, 454, start, count)
    else:
        prefix[450] = 0xee
        prefix[512:520] = b"EFI PART"
        struct.pack_into("<QII", prefix, 584, 2, 1, 128)
        prefix[1024] = 1
        struct.pack_into("<QQ", prefix, 1056, start, start + count - 1)
    return prefix + payload + b"other partition".ljust(512, b"\0")


def invocation(command, args, *, stdin=None):
    start = time.perf_counter()
    process = subprocess.run([*command, *args, "--json"], cwd=ROOT, input=stdin,
                             env=dict(os.environ, AMANECER_IMPL="python"), capture_output=True, timeout=60)
    elapsed = (time.perf_counter() - start) * 1000
    secrets = (PASSWORD, stdin.strip()) if stdin and stdin.strip() else (PASSWORD,)
    assert all(secret not in process.stdout + process.stderr for secret in secrets)
    envelope = json.loads(process.stdout)
    envelope.pop("amanecer_version", None)
    assert process.returncode == envelope["exit_code"], (args, envelope)
    if envelope["manifest"]:
        manifest = Path(envelope["manifest"]["path"])
        content = manifest.read_bytes()
        summary = manifest.with_suffix(".txt")
        provenance = content + summary.read_bytes()
        assert all(secret not in provenance for secret in secrets)
        deterministic = json.loads(content)["deterministic"]
        deterministic.pop("software")
        image = args[2] if args[0] in ("image", "shadows") else args[1]
        assert deterministic["inputs"][0]["sha256"] == hashlib.sha256(Path(image).read_bytes()).hexdigest()
        envelope["manifest"] = deterministic
        manifest.unlink()
        summary.unlink()
    return elapsed, (envelope, process.stderr)


def compare(commands, args, *, stdin=None, output=None, expected=None, exit_code=0, order=None):
    results, elapsed = {}, {}
    for name in order or commands:
        elapsed[name], results[name] = invocation(commands[name], args, stdin=stdin)
        assert results[name][0]["exit_code"] == exit_code, (name, results[name])
        if output:
            if expected is None:
                assert not output.exists(), "failed unlock created plaintext output"
            else:
                assert output.read_bytes() == expected, (name, "plaintext mismatch")
                output.unlink()
    assert results["python"] == results["rust"], results
    return elapsed, results["rust"][0]


def compare_directory(commands, args, destination, verify_files, order=None):
    snapshots, elapsed = {}, {}
    for mode in order or commands:
        elapsed[mode], result = invocation(commands[mode], args)
        assert result[0]["ok"], result
        files = {path.relative_to(destination).as_posix(): path.read_bytes()
                 for path in destination.rglob("*") if path.is_file()}
        verify_files(files)
        snapshots[mode] = result, files
        shutil.rmtree(destination)
    assert snapshots["python"] == snapshots["rust"], snapshots
    return elapsed


def check_bitlocker(root, commands, keyfile, output, wrong):
    plain = bytearray(1 << 20)
    plain[:131072] = random.Random(41).randbytes(131072)
    plain[3:11] = b"NTFS    "
    plain[510:512] = b"\x55\xaa"
    plain = bytes(plain)
    password_text = recovery_password(random.Random(535))
    protected, keys = bitlocker(plain, 0x8005, recovery=password_text,
                                password=PASSWORD, bek=True, clear=True, damage=(1, 2),
                                sector=4096, description="Synthetic 💽 reference")
    image = root / "bitlocker-gpt.raw"
    image.write_bytes(partitioned(protected, "gpt"))
    base = ["--unlock=bitlocker"]
    for typ, value in (("recovery-password", password_text.encode() + b"\r\n"),
                       ("vmk", keys["vmk"].hex().encode()),
                       ("bek", keys["bek"]),
                       ("fvek", keys["fvek"])):
        flags = [*base, f"--key-type={typ}", "--key-stdin"]
        _, envelope = compare(commands, ["image", "info", str(image), *flags], stdin=value)
        assert envelope["result"]["encrypted_volume_offset"] == 1 << 20
        assert envelope["result"]["encryption"]["sector_size"] == 4096
        assert "metadata copy(ies) unreadable" in envelope["result"]["notes"][0]
        compare(commands, ["image", "convert", str(image), str(output), *flags],
                stdin=value, output=output, expected=plain)
    bad = [*base, "--key-type", "vmk", "--key-file", str(wrong)]
    compare(commands, ["image", "info", str(image), *bad], exit_code=2)
    wrong.write_bytes(bytes(32))
    compare(commands, ["image", "convert", str(image), str(output), *bad], output=output, exit_code=2)
    # Clear-key fixtures exercise both CBC paths and discovery after a lost boot sector.
    diffuser_case = None
    for method, label in ((0x8001, "CBC diffuser"), (0x8002, "CBC plain")):
        data, _ = bitlocker(plain, method, clear=True)
        disk = root / f"bitlocker-{method:x}.img"
        disk.write_bytes(bytes(512) + data[512:] if method == 0x8001 else data)
        flags = [*base, "--unlock-offset=0"] if method == 0x8001 else base
        compare(commands, ["image", "info", str(disk), *flags])
        # All reserved metadata and relocated sectors read as zeros in the logical volume.
        compare(commands, ["image", "convert", str(disk), str(output), *flags], output=output, expected=plain)
        if method == 0x8001:
            diffuser_case = f"BitLocker {label} 512-byte", disk, plain, flags
    password_case = ("BitLocker XTS password 4 KiB", image, plain,
                     [*base, "--key-type", "password", "--key-file", str(keyfile)])
    assert diffuser_case is not None
    return [password_case, diffuser_case]


def check_workflows(root, commands, keyfile, wrong, repeats):
    from scan import vdi

    flags = ["--unlock=luks", "--key-type=passphrase", f"--key-file={keyfile}"]
    bad = [*flags[:-1], f"--key-file={wrong}"]
    scan_log = root / "scan.json"
    payload = bytes(65536) + vdi(1, 1, 1) + bytes(4096 - 512)
    scan_image = root / "vdi-in-luks.img"
    scan_image.write_bytes(luks1(payload, PASSWORD, stripes=100, iters=1000)[0])
    scan = ["scan", str(scan_image), "--format=vdi", f"--log={scan_log}"]
    _, report = compare(commands, [*scan, *flags])
    assert report["result"]["lines"] == [
        "vdi    0x000000010000 (     0.062 MiB)  dynamic block=1048576 virtual=1 MiB allocated=1/1"]
    compare(commands, scan, exit_code=3)
    compare(commands, [*scan, *bad], exit_code=2)

    exfat = gzip.decompress((ROOT / "tests" / "fixtures" / "deleted" / "exfat-deleted.img.gz").read_bytes())
    undelete_image = root / "exfat-in-luks.img"
    undelete_image.write_bytes(partitioned(luks2(exfat, PASSWORD, stripes=100, iters=1000, sector_size=4096)[0], "mbr"))
    capacity_log = root / "capacity.json"
    capacity = ["capacity", str(undelete_image), f"--log={capacity_log}"]
    _, report = compare(commands, [*capacity, *flags])
    assert report["result"]["reported_size"] == len(exfat)
    compare(commands, [*capacity, *bad], exit_code=2)
    destination = root / "undeleted"
    undelete_log = root / "undelete.json"
    undelete = ["undelete", str(undelete_image), "--output", str(destination)]
    compare(commands, [*undelete, f"--log={undelete_log}", *bad], exit_code=2)
    assert not destination.exists()
    compare(commands, [*undelete, *bad], exit_code=2)
    assert not destination.exists()

    def recover(order, extra=()):
        def verify(files):
            if "--list-only" in extra:
                assert all(not name.startswith("deleted-0/") for name in files)
            else:
                assert files["deleted-0/note.txt"] == b"deleted fixture note\n" * 200
                assert hashlib.sha256(files["deleted-0/payload.bin"]).hexdigest() == (
                    "60e2a296431c939f8d8b9493a13bd2d073cb2ac44843b6175cad27e9f39e8a50")
            assert "complete" in files["deleted.json"].decode()
        return compare_directory(commands, [*undelete, *flags, *extra], destination, verify, order)

    recover(commands)
    recover(commands, ("--list-only", "--volume-offset=0"))
    print("Encrypted scan anchors and exFAT undelete files, verdicts, and manifests matched")
    shadow_image, extract = check_shadows(root, commands, flags, bad)
    samples = []
    for label, source, invoke in (
        ("Scan VDI inside LUKS1", scan_image, lambda order: compare(commands, [*scan, *flags], order=order)[0]),
        ("Undelete exFAT inside LUKS2", undelete_image, recover),
        ("Extract VSS inside LUKS1", shadow_image, extract),
    ):
        if not repeats:
            continue
        series = {name: [] for name in commands}
        for i in range(repeats):
            order = commands if not i % 2 else reversed(commands)
            for name, elapsed in invoke(order).items():
                series[name].append(round(elapsed, 4))
        medians = {name: statistics.median(times) for name, times in series.items()}
        print(label, medians, "ms")
        samples.append(dict(workload=label, ciphertext_bytes=source.stat().st_size, median_ms=medians,
                            samples_ms=series))
    return samples


def check_shadows(root, commands, flags, bad):
    from vss_views import fixture, MERGED_VOLUME

    plain, expected, _, _ = fixture()
    plain += bytes(-len(plain) % 512)
    image = root / "shadows-in-luks.img"
    image.write_bytes(luks1(plain, PASSWORD, stripes=100, iters=1000)[0])
    scan_log = root / "shadows.json"
    listing = ["shadows", "list", str(image), f"--log={scan_log}"]
    _, listed = compare(commands, [*listing, *flags])
    assert len(listed["result"]["lines"]) > 1
    compare(commands, [*listing, *bad], exit_code=2)
    destination = root / "snapshot"
    extract = ["shadows", "extract", str(image), f"--output={destination}", "--index=1"]
    compare(commands, [*extract, f"--log={scan_log}", *bad], exit_code=2)
    assert not destination.exists()

    def verify(files):
        assert files[MERGED_VOLUME] == expected[1]

    def recover(order):
        return compare_directory(commands, [*extract, *flags], destination, verify, order)

    recover(commands)
    print("Encrypted shadow listing, recovered snapshot bytes, and manifests matched")
    return image, recover


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rust", type=lambda p: Path(p).resolve(), required=True)
    parser.add_argument("--repeats", type=int, default=0)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--workflow-output", type=Path, help="record scan and undelete benchmark samples separately")
    parser.add_argument("--qemu-img", help="also verify an independently generated SHA-512 LUKS1 volume")
    args = parser.parse_args()
    if args.repeats < 0 or ((args.output or args.workflow_output) and not args.repeats):
        parser.error("--output requires positive --repeats")
    commands = {"python": [sys.executable, "-m", "amanecer"], "rust": [str(args.rust)]}
    with tempfile.TemporaryDirectory(prefix="amanecer-unlock-") as folder:
        root = Path(folder)
        keyfile = root / "fixture.key"
        keyfile.write_bytes(PASSWORD + b"\r\n")
        wrong = root / "wrong.key"
        wrong.write_bytes(b"synthetic wrong password")
        output = root / "plaintext.raw"
        plain = random.Random(83).randbytes(4 << 20)
        luks1_data, _ = luks1(plain, PASSWORD, iters=4000)
        changing_slot = bytearray(luks1_data)
        changing_slot[208 + 4 * 48:208 + 5 * 48] = changing_slot[208:256]
        struct.pack_into(">I", changing_slot, 208, 0xdead)
        gpt = root / "luks1-in-gpt.raw"
        gpt.write_bytes(partitioned(changing_slot, "gpt"))
        opts = ["--unlock", "auto", "--key-type", "passphrase", "--key-file", str(keyfile)]
        _, envelope = compare(commands, ["image", "info", str(gpt), *opts])
        assert envelope["result"]["encrypted_volume_offset"] == 1 << 20
        assert envelope["result"]["encryption"]["unlocked_with"] == "key slot 4"
        compare(commands, ["image", "verify", str(gpt), *opts])
        compare(commands, ["probe", str(gpt), "--quick", *opts])
        split = root / "split.001"
        split.write_bytes(luks1_data[:16385])
        split.with_suffix(".002").write_bytes(luks1_data[16385:])
        _, report = compare(commands, ["probe", str(split), "--quick", *opts])
        assert report["result"]["image"]["format"] == "split"
        compare(commands, ["image", "convert", str(split), str(output), *opts], output=output, expected=plain)
        cases = [("LUKS1 GPT XTS", gpt, plain, opts)]
        for mode, key_bytes, scheme in (("cbc-essiv:sha256", 32, "mbr"), ("ecb", 24, None)):
            data, key = luks1(plain[:65536], PASSWORD, mode=mode, key_bytes=key_bytes, stripes=19)
            image = root / f"{mode.split(':', 1)[0]}.raw"
            image.write_bytes(partitioned(data, scheme) if scheme else bytes(4096) + data)
            explicit = [] if scheme else ["--unlock-offset=0x1000"]
            load = ["--unlock=luks", "--key-type=master-key", "--key-stdin", *explicit]
            compare(commands, ["image", "convert", str(image), str(output), *load],
                    stdin=(b"0x" + key.hex(":", 1).encode() + b"\n"), output=output, expected=plain[:65536])
        luks2_data, master = luks2(plain, PASSWORD, iters=2500, sector_size=4096)
        modern = root / "luks2-pbkdf2.img"
        modern.write_bytes(luks2_data)
        cases.append(("LUKS2 PBKDF2 4 KiB", modern, plain, opts))
        try:
            argon_data = update_luks2(luks2_data, PASSWORD, master, plain)
        except ImportError:
            print("Argon2id oracle skipped (cryptography >=44 required)")
        else:
            argon = root / "luks2-argon2.img"
            argon.write_bytes(argon_data)
            cases.append(("LUKS2 Argon2id backup 4 KiB", argon, plain[:-512], opts))
            _, backup = compare(commands, ["image", "info", str(argon), *opts])
            assert backup["result"]["notes"] == ["LUKS2 header at 0x0: checksum mismatch (damaged)",
                                                 "using the LUKS2 header copy at 0x4000"]
        bad = ["--unlock", "luks", "--key-type", "passphrase", "--key-file", str(wrong)]
        for image in (gpt, modern):
            compare(commands, ["image", "info", str(image), *bad], exit_code=2)
            compare(commands, ["image", "convert", str(image), str(output), *bad], output=output, exit_code=2)
        compare(commands, ["image", "convert", str(gpt), str(output)], output=output, expected=gpt.read_bytes())
        cases += check_bitlocker(root, commands, keyfile, output, wrong)
        for name, image, expected, flags in cases:
            argv = ["image", "convert", str(image), str(output), *flags]
            compare(commands, argv, output=output, expected=expected)
        print("LUKS1, LUKS2 and BitLocker decrypted bytes, volume metadata, errors and manifests matched")
        workflows = check_workflows(root, commands, keyfile, wrong, args.repeats if args.workflow_output else 0)
        if args.workflow_output:
            results = dict(platform=platform.platform(), python=platform.python_version(),
                           repeats=args.repeats, workloads=workflows)
            args.workflow_output.write_text(json.dumps(results, indent=2) + "\n")
        if args.qemu_img:
            source = root / "qemu-input.raw"
            source.write_bytes(plain[:1 << 20])
            secret = root / "qemu.key"
            secret.write_bytes(PASSWORD)
            target = root / "qemu.luks"
            subprocess.run([args.qemu_img, "convert", "--object", f"secret,id=key,file={secret}",
                            "-f", "raw", "-O", "luks", "-o", "key-secret=key,iter-time=50,hash-alg=sha512",
                            str(source), str(target)], check=True, timeout=60)
            flags = ["--unlock=luks", "--key-type=passphrase", f"--key-file={secret}"]
            compare(commands, ["image", "convert", str(target), str(output), *flags],
                    output=output, expected=source.read_bytes())
            print("Independently generated QEMU LUKS1 SHA-512 plaintext matched")

        if args.repeats and not (args.workflow_output and not args.output):
            workloads = []
            for label, image, expected, flags in cases:
                samples = {name: [] for name in commands}
                argv = ["image", "convert", str(image), str(output), *flags]
                for i in range(args.repeats):
                    order = commands if not i % 2 else reversed(commands)
                    elapsed, _ = compare(commands, argv, output=output, expected=expected, order=order)
                    for engine, ms in elapsed.items():
                        samples[engine].append(round(ms, 4))
                medians = {name: statistics.median(times) for name, times in samples.items()}
                print(label, medians, "ms")
                workloads.append(dict(workload=label, plaintext_bytes=len(expected), median_ms=medians,
                                      samples_ms=samples))
            if args.output:
                report = dict(platform=platform.platform(), python=platform.python_version(),
                              repeats=args.repeats, workloads=workloads)
                args.output.write_text(json.dumps(report, indent=2) + "\n")


if __name__ == "__main__":
    main()
