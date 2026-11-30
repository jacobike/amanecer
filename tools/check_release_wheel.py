#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Verify the abi3 release wheel from the vendored sources and release SBOM."""

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import zipfile

from check_rust_release import RUST_RELEASE, SOURCE_FILES, capture, digest, extract_source_archive


MATURIN_RELEASE = "1.16.0"
ENGINE_SBOM = "amanecer-engine-wheel.cdx.json"
ENGINE_SOURCE = Path("rust/crates/amanecer-py")
ENCODER_LICENSE = "zlib-third-party-license.txt"
WHEEL_REPORT = "release-wheel-check.json"
SMOKE = """
import hashlib
import json
from pathlib import Path
import sys

site = Path(sys.argv[1]).resolve()
sys.path.insert(0, str(site))
import amanecer_engine

image = Path(sys.argv[2])
image.write_bytes(b'amanecer wheel verification\\n')
request = json.dumps({'op': 'image.info', 'params': {'image': str(image)}})
result = json.loads(amanecer_engine.call(request))
if (not Path(amanecer_engine.__file__).resolve().is_relative_to(site)
        or not result['ok'] or result['result']['size'] != image.stat().st_size):
    sys.exit('installed wheel failed the raw image smoke test')
log = image.with_suffix('.json')
request = {'op': 'image.verify', 'params': {'image': str(image), 'log': str(log),
                                           'no_run_summary': True}}
verified = json.loads(amanecer_engine.call(json.dumps(request)))
if not verified['ok'] or verified['manifest']['path'] != str(log):
    sys.exit('installed wheel failed to record image verification')
document = json.loads(log.read_bytes())
record = document['deterministic']['inputs'][0]
if (record['sha256'] != hashlib.sha256(image.read_bytes()).hexdigest()
        or document['deterministic_sha256'] != verified['manifest']['deterministic_sha256']):
    sys.exit('installed wheel returned incorrect input or manifest digest')
request = {'op': 'verify-output', 'params': {'target': str(log)}}
checked = json.loads(amanecer_engine.call(json.dumps(request)))
if not checked['ok'] or not checked['result']['manifest_self_consistent']:
    sys.exit('installed wheel failed to verify its manifest')
"""


def verify_wheel_contents(wheel, expected):
    with zipfile.ZipFile(wheel) as archive:
        for relative, checksum in expected.items():
            entries = [name for name in archive.namelist() if name.endswith(f".dist-info/{relative}")]
            if len(entries) != 1 or sha256(archive.read(entries[0])).hexdigest() != checksum:
                raise ValueError(f"{wheel.name}: embedded {relative} does not match the release checksum")


def add_root_license_files(metadata):
    project = re.search(r"(?ms)^\[project\][ \t]*\n(.*?)(?=^\[|\Z)", metadata)
    if project is None:
        raise ValueError("wheel pyproject.toml has no project table")
    declaration = re.search(r"(?m)^[ \t]*license-files[ \t]*=[ \t]*\[", project[1])
    if declaration is None:
        index = project.start(1)
        return metadata[:index] + f"license-files = {json.dumps(SOURCE_FILES)}\n" + metadata[index:]
    index = project.start(1) + declaration.end()
    filenames = ", ".join(json.dumps(name) for name in SOURCE_FILES)
    return metadata[:index] + filenames + ", " + metadata[index:]


def build_wheel(source, workspace, build_dirs, target, epoch, sbom, rustc):
    cargo_home = workspace / "cargo"
    cargo_home.mkdir()
    env = dict(os.environ)
    for key in ("RUSTC_WRAPPER", "RUSTC_WORKSPACE_WRAPPER", "RUSTFLAGS"):
        env.pop(key, None)
    remap_paths = (("source", "amanecer"), ("target", "target"), ("cargo", "cargo"))
    flags = [f"--remap-path-prefix={path / directory}=/{mapped}"
             for path in build_dirs for directory, mapped in remap_paths]
    platform_args = []
    if target.endswith("-linux-musl"):
        flags.append("-Ctarget-feature=-crt-static")
        platform_args.extend(["--compatibility", "musllinux_1_2"])
    if target.endswith("-windows-msvc"):
        flags.extend(["-Clink-arg=/Brepro", "-Cstrip=debuginfo"])
    env.update(CARGO_HOME=str(cargo_home), CARGO_TARGET_DIR=str(workspace / "target"),
               CARGO_ENCODED_RUSTFLAGS="\x1f".join(flags), CARGO_INCREMENTAL="0",
               CARGO_NET_OFFLINE="true", SOURCE_DATE_EPOCH=str(epoch), RUSTC=rustc)
    crate = source / ENGINE_SOURCE
    config = crate / "pyproject.toml"
    # The default Rust inventory embeds paths from the build directory.
    metadata = add_root_license_files(config.read_text(encoding="utf-8"))
    config.write_text(metadata + "\n[tool.maturin.sbom]\nrust = false\n", encoding="utf-8")
    for name in SOURCE_FILES:
        shutil.copyfile(source / name, crate / name)
    sbom_path = crate / ENGINE_SBOM
    shutil.copyfile(sbom, sbom_path)
    output = workspace / "wheels"
    subprocess.run([sys.executable, "-m", "maturin", "build", "--release", "--locked", "--offline",
                    "--target", target, "--interpreter", sys.executable, "--sbom-include", sbom_path.name,
                    "--out", str(output), *platform_args], cwd=crate, env=env, check=True, stdout=sys.stderr)
    wheels = list(output.glob("*cp310-abi3-*.whl"))
    if len(wheels) != 1:
        raise ValueError(f"expected one CPython 3.10 abi3 wheel in {output}")
    wheel = wheels[0]
    expected = {f"licenses/{name}": digest(source / name) for name in SOURCE_FILES}
    encoder_license = crate / ENCODER_LICENSE
    if encoder_license.is_file():
        expected[f"licenses/{ENCODER_LICENSE}"] = digest(encoder_license)
    expected[f"sboms/{ENGINE_SBOM}"] = digest(sbom)
    verify_wheel_contents(wheel, expected)
    site = workspace / "installed"
    subprocess.run([sys.executable, "-m", "pip", "--isolated", "--disable-pip-version-check", "install",
                    "--no-index", "--no-deps", "--no-compile", "--target", str(site), str(wheel)],
                   cwd=workspace, check=True, stdout=sys.stderr)
    subprocess.run([sys.executable, "-I", "-c", SMOKE, str(site), str(workspace / "test.raw")],
                   cwd=workspace, check=True)
    return wheel


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("proof", type=Path, help="release output made with --sbom --vendor-source")
    parser.add_argument("--single-build", action="store_true", help="emit one wheel for comparison across independent runners")
    args = parser.parse_args()
    proof = args.proof.resolve()
    report_path = proof / WHEEL_REPORT
    if report_path.exists():
        parser.error(f"wheel report already exists: {report_path}")
    base = json.loads((proof / "release-check.json").read_text(encoding="utf-8"))
    target, epoch = base["target"], base["source_date_epoch"]
    rustc = shutil.which("rustc")
    if not rustc:
        raise ValueError(f"Rust {RUST_RELEASE} must be on PATH")
    version = dict(line.split(": ", 1) for line in capture(rustc, "-Vv").splitlines()[1:])
    if version["release"] != RUST_RELEASE or version["host"] != target or version != base["rustc"]:
        raise ValueError(f"use the release proof's native {target} Rust {RUST_RELEASE} toolchain")
    if capture(sys.executable, "-m", "maturin", "--version") != f"maturin {MATURIN_RELEASE}":
        raise ValueError(f"expected Maturin {MATURIN_RELEASE}")
    vendor = proof / "amanecer-vendored-source.tar.gz"
    sbom = proof / ENGINE_SBOM
    vendor_hash = digest(vendor)
    sbom_hash = digest(sbom)
    if vendor_hash != base["vendored_source"]["sha256"] or sbom_hash != base["payload_sha256"][ENGINE_SBOM]:
        raise ValueError("vendored sources or wheel SBOM differ from the release report")
    with tempfile.TemporaryDirectory(prefix="amanecer-wheel-") as directory:
        work = Path(directory).resolve()
        builds = (work / "first",) if args.single_build else (work / "first", work / "second")
        checksums = []
        for path in builds:
            source = path / "source"
            extract_source_archive(vendor, source)
            wheel = build_wheel(source, path, builds, target, epoch, sbom, rustc)
            checksums.append((wheel.name, digest(wheel)))
        if len(set(checksums)) != 1:
            raise ValueError("independent builds produced different wheel names or bytes")
        name, sha256 = checksums[0]
        with wheel.open("rb") as src, (proof / name).open("xb") as dest:
            shutil.copyfileobj(src, dest)
    report = {"target": target, "wheel": name, "wheel_sha256": sha256, "maturin": MATURIN_RELEASE,
              "vendored_source_sha256": vendor_hash, "engine_sbom_sha256": sbom_hash,
              "independent_builds": len(builds), "installed_image_info": True,
              "installed_image_verify_manifest": True}
    encoded = json.dumps(report, indent=2, sort_keys=True) + "\n"
    report_path.write_text(encoded, encoding="utf-8")
    print(encoded, end="")


if __name__ == "__main__":
    try:
        main()
    except (KeyError, OSError, ValueError, subprocess.CalledProcessError, zipfile.BadZipFile) as error:
        sys.exit(f"wheel check failed: {error}")
