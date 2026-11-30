#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Compare the full release packages from two fresh runners per target."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import sys
import tarfile
import zipfile

from check_release_wheel import (ENCODER_LICENSE, ENGINE_SBOM, ENGINE_SOURCE, MATURIN_RELEASE,
                                 WHEEL_REPORT, verify_wheel_contents)
from check_rust_release import RUST_RELEASE, SOURCE_FILES, digest


TARGETS = (
    "x86_64-unknown-linux-musl", "aarch64-unknown-linux-musl",
    "x86_64-apple-darwin", "aarch64-apple-darwin", "x86_64-pc-windows-msvc",
)
SBOMS = ("amanecer-cli.cdx.json", ENGINE_SBOM, "amanecer-adapter-pins.cdx.json")
MATCHING_FIELDS = (
    "source_sha256", "source_date_epoch", "rustc", "cargo", "python", "zlib",
    "payload_sha256", "archive_sha256", "vendored_source",
)


def read_wheel(directory, base):
    path = directory / WHEEL_REPORT
    report = json.loads(path.read_text(encoding="utf-8"))
    name = report["wheel"]
    if (report["target"] != base["target"] or report["maturin"] != MATURIN_RELEASE
            or report["independent_builds"] != 1 or report["installed_image_info"] is not True
            or report.get("installed_image_verify_manifest") is not True
            or report["vendored_source_sha256"] != base["vendored_source"]["sha256"]
            or report["engine_sbom_sha256"] != base["payload_sha256"][ENGINE_SBOM]
            or Path(name).name != name or not name.endswith(".whl") or "-cp310-abi3-" not in name):
        raise ValueError(f"{path}: missing abi3 wheel build and install evidence")
    wheel = directory / name
    if digest(wheel) != report["wheel_sha256"]:
        raise ValueError(f"{wheel}: downloaded artifact does not match {path.name}")
    expected = {f"licenses/{name}": base["payload_sha256"][name] for name in SOURCE_FILES}
    with tarfile.open(directory / base["vendored_source"]["archive"], "r:gz") as source:
        member = (ENGINE_SOURCE / ENCODER_LICENSE).as_posix()
        if member in source.getnames():
            with source.extractfile(member) as license_text:
                expected[f"licenses/{ENCODER_LICENSE}"] = sha256(license_text.read()).hexdigest()
    expected[f"sboms/{ENGINE_SBOM}"] = report["engine_sbom_sha256"]
    verify_wheel_contents(wheel, expected)
    return report


def verify_archive_payload(path, payload):
    sums = "".join(f"{value}  {name}\n" for name, value in sorted(payload.items())).encode()
    expected = {**payload, "SHA256SUMS": sha256(sums).hexdigest()}
    with tarfile.open(path, "r|gz") as archive:
        for member in archive:
            wanted = expected.pop(member.name, None)
            if wanted is None or not member.isfile():
                raise ValueError(f"{path}: unexpected archive entry {member.name!r}")
            actual = sha256()
            with archive.extractfile(member) as stream:
                for block in iter(lambda: stream.read(256 * 1024), b""):
                    actual.update(block)
            if actual.hexdigest() != wanted:
                raise ValueError(f"{path}: digest mismatch for {member.name!r}")
    if expected:
        raise ValueError(f"{path}: missing archive entries {sorted(expected)}")


def read_proof(directory, target, with_wheel):
    path = directory / "release-check.json"
    report = json.loads(path.read_text(encoding="utf-8"))
    if (report["target"] != target or report["rustc"]["host"] != target
            or report["rustc"]["release"] != RUST_RELEASE or report["independent_builds"] != 1
            or report["cargo_offline"] is not True):
        raise ValueError(f"{path}: expected one offline build on {target} with Rust {RUST_RELEASE}")
    smoke = ["cli_image_info"]
    if target.endswith("-linux-musl"):
        smoke += ["static_elf", "c_api_static_image_info", "c_api_shared_image_info"]
    else:
        smoke.append("c_api_image_info")
    if any(report["smoke"].get(key) is not True for key in smoke):
        raise ValueError(f"{path}: missing runtime smoke checks")
    executable = "amanecer.exe" if "-windows-" in target else "amanecer"
    if report["smoke"].get("cli_provenance_sha256") != report["payload_sha256"][executable]:
        raise ValueError(f"{path}: the CLI provenance digest does not match the packaged executable")
    archive = f"amanecer-{target}.tar.gz"
    vendor = "amanecer-vendored-source.tar.gz"
    if (report["archive"] != archive or report["vendored_source"]["archive"] != vendor
            or report["vendored_source"]["built_from_archive_with_empty_cargo_home"] is not True):
        raise ValueError(f"{path}: missing package or vendored rebuild evidence")
    checksums = {archive: report["archive_sha256"], vendor: report["vendored_source"]["sha256"]}
    checksums.update({name: report["payload_sha256"][name] for name in SBOMS})
    for name, expected in checksums.items():
        if digest(directory / name) != expected:
            raise ValueError(f"{directory / name}: downloaded artifact does not match {path.name}")
    verify_archive_payload(directory / archive, report["payload_sha256"])
    if with_wheel:
        report["wheel_proof"] = read_wheel(directory, report)
    return report


def compare_target(directory, target, with_wheel):
    first = read_proof(directory / f"proof-{target}-first", target, with_wheel)
    second = read_proof(directory / f"proof-{target}-second", target, with_wheel)
    fields = (*MATCHING_FIELDS, "wheel_proof") if with_wheel else MATCHING_FIELDS
    for field in fields:
        if first[field] != second[field]:
            raise ValueError(f"{target}: the two runners disagree on {field}")
    return first


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path, help="downloads containing proof-TARGET-first and proof-TARGET-second")
    parser.add_argument("--target", choices=TARGETS, help="verify just this target instead of the complete matrix")
    parser.add_argument("--with-wheel", action="store_true", help="require matching abi3 wheels and install reports")
    args = parser.parse_args()
    targets = (args.target,) if args.target else TARGETS
    reports = {target: compare_target(args.directory, target, args.with_wheel) for target in targets}
    source = {(report["source_sha256"], report["source_date_epoch"]) for report in reports.values()}
    if len(source) != 1:
        raise ValueError("target packages were built from different source snapshots or timestamps")
    for target, report in reports.items():
        print(f"{target}  {report['archive_sha256']}")
        if args.with_wheel:
            wheel = report["wheel_proof"]
            print(f"{wheel['wheel']}  {wheel['wheel_sha256']}")


if __name__ == "__main__":
    try:
        main()
    except (KeyError, OSError, ValueError, tarfile.TarError, zipfile.BadZipFile) as error:
        sys.exit(f"release comparison failed: {error}")
