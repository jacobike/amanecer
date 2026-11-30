#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Build offline amanecer release packages and verify reproducibility."""

import argparse
import ctypes
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import platform
import shlex
import shutil
import subprocess
import sys
import tarfile
import tempfile
import zlib

import release_sbom


ROOT = Path(__file__).resolve().parents[1]
RUST_RELEASE = "1.100.1"
SOURCE_DIRS = ("rust", "native", "schemas/ops", "generated", "catalogue/tools",
               "catalogue/generated", "adapters")
SOURCE_FILES = ("LICENSE", "NOTICE")


def capture(*command):
    return subprocess.check_output(command, cwd=ROOT, text=True).strip()


def digest(path):
    with path.open("rb") as stream:
        result = hashlib.sha256()
        for block in iter(lambda: stream.read(256 * 1024), b""):
            result.update(block)
        return result.hexdigest()


def snapshot(destination):
    generated_dirs = {ROOT / package / "target" for package in ("rust", "native", "native/fuzz")}

    def ignored(folder, names):
        return [name for name in names if name in {"__pycache__", ".DS_Store"}
                or Path(folder, name) in generated_dirs]

    for folder in SOURCE_DIRS:
        shutil.copytree(ROOT / folder, destination / folder, ignore=ignored)
    for file in SOURCE_FILES:
        shutil.copyfile(ROOT / file, destination / file)
    files = {path.relative_to(destination).as_posix(): digest(path)
             for path in destination.rglob("*") if path.is_file()}
    listing = "".join(f"{value}  {name}\n" for name, value in sorted(files.items()))
    return hashlib.sha256(listing.encode()).hexdigest()


def build(source, target, cargo, rustc, epoch, build_c_api, remap, cargo_home=None):
    env = dict(os.environ)
    for key in ("RUSTC_WRAPPER", "RUSTC_WORKSPACE_WRAPPER", "RUSTFLAGS"):
        env.pop(key, None)
    cargo_home = cargo_home or Path(env.get("CARGO_HOME", Path.home() / ".cargo")).resolve()
    flags = [f"--remap-path-prefix={path}=/amanecer" for path in remap]
    flags.append(f"--remap-path-prefix={cargo_home}=/cargo")
    musl = target.endswith("-linux-musl")
    msvc = target.endswith("-pc-windows-msvc")
    static_crt = musl or msvc
    cli_flags = [*flags, "-Ctarget-feature=+crt-static"] if static_crt else flags
    if msvc:
        cli_flags.extend(["-Clink-arg=/Brepro", "-Cstrip=debuginfo"])
    target_dir = source / "build"
    env.update(RUSTC=rustc, CARGO_HOME=str(cargo_home), CARGO_ENCODED_RUSTFLAGS="\x1f".join(cli_flags),
               CARGO_INCREMENTAL="0", CARGO_TARGET_DIR=str(target_dir), SOURCE_DATE_EPOCH=str(epoch))
    packages = ["-p", "amanecer-cli"]
    if build_c_api and not musl:
        packages += ["-p", "amanecer-capi"]
    command = [cargo, "build", "--release", "--locked", "--offline", "--target", target]
    subprocess.run([*command, *packages],
                   cwd=source / "rust", env=env, check=True, stdout=sys.stderr)
    release = target_dir / target / "release"
    executable = "amanecer.exe" if "-windows-" in target else "amanecer"
    files = {executable: (release / executable, 0o755)}
    if build_c_api:
        library_release = release
        if musl:
            library_dir = source / "build-c-api"
            library_env = dict(env, CARGO_TARGET_DIR=str(library_dir),
                               CARGO_ENCODED_RUSTFLAGS="\x1f".join([*flags, "-Ctarget-feature=-crt-static"]))
            subprocess.run([*command, "-p", "amanecer-capi"], cwd=source / "rust",
                           env=library_env, check=True, stdout=sys.stderr)
            library_release = library_dir / target / "release"
        static, shared = ("libamanecer.a", "libamanecer.dylib") if target.endswith("-apple-darwin") else (
            ("amanecer.lib", "amanecer.dll") if "-windows-" in target else ("libamanecer.a", "libamanecer.so"))
        files["include/amanecer.h"] = (source / "rust/crates/amanecer-capi/include/amanecer.h", 0o644)
        for filename in (static, shared):
            files[f"lib/{filename}"] = (library_release / filename, 0o644)
        if target.endswith("-pc-windows-msvc"):
            import_lib = release / "amanecer.dll.lib"
            files[f"lib/{import_lib.name}"] = (import_lib, 0o644)
    for filename in SOURCE_FILES:
        files[filename] = (source / filename, 0o644)
    return files


def make_package(destination, files, epoch):
    sums = {name: digest(path) for name, (path, _) in sorted(files.items())}
    checksums = "".join(f"{value}  {name}\n" for name, value in sums.items()).encode()
    with destination.open("xb") as raw, gzip.GzipFile(
        fileobj=raw, mode="wb", filename="", compresslevel=9, mtime=epoch,
    ) as compressed:
        with tarfile.open(fileobj=compressed, mode="w", format=tarfile.USTAR_FORMAT) as archive:
            for name, (path, mode) in sorted(files.items()):
                with path.open("rb") as stream:
                    write_entry(archive, name, mode, path.stat().st_size, epoch, stream)
            write_entry(archive, "SHA256SUMS", 0o644, len(checksums), epoch, io.BytesIO(checksums))
    return sums


def write_entry(archive, name, mode, size, epoch, stream):
    info = tarfile.TarInfo(name)
    info.mode, info.size, info.mtime = mode, size, epoch
    archive.addfile(info, stream)


def vendor_source(cargo, source, copy, package, epoch):
    workspace = source / "rust"
    vendor = subprocess.run([cargo, "vendor", "--locked", "--offline", "--versioned-dirs", "vendor"],
                            cwd=workspace, text=True, capture_output=True)
    if vendor.returncode:
        print(vendor.stderr, file=sys.stderr, end="")
        vendor.check_returncode()
    with (workspace / ".cargo/config.toml").open("a", encoding="utf-8") as stream:
        stream.write("\n" + vendor.stdout)
    files = {path.relative_to(source).as_posix(): (path, 0o755 if path.stat().st_mode & 0o100 else 0o644)
             for path in source.rglob("*") if path.is_file()}
    make_package(package, files, epoch)
    extract_source_archive(package, copy)


def extract_source_archive(package, destination):
    with tarfile.open(package, "r:gz") as archive:
        for entry in archive:
            relative = Path(entry.name)
            if (not entry.isfile() or relative.anchor or ".." in relative.parts
                    or "\\" in entry.name or ":" in entry.name):
                raise ValueError(f"invalid vendored source archive member: {entry.name}")
        archive.extractall(destination)


def verify_artifacts(files, target, host, build_c_api):
    executable = files["amanecer.exe" if "-windows-" in target else "amanecer"][0]
    checks = {}
    musl = target.endswith("-linux-musl")
    if musl:
        headers = capture("readelf", "--program-headers", "--dynamic", str(executable))
        if any(marker in headers for marker in ("INTERP", "(NEEDED)")):
            raise ValueError("the Linux musl CLI has a dynamic interpreter or shared dependency")
        checks["static_elf"] = True
    native_musl = musl and "-linux-" in host and target.split("-", 1)[0] == host.split("-", 1)[0]
    if target != host and not native_musl:
        return checks
    version = capture(str(executable), "--version")
    with tempfile.TemporaryDirectory(prefix="amanecer-release-smoke-") as tmp:
        path = Path(tmp) / "image.raw"
        path.write_bytes(b"amanecer release verification\n")
        args = ["image", "info", str(path), "--json"]
        report = json.loads(capture(str(executable), *args))
        if not report["ok"] or report["result"]["size"] != path.stat().st_size:
            raise ValueError("the packaged CLI did not correctly inspect a raw image")
        checks["cli_version"] = version
        checks["cli_image_info"] = True
        manifest = path.with_suffix(".json")
        verified = json.loads(capture(str(executable), "image", "verify", str(path), "--log",
                                      str(manifest), "--no-run-summary", "--json"))
        document = json.loads(manifest.read_bytes())
        identity = document["deterministic"]["software"]["executable_sha256"]
        if (not verified["ok"] or verified["manifest"]["deterministic_sha256"] != document["deterministic_sha256"]
                or identity != digest(executable)):
            raise ValueError("the CLI manifest does not identify the packaged executable")
        checked = json.loads(capture(str(executable), "verify-output", str(manifest), "--json"))
        if not checked["ok"] or not checked["result"]["manifest_self_consistent"]:
            raise ValueError("the packaged CLI failed to verify its provenance manifest")
        checks["cli_provenance_sha256"] = identity
        if build_c_api and musl:
            checks.update(verify_musl_c_api(files, target, host, path, report))
        elif build_c_api:
            shared = next(path for name, (path, _) in files.items() if name.endswith((".dylib", ".so", ".dll")))
            library = ctypes.CDLL(str(shared))
            library.amanecer_call.argtypes = [ctypes.c_char_p, ctypes.POINTER(ctypes.c_void_p)]
            library.amanecer_call.restype = ctypes.c_int
            library.amanecer_free.argtypes = [ctypes.c_void_p]
            library.amanecer_free.restype = None
            response = ctypes.c_void_p()
            request = json.dumps({"op": "image.info", "params": {"image": str(path)}}).encode()
            try:
                status = library.amanecer_call(request, ctypes.byref(response))
                if status != 0 or not response.value or json.loads(ctypes.string_at(response)) != report:
                    raise ValueError("the packaged C API did not match the CLI image report")
            finally:
                library.amanecer_free(response)
            checks["c_api_image_info"] = True
    return checks


def verify_musl_c_api(files, target, host, image, report):
    default_compiler = "cc" if target == host else "musl-gcc"
    compiler = shlex.split(os.environ.get(f"CC_{target.replace('-', '_')}") or default_compiler)
    scratch = image.parent
    header = files["include/amanecer.h"][0]
    library_dir = files["lib/libamanecer.so"][0].parent
    source = scratch / "c-api-smoke.c"
    source.write_text('''#include <stdio.h>
#include "amanecer.h"

int main(int argc, char *argv[]) {
    char *response = NULL;
    if (argc != 2)
        return 2;
    int status = amanecer_call(argv[1], &response);
    if (status == 0 && response != NULL)
        puts(response);
    amanecer_free(response);
    return status;
}
''', encoding="utf-8")
    request = json.dumps({"op": "image.info", "params": {"image": str(image)}})
    checks = {}
    for kind, link in (
        ("shared", ["-L", str(library_dir), "-lamanecer", f"-Wl,-rpath,{library_dir}"]),
        ("static", ["-static", str(library_dir / "libamanecer.a"), "-lm", "-lpthread", "-ldl"]),
    ):
        executable = scratch / f"client-{kind}"
        subprocess.run([*compiler, "-Wall", "-Werror", "-I", str(header.parent), str(source),
                        *link, "-o", str(executable)], check=True, stdout=sys.stderr)
        if json.loads(capture(str(executable), request)) != report:
            raise ValueError(f"the musl {kind} C API did not match the CLI image report")
        checks[f"c_api_{kind}_image_info"] = True
    return checks


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", help="build target, defaulting to the Rust host")
    parser.add_argument("--source-date-epoch", type=int, help="build timestamp, defaulting to Git HEAD's commit time")
    parser.add_argument("--c-api", action="store_true", help="also package and verify the C ABI")
    parser.add_argument("--sbom", action="store_true", help="include reproducible CycloneDX release sidecars")
    parser.add_argument("--vendor-source", action="store_true", help="package Cargo sources and build with empty caches")
    parser.add_argument("--single-build", action="store_true", help="produce one report for an independent CI comparison")
    parser.add_argument("--output", type=Path, help="write packages and the verification report to a new directory")
    args = parser.parse_args()
    if args.output and args.output.exists():
        parser.error(f"output directory already exists: {args.output}")
    epoch = args.source_date_epoch
    if epoch is None:
        epoch = int(os.environ.get("SOURCE_DATE_EPOCH") or capture("git", "log", "-1", "--format=%ct"))
    if not 0 <= epoch <= 0xffffffff:
        parser.error("the build timestamp must fit in the gzip header")
    cargo, rustc = shutil.which("cargo"), shutil.which("rustc")
    if not cargo or not rustc:
        parser.error(f"Cargo and Rust {RUST_RELEASE} must be on PATH")
    version_info = dict(line.split(": ", 1) for line in capture(rustc, "-Vv").splitlines()[1:])
    if version_info["release"] != RUST_RELEASE:
        parser.error(f"expected Rust {RUST_RELEASE}, found {version_info['release']}")
    host = version_info["host"]
    target = args.target or host
    if not all(part.isascii() and part.replace("_", "").isalnum() for part in target.split("-")):
        parser.error("expected a Rust target triple")
    name = f"amanecer-{target}.tar.gz"
    with tempfile.TemporaryDirectory(prefix="amanecer-rust-release-") as tmp:
        work = Path(tmp).resolve()
        first, second = work / "first", work / "second"
        source_hash = snapshot(first)
        source_package = None
        sources = (first, second)
        if args.vendor_source:
            source_package = work / "amanecer-vendored-source.tar.gz"
            vendor_source(cargo, first, second, source_package, epoch)
            if args.single_build:
                sources = (second,)
        elif args.single_build:
            sources = (first,)
        else:
            shutil.copytree(first, second)
        payloads, archives = [], []
        sboms = {}
        for i, source in enumerate(sources, start=1):
            print(f"Building independent offline copy {i} for {target}", file=sys.stderr, flush=True)
            cargo_home = None
            if source_package:
                cargo_home = work / f"empty-cargo-home-{i}"
                cargo_home.mkdir()
            files = build(source, target, cargo, rustc, epoch, args.c_api, sources, cargo_home)
            if args.sbom:
                sboms = release_sbom.generate(source, source, cargo, target, epoch, cargo_home)
                files.update(sboms)
            package = source / name
            payloads.append(make_package(package, files, epoch))
            archives.append(digest(package))
        if len(sources) > 1:
            differences = [file for file in payloads[0] if payloads[0][file] != payloads[1][file]]
            if differences:
                mismatches = "\n".join(f"  {file}: {payloads[0][file]} != {payloads[1][file]}" for file in differences)
                raise ValueError(f"independent builds produced different payloads\n{mismatches}")
            if archives[0] != archives[1]:
                raise ValueError("independent builds produced different archives")
        staged = work / "packaged-smoke"
        with tarfile.open(package, "r:gz") as archive:
            archive.extractall(staged, members=(archive.getmember(name) for name in files))
        staged_files = {name: (staged / name, mode) for name, (_, mode) in files.items()}
        checks = verify_artifacts(staged_files, target, host, args.c_api)
        result = {"archive": name, "archive_sha256": archives[0], "payload_sha256": payloads[0],
                  "source_sha256": source_hash, "source_date_epoch": epoch, "rustc": version_info,
                  "cargo": capture(cargo, "--version"), "host_platform": platform.platform(),
                  "python": platform.python_version(), "zlib": zlib.ZLIB_RUNTIME_VERSION,
                  "target": target, "cargo_offline": True, "independent_builds": len(sources), "smoke": checks}
        if source_package:
            result["vendored_source"] = {"archive": source_package.name, "sha256": digest(source_package),
                                         "built_from_archive_with_empty_cargo_home": True}
        encoded = json.dumps(result, indent=2, sort_keys=True) + "\n"
        if args.output:
            args.output.mkdir(parents=True)
            shutil.copyfile(package, args.output / name)
            if source_package:
                shutil.copyfile(source_package, args.output / source_package.name)
            for filename, (path, _) in sboms.items():
                shutil.copyfile(path, args.output / filename)
            (args.output / "release-check.json").write_text(encoded, encoding="utf-8")
        print(encoded, end="")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        sys.exit(f"release check failed: {error}")
