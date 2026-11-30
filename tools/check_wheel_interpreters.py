#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Install a release wheel offline and verify it under each supplied interpreter."""

import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile

from check_release_wheel import SMOKE
from check_rust_release import ROOT, digest


VERIFY_IMAGE = """
import json, platform, sys
import amanecer_engine
params = {"image": sys.argv[1]}
reply = json.loads(amanecer_engine.call(json.dumps({"op":"image.verify", "params":params})))
print(json.dumps([platform.machine(), platform.python_version(), reply]))
"""


def check(python, wheel, fixture, cli_result):
    with tempfile.TemporaryDirectory(prefix="amanecer-abi-") as folder:
        root = Path(folder)
        subprocess.run([python, "-m", "venv", str(root)], check=True)
        executable = root / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
        subprocess.run([executable, "-I", "-m", "pip", "--isolated", "--disable-pip-version-check",
                        "install", "--no-index", "--no-deps", wheel], check=True,
                       stdout=subprocess.DEVNULL)
        site = subprocess.check_output([executable, "-I", "-c",
                                        "import sysconfig; print(sysconfig.get_path('platlib'))"], text=True).strip()
        subprocess.run([executable, "-I", "-c", SMOKE, site, root / "test.raw"], check=True)
        output = subprocess.check_output([executable, "-I", "-c", VERIFY_IMAGE, fixture])
        arch, version, reply = json.loads(output)
        if reply != cli_result:
            raise ValueError(f"CPython {version} ({arch}): E01 verification differs from the packaged CLI")
        return dict(python=version, machine=arch, logged_raw_verified=True,
                    ewf_stored_hashes=reply["result"]["checks"])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--wheel", type=Path, required=True)
    parser.add_argument("--cli", type=Path, required=True)
    parser.add_argument("--python", type=Path, action="append", required=True)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    fixture = ROOT / "tests/fixtures/fx.E01"
    expected = json.loads(subprocess.check_output([args.cli.resolve(), "image", "verify", fixture, "--json"]))
    if not expected["ok"] or expected["result"]["checks"] != {"md5": True, "sha1": True}:
        raise ValueError("the packaged CLI failed the E01 stored hash check")
    report = dict(cli_sha256=digest(args.cli), wheel_sha256=digest(args.wheel), fixture_sha256=digest(fixture),
                  interpreters=[check(python, args.wheel.resolve(), fixture, expected) for python in args.python])
    result = json.dumps(report, indent=2) + "\n"
    if args.output:
        args.output.write_text(result, encoding="utf-8")
    else:
        print(result, end="")


if __name__ == "__main__":
    main()
