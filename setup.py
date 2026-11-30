# SPDX-License-Identifier: GPL-3.0-or-later
"""Copies the data folders that live beside the package in the repository (operation schemas,
adapter manifests, generated MCP/UTCP files, the capability catalogue) into the built package as
amanecer/_data/, where amanecer.interface.registry looks for them. A source checkout uses the
folders directly."""
import os
import shutil

from setuptools import setup
from setuptools.command.bdist_wheel import bdist_wheel
from setuptools.command.build_py import build_py

HERE = os.path.dirname(os.path.abspath(__file__))
DATA = ("schemas", "adapters", "generated",
        "catalogue/tools", "catalogue/schema", "catalogue/generated")


class build_py_data(build_py):
    def run(self):
        super().run()
        dest = os.path.join(self.build_lib, "amanecer", "_data")
        for rel in DATA:
            src = os.path.join(HERE, *rel.split("/"))
            if not os.path.isdir(src):
                raise SystemExit(f"setup.py: data folder {rel} is missing (an incomplete source tree)")
            out = os.path.join(dest, *rel.split("/"))
            if os.path.isdir(out):
                shutil.rmtree(out)
            shutil.copytree(src, out, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))


class PlatformWheel(bdist_wheel):
    def get_tag(self):
        # The Rust executable is platform-specific and does not use the Python ABI.
        _, _, platform = super().get_tag()
        return "py3", "none", platform


setup(cmdclass={"build_py": build_py_data, "bdist_wheel": PlatformWheel})
