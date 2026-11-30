"""Container plugins. To add a format, create containers/<name>/plugin.py with
NAME, DESCRIPTION, find(image), reconstruct(image, offset, host_free,
cluster, log) -> core.reconstruction.Reconstruction and file_layout(read, size)
(the layout of an intact container file), then list it below.
See docs/adding-a-container.md."""
from __future__ import annotations

import importlib

PLUGINS = [
    "amanecer.containers.vhdx.plugin",
    "amanecer.containers.vhd.plugin",
    "amanecer.containers.vmdk.plugin",
    "amanecer.containers.qcow2.plugin",
    "amanecer.containers.vdi.plugin",
]


def plugins():
    return [importlib.import_module(m) for m in PLUGINS]
