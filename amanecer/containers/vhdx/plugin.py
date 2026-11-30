"""VHDX container plugin: the four names every container plugin provides."""
from __future__ import annotations

from .assemble import find_vhdx_headers, reconstruct

__all__ = ["NAME", "DESCRIPTION", "find", "reconstruct", "file_layout"]

NAME = "vhdx"
DESCRIPTION = "Hyper-V virtual hard disk v2 (MS-VHDX), dynamic, fixed or differencing (.avhdx checkpoint)"


def find(image):
    """[(host_offset, one-line summary)] of candidate containers in the image."""
    out = []
    for h, info in find_vhdx_headers(image):
        kind = "differencing (checkpoint) " if info.has_parent else ""
        if info.has_parent and info.parent_locator.get("parent_linkage"):
            kind += f"parent={info.parent_locator['parent_linkage']} "
        out.append((h, f"{kind}creator={info.creator!r} block={info.block_size} virtual={info.virtual_size >> 20} MiB"
                       + ("; " + "; ".join(info.warnings) if info.warnings else "")))
    return out


def file_layout(read, size):
    """Layout of an intact (or truth-mapped) VHDX file."""
    from .assemble import layout
    return layout(read)
