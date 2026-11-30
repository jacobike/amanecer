"""Outputs every container shares: the rebuilt container file, the guest disk as raw, and report.json."""
from __future__ import annotations

import json

from .layout import overlay_read

CHUNK = 8 << 20


def write_container(res, path: str, replayed: bool = False) -> str:
    """The container file as reassembled; with replayed, with the layout's overlay (the VHDX log
    replayed into it, the log then marked empty) applied."""
    from ...core.rawout import write_raw
    read = overlay_read(res.fmap.read, res.layout.overlay) if replayed else res.fmap.read
    size = max([res.file_size] + [o + len(b) for o, b in res.layout.overlay]) if replayed else res.file_size
    with open(path, "wb") as f:
        return write_raw(f, read, size)           # unplaced ranges are holes; stops before the disk fills


def write_virtual_disk(res, path: str) -> str:
    """The guest disk as a raw image: sparse where it reads as zeros (core.rawout)."""
    from ...core.rawout import write_raw
    with open(path, "wb") as f:
        return write_raw(f, res.virtual_reader(), res.virtual_size)


def report(res, extra: dict | None = None) -> dict:
    L = res.layout
    status = res.block_status()
    lost = [b for b, frac in status.items() if frac < 1.0]
    return dict(
        tool="amanecer",
        container=L.kind,
        header_host_offset=res.header_host,
        creator=L.creator,
        virtual_size=L.virtual_size,
        block_size=L.block_size,
        file_size=res.file_size,
        payload_blocks_present=len(status),
        payload_blocks_fully_mapped=len(status) - len(lost),
        payload_blocks_incomplete=sorted(lost)[:10000],
        guest_ntfs_volumes=res.guest_volumes,
        fragments=res.fragments,
        unconfirmed_file_ranges=[dict(file_offset=a, length=b - a) for a, b in res.unconfirmed],
        notes=res.notes,
        warnings=L.warnings,
        format_details=L.details,
        **(extra or {}),
    )


def write_report(res, path: str, extra=None) -> dict:
    r = report(res, extra)
    with open(path, "w") as f:
        json.dump(r, f, indent=2, default=str)
    return r
