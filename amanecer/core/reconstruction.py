"""The contract between container plugins and everything downstream.

A container plugin (VHDX today; VMDK, VHD or AVHDX tomorrow) rebuilds a
container from a host image and returns a `Reconstruction`. File-system code
(per-file verdicts, extraction, anchors) only ever talks to this interface, so it
works unchanged for every container format.
"""
from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Callable

Reader = Callable[[int, int], bytes]


class Reconstruction(ABC):
    kind: str = "?"              # short name of the container format, e.g. "vhdx"
    virtual_size: int = 0        # size of the virtual disk the container holds
    guest_volumes: list = []     # byte offsets of guest file systems found on it
    notes: list = []             # human-readable remarks for the report

    def unconfirmed_bytes(self, voffset: int, length: int) -> int:
        """Bytes of a virtual range whose placement no evidence fixes (0 if the format cannot tell)."""
        return 0

    @abstractmethod
    def virtual_reader(self) -> Reader:
        """read(offset, n) on the virtual disk. Unmapped ranges read as zeros."""

    @abstractmethod
    def host_ranges(self, voffset: int, length: int) -> list[tuple[int, int, int | None]]:
        """Split a virtual-disk range into (voffset, length, host_offset) pieces.
        host_offset is None where the range is not mapped to the host image."""

    @abstractmethod
    def write(self, outdir: str, extra: dict | None = None) -> dict:
        """Write the container's own outputs into outdir and return its report."""
