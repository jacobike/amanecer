"""Writing a raw image of a (virtual) disk: sparse where it reads as zeros, never filling the output.

A virtual disk is often far larger than what it stores (a 100 GiB VirtualBox disk holding 230 MiB);
written densely, its raw image fills the output disk with zeros. Zero chunks are skipped with a seek,
so the output file system leaves holes where it can, and the write stops with an error while some
free space is left rather than filling the disk.
"""
from __future__ import annotations

import hashlib
import os
import shutil

CHUNK = 8 << 20
FREE_MARGIN = 256 << 20          # stop before the output volume has less than this left
_ZERO = bytes(CHUNK)


def write_raw(f, read, size: int, chunk: int = CHUNK) -> str:
    """Write bytes [0, size) of read(offset, n) to the open file f; returns their SHA-256.
    Chunks of zeros become holes. OSError when the output volume runs low."""
    h = hashlib.sha256()
    try:
        out_dir = os.path.dirname(os.path.abspath(f.name))
    except (AttributeError, TypeError):
        out_dir = None
    written = 0
    for off in range(0, size, chunk):
        n = min(chunk, size - off)
        b = read(off, n)
        h.update(b)
        if b == (_ZERO if n == CHUNK else bytes(n)):
            continue
        if out_dir is not None and written % (64 * CHUNK) == 0:
            free = shutil.disk_usage(out_dir).free
            if free < FREE_MARGIN + n:
                raise OSError(f"output volume nearly full ({free >> 20} MiB free) after writing "
                              f"{off >> 20} MiB of {size >> 20} MiB; free space or choose another output")
        f.seek(off)
        f.write(b)
        written += n
    f.truncate(size)
    return h.hexdigest()
