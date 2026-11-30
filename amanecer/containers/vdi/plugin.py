"""VDI container plugin (VirtualBox dynamic, fixed and differencing images)."""
from __future__ import annotations

from ..common.assemble import Assembler
from ..common.layout import Layout
from . import format as vdi

__all__ = ["NAME", "DESCRIPTION", "find", "reconstruct", "file_layout"]

NAME = "vdi"
DESCRIPTION = "VirtualBox disk image (dynamic, fixed or differencing)"


def layout(read) -> Layout | None:
    info = vdi.parse(read)
    if not info.valid:
        return None
    bs = info.block_size
    fsize = max([f + bs for f in info.blocks.values()] + [info.off_data])
    diff = info.image_type == vdi.TYPE_DIFF
    parent = dict(match={"vdi_uuid": info.uuid_linkage}) if diff and info.uuid_linkage else None
    return Layout("vdi", info.disk_size, bs, dict(info.blocks), fsize, info.banner, list(info.warnings),
                  dict(image_type=info.image_type, block_size=bs, uuid_create=info.uuid_create,
                       uuid_linkage=info.uuid_linkage or None, blocks_allocated=info.n_allocated),
                  metadata_end=info.off_data, zero=set(info.zero) if diff else set(), parent=parent,
                  ids={"vdi_uuid": info.uuid_create} if info.uuid_create else {})


def find(image):
    out = []
    for x in image.find_all(vdi.SIG_BYTES):
        h = x - 0x40
        if h < 0 or h % 512:
            continue
        info = vdi.parse_header(image.read(h, 512))
        if info.valid:
            kind = {1: "dynamic", 2: "fixed", 3: "undo", 4: "differencing"}.get(info.image_type, "?")
            out.append((h, f"{kind} block={info.block_size} virtual={info.disk_size >> 20} MiB "
                           f"allocated={info.n_allocated}/{info.n_blocks}"))
    return out


def reconstruct(image, offset: int, host_free=None, cluster: int = 4096, log=print, host_limit=None, hint=(),
                base=None, exclude=(), **_kw):
    return Assembler(image, offset, layout, host_free or [], cluster, log=log, host_limit=host_limit, hint=hint,
                     base=base, exclude=exclude).run()


def file_layout(read, size):
    """Layout of an intact (or truth-mapped) VDI file."""
    return layout(read)
