"""VMDK container plugin: hosted monolithic sparse extents (including delta links),
stream-optimized extents (compressed grains; also the disks inside an OVA), and sets of files
named by a text descriptor (flat, split sparse and split flat extents, ESX vmfs / vmfsThin;
extentset.py)."""
from __future__ import annotations

from ..common.assemble import Assembler
from ..common.layout import Layout
from . import descriptor as dsc
from . import extentset
from . import format as vmdk
from . import stream

__all__ = ["NAME", "DESCRIPTION", "find", "reconstruct", "file_layout"]

NAME = "vmdk"
DESCRIPTION = ("VMware virtual disk (monolithicSparse, delta link, streamOptimized / OVA; descriptor sets: "
               "monolithicFlat, twoGbMaxExtentSparse/Flat, vmfs, vmfsThin)")
MiB = 1 << 20


def _links(info):
    cid, pcid = info.desc("CID").lower(), info.desc("parentCID").lower()
    ids = {"vmdk_cid": cid} if cid else {}
    parent = None
    if pcid and pcid != "ffffffff":
        parent = dict(match={"vmdk_cid": pcid}, name=info.desc("parentFileNameHint"))
    return ids, parent


def layout(read) -> Layout | None:
    info = vmdk.parse(read)
    if not info.valid:
        return None
    ids, parent = _links(info)
    if info.stream_optimized:
        L = stream.stream_layout(read, info)
        L.ids, L.parent = ids, parent
        return L
    gs = info.grain_size * 512
    meta_end = max(info.overhead * 512, (info.gd_offset + 1) * 512)
    fsize = max([f + gs for f in info.grains.values()] + [meta_end])
    if parent:
        info.warnings.append(f"delta link; parent {parent['name']!r} (CID {parent['match']['vmdk_cid']}) "
                             f"is needed for unchanged grains")
    return Layout("vmdk", info.capacity * 512, gs, dict(info.grains), fsize, "", list(info.warnings),
                  dict(version=info.version, flags=info.flags, grain_size=gs, descriptor=info.descriptor[:2000]),
                  metadata_end=meta_end, zero=set(info.zero_grains), parent=parent, ids=ids)


def find(image):
    out = []
    for h in image.find_all(vmdk.MAGIC, align=512):
        info = vmdk.parse_header(image.read(h, 512))
        if not info.valid:
            continue
        kind = "stream-optimized" if info.stream_optimized else "sparse"
        if info.stream_optimized and info.gd_offset == vmdk.GD_AT_END:
            kind += " (tables at end)"
        if h >= 512 and image.read(h - 512 + 257, 5) == b"ustar":
            kind += " in a tar/OVA archive"
        out.append((h, f"{kind} v{info.version} grain={info.grain_size * 512} virtual={info.capacity >> 11} MiB"))
    for h, d in dsc.find(image):
        types = sorted({e.type for e in d.extents})
        out.append((h, f"descriptor createType={d.create_type or '?'} extents={len(d.extents)} ({'/'.join(types)}) "
                       f"virtual={d.capacity >> 20} MiB" + (f" parentCID={d.parent_cid}" if d.parent_cid else "")))
    out.sort()
    return out


def reconstruct(image, offset: int, host_free=None, cluster: int = 4096, log=print, host_limit=None, hint=(),
                base=None, exclude=(), **_kw):
    if image.read(offset, len(dsc.MAGIC)) == dsc.MAGIC:
        d = dsc.read_at(image, offset)
        if d is not None:
            return extentset.reconstruct(image, offset, d, host_free, cluster, log=log, host_limit=host_limit,
                                         hint=hint, base=base, exclude=exclude)
    info = vmdk.parse_header(image.read(offset, 512))
    if info.valid and info.stream_optimized:
        res = stream.StreamAssembler(image, offset, host_free or [], cluster, log=log, host_limit=host_limit).run()
        res.layout.ids, res.layout.parent = _links(vmdk.parse(res.fmap.read))
        return res
    return Assembler(image, offset, layout, host_free or [], cluster, log=log, host_limit=host_limit, hint=hint,
                     base=base, exclude=exclude).run()


def file_layout(read, size):
    """Layout of an intact (or truth-mapped) VMDK extent."""
    return layout(read)
