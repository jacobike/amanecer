"""Differencing chains: Hyper-V checkpoints (.avhdx), VHD differencing disks, VMDK delta links,
qcow2 backing files and VDI differencing images.

A child container stores only the blocks the guest changed after the parent was frozen. The
guest disk is the child laid over its parent: a block (or sector, where the format keeps sector
bitmaps) the child holds comes from the child, an explicit zero block reads as zeros, and
everything else falls through to the parent, and so on down the chain.

Parents are recognised by the identifiers the formats themselves record:

  format  child records                                  parent carries
  VHDX    parent_linkage in the parent locator (MS-VHDX  DataWriteGuid in its header
          2.6.2.6)
  VHD     Parent Unique Id in the dynamic header         Unique Id in the footer
  VMDK    parentCID in the descriptor                    CID in the descriptor
  VDI     uuidLinkage                                    uuidCreate
  qcow2   only a backing file name                       nothing; matched by name and size (weak)

Each layer is a `Result` (a container recovered from the host, or an intact file given with
--parent, mapped one to one).
"""
from __future__ import annotations

import hashlib
import json
import os

from ...core.mapping import Extent, FileMap
from ...core.reconstruction import Reconstruction
from ...fs.partitions import find_ntfs_volumes
from .assemble import Result, make_vreader
from .layout import ABSENT, ZERO

MiB = 1 << 20


def file_result(image, layout) -> Result:
    """An intact container file as a chain layer (its file offsets are its own 'host' offsets)."""
    fm = FileMap(image, [Extent(0, image.size, 0, "given-file")], name=getattr(image, "path", ""))
    return Result(0, layout, fm, image.size)


def open_parent(path, plugins):
    """An intact container file given by the user, as a chain layer (or None)."""
    from ...core.image import Image
    with open(path, "rb") as f:
        head = f.read(64)
    if head.startswith(b"# Disk DescriptorFile"):
        # a VMDK descriptor: the set of extent files next to it
        from ..vmdk import extentset
        got = extentset.open_set(path)
        if got is not None:
            r, _img = got
            r.layout.ids.setdefault("names", []).append(os.path.basename(path))
            r.notes.append(f"given parent file {path} (VMDK descriptor and its extents)")
            return r
    img = Image(path, "raw")                     # the container file itself, not its guest
    probe = FileMap(img, [Extent(0, img.size, 0, "given-file")])
    for p in plugins:
        L = None
        try:
            if p.find(img):
                L = p.file_layout(probe.read, img.size)
        except Exception:
            L = None
        if L is not None and L.block_size:
            L.ids.setdefault("names", []).append(os.path.basename(path))
            r = file_result(img, L)
            r.notes.append(f"given parent file {path}")
            return r
    img.close()
    return None


def parent_match(child, cand) -> str | None:
    """How `cand` (a Layout) is identified as the parent of `child` (a Layout): the matching
    identifier, 'name+size' for a weak qcow2 match, or None."""
    p = child.parent
    if not p or cand is child:
        return None
    contradicted = False
    for k, v in (p.get("match") or {}).items():
        wanted = [x for x in (v if isinstance(v, list) else [v]) if x]
        if wanted and cand.ids.get(k) in wanted:
            return k
        if wanted and k == "vmdk_cid" and cand.ids.get(k):
            # a VMDK's CID changes on every write, so a parent whose CID differs is not the one
            # the delta was written against, whatever its name
            contradicted = True
    if contradicted:
        return None
    name = (p.get("name") or "").replace("\\", "/").rsplit("/", 1)[-1].lower()
    if name and name in [n.lower() for n in cand.ids.get("names", [])]:
        return "name"
    if not p.get("match") and cand.virtual_size == child.virtual_size and p.get("allow_size_match"):
        return "name+size"
    return None


def build_chain(child: Result, pool: list, labels=None):
    """[(Result, label, how)] from child down to the last parent found in `pool`."""
    labels = labels or {}
    out, cur, seen = [(child, labels.get(id(child), "child"), "top")], child, {id(child)}
    while cur.layout.parent:
        hits = [(r, parent_match(cur.layout, r.layout)) for r in pool if id(r) not in seen]
        hits = [(r, h) for r, h in hits if h]
        if not hits:
            break
        strong = [x for x in hits if x[1] not in ("name+size",)]
        if not strong and len(hits) > 1:
            break                                 # several same-sized candidates: ambiguous
        r, how = (strong or hits)[0]
        out.append((r, labels.get(id(r), "parent"), how))
        seen.add(id(r))
        cur = r
    return out


def reassemble_child(reconstruct, res, pool, labels=None, **kw):
    """Merge a recovered child with its parent chain found in `pool`.

    A child stores many of the same guest bytes as its parent (a changed cluster is stored whole),
    so guest anchors match at the parent's copy too: a child reassembled on its own can borrow
    pieces of its parent. The child is therefore reassembled again, `reconstruct(base=...,
    exclude=...)`, with the guest read through the parent and the host ranges the parent layers
    occupy excluded. The better of the two is kept. Returns (child Result, [layers])."""
    layers = build_chain(res, pool, labels)
    if len(layers) == 1:
        return res, layers
    below = ChainResult(layers[1:])
    exclude = [(e.host_offset, e.length) for r, _l, _h in layers[1:] if r.fmap.extents
               and r.fmap.extents[0].source != "given-file" for e in r.fmap.extents if e.host_offset >= 0]
    res2 = reconstruct(base=below.virtual_reader(), exclude=exclude)

    def key(r):
        full = sum(1 for v in r.block_status().values() if v >= 1.0)
        borrowed = sum(max(0, min(e.host_offset + e.length, h + n) - max(e.host_offset, h))
                       for e in r.fmap.extents for h, n in exclude)
        return (-borrowed, full)
    if key(res2) >= key(res):
        if labels is not None and id(res) in labels:
            labels[id(res2)] = labels[id(res)]
        names = res.layout.ids.get("names")
        if names:
            res2.layout.ids.setdefault("names", list(names))
        res = res2
        pool = [res if x is layers[0][0] else x for x in pool]
    return res, build_chain(res, pool, labels)


class ChainResult(Reconstruction):
    """The guest disk of a differencing chain, top layer first."""

    def __init__(self, layers):
        self.layers = layers                      # [(Result, label, how)]
        self.top = layers[0][0]
        self.notes = []
        self.guest_volumes = []
        self._reader = None
        top = self.top.layout
        if top.parent and len(layers) == 1:
            self.notes.append("parent not found; unchanged blocks read as zeros")
        elif layers[-1][0].layout.parent:
            self.notes.append(f"chain ends at {layers[-1][1]!r}, which itself has a parent that was not "
                              f"found; blocks absent from every layer read as zeros")
        self.guest_volumes = list(find_ntfs_volumes(self.virtual_reader(), self.virtual_size))

    kind = "chain"

    @property
    def virtual_size(self):
        return self.top.layout.virtual_size

    def virtual_reader(self):
        if self._reader is None:
            r = None
            for res, _l, _h in reversed(self.layers):
                r = make_vreader(res.fmap, res.layout, r)
            self._reader = r
        return self._reader

    def _walk(self, v, n, depth=0):
        """[(voffset, length, layer index or None)] for virtual range [v, v+n)."""
        if depth >= len(self.layers):
            return [(v, n, None)]
        L = self.layers[depth][0].layout
        out, pos, end = [], v, v + n
        while pos < end:
            st, _info, take = L.segment(pos, end)
            if st == ABSENT:
                out += self._walk(pos, take, depth + 1)
            elif st == ZERO:
                out.append((pos, take, ("zero", depth)))
            else:
                out.append((pos, take, depth))
            pos += take
        return out

    def host_ranges(self, voffset, length):
        out = []
        for v, n, k in self._walk(voffset, length):
            if isinstance(k, int):
                out += self.layers[k][0].host_ranges(v, n)
            else:
                out.append((v, n, None))
        return out

    def unconfirmed_bytes(self, voffset, length, depth=0):
        """Bytes of a virtual range whose source no evidence fixes: stored where a layer's placement
        is unconfirmed, or in a partially present block whose sector bitmap lies there (which layer
        supplies each of its sectors is then a guess)."""
        if depth >= len(self.layers):
            return 0
        res = self.layers[depth][0]
        L = res.layout
        total, pos, end = 0, voffset, voffset + length
        while pos < end:
            st, _info, take = L.segment(pos, end)
            if L.partial and res.bitmap_unconfirmed(pos // L.block_size):
                total += take
            elif st == ABSENT:
                total += self.unconfirmed_bytes(pos, take, depth + 1)
            elif st != ZERO:
                total += res.unconfirmed_bytes(pos, take)
            pos += take
        return total

    def attribution(self, unit: int | None = None):
        """Bytes served by each layer, and per block of `unit` bytes (default: the top layer's block
        size) the layer it comes from ('mixed' if several)."""
        unit = unit or self.top.layout.block_size
        served = [0] * len(self.layers)
        zero = absent = 0
        blocks = {}
        for v, n, k in self._walk(0, self.virtual_size):
            if isinstance(k, int):
                served[k] += n
                tag = k
            elif k is None:
                absent += n
                tag = "absent"
            else:
                zero += n
                tag = "zero"
            b0, b1 = v // unit, (v + n - 1) // unit
            for b in range(b0, b1 + 1):
                if b not in blocks:
                    blocks[b] = tag
                elif blocks[b] != tag:
                    blocks[b] = "mixed"
        return served, zero, absent, blocks

    def report(self):
        served, zero, absent, blocks = self.attribution()
        unit = self.top.layout.block_size
        names = [lab for _r, lab, _h in self.layers]
        runs, prev = [], None
        for b in sorted(blocks):
            t = blocks[b]
            t = names[t] if isinstance(t, int) else t
            if runs and t == prev and runs[-1]["last_block"] == b - 1:
                runs[-1]["last_block"] = b
            else:
                runs.append(dict(first_block=b, last_block=b, layer=t))
            prev = t
        return dict(
            tool="amanecer", container="chain", virtual_size=self.virtual_size, block_unit=unit,
            layers=[dict(label=lab, container=r.layout.kind, matched_by=how, header_host_offset=r.header_host,
                         bytes_served=served[i], blocks_present_in_layer=len(list(r.layout.stored_ranges())),
                         parent_reference=r.layout.parent, identifiers={k: v for k, v in r.layout.ids.items()
                                                                        if k != "names"})
                    for i, (r, lab, how) in enumerate(self.layers)],
            bytes_explicit_zero=zero, bytes_in_no_layer=absent,   # zero blocks (any layer) / in no layer
            block_sources=runs[:20000], guest_ntfs_volumes=self.guest_volumes, notes=self.notes)

    def write(self, outdir: str, extra: dict | None = None, guest_raw: bool = True) -> dict:
        os.makedirs(outdir, exist_ok=True)
        rep = self.report()
        if guest_raw:
            from ...core.rawout import write_raw
            with open(os.path.join(outdir, "guest.raw"), "wb") as f:
                rep["sha256_guest_raw"] = write_raw(f, self.virtual_reader(), self.virtual_size)
        rep.update(extra or {})
        with open(os.path.join(outdir, "chain.json"), "w") as f:
            json.dump(rep, f, indent=2, default=str)
        return rep
