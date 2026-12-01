"""A VMDK made of several files: a text descriptor and the extents it lists (monolithicFlat,
twoGbMaxExtentSparse, twoGbMaxExtentFlat, vmfs, vmfsThin; also delta links of these).

The shared assembler maps one file onto the host. A set is handled as one *composite* file: extent
k occupies composite offsets [k * stride, k * stride + its file size), with the stride a power of
two larger than the host image, so no placement of one extent can run into the next. The layout
maps virtual blocks into that space: a FLAT/VMFS extent block for block, a SPARSE extent through
its own grain directory (read at its composite base), a ZERO extent as zero blocks. Guest anchors,
seeds, host MFT hints and chains then work unchanged.

Where each extent starts on the host:
* a SPARSE extent at a "KDMV" header whose capacity is the extent's size. Several headers can fit
  one extent (split extents are mostly the same size): a host MFT record that names the file
  (`<disk>-s002.vmdk`) settles it; otherwise every assignment (up to MAX_PERMUTATIONS) is
  assembled and the one whose guest files verify best is kept, and reported as inferred;
* a FLAT extent 0 at the guest's sector 0: a GPT whose backup header is at the disk's last sector,
  or an MBR/boot sector whose partition holds a file system boot sector;
* later FLAT extents wherever the guest's anchors put them (like any fragment).
"""
from __future__ import annotations

import itertools
import math
import os
import re
import struct

from ...core.mapping import Extent, FileMap
from ..common.assemble import Assembler, Result
from ..common.layout import Layout
from ...fs.fat import probe_fat1216
from . import descriptor as dsc
from . import format as vmdk

MiB = 1 << 20
MAX_PERMUTATIONS = 24
MAX_BLOCKS = 1 << 25      # a bound on the block map (2 TiB in 64 KiB blocks); beyond it the descriptor is refused


def _stride(size_bound: int) -> int:
    return 1 << max(30, (max(1, size_bound) - 1).bit_length())


def _block_size(d: dsc.Descriptor, grains) -> int:
    bs = MiB
    for e in d.extents:
        if e.size:
            bs = math.gcd(bs, e.size)
        if e.type in dsc.FLAT_TYPES and e.offset:
            bs = math.gcd(bs, e.offset * 512)
    for g in grains:
        bs = math.gcd(bs, g)
    return max(512, bs)


def make_layout(d: dsc.Descriptor, stride: int):
    """parse(read) -> Layout of the composite file of this descriptor's extents."""

    def parse(read) -> Layout | None:
        if not d.extents:
            return None
        sub, grains, warn, pending = {}, [], list(d.warnings), 0
        for k, e in enumerate(d.extents):
            if e.type in dsc.SPARSE_TYPES:
                base = k * stride
                info = vmdk.parse(lambda o, n, b=base: read(b + o, n))
                if info.valid and not info.stream_optimized:
                    if info.capacity * 512 != e.size:
                        warn.append(f"extent {k} ({e.filename}): header capacity {info.capacity} sectors, "
                                    f"descriptor {e.sectors}")
                    sub[k] = info
                    grains.append(info.grain_size * 512)
                else:
                    pending += 1
        bs = _block_size(d, grains)
        blocks, zero, tables, files = {}, set(), [], []
        if sum(-(-e.size // bs) for e in d.extents if e.type in dsc.FLAT_TYPES or e.type == "ZERO") > MAX_BLOCKS:
            raise ValueError(f"descriptor extents need more than {MAX_BLOCKS} blocks of {bs} bytes")
        for k, e in enumerate(d.extents):
            base, v0 = k * stride, e.start // bs
            if e.type in dsc.FLAT_TYPES:
                for i in range(0, e.size, bs):
                    blocks[v0 + i // bs] = base + e.offset * 512 + i
                files.append((k, e.filename, base, e.offset * 512 + e.size))
            elif e.type == "ZERO":
                zero.update(range(v0, v0 + -(-e.size // bs)))
            elif k in sub:
                info = sub[k]
                gs = info.grain_size * 512
                per = gs // bs
                end = max(info.overhead * 512, (info.gd_offset + 1) * 512)
                for g, off in info.grains.items():
                    for j in range(per):
                        blocks[v0 + g * per + j] = base + off + j * bs
                    end = max(end, off + gs)
                for g in info.zero_grains:
                    zero.update(range(v0 + g * per, v0 + (g + 1) * per))
                tables.append((base, max(info.overhead * 512, 512)))
                files.append((k, e.filename, base, end))
                warn += [f"extent {k}: {w}" for w in info.warnings]
            elif e.type in dsc.SPARSE_TYPES:
                warn.append(f"extent {k} ({e.filename}): sparse header not located (yet); its grains read as absent")
                files.append((k, e.filename, base, 0))
            else:
                warn.append(f"extent {k} ({e.filename}): type {e.type} is not supported; reads as absent")
        fsize = max([b + n for _k, _f, b, n in files] + [f + bs for f in blocks.values()] + [1])
        ids = {"vmdk_cid": d.cid} if d.cid else {}
        parent = None
        if d.parent_cid:
            parent = dict(match={"vmdk_cid": d.parent_cid}, name=d.get("parentFileNameHint"))
            warn.append(f"delta link; parent {parent['name']!r} (CID {d.parent_cid}) is needed for unchanged grains")
        det = dict(extent_set=True, descriptor=d.text[:4000], stride=stride, pending=pending,
                   extent_files=[dict(index=k, file=f, composite_base=b, size=n) for k, f, b, n in files],
                   **d.summary())
        return Layout("vmdk", d.capacity, bs, blocks, fsize, d.create_type, warn, det,
                      metadata_end=tables[0][1] if tables and tables[0][0] == 0 else 0, zero=zero,
                      parent=parent, ids=ids, reparse=bool(pending) or bool(sub), tables=tables)
    return parse


# --- intact sets (files present) ------------------------------------------------------------------
class SetImage:
    """The composite file of an intact set, from the extent files next to the descriptor."""

    def __init__(self, path: str):
        self.path = path
        with open(path, "rb") as f:
            self.desc = dsc.parse(dsc.text_of(f.read(dsc.MAX_TEXT)))
        self.files, bound = [], 0
        folder = os.path.dirname(os.path.abspath(path))
        for e in self.desc.extents:
            p = os.path.join(folder, os.path.basename(e.filename)) if e.filename else None
            fh = open(p, "rb") if p and os.path.exists(p) else None
            self.files.append(fh)
            if fh:
                fh.seek(0, 2)
                bound = max(bound, fh.tell())
        self.stride = _stride(bound + MiB)
        self.size = len(self.desc.extents) * self.stride

    def read(self, o: int, n: int) -> bytes:
        out = bytearray()
        while n > 0:
            k, w = divmod(o, self.stride)
            take = min(n, self.stride - w)
            fh = self.files[k] if 0 <= k < len(self.files) else None
            b = b""
            if fh is not None:
                fh.seek(w)
                b = fh.read(take)
            out += b + bytes(take - len(b))
            o, n = o + take, n - take
        return bytes(out)

    def find_all(self, needle, align=1, start=0, end=None):
        return iter(())

    def close(self):
        for fh in self.files:
            if fh:
                fh.close()

    def __enter__(self):
        return self

    def __exit__(self, *a):
        self.close()


def open_set(path: str):
    """(Result, SetImage) for an intact set given as its descriptor file, or None."""
    img = SetImage(path)
    if not img.desc.extents:
        img.close()
        return None
    L = make_layout(img.desc, img.stride)(img.read)
    missing = [e.filename for e, fh in zip(img.desc.extents, img.files) if fh is None and e.type != "ZERO"]
    if missing:
        L.warnings.append(f"extent files not found next to the descriptor: {missing}")
    fm = FileMap(img, [Extent(0, img.size, 0, "given-set")], name=path)
    res = Result(0, L, fm, L.file_size)
    res.__class__ = SetResult
    return res, img


# --- deleted sets on a host -----------------------------------------------------------------------
def _sector0_candidates(image, vsize: int, host_free, cluster: int, limit: int = 8):
    """Host offsets (cluster-aligned, in free space) that hold a guest disk's sector 0."""
    out = []
    sectors = vsize // 512
    for h in image.find_all(b"EFI PART", align=512):
        if h < 512 or (h - 512) % cluster:
            continue
        b = image.read(h, 92)
        alt, = struct.unpack_from("<Q", b, 32)
        if alt == sectors - 1 and _free(host_free, h - 512):
            out.append((3, h - 512))
    if not out:
        for h in image.find_all(b"\x55\xaa", align=1):
            if (h - 510) % cluster or not _free(host_free, h - 510):
                continue
            s0 = h - 510
            b = image.read(s0, 512)
            if b[3:11] in (b"NTFS    ", b"EXFAT   ") or b[82:90] == b"FAT32   " or probe_fat1216(b):
                out.append((1, s0))
                continue
            for i in range(4):
                e = b[446 + 16 * i:462 + 16 * i]
                if e[4] in (0x07, 0x83, 0x0B, 0x0C, 0x01, 0x04, 0x06, 0x0E, 0xEE):
                    st, n = struct.unpack_from("<II", e, 8)
                    if 0 < st and st + n <= sectors and _fs_boot(image, s0 + st * 512):
                        out.append((2, s0))
                    break
            if len(out) >= limit:
                break
    out.sort(key=lambda x: -x[0])
    return [h for _s, h in out[:limit]]


def _fs_boot(image, off: int) -> bool:
    """A file system's boot sector or superblock at host offset off (NTFS, exFAT, FAT12/16/32, ext, XFS)."""
    b = image.read(off, 1536)
    return b[3:11] in (b"NTFS    ", b"EXFAT   ") or b[82:90] == b"FAT32   " or b[1080:1082] == b"\x53\xef" \
        or b[:4] == b"XFSB" or probe_fat1216(b[:512])


def _free(host_free, h: int) -> bool:
    if not host_free:
        return True
    return any(o <= h < o + n for o, n in host_free)


def _sparse_candidates(image, e, host_free):
    out = []
    for h in image.find_all(vmdk.MAGIC, align=512):
        info = vmdk.parse_header(image.read(h, 512))
        if info.valid and not info.stream_optimized and info.capacity * 512 == e.size and _free(host_free, h):
            out.append(h)
    return out


def _known_length(image, h: int, host_free) -> int:
    """How much of a sparse extent to take as located at its header h: its metadata (header,
    grain directory and tables, which hosted extents keep together at the start); the whole file
    when its own tables, read in place, say it ends inside the same host free extent (a file that
    fits one hole is stored contiguously)."""
    info = vmdk.parse_header(image.read(h, 512))
    meta = max(info.overhead * 512, 512)
    fe = next(((o, n) for o, n in host_free if o <= h < o + n), None)
    if fe is None:
        return meta
    room = fe[0] + fe[1] - h
    full = vmdk.parse(lambda o, n: image.read(h + o, n) if o + n <= room else
                      image.read(h + o, max(0, room - o)) + bytes(n - max(0, room - o)))
    if not full.valid or not full.grains:
        return meta
    gs = full.grain_size * 512
    end = max(f + gs for f in full.grains.values())
    return end if end <= room else meta


_SAFE = re.compile(r"[^A-Za-z0-9._-]")


def _names(image, hs):
    """host header offset -> file names of host MFT records whose file starts there."""
    try:
        from ...core.host import host_volume, runlist_hint
        vol = host_volume(image, None)
    except Exception:
        vol = None
    if vol is None:
        return {}
    return {h: [n.lower() for n, _s, _x in runlist_hint(vol, h)] for h in hs}


def _score(res) -> tuple:
    from ...fs import files
    good = 0
    for vo in res.guest_volumes:
        try:
            good += sum(1 for v in files.verdicts(res, vo, None) if v.status.split()[0] == "intact")
        except Exception:
            pass
    return good, len(res.guest_volumes), -sum(b - a for a, b in res.unconfirmed)


def reconstruct(image, offset: int, d: dsc.Descriptor, host_free=None, cluster=4096, log=print, host_limit=None,
                hint=(), base=None, exclude=()):
    host_free = host_free or []
    bound = max([image.size] + [e.offset * 512 + e.size + MiB for e in d.extents])
    stride = _stride(bound)
    parse = make_layout(d, stride)
    notes = []
    slots = [k for k, e in enumerate(d.extents) if e.type in dsc.SPARSE_TYPES]
    cands = {k: _sparse_candidates(image, d.extents[k], host_free) for k in slots}
    allh = sorted({h for v in cands.values() for h in v})
    names = _names(image, allh)
    fixed = {}
    for k in slots:
        fn = os.path.basename(d.extents[k].filename).lower()
        named = [h for h in cands[k] if fn and fn in names.get(h, [])]
        if len(named) == 1:
            fixed[k] = named[0]
    free_slots = [k for k in slots if k not in fixed]
    pool = [h for h in allh if h not in fixed.values()]
    assigns = []
    if free_slots:
        for perm in itertools.permutations(pool, min(len(free_slots), len(pool))):
            if all(perm[i] in cands[k] for i, k in enumerate(free_slots[:len(perm)])):
                assigns.append({**fixed, **dict(zip(free_slots, perm))})
            if len(assigns) >= MAX_PERMUTATIONS:
                notes.append(f"more than {MAX_PERMUTATIONS} ways to assign sparse extent headers; "
                             f"only the first {MAX_PERMUTATIONS} tried")
                break
    if not assigns:
        assigns = [dict(fixed)]
    if d.extents[0].type in dsc.SPARSE_TYPES:
        starts = [None]
    else:
        starts = _sector0_candidates(image, d.capacity, host_free, cluster) or [None]
    best = None
    for a in assigns:
        for h0 in starts:
            head = a.get(0) if h0 is None else h0
            if head is None:
                continue
            known = []
            for k, h in a.items():
                if k == 0:
                    continue
                known.append((k * stride, _known_length(image, h, host_free), h))
            res = Assembler(image, head, parse, host_free, cluster, log=log if len(assigns) * len(starts) == 1
                            else (lambda *m: None), host_limit=host_limit, known=known, hint=hint, base=base,
                            exclude=exclude).run()
            sc = _score(res)
            if best is None or sc > best[0]:
                best = (sc, res, a, head)
    if best is None:
        L = parse(lambda o, n: bytes(n))
        res = Result(offset, L, FileMap(image), 0)
        res.notes.append("descriptor found, but no extent could be located on the host (guest sector 0 of a flat "
                         "extent, or a sparse extent header of the right capacity)")
        res.__class__ = SetResult
        return res
    sc, res, a, head = best
    res.__class__ = SetResult
    how = []
    for k in slots:
        h = a.get(k)
        why = "host MFT name" if k in fixed else ("best of %d assignments" % len(assigns) if len(assigns) > 1
                                                  else "only header of that capacity")
        how.append(dict(extent=k, file=d.extents[k].filename, header_host=h, how=why if h is not None else "not found"))
    res.layout.details["sparse_headers"] = how
    res.layout.details["descriptor_host"] = offset
    res.notes[:0] = [f"VMDK set ({d.create_type}, {len(d.extents)} extent(s)) from the descriptor at host "
                     f"{offset / MiB:.3f} MiB"] + notes
    if len(assigns) > 1 and not all(k in fixed for k in slots):
        res.notes.append(f"sparse extent order inferred from guest file verdicts over {len(assigns)} assignments "
                         f"(no host file-system record names the extents)")
    return res


class SetResult(Result):
    """A reassembled set: writes the descriptor and every extent file instead of one container."""

    def extent_files(self):
        out = []
        for x in self.layout.details.get("extent_files", []):
            name = _SAFE.sub("_", os.path.basename(x["file"] or f"extent{x['index']}")) or f"extent{x['index']}"
            out.append((x["index"], x["file"], "recovered-" + name, x["composite_base"], x["size"]))
        return out

    def write(self, outdir: str, extra: dict | None = None, guest_raw: bool = True) -> dict:
        import hashlib
        from ..common import export
        shas, text = {}, self.layout.details.get("descriptor", "")
        for _k, orig, name, base, size in self.extent_files():
            h = hashlib.sha256()
            with open(os.path.join(outdir, name), "wb") as f:
                for o in range(0, size, export.CHUNK):
                    b = self.fmap.read(base + o, min(export.CHUNK, size - o))
                    f.write(b)
                    h.update(b)
            shas[name] = h.hexdigest()
            if orig:
                text = text.replace(f'"{orig}"', f'"{name}"')
        with open(os.path.join(outdir, "recovered.vmdk"), "w", encoding="utf-8") as f:
            f.write(text)
        gsha = export.write_virtual_disk(self, os.path.join(outdir, "guest.raw")) if guest_raw else None
        return export.write_report(self, os.path.join(outdir, "report.json"),
                                   dict(sha256_recovered_extents=shas, sha256_guest_raw=gsha, **(extra or {})))
