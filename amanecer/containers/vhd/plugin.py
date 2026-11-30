"""VHD container plugin (dynamic, differencing and fixed)."""
from __future__ import annotations

import struct

from ...core.mapping import Extent, FileMap
from ..common.assemble import Assembler
from ..common.layout import Layout
from . import format as vhd

__all__ = ["NAME", "DESCRIPTION", "find", "reconstruct", "file_layout"]

NAME = "vhd"
DESCRIPTION = "Virtual PC / Hyper-V v1 virtual hard disk (dynamic, differencing or fixed)"
MiB = 1 << 20
FIXED_BLOCK = 2 * MiB


def layout(read, footer=None) -> Layout | None:
    info = vhd.parse(read, footer)
    if info.dynamic is None or not info.dynamic.block_size:
        return None
    bs, bm = info.dynamic.block_size, info.bitmap_bytes
    blocks = {i: s * 512 + bm for i, s in enumerate(info.bat) if s != vhd.UNUSED}
    fsize = max([f + bs for f in blocks.values()] + [info.dynamic.table_offset + 4 * len(info.bat)]) + 512
    diff = info.footer.disk_type == vhd.TYPE_DIFFERENCING
    partial, parent = {}, None
    if diff:
        # In a differencing disk the block bitmap says which sectors this file holds; the rest
        # comes from the parent.
        for i, f in blocks.items():
            r = vhd.sector_ranges(read(f - bm, bm), bs)
            if r != [(0, bs)]:
                partial[i] = r
        parent = dict(match={"vhd_uuid": info.dynamic.parent_uuid.hex()}, name=info.dynamic.parent_name,
                      locators=[x[0] for x in info.dynamic.parent_locators])
    return Layout("vhd", info.footer.current_size, bs, blocks, fsize, info.footer.creator_app.strip(),
                  list(info.warnings), dict(disk_type=info.footer.disk_type, block_size=bs,
                                            parent_name=info.dynamic.parent_name if diff else None),
                  metadata_end=info.dynamic.table_offset + 4 * len(info.bat), partial=partial, parent=parent,
                  ids={"vhd_uuid": info.footer.uuid.hex()} if info.footer.uuid else {})


def fixed_layout(footer: vhd.Footer) -> Layout:
    return Layout("vhd", footer.current_size, FIXED_BLOCK, {}, footer.current_size + 512,
                  footer.creator_app.strip(), [], dict(disk_type=vhd.TYPE_FIXED), identity=True, metadata_end=1 << 20,
                  ids={"vhd_uuid": footer.uuid.hex()} if footer.uuid else {})


def _partition_table_ok(image, h: int, disk_size: int) -> bool:
    """Does host offset h look like LBA 0 of a disk whose first partition holds a known boot sector?"""
    return _partition_table_at(lambda o, n: image.read(h + o, n), disk_size)


def _partition_table_at(read, disk_size: int) -> bool:
    """The same check on a disk given by read(disk offset, length)."""
    s0 = read(0, 512)
    if s0[510:512] != b"\x55\xaa":
        return False
    gpt = read(512, 512)
    if gpt[:8] == b"EFI PART":
        entries_lba, n, size = struct.unpack_from("<QII", gpt, 72)
        if size < 128 or entries_lba * 512 >= disk_size:
            return False
        ents = read(entries_lba * 512, min(n, 128) * size)
        firsts = [struct.unpack_from("<Q", ents, k * size + 32)[0] for k in range(min(n, 128))
                  if ents[k * size:k * size + 16] != bytes(16)]
    else:
        firsts = [struct.unpack_from("<I", s0, 446 + 16 * k + 8)[0] for k in range(4) if s0[446 + 16 * k + 4]]
    for lba in firsts:
        if 0 < lba * 512 < disk_size:
            b = read(lba * 512, 512)
            if b[3:11] in (b"NTFS    ", b"MSDOS5.0", b"mkfs.fat", b"EXFAT   ") or b[82:87] == b"FAT32":
                return True
    return False


def _hint_start(image, footer_host: int, ft: vhd.Footer, hint):
    """Host offset of LBA 0 from a host file-system record of the deleted file: one of exactly the
    file's size whose extents put the footer where it was found, and through which the partition
    table and the first partition's boot sector read as they should. On a fragmented host these
    lie in different extents, so no single host offset shows both."""
    if not hint:
        return None
    cands = hint if isinstance(hint[0][0], str) else [("", None, list(hint))]
    for _name, size, extents in cands:
        if size is not None and size != ft.current_size + 512:
            continue
        first = [h for f, n, h in extents if f == 0 and n >= 512]
        if not first or not any(f <= ft.current_size and ft.current_size + 512 <= f + n
                                and h + ft.current_size - f == footer_host for f, n, h in extents):
            continue
        fm = FileMap(image, [Extent(f, n, h, "host-mft-record") for f, n, h in extents])
        if _partition_table_at(fm.read, ft.current_size):
            return first[0]
    return None


def _fixed_start(image, footer_host: int, ft: vhd.Footer, cluster: int, host_free, hint=()):
    """Host offset of LBA 0 of a fixed VHD: directly before the footer if the file is contiguous,
    else where a host record of the file puts it, otherwise the free-space cluster that holds a
    matching partition table."""
    h = footer_host - ft.current_size
    if h >= 0 and _partition_table_ok(image, h, ft.current_size):
        return h
    h = _hint_start(image, footer_host, ft, hint)
    if h is not None:
        return h
    for o, ln in host_free or [(0, image.size)]:
        for x in image.find_all(b"\x55\xaa", align=1, start=o + 510, end=o + ln):
            if (x - 510) % cluster == 0 and _partition_table_ok(image, x - 510, ft.current_size):
                return x - 510
    return None


def find(image):
    out = []
    for h in image.find_all(vhd.FOOTER_COOKIE, align=512):
        ft = vhd.parse_footer(image.read(h, 512))
        if not ft.valid:
            continue
        if ft.disk_type in (vhd.TYPE_DYNAMIC, vhd.TYPE_DIFFERENCING):
            L = layout(FileMap(image, [Extent(0, min(64 * MiB, image.size - h), h, "probe")]).read)
            if L is not None and ft.data_offset == 512:        # footer copy at the start of the file
                kind = "differencing" if ft.disk_type == vhd.TYPE_DIFFERENCING else "dynamic"
                out.append((h, f"{kind} creator={ft.creator_app!r} block={L.block_size} "
                               f"virtual={ft.current_size >> 20} MiB"))
        elif ft.disk_type == vhd.TYPE_FIXED:
            out.append((h, f"fixed (footer) creator={ft.creator_app!r} virtual={ft.current_size >> 20} MiB"))
    # a dynamic header whose footer copy at offset 0 is damaged: the end-of-file footer stands in
    for c in image.find_all(vhd.DYN_COOKIE, align=512):
        if c < 512 or vhd.parse_footer(image.read(c - 512, 512)).valid:
            continue
        eft = _end_footer(image, c)
        if eft is None:
            continue
        L = layout(FileMap(image, [Extent(0, min(64 * MiB, image.size - c + 512), c - 512, "probe")]).read, eft[1])
        if L is not None:
            out.append((c - 512, f"dynamic (footer copy at offset 0 damaged; end footer at host "
                                 f"{eft[0] / MiB:.3f} MiB) block={L.block_size} virtual={eft[1].current_size >> 20} MiB"))
    return out


def _end_footer(image, header_host: int):
    """(host offset, Footer) of a dynamic or differencing VHD's end-of-file footer that fits the
    dynamic header at `header_host`: valid, not itself followed by a dynamic header (so not a copy
    at offset 0), with a size the header's block table covers. The nearest one after the header wins."""
    dh = vhd.parse_dynamic_header(image.read(header_host, 1024))
    if not dh.block_size:
        return None
    best = None
    for h in image.find_all(vhd.FOOTER_COOKIE, align=512):
        ft = vhd.parse_footer(image.read(h, 512))
        if not ft.valid or ft.disk_type not in (vhd.TYPE_DYNAMIC, vhd.TYPE_DIFFERENCING) or ft.data_offset != 512:
            continue
        if image.read(h + 512, 8) == vhd.DYN_COOKIE:
            continue
        if not (dh.max_entries * dh.block_size >= ft.current_size > (dh.max_entries - 1) * dh.block_size):
            continue
        key = (h < header_host, abs(h - header_host))
        if best is None or key < best[0]:
            best = (key, h, ft)
    return None if best is None else (best[1], best[2])


def reconstruct(image, offset: int, host_free=None, cluster: int = 4096, log=print, host_limit=None, hint=(),
                base=None, exclude=(), **_kw):
    ft = vhd.parse_footer(image.read(offset, 512))
    if ft.disk_type == vhd.TYPE_FIXED:
        start = _fixed_start(image, offset, ft, cluster, host_free, hint)
        L = fixed_layout(ft)
        if start is None:
            from ..common.assemble import Result
            r = Result(offset, L, FileMap(image), L.file_size)
            r.notes.append("fixed VHD footer found, but no partition table that fits it; nothing assembled")
            return r
        return Assembler(image, start, lambda read: L, host_free or [], cluster, log=log,
                         known=[(ft.current_size, 512, offset)], host_limit=host_limit, hint=hint, base=base, exclude=exclude).run()
    parse, want = layout, None
    if not ft.valid and image.read(offset + 512, 8) == vhd.DYN_COOKIE:
        eft = _end_footer(image, offset + 512)
        if eft is not None:
            parse, want = (lambda read, f=eft[1]: layout(read, f)), image.read(eft[0], 512)
    res = Assembler(image, offset, parse, host_free or [], cluster, log=log, host_limit=host_limit, hint=hint,
                    base=base, exclude=exclude).run()
    _trailing_footer(image, offset, res, want)
    return res


FOOTER_SEARCH = 1 << 20


def _trailing_footer(image, offset: int, res, want: bytes | None = None) -> None:
    """Map the footer at the end of a dynamic VHD. The layout puts it right after the last block,
    but Windows (vhdmp) pads the file with zeros first (to a 4 KiB boundary and beyond), so the
    real footer, the copy of the one at offset 0, lies a little later. It is looked for in the
    zeros that follow the last block on the host; without it the rebuilt file would end without
    a footer, which the format requires."""
    end = res.file_size - 512                       # where the layout expects the footer
    if end <= 0 or res.fmap.locate(end - 1) is None:
        return
    h = res.fmap.host_offset(end - 1) + 1           # host byte after the last block
    want = want or image.read(offset, 512)
    if image.read(h, 512) == want:
        return
    buf = image.read(h, min(FOOTER_SEARCH + 512, max(0, image.size - h)))
    for pad in range(512, len(buf) - 511, 512):
        if buf[pad:pad + 512] == want:
            if buf[:pad].count(0) != pad:
                return                              # not the writer's zero padding: leave it
            # whatever was mapped at or past `end` (the guessed footer place) gives way
            res.fmap.extents = [e for e in res.fmap.extents if e.file_offset < end]
            for e in res.fmap.extents:
                e.length = min(e.length, end - e.file_offset)
            res.fmap.add(Extent(end, pad + 512, h, "footer"))
            res.file_size = end + pad + 512
            return


def file_layout(read, size):
    """Layout of an intact (or truth-mapped) VHD file of `size` bytes."""
    ft = vhd.parse_footer(read(size - 512, 512))
    if ft.valid and ft.disk_type == vhd.TYPE_FIXED:
        return fixed_layout(ft)
    return layout(read)
