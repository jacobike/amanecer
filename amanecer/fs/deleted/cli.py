"""`amanecer undelete IMAGE -o DIR`: deleted files of every supported file system on a disk image
(whole-disk, MBR or GPT; NTFS, ext2/3/4, XFS, FAT12/16/32, exFAT, ReFS 3.x). Also used by `recover --deleted` on
reassembled guests (guest_outputs)."""
from __future__ import annotations

import json
import os

from ...core.image import Image, add_image_arg
from . import extract, layout, scan, verdicts, write_report


def counts(vds):
    c = {}
    for v in vds:
        k = v.status.split(" (")[0] if not v.status.startswith("intact (") else v.status
        c[k] = c.get(k, 0) + 1
    return c


def volume_outputs(vread, vo, outdir, do_extract=True, log=print):
    """Scan the volume at vo, write deleted-<vo>.csv (+ files under deleted-<vo>/). Returns verdicts."""
    try:
        vol, files, alloc = scan(vread, vo)
    except ValueError as e:
        log(f"   volume {vo:#x}: {e}")
        return []
    vds = verdicts(vread, files, alloc, layout(vol))
    write_report(os.path.join(outdir, f"deleted-{vo:x}.csv"), vds)
    log(f"   volume {vo:#x} ({vol.kind}): {len(vds)} deleted entries {counts(vds)}"
        + ("" if alloc is not None else "; no trustworthy allocation map, overwrites not detected"))
    if do_extract and vds:
        got = extract(vread, files, vds, os.path.join(outdir, f"deleted-{vo:x}"))
        log(f"   extracted {sum(1 for g in got if g.get('file'))} deleted files to deleted-{vo:x}/")
    return vds


def _row(row):
    *head, block_size, extents, times = row.values()
    return tuple(head), block_size, [tuple(e.values()) for e in extents], [tuple(t.values()) for t in times]


def write_inventory(path, volumes):
    encoded = None
    if os.environ.get("AMANECER_IMPL") == "rust" and os.environ.get("AMANECER_NATIVE") != "0":
        try:
            from amanecer_engine import deleted_inventory_json
            encoded = deleted_inventory_json([
                (volume, [_row(row) for row in rows]) for volume, rows in volumes.items()
            ])
        except (ImportError, OverflowError, UnicodeEncodeError):
            pass
    if encoded is None:
        with open(path, "x", encoding="utf-8") as output:
            json.dump(volumes, output, indent=1, ensure_ascii=False)
    else:
        if os.linesep != "\n":
            encoded = encoded.replace(b"\n", os.linesep.encode("ascii"))
        with open(path, "xb") as output:
            output.write(encoded)


def cmd_undelete(a):
    from ...core.errors import NothingFound, require_data
    from ...core.safepath import image_files, new_or_empty_dir, refuse_overlap
    from ..partitions import find_volumes
    with Image(a.image, a.image_format) as img:
        refuse_overlap(a.output, image_files(img) + [a.image])
        require_data(img)
        vols = [a.volume_offset] if a.volume_offset is not None else find_volumes(img.read, img.size)
        if a.volume_offset is None:
            from .. import refs
            rb = refs.find(img)
            if rb and rb.offset not in vols:
                vols.append(rb.offset)
        if not vols:
            raise NothingFound("no supported file system on the image")
        new_or_empty_dir(a.output)
        allv = {}
        for vo in vols:
            vds = volume_outputs(img.read, vo, a.output, not a.list_only)
            allv[f"{vo:#x}"] = [v.__dict__ for v in vds]
        write_inventory(os.path.join(a.output, "deleted.json"), allv)


def register(sp):
    p = sp.add_parser("undelete", help="recover deleted files from NTFS, ext2/3/4, XFS, FAT12/16/32, exFAT, ReFS on a disk image")
    add_image_arg(p)
    p.add_argument("-o", "--output", required=True)
    p.add_argument("--volume-offset", type=lambda x: int(x, 0), help="only the volume at this byte offset")
    p.add_argument("--list-only", action="store_true", help="write the report only, no files")
    p.set_defaults(fn=cmd_undelete)
