"""`amanecer shadows list` and `amanecer shadows extract` (Volume Shadow Copies, fs/vss.py)."""
from __future__ import annotations

import json
import os

from ..core.image import Image, add_image_arg
from . import vss


def cmd_list(a):
    from ..core.errors import NothingFound, require_data
    with Image(a.image, a.image_format) as img:
        require_data(img)
        vols = vss.find_shadow_volumes(img)
        out = [dict(volume_offset=v.base, volume_size=v.volume_size, volume_id=v.volume_id,
                    catalog_offset=v.catalog_offset, notes=v.notes,
                    shadow_copies=[s.summary() for s in v.stores]) for v in vols]
        print(json.dumps(out, indent=2))
        if not vols:
            raise NothingFound("no Volume Shadow Copy header on any NTFS volume")


def cmd_extract(a):
    from ..core.errors import NothingFound, require_data
    from ..core.safepath import image_files, new_or_empty_dir, refuse_overlap
    with Image(a.image, a.image_format) as img:
        refuse_overlap(a.output, image_files(img) + [a.image])
        require_data(img)
        vols = vss.find_shadow_volumes(img)
        if not vols:
            raise NothingFound("no Volume Shadow Copy header on any NTFS volume")
        new_or_empty_dir(a.output)
        written = []
        for v in vols:
            if a.volume_offset is not None and v.base != a.volume_offset:
                continue
            for st in v.stores:
                if a.index is not None and st.index != a.index:
                    continue
                if a.whole_disk:
                    src, size = vss.ShadowImage(img, v, st.index), img.size
                else:
                    src = v.snapshot(st.index)
                    size = src.size
                dst = os.path.join(a.output, f"shadow-{v.base:x}-{st.index:02d}{'-disk' if a.whole_disk else ''}.raw")
                with open(dst, "xb") as f:
                    pos = 0
                    while pos < size:
                        n = min(8 << 20, size - pos)
                        f.write(src.read(pos, n))
                        pos += n
                written.append(dict(file=dst, size=size, **st.summary()))
                print(f"shadow copy {st.index} of volume {v.base:#x} ({st.summary()['creation']}) -> {dst}")
        with open(os.path.join(a.output, "shadows.json"), "x") as f:
            json.dump(written, f, indent=2)


def register(sp):
    p = sp.add_parser("shadows", help="Volume Shadow Copies on NTFS volumes: list, extract as images")
    q = p.add_subparsers(dest="shadows_cmd", required=True)
    ls = q.add_parser("list", help="list every shadow copy (creation time, IDs, preserved blocks)")
    add_image_arg(ls)
    ls.set_defaults(fn=cmd_list)
    ex = q.add_parser("extract", help="write shadow copies as raw volume images (or whole-disk images)")
    add_image_arg(ex)
    ex.add_argument("-o", "--output", required=True)
    ex.add_argument("--index", type=int, help="only this shadow copy (0 = oldest)")
    ex.add_argument("--volume-offset", type=lambda x: int(x, 0), help="only the volume at this byte offset")
    ex.add_argument("--whole-disk", action="store_true",
                    help="write the whole input disk with the volume replaced by the snapshot, so host "
                         "offsets stay the same")
    ex.set_defaults(fn=cmd_extract)
