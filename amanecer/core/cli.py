"""`amanecer capacity`"""
from __future__ import annotations

import json

from .errors import require_data
from .host import detect_capacity, host_volume
from .image import Image, add_image_arg


def cmd_capacity(a):
    with Image(a.image, a.image_format) as img:
        require_data(img)
        rep = detect_capacity(img, host_volume(img, a.host_offset))
        print(json.dumps(dict(reported_size=rep.reported_size, real_capacity=rep.real_capacity,
                              mode=rep.mode, evidence=rep.evidence), indent=2))


def register(sp):
    c = sp.add_parser("capacity", help="test an image for counterfeit (fake) capacity",
                      description="Infer from an image alone whether the medium stores less than it "
                                  "reports, how much, and whether excess writes were discarded or wrapped.")
    add_image_arg(c)
    c.add_argument("--host-offset", type=int, help="byte offset of the host NTFS volume")
    c.set_defaults(fn=cmd_capacity)
    register_image(sp)


def cmd_image(a):
    with Image(a.image, a.image_format) as img:
        if a.image_cmd == "info":
            print(json.dumps(img.info(), indent=2, default=str))
        elif a.image_cmd == "verify":
            r = img.verify()
            from .provenance import record
            record("stored_hash_verification", r)
            print(json.dumps(r, indent=2))
            return 0 if r.get("verified") in (True, None) else 1
        else:
            from .safepath import image_files, refuse_output_file
            # never over an existing file, and never onto any file of the input set (every split-raw or
            # E01 segment, a virtual disk's own file)
            refuse_output_file(a.output, image_files(img) + [a.image])
            from .rawout import write_raw
            with open(a.output, "xb") as f:
                write_raw(f, img.read, img.size)
            print(f"wrote {img.size} bytes to {a.output}")


def register_image(sp):
    p = sp.add_parser("image", help="forensic input images (E01/Ex01, AFF4, split raw, VMDK/VHD/VHDX): "
                                    "info, verify stored hashes, convert to raw")
    q = p.add_subparsers(dest="image_cmd", required=True)
    for name, h in (("info", "format, size, segments, stored hashes, acquisition notes"),
                    ("verify", "recompute the media hash and compare it with the stored one"),
                    ("convert", "write the media as a raw image")):
        c = q.add_parser(name, help=h)
        add_image_arg(c)
        if name == "convert":
            c.add_argument("output")
        c.set_defaults(fn=cmd_image)
