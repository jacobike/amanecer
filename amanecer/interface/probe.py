"""probe(image): which layers an input holds, read-only and cheap except for the container scan.

Layers, outermost first: the image format (raw, split, E01, AFF4, virtual disk), the partition table
(MBR / GPT) and its partitions, encrypted volumes (BitLocker, LUKS), file systems (NTFS, ext4, XFS,
FAT12/16/32, exFAT; ReFS is reported but not read), container headers anywhere in the image (VHDX, VHD,
VMDK, qcow2, VDI) and damage hints. Each finding says which operations apply next.
"""
from __future__ import annotations

import struct
import uuid

GPT_NAMES = {
    "C12A7328-F81F-11D2-BA4B-00A0C93EC93B": "EFI system",
    "EBD0A0A2-B9E5-4433-87C0-68B6B72699C7": "basic data",
    "E3C9E316-0B5C-4DB8-817D-F92DF00215AE": "Microsoft reserved",
    "DE94BBA4-06D1-4D40-A16A-BFD50179D6AC": "Windows recovery",
    "0FC63DAF-8483-4772-8E79-3D69D8477DE4": "Linux file system",
    "0657FD6D-A4AB-43C4-84E5-0933C84B4F4F": "Linux swap",
    "E6D6D379-F507-44C2-A23C-238F2A3DF928": "Linux LVM",
    "CA7D7CCB-63ED-4C53-861C-1742536059CC": "LUKS",
}


def partitions(read, size: int) -> tuple[str, list[dict], list[str]]:
    """(scheme, partitions, hints). scheme: none | mbr | gpt."""
    hints = []
    s0 = read(0, 512)
    if len(s0) < 512 or s0[510:512] != b"\x55\xaa":
        return "none", [], hints
    from ..crypto import bitlocker
    from ..fs import guest, ntfs
    if ntfs.parse_boot(s0) or bitlocker.is_bitlocker(s0) or guest.probe(read(0, 4096)):
        return "none", [], hints                    # a volume boot sector, not a partition table
    hdr = read(512, 512)
    out = []
    if hdr[:8] == b"EFI PART":
        ent_lba, n, esz = struct.unpack_from("<QII", hdr, 72)
        if not 128 <= esz <= 4096 or n > 1024:
            return "gpt", [], ["GPT header with an implausible entry table"]
        backup, = struct.unpack_from("<Q", hdr, 32)
        if backup * 512 + 512 > size:
            hints.append("GPT backup header lies beyond the end of the image (truncated image or "
                         "counterfeit capacity: try `capacity`)")
        ents = read(ent_lba * 512, min(n * esz, 128 * 1024))
        for i in range(min(n, len(ents) // esz)):
            e = ents[i * esz:(i + 1) * esz]
            if e[:16] == bytes(16):
                continue
            first, last = struct.unpack_from("<QQ", e, 32)
            t = str(uuid.UUID(bytes_le=bytes(e[:16]))).upper()
            name = e[56:128].decode("utf-16-le", "replace").rstrip("\x00")
            out.append(dict(index=i, offset=first * 512, length=max(0, last - first + 1) * 512,
                            type=GPT_NAMES.get(t, t), name=name))
        return "gpt", out, hints
    for i in range(4):
        e = s0[446 + 16 * i:462 + 16 * i]
        start, count = struct.unpack_from("<II", e, 8)
        if e[4] and start and count:
            out.append(dict(index=i, offset=start * 512, length=count * 512, type=f"0x{e[4]:02x}", name=""))
    return "mbr", out, hints


def probe(path: str, image_format: str = "auto", containers: bool = True) -> dict:
    from ..core.image import Image, detect
    from ..crypto import bitlocker, luks
    from ..fs import guest
    fmt = detect(path) if image_format in (None, "auto") else image_format
    res = dict(image=dict(path=path, format=fmt), partition_scheme="none", partitions=[], encryption=[],
               filesystems=[], containers=[], damage_hints=[], next=[])
    with Image(path, image_format) as img:
        size = img.size
        info = {}
        try:
            info = img.info()
        except Exception:  # noqa: BLE001 - info is a courtesy; the layers below are what matters
            pass
        res["image"].update(size=size, kind=str(info.get("kind", fmt)))
        read = img.read
        if not size:
            res["damage_hints"].append("the input is empty")
            return res
        if size % 512:
            res["damage_hints"].append(f"size {size} is not a multiple of 512 (truncated acquisition?)")
        if info.get("acquisition_errors"):
            res["damage_hints"].append(f"{len(info['acquisition_errors'])} acquisition error range(s) "
                                       "recorded in the image")
        if info.get("stored_md5") or info.get("stored_sha1") or any((info.get("stored_hashes") or {}).values()):
            res["damage_hints"].append("the image stores a media hash: check it with `image verify`")
        scheme, parts, hints = partitions(read, size)
        res["partition_scheme"], res["partitions"] = scheme, parts
        res["damage_hints"] += hints
        starts = [0] if scheme == "none" else [p["offset"] for p in parts]
        for p in parts:
            if p["offset"] + p["length"] > size:
                res["damage_hints"].append(f"partition {p['index']} ends beyond the end of the image")
        for off in starts:
            if off >= size:
                continue
            head = read(off, 4096)
            if bitlocker.is_bitlocker(head):
                res["encryption"].append(dict(offset=off, scheme="bitlocker"))
                continue
            if luks.is_luks(head):
                res["encryption"].append(dict(offset=off, scheme="luks"))
                continue
            kind = guest.probe(head)
            if kind is None and head[3:11] == b"ReFS\x00\x00\x00\x00":
                kind = "refs"
            if kind:
                res["filesystems"].append(dict(offset=off, kind=kind))
            elif head.count(0) == len(head):
                res["damage_hints"].append(f"no file system at offset {off}: the first 4 KiB are zero "
                                           "(wiped, or a trimmed / unallocated area)")
            else:
                res["damage_hints"].append(f"no readable file system at offset {off}")
        if containers:
            from ..containers import plugins
            for pl in plugins():
                for off, summary in pl.find(img):
                    res["containers"].append(dict(format=pl.NAME, offset=off, summary=str(summary)))
    nxt = res["next"]
    if res["encryption"]:
        nxt.append(dict(op="undelete", why="encrypted volume found: unlock with --unlock and a key file "
                                           "(needs a human approval)"))
    if res["filesystems"]:
        nxt.append(dict(op="undelete", why="file system found: list and extract deleted files"))
        if any(f["kind"] == "ntfs" for f in res["filesystems"]):
            nxt.append(dict(op="shadows.list", why="NTFS volume: look for Volume Shadow Copies"))
    if res["containers"]:
        nxt.append(dict(op="recover", why="container headers found: reassemble deleted virtual disks"))
    if not res["filesystems"] and not res["encryption"]:
        nxt.append(dict(op="carve", why="no readable file system: carve files by signature"))
    if any("capacity" in h for h in res["damage_hints"]):
        nxt.append(dict(op="capacity", why="test for counterfeit capacity"))
    return res


def human(res: dict) -> str:
    im = res["image"]
    L = [f"image: {im['path']}  format {im.get('kind', im['format'])}  {im.get('size', 0)} bytes",
         f"partition table: {res['partition_scheme']}"]
    L += [f"  partition {p['index']}: offset {p['offset']} length {p['length']} {p['type']} {p['name']}".rstrip()
          for p in res["partitions"]]
    L += [f"encrypted: {e['scheme']} at offset {e['offset']}" for e in res["encryption"]]
    L += [f"file system: {f['kind']} at offset {f['offset']}" for f in res["filesystems"]]
    L += [f"container: {c['format']} at {c['offset']:#x}  {c['summary']}" for c in res["containers"]]
    L += [f"note: {h}" for h in res["damage_hints"]]
    L += [f"next: {n['op']}  ({n['why']})" for n in res["next"]]
    return "\n".join(L)
