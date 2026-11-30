"""Ministore recovery fixtures with known deleted bytes."""

import hashlib
import struct

from amanecer.fs.refs import RefsVolume, parse_node
from refs_gen import CL, build


def fixture(root):
    raw, truth = build()
    deleted = truth["deleted"][0]
    image = root / "refs-4k.raw"
    image.write_bytes(raw)
    payload = b"".join(raw[host:host + length] for _, length, host in deleted["extents"])
    digest = hashlib.sha256(payload[:deleted["size"]]).hexdigest()

    volume = RefsVolume(lambda start, size: raw[start:start + size])
    ref = volume.refs[1]
    page = volume.page(ref)
    page_start = volume.host(volume.phys(ref[0]))
    records = parse_node(page).records
    damage = page_start + page.index(records[0][1]) + 30
    damaged = root / "refs-bad-bitmap.raw"
    broken = bytearray(raw)
    broken[damage] ^= 0x10
    damaged.write_bytes(broken)

    reallocated = root / "refs-reallocated.raw"
    changed = bytearray(raw)
    first_block = deleted["extents"][0][2] // CL
    for key, value, _ in records:
        start, count = struct.unpack("<QQ", key)
        if start <= first_block < start + count:
            offset = page_start + page.index(value)
            bit = first_block - start
            changed[offset + value[20] + bit // 8] |= 1 << (bit % 8)
            free, = struct.unpack_from("<H", value, 16)
            struct.pack_into("<H", changed, offset + 16, free - 1)
            break
    else:
        raise AssertionError("deleted file block is missing an allocator row")
    reallocated.write_bytes(changed)

    unavailable = root / "refs-no-checkpoint.raw"
    broken = bytearray(raw)
    for _, block in volume.checkpoints:
        broken[block * CL:block * CL + 4] = b"XXXX"
    unavailable.write_bytes(broken)

    return image, damaged, reallocated, unavailable, fixture_64k(root, raw, truth), digest


def fixture_64k(root, raw, truth):
    # Preserve the same logical table graph with one metadata page per cluster.
    unit = 65_536
    boot = bytearray(raw[:512])
    struct.pack_into("<QII", boot, 24, truth["nblocks"] * unit // 512, 512, unit // 512)
    struct.pack_into("<Q", boot, 64, struct.unpack_from("<Q", boot, 64)[0] * (unit // CL))
    image = root / "refs-64k.raw"
    with image.open("wb") as out:
        size = truth["nblocks"] * unit
        out.truncate(size)
        out.write(boot)
        for index in range(1, truth["nblocks"]):
            block = raw[index * CL:(index + 1) * CL]
            if block.startswith(b"MSB+"):
                page = bytearray(raw[index * CL:(index + 4) * CL])
                if struct.unpack_from("<Q", page, 0x48)[0] >= 0x600:
                    for key, value, _ in parse_node(page).records:
                        if key[:4] == b"\x30\x00\x01\x00":
                            offset = page.index(value) + 0x58
                            size_4k, = struct.unpack_from("<Q", page, offset)
                            struct.pack_into("<Q", page, offset, (size_4k + 100) * (unit // CL) - 100)
                block = page
            if any(block):
                out.seek(index * unit)
                out.write(block)
        out.seek(size - len(boot))
        out.write(boot)
    deleted = truth["deleted"][0]
    expected = bytearray()
    for _, length, host in deleted["extents"]:
        for block in range(host, host + length, CL):
            expected.extend(raw[block:block + CL])
            expected.extend(bytes(unit - CL))
    return image, hashlib.sha256(expected[:-100]).hexdigest()
