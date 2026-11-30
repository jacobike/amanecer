"""A synthetic Volume Shadow Copy writer, for tests only.

There is no Windows here, so the VSS test data is written by this module from the structure
descriptions in libvshadow's documentation ("Volume Shadow Snapshot (VSS) format", J. Metz) and
then cross-checked against libvshadow itself (pyvshadow / vshadowinfo, tests/forensic/). Passing
means amanecer and libvshadow read this writer's output the same way; it does not prove that
either reads Windows-written stores correctly.

Copy-on-write model: snapshot k preserves, in store k, the old contents of every 16 KiB block that
was in use at snapshot time and changed before snapshot k+1 (or before now, for the newest).
"""
from __future__ import annotations

import struct
import uuid

BLOCK = 0x4000
VSS_ID = uuid.UUID("3808876b-c176-4e48-b7ae-04046e6cc752").bytes_le


def _hdr(rtype: int, rel: int, cur: int, nxt: int, extra: bytes = b"") -> bytearray:
    h = bytearray(BLOCK)
    h[0:16] = VSS_ID
    struct.pack_into("<IIQQQ", h, 16, 1, rtype, rel, cur, nxt)
    h[48:48 + len(extra)] = extra
    return h


class Space:
    """16 KiB-aligned blocks the writer may use (inside the shadow-storage files)."""

    def __init__(self, extents):
        self.free = []
        for off, ln in extents:
            a = -(-off // BLOCK) * BLOCK
            while a + BLOCK <= off + ln:
                self.free.append(a)
                a += BLOCK
        self.free.reverse()

    def take(self) -> int:
        if not self.free:
            raise RuntimeError("shadow storage full")
        return self.free.pop()


def write_vss(cur: bytearray, states: list, in_use: list, catalog_extents, store_extents,
              times: list, exclude=(), not_in_use_bitmap=True, seed: int = 1):
    """Write VSS structures into `cur` (the live volume, modified in place).

    states[k]   volume bytes at snapshot k (oldest first), same length as cur
    in_use[k]   set of 16 KiB block numbers in use at snapshot k
    exclude     block numbers never preserved (the storage files themselves, block 0)
    Returns [(store index, {block offset: store data offset})]."""
    import random
    R = random.Random(seed)
    g = lambda: uuid.UUID(int=R.getrandbits(128)).bytes_le      # noqa: E731
    n = len(cur)
    nblocks = n // BLOCK
    cat_space, space = Space(catalog_extents), Space(store_extents)
    later = list(states[1:]) + [bytes(cur)]
    result, cat_entries = [], []
    set_id = g()
    for k, old in enumerate(states):
        new = later[k]
        changed = [b for b in range(nblocks) if b not in exclude and b in in_use[k]
                   and old[b * BLOCK:(b + 1) * BLOCK] != new[b * BLOCK:(b + 1) * BLOCK]]
        store_id, shadow_id = g(), g()
        hdr_off = space.take()
        info = bytearray(BLOCK - 128)
        info[0:16] = g()
        info[16:32] = shadow_id
        info[32:48] = set_id
        struct.pack_into("<IIII", info, 48, 0, 0, 0x0042000D, 0)
        name = "SYNTHETIC-HOST".encode("utf-16-le")
        struct.pack_into("<H", info, 64, len(name))
        info[66:66 + len(name)] = name
        struct.pack_into("<H", info, 66 + len(name), len(name))
        info[68 + len(name):68 + 2 * len(name)] = name
        hb = _hdr(4, 0, hdr_off, 0, struct.pack("<Q", 66 + 2 * len(name) + 2))
        hb[128:] = info
        cur[hdr_off:hdr_off + BLOCK] = hb
        # data blocks
        mapping = {}
        for b in changed:
            d = space.take()
            cur[d:d + BLOCK] = old[b * BLOCK:(b + 1) * BLOCK]
            mapping[b * BLOCK] = d
        # block list
        desc = [struct.pack("<QQQII", o, d, d, 0, 0) for o, d in sorted(mapping.items())]
        per = (BLOCK - 128) // 32
        lists = [desc[i:i + per] for i in range(0, max(1, len(desc)), per)] or [[]]
        offs = [space.take() for _ in lists]
        for i, chunk in enumerate(lists):
            blk = _hdr(3, i * BLOCK, offs[i], offs[i + 1] if i + 1 < len(offs) else 0)
            blk[128:128 + 32 * len(chunk)] = b"".join(chunk)
            cur[offs[i]:offs[i] + BLOCK] = blk
        # block range list: one range per used store block (start, store offset, size)
        rl = space.take()
        cur[rl:rl + BLOCK] = _hdr(5, 0, rl, 0)
        # bitmap: bit set = block not in use at snapshot time (never preserved)
        bits = bytearray(-(-nblocks // 8))
        for b in range(nblocks):
            if (b not in in_use[k]) == not_in_use_bitmap:
                bits[b >> 3] |= 1 << (b & 7)
        per_bm = BLOCK - 128
        bm_chunks = [bits[i:i + per_bm] for i in range(0, len(bits), per_bm)]
        bm_offs = [space.take() for _ in bm_chunks]
        for i, ch in enumerate(bm_chunks):
            blk = _hdr(6, i * BLOCK, bm_offs[i], bm_offs[i + 1] if i + 1 < len(bm_offs) else 0)
            blk[128:128 + len(ch)] = ch
            cur[bm_offs[i]:bm_offs[i] + BLOCK] = blk
        e2 = bytearray(128)
        struct.pack_into("<QQ", e2, 0, 2, n)
        e2[16:32] = store_id
        struct.pack_into("<QQQ", e2, 32, k + 1, 0x40, times[k])
        e3 = bytearray(128)
        struct.pack_into("<QQ", e3, 0, 3, offs[0])
        e3[16:32] = store_id
        struct.pack_into("<QQQQQQ", e3, 32, hdr_off, rl, bm_offs[0], 0, 64 << 20, 0)
        cat_entries += [e2, e3]
        result.append((k, mapping))
    per_cat = (BLOCK - 128) // 128
    chunks = [cat_entries[i:i + per_cat] for i in range(0, len(cat_entries), per_cat)]
    coffs = [cat_space.take() for _ in chunks]
    for i, ch in enumerate(chunks):
        blk = _hdr(2, i * BLOCK, coffs[i], coffs[i + 1] if i + 1 < len(coffs) else 0)
        for j, e in enumerate(ch):
            blk[128 + 128 * j:256 + 128 * j] = e
        cur[coffs[i]:coffs[i] + BLOCK] = blk
    vh = bytearray(512)
    vh[0:16] = VSS_ID
    struct.pack_into("<IIQQQQQ", vh, 16, 1, 1, 0x1E00, 0, 0, coffs[0], 1 << 30)
    vh[64:80] = g()
    vh[80:96] = vh[64:80]
    cur[0x1E00:0x2000] = vh
    return result
