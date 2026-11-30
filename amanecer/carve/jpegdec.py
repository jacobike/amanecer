"""Huffman decoding of one JPEG restart interval (ITU-T T.81 Annex F, baseline and extended
sequential, Huffman coded): used to judge a fragment join. A restart interval holds exactly
DRI MCUs and ends on a byte boundary padded with 1-bits (F.1.2.3, F.2.2.5); random or foreign data
in it almost never decodes so. Progressive and arithmetic-coded files are not decoded (None).
"""
from __future__ import annotations

import struct


class Ctx:
    def __init__(self):
        self.dht, self.comps, self.scan, self.dri = {}, {}, None, 0


def _table(bits, vals):
    """{(length, code): value} lookup for a DHT table."""
    t, code, k = {}, 0, 0
    for ln in range(1, 17):
        for _ in range(bits[ln - 1]):
            if k >= len(vals):
                return None
            t[(ln, code)] = vals[k]
            code += 1
            k += 1
        code <<= 1
    return t


def header(b: bytes):
    """Parse the markers before the first scan of a JPEG (b starts at SOI). Ctx or None
    (also for segments too short for what their marker promises)."""
    try:
        return _header(b)
    except (IndexError, struct.error):
        return None


def _header(b: bytes):
    c, p = Ctx(), 2
    while p + 4 <= len(b):
        if b[p] != 0xFF:
            return None
        t = b[p + 1]
        if t == 0xFF:
            p += 1
            continue
        L = struct.unpack_from(">H", b, p + 2)[0]
        seg = b[p + 4:p + 2 + L]
        if len(seg) != L - 2:
            return None
        if t in (0xC0, 0xC1):
            n = seg[5]
            for i in range(n):
                cid, hv = seg[6 + 3 * i], seg[7 + 3 * i]
                c.comps[cid] = (hv >> 4, hv & 15)
        elif t in (0xC2, 0xC3, 0xC5, 0xC6, 0xC7, 0xC9, 0xCA, 0xCB, 0xCD, 0xCE, 0xCF):
            return None
        elif t == 0xC4:
            q = 0
            while q + 17 <= len(seg):
                tc_th, bits = seg[q], seg[q + 1:q + 17]
                n = sum(bits)
                tab = _table(bits, seg[q + 17:q + 17 + n])
                if tab is None:
                    return None
                c.dht[(tc_th >> 4, tc_th & 15)] = tab
                q += 17 + n
        elif t == 0xDD and L >= 4:
            c.dri = struct.unpack_from(">H", seg)[0]
        elif t == 0xDA:
            n = seg[0]
            sel = [(seg[1 + 2 * i], seg[2 + 2 * i] >> 4, seg[2 + 2 * i] & 15) for i in range(n)]
            if not c.comps or any(s[0] not in c.comps for s in sel):
                return None
            blocks = []
            for cid, td, ta in sel:
                h, v = c.comps[cid] if n > 1 else (1, 1)
                blocks += [(cid, td, ta)] * (h * v)
            if any((0, td) not in c.dht or (1, ta) not in c.dht for _c, td, ta in blocks):
                return None
            c.scan = blocks
            return c
        p += 2 + L
    return None


def interval_ok(c: Ctx, data: bytes) -> bool:
    """data: the entropy-coded bytes of one restart interval (between RSTn markers, stuffing still
    in). True when exactly c.dri MCUs decode and only 1-bit padding (< 8 bits) is left."""
    if not c.dri or c.scan is None:
        return False
    if b"\xff" in data.replace(b"\xff\x00", b""):
        return False
    d = data.replace(b"\xff\x00", b"\xff")
    nbits = len(d) * 8
    val = int.from_bytes(d, "big")
    pos = 0

    def bits(n):
        nonlocal pos
        if pos + n > nbits:
            raise IndexError
        x = (val >> (nbits - pos - n)) & ((1 << n) - 1)
        pos += n
        return x

    def huff(tab):
        code = 0
        for ln in range(1, 17):
            code = (code << 1) | bits(1)
            s = tab.get((ln, code))
            if s is not None:
                return s
        raise ValueError
    try:
        for _m in range(c.dri):
            for _cid, td, ta in c.scan:
                s = huff(c.dht[(0, td)])
                if s > 11:
                    return False
                bits(s)
                k, ac = 1, c.dht[(1, ta)]
                while k < 64:
                    rs = huff(ac)
                    r, s = rs >> 4, rs & 15
                    if s == 0:
                        if r != 15:
                            break
                        k += 16
                    else:
                        k += r
                        if k > 63:
                            return False
                        bits(s)
                        k += 1
                if k > 64:
                    return False
    except (IndexError, ValueError):
        return False
    left = nbits - pos
    return left < 8 and (left == 0 or bits(left) == (1 << left) - 1)
