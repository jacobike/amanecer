"""Huffman decoding of JPEG entropy-coded data (ITU-T T.81 Annex F, baseline and extended
sequential, Huffman coded): used to judge a fragment join and a removed gap. A restart interval
holds exactly DRI MCUs and ends on a byte boundary padded with 1-bits (F.1.2.3, F.2.2.5), and a
scan holds exactly the MCUs its frame size gives (A.2); random or foreign data in it almost never
decodes so. Progressive and arithmetic-coded files are not decoded (None).

Prior work: Huffman decoding as a validator, Garfinkel (DFRWS 2007, section 4.1.3); joins at restart
markers, Karresand and Shahmehri (EC2ND 2008).
"""
from __future__ import annotations

import struct


class Ctx:
    def __init__(self):
        self.dht, self.comps, self.scan, self.dri = {}, {}, None, 0
        self.width = self.height = self.start = self.mcus = 0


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
            c.height, c.width = struct.unpack_from(">HH", seg, 1)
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
            c.start = p + 2 + L
            c.mcus = _mcu_count(c, [s[0] for s in sel])
            return c
        p += 2 + L
    return None


def _mcu_count(c, ids):
    """MCUs in a scan of components `ids` (A.2.2 non-interleaved: one block each; A.2.3
    interleaved); 0 when the frame gives no size (a DNL marker sets the height later)."""
    hmax = max(h for h, _v in c.comps.values())
    vmax = max(v for _h, v in c.comps.values())
    if not c.width or not c.height or not hmax or not vmax:
        return 0
    if len(ids) > 1:
        return -(-c.width // (8 * hmax)) * -(-c.height // (8 * vmax))
    h, v = c.comps[ids[0]]
    return -(-(-(-c.width * h // hmax)) // 8) * -(-(-(-c.height * v // vmax)) // 8)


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


def _lookup(tab):
    """65536 entries: code length << 8 | symbol for every 16-bit prefix that starts with a code of
    tab, 0 for none. None when the table assigns a code longer than its length allows (C.2)."""
    out = [0] * 65536
    for (ln, code), sym in tab.items():
        if code >= 1 << ln:
            return None
        k = 1 << (16 - ln)
        out[code * k:code * k + k] = [ln << 8 | sym] * k
    return out


def scan_ok(c: Ctx, data: bytes):
    """data: the bytes from the start of the first scan's entropy-coded data to the end of the
    file. True when the scan decodes to exactly c.mcus MCUs: every restart interval holds DRI MCUs
    (the last one the rest) and ends with 1-bit padding at RST0..7 in cyclic order, and the last
    one at another marker. False otherwise; None when nothing here can decode it."""
    if c.scan is None or not c.mcus:
        return None
    luts = {}
    for key in sorted({(0, td) for _c, td, _a in c.scan} | {(1, ta) for _c, _t, ta in c.scan}):
        luts[key] = _lookup(c.dht[key])
        if luts[key] is None:
            return None
    blocks = [(luts[(0, td)], luts[(1, ta)]) for _c, td, ta in c.scan]
    total, dri = c.mcus, c.dri
    pos, done, n = 0, 0, len(data)
    while True:
        m = data.find(b"\xff", pos)
        while 0 <= m < n - 1 and data[m + 1] == 0:
            m = data.find(b"\xff", m + 2)
        if m < 0 or m >= n - 1:
            return False
        want = min(dri, total - done) if dri else total - done
        if not _mcus(data[pos:m].replace(b"\xff\x00", b"\xff"), blocks, want):
            return False
        while m < n - 1 and data[m + 1] == 0xFF:      # fill bytes before a marker (B.1.1.2)
            m += 1
        if m >= n - 1:
            return False
        if done + want == total:
            return True
        if data[m + 1] != 0xD0 + (done // dri) % 8:
            return False
        done += want
        pos = m + 2


def _mcus(seg, blocks, count):
    """True when seg (stuffing removed) holds exactly `count` MCUs of `blocks` and less than a
    byte of 1-bits after them."""
    n = len(seg)
    nbits = n * 8
    seg += b"\xff" * 8                      # lookahead past the end reads 1-bits
    acc = have = i = 0
    used = 0
    for _m in range(count):
        for dc, ac in blocks:
            if have < 32:
                if i > n + 4:          # past the lookahead: more bits than seg holds
                    return False
                acc = (acc & ((1 << have) - 1)) << 32 | int.from_bytes(seg[i:i + 4], "big")
                i += 4
                have += 32
            e = dc[(acc >> (have - 16)) & 0xFFFF]
            if not e:
                return False
            s = e & 255
            if s > 11:
                return False
            have -= (e >> 8) + s
            used += (e >> 8) + s
            k = 1
            while k < 64:
                if have < 32:
                    if i > n + 4:          # past the lookahead: more bits than seg holds
                        return False
                    acc = (acc & ((1 << have) - 1)) << 32 | int.from_bytes(seg[i:i + 4], "big")
                    i += 4
                    have += 32
                e = ac[(acc >> (have - 16)) & 0xFFFF]
                if not e:
                    return False
                rs = e & 255
                s = rs & 15
                have -= (e >> 8) + s
                used += (e >> 8) + s
                if s == 0:
                    if rs != 0xF0:
                        break
                    k += 16
                else:
                    k += rs >> 4
                    if k > 63:
                        return False
                    k += 1
            if k > 64:
                return False
        if used > nbits:
            return False
    left = nbits - used
    if left < 0 or left >= 8:
        return False
    return left == 0 or seg[n - 1] & ((1 << left) - 1) == (1 << left) - 1
