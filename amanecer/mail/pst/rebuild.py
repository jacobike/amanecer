"""Rebuild a Unicode PST/OST (512-byte or 4 KiB pages) whose header and index are damaged (e.g. partly
overwritten or encrypted), so that standard readers (libpff) can open it.

Every NDB data block and B-tree page in a PST carries a trailer with a CRC-32
and its block ID, and its position is bound to that ID by a 16-bit signature
(MS-PST 2.2.2.8). That makes surviving structures self-identifying:

  1. scan block boundaries (64 bytes; 512 in the 4 KiB format) for data-block
     trailers; keep those whose signature and CRC check out -> (bid, offset, size)
  2. scan page boundaries (512 or 4096 bytes) for B-tree pages; keep valid NBT leaf entries
     (newest page wins per node ID)                    -> node table
  3. write fresh BBT and NBT trees after the end of the file and a new header
     pointing at them;
  4. if no message node survives in any NBT page, infer node entries from the data blocks
     themselves (infer.py) and write them, each marked inferred.

Blocks that were destroyed are simply absent; items that need them fail to
read, everything else opens. With no header to say which layout the file
uses, both are scanned and the one with more verified structures wins. numpy speeds up the scan ~50x but is optional.
"""
from __future__ import annotations

import mmap
import os
import struct
import zlib
from dataclasses import dataclass, field

from ...core import native
from . import _rust_selected
from .layout import LAYOUTS, UNICODE, UNICODE_4K, Layout

PAGE = 512                      # 512-byte-page format; see layout.py for the 4 KiB one
PT_BBT, PT_NBT = 0x80, 0x81
HEADER_SIZE = 564


def crc(b: bytes) -> int:
    """MS-PST CRC-32 (standard reflected table, init 0, no final xor)."""
    return zlib.crc32(b, 0xFFFFFFFF) ^ 0xFFFFFFFF


def sig(ib: int, bid: int) -> int:
    x = ib ^ bid
    return ((x >> 16) ^ x) & 0xFFFF


@dataclass
class ScanResult:
    layout: Layout = UNICODE
    blocks: dict = field(default_factory=dict)      # bid -> (ib, cb)
    nbt: dict = field(default_factory=dict)         # nid -> (page_bid, raw32)
    bbt_leaf: dict = field(default_factory=dict)    # bid -> (ib, cb, cref) from surviving BBT pages
    pages_ok: dict = field(default_factory=dict)    # ptype -> count
    bad_crc_blocks: int = 0
    max_bid: int = 0

    @property
    def score(self) -> int:
        return len(self.blocks) + sum(self.pages_ok.values())


def _page(mm, ib, r):
    L = r.layout
    pg = mm[ib:ib + L.page]
    ptype = pg[L.trailer]
    wsig, dcrc, bid = struct.unpack_from("<HIQ", pg, L.trailer + 2)
    if crc(pg[:L.trailer]) != dcrc:
        return
    if ptype in (PT_BBT, PT_NBT) and wsig != sig(ib, bid):
        return
    r.pages_ok[ptype] = r.pages_ok.get(ptype, 0) + 1
    r.max_bid = max(r.max_bid, bid)
    if ptype not in (PT_BBT, PT_NBT):
        return
    cent, _cmax, cbent, level = L.meta(pg)
    if level != 0:
        return
    if ptype == PT_NBT and cbent == 32:
        for k in range(min(cent, L.entries // 32)):
            raw = pg[k * 32:(k + 1) * 32]
            nid = struct.unpack_from("<Q", raw)[0]
            old = r.nbt.get(nid)
            if old is None or bid > old[0]:
                r.nbt[nid] = (bid, raw)
    elif ptype == PT_BBT and cbent == 24:
        for k in range(min(cent, L.entries // 24)):
            b, bib, cb, cref = struct.unpack_from("<QQHH", pg, k * 24)
            r.bbt_leaf[b] = (bib, cb, cref)


def _block(mm, s, c, b, dcrc, r):
    if crc(mm[s:s + c]) != dcrc:
        r.bad_crc_blocks += 1
        return
    r.blocks.setdefault(b, []).append((s, c))
    r.max_bid = max(r.max_bid, b)


def scan(mm, size: int, chunk: int = 256 << 20, log=print, layout: Layout = UNICODE) -> ScanResult:
    """Find every block and B-tree page of `layout` whose trailer checks out."""
    nat = native.get()
    if (_rust_selected() and (layout is UNICODE or layout is UNICODE_4K)
            and (nat is not None or (chunk > 0 and chunk % layout.page == 0))):
        try:
            from amanecer_engine import pst_scan_archive
        except ImportError:
            pass
        else:
            candidates = _scan_candidates(nat, mm, size, layout) if nat is not None else None
            progress_chunk = None
            if nat is None:
                try:
                    import numpy  # noqa: F401
                except ImportError:
                    pass
                else:
                    progress_chunk = chunk
            rows = pst_scan_archive(lambda offset, length: mm[offset:offset + length], layout.page, size,
                                    candidates, progress_chunk)
            r = ScanResult(layout=layout, blocks=dict(rows[0]), nbt=dict(rows[1]), bbt_leaf=dict(rows[2]),
                           pages_ok=dict(rows[3]), bad_crc_blocks=rows[4], max_bid=rows[5])
            if nat is not None:
                _scan_report(r, size, log)
            for offset, blocks, nodes, pages in rows[6]:
                log(f"[{layout.name}] scanned {offset / 2**30:.2f}/{size / 2**30:.2f} GiB  "
                    f"blocks={blocks} nbt={nodes} pages={dict(pages)}")
            return r
    if nat is not None:
        return _scan_native(nat, mm, size, layout, log)
    try:
        import numpy as np
    except ImportError:
        np = None
    L = layout
    r = ScanResult(layout=L)
    P, A, BT = L.page, L.align, L.block_trailer
    if np is None:
        for ib in range(0, size - P + 1, P):
            t = ib + L.trailer
            if mm[t] == mm[t + 1] and 0x80 <= mm[t] <= 0x86:
                _page(mm, ib, r)
        for end in range(A, size + 1, A):
            cb, ws, dcrc, b = struct.unpack_from("<HHIQ", mm, end - BT)
            if not (0 < cb <= L.max_cb and b):
                continue
            s = end - L.block_size(cb)
            if s >= 0 and sig(s, b) == ws:
                _block(mm, s, cb, b, dcrc, r)
        return _resolve(r)
    covered = 0
    for base in range(0, size, chunk):
        n = min(chunk, size - base) // P * P
        if n <= 0:
            break
        covered = base + n
        a = np.frombuffer(mm, dtype=np.uint8, count=n, offset=base)
        # --- B-tree pages (page-aligned) -------------------------------------
        p = a.reshape(-1, P)
        t0 = L.trailer
        cand = np.nonzero((p[:, t0] == p[:, t0 + 1]) & (p[:, t0] >= 0x80) & (p[:, t0] <= 0x86))[0]
        for i in cand.tolist():
            _page(mm, base + i * P, r)
        # --- data blocks (A-aligned, trailer in the last BT bytes) -----------
        t = a.reshape(-1, A)
        o = A - BT
        cb = t[:, o].astype(np.uint64) | (t[:, o + 1].astype(np.uint64) << 8)
        ws = t[:, o + 2].astype(np.uint64) | (t[:, o + 3].astype(np.uint64) << 8)
        bid = t[:, o + 8:o + 16].copy().view("<u8").reshape(-1)
        end = base + (np.arange(len(t), dtype=np.uint64) + 1) * A
        tot = (cb + BT + A - 1) // A * A
        ok = (cb > 0) & (cb <= L.max_cb) & (bid != 0) & (tot <= end)
        start = np.where(ok, end - tot, 0)
        x = start ^ bid
        ok &= ((x >> 16) ^ x) & 0xFFFF == ws
        for i in np.nonzero(ok)[0].tolist():
            _block(mm, int(start[i]), int(cb[i]), int(bid[i]),
                   struct.unpack_from("<I", t[i].tobytes(), o + 4)[0], r)
        log(f"[{L.name}] scanned {min(base + chunk, size) / 2**30:.2f}/{size / 2**30:.2f} GiB  "
            f"blocks={len(r.blocks)} nbt={len(r.nbt)} pages={r.pages_ok}")
    # blocks ending in the last partial page, which the page-shaped arrays above leave out
    for end in range(covered + A, size + 1, A):
        cb, ws, dcrc, b = struct.unpack_from("<HHIQ", mm, end - BT)
        if 0 < cb <= L.max_cb and b:
            s = end - L.block_size(cb)
            if s >= 0 and sig(s, b) == ws:
                _block(mm, s, cb, b, dcrc, r)
    return _resolve(r)


def _scan_candidates(nat, mm, size, L):
    view = memoryview(mm)[:size]
    try:
        return nat.pst_scan(view, L.page, L.trailer, L.align, L.block_trailer, L.max_cb)
    finally:
        view.release()


def _scan_native(nat, mm, size: int, L: Layout, log) -> ScanResult:
    """Use the amanecer_native boundary loops and block CRCs with Python B-tree page parsing."""
    r = ScanResult(layout=L)
    pages, blocks, bad = _scan_candidates(nat, mm, size, L)
    for ib in pages:
        _page(mm, ib, r)
    for s, c, b in blocks:
        r.blocks.setdefault(b, []).append((s, c))
        if b > r.max_bid:
            r.max_bid = b
    r.bad_crc_blocks += bad
    _scan_report(r, size, log)
    return _resolve(r)


def _scan_report(r, size, log):
    log(f"[{r.layout.name}] scanned {size / 2**30:.2f} GiB  blocks={len(r.blocks)} nbt={len(r.nbt)} pages={r.pages_ok}")


def detect(mm, size: int, log=print) -> ScanResult:
    """Scan for both layouts; the one with more verified structures wins. Needs no header."""
    results = [scan(mm, size, log=log, layout=L) for L in (UNICODE, UNICODE_4K)]
    best = max(results, key=lambda x: x.score)
    log(f"layout: {best.layout.name} (" + ", ".join(f"{x.layout.name} {x.score}" for x in results) + ")")
    return best


def _resolve(r: ScanResult) -> ScanResult:
    """One location per block ID: the one a surviving BBT page names, else the first found."""
    for b, locs in list(r.blocks.items()):
        named = r.bbt_leaf.get(b, (None,))[0]
        r.blocks[b] = next((x for x in locs if x[0] == named), locs[0])
    return r


def write_tree(f, entries, ptype, cbent, ib, bid, layout: Layout = UNICODE):
    """entries: sorted [(key, raw_bytes)]. Writes pages at ib..; returns (root_bid, root_ib, next_ib, next_bid)."""
    L = layout
    if _rust_selected() and (L is UNICODE or L is UNICODE_4K):
        try:
            from amanecer_engine import pst_rebuild_tree
        except ImportError:
            pass
        else:
            def write_page(offset, page):
                f.seek(offset)
                f.write(page)
            return pst_rebuild_tree(write_page, L.page, entries, ptype, cbent, (ib, bid))
    level, cur = 0, entries
    while True:
        width = cbent if level == 0 else 24
        per = L.entries // width
        nxt = []
        for g0 in range(0, max(1, len(cur)), per):
            g = cur[g0:g0 + per]
            body = b"".join(x[1] for x in g).ljust(L.entries, b"\0") + L.pack_meta(len(g), per, width, level)
            pg = body + L.page_tail(ptype, sig(ib, bid), crc(body), bid)
            f.seek(ib)
            f.write(pg)
            nxt.append((g[0][0] if g else 0, struct.pack("<QQQ", g[0][0] if g else 0, bid, ib)))
            root = (bid, ib)
            ib += L.page
            bid += 4
        if len(nxt) == 1:
            return root[0], root[1], ib, bid
        cur, level = nxt, level + 1


_write_tree = write_tree


def write_header(f, nbt_root, bbt_root, eof, bid_next_p, bid_next_b, crypt, layout: Layout = UNICODE,
                 client=b"SM"):
    if _rust_selected() and (layout is UNICODE or layout is UNICODE_4K):
        try:
            from amanecer_engine import pst_rebuild_header
        except ImportError:
            pass
        else:
            header = pst_rebuild_header(layout.page, client, (nbt_root, bbt_root), eof,
                                        (bid_next_p, bid_next_b), crypt)
            f.seek(0)
            f.write(header)
            return
    h = bytearray(HEADER_SIZE)
    h[0:4] = b"!BDN"
    h[8:10] = client
    struct.pack_into("<HHBB", h, 10, layout.wver, 19, 1, 1)
    struct.pack_into("<QI", h, 32, bid_next_p, 1)
    for i in range(32):
        struct.pack_into("<I", h, 44 + 4 * i, (0x40000 << 5) | i)
    struct.pack_into("<QQQQ", h, 184, eof, layout.amap, 0, 0)
    struct.pack_into("<QQQQ", h, 216, nbt_root[0], nbt_root[1], bbt_root[0], bbt_root[1])
    h[248] = 0                      # fAMapValid: allocation maps not trusted
    h[512], h[513] = 0x80, crypt
    struct.pack_into("<Q", h, 516, bid_next_b)
    struct.pack_into("<I", h, 4, crc(bytes(h[8:8 + 471])))
    struct.pack_into("<I", h, 524, crc(bytes(h[8:8 + 516])))
    f.seek(0)
    f.write(h)


def rebuild(path: str, crypt: int = 1, log=print, layout: str = "auto") -> dict:
    """Rebuild `path` IN PLACE (work on a copy). crypt: 0 none, 1 permute, 2 cyclic.
    layout: "512", "4k" or "auto" (scan for both, keep the one with more verified structures)."""
    size = os.path.getsize(path)
    with open(path, "r+b") as f:
        mm = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
        r = detect(mm, size, log=log) if layout == "auto" else scan(mm, size, log=log, layout=LAYOUTS[layout])
        mm.close()
        L = r.layout
        bbt = []
        for b, (ib, cb) in sorted(r.blocks.items()):
            cref = r.bbt_leaf.get(b, (0, 0, 2))[2] or 2
            bbt.append((b, struct.pack("<QQHHI", b, ib, cb, cref, 0)))
        nbt = [(nid, raw) for nid, (_pb, raw) in sorted(r.nbt.items())]
        ib = (size + L.page - 1) // L.page * L.page
        bid = (r.max_bid + 0x1000) & ~3
        nbt_bid, nbt_ib, ib, bid = write_tree(f, nbt, PT_NBT, 32, ib, bid, L)
        bbt_bid, bbt_ib, ib, bid = write_tree(f, bbt, PT_BBT, 24, ib, bid, L)
        f.truncate(ib)
        client = b"SO" if L is UNICODE_4K else b"SM"
        write_header(f, (nbt_bid, nbt_ib), (bbt_bid, bbt_ib), ib, bid, bid + 4, crypt, L, client)
        inferred = None
        if r.blocks and not any(nid & 0x1F in (0x04, 0x08) for nid, _r in nbt):
            # no message node survives in any NBT page: infer nodes from the data blocks themselves
            from . import infer
            f.flush()
            try:
                extra, inferred = infer.infer(path, log=log)
            except Exception as e:                       # noqa: BLE001 - keep the rebuilt file as is
                extra, inferred = [], dict(inferred=False, error=f"{type(e).__name__}: {e}")
            if extra:
                have = {n for n, _r in nbt}
                nbt = sorted(nbt + [x for x in extra if x[0] not in have])
                nbt_bid, nbt_ib, ib, bid = write_tree(f, nbt, PT_NBT, 32, ib, bid, L)
                f.truncate(ib)
                write_header(f, (nbt_bid, nbt_ib), (bbt_bid, bbt_ib), ib, bid, bid + 4, crypt, L, client)
    nodes_with_data = sum(1 for _n, raw in nbt if struct.unpack_from("<Q", raw, 8)[0] in r.blocks)
    return dict(blocks=len(r.blocks), nodes=len(nbt), nodes_with_data=nodes_with_data,
                pages=r.pages_ok, bad_crc_blocks=r.bad_crc_blocks, size=ib, layout=L.name,
                **({"inferred_nodes": inferred} if inferred is not None else {}))
