#!/usr/bin/env python3
"""Write synthetic Unicode PST/OST files, in the 512-byte or the 4 KiB-page layout.

No Outlook is involved: this is the project's own writer, built from [MS-PST] (NDB 2.2,
LTP 2.3, messaging 2.4) and, for the 4 KiB layout, from libpff's format
documentation (see amanecer/mail/pst/layout.py). A file it writes is a test of
amanecer against one reading of those documents; tests/compare/libpff4k.py
cross-checks it against libpff, an independent reader.

The file has what a reader needs to walk it from the top: a message store
(NID 0x21), a name-to-id map (0x61), the root folder (0x122) and IPM subtree,
folders with hierarchy, contents and associated-contents tables, and messages
with recipient and attachment tables, attachments (large ones in data trees)
and embedded messages. All content is synthetic.

  python tests/gen/pstgen.py OUT.pst --layout 4k --compress --messages 20 --manifest OUT.json
"""
from __future__ import annotations

import hashlib
import json
import os
import random
import struct
import sys
import zlib

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
from amanecer.mail.pst import crypt as _crypt                       # noqa: E402
from amanecer.mail.pst import rebuild as _rb                        # noqa: E402
from amanecer.mail.pst.layout import LAYOUTS, UNICODE_4K, Layout    # noqa: E402

PT_I2, PT_I4, PT_BOOL, PT_I8, PT_SYSTIME = 0x02, 0x03, 0x0B, 0x14, 0x40
PT_UNICODE, PT_BINARY, PT_OBJECT = 0x1F, 0x102, 0x0D
FIXED4 = {PT_I2: 2, PT_I4: 4, PT_BOOL: 1}
FIXED8 = {PT_I8, PT_SYSTIME, 0x05, 0x06}
MAX_DATA = 8176                 # bytes per data block before a data tree is needed
MAX_HEAP_VALUE = 3580           # [MS-PST] 2.3.3.3: larger values go into a subnode
NID_ROOT, NID_STORE, NID_NAMEMAP = 0x122, 0x21, 0x61
NID_RECIPIENTS, NID_ATTACHMENTS = 0x692, 0x671
U = lambda s: s.encode("utf-16-le")


class Heap:
    """Heap-on-node ([MS-PST] 2.3.1), split over several blocks when it outgrows `block`."""

    def __init__(self, hid_shift: int, block: int = MAX_DATA):
        self.shift, self.block = hid_shift, block
        self.pages: list[list[bytes]] = [[]]

    def alloc(self, data: bytes) -> int:
        hdr = 12 if len(self.pages) == 1 else 2
        cur = self.pages[-1]
        used = hdr + sum(len(x) for x in cur) + len(data) + 1 + 4 + 2 * (len(cur) + 2)
        if cur and used > self.block:
            if len(self.pages) >= 8:
                raise ValueError("heap needs more than 8 blocks (HNBITMAPHDR not implemented)")
            self.pages.append([])
            cur = self.pages[-1]
        cur.append(bytes(data))
        return ((len(self.pages) - 1) << self.shift) | (len(cur) << 5)

    def build(self, client: int, root: int) -> list[bytes]:
        out = []
        for i, allocs in enumerate(self.pages):
            body = bytearray(12 if i == 0 else 2)
            offs = []
            for x in allocs:
                offs.append(len(body))
                body += x
            offs.append(len(body))
            if len(body) % 2:
                body += b"\0"
            ibhnpm = len(body)
            body += struct.pack("<HH", len(allocs), 0) + struct.pack(f"<{len(offs)}H", *offs)
            if i == 0:
                struct.pack_into("<HBBI", body, 0, ibhnpm, 0xEC, client, root)
            else:
                struct.pack_into("<H", body, 0, ibhnpm)
            out.append(bytes(body))
        return out


class Writer:
    def __init__(self, layout: Layout, crypt: int = 1, compress=False, heap_block: int = MAX_DATA,
                 seed: int = 1):
        """compress (4 KiB layout only): False; "single": zlib-compress data blocks that are not part of a
        data tree; "all" or True: every data block, data-tree leaves included."""
        if compress and layout is not UNICODE_4K:
            raise ValueError("block compression exists only in the 4 KiB layout")
        self.L, self.crypt, self.compress, self.heap_block = layout, crypt, compress, heap_block
        self.R = random.Random(seed)
        self.blocks: list[tuple[int, bytes, int]] = []    # (bid, stored, inflated)
        self.nbt: dict[int, tuple[int, int, int]] = {}    # nid -> (bidData, bidSub, nidParent)
        self.next_bid = 0x100
        self.idx = {2: 0x400, 4: 0x10000, 5: 0x400}       # next NID index per type
        self.folders: dict[int, dict] = {}
        self.messages: list[dict] = []
        self.manifest: list[dict] = []

    # -- NDB ----------------------------------------------------------------------
    def nid(self, ntype: int) -> int:
        self.idx[ntype] = self.idx.get(ntype, 0x400) + 1
        return (self.idx[ntype] << 5) | ntype

    def block(self, payload: bytes, internal: bool = False, leaf: bool = False) -> int:
        bid = self.next_bid | (2 if internal else 0)
        self.next_bid += 4
        data = payload if internal else _crypt_encode(payload, self.crypt, bid)
        stored = data
        # libpff documents compression of data blocks only; "single" leaves data-tree leaves uncompressed
        if self.compress and not internal and not (leaf and self.compress == "single") and len(data) > 64:
            z = zlib.compress(data, 6)
            if len(z) < len(data):
                stored = z
        self.blocks.append((bid, stored, len(data)))
        return bid

    def data(self, payload: bytes | list[bytes]) -> int:
        """A node's data: one block, or an XBLOCK / XXBLOCK data tree. A list gives the blocks explicitly."""
        chunks = payload if isinstance(payload, list) else (
            [payload[i:i + MAX_DATA] for i in range(0, len(payload), MAX_DATA)] or [b""])
        if len(chunks) == 1:
            return self.block(chunks[0])
        total = sum(len(c) for c in chunks)
        ids = [self.block(c, leaf=True) for c in chunks]
        per = (MAX_DATA - 8) // 8
        if len(ids) <= per:
            return self.block(struct.pack("<BBHI", 1, 1, len(ids), total) + struct.pack(f"<{len(ids)}Q", *ids), True)
        xs = []
        for g in range(0, len(ids), per):
            part = ids[g:g + per]
            n = sum(len(c) for c in chunks[g:g + per])
            xs.append(self.block(struct.pack("<BBHI", 1, 1, len(part), n) + struct.pack(f"<{len(part)}Q", *part), True))
        return self.block(struct.pack("<BBHI", 1, 2, len(xs), total) + struct.pack(f"<{len(xs)}Q", *xs), True)

    def subnodes(self, sub: dict) -> int:
        """SLBLOCK for {nid: (bidData, bidSub)}."""
        if not sub:
            return 0
        if len(sub) > (MAX_DATA - 8) // 24:
            raise ValueError("too many subnodes for one SLBLOCK")
        ents = b"".join(struct.pack("<QQQ", n, d, s) for n, (d, s) in sorted(sub.items()))
        return self.block(struct.pack("<BBHI", 2, 0, len(sub), 0) + ents, True)

    # -- LTP ----------------------------------------------------------------------
    def _value(self, heap: Heap, sub: dict, ptype: int, val) -> int:
        if ptype in FIXED4:
            return int(val)
        if ptype in FIXED8 and isinstance(val, int):
            val = struct.pack("<Q", val)
        if len(val) > MAX_HEAP_VALUE:
            n = (0x8000 + len(sub)) << 5 | 0x1F
            sub[n] = (self.data(val), 0)
            return n
        return heap.alloc(val) if val else 0

    def pc(self, props, sub: dict) -> list[bytes]:
        """Property context ([MS-PST] 2.3.3). props: [(pid, ptype, value)]."""
        heap = Heap(self.L.hid_shift, self.heap_block)
        bth_hdr = heap.alloc(bytes(8))
        recs = b"".join(struct.pack("<HHI", pid, pt, self._value(heap, sub, pt, v))
                        for pid, pt, v in sorted(props, key=lambda x: x[0]))
        root = heap.alloc(recs) if recs else 0
        heap.pages[bth_hdr >> self.L.hid_shift][((bth_hdr >> 5) & 0x3FFF) - 1] = struct.pack("<BBBBI", 0xB5, 2, 6, 0, root)
        return heap.build(0xBC, bth_hdr)

    def tc(self, cols, rows, sub: dict) -> list[bytes]:
        """Table context ([MS-PST] 2.3.4). cols: [(pid, ptype)] without the two LTP columns;
        rows: [(row_id, {pid: value})]."""
        allcols = [(0x67F2, PT_I4), (0x67F3, PT_I4)] + list(cols)
        width = lambda pt: 1 if pt == PT_BOOL else 2 if pt == PT_I2 else 8 if pt in FIXED8 else 4
        # row id at 0, row version at 4, then 8- and 4-byte columns, then 2-byte, then 1-byte, then the CEB
        place, ib = {0: 0, 1: 4}, 8
        for grp in ((8, 4), (2,), (1,)):
            for i in range(2, len(allcols)):
                if width(allcols[i][1]) in grp:
                    place[i] = ib
                    ib += width(allcols[i][1])
            if grp == (8, 4):
                end4 = ib
            elif grp == (2,):
                end2 = ib
        end1 = ib
        ceb = (len(allcols) + 7) // 8
        rowsize = end1 + ceb
        heap = Heap(self.L.hid_shift, self.heap_block)
        tcinfo_hid = heap.alloc(b"")                     # placeholder, filled below
        rowidx = []
        matrix = b""
        for k, (rid, vals) in enumerate(rows):
            row = bytearray(rowsize)
            bits = bytearray(ceb)
            vals = dict(vals)
            vals[0x67F2], vals[0x67F3] = rid, 0
            for i, (pid, pt) in enumerate(allcols):
                if pid not in vals or vals[pid] is None:
                    continue
                v = vals[pid]
                w = width(pt)
                if pt in FIXED4:
                    row[place[i]:place[i] + w] = int(v).to_bytes(w, "little")
                elif pt in FIXED8:
                    row[place[i]:place[i] + 8] = (v if isinstance(v, bytes) else struct.pack("<Q", v))
                else:
                    row[place[i]:place[i] + 4] = struct.pack("<I", self._value(heap, sub, pt, v))
                bits[i // 8] |= 0x80 >> (i % 8)
            row[end1:] = bits
            matrix += bytes(row)
            rowidx.append(struct.pack("<II", rid, k))
        if len(matrix) > MAX_HEAP_VALUE:
            n = (0x8000 + len(sub)) << 5 | 0x1F
            sub[n] = (self.data(matrix), 0)
            rows_hnid = n
        else:
            rows_hnid = heap.alloc(matrix) if matrix else 0
        idx_recs = heap.alloc(b"".join(sorted(rowidx))) if rowidx else 0
        idx_hdr = heap.alloc(struct.pack("<BBBBI", 0xB5, 4, 4, 0, idx_recs))
        tcinfo = struct.pack("<BB4HIII", 0x7C, len(allcols), end4, end2, end1, rowsize, idx_hdr, rows_hnid, 0)
        tcinfo += b"".join(struct.pack("<IHBB", (pid << 16) | pt, place[i], width(pt), i)
                           for i, (pid, pt) in sorted(enumerate(allcols), key=lambda x: (x[1][0] << 16) | x[1][1]))
        heap.pages[0][0] = tcinfo
        return heap.build(0x7C, tcinfo_hid)

    def node(self, nid: int, heap_blocks: list[bytes], sub: dict, parent: int) -> None:
        self.nbt[nid] = (self.data(heap_blocks), self.subnodes(sub), parent)

    # -- messaging ----------------------------------------------------------------
    def folder(self, name: str, parent: int = NID_ROOT, nid: int | None = None) -> int:
        nid = nid or self.nid(2)
        self.folders[nid] = dict(name=name, parent=parent, messages=[])
        return nid

    def message(self, folder: int, subject: str, body: str, sender=("Ana Example", "ana@example.org"),
                recipients=(("To", "Bo Example", "bo@example.org"),), attachments=(), embedded=None,
                html: bytes | None = None, when: int = 133500000000000000) -> int:
        nid = self.nid(4)
        self.messages.append(dict(nid=nid, folder=folder, subject=subject, body=body, sender=sender,
                                  recipients=list(recipients), attachments=list(attachments),
                                  embedded=embedded, html=html, when=when))
        self.folders[folder]["messages"].append(nid)
        self.manifest.append(dict(nid=nid, folder=self.folders[folder]["name"], subject=subject,
                                  attachments=[dict(name=n, size=len(d), sha256=hashlib.sha256(d).hexdigest())
                                               for n, d in attachments]))
        return nid

    def _message_node(self, m: dict, depth: int = 0) -> tuple[list[bytes], dict]:
        sub: dict = {}
        types = {"To": 1, "Cc": 2, "Bcc": 3}
        rtc = self.tc([(0x0C15, PT_I4), (0x3001, PT_UNICODE), (0x3002, PT_UNICODE), (0x3003, PT_UNICODE),
                       (0x39FE, PT_UNICODE)],
                      [(k, {0x0C15: types[t], 0x3001: U(n), 0x3002: U("SMTP"), 0x3003: U(e), 0x39FE: U(e)})
                       for k, (t, n, e) in enumerate(m["recipients"])], sub)
        sub[NID_RECIPIENTS] = (self.data(rtc), 0)
        att_rows = []
        atts = [(n, d, None) for n, d in m["attachments"]]
        if m.get("embedded"):
            atts.append((m["embedded"]["subject"], None, m["embedded"]))
        for j, (name, data, emb) in enumerate(atts):
            anid = ((0x8000 + 0x100 + j) << 5) | 0x05
            asub: dict = {}
            props = [(0x3001, PT_UNICODE, U(name)), (0x3704, PT_UNICODE, U(name[-12:])),
                     (0x3707, PT_UNICODE, U(name)), (0x370B, PT_I4, 0xFFFFFFFF), (0x7FFE, PT_BOOL, 0),
                     (0x7FFF, PT_BOOL, 0)]
            if emb is None:
                props += [(0x3705, PT_I4, 1), (0x0E20, PT_I4, len(data)), (0x3701, PT_BINARY, data)]
            else:
                enid = ((0x8000 + 0x200 + j) << 5) | 0x04
                ehb, esub = self._message_node(emb, depth + 1)
                asub[enid] = (self.data(ehb), self.subnodes(esub))
                props += [(0x3705, PT_I4, 5), (0x0E20, PT_I4, 0), (0x3701, PT_OBJECT, struct.pack("<II", enid, 0))]
            ahb = self.pc(props, asub)
            sub[anid] = (self.data(ahb), self.subnodes(asub))
            att_rows.append((anid, {0x0E20: len(data or b""), 0x3704: U(name[-12:]), 0x3705: 1 if emb is None else 5,
                                    0x370B: 0xFFFFFFFF}))
        if att_rows:
            atc = self.tc([(0x0E20, PT_I4), (0x3704, PT_UNICODE), (0x3705, PT_I4), (0x370B, PT_I4)], att_rows, sub)
            sub[NID_ATTACHMENTS] = (self.data(atc), 0)
        to = "; ".join(n for t, n, _e in m["recipients"] if t == "To")
        props = [(0x001A, PT_UNICODE, U("IPM.Note")), (0x0037, PT_UNICODE, U(m["subject"])),
                 (0x0E07, PT_I4, 0x11 if att_rows else 0x01), (0x0E1B, PT_BOOL, 1 if att_rows else 0),
                 (0x0E04, PT_UNICODE, U(to)), (0x0C1A, PT_UNICODE, U(m["sender"][0])),
                 (0x0C1F, PT_UNICODE, U(m["sender"][1])), (0x0042, PT_UNICODE, U(m["sender"][0])),
                 (0x0E06, PT_SYSTIME, m["when"]), (0x0039, PT_SYSTIME, m["when"]),
                 (0x1000, PT_UNICODE, U(m["body"])), (0x0E08, PT_I4, 0),
                 (0x1035, PT_UNICODE, U(f"<{m.get('nid', depth):x}.synthetic@example.org>"))]
        if m.get("html"):
            props.append((0x1013, PT_BINARY, m["html"]))
        return self.pc(props, sub), sub

    def _write_messaging(self):
        rk = bytes(range(16))
        entryid = lambda nid: struct.pack("<I", 0) + rk + struct.pack("<I", nid)
        top = next((n for n, f in self.folders.items() if f["parent"] == NID_ROOT and f["name"] ==
                    "Top of Personal Folders"), None)
        st = self.pc([(0x0FF9, PT_BINARY, rk), (0x3001, PT_UNICODE, U("Synthetic mailbox")),
                      (0x35E0, PT_BINARY, entryid(top or NID_ROOT)), (0x35E3, PT_BINARY, entryid(NID_ROOT)),
                      (0x35DF, PT_I4, 0x89), (0x6633, PT_BOOL, 1), (0x6702, PT_BINARY, b"")], {})
        self.nbt[NID_STORE] = (self.data(st), 0, 0)
        # one numeric named property in PS_MAPI ([MS-PST] 2.4.7): readers expect a non-empty entry stream
        nm = self.pc([(0x0001, PT_I4, 251), (0x0002, PT_BINARY, bytes(16)),
                      (0x0003, PT_BINARY, struct.pack("<IHH", 0x8501, 1 << 1, 0)), (0x0004, PT_BINARY, bytes(4))], {})
        self.nbt[NID_NAMEMAP] = (self.data(nm), 0, 0)
        for m in self.messages:
            hb, sub = self._message_node(m)
            self.node(m["nid"], hb, sub, m["folder"])
        for nid, f in self.folders.items():
            kids = [k for k, g in self.folders.items() if g["parent"] == nid and k != nid]
            props = [(0x3001, PT_UNICODE, U(f["name"])), (0x3602, PT_I4, len(f["messages"])), (0x3603, PT_I4, 0),
                     (0x360A, PT_BOOL, 1 if kids else 0), (0x3613, PT_UNICODE, U("IPF.Note"))]
            self.node(nid, self.pc(props, {}), {}, f["parent"])
            base = nid & ~0x1F
            hsub: dict = {}
            ht = self.tc([(0x3001, PT_UNICODE), (0x3602, PT_I4), (0x3603, PT_I4), (0x360A, PT_BOOL)],
                         [(k, {0x3001: U(self.folders[k]["name"]), 0x3602: len(self.folders[k]["messages"]),
                               0x3603: 0, 0x360A: 0}) for k in kids], hsub)
            self.node(base | 0x0D, ht, hsub, 0)
            byid = {m["nid"]: m for m in self.messages}
            csub: dict = {}
            ct = self.tc([(0x001A, PT_UNICODE), (0x0037, PT_UNICODE), (0x0E06, PT_SYSTIME), (0x0E07, PT_I4),
                          (0x0E08, PT_I4), (0x0E17, PT_I4)],
                         [(k, {0x001A: U("IPM.Note"), 0x0037: U(byid[k]["subject"]), 0x0E06: byid[k]["when"],
                               0x0E07: 1, 0x0E08: 0, 0x0E17: 0}) for k in f["messages"]], csub)
            self.node(base | 0x0E, ct, csub, 0)
            self.node(base | 0x0F, self.tc([(0x001A, PT_UNICODE)], [], {}), {}, 0)

    # -- file -----------------------------------------------------------------------
    def write(self, path: str) -> dict:
        self._write_messaging()
        L = self.L
        ib = L.amap + 2 * L.page                       # leave the first AMap/PMap pages unwritten
        with open(path, "wb") as f:
            f.write(bytes(ib))
            bbt = []
            for bid, stored, inflated in self.blocks:
                raw = L.pack_block(stored, ib, bid, inflated)
                f.seek(ib)
                f.write(raw)
                bbt.append((bid, struct.pack("<QQHHI", bid, ib, len(stored), 2, 0)))
                ib += len(raw)
            ib = (ib + L.page - 1) // L.page * L.page
            nbt = [(nid, struct.pack("<QQQII", nid, d, s, p, 0)) for nid, (d, s, p) in sorted(self.nbt.items())]
            bid = (self.next_bid + 0x1000) & ~3
            nbt_bid, nbt_ib, ib, bid = _rb.write_tree(f, nbt, _rb.PT_NBT, 32, ib, bid, L)
            bbt_bid, bbt_ib, ib, bid = _rb.write_tree(f, sorted(bbt), _rb.PT_BBT, 24, ib, bid, L)
            f.truncate(ib)
            _rb.write_header(f, (nbt_bid, nbt_ib), (bbt_bid, bbt_ib), ib, bid, bid + 4, self.crypt, L,
                             b"SO" if L is UNICODE_4K else b"SM")
        return dict(layout=L.name, crypt=self.crypt, compress=self.compress, size=ib, blocks=len(self.blocks),
                    messages=self.manifest)


def _crypt_encode(b: bytes, crypt: int, bid: int) -> bytes:
    if crypt == 1:
        return _crypt.permute_encode(b)
    if crypt == 2:
        return _crypt.cyclic(b, bid)
    return b


WORDS = ("quarterly budget meeting notes draft review schedule invoice project plan update team report "
         "figures summary agenda minutes proposal contract delivery estimate").split()
EXTS = (".docx", ".xlsx", ".pdf", ".txt", ".zip", ".png")


def sample(path: str, layout: str = "4k", crypt: int = 1, compress=False, messages: int = 12,
           seed: int = 1, heap_block: int = MAX_DATA) -> dict:
    """A small synthetic mailbox: two folders, `messages` messages, attachments of mixed sizes
    (some spanning data trees), one embedded message."""
    R = random.Random(seed)
    w = Writer(LAYOUTS[layout], crypt, compress, heap_block, seed)
    w.folder("Root", parent=NID_ROOT, nid=NID_ROOT)
    top = w.folder("Top of Personal Folders", NID_ROOT)
    inbox, sent = w.folder("Inbox", top), w.folder("Sent Items", top)
    for i in range(messages):
        words = lambda n: " ".join(R.choice(WORDS) for _ in range(n))
        atts = []
        for j in range(R.choice((0, 1, 1, 2))):
            size = R.choice((300, 5000, 20000, 70000))
            text = R.random() < 0.5                    # compressible text or incompressible bytes
            data = (words(size // 6).encode()[:size] if text else R.randbytes(size))
            atts.append((f"{words(2).replace(' ', '-')}-{i}-{j}{R.choice(EXTS)}", data))
        emb = None
        if i == 1:
            emb = dict(subject="Original message", body="inner body", sender=("Cy Example", "cy@example.org"),
                       recipients=[("To", "Ana Example", "ana@example.org")], attachments=[], when=133400000000000000)
        w.message(inbox if i % 3 else sent, f"{words(3).capitalize()} #{i}", words(40) + "\r\n", attachments=atts,
                  embedded=emb, recipients=[("To", "Bo Example", "bo@example.org"),
                                            ("Cc", "Di Example", "di@example.org")])
    return w.write(path)


if __name__ == "__main__":
    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument("out")
    ap.add_argument("--layout", default="4k", choices=sorted(LAYOUTS))
    ap.add_argument("--crypt", type=int, default=1, choices=(0, 1, 2))
    ap.add_argument("--compress", nargs="?", const="all", default=False, choices=("single", "all"))
    ap.add_argument("--messages", type=int, default=12)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--manifest")
    a = ap.parse_args()
    info = sample(a.out, a.layout, a.crypt, a.compress, a.messages, a.seed)
    if a.manifest:
        with open(a.manifest, "w") as f:
            json.dump(info, f, indent=1)
    print(json.dumps({k: v for k, v in info.items() if k != "messages"}))
