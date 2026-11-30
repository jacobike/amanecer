"""Read messages straight from a PST/OST's node table, without folder tables.

Standard readers enumerate a folder's messages through its contents table. When
those tables are lost (but the message nodes survive), they show empty folders.
This reader walks the node B-tree (NBT) instead: every message node, its parent
folder, its properties and its attachments.

Implements the parts of [MS-PST] needed for that: NDB blocks (2.2.2.8, incl.
XBLOCK / XXBLOCK data trees and SLBLOCK / SIBLOCK subnode trees), permute and
cyclic encodings (5.1, 5.2), heap-on-node (2.3.1), BTree-on-heap (2.3.2),
property contexts (2.3.3) and table contexts (2.3.4, for recipients).
Both Unicode layouts are read: 512-byte pages ([MS-PST]) and the 4 KiB-page
format of Outlook 2013 and later, which is not in [MS-PST]; see layout.py for
what was taken from libpff's documentation (page and block trailers, zlib
block compression, 13-bit HID block index).
"""
from __future__ import annotations

import datetime as _dt
import functools
import mmap
import struct
import zlib

from . import crypt as _crypt
from . import _rust_selected
from . import rtf as _rtf
from .layout import UNICODE, from_wver

NID_TYPE = lambda nid: nid & 0x1F
NT_FOLDER, NT_MESSAGE, NT_ASSOC_MESSAGE, NT_ATTACHMENT = 0x02, 0x04, 0x08, 0x05

PT_I2, PT_I4, PT_R4, PT_BOOL, PT_ERR = 0x02, 0x03, 0x04, 0x0B, 0x0A
PT_STRING8, PT_UNICODE, PT_BINARY, PT_OBJECT, PT_SYSTIME = 0x1E, 0x1F, 0x102, 0x0D, 0x40

P_SUBJECT, P_BODY, P_HTML, P_HEADERS, P_MSGID = 0x0037, 0x1000, 0x1013, 0x007D, 0x1035
P_SENDER_NAME, P_SENDER_EMAIL, P_TO, P_CC = 0x0C1A, 0x0C1F, 0x0E04, 0x0E03
P_DELIVERY, P_SUBMIT, P_CLASS, P_DISPLAY_NAME = 0x0E06, 0x0039, 0x001A, 0x3001
P_ATT_LONGNAME, P_ATT_NAME, P_ATT_DATA, P_ATT_METHOD = 0x3707, 0x3704, 0x3701, 0x3705
P_ATT_MIME, P_ATT_CID = 0x370E, 0x3712
P_RTF, P_RCPT_TYPE, P_EMAIL, P_ADDRTYPE, P_SMTP = 0x1009, 0x0C15, 0x3003, 0x3002, 0x39FE
PT_I8, PT_R8, PT_CY = 0x14, 0x05, 0x06
NID_RECIPIENT_TABLE = 0x692
AF_EMBEDDED_MESSAGE = 5
RECIPIENT_TYPES = {1: "To", 2: "Cc", 3: "Bcc"}
INFERRED_MARK = 0x464E4941              # NBT dwPadding of an entry inferred by `pst rebuild` (infer.py)
NID_INFERRED_FOLDER = (0x7FFF0 << 5) | 0x02
_FIXED = {PT_I2: 2, PT_I4: 4, PT_R4: 4, PT_BOOL: 1, PT_ERR: 4, PT_I8: 8, PT_R8: 8, PT_CY: 8, PT_SYSTIME: 8}


class PstError(Exception):
    pass


# what a damaged or hostile structure makes the low-level decoding raise; the public methods turn
# these into PstError, which every caller already treats as "this item is unreadable"
_MALFORMED = (struct.error, IndexError, KeyError, ValueError, TypeError, OverflowError, zlib.error,
              UnicodeError, RecursionError)


def _guard(fn):
    @functools.wraps(fn)
    def inner(*a, **k):
        try:
            return fn(*a, **k)
        except PstError:
            raise
        except _MALFORMED as e:
            raise PstError(f"malformed structure in {fn.__name__}: {type(e).__name__}: {e}") from None
    return inner


def _filetime(v: int):
    if not v:
        return None
    try:
        return _dt.datetime(1601, 1, 1, tzinfo=_dt.timezone.utc) + _dt.timedelta(microseconds=v // 10)
    except OverflowError:
        return None


class HeapOnNode:
    def __init__(self, blocks: list[bytes], hid_shift: int = 16):
        if not blocks or len(blocks[0]) < 12:
            raise PstError("empty heap")
        self.blocks = blocks
        self.shift = hid_shift
        _ib, sig, self.client, self.root = struct.unpack_from("<HBBI", blocks[0])  # len >= 12 checked
        if sig != 0xEC:
            raise PstError("not a heap-on-node")

    @_guard
    def get(self, hid: int) -> bytes:
        if hid == 0:
            return b""
        idx, blk = (hid >> 5) & ((1 << (self.shift - 5)) - 1), hid >> self.shift
        if blk >= len(self.blocks):
            raise PstError("heap block missing")
        b = self.blocks[blk]
        ibhnpm = struct.unpack_from("<H", b, 0)[0]
        calloc = struct.unpack_from("<H", b, ibhnpm)[0]
        if not 1 <= idx <= calloc:
            raise PstError("bad heap index")
        offs = struct.unpack_from(f"<{calloc + 1}H", b, ibhnpm + 4)
        return b[offs[idx - 1]:offs[idx]]

    @_guard
    def bth(self, hid: int):
        h = self.get(hid)
        btype, cbk, cbe, levels, root = struct.unpack_from("<BBBBI", h)
        if btype != 0xB5:
            raise PstError("not a BTH")
        out = []
        seen = set()

        def rec(hid, lvl, depth=0):
            if depth > 8 or hid in seen:          # a cycle or a shared subtree: visit each node once
                return
            seen.add(hid)
            d = self.get(hid)
            step = cbk + (cbe if lvl == 0 else 4)
            for i in range(0, len(d) - step + 1, step):
                if lvl == 0:
                    out.append((d[i:i + cbk], d[i + cbk:i + step]))
                else:
                    rec(struct.unpack_from("<I", d, i + cbk)[0], lvl - 1, depth + 1)
        if root:
            rec(root, levels)
        return out


class Pst:
    def __init__(self, path: str):
        self.f = open(path, "rb")
        try:
            self.mm = mmap.mmap(self.f.fileno(), 0, access=mmap.ACCESS_READ)
        except (ValueError, OSError):
            self.f.close()
            raise PstError("empty or unreadable file") from None
        try:
            self._open()
        except _MALFORMED as e:
            self.close()
            raise PstError(f"malformed header or index: {type(e).__name__}: {e}") from None
        except BaseException:
            self.close()
            raise

    def _open(self):
        h = self.mm[:564]
        self.layout = from_wver(struct.unpack_from("<H", h, 10)[0]) if h[:4] == b"!BDN" else None
        if self.layout is None:
            raise PstError("not a Unicode PST/OST header (rebuild it first: amanecer pst rebuild)")
        self.crypt = h[513]
        self._native = None
        if _rust_selected():
            try:
                from amanecer_engine import PstIndex
                self._native = PstIndex(self._read_at, len(self.mm))
            except (ImportError, ValueError):
                pass
        if self._native is not None:
            self.bbt = self._native.block_index()
            self.nbt = dict(self._native.node_index())
            self.inferred = set(self._native.inferred())
            return
        nbt_ib, bbt_ib = struct.unpack_from("<Q", h, 224)[0], struct.unpack_from("<Q", h, 240)[0]
        self.bbt, self.nbt, self.inferred = {}, {}, set()
        for e in self._tree(bbt_ib):
            bid, ib, cb = struct.unpack_from("<QQH", e)
            self.bbt[bid] = (ib, cb)
        for e in self._tree(nbt_ib):
            nid, bdata, bsub, parent, pad = struct.unpack_from("<QQQII", e)
            self.nbt[nid & 0xFFFFFFFF] = (bdata, bsub, parent)
            if pad == INFERRED_MARK:            # written by `pst rebuild` from data blocks alone
                self.inferred.add(nid & 0xFFFFFFFF)

    def close(self):
        self.mm.close()
        self.f.close()

    def _read_at(self, offset, length):
        return self.mm[offset:offset + length]

    def _tree(self, ib, depth=0, seen=None):
        """Leaf entries of the B-tree at ib. Each page is read once (a damaged or hostile index can
        point pages at themselves or share subtrees, which would otherwise grow exponentially)."""
        seen = set() if seen is None else seen
        if ib in seen or not 0 <= ib <= len(self.mm) - self.layout.page:
            return []
        seen.add(ib)
        pg = self.mm[ib:ib + self.layout.page]
        cent, _m, width, level = self.layout.meta(pg)
        if not width:
            return []
        cent = min(cent, self.layout.entries // width)
        out = []
        for k in range(cent):
            e = pg[k * width:(k + 1) * width]
            if level == 0:
                out.append(e)
            elif depth < 8 and len(e) >= 24:
                out += self._tree(struct.unpack_from("<Q", e, 16)[0], depth + 1, seen)
        return out

    # -- NDB -------------------------------------------------------------------
    @_guard
    def _raw(self, bid: int) -> bytes:
        if self._native is not None:
            try:
                return self._native.read_block(self._read_at, bid)
            except (ValueError, OverflowError):
                pass
        loc = self.bbt.get(bid) or self.bbt.get(bid & ~1)
        if loc is None:
            raise PstError(f"block {bid:#x} lost")
        ib, cb = loc
        L = self.layout
        if L is UNICODE:
            return self.mm[ib:ib + cb]
        t = ib + L.block_size(cb) - L.block_trailer         # 4 KiB format: cbInflated in the trailer
        inflated = struct.unpack_from("<H", self.mm, t + 18)[0] if t + 24 <= len(self.mm) else 0
        try:
            return L.inflate(self.mm[ib:ib + cb], inflated)
        except Exception as e:                                # zlib.error: damaged stream
            raise PstError(f"block {bid:#x}: cannot inflate ({e})")

    @_guard
    def blocks(self, bid: int, depth=0) -> list[bytes]:
        """External (decoded) data blocks of a data tree."""
        if self._native is not None:
            try:
                return self._native.data_blocks(self._read_at, bid, depth)
            except (ValueError, OverflowError):
                pass
        raw = self._raw(bid)
        if bid & 2:                                      # internal: XBLOCK / XXBLOCK
            btype, lvl, cent = struct.unpack_from("<BBH", raw)
            if btype != 1 or depth > 2:
                raise PstError("bad data tree")
            ids = struct.unpack_from(f"<{cent}Q", raw, 8)
            out = []
            for i in ids:
                out += self.blocks(i, depth + 1) if lvl == 2 else [self._decode(self._raw(i), i)]
            return out
        return [self._decode(raw, bid)]

    def data(self, bid: int) -> bytes:
        return b"".join(self.blocks(bid))

    def _decode(self, b: bytes, bid: int = 0) -> bytes:
        return _crypt.decode(b, self.crypt, bid)

    @_guard
    def subnodes(self, bid: int, depth=0, seen=None) -> dict:
        """nid -> (bidData, bidSub) from an SLBLOCK/SIBLOCK tree (each block read once)."""
        if self._native is not None and seen is None:
            try:
                return self._native.subnodes(self._read_at, bid, depth)
            except (ValueError, OverflowError):
                pass
        seen = set() if seen is None else seen
        if not bid or bid in seen:
            return {}
        seen.add(bid)
        raw = self._raw(bid)
        btype, lvl, cent = struct.unpack_from("<BBH", raw)
        if btype != 2:
            raise PstError("bad subnode tree")
        out = {}
        if lvl == 0:
            for k in range(cent):
                nid, bd, bs = struct.unpack_from("<QQQ", raw, 8 + 24 * k)
                out[nid & 0xFFFFFFFF] = (bd, bs)
        elif depth < 4:
            for k in range(cent):
                _nid, b = struct.unpack_from("<QQ", raw, 8 + 16 * k)
                out.update(self.subnodes(b, depth + 1, seen))
        return out

    # -- LTP -------------------------------------------------------------------
    @_guard
    def properties(self, bdata: int, bsub: int) -> dict:
        if self._native is not None:
            try:
                return dict(self._native.properties(self._read_at, bdata, bsub))
            except (ValueError, OverflowError):
                pass
        hn = HeapOnNode(self.blocks(bdata), self.layout.hid_shift)
        if hn.client != 0xBC:
            raise PstError("not a property context")
        sub = None
        props = {}
        for k, v in hn.bth(hn.root):
            pid = struct.unpack("<H", k)[0]
            ptype, hnid = struct.unpack("<HI", v)
            if ptype in (PT_I2, PT_I4, PT_R4, PT_BOOL, PT_ERR):
                props[pid] = (ptype, hnid)
                continue
            try:
                if hnid & 0x1F == 0:
                    val = hn.get(hnid)
                else:
                    if sub is None:
                        sub = self.subnodes(bsub)
                    e = sub.get(hnid)
                    val = self.data(e[0]) if e else None
            except PstError:
                val = None
            props[pid] = (ptype, val)
        return props

    @staticmethod
    def value(props, pid, default=None):
        t = props.get(pid)
        if t is None or t[1] is None:
            return default
        ptype, v = t
        if ptype == PT_UNICODE:
            return v.decode("utf-16-le", "replace").rstrip("\x00")
        if ptype == PT_STRING8:
            return v.decode("cp1252", "replace").rstrip("\x00")
        if ptype == PT_SYSTIME and isinstance(v, bytes) and len(v) >= 8:
            return _filetime(struct.unpack_from("<Q", v)[0])
        if ptype == PT_SYSTIME and isinstance(v, int):
            return _filetime(v)
        return v

    @_guard
    def table(self, bdata: int, bsub: int) -> list[dict]:
        """Rows of a table context ([MS-PST] 2.3.4) as {pid: (ptype, value)} dicts, in row-matrix order."""
        if self._native is not None:
            try:
                return [dict(row) for row in self._native.table(self._read_at, bdata, bsub)]
            except (ValueError, OverflowError):
                pass
        hn = HeapOnNode(self.blocks(bdata), self.layout.hid_shift)
        if hn.client != 0x7C:
            raise PstError("not a table context")
        ti = hn.get(hn.root)
        btype, ccols = ti[0], ti[1]
        if btype != 0x7C:
            raise PstError("bad TCINFO")
        rgib = struct.unpack_from("<4H", ti, 2)
        _hid_ri, hnid_rows = struct.unpack_from("<II", ti, 10)
        cols = [struct.unpack_from("<IHBB", ti, 22 + 8 * k) for k in range(ccols)]
        rowsize = rgib[3]
        if not hnid_rows or not rowsize:
            return []
        sub = self.subnodes(bsub) if bsub else {}
        if hnid_rows & 0x1F == 0:
            row_blocks = [hn.get(hnid_rows)]
        else:
            e = sub.get(hnid_rows)
            if not e:
                raise PstError("row matrix lost")
            row_blocks = self.blocks(e[0])
        out = []
        for blk in row_blocks:
            for r0 in range(0, len(blk) - rowsize + 1, rowsize):
                row = blk[r0:r0 + rowsize]
                ceb = row[rgib[2]:rgib[3]]
                rec = {}
                for tag, ib, cb, ibit in cols:
                    if ibit // 8 >= len(ceb) or not ceb[ibit // 8] & (1 << (7 - ibit % 8)):
                        continue
                    pid, ptype = tag >> 16, tag & 0xFFFF
                    raw = row[ib:ib + cb]
                    if ptype in _FIXED and cb == _FIXED[ptype]:
                        v = raw if cb == 8 and ptype != PT_SYSTIME else int.from_bytes(raw, "little")
                        rec[pid] = (ptype, v)
                        continue
                    hnid = int.from_bytes(raw[:4], "little")
                    try:
                        if hnid & 0x1F == 0:
                            v = hn.get(hnid)
                        else:
                            e = sub.get(hnid)
                            v = self.data(e[0]) if e else None
                    except PstError:
                        v = None
                    rec[pid] = (ptype, v)
                out.append(rec)
        return out

    # -- objects ---------------------------------------------------------------
    def folders(self) -> dict:
        """folder nid -> (name, parent nid). Names are None where the folder node is lost."""
        out = {}
        for nid, (bd, bs, parent) in self.nbt.items():
            if NID_TYPE(nid) != NT_FOLDER:
                continue
            try:
                name = self.value(self.properties(bd, bs), P_DISPLAY_NAME)
            except PstError:
                name = None
            out[nid] = (name, parent)
        return out

    def folder_path(self, nid, folders, depth=0) -> str:
        name, parent = folders.get(nid, (None, None))
        label = name if isinstance(name, str) and name else \
            "Recovered without index (inferred)" if nid == NID_INFERRED_FOLDER else f"folder-{nid:x}"
        if parent in (None, 0, nid) or parent not in folders or depth > 32:
            return label
        return self.folder_path(parent, folders, depth + 1) + "/" + label

    def message_nids(self, associated=False):
        want = (NT_MESSAGE, NT_ASSOC_MESSAGE) if associated else (NT_MESSAGE,)
        return sorted(n for n in self.nbt if NID_TYPE(n) in want)

    @_guard
    def message(self, nid: int) -> dict:
        bd, bs, parent = self.nbt[nid]
        m = self._message(bd, bs, 0)
        m.update(nid=nid, folder=parent, inferred=nid in self.inferred)
        return m

    def _message(self, bd: int, bs: int, depth: int) -> dict:
        """Decode one message PC and its subnodes (recipients, attachments, embedded messages)."""
        p = self.properties(bd, bs)
        v = lambda x: self.value(p, x)
        subj = v(P_SUBJECT)
        subj = subj if isinstance(subj, str) else ""
        if subj[:1] == "\x01" and len(subj) >= 2:       # prefix-length marker
            subj = subj[2:]
        html = p.get(P_HTML)
        if html and html[0] == PT_BINARY and isinstance(html[1], bytes):
            html = html[1]
        elif html and html[0] == PT_UNICODE and v(P_HTML):
            html = v(P_HTML).encode("utf-8")
        else:
            html = None
        rtf = p.get(P_RTF)
        m = dict(subject=subj, message_class=v(P_CLASS), headers=v(P_HEADERS),
                 message_id=v(P_MSGID), sender_name=v(P_SENDER_NAME), sender_email=v(P_SENDER_EMAIL),
                 to=v(P_TO), cc=v(P_CC), delivered=v(P_DELIVERY), submitted=v(P_SUBMIT),
                 body=v(P_BODY), html=html, rtf=rtf[1] if rtf and isinstance(rtf[1], bytes) else None,
                 recipients=[], attachments=[], attachment_errors=0, recipient_errors=0)
        try:
            sub = self.subnodes(bs)
        except PstError:
            sub = {}
        rt = sub.get(NID_RECIPIENT_TABLE)
        if rt:
            try:
                for r in self.table(*rt):
                    g = lambda x: self.value(r, x)
                    m["recipients"].append(dict(
                        type=RECIPIENT_TYPES.get(g(P_RCPT_TYPE), g(P_RCPT_TYPE)), name=g(P_DISPLAY_NAME),
                        email=g(P_SMTP) or g(P_EMAIL), address_type=g(P_ADDRTYPE)))
            except PstError:
                m["recipient_errors"] += 1
        for snid, (abd, abs_) in sorted(sub.items()):
            if NID_TYPE(snid) != NT_ATTACHMENT:
                continue
            try:
                ap = self.properties(abd, abs_)
                name = self.value(ap, P_ATT_LONGNAME) or self.value(ap, P_ATT_NAME)
                t = ap.get(P_ATT_DATA)
                a = dict(name=name, data=None, message=None, method=self.value(ap, P_ATT_METHOD),
                         mime=self.value(ap, P_ATT_MIME), content_id=self.value(ap, P_ATT_CID))
                if t and t[0] == PT_BINARY:
                    a["data"] = t[1]
                elif t and t[0] == PT_OBJECT and isinstance(t[1], bytes) and len(t[1]) >= 4:
                    # [MS-PST] 2.3.3.5: PtypObject value is (NID of a subnode, size)
                    enid = struct.unpack_from("<I", t[1])[0]
                    e = self.subnodes(abs_).get(enid)
                    if e is None:
                        raise PstError("embedded message lost")
                    if depth < 8:
                        a["message"] = self._message(e[0], e[1], depth + 1)
                m["attachments"].append(a)
            except PstError:
                m["attachment_errors"] += 1
        return m


def _safe(s, n=60):
    from ...core.safepath import safe_component
    return safe_component(s, max_chars=n)


def _headers(m) -> str:
    if m["headers"]:
        return m["headers"]
    rc = lambda kind: ", ".join(f"{r['name'] or ''} <{r['email'] or ''}>" for r in m["recipients"] if r["type"] == kind)
    when = m["delivered"] or m["submitted"]
    return "".join(f"{k}: {v}\n" for k, v in (
        ("Subject", m["subject"]), ("From", f"{m['sender_name'] or ''} <{m['sender_email'] or ''}>"),
        ("To", rc("To") or m["to"]), ("Cc", rc("Cc") or m["cc"]), ("Bcc", rc("Bcc")), ("Date", when),
        ("Message-ID", m["message_id"])) if v)


def write_message(m: dict, md: str, st: dict) -> None:
    """Write one decoded message (and, recursively, its embedded messages) into directory md, which
    is created new (" (2)" ... if a message folder of that name exists already)."""
    import os
    base, k = md, 1
    while True:
        try:
            os.makedirs(md)
            break
        except FileExistsError:
            k += 1
            md = f"{base} ({k})"
    if m.get("inferred"):
        _write(os.path.join(md, "RECOVERY-NOTE.txt"),
               "This message's node entry was INFERRED by `amanecer pst rebuild`: no node B-tree page "
               "survived. Its data blocks passed their CRCs, but which blocks form this message (its "
               "subnodes: recipients, attachments), its node ID and its folder were worked out from "
               "the blocks themselves and may be wrong. See the rebuild report (inferred_nodes).\n", "w")
        st["inferred_messages"] = st.get("inferred_messages", 0) + 1
    w = lambda name, data, mode="w": _write(os.path.join(md, name), data, mode)
    w("headers.txt", _headers(m))
    if m["recipients"]:
        w("recipients.tsv", "type\tname\temail\taddress_type\n" + "".join(
            f"{r['type']}\t{r['name'] or ''}\t{r['email'] or ''}\t{r['address_type'] or ''}\n"
            for r in m["recipients"]))
    if m["body"]:
        w("body.txt", m["body"])
    if m["html"]:
        w("body.html", m["html"], "wb")
    if m["rtf"]:
        try:
            raw = _rtf.decompress(m["rtf"])
            w("body.rtf", raw, "wb")
            kind, text = _rtf.extract(raw)
            if kind == "html" and not m["html"]:
                w("body-from-rtf.html", text)
            elif not m["body"] and not m["html"]:
                w("body-from-rtf.txt", text)
            st["rtf_bodies"] += 1
        except _rtf.RtfError:
            st["rtf_errors"] += 1
    for j, a in enumerate(m["attachments"]):
        label = f"att{j:02d} {_safe(a['name'] or f'attachment{j}')}"
        if a["message"] is not None:
            st["embedded_messages"] += 1
            write_message(a["message"], os.path.join(md, label + ".msg"), st)
        elif a["data"] is None:
            st["attachments_missing"] += 1
        else:
            w(label, a["data"], "wb")
            st["attachments"] += 1
    st["attachment_errors"] += m["attachment_errors"]
    st["recipient_errors"] += m["recipient_errors"]


def _write(path, data, mode):
    # exclusive: two attachments with the same (sanitised) name get " (2)", never replace each other
    from ...core.safepath import open_new
    f, _p = open_new(path, mode.replace("w", "x"), **({} if "b" in mode else {"encoding": "utf-8"}))
    with f:
        f.write(data)


def export(path: str, outdir: str, log=print) -> dict:
    """Write every readable message as a folder: headers.txt, recipients.tsv, body.txt / body.html /
    body.rtf, attachments, and embedded messages as nested "*.msg" folders. Folder paths follow the
    PST's folders where their names survive."""
    import os
    from ...core.safepath import new_or_empty_dir, refuse_overlap
    refuse_overlap(outdir, [path])
    p = Pst(path)
    new_or_empty_dir(outdir)
    fo = p.folders()
    seq = {}
    st = dict(messages=0, unreadable=0, attachments=0, attachments_missing=0, attachment_errors=0,
              embedded_messages=0, rtf_bodies=0, rtf_errors=0, recipient_errors=0)
    for nid in p.message_nids():
        try:
            m = p.message(nid)
        except PstError:
            st["unreadable"] += 1
            continue
        folder = [_safe(x, 40) for x in p.folder_path(m["folder"], fo).split("/")]
        key = "/".join(folder)
        seq[key] = seq.get(key, 0) + 1
        write_message(m, os.path.join(outdir, *folder, f"{seq[key]:06d} {_safe(m['subject'], 50)}"), st)
        st["messages"] += 1
        if st["messages"] % 5000 == 0:
            log(f"messages {st['messages']}")
    p.close()
    return st
