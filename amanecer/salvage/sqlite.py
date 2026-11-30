"""SQLite: read every b-tree page that still has a valid layout, and write a new database.

Per the SQLite file format (sqlite.org/fileformat2.html): the page size is in the header
(offset 16) or, if the header is encrypted, is the size at which the most pages parse; each
b-tree page starts with a type byte (2, 5, 10, 13), a cell count and a cell pointer array whose
entries must lie inside the page, above the array and in the cell content area. A page passes
only if its header, every cell pointer and every cell's record header parse. Table leaf pages
(type 13) yield rows: (rowid, values).

The schema comes from page 1 (sqlite_master) if it survived. Rows are assigned to a table by
walking the b-tree from the table's root page through surviving interior pages; rows on leaf
pages that no surviving path reaches go to a table `amanecer_lost_and_found(page, rowid,
ncols, data_json)`. Rows whose payload spills to an overflow page that failed are dropped and
counted. WITHOUT ROWID tables and indexes are not copied (indexes are rebuilt from the schema).
"""
from __future__ import annotations

import json
import os
import sqlite3
import struct
import tempfile

from ..fs.ntfs import rust_selected
from .regions import looks_random

HDR = b"SQLite format 3\x00"
_RANDOM_WINDOW_THRESHOLD = (0.80 * (256 * (1 - (255 / 256) ** 64)), 0.85 * 6)


def varint(b: bytes, i: int):
    v = 0
    for k in range(8):
        if i + k >= len(b):
            raise ValueError("varint past end")
        c = b[i + k]
        v = (v << 7) | (c & 0x7F)
        if c < 0x80:
            return v, i + k + 1
    if i + 8 >= len(b):
        raise ValueError("varint past end")
    return (v << 8) | b[i + 8], i + 9


def _printable(text):
    return all(c.isprintable() or c in "\t\r\n" for c in text)


def _record_reference(payload: bytes):
    hl, p = varint(payload, 0)
    if hl > len(payload) or hl < 1:
        raise ValueError("record header")
    types = []
    while p < hl:
        t, p = varint(payload, p)
        types.append(t)
    vals, q = [], hl
    for t in types:
        if t == 0:
            vals.append(None)
        elif 1 <= t <= 6:
            n = {1: 1, 2: 2, 3: 3, 4: 4, 5: 6, 6: 8}[t]
            vals.append(int.from_bytes(payload[q:q + n], "big", signed=True))
            q += n
        elif t == 7:
            vals.append(struct.unpack(">d", payload[q:q + 8])[0])
            q += 8
        elif t in (8, 9):
            vals.append(t - 8)
        elif t >= 12:
            n = (t - 12) // 2
            v = payload[q:q + n]
            if t % 2:
                v = v.decode("utf-8")          # raises on ciphertext: the page then fails
                if not _printable(v):
                    raise ValueError("TEXT value is not text")
            vals.append(v)
            q += n
        else:
            raise ValueError("reserved serial type")
        if q > len(payload):
            raise ValueError("record past payload")
    if q != len(payload):
        raise ValueError("record does not fill its payload")
    return vals


def _record(payload: bytes):
    if rust_selected():
        try:
            from amanecer_engine import salvage_sqlite_record
        except ImportError:
            pass
        else:
            values = salvage_sqlite_record(payload, _printable)
            if values is not None:
                return values
    return _record_reference(payload)


class Page:
    def __init__(self, no, kind, cells, right=None):
        self.no, self.kind, self.cells, self.right = no, kind, cells, right


def parse_page(data: bytes, no: int, ps: int, usable: int, read_page):
    if rust_selected() and 0 < no <= len(data) // max(ps, 1) and 256 <= usable <= ps <= 65536:
        try:
            from amanecer_engine import salvage_sqlite_page
        except ImportError:
            pass
        else:
            page = salvage_sqlite_page(data, (no, ps, usable), _RANDOM_WINDOW_THRESHOLD, _printable, looks_random)
            return Page(no, *page) if page is not None else None
    base = (no - 1) * ps
    pg = data[base:base + ps]
    if len(pg) < ps:
        return None
    h = 100 if no == 1 else 0
    kind = pg[h]
    if kind not in (2, 5, 10, 13):
        return None
    _fb, ncell, content, _frag = struct.unpack_from(">HHHB", pg, h + 1)
    content = content or 65536
    hdr = 12 if kind in (2, 5) else 8
    arr = h + hdr
    if arr + 2 * ncell > ps or content > ps or (ncell and content < arr + 2 * ncell):
        return None
    right = struct.unpack_from(">I", pg, h + 8)[0] if kind in (2, 5) else None
    cells = []
    for k in range(ncell):
        cp, = struct.unpack_from(">H", pg, arr + 2 * k)
        if cp < content or cp >= usable:
            return None
        try:
            if kind == 5:
                child, = struct.unpack_from(">I", pg, cp)
                key, _ = varint(pg, cp + 4)
                cells.append((child, key))
            elif kind == 13:
                plen, p = varint(pg, cp)
                rowid, p = varint(pg, p)
                X = usable - 35
                if plen <= X:
                    payload, ovf = pg[p:p + plen], None
                else:
                    M = ((usable - 12) * 32 // 255) - 23
                    K = M + ((plen - M) % (usable - 4))
                    local = K if K <= X else M
                    payload = pg[p:p + local]
                    ovf, = struct.unpack_from(">I", pg, p + local)
                cells.append((rowid, plen, payload, ovf, p + len(payload) + (4 if ovf else 0)))
                if ovf is None:
                    _record(payload)
                elif len(payload) >= 1:
                    hl, _ = varint(payload, 0)
                    if hl > len(payload):
                        raise ValueError("record header spills")
            elif kind == 2:
                child, = struct.unpack_from(">I", pg, cp)
                cells.append((child, None))
            else:
                cells.append(None)
        except (ValueError, struct.error, IndexError):
            return None
    if right is not None and right * ps > len(data) + ps:
        return None
    # ciphertext inside the cell content area leaves the layout intact but the values random:
    # a page with random-looking 64-byte windows among its cells is rejected (this also rejects
    # pages of high-entropy BLOBs, which the report then lists as failed)
    body = pg[content:usable]
    if any(looks_random(body[i:i + 64]) for i in range(0, len(body) - 63, 32)):
        return None
    return Page(no, kind, cells, right)


def _guess_page_size(data, start_ok):
    best, bestn = None, -1
    for ps in (4096, 1024, 2048, 8192, 16384, 32768, 65536, 512):
        if len(data) < 2 * ps:
            continue
        n = 0
        for no in range(2, min(len(data) // ps, 400) + 1):
            if parse_page(data, no, ps, ps, None):
                n += 1
        if n > bestn:
            best, bestn = ps, n
    return best


def salvage(data: bytes):
    rep = dict(format="sqlite")
    header_ok = data[:16] == HDR
    if header_ok:
        ps, = struct.unpack_from(">H", data, 16)
        ps = 65536 if ps == 1 else ps
        reserved = data[20]
    else:
        ps, reserved = _guess_page_size(data, False), 0
        rep["note"] = "header unreadable; page size inferred from the pages that parse"
    if not ps:
        rep.update(reason="no page parses", survived_fraction=0.0)
        return None, rep
    usable = ps - reserved
    npages = len(data) // ps
    pages, bad = {}, []
    for no in range(1, npages + 1):
        p = parse_page(data, no, ps, usable, None)
        if p:
            pages[no] = p
        else:
            raw = data[(no - 1) * ps:no * ps]
            if raw.strip(b"\x00"):
                bad.append(no)

    def overflow(first, need):
        out, no, seen = b"", first, set()
        while no and len(out) < need and no not in seen and no <= npages:
            seen.add(no)
            pg = data[(no - 1) * ps:no * ps]
            nxt, = struct.unpack_from(">I", pg, 0)
            chunk = pg[4:usable]
            win = [chunk[i:i + 64] for i in range(0, len(chunk), 64)]
            if sum(1 for w in win if looks_random(w)) * 2 > len(win):
                return None                  # an overflow page of random bytes: ciphertext
            out += chunk
            no = nxt
        return out[:need] if len(out) >= need else None

    bad_set = set(bad)

    def rows_of(p):
        out, dropped = [], 0
        for rowid, plen, payload, ovf, end in p.cells:
            if p.no + 1 in bad_set and end > usable - 64:
                # the next page is damaged: ciphertext that starts in this page's last bytes
                # can hit numeric values no check would catch; withhold that cell
                dropped += 1
                continue
            if ovf is not None:
                rest = overflow(ovf, plen - len(payload))
                if rest is None:
                    dropped += 1
                    continue
                payload = payload + rest
            try:
                out.append((rowid, _record(payload)))
            except (ValueError, struct.error, UnicodeDecodeError):
                dropped += 1
        return out, dropped

    schema = []
    if 1 in pages:
        def walk(no, seen):
            if no in seen or no not in pages:
                return []
            seen.add(no)
            p = pages[no]
            if p.kind == 13:
                return rows_of(p)[0]
            if p.kind == 5:
                r = []
                for child, _k in p.cells:
                    r += walk(child, seen)
                return r + walk(p.right, seen)
            return []
        for _rowid, v in walk(1, set()):
            if len(v) >= 5 and v[0] in ("table", "index", "view", "trigger") and isinstance(v[4], str):
                schema.append(dict(type=v[0], name=v[1], tbl=v[2], root=v[3], sql=v[4]))
    else:
        rep["schema"] = "page 1 (sqlite_master) lost: rows go to amanecer_lost_and_found"

    reached, table_rows, dropped_total = set(), {}, 0
    for t in schema:
        if t["type"] != "table" or not isinstance(t["root"], int) or "WITHOUT ROWID" in t["sql"].upper():
            continue
        rows, stack, seen = [], [t["root"]], set()
        while stack:
            no = stack.pop()
            if no in seen or no not in pages:
                continue
            seen.add(no)
            p = pages[no]
            if p.kind == 13:
                r, d = rows_of(p)
                rows += r
                dropped_total += d
                reached.add(no)
            elif p.kind == 5:
                reached.add(no)
                stack += [c for c, _k in p.cells] + ([p.right] if p.right else [])
        table_rows[t["name"]] = rows
    lost_rows = []
    for no, p in pages.items():
        if p.kind == 13 and no not in reached and no != 1:
            r, d = rows_of(p)
            dropped_total += d
            lost_rows += [(no, rowid, v) for rowid, v in r]
    # write the new database
    fd, tmp = tempfile.mkstemp(suffix=".sqlite")
    os.close(fd)
    try:
        con = sqlite3.connect(tmp)
        made = []
        for t in schema:
            if t["type"] == "table" and not t["name"].startswith("sqlite_"):
                try:
                    con.execute(t["sql"])
                    made.append(t["name"])
                except sqlite3.Error as e:
                    rep.setdefault("schema_errors", []).append(f"{t['name']}: {e}")
        inserted = {}
        for name in made:
            rows = table_rows.get(name, [])
            cols = [r[1] for r in con.execute(f'PRAGMA table_info("{name}")')]
            pk = [r[1] for r in con.execute(f'PRAGMA table_info("{name}")') if r[5] == 1 and r[2].upper() == "INTEGER"]
            n = 0
            for rowid, vals in rows:
                vals = list(vals[:len(cols)]) + [None] * (len(cols) - len(vals))
                if pk:
                    vals[cols.index(pk[0])] = rowid
                try:
                    con.execute(f'INSERT INTO "{name}"(rowid, {", ".join(chr(34) + c + chr(34) for c in cols)}) '
                                f'VALUES (?, {", ".join("?" * len(cols))})', [rowid] + vals)
                    n += 1
                except sqlite3.Error:
                    pass
            inserted[name] = n
        if lost_rows:
            con.execute("CREATE TABLE amanecer_lost_and_found(page INTEGER, rowid_orig INTEGER, ncols INTEGER, data_json TEXT)")
            for no, rowid, v in lost_rows:
                con.execute("INSERT INTO amanecer_lost_and_found VALUES (?,?,?,?)",
                            (no, rowid, len(v), json.dumps([x.hex() if isinstance(x, bytes) else x for x in v])))
        for t in schema:
            if t["type"] == "index" and t["sql"]:
                try:
                    con.execute(t["sql"])
                except sqlite3.Error:
                    pass
        con.commit()
        con.close()
        with open(tmp, "rb") as f:
            out = f.read()
    finally:
        os.unlink(tmp)
    btree_pages = len(pages)
    rep.update(page_size=ps, pages=npages, pages_valid=btree_pages, pages_failed=len(bad),
               failed_pages=bad[:200], tables=inserted if schema else {}, lost_and_found_rows=len(lost_rows),
               rows_dropped_overflow=dropped_total,
               survived_fraction=round(1 - len(bad) / npages, 4) if npages else 0.0,
               verified_by="b-tree page layout and record headers (SQLite pages carry no checksum)",
               logical_end=npages * ps if header_ok else None)
    if header_ok:
        n_hdr, = struct.unpack_from(">I", data, 28)
        if n_hdr and n_hdr * ps <= len(data):
            rep["logical_end"] = n_hdr * ps
    return out, rep
