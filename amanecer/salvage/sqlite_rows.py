"""SQLite: rows that are not live: deleted rows and older versions of updated rows.

Implements the SQLite file format (sqlite.org/fileformat2.html):
  - table b-tree pages (section 1.6): the cells of leaf pages, reached through the cell pointer
    array; freeblocks (a chain of 4-byte headers, next offset and size, in ascending order) whose
    header overwrote the first 4 bytes of a freed cell; the unallocated space between the cell
    pointer array and the cell content area, of leaf and interior pages (an interior page that was
    a leaf keeps its old cells);
  - record format (section 2.1): header length, serial types, then the values; payloads larger than
    the page keep a local part and continue on a chain of overflow pages (section 1.6);
  - the freelist (section 1.5): trunk pages (next trunk, leaf count, leaf page numbers) and leaf
    pages, which keep their old content when secure_delete is off;
  - the rollback journal (section 4.1): a header (magic, record count, nonce, original size in
    pages, sector size, page size; zeroed after a commit in PERSIST mode), then records of page
    number, the page as it was before the transaction and a checksum;
  - the write-ahead log (section 4.3): a 32-byte header, then frames of page number, database size
    after a commit, two salts and a cumulative checksum; the frames up to the last commit of the
    valid prefix belong to the current state.

The current state is the database file with the committed WAL frames applied. Every page image is
searched: the database pages, each journal record and each WAL frame. A row is reported when the
current state has no row with its rowid in its table (`deleted`), holds different values
(`superseded`), or, when the rowid is unknown, when no live row has its values (`not live`). Rows
from WAL frames after the last commit are `uncommitted`.

The table of a row comes from the current b-tree that owns its page; for a page no table owns, from
the live schema (sqlite_master) by column count, serial types against declared affinities and NOT
NULL. A freed cell's first 4 bytes hold the freeblock header, so its payload size and rowid (and,
for short cells, its record header length and first serial type) are lost: the record is read from
the bytes that follow, and accepted only when exactly one reading fits a table and the cell sizes
it implies. Whole cells are also searched at every offset of freeblocks, unallocated space and free
pages; a reading that another cell starts inside keeps only the values before that start. Rows
found in several places are reported once, at the strongest place, with the number of copies.

Prior work: bring2lite (Meng and Baier, DFRWS USA 2019), FQLite (Pawlaszczyk, Apache-2.0) and, for
database files in general, DBCarver (Wagner, Rasin and Grier, DFRWS USA 2015).

Verdicts use the vocabulary of `recover`: `intact (checksums)` only for a cell in a WAL frame whose
salts and checksum chain hold (the checksum covers the whole page), `complete (unchecked)` for a
whole cell whose record exactly fills its payload size, `partial` when header bytes, overwritten
values or overflow pages are lost.

The Rust standalone (rust/crates/amanecer-ops/src/salvage/sqlite/rows.rs) gives byte-identical
JSON and CSV.
"""
from __future__ import annotations

import csv
import hashlib
import io
import json
import os
import stat
import struct
from bisect import bisect_right

HDR = b"SQLite format 3\x00"
JOURNAL_MAGIC = bytes.fromhex("d9d505f920a163d7")
WAL_MAGIC = (0x377F0682, 0x377F0683)
MAX_PAYLOAD = 0x7FFFFFFF
ENCODINGS = {1: "UTF-8", 2: "UTF-16le", 3: "UTF-16be"}
_CODECS = {1: "utf-8", 2: "utf-16-le", 3: "utf-16-be"}
STATUS_RANK = {"intact (checksums)": 0, "complete (unchecked)": 1, "partial": 2}
ROLE_RANK = {"database": 0, "journal": 1, "wal": 2}
_CONSTRAINT_WORDS = {"CONSTRAINT", "PRIMARY", "NOT", "NULL", "UNIQUE", "CHECK", "DEFAULT", "COLLATE",
                     "REFERENCES", "GENERATED", "AS"}
_TABLE_CONSTRAINTS = {"CONSTRAINT", "PRIMARY", "UNIQUE", "CHECK", "FOREIGN"}


class Bad(ValueError):
    """Bytes that do not form the structure being read."""


def _u16(b, i):
    return (b[i] << 8) | b[i + 1]


def _u32(b, i):
    return (b[i] << 24) | (b[i + 1] << 16) | (b[i + 2] << 8) | b[i + 3]


def varint(b, i: int, end: int):
    """SQLite varint at b[i], not reading at or past `end`: (value, next index)."""
    v = 0
    for k in range(8):
        if i + k >= end:
            raise Bad("varint past end")
        c = b[i + k]
        v = (v << 7) | (c & 0x7F)
        if c < 0x80:
            return v, i + k + 1
    if i + 8 >= end:
        raise Bad("varint past end")
    return (v << 8) | b[i + 8], i + 9


def varint_len(v: int) -> int:
    if v < 0 or v > 0x00FFFFFFFFFFFFFF:
        return 9
    n = 1
    while v >= 0x80:
        v >>= 7
        n += 1
    return n


def _signed(v: int) -> int:
    return v - (1 << 64) if v >= 1 << 63 else v


def serial_size(t: int) -> int:
    if t < 12:
        return (0, 1, 2, 3, 4, 6, 8, 8, 0, 0, -1, -1)[t]
    return (t - 12) // 2


# --- schema ---------------------------------------------------------------------------------------

def _tokens(sql: str):
    """SQL tokens: (kind, text) with kind 'word' (bare word or number), 'name' (quoted name), 'str'
    or 'punct'."""
    out, i, n = [], 0, len(sql)
    while i < n:
        ch = sql[i]
        if ch in " \t\r\n\f\v":
            i += 1
        elif sql.startswith("--", i):
            j = sql.find("\n", i)
            i = n if j < 0 else j + 1
        elif sql.startswith("/*", i):
            j = sql.find("*/", i + 2)
            i = n if j < 0 else j + 2
        elif ch in "\"`'[":
            close = "]" if ch == "[" else ch
            j, text = i + 1, []
            while j < n:
                if sql[j] == close:
                    if close != "]" and j + 1 < n and sql[j + 1] == close:
                        text.append(close)
                        j += 2
                        continue
                    break
                text.append(sql[j])
                j += 1
            out.append(("str" if ch == "'" else "name", "".join(text)))
            i = j + 1
        elif ch.isascii() and not (ch.isalnum() or ch in "_$"):
            out.append(("punct", ch))
            i += 1
        else:
            j = i
            while j < n and not (sql[j].isascii() and not (sql[j].isalnum() or sql[j] in "_$")):
                j += 1
            out.append(("word", sql[i:j]))
            i = j
    return out


_ASCII_UPPER = {c: c - 32 for c in range(97, 123)}


def _aupper(s: str) -> str:
    """ASCII-only upper case, as SQLite folds keywords and type names."""
    return s.translate(_ASCII_UPPER)


def _upper(tok):
    return _aupper(tok[1]) if tok[0] == "word" else None


def _top_words(toks):
    """Upper-case bare words outside parentheses (keywords of a definition, not of its expressions)."""
    out, depth = [], 0
    for t in toks:
        if t == ("punct", "("):
            depth += 1
        elif t == ("punct", ")"):
            depth -= 1
        elif depth == 0:
            out.append(_upper(t))
    return out


class Column:
    __slots__ = ("name", "decl", "affinity", "notnull", "alias")

    def __init__(self, name, decl, notnull):
        self.name, self.decl, self.notnull, self.alias = name, decl, notnull, False
        d = _aupper(decl)
        if "INT" in d:
            self.affinity = "INTEGER"
        elif "CHAR" in d or "CLOB" in d or "TEXT" in d:
            self.affinity = "TEXT"
        elif "BLOB" in d or not d:
            self.affinity = "BLOB"
        elif "REAL" in d or "FLOA" in d or "DOUB" in d:
            self.affinity = "REAL"
        else:
            self.affinity = "NUMERIC"


class Table:
    __slots__ = ("name", "root", "cols")

    def __init__(self, name, root, cols):
        self.name, self.root, self.cols = name, root, cols


def parse_columns(sql: str):
    """Stored columns of a rowid table from its CREATE TABLE statement, or None (WITHOUT ROWID,
    virtual tables, statements that do not parse)."""
    toks = _tokens(sql)
    words = [_upper(t) for t in toks]
    if len(toks) < 4 or words[0] != "CREATE" or "TABLE" not in words[:4]:
        return None
    start = next((i for i, t in enumerate(toks) if t == ("punct", "(")), None)
    if start is None or "AS" in words[:start] or "VIRTUAL" in words[:start]:
        return None
    defs, cur, depth, end = [], [], 0, None
    for i in range(start + 1, len(toks)):
        t = toks[i]
        if t == ("punct", "("):
            depth += 1
        elif t == ("punct", ")"):
            if depth == 0:
                end = i
                break
            depth -= 1
        if depth == 0 and t == ("punct", ","):
            defs.append(cur)
            cur = []
        else:
            cur.append(t)
    if end is None:
        return None
    defs.append(cur)
    tail = words[end + 1:]
    if any(tail[i] == "WITHOUT" and tail[i + 1] == "ROWID" for i in range(len(tail) - 1)):
        return None
    cols, pk_cols, alias_desc = [], [], set()
    for d in defs:
        if not d:
            return None
        if _upper(d[0]) in _TABLE_CONSTRAINTS:
            w = [_upper(t) for t in d]
            if "PRIMARY" in _top_words(d):
                k = w.index("PRIMARY")
                inner = d[k + 1:]
                names, depth = [], 0
                for t in inner:
                    if t == ("punct", "("):
                        depth += 1
                    elif t == ("punct", ")"):
                        depth -= 1
                    elif depth == 1 and t[0] in ("word", "name") and (not names or names[-1] is None):
                        names.append(t[1])
                    elif depth == 1 and t == ("punct", ","):
                        names.append(None)
                pk_cols.append([n for n in names if n is not None])
            continue
        if d[0][0] not in ("word", "name", "str"):
            return None
        name = d[0][1]
        k, decl = 1, []
        while k < len(d) and not (d[k][0] == "word" and _upper(d[k]) in _CONSTRAINT_WORDS):
            decl.append(d[k][1])
            k += 1
        w = _top_words(d[k:])
        notnull = any(w[i] == "NOT" and w[i + 1] == "NULL" for i in range(len(w) - 1))
        generated = "GENERATED" in w or "AS" in w
        if generated and "STORED" not in w:
            continue
        col = Column(name, " ".join(decl), notnull)
        if "PRIMARY" in w:
            pk_cols.append([name])
            j = w.index("PRIMARY")
            if j + 2 < len(w) and w[j + 1] == "KEY" and w[j + 2] == "DESC":
                alias_desc.add(_aupper(name))
        cols.append(col)
    if not cols:
        return None
    if len(pk_cols) == 1 and len(pk_cols[0]) == 1:
        key = _aupper(pk_cols[0][0])
        for c in cols:
            if _aupper(c.name) == key and _aupper(c.decl) == "INTEGER" and key not in alias_desc:
                c.alias = True
                break
    return cols


MASTER_COLUMNS = [Column("type", "text", False), Column("name", "text", False), Column("tbl_name", "text", False),
                  Column("rootpage", "int", False), Column("sql", "text", False)]


# --- records --------------------------------------------------------------------------------------

def _text_ok(s: str) -> bool:
    return not any((ord(c) < 32 and c not in "\t\n\r") or c == "\x7f" for c in s)


def decode_values(types, buf, start, avail_end, enc, strict):
    """Values for serial `types` from buf[start:]; bytes at or past avail_end are lost (overflow).
    Returns a list of (tag, value) or raises Bad. strict: TEXT must decode and hold no control
    characters other than tab, CR and LF."""
    out, q = [], start
    codec = _CODECS[enc]
    for t in types:
        n = serial_size(t)
        # a value of no bytes (NULL, 0, 1, empty TEXT or BLOB) is known wherever it would start
        if n and q + n > avail_end:
            out.append(("lost", None))
            q += n
            continue
        if t == 0:
            out.append(("null", None))
        elif t <= 6:
            out.append(("integer", int.from_bytes(buf[q:q + n], "big", signed=True)))
        elif t == 7:
            out.append(("real", struct.unpack(">d", bytes(buf[q:q + 8]))[0]))
        elif t in (8, 9):
            out.append(("integer", t - 8))
        elif t % 2 == 0:
            out.append(("blob", bytes(buf[q:q + n])))
        else:
            raw = bytes(buf[q:q + n])
            try:
                s = raw.decode(codec)
            except UnicodeDecodeError:
                s = None
            if s is None or (strict and not _text_ok(s)):
                if strict:
                    raise Bad("TEXT value is not text")
                out.append(("undecodable text", raw))
            else:
                out.append(("text", s))
        q += n
    return out


def fits(types, cols, exact: bool) -> bool:
    """Serial types fit the table's stored columns (affinity, NOT NULL, rowid alias); with `exact`
    the record has one value per column, otherwise it may have fewer (columns added later)."""
    if not types or len(types) > len(cols) or (exact and len(types) != len(cols)):
        return False
    for t, c in zip(types, cols):
        if c.alias:
            if t != 0:
                return False
            continue
        if t == 0:
            if c.notnull:
                return False
            continue
        a = c.affinity
        if t >= 12:
            if not (a == "BLOB" or (t % 2 == 1 and a in ("TEXT", "NUMERIC"))):
                return False
        elif a == "TEXT":
            return False
    return True


def _key(v):
    return (v[0], struct.pack(">d", v[1])) if v[0] == "real" else v


def key_of(values):
    """Values as a comparable key (REAL by its bits)."""
    return tuple(_key(v) for v in values)


def same_values(a, b) -> bool:
    """Equal on their common prefix; a lost value matches anything."""
    for x, y in zip(a, b):
        if x[0] == "lost" or y[0] == "lost":
            continue
        if _key(x) != _key(y):
            return False
    return True


# --- containers -----------------------------------------------------------------------------------

class Image:
    __slots__ = ("page", "data", "role", "base", "record", "verified", "latest", "uncommitted",
                 "freelist", "superseded", "lookup")

    def __init__(self, page, data, role, base, record, verified, lookup):
        self.page, self.data, self.role, self.base, self.record = page, data, role, base, record
        self.verified, self.lookup = verified, lookup
        self.latest = self.uncommitted = self.superseded = False
        self.freelist = None


def _wal_checksum(data, start, end, s0, s1, big):
    fmt = ">" if big else "<"
    words = struct.unpack_from(f"{fmt}{(end - start) // 4}I", data, start)
    for i in range(0, len(words), 2):
        s0 = (s0 + words[i] + s1) & 0xFFFFFFFF
        s1 = (s1 + words[i + 1] + s0) & 0xFFFFFFFF
    return s0, s1


def _wal_info(header, checkpoint, frames):
    last = max((f["no"] for f in frames if f["valid"] and f["commit"]), default=None)
    return dict(header=header, checkpoint_sequence=checkpoint, frames=len(frames),
                valid_frames=sum(1 for f in frames if f["valid"]), committed_frames=last or 0,
                last_commit_frame=last)


def read_wal(wal: bytes, ps: int):
    """Frames of a WAL file: list of dict(no, page, commit, offset, valid), plus header facts. A
    frame is valid while its salts match the header and the cumulative checksum holds; the first
    invalid frame ends the valid prefix."""
    if len(wal) < 32:
        return _wal_info("invalid", None, []), []
    magic, _version, wps, ckpt, salt1, salt2, c1, c2 = struct.unpack_from(">8I", wal, 0)
    if magic not in WAL_MAGIC or wps != ps:
        return _wal_info("invalid", None, []), []
    big = magic & 1 == 1
    s0, s1 = _wal_checksum(wal, 0, 24, 0, 0, big)
    header_ok = (s0, s1) == (c1, c2)
    frames, off, chain_ok, no = [], 32, header_ok, 0
    while off + 24 + ps <= len(wal):
        no += 1
        pgno, commit, fs1, fs2, k1, k2 = struct.unpack_from(">6I", wal, off)
        valid = False
        if chain_ok and pgno and (fs1, fs2) == (salt1, salt2):
            t0, t1 = _wal_checksum(wal, off, off + 8, s0, s1, big)
            t0, t1 = _wal_checksum(wal, off + 24, off + 24 + ps, t0, t1, big)
            if (t0, t1) == (k1, k2):
                valid, s0, s1 = True, t0, t1
        if not valid:
            chain_ok = False
        frames.append(dict(no=no, page=pgno, commit=commit, offset=off + 24, valid=valid))
        off += 24 + ps
    return _wal_info("valid" if header_ok else "checksum mismatch", ckpt, frames), frames


def _journal_sum(page: bytes, ps: int) -> int:
    s, i = 0, ps - 200
    while i > 0:
        s += page[i]
        i -= 200
    return s


def _journal_nonce(j: bytes, off: int, ps: int) -> int:
    """The nonce a journal record at j[off] implies: its checksum less the sampled page bytes."""
    return (_u32(j, off + 4 + ps) - _journal_sum(j[off + 4:off + 4 + ps], ps)) & 0xFFFFFFFF


def read_journal(j: bytes, ps: int, limit: int):
    """Records of a rollback journal: list of dict(no, page, offset, checksum), plus header facts.
    Records run until a page number outside 1..limit that no further header (at the next sector
    boundary) follows. With a zeroed header (PERSIST mode after a commit) the sector size, where
    the records start, is the candidate whose records agree on one nonce longest; a record's
    checksum is consistent when it implies the nonce in force."""
    def info(header, sector=None, recs=()):
        return dict(header=header, sector_size=sector, records=len(recs),
                    checksums_consistent=sum(1 for r in recs if r["checksum"]))
    if len(j) < 28:
        return info("invalid"), []
    if j[:8] == JOURNAL_MAGIC:
        _nrec, nonce, _orig, sector, jps = struct.unpack_from(">5I", j, 8)
        if jps != ps or sector < 512 or sector > 65536 or sector & (sector - 1):
            return info("page size or sector size mismatch"), []
        header = "valid"
    else:
        header = "zeroed" if not any(j[:28]) else "invalid"
        nonce, best, s = None, None, 512
        while s <= 65536:
            run, first, off = 0, None, s
            while off + 8 + ps <= len(j) and 1 <= _u32(j, off) <= limit:
                n = _journal_nonce(j, off, ps)
                if first is None:
                    first = n
                elif n != first:
                    break
                run += 1
                off += 8 + ps
            if run and (best is None or run > best[0]):
                best = (run, s)
            s <<= 1
        if best is None:
            return info(header), []
        sector = best[1]
    recs, off, no = [], sector, 0
    while off + 8 + ps <= len(j):
        if off % sector == 0 and j[off:off + 8] == JOURNAL_MAGIC:
            nonce = _u32(j, off + 12)
            off += sector
            continue
        if not 1 <= _u32(j, off) <= limit:
            # a transaction that spilled its cache wrote another header at the next sector boundary
            nxt = -(-off // sector) * sector
            if nxt != off and j[nxt:nxt + 8] == JOURNAL_MAGIC:
                off = nxt
                continue
            break
        no += 1
        found = _journal_nonce(j, off, ps)
        if nonce is None:
            nonce = found
        recs.append(dict(no=no, page=_u32(j, off), offset=off + 4, checksum=found == nonce))
        off += 8 + ps
    return info(header, sector, recs), recs


# --- recovery -------------------------------------------------------------------------------------

class Recovery:
    def __init__(self, data, ps, usable, enc, base):
        self.data, self.ps, self.usable, self.enc, self.base = data, ps, usable, enc, base
        self.paths = {}
        self.npages = len(data) // ps
        self.X = usable - 35
        self.M = ((usable - 12) * 32 // 255) - 23
        self.ambiguous = 0
        self.found = []

    # page lookups: page number -> (bytes, verified) or None
    def main_page(self, no):
        if 1 <= no <= self.npages:
            return self.data[(no - 1) * self.ps:no * self.ps], False
        return None

    def local_size(self, plen):
        if plen <= self.X:
            return plen, False
        K = self.M + ((plen - self.M) % (self.usable - 4))
        return (K if K <= self.X else self.M), True

    def overflow(self, first, need, lookup):
        """Bytes of an overflow chain: (bytes, complete, every page verified). The chain must end
        (next page 0) exactly on the page that completes the payload; a chain that ends early or
        runs on was overwritten (the pages of a freed row are reused), and gives nothing."""
        out, no, seen, verified = bytearray(), first, set(), True
        while no and no not in seen:
            seen.add(no)
            got = lookup(no)
            if got is None:
                break
            pg, ok = got
            verified = verified and ok
            out += pg[4:self.usable]
            no = _u32(pg, 0)
            if len(out) >= need:
                if no:
                    break
                return bytes(out[:need]), True, verified
        return b"", False, verified

    def payload_values(self, types, local, plen, ovf_first, lookup, strict, header_len):
        """Decode a record whose first `local` bytes are given; the rest comes from overflow."""
        verified = True
        complete = True
        buf = local
        if ovf_first is not None:
            rest, complete, verified = self.overflow(ovf_first, plen - len(local), lookup)
            buf = local + rest
        vals = decode_values(types, buf, header_len, len(buf), self.enc, strict)
        return vals, complete, verified

    def header_types(self, buf, start, hl_end, end):
        types, p = [], start
        while p < hl_end:
            t, p = varint(buf, p, min(hl_end, end))
            if t in (10, 11) or t > MAX_PAYLOAD * 2 + 13:
                raise Bad("serial type")
            types.append(t)
        if p != hl_end:
            raise Bad("record header")
        return types

    def cell(self, pg, cp, lookup, strict, region_end):
        """A whole table-leaf cell at pg[cp]: (rowid, types, values, end, complete, verified, record
        start, record header length, end of the local payload)."""
        plen, p = varint(pg, cp, region_end)
        rowid, p = varint(pg, p, region_end)
        rowid = _signed(rowid)
        if plen < 1 or plen > MAX_PAYLOAD:
            raise Bad("payload size")
        local, spills = self.local_size(plen)
        end = p + local + (4 if spills else 0)
        if end > region_end:
            raise Bad("cell past region")
        hl, q = varint(pg, p, p + local)
        if hl < 2 or hl > local or hl > plen:
            raise Bad("record header length")
        types = self.header_types(pg, q, p + hl, p + local)
        if hl + sum(serial_size(t) for t in types) != plen:
            raise Bad("record does not fill its payload")
        body = bytes(pg[p:p + local])
        first = _u32(pg, p + local) if spills else None
        vals, complete, verified = self.payload_values(types, body, plen, first, lookup, strict, hl)
        return rowid, types, vals, end, complete, verified, p, hl, p + local

    def headless(self, pg, S, Z, tables, lookup, truncated=False):
        """Readings of a freed cell at pg[S:Z] whose first 4 bytes the freeblock header overwrote.
        With `truncated`, readings whose record runs past Z (the end of the freeblock, where a newer
        cell took the space): the values past Z are lost."""
        out = []
        for c in range(2, 19):
            R = S + c
            k = max(0, S + 4 - R)
            for t in tables:
                cols = t.cols
                n = len(cols)
                try:
                    if k == 0:
                        hl, q = varint(pg, R, Z)
                        if hl < 2 or R + hl > Z:
                            continue
                        types = self.header_types(pg, q, R + hl, Z)
                    else:
                        if k == 2 and not cols[0].alias:
                            continue
                        types, q = ([0] if k == 2 else []), S + 4
                        while len(types) < n:
                            v, q = varint(pg, q, Z)
                            types.append(v)
                        hl = q - R
                        if hl >= 128 or any(x in (10, 11) for x in types):
                            continue
                except Bad:
                    continue
                if len(types) != n or not fits(types, cols, True):
                    continue
                L = hl + sum(serial_size(x) for x in types)
                if L > MAX_PAYLOAD:
                    continue
                vl = varint_len(L)
                rl = c - vl
                if not 1 <= rl <= 9:
                    continue
                if not self._cell_header_tail(pg, S, R, L, vl, rl):
                    continue
                rowid = None
                if vl >= 4:
                    try:
                        rv, after = varint(pg, S + vl, R)
                    except Bad:
                        continue
                    if after != R:
                        continue
                    rowid = _signed(rv)
                local, spills = self.local_size(L)
                end = R + local + (4 if spills else 0)
                if (end > Z) != truncated or (truncated and (spills or R + hl > Z)):
                    continue
                buf = bytes(pg[R:min(R + local, Z)])
                if k:
                    # the lost header bytes: header length, then (k == 2) the alias column's type 0
                    buf = bytes([hl]) + (b"\x00" if k == 2 else b"") + buf[k:]
                first = _u32(pg, R + local) if spills else None
                try:
                    vals, complete, verified = self.payload_values(types, buf, L, first, lookup, True, hl)
                except Bad:
                    continue
                if truncated:
                    if all(v[0] in ("lost", "null") for v in vals):
                        continue
                    end, complete = Z, False
                out.append(dict(rowid=rowid, types=types, values=vals, end=end, table=t, complete=complete,
                                verified=verified, lost_header=k, headless=True, truncated=truncated,
                                start=R, hl=hl, local_end=min(R + local, Z)))
        return out

    @staticmethod
    def _cell_header_tail(pg, S, R, L, vl, rl):
        """The visible bytes of the payload-size and rowid varints (from S+4 up to R) agree with a
        payload size of L and a rowid of rl bytes."""
        enc = _varint_bytes(L)
        for i in range(max(S + 4, S), S + vl):
            if i >= S + 4 and pg[i] != enc[i - S]:
                return False
        for i in range(max(S + 4, S + vl), R):
            last = i == R - 1
            if rl == 9 and i == S + vl + 8:
                continue
            if last != (pg[i] < 0x80):
                return False
        return True

    def full_candidates(self, pg, o, Z, tables, lookup):
        try:
            rowid, types, vals, end, complete, verified, start, hl, local_end = self.cell(pg, o, lookup, True, Z)
        except Bad:
            return []
        if rowid < 1:
            return []
        return [dict(rowid=rowid, types=types, values=vals, end=end, table=t, complete=complete,
                     verified=verified, lost_header=0, headless=False, truncated=False, start=start, hl=hl,
                     local_end=local_end)
                for t in tables if fits(types, t.cols, True)]

    def resolve(self, cands):
        """One reading, or None when there is none or they disagree."""
        if not cands:
            return None
        # a whole cell and a headless reading of the same bytes agree when the cell is intact
        first = next((c for c in cands if not c["headless"]), cands[0])
        k0 = (key_of(first["values"]), first["end"])
        if any((key_of(c["values"]), c["end"]) != k0 for c in cands):
            self.ambiguous += 1
            return None
        names = {c["table"].name for c in cands}
        return dict(first, table=first["table"] if len(names) == 1 else None)

    def emit(self, img, offset, found_in, r, status, evidence):
        self.found.append(dict(table=r["table"], rowid=r["rowid"], values=r["values"], status=status,
                               evidence=evidence, found_in=found_in, img=img, offset=offset))

    def whole_cells(self, img, a, Z, tables):
        """Whole cells at any offset of pg[a:Z], as (offset, reading)."""
        found = []
        for o in range(a, Z):
            got = self.resolve(self.full_candidates(img.data, o, Z, tables, img.lookup))
            if got is not None:
                found.append((o, got))
        return found

    def carve(self, img, a, Z, tables, found_in):
        self.emit_all(img, self.whole_cells(img, a, Z, tables), found_in)

    def emit_all(self, img, found, found_in):
        """Emit readings in offset order. A reading that another one starts inside keeps only the
        values before that start: the bytes after it were written later."""
        pg = img.data
        for i, (o, got) in enumerate(found):
            cut = next((s for s, _g in found[i + 1:] if s < got["end"]), None)
            if cut is not None:
                if cut < got["start"] + got["hl"]:
                    continue
                vals = decode_values(got["types"], pg, got["start"] + got["hl"], min(cut, got["local_end"]),
                                     self.enc, True)
                if all(v[0] in ("lost", "null") for v in vals):
                    continue
                got = dict(got, values=vals, truncated=True, complete=False)
            self.emit_carved(img, o, found_in, got)

    def emit_carved(self, img, o, found_in, got):
        if got["headless"]:
            status = "partial"
            ev = ("freeblock header overwrote the cell's first 4 bytes: payload size "
                  + ("and rowid lost" if got["rowid"] is None else "lost")
                  + ("" if not got["lost_header"] else ", record header completed from the table's columns"))
        else:
            status = "complete (unchecked)"
            ev = "carved cell; the record exactly fills its payload size"
        if got["truncated"] and got["headless"]:
            ev += "; a newer cell overwrote the values past the freeblock end"
        elif got["truncated"]:
            status, ev = "partial", ev + "; another cell starts inside it: the values from there on are lost"
        elif not got["complete"]:
            status, ev = "partial", ev + "; overflow chain incomplete"
        self.emit(img, o, found_in, got, status, ev)

    def freeblock(self, img, S, Z, tables):
        """Cells of the freeblock pg[S:Z]: a chain of freed cells from S (the first one headless,
        each next one where the previous ends or where a whole cell starts inside it), and the whole
        cells at any offset past the freeblock header."""
        pg = img.data
        whole = self.whole_cells(img, S + 4, Z, tables)
        starts = [o for o, _g in whole]
        by_start = dict(whole)
        found, pos = [], S
        while pos < Z:
            got = by_start.get(pos)
            if got is None:
                cands = self.headless(pg, pos, Z, tables, img.lookup) if pos + 4 <= Z else []
                if not cands and pos + 4 <= Z:
                    cands = self.headless(pg, pos, Z, tables, img.lookup, truncated=True)
                got = self.resolve(cands)
                if got is None:
                    break
                found.append((pos, got))
            i = bisect_right(starts, pos)
            pos = starts[i] if i < len(starts) and starts[i] < got["end"] else got["end"]
        found += whole
        found.sort(key=lambda f: f[0])
        self.emit_all(img, found, "freeblock")

    def btree_page(self, img, owner, tables):
        """Cells (leaf pages), freeblocks and unallocated space of a table b-tree page image. The
        unallocated space of an interior page can hold cells from when it was a leaf."""
        pg, h = img.data, 100 if img.page == 1 else 0
        leaf = pg[h] == 13
        ncell, content = _u16(pg, h + 3), _u16(pg, h + 5) or 65536
        ptr_end = h + (8 if leaf else 12) + 2 * ncell
        if ptr_end > self.usable:
            return
        content = min(content, self.usable)
        carve_tables = [owner] if owner is not None else tables
        # the cells of a current page that a table owns are the live rows themselves
        for k in range(0 if not leaf or (img.latest and owner is not None) else ncell):
            cp = _u16(pg, h + 8 + 2 * k)
            if cp < ptr_end or cp + 2 > self.usable:
                continue
            try:
                rowid, types, vals, _end, complete, verified, *_rest = self.cell(pg, cp, img.lookup, False,
                                                                                 self.usable)
            except Bad:
                continue
            if owner is not None and fits(types, owner.cols, False):
                table = owner
            else:
                match = [t for t in tables if fits(types, t.cols, True)]
                table = match[0] if len(match) == 1 else None
            if img.verified and verified and complete:
                status, ev = "intact (checksums)", "cell pointer; WAL frame salts and checksum chain hold"
            else:
                status, ev = "complete (unchecked)", "cell pointer; the record exactly fills its payload size"
            if not complete:
                status, ev = "partial", ev + "; overflow chain incomplete"
            self.emit(img, cp, "cell", dict(table=table, rowid=rowid, values=vals), status, ev)
        fb, prev = _u16(pg, h + 1), ptr_end
        while fb:
            if fb < prev or fb + 4 > self.usable:
                break
            nxt, size = _u16(pg, fb), _u16(pg, fb + 2)
            if size < 4 or fb + size > self.usable:
                break
            self.freeblock(img, fb, fb + size, carve_tables)
            if nxt and nxt < fb + size:
                break
            prev, fb = fb + size, nxt
        if ptr_end < content:
            self.carve(img, ptr_end, content, carve_tables, "unallocated space")


def _varint_bytes(v: int) -> bytes:
    if v > 0x00FFFFFFFFFFFFFF:
        out = [v & 0xFF]
        v >>= 8
        for _ in range(8):
            out.append((v & 0x7F) | 0x80)
            v >>= 7
        return bytes(reversed(out))
    out = [v & 0x7F]
    v >>= 7
    while v:
        out.append((v & 0x7F) | 0x80)
        v >>= 7
    return bytes(reversed(out))


def _is_leaf(pg, page, usable):
    h = 100 if page == 1 else 0
    if len(pg) < h + 8 or pg[h] != 13:
        return False
    return h + 8 + 2 * _u16(pg, h + 3) <= usable


def _is_interior(pg, page, usable):
    h = 100 if page == 1 else 0
    if len(pg) < h + 12 or pg[h] != 5:
        return False
    return h + 12 + 2 * _u16(pg, h + 3) <= usable


def _file_facts(path, data, role):
    return dict(role=role, path=os.path.abspath(path), size=len(data), sha256=hashlib.sha256(data).hexdigest())


def _read_companion(path):
    try:
        st = os.lstat(path)
    except OSError:
        return None
    if not stat.S_ISREG(st.st_mode):
        return None
    with open(path, "rb") as f:
        return f.read()


def recover(path: str, data: bytes, base: int = 0):
    """Rows of the SQLite database `data` (the file at `path` from byte `base`) and of its
    `-journal` and `-wal` files beside it that the current state does not hold.
    Returns (document, None) or (None, reason)."""
    if len(data) < 100 or data[:16] != HDR:
        return None, "database header unreadable"
    ps = _u16(data, 16)
    ps = 65536 if ps == 1 else ps
    if ps < 512 or ps > 65536 or ps & (ps - 1):
        return None, "page size invalid"
    usable = ps - data[20]
    if usable < 480:
        return None, "usable page size below 480"
    enc = _u32(data, 56)
    enc = enc if enc in ENCODINGS else 1
    journal = _read_companion(path + "-journal")
    wal = _read_companion(path + "-wal")
    rec = Recovery(data, ps, usable, enc, base)
    rec.paths = {"database": path, "journal": path + "-journal", "wal": path + "-wal"}
    npages = rec.npages
    if npages < 1:
        return None, "database shorter than one page"

    # WAL: frames up to the last commit of the valid prefix form the current state
    wal_info, frames = (None, [])
    if wal is not None:
        wal_info, frames = read_wal(wal, ps)
    last_commit = wal_info["last_commit_frame"] if wal_info else None
    latest = {no: ("database", no) for no in range(1, npages + 1)}
    size = npages
    frame_pages = {}
    for f in frames:
        frame_pages.setdefault(f["page"], []).append(f["no"])
        if last_commit and f["no"] <= last_commit and f["valid"]:
            latest[f["page"]] = ("wal", f["no"])
            if f["commit"]:
                size = f["commit"]
    latest = {no: v for no, v in latest.items() if no <= size}
    frame_by_no = {f["no"]: f for f in frames}

    def frame_bytes(no):
        f = frame_by_no[no]
        return wal[f["offset"]:f["offset"] + ps]

    def latest_lookup(no):
        v = latest.get(no)
        if v is None:
            return None
        if v[0] == "database":
            return rec.main_page(no)
        return frame_bytes(v[1]), frame_by_no[v[1]]["valid"]

    def wal_lookup(upto):
        def look(no):
            lst = frame_pages.get(no, [])
            i = bisect_right(lst, upto)
            if i:
                return frame_bytes(lst[i - 1]), frame_by_no[lst[i - 1]]["valid"]
            return rec.main_page(no)
        return look

    # schema and ownership of the current state
    master = Table("sqlite_master", 1, MASTER_COLUMNS)
    tables = [master]
    owner, interior = {}, {}
    live = {}

    def leaves_of(root, t):
        # a page belongs to the first table that reaches it, so every page is walked once
        out, stack = [], [root]
        while stack:
            no = stack.pop()
            if no in owner or no in interior:
                continue
            got = latest_lookup(no)
            if got is None:
                continue
            pg = got[0]
            h = 100 if no == 1 else 0
            kind = pg[h]
            if kind == 13 and _is_leaf(pg, no, usable):
                owner[no] = t
                out.append(no)
            elif kind == 5 and _is_interior(pg, no, usable):
                interior[no] = t
                n = _u16(pg, h + 3)
                kids = []
                for k in range(n):
                    cp = _u16(pg, h + 12 + 2 * k)
                    if cp + 4 <= usable:
                        kids.append(_u32(pg, cp))
                kids.append(_u32(pg, h + 8))
                stack.extend(reversed(kids))
        return out

    def live_rows(t):
        rows = {}
        for no in leaves_of(t.root, t):
            pg = latest_lookup(no)[0]
            h = 100 if no == 1 else 0
            for k in range(_u16(pg, h + 3)):
                cp = _u16(pg, h + 8 + 2 * k)
                try:
                    rowid, _types, vals, *_rest = rec.cell(pg, cp, latest_lookup, False, usable)
                except Bad:
                    continue
                rows[rowid] = vals
        return rows

    live[master.name] = live_rows(master)
    seen_names = {"sqlite_master"}
    for _rowid, v in sorted(live[master.name].items()):
        if len(v) < 5 or v[0] != ("text", "table") or v[1][0] != "text" or v[3][0] != "integer" \
                or v[4][0] != "text":
            continue
        name, root = v[1][1], v[3][1]
        if name in seen_names or not 1 < root <= size:
            continue
        cols = parse_columns(v[4][1])
        if cols is None:
            continue
        seen_names.add(name)
        t = Table(name, root, cols)
        tables.append(t)
        live[name] = live_rows(t)
    if len(tables) == 1:
        return None, "no table in the schema"

    # freelist of the current state
    freelist = {}
    head = latest_lookup(1)[0]
    trunk, seen = _u32(head, 32), set()
    while trunk and trunk not in seen and trunk <= size:
        seen.add(trunk)
        got = latest_lookup(trunk)
        if got is None:
            break
        tp = got[0]
        freelist[trunk] = "trunk"
        n = _u32(tp, 4)
        if n > usable // 4 - 2:
            break
        for i in range(n):
            leaf = _u32(tp, 8 + 4 * i)
            if 1 <= leaf <= size and leaf not in freelist:
                freelist[leaf] = "leaf"
        trunk = _u32(tp, 0)

    # page images: the database, the journal records, the WAL frames
    images = []
    for no in range(1, npages + 1):
        img = Image(no, data[(no - 1) * ps:no * ps], "database", base + (no - 1) * ps, None, False,
                    rec.main_page)
        img.latest = latest.get(no) == ("database", no)
        img.superseded = no in latest and not img.latest
        images.append(img)
    jinfo = None
    if journal is not None:
        limit = max(npages, size, max((f["page"] for f in frames), default=0)) * 2 + 16
        jinfo, recs = read_journal(journal, ps, limit)
        first = {}
        for r in recs:
            first.setdefault(r["page"], r)

        def jlookup(no):
            r = first.get(no)
            if r is not None:
                return journal[r["offset"]:r["offset"] + ps], False
            return rec.main_page(no)
        for r in recs:
            images.append(Image(r["page"], journal[r["offset"]:r["offset"] + ps], "journal", r["offset"],
                                r["no"], False, jlookup))
    for f in frames:
        img = Image(f["page"], frame_bytes(f["no"]), "wal", f["offset"], f["no"], f["valid"], wal_lookup(f["no"]))
        img.latest = latest.get(f["page"]) == ("wal", f["no"])
        img.uncommitted = f["valid"] and (last_commit is None or f["no"] > last_commit)
        images.append(img)
    for img in images:
        if img.latest:
            img.freelist = freelist.get(img.page)
        if _is_leaf(img.data, img.page, usable):
            rec.btree_page(img, owner.get(img.page), tables)
        elif _is_interior(img.data, img.page, usable):
            rec.btree_page(img, interior.get(img.page, owner.get(img.page)), tables)
        elif img.freelist == "trunk":
            n = min(_u32(img.data, 4), usable // 4 - 2)
            rec.carve(img, 8 + 4 * n, usable, tables, "free page")
        elif img.freelist == "leaf":
            rec.carve(img, 0, usable, tables, "free page")

    rows = _rows(rec, live, tables)
    doc = dict(format="sqlite", page_size=ps, usable_size=usable, encoding=ENCODINGS[enc],
               pages=npages, current_pages=size,
               files=[f for f in (
                   dict(_file_facts(path, data, "database"), offset=base),
                   dict(_file_facts(path + "-journal", journal, "journal"), **jinfo) if journal is not None else None,
                   dict(_file_facts(path + "-wal", wal, "wal"), **wal_info) if wal is not None else None)
                   if f is not None],
               summary=_summary(rows, rec.ambiguous), rows=rows)
    return doc, None


def _where(img):
    if img.role == "journal":
        return f"journal record {img.record}"
    if img.role == "wal":
        return f"WAL frame {img.record}" + (" (uncommitted)" if img.uncommitted else "") + \
            ("" if img.verified else " (checksum not verified)")
    if img.freelist:
        return f"freelist {img.freelist} page"
    if img.superseded:
        return "database page (a committed WAL frame replaces it)"
    if not img.latest:
        return "database page (past the end of the current database)"
    return "database page"


def _rows(rec, live, tables):
    names = {t.name: t for t in tables}
    groups = {}
    order = []
    for f in rec.found:
        t = f["table"]
        key = (t.name if t else None, f["rowid"], key_of(f["values"]))
        if key not in groups:
            groups[key] = []
            order.append(key)
        groups[key].append(f)
    kept, kept_values = [], set()
    any_live = {}
    for tname, rows in live.items():
        any_live[tname] = {key_of(v) for v in rows.values()}

    def live_match(tname, values):
        targets = [tname] if tname is not None else sorted(live)
        k = key_of(values)
        for name in targets:
            if k in any_live.get(name, ()):
                return True
        partial = any(v[0] == "lost" for v in values) or (tname is not None and len(values) < len(names[tname].cols))
        if partial:
            for name in targets:
                if any(same_values(values, v) for v in live.get(name, {}).values()):
                    return True
        return False

    def best(members):
        return min(members, key=lambda m: (STATUS_RANK[m["status"]], m["found_in"] != "cell",
                                           ROLE_RANK[m["img"].role], m["img"].record or 0,
                                           m["img"].base + m["offset"]))

    # readings with lost values come after the whole ones, so that they merge into them
    known = [k for k in order if k[1] is not None and not any(v[0] == "lost" for v in groups[k][0]["values"])]
    known += [k for k in order if k[1] is not None and any(v[0] == "lost" for v in groups[k][0]["values"])]
    unknown = [k for k in order if k[1] is None]
    for key in known:
        tname, rowid, _vk = key
        members = groups[key]
        values = members[0]["values"]
        if any(v[0] == "lost" for v in values) and any(
                k[0] == tname and k[1] == rowid and same_values(values, groups[k][0]["values"]) for k, _s, _m in kept):
            continue
        if tname is not None:
            cur = live[tname].get(rowid)
            if cur is not None and same_values(values, cur):
                continue
            state = "deleted" if cur is None else "superseded"
        else:
            if live_match(None, values):
                continue
            state = "not live"
        if all(m["img"].uncommitted for m in members):
            state = "uncommitted"
        kept.append((key, state, members))
        kept_values.add((tname, key_of(values)))
        kept_values.add((None, key_of(values)))
    for key in unknown:
        tname, _rowid, vk = key
        members = groups[key]
        values = members[0]["values"]
        if live_match(tname, values) or (tname, vk) in kept_values or (None, vk) in kept_values:
            continue
        if any(v[0] == "lost" for v in values) and any(
                same_values(values, groups[k][0]["values"]) for k, _s, _m in kept
                if tname is None or k[0] in (tname, None)):
            continue
        state = "uncommitted" if all(m["img"].uncommitted for m in members) else "not live"
        kept.append((key, state, members))
        kept_values.add((tname, vk))
        kept_values.add((None, vk))
    out = []
    for key, state, members in kept:
        b = best(members)
        img = b["img"]
        t = names.get(key[0])
        values = list(b["values"])
        if t is not None and b["rowid"] is not None:
            for i, c in enumerate(t.cols[:len(values)]):
                if c.alias and values[i][0] == "null":
                    values[i] = ("integer", b["rowid"])
        out.append(dict(
            table=key[0], rowid=b["rowid"], state=state, status=b["status"], evidence=b["evidence"],
            method=f"{b['found_in']} in {_where(img)}", source=img.role,
            file=os.path.basename(_source_path(rec, img.role)), offset=img.base + b["offset"], page=img.page,
            record=img.record, found_in=b["found_in"], copies=len(members),
            columns=[c.name for c in t.cols[:len(values)]] if t is not None else None,
            types=[v[0] for v in values], values=[_json_value(v) for v in values]))
    out.sort(key=lambda r: (r["table"] is None, r["table"] or "", r["rowid"] is None, r["rowid"] or 0,
                            ROLE_RANK[r["source"]], r["record"] or 0, r["offset"]))
    return out


def _source_path(rec, role):
    return rec.paths[role]


def _json_value(v):
    tag, x = v
    if tag in ("blob", "undecodable text"):
        return x.hex()
    if tag == "real" and x != x:
        return "NaN"
    if tag == "real" and x in (float("inf"), float("-inf")):
        return "Infinity" if x > 0 else "-Infinity"
    return x


def _summary(rows, ambiguous):
    def count(field):
        out = {}
        for r in rows:
            out[r[field]] = out.get(r[field], 0) + 1
        return dict(sorted(out.items()))
    return dict(rows=len(rows), states=count("state"), statuses=count("status"), sources=count("source"),
                ambiguous_remnants=ambiguous)


CSV_FIELDS = ("table", "rowid", "state", "status", "method", "file", "offset", "page", "record", "found_in",
              "copies", "columns", "types", "values")


def _compact(x):
    return json.dumps(x, ensure_ascii=True, separators=(",", ":"))


def render(doc):
    """(JSON text, CSV text) of a recovery document."""
    text = json.dumps(doc, indent=2, ensure_ascii=True) + "\n"
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\r\n")
    w.writerow(CSV_FIELDS)
    for r in doc["rows"]:
        w.writerow(["" if r[k] is None else _compact(r[k]) if k in ("columns", "types", "values") else str(r[k])
                    for k in CSV_FIELDS])
    return text, buf.getvalue()
