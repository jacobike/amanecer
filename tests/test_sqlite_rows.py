"""Deleted and superseded SQLite rows (amanecer/salvage/sqlite_rows.py) on databases built here with
Python's sqlite3: rollback journals in DELETE, TRUNCATE and PERSIST mode, WAL with and without a
checkpoint, VACUUM, overflow rows and whole freed pages. Every recovered value is compared with the
row as it was written: a row may be partial, never wrong."""
import csv
import io
import json
import os
import random
import shutil
import sqlite3
import struct
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
from amanecer.salvage import core, sqlite_rows as R  # noqa: E402


def build(folder, mode, *, vacuum=False, overflow=False, checkpoint=False, bulk=False, seed=1, page_size=4096,
          n=400):
    """A database `ledger(id, alpha, amount, qty, note)` plus a small table `alpha`, then one transaction
    that deletes and updates rows. Returns (path of a snapshot of the files, rows as written,
    deleted ids, updated ids)."""
    rng = random.Random(seed)
    path = os.path.join(folder, "live", "ledger.db")
    os.makedirs(os.path.dirname(path))
    con = sqlite3.connect(path, isolation_level=None)
    con.execute(f"PRAGMA page_size={page_size}")
    con.execute("PRAGMA secure_delete=OFF")
    con.execute(f"PRAGMA journal_mode={mode}")
    if mode == "WAL":
        con.execute("PRAGMA wal_autocheckpoint=0")
    con.execute("CREATE TABLE ledger(id INTEGER PRIMARY KEY, alpha TEXT NOT NULL, amount REAL, qty INTEGER NOT NULL, "
                "note BLOB)")
    con.execute("CREATE TABLE alpha(k INTEGER PRIMARY KEY, label TEXT)")
    rows = {}
    con.execute("BEGIN")
    for i in range(1, n + 1):
        note = rng.randbytes(3000) if overflow and i % 10 == 0 else rng.randbytes(rng.randrange(0, 12))
        rows[i] = (i, f"entry {i} " + "x" * rng.randrange(0, 30), round(rng.uniform(0, 1000), 2), rng.randrange(1, 50),
                   note)
        con.execute("INSERT INTO ledger VALUES (?,?,?,?,?)", rows[i])
    for i in range(1, 60):
        con.execute("INSERT INTO alpha VALUES (?,?)", (i, f"label {i}"))
    con.execute("COMMIT")
    if checkpoint:
        con.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    deleted = set(range(n // 4, n // 2)) if bulk else set(rng.sample(range(1, n + 1), n // 5))
    updated = set(rng.sample(sorted(set(range(1, n + 1)) - deleted), n // 10))
    con.execute("BEGIN")
    for i in sorted(deleted):
        con.execute("DELETE FROM ledger WHERE id=?", (i,))
    for i in sorted(updated):
        con.execute("UPDATE ledger SET qty=qty+1000, alpha=alpha||' changed' WHERE id=?", (i,))
    con.execute("DELETE FROM alpha WHERE k BETWEEN 10 AND 19")
    con.execute("COMMIT")
    if vacuum:
        con.execute("VACUUM")
    snap = os.path.join(folder, "snap")
    os.makedirs(snap)
    for suffix in ("", "-wal", "-journal"):       # copied while the connection keeps the WAL
        if os.path.exists(path + suffix):
            shutil.copy(path + suffix, os.path.join(snap, "ledger.db" + suffix))
    con.close()
    return os.path.join(snap, "ledger.db"), rows, deleted, updated


def recover(path):
    with open(path, "rb") as f:
        doc, why = R.recover(path, f.read())
    assert doc is not None, why
    return doc


def as_written(row, original):
    """Every recovered value equals the value written (lost values aside)."""
    for tag, value, want in list(zip(row["types"], row["values"], original))[1:]:
        if tag == "lost":
            continue
        if (want.hex() if isinstance(want, bytes) else want) != value:
            return False
    return True


class TestRecovery(unittest.TestCase):
    def check(self, mode, expect_all, statuses, **kw):
        with tempfile.TemporaryDirectory() as d:
            path, rows, deleted, updated = build(d, mode, **kw)
            doc = recover(path)
        ledger = [r for r in doc["rows"] if r["table"] == "ledger"]
        changed = deleted | updated
        ids = {r["rowid"] for r in ledger if r["rowid"] is not None}
        self.assertLessEqual(ids, changed, "a recovered rowid is a deleted or updated row")
        for r in ledger:
            if r["rowid"] is not None:
                self.assertTrue(as_written(r, rows[r["rowid"]]), r)
                self.assertEqual(r["state"], "deleted" if r["rowid"] in deleted else "superseded")
                self.assertEqual(r["values"][0], r["rowid"])
            else:
                self.assertTrue(any(as_written(r, rows[i]) for i in changed), r)
                self.assertEqual(r["state"], "not live")
            self.assertIn(r["status"], statuses)
        if expect_all:
            self.assertEqual(ids, changed)
        alpha = {r["rowid"]: r["values"] for r in doc["rows"] if r["table"] == "alpha" and r["rowid"] is not None}
        for k, v in alpha.items():
            self.assertIn(k, range(10, 20))
            self.assertEqual(v, [k, f"label {k}"])
        return doc, ids, ledger

    def test_persist_journal_holds_every_old_row(self):
        doc, _, ledger = self.check("PERSIST", True, {"complete (unchecked)"})
        self.assertTrue(all(r["source"] == "journal" and r["found_in"] == "cell" for r in ledger))
        journal = doc["files"][1]
        self.assertEqual((journal["role"], journal["header"], journal["sector_size"]), ("journal", "zeroed", 512))
        self.assertEqual(journal["records"], journal["checksums_consistent"])

    def test_wal_frames_are_checksum_verified(self):
        doc, _, ledger = self.check("WAL", True, {"intact (checksums)"})
        self.assertTrue(all(r["source"] == "wal" for r in ledger))
        wal = doc["files"][1]
        self.assertEqual(wal["header"], "valid")
        self.assertEqual(wal["frames"], wal["valid_frames"])
        self.assertEqual(wal["last_commit_frame"], wal["frames"])

    def test_checkpointed_wal_leaves_old_rows_in_the_database(self):
        _, _, ledger = self.check("WAL", True, {"complete (unchecked)"}, checkpoint=True)
        self.assertTrue(all(r["source"] == "database" for r in ledger))
        self.assertTrue(all("a committed WAL frame replaces it" in r["method"] for r in ledger))

    def test_freeblocks_without_journal(self):
        for mode in ("DELETE", "TRUNCATE"):
            with self.subTest(mode=mode):
                _, ids, ledger = self.check(mode, False, {"complete (unchecked)", "partial"})
                self.assertTrue(ids)
                remnants = [r for r in ledger if r["rowid"] is None]
                self.assertTrue(remnants)
                self.assertTrue(all(r["found_in"] == "freeblock" and r["status"] == "partial" for r in remnants))

    def test_small_pages(self):
        self.check("DELETE", False, {"complete (unchecked)", "partial"}, page_size=1024, n=1500)
        self.check("PERSIST", True, {"complete (unchecked)", "partial"}, page_size=512, n=800, overflow=True, seed=7)

    def test_vacuum_leaves_nothing(self):
        doc, ids, ledger = self.check("DELETE", False, set(), vacuum=True)
        self.assertEqual((doc["summary"]["rows"], ledger), (0, []))

    def test_overflow_rows(self):
        for mode, statuses in (("PERSIST", {"complete (unchecked)"}), ("WAL", {"intact (checksums)"})):
            with self.subTest(mode=mode):
                _, _, ledger = self.check(mode, True, statuses, overflow=True)
                self.assertTrue(any(len(r["values"][4]) == 6000 for r in ledger))

    def test_freed_pages(self):
        _, ids, ledger = self.check("DELETE", False, {"complete (unchecked)", "partial"}, bulk=True, overflow=True)
        self.assertGreater(len(ids), 50)
        self.assertTrue(any("freelist" in r["method"] for r in ledger))

    def test_uncommitted_frames(self):
        """A WAL whose last transaction has no commit frame: its frames are not part of the current
        state, and the rows only they hold are `uncommitted`."""
        with tempfile.TemporaryDirectory() as d:
            path, rows, deleted, updated = build(d, "WAL")
            with open(path + "-wal", "rb") as f:
                wal = bytearray(f.read())
            ps = struct.unpack_from(">I", wal, 8)[0]
            big = struct.unpack_from(">I", wal, 0)[0] & 1
            frames = (len(wal) - 32) // (24 + ps)
            off = 32 + (frames - 1) * (24 + ps)
            struct.pack_into(">I", wal, off + 4, 0)
            s = _wal_sum(bytes(wal[:24]), 0, 0, big)
            for k in range(frames):
                o = 32 + k * (24 + ps)
                s = _wal_sum(bytes(wal[o:o + 8]) + bytes(wal[o + 24:o + 24 + ps]), *s, big)
                if k == frames - 1:
                    struct.pack_into(">II", wal, o + 16, *s)
            with open(path + "-wal", "wb") as f:
                f.write(wal)
            doc = recover(path)
        info = doc["files"][1]
        self.assertLess(info["last_commit_frame"], info["frames"])
        self.assertEqual(info["frames"], info["valid_frames"])
        states = {r["state"] for r in doc["rows"]}
        self.assertIn("uncommitted", states)
        for r in doc["rows"]:
            if r["table"] == "ledger" and r["rowid"] is not None and r["state"] != "uncommitted":
                self.assertTrue(as_written(r, rows[r["rowid"]]))
            if r["state"] == "uncommitted":
                self.assertIn("(uncommitted)", r["method"])


def _wal_sum(data, s0, s1, big):
    words = struct.unpack(f"{'>' if big else '<'}{len(data) // 4}I", data)
    for i in range(0, len(words), 2):
        s0 = (s0 + words[i] + s1) & 0xFFFFFFFF
        s1 = (s1 + words[i + 1] + s0) & 0xFFFFFFFF
    return s0, s1


class TestReading(unittest.TestCase):
    def test_columns(self):
        cols = R.parse_columns('CREATE TABLE "x"([Id] integer, [Name] NVARCHAR(10) NOT NULL, b, PRIMARY KEY([Id]))')
        self.assertEqual([(c.name, c.affinity, c.notnull, c.alias) for c in cols],
                         [("Id", "INTEGER", False, True), ("Name", "TEXT", True, False), ("b", "BLOB", False, False)])
        cols = R.parse_columns("CREATE TABLE t(id INTEGER PRIMARY KEY DESC, a TEXT CHECK (CAST(a AS INT) IS NOT NULL),"
                               " g AS (id + 1), s REAL AS (id * 2) STORED, \"primary\" TEXT)")
        self.assertEqual([(c.name, c.notnull, c.alias) for c in cols],
                         [("id", False, False), ("a", False, False), ("s", False, False), ("primary", False, False)])
        for sql in ("CREATE TABLE t(a INT PRIMARY KEY, b) WITHOUT ROWID", "CREATE VIRTUAL TABLE t USING fts5(a)",
                    "CREATE TABLE t AS SELECT 1", "CREATE TABLE t(", "CREATE TABLE t(a,,b)"):
            self.assertIsNone(R.parse_columns(sql), sql)

    def test_headless_cell(self):
        """A freed cell whose payload size, rowid and record header length the freeblock header
        overwrote is read back from its serial types."""
        cols = R.parse_columns("CREATE TABLE t(id INTEGER PRIMARY KEY, a INTEGER NOT NULL, b TEXT)")
        table = R.Table("t", 2, cols)
        record = bytes([4, 0, 1, 19]) + bytes([7]) + b"abc"           # (NULL, 7, 'abc')
        cell = bytes([len(record)]) + bytes([0x81, 0x10]) + record       # rowid 144: 2-byte varint
        page = bytearray(1024)
        page[600:600 + len(cell)] = cell
        page[600:604] = struct.pack(">HH", 0, len(cell))                 # the freeblock header
        rec = R.Recovery(bytes(page), 1024, 1024, 1, 0)
        got = rec.resolve(rec.headless(page, 600, 600 + len(cell), [table], lambda no: None))
        self.assertEqual((got["rowid"], got["values"]), (None, [("null", None), ("integer", 7), ("text", "abc")]))
        self.assertEqual(got["end"], 600 + len(cell))

    def test_hostile_companions(self):
        """Mutated databases, journals and WALs never raise."""
        with tempfile.TemporaryDirectory() as d:
            sources = [build(os.path.join(d, m), m, overflow=True, n=120)[0] for m in ("PERSIST", "WAL")]
            rng = random.Random(77)
            work = os.path.join(d, "work")
            for k in range(60):
                src = sources[k % 2]
                os.makedirs(work, exist_ok=True)
                for suffix in ("", "-journal", "-wal"):
                    if os.path.exists(src + suffix):
                        b = bytearray(open(src + suffix, "rb").read())
                        if suffix == ("-journal", "-wal", "")[k % 3]:
                            for _ in range(rng.choice((1, 8, 64))):
                                i = rng.randrange(len(b))
                                b[i] = rng.randrange(256)
                            if k % 7 == 0:
                                b = b[:rng.randrange(len(b))]
                        with open(os.path.join(work, "ledger.db" + suffix), "wb") as f:
                            f.write(b)
                p = os.path.join(work, "ledger.db")
                with open(p, "rb") as f:
                    doc, _why = R.recover(p, f.read())
                if doc is not None:
                    R.render(doc)
                shutil.rmtree(work)

    def test_skipped_without_header(self):
        self.assertEqual(R.recover("/nonexistent", b"\0" * 4096)[1], "database header unreadable")


class TestSalvageOutputs(unittest.TestCase):
    def test_salvage_writes_rows_beside_the_database(self):
        with tempfile.TemporaryDirectory() as d:
            path, rows, deleted, updated = build(d, "PERSIST")
            out = os.path.join(d, "out")
            os.makedirs(out)
            rep = core.salvage_file(path, out, log=lambda *a: None)
            self.assertEqual(sorted(os.listdir(out)),
                             ["ledger.recovered-rows.csv", "ledger.recovered-rows.json", "ledger.salvaged.db"])
            summary = rep["recovered_rows"]
            self.assertEqual(summary["rows"], len(deleted) + len(updated) + 10)
            self.assertEqual(summary["states"], {"deleted": len(deleted) + 10, "superseded": len(updated)})
            with open(summary["json"], encoding="utf-8") as f:
                doc = json.load(f)
            with open(summary["csv"], newline="", encoding="utf-8") as f:
                table = list(csv.DictReader(f))
            self.assertEqual(len(table), summary["rows"])
            for line, row in zip(table, doc["rows"]):
                self.assertEqual(json.loads(line["values"]), row["values"])
                self.assertEqual(line["rowid"], str(row["rowid"]))
            con = sqlite3.connect(rep["output"])
            self.assertEqual(con.execute("PRAGMA integrity_check").fetchone()[0], "ok")
            con.close()

    def test_render_is_plain_json(self):
        with tempfile.TemporaryDirectory() as d:
            path, *_ = build(d, "WAL", n=60)
            text, table = R.render(recover(path))
        self.assertTrue(text.isascii() and text.endswith("\n"))
        self.assertEqual(next(csv.reader(io.StringIO(table))), list(R.CSV_FIELDS))


if __name__ == "__main__":
    unittest.main()
