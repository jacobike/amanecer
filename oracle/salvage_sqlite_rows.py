"""Compare deleted and superseded SQLite row recovery (`<name>.recovered-rows.json` and `.csv`
beside each salvaged database) between the Python reference and the standalone binary.

  python oracle/salvage_sqlite_rows.py --rust rust/target/release/amanecer
"""

from __future__ import annotations

import argparse
import importlib.util
import json
from pathlib import Path
import random
import shutil
import tempfile

from salvage_standalone import command
from salvage_sqlite_standalone import verify
from test_sqlite_rows import build

CASES = (
    ("persist", "PERSIST", dict()),
    ("persist-overflow", "PERSIST", dict(overflow=True, page_size=512, n=800, seed=7)),
    ("wal", "WAL", dict(overflow=True)),
    ("wal-checkpointed", "WAL", dict(checkpoint=True, seed=3)),
    ("delete", "DELETE", dict(seed=5)),
    ("delete-small-pages", "DELETE", dict(page_size=1024, n=1500, seed=9)),
    ("truncate-freed-pages", "TRUNCATE", dict(bulk=True, overflow=True, seed=11)),
    ("vacuum", "DELETE", dict(vacuum=True, seed=13)),
)


def fixtures(folder: Path):
    """One folder per case (database with its -journal or -wal), plus mutated copies."""
    tree = folder / "databases"
    truth = {}
    for name, mode, kw in CASES:
        with tempfile.TemporaryDirectory() as tmp:
            path, rows, deleted, updated = build(tmp, mode, **kw)
            (tree / name).mkdir(parents=True)
            for companion in Path(path).parent.iterdir():
                shutil.copy(companion, tree / name / companion.name)
        truth[name] = (rows, deleted, updated)
    rng = random.Random(4127)
    for source in ("persist", "wal", "delete"):
        for k in range(4):
            target = tree / f"{source}-mutated-{k}"
            shutil.copytree(tree / source, target)
            for path in sorted(target.iterdir()):
                data = bytearray(path.read_bytes())
                for _ in range(rng.choice((4, 32, 256))):
                    i = rng.randrange(len(data))
                    data[i] = rng.randrange(256)
                if k == 3:
                    data = data[:rng.randrange(len(data))]
                path.write_bytes(bytes(data))
    return tree, truth


def rows_of(files, case):
    return json.loads(files[f"databases/{case}/ledger.recovered-rows.json"])


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--rust", required=True, type=Path)
    args = parser.parse_args()
    binary = args.rust.resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="amanecer-sqlite-rows-") as tmp:
        folder = Path(tmp).resolve()
        tree, truth = fixtures(folder)
        engines = ["python", "standalone"]
        if importlib.util.find_spec("amanecer_engine"):
            engines.insert(1, "python_rust")
        results = {engine: command(folder, binary, [tree.name], engine, extra=("--format=sqlite",))[1]
                   for engine in engines}
        for engine in engines[1:]:
            verify(results["python"], results[engine])
        files = results["standalone"][-1]
        for name, mode, _kw in CASES:
            doc = rows_of(files, name)
            rows, deleted, updated = truth[name]
            ledger = [r for r in doc["rows"] if r["table"] == "ledger"]
            ids = {r["rowid"] for r in ledger if r["rowid"] is not None}
            assert ids <= deleted | updated, (name, sorted(ids - deleted - updated))
            if mode in ("PERSIST", "WAL"):
                assert ids == deleted | updated, (name, sorted(deleted | updated - ids))
            if name == "wal":
                assert {r["status"] for r in ledger} == {"intact (checksums)"}
            assert not any(r["status"].startswith("intact") for r in ledger if r["source"] != "wal")
            csv_lines = files[f"databases/{name}/ledger.recovered-rows.csv"].count(b"\r\n")
            assert csv_lines == doc["summary"]["rows"] + 1
            print(f"{name}: {doc['summary']['rows']} rows, {len(ids)} of {len(deleted | updated)} changed rowids, "
                  f"states {doc['summary']['states']}")
        print(f"{', '.join(engines)}: identical recovered rows, reports and manifests on {len(CASES)} databases "
              f"and 12 mutated copies.")


if __name__ == "__main__":
    main()
