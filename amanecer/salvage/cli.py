"""`amanecer salvage`"""
from __future__ import annotations

import json
import os


def cmd_salvage(a):
    from .core import salvage_paths
    from ..core.safepath import new_or_empty_dir, refuse_overlap
    for p in a.inputs:
        if not os.path.exists(p):
            raise FileNotFoundError(2, "No such file or directory", p)
    refuse_overlap(a.output, a.inputs)
    new_or_empty_dir(a.output)          # like every other command: a new or empty folder only
    reps = salvage_paths(a.inputs, a.output, fmt=a.format, fill=a.fill, try_keystream=not a.no_keystream,
                         identify_only=a.identify)
    from ..core.provenance import hash_file
    from ..core.safepath import open_new
    for r in reps:
        if r.get("output") and os.path.isfile(r["output"]):
            h = hash_file(r["output"])
            r["output_size"], r["output_sha256"] = h["bytes_hashed"], h["sha256"]
        if r.get("input") and os.path.isfile(r["input"]):
            r["input_size"] = os.path.getsize(r["input"])
    f, _p = open_new(os.path.join(a.output, "salvage-report.json"), "x")
    with f:
        json.dump(reps, f, indent=2, default=str)
    for r in reps:
        if a.identify:
            ids = r.get("identified") or []
            print(f"{os.path.basename(r['input'])}: pattern {r['pattern'].get('pattern')}; " +
                  ("; ".join(f"{i['family_row']} ({i['confidence']}: {i['evidence']})" for i in ids)
                   or "no catalogued footer, marker or shape"))
            continue
        frac = r.get("survived_fraction")
        print(f"{os.path.basename(r['input'])}: {r['format']}, "
              f"survived {'?' if frac is None else f'{frac:.1%}'}, pattern {r['pattern'].get('pattern')}, "
              f"-> {r.get('output') or 'nothing recoverable'}")
    if not a.identify and not any(r.get("output") for r in reps):
        from ..core.errors import NothingFound
        raise NothingFound("nothing recoverable in the input(s)")


def register(sp):
    p = sp.add_parser("salvage", help="recover the intact parts of partly encrypted files into new files",
                      description="For files encrypted only in some regions (head, stripes, spread chunks, "
                                  "...): keep every part the format verifies (ZIP/OOXML/ODF members by CRC, "
                                  "PDF objects, PNG chunks by CRC, JPEG scan prefix, SQLite pages, PST via "
                                  "rebuild, text) and write valid new files. For SQLite, also list the deleted "
                                  "rows and older row versions that the database, its -journal and its -wal "
                                  "still hold, in NAME.recovered-rows.json and .csv. Inputs are never modified.")
    p.add_argument("inputs", nargs="+", help="files or directories")
    p.add_argument("-o", "--output", required=True, help="output directory (new files only)")
    p.add_argument("--format", default="auto",
                   choices=("auto", "zip", "pdf", "png", "jpeg", "sqlite", "pst", "text"))
    p.add_argument("--fill", default="marker", choices=("marker", "zero", "drop"),
                   help="text: what replaces unreadable runs (default: a one-line marker)")
    p.add_argument("--identify", action="store_true",
                   help="only report which catalogued layout (footer, marker, damage shape) each file fits, "
                        "with confidence; write no files except the report")
    p.add_argument("--no-keystream", action="store_true",
                   help="do not try keystream-reuse decryption (ZIP/PNG, kept only if CRCs verify)")
    p.set_defaults(fn=cmd_salvage)
