"""`amanecer match-attachments`: restore encrypted files from copies attached to e-mail.

Ransomware that encrypts a file usually keeps its name (adding an extension, e.g.
"plan.docx" -> "plan.docx.locked") and makes it longer by a fixed-size trailer
(an encrypted key, a marker). If the same file was ever sent or received as an
attachment, a mailbox holds an unencrypted copy. This command finds it:

  original size = encrypted size - trailer length,

where the trailer length is given (--trailer) or inferred as the most common
difference between an encrypted file and an attachment of the same name. A file
whose name and original size both match a single attachment content is restored;
weaker matches are reported, and written only to separate folders.

Inputs are never written to. Everything goes under the output directory, which must
be new or empty, and files are created exclusively (never overwritten).
"""
from __future__ import annotations

import csv
import hashlib
import json
import os
import re
import sys
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from typing import Callable

CHUNK = 4096
REPORT = "match-report.csv"


@dataclass
class Attachment:
    name: str
    size: int
    sha256: str
    source: str                                  # where it came from, for the report
    load: Callable[[], bytes] = field(repr=False)


# -- attachment sources ------------------------------------------------------------
_AM = re.compile(r"^att\d{2,} (.+)$")             # amanecer pst export: "att00 name"
_PFF = re.compile(r"^\d+_(.+)$")                  # pffexport: Attachments/1_name


def _sha(path: str) -> tuple[int, str]:
    h, n = hashlib.sha256(), 0
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
            n += len(b)
    return n, h.hexdigest()


def _reader(path: str) -> Callable[[], bytes]:
    def load():
        with open(path, "rb") as f:
            return f.read()
    return load


def from_directory(top: str) -> list[Attachment]:
    """Attachments in a `pst export` (or pffexport) output tree. A directory with neither naming
    pattern is taken as a plain folder of original files."""
    tagged, plain = [], []
    for d, dirs, files in os.walk(top):
        dirs.sort()
        for f in sorted(files):
            p = os.path.join(d, f)
            if not os.path.isfile(p) or os.path.islink(p):
                continue
            m = _AM.match(f) or (_PFF.match(f) if os.path.basename(d) == "Attachments" else None)
            n, h = _sha(p)
            a = Attachment(m.group(1) if m else f, n, h, os.path.relpath(p, top), _reader(p))
            (tagged if m else plain).append(a)
    return tagged or plain


def from_pst(path: str) -> list[Attachment]:
    """Attachments read straight from a PST/OST's node table (header must be intact or rebuilt)."""
    from .pst import reader
    try:
        p = reader.Pst(path)
        folders = p.folders()
    except reader.PstError as e:
        raise ValueError(f"{path}: attachment source is neither a folder nor a readable PST/OST: {e}") from None
    out = []

    def walk(m, nid, trail, label):
        for j, a in enumerate(m["attachments"]):
            if a["message"] is not None:
                walk(a["message"], nid, trail + (j,), label + f" > {a['name'] or 'embedded'}")
            elif a["data"] is not None:
                def load(nid=nid, trail=trail + (j,)):
                    x = p.message(nid)
                    for k in trail[:-1]:
                        x = x["attachments"][k]["message"]
                    return x["attachments"][trail[-1]]["data"]
                out.append(Attachment(a["name"] or f"attachment{j}", len(a["data"]),
                                      hashlib.sha256(a["data"]).hexdigest(), label, load))

    for nid in p.message_nids():
        try:
            m = p.message(nid)
        except reader.PstError:
            continue
        walk(m, nid, (), f"{os.path.basename(path)}: {p.folder_path(m['folder'], folders)} / {m['subject']}")
    return out


def load_sources(paths: list[str]) -> list[Attachment]:
    out = []
    for s in paths:
        out += from_directory(s) if os.path.isdir(s) else from_pst(s)
    return out


# -- matching ----------------------------------------------------------------------
def name_guesses(name: str, strip: list[str] = ()) -> list[str]:
    """Possible original names of an encrypted file, most specific first: the name itself, then with
    each user-given suffix removed, then with trailing ".ext" parts removed one at a time."""
    out = [name]
    for s in strip:
        if s and name.lower().endswith(s.lower()) and len(name) > len(s):
            out.append(name[:-len(s)])
    base = out[-1]
    while "." in base.strip("."):
        base = base[:base.rindex(".")]
        if base:
            out.append(base)
    seen, res = set(), []
    for x in out:
        if x.lower() not in seen:
            seen.add(x.lower())
            res.append(x)
    return res


def infer_trailer(files: list[tuple[str, int]], atts: list[Attachment], strip=(), max_trailer: int = 1 << 20):
    """Most common (encrypted size - attachment size) over pairs that share a name; failing that,
    over all pairs (needs a clear winner). Each encrypted file votes once per difference."""
    by_name = defaultdict(set)
    for a in atts:
        by_name[a.name.lower()].add(a.size)
    votes = Counter()
    for name, size in files:
        ds = {size - s for g in name_guesses(name, strip) for s in by_name.get(g.lower(), ())}
        votes.update(d for d in ds if 0 <= d <= max_trailer)
    method = "name"
    if not votes:
        method = "size"
        sizes = Counter(a.size for a in atts)
        for _name, size in files:
            votes.update({size - s for s in sizes if 0 <= size - s <= max_trailer})
        top = votes.most_common(2)
        if not top or top[0][1] < 2 or (len(top) > 1 and top[0][1] < 2 * top[1][1]):
            return None, dict(method=method, votes=dict(votes.most_common(5)))
    t, n = votes.most_common(1)[0]
    return t, dict(method=method, votes=dict(votes.most_common(5)), files=len(files), agreeing=n)


def same_chunks(path: str, data: bytes) -> tuple[int, int]:
    """How many 4 KiB chunks of `data` appear unchanged at the same offset in `path`. Ransomware
    that encrypts only part of each file leaves the rest identical, which confirms a match."""
    same = total = 0
    with open(path, "rb") as f:
        for o in range(0, len(data) - CHUNK + 1, CHUNK):
            total += 1
            f.seek(o)
            same += f.read(CHUNK) == data[o:o + CHUNK]
    return same, total


from ..core.safepath import create_new as _create, inside as _inside, safe_component  # noqa: E402


def match(encrypted_dir: str, sources: list[str], out: str, trailer: int | None = None, strip=(),
          max_candidates: int = 5, log=print) -> dict:
    for s in [encrypted_dir] + list(sources):
        if _inside(out, s) or _inside(s, out):
            raise ValueError(f"output {out!r} overlaps input {s!r}; give a separate directory")
    if os.path.exists(out) and os.listdir(out):
        raise ValueError(f"output {out!r} is not empty")
    atts = load_sources(sources)
    log(f"attachments: {len(atts)} ({len({a.sha256 for a in atts})} distinct contents)")
    files = []
    for d, dirs, fs in os.walk(encrypted_dir):
        dirs.sort()
        for f in sorted(fs):
            p = os.path.join(d, f)
            if os.path.isfile(p) and not os.path.islink(p):
                files.append((os.path.relpath(p, encrypted_dir), os.path.getsize(p)))
    inference = dict(method="given")
    if trailer is None:
        trailer, inference = infer_trailer([(os.path.basename(r), s) for r, s in files], atts, strip)
        if trailer is None:
            raise ValueError("could not infer the trailer length (no name matches, no clear size difference); "
                             "give --trailer")
    log(f"trailer: {trailer} bytes ({inference['method']})")
    by_size = defaultdict(list)
    for a in atts:
        by_size[a.size].append(a)
    os.makedirs(out, exist_ok=True)
    rows, counts = [], Counter()
    for rel, size in files:
        name = os.path.basename(rel)
        guesses = name_guesses(name, strip)
        lower = {g.lower() for g in guesses}
        orig = size - trailer
        same_size = by_size.get(orig, []) if orig >= 0 else []
        named = [a for a in same_size if a.name.lower() in lower]
        name_only = [a for a in atts if a.name.lower() in lower and a.size != orig]
        pool, kind = (named, "name+size") if named else (same_size, "size-only")
        distinct = {}
        for a in pool:
            distinct.setdefault(a.sha256, a)
        src = os.path.join(encrypted_dir, rel)
        row = dict(encrypted=rel, encrypted_size=size, original_size=orig, confidence="", restored_as="",
                   restored_sha256="",
                   candidates=len(distinct), same_4k_chunks="", sources=" | ".join(sorted({a.source for a in pool}))[:500])
        if not distinct:
            row["confidence"] = "name only, size differs" if name_only else "no match"
            row["sources"] = " | ".join(sorted({a.source for a in name_only}))[:500]
        elif len(distinct) == 1:
            a = next(iter(distinct.values()))
            data = a.load()
            if hashlib.sha256(data).hexdigest() != a.sha256:
                row["confidence"] = "source changed while reading"
            else:
                same, tot = same_chunks(src, data)
                row["same_4k_chunks"] = f"{same}/{tot}"
                row["confidence"] = kind
                target_name = guesses[[g.lower() for g in guesses].index(a.name.lower())] if kind == "name+size" \
                    else a.name
                folder = "restored" if kind == "name+size" else "size-only"
                # the attachment name comes from the (possibly hostile) mailbox: one safe component
                p = _create(os.path.join(out, folder, os.path.dirname(rel), safe_component(target_name)), data)
                row["restored_as"] = os.path.relpath(p, out)
                row["restored_sha256"] = hashlib.sha256(data).hexdigest()
        else:
            row["confidence"] = f"multiple candidates ({kind})"
            written, shas = [], []
            for k, a in enumerate(sorted(distinct.values(), key=lambda x: (x.name, x.sha256))[:max_candidates]):
                data = a.load()
                p = _create(os.path.join(out, "ambiguous", rel, safe_component(f"candidate-{k + 1} {a.name}")),
                            data)
                written.append(os.path.relpath(p, out))
                shas.append(hashlib.sha256(data).hexdigest())
            row["restored_as"] = " | ".join(written)
            row["restored_sha256"] = " | ".join(shas)
        counts[row["confidence"]] += 1
        rows.append(row)
    with open(os.path.join(out, REPORT), "x", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]) if rows else ["encrypted"])
        w.writeheader()
        w.writerows(rows)
    return dict(files=len(files), attachments=len(atts), trailer=trailer, trailer_inference=inference,
                results=dict(counts), report=os.path.join(out, REPORT))


def cmd_match(a):
    st = match(a.encrypted, a.source, a.output, a.trailer, a.strip or [], a.max_candidates,
               log=lambda *x: print(*x, file=sys.stderr))       # ValueError: one-line error, exit 2
    print(json.dumps(st, indent=2))


def register(sp):
    p = sp.add_parser("match-attachments", help="restore encrypted files from identical e-mail attachments",
                      description="For each file in ENCRYPTED, look for an attachment with the original name "
                                  "and the exact pre-encryption size (encrypted size minus the trailer). "
                                  "Sources are PST/OST files (intact or rebuilt) or `pst export` / pffexport "
                                  "output folders. Writes restored files and match-report.csv to -o.")
    p.add_argument("encrypted", help="folder of encrypted files (read only)")
    p.add_argument("source", nargs="+", help="PST/OST file or export folder (read only)")
    p.add_argument("-o", "--output", required=True, help="new or empty output folder")
    p.add_argument("--trailer", type=int, help="bytes the encryption added (default: inferred)")
    p.add_argument("--strip", action="append", metavar="SUFFIX",
                   help="suffix the ransomware appended to names, e.g. '.locked' (repeatable; trailing "
                        "'.ext' parts are tried anyway)")
    p.add_argument("--max-candidates", type=int, default=5, help="candidates written per ambiguous file")
    p.set_defaults(fn=cmd_match)
