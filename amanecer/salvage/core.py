"""`amanecer salvage`: recover what survives in files that were encrypted only in some regions.

For each input:
  1. strip metadata the encrypting software prepended (a known 1024-byte header) and note
     trailer markers (regions.py);
  2. pick the format from the content, or from the extension when the head is encrypted;
  3. run that format's salvage, which keeps only content its own checks verify, and writes a new,
     valid file: ZIP/OOXML/ODF (member CRC-32), PDF (object syntax, Flate streams), PNG (chunk
     CRC-32), JPEG (marker rules), SQLite (b-tree page layout), PST/OST (block and page CRCs, via
     `pst rebuild`), plain text (text plausibility); for SQLite also list the rows the database,
     its rollback journal and its WAL still hold but the current state does not (sqlite_rows.py);
  4. for ZIP and PNG, try keystream-reuse decryption (keystream.py) and keep it only where more
     content passes the CRCs;
  5. report the surviving fraction, the bytes past the format's end (appended metadata) and the
     encryption pattern.
Inputs are only read. Outputs are new files in the output directory.

Prior work: CyberArk White Phoenix (Apache-2.0) salvages intermittently encrypted PDF, Office and
ZIP files.
"""
from __future__ import annotations

import os
import shutil

from ..core.safepath import create_new, inside, open_new, refuse_overlap, safe_component, safe_parts
from ..fs.ntfs import rust_selected
from . import families, images, keystream, pdf, regions, sqlite, sqlite_rows, zipfmt

ZIP_EXT = {"zip", "docx", "xlsx", "pptx", "docm", "xlsm", "pptm", "odt", "ods", "odp", "odg", "epub", "jar", "apk"}
TEXT_EXT = {"txt", "csv", "log", "md", "xml", "json", "html", "htm", "ini", "cfg", "conf", "tsv", "sql", "yaml",
            "yml", "eml", "rtf", "py", "c", "h", "js", "css", "sh", "bat", "ps1"}


def detect(data: bytes, name: str) -> str:
    ext = name.rsplit(".", 1)[-1].lower() if "." in name else ""
    if data[:4] == b"PK\x03\x04" or ext in ZIP_EXT:
        return "zip"
    if data[:5] == b"%PDF-" or ext == "pdf":
        return "pdf"
    if data[:8] == images.PNG_SIG or ext == "png":
        return "png"
    if data[:3] == b"\xff\xd8\xff" or ext in ("jpg", "jpeg", "jfif"):
        return "jpeg"
    if data[:16] == sqlite.HDR or ext in ("sqlite", "sqlite3", "db", "db3"):
        return "sqlite"
    if data[:4] == b"!BDN" or ext in ("pst", "ost"):
        return "pst"
    if ext in TEXT_EXT:
        return "text"
    head = data[:4096]
    if head and regions.is_text_window(head[:256]):
        return "text"
    return "unknown"


def _text_salvage(data: bytes, fill: str):
    dmg = regions.text_damage(data)
    bad = regions.covered(dmg)
    return _render_text(data, dmg, fill, exact=False), dict(
        format="text", damaged_runs=len(dmg), damaged_bytes=bad,
        survived_fraction=round(1 - bad / len(data), 4) if data else 1.0,
        verified_by="text plausibility per 16 bytes (no checksum)", fill=fill)


def _render_text(data: bytes, runs, fill: str, *, exact: bool):
    if rust_selected() and all(0 <= s <= s + n <= len(data) for s, n in runs):
        try:
            from amanecer_engine import salvage_render_text
        except ImportError:
            pass
        else:
            result = salvage_render_text(data, runs, fill, exact)
            if result is not None:
                return result
    out, pos = bytearray(), 0
    description = b"encrypted" if exact else b"unreadable"
    for s, n in runs:
        out += data[pos:s]
        if fill == "marker":
            out += b"\n[amanecer: %d %s bytes at offset %d]\n" % (n, description, s)
        elif fill == "zero":
            out += bytes(min(n, len(data) - s) if exact else n)
        pos = s + n
    out += data[pos:]
    return bytes(out)


def _pst_salvage(data: bytes, out_path: str, log):
    from ..mail.pst import rebuild
    body = data
    cut = len(body) % 512
    f, out_path = open_new(out_path)
    with f:
        f.write(body[:len(body) - cut])
    r = rebuild.rebuild(out_path, crypt=1, log=lambda *a: None)
    return dict(format="pst", trailer_stripped=cut, rebuild=r,
                survived_fraction=None, verified_by="block trailer and page CRCs ([MS-PST] 2.2.2.7-8)",
                note="fraction of messages unknown without the original index; see `pst export`"), out_path


def _exact_text(data: bytes, regs, fill: str):
    return _render_text(data, regions.merge(regs), fill, exact=True)


def salvage_file(path: str, outdir: str, fmt: str = "auto", fill: str = "marker", try_keystream: bool = True,
                 log=print, identify_only: bool = False, rel: str | None = None) -> dict:
    """Salvage one file into outdir. `rel` is its path relative to the input root (mirrored under
    outdir, so same-named files from different folders do not collide); default its basename."""
    with open(path, "rb") as f:
        data = f.read()
    name = os.path.basename(path)
    rep = dict(input=os.path.abspath(path), size=len(data))
    raw_for_id = data
    pre, why = regions.prepended_header(data)
    if pre:
        rep["prepended_header"] = dict(length=pre, meaning=why)
        data = data[pre:]
    markers = regions.trailer_markers(data)
    if markers:
        rep["trailer_markers"] = markers
    known = None
    md = families.medusa_footer(data)
    if md:
        # the footer gives the original size and the interval: the ciphertext blocks are known
        known = [(s, min(n, md["original_size"] - s)) for s, n in md["regions"]]
        rep["footer"] = dict(family_row="Medusa", length=families.MEDUSA_FOOTER,
                             original_size=md["original_size"], interval=md["interval"],
                             confidence=md["confidence"], evidence=md["evidence"])
        rep["known_encrypted_regions"] = known
        data = data[:md["original_size"]]
    kind = detect(data, name) if fmt == "auto" else fmt
    rep["format"] = kind
    parts = safe_parts(rel if rel is not None else name)
    base, ext = os.path.splitext(parts[-1])
    out_path = os.path.join(outdir, *parts[:-1], safe_component(f"{base}.salvaged{ext or ''}"))
    if inside(out_path, path):
        raise ValueError("refusing to overwrite the input")
    out = None
    if kind == "zip":
        out, r = zipfmt.salvage(data)
        if try_keystream and r.get("lost"):
            cands = list(keystream.candidates(data))
            if cands:
                out2, r2 = zipfmt.salvage(data, extra=cands)
                if r2.get("members_intact", 0) > r.get("members_intact", 0):
                    out, r = out2, r2
    elif kind == "png":
        out, r = images.png_salvage(data)
        if try_keystream and r.get("survived_fraction") != 1.0:
            for desc, cand in keystream.candidates(data):
                out2, r2 = images.png_salvage(cand)
                if r2.get("chunks_crc_ok", 0) > r.get("chunks_crc_ok", 0) and \
                        (r2.get("survived_fraction") or 0) >= (r.get("survived_fraction") or 0):
                    out, r = out2, dict(r2, recovered_by_keystream_reuse=desc)
    elif kind == "jpeg":
        out, r = images.jpeg_salvage(data)
    elif kind == "pdf":
        out, r = pdf.salvage(data)
    elif kind == "sqlite":
        out, r = sqlite.salvage(data)
    elif kind == "text" and known is not None:
        out = _exact_text(data, known, fill)
        bad = regions.covered(known)
        r = dict(format="text", survived_fraction=round(1 - bad / len(data), 4),
                 verified_by="ciphertext positions from the footer")
    elif kind == "text":
        out, r = _text_salvage(data, fill)
    elif kind == "pst" and identify_only:
        r = dict(format="pst")
    elif kind == "pst":
        r, out_path = _pst_salvage(data, out_path, log)
        rep["output"] = out_path
    elif known is not None:
        out = _exact_text(data, known, "zero")
        r = dict(format="unknown", survived_fraction=round(1 - regions.covered(known) / len(data), 4),
                 note="encrypted blocks (from the footer) zeroed; everything else kept as is")
    else:
        r = dict(format="unknown", note="no format-specific salvage; damage map only")
    rep.update(r)
    tl, twhy = regions.trailer_length(data, r.get("logical_end"))
    if tl:
        rep["appended_trailer"] = dict(length=tl, meaning=twhy)
    if known is not None:
        rep["pattern"] = regions.classify(known, len(data))
    elif kind in ("text", "sqlite", "pst", "unknown", "pdf"):
        dmg = regions.text_damage(data) if kind == "text" else regions.random_runs(data, 64)
        if kind == "pdf":       # PDF streams are compressed: only report runs outside them
            dmg = [d for d in dmg if d[1] >= 256]
        rep["pattern"] = regions.classify(dmg, len(data) - tl)
    else:
        rep["pattern"] = dict(pattern="not inferable from randomness (compressed content looks random)")
    rep["identified"] = families.identify(raw_for_id, rep["pattern"], rep.get("appended_trailer"))
    if identify_only:
        rep["output"] = None
        return rep
    if out is not None:
        rep["output"] = create_new(out_path, out)
        if kind == "sqlite":
            rep["recovered_rows"] = _sqlite_rows(path, data, pre, os.path.join(outdir, *parts[:-1]), base)
    elif kind != "pst":
        rep["output"] = None
    return rep


def _sqlite_rows(path: str, data: bytes, base: int, folder: str, stem: str) -> dict:
    """Deleted and superseded rows of a SQLite input (with its -journal and -wal files) into
    <stem>.recovered-rows.json and .csv beside the salvaged database."""
    doc, why = sqlite_rows.recover(path, data, base)
    if doc is None:
        return dict(skipped=why)
    text, table = sqlite_rows.render(doc)
    out = {}
    for ext, body in (("json", text), ("csv", table)):
        out[ext] = create_new(os.path.join(folder, safe_component(f"{stem}.recovered-rows.{ext}")), body.encode())
    return dict(rows=doc["summary"]["rows"], states=doc["summary"]["states"], json=out["json"], csv=out["csv"])


def salvage_paths(paths, outdir, **kw):
    """Salvage files and directory trees into outdir, which must not overlap any input. A directory
    input's tree is mirrored under outdir/<its name>/; a file input lands at outdir/<its name>.
    Outputs are created exclusively, never over an existing file."""
    for p in paths:
        if not os.path.exists(p):
            raise FileNotFoundError(p)
    refuse_overlap(outdir, paths)
    os.makedirs(outdir, exist_ok=True)
    out_real = os.path.realpath(outdir)
    reports = []
    for p in paths:
        if os.path.isdir(p):
            top = os.path.basename(os.path.normpath(os.path.abspath(p)))
            for root, dirs, fs in os.walk(p):
                dirs[:] = sorted(d for d in dirs if not inside(os.path.join(root, d), out_real))
                for f in sorted(fs):
                    src = os.path.join(root, f)
                    if os.path.islink(src) or not os.path.isfile(src):
                        continue
                    rel = os.path.join(top, os.path.relpath(src, p))
                    reports.append(salvage_file(src, outdir, rel=rel, **kw))
        else:
            reports.append(salvage_file(p, outdir, **kw))
    return reports


__all__ = ["salvage_file", "salvage_paths", "detect", "shutil"]
