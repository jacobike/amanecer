"""PDF: keep every object that is still well formed, and write a new file with a new xref.

An object "N G obj ... endobj" is kept when
  * its dictionary/value part is plain PDF syntax (no run of random-looking bytes, balanced
    << >> and [ ], no stray binary), and
  * its stream, if any, has exactly /Length bytes before "endstream" and, if FlateDecode is its
    only filter, inflates completely (zlib's Adler-32 checks the content). Streams with other
    filters (DCTDecode images, ...) are kept when their length and framing are right; the report
    lists them as "framing-checked" rather than verified.
The newest copy of each object number wins (incremental updates). If the document catalog or
the page tree root was lost, a new one is made from the surviving /Type /Page objects, reusing
the lost object's number so the pages' /Parent references stay valid.
"""
from __future__ import annotations

import re
import zlib

from ..fs.ntfs import rust_selected
from .regions import looks_random

OBJ = re.compile(rb"(?<![0-9])(\d{1,10})\s+(\d{1,5})\s+obj\b")
STREAM = re.compile(rb"stream\r?\n")
CONTENTS = re.compile(rb"/Contents\s*(\[[^\]]*\]|\d+\s+\d+\s+R)")


def _syntax_ok(b: bytes) -> bool:
    if not b.strip():
        return True
    for i in range(0, len(b), 64):
        if looks_random(b[i:i + 64]):
            return False
    high = sum(1 for x in b if x >= 0x80 or (x < 32 and x not in (9, 10, 12, 13, 0)))
    if high > max(4, len(b) // 50):
        # literal strings may hold binary; allow only inside (...) — approximate: refuse heavy binary
        return False
    s = re.sub(rb"\((?:[^()\\]|\\.)*\)", b"()", b)
    return s.count(b"<<") == s.count(b">>") and s.count(b"[") == s.count(b"]")


def _length(dict_part: bytes, objs: dict):
    m = re.search(rb"/Length\s+(\d+)(\s+(\d+)\s+R)?", dict_part)
    if not m:
        return None
    if m.group(2):
        ref = objs.get(int(m.group(1)))
        if ref is None:
            return None
        mm = re.match(rb"\s*(\d+)\s*$", ref[0])
        return int(mm.group(1)) if mm else None
    return int(m.group(1))


def _inflates(content: bytes) -> bool:
    try:
        decoder = zlib.decompressobj()
        decoder.decompress(content)
        return decoder.eof
    except zlib.error:
        return False


def _python_objects(data: bytes):
    hits = list(OBJ.finditer(data))
    raw = []
    for k, m in enumerate(hits):
        start = m.start()
        nxt = hits[k + 1].start() if k + 1 < len(hits) else len(data)
        body_start = m.end()
        e = data.find(b"endobj", body_start, nxt + 6 if k + 1 < len(hits) else len(data))
        if e < 0:
            raw.append((int(m.group(1)), int(m.group(2)), start, None, None, None))
            continue
        body = data[body_start:e]
        sm = STREAM.search(body)
        if sm and body.rstrip().endswith(b"endstream"):
            raw.append((int(m.group(1)), int(m.group(2)), start, body[:sm.start()], body[sm.end():], e + 6))
        else:
            raw.append((int(m.group(1)), int(m.group(2)), start, body, None, e + 6))
    plain = {n: (d, None) for n, g, s, d, st, e in raw if d is not None and st is None}
    kept, why_lost, checked_only = {}, {}, []
    for n, g, start, d, st, end in raw:
        if d is None:
            why_lost[n] = "no endobj"
            continue
        if not _syntax_ok(d):
            why_lost[n] = "object syntax damaged"
            continue
        if st is not None:
            L = _length(d, plain)
            content = st[:-len(b"endstream")].rstrip(b"\r\n") if L is None else st[:L]
            if L is not None and not st[L:].lstrip(b"\r\n").startswith(b"endstream"):
                why_lost[n] = "stream length does not match"
                continue
            filt = re.findall(rb"/(\w+Decode)", d)
            if filt == [b"FlateDecode"]:
                if not _inflates(content):
                    why_lost[n] = "stream does not inflate"
                    continue
            elif filt:
                checked_only.append(n)
            elif any(looks_random(content[i:i + 64]) for i in range(0, len(content), 64)):
                why_lost[n] = "unfiltered stream holds random bytes"
                continue
            kept[n] = (g, d, content)
        else:
            kept[n] = (g, d, None)
        why_lost.pop(n, None)
    return len(raw), {n for n, *_r in raw}, kept, why_lost, checked_only


def _validated_objects(data: bytes):
    if rust_selected():
        try:
            from amanecer_engine import salvage_pdf_objects
        except ImportError:
            pass
        else:
            objects = salvage_pdf_objects(data, looks_random)
            if objects is not None:
                return objects
    return _python_objects(data)


def salvage(data: bytes):
    count, numbers, kept, why_lost, checked_only = _validated_objects(data)
    # catalog and page tree
    def find_type(t):
        return [n for n, (_g, d, _c) in kept.items() if re.search(rb"/Type\s*/" + t + rb"\b", d)]
    notes = []
    catalogs = find_type(b"Catalog")
    pages = find_type(b"Page")
    root = catalogs[-1] if catalogs else None
    pages_root = None
    if root is not None:
        m = re.search(rb"/Pages\s+(\d+)\s+\d+\s+R", kept[root][1])
        pages_root = int(m.group(1)) if m else None
    parents = {}
    for p in pages:
        m = re.search(rb"/Parent\s+(\d+)\s+\d+\s+R", kept[p][1])
        if m:
            parents.setdefault(int(m.group(1)), []).append(p)
    nxt = max(max(kept, default=0), max(numbers, default=0)) + 1
    if pages_root is None or pages_root not in kept:
        if parents:
            # rebuild the page tree under the lost node most pages point to
            pr = pages_root if pages_root in parents else max(parents, key=lambda k: len(parents[k]))
            kids = sorted(set(sum(parents.values(), [])))
            for p in kids:     # every page now hangs off the new root
                g, d, c = kept[p]
                kept[p] = (g, re.sub(rb"/Parent\s+\d+\s+\d+\s+R", b"/Parent %d 0 R" % pr, d), c)
            kept[pr] = (0, b"<< /Type /Pages /Kids [" + b" ".join(b"%d 0 R" % k for k in kids) +
                        b"] /Count %d >>" % len(kids), None)
            notes.append(f"page tree root {pr} rebuilt from {len(kids)} surviving pages")
            pages_root = pr
        elif pages:
            pr = nxt
            nxt += 1
            kept[pr] = (0, b"<< /Type /Pages /Kids [" + b" ".join(b"%d 0 R" % k for k in pages) +
                        b"] /Count %d >>" % len(pages), None)
            pages_root = pr
            notes.append("page tree rebuilt")
    # pages whose content stream was lost: never present them as recovered. Their /Contents is
    # replaced by a visible notice, and they are listed as placeholders (not counted as content).
    placeholders = []
    # new objects must not reuse the number of a lost object that something still refers to
    refd = [int(x) for _g, d, _c in kept.values()
            for x in re.findall(rb"(?<![0-9])(\d{1,7})\s+\d{1,5}\s+R\b", d)]
    nxt = max([nxt - 1] + refd) + 1
    # a surviving page tree node may list pages that were lost: put a placeholder page at the lost
    # object's number, so page numbering survives and no reader shows a blank page as a real one
    page_nodes = find_type(b"Pages")
    lost_pages = []
    for t in page_nodes:
        km = re.search(rb"/Kids\s*\[([^\]]*)\]", kept[t][1])
        for k in (int(x) for x in re.findall(rb"(\d+)\s+\d+\s+R", km.group(1) if km else b"")):
            if k not in kept:
                kept[k] = (0, b"<< /Type /Page /Parent %d 0 R /MediaBox [0 0 612 792] /Contents 0 0 R >>" % t, None)
                pages.append(k)
                lost_pages.append(k)
    def leaves(t, depth=0):
        g, d, c = kept[t]
        if not re.search(rb"/Type\s*/Pages\b", d) or depth > 32:
            return 1
        km = re.search(rb"/Kids\s*\[([^\]]*)\]", d)
        kids = [int(x) for x in re.findall(rb"(\d+)\s+\d+\s+R", km.group(1) if km else b"")]
        return sum(leaves(k, depth + 1) for k in kids if k in kept)
    for t in page_nodes:
        g, d, c = kept[t]
        kept[t] = (g, re.sub(rb"/Count\s+\d+", b"/Count %d" % leaves(t), d), c)
    for p in sorted(pages):
        g, d, c = kept[p]
        cm = CONTENTS.search(d)
        if cm is None:                          # no /Contents: the page was blank in the original
            continue
        refs = [int(x) for x in re.findall(rb"(\d+)\s+\d+\s+R", cm.group(1))]
        if refs and all(r in kept and kept[r][2] is not None for r in refs):
            continue
        cs, font = nxt, nxt + 1
        nxt += 2
        msg = b"amanecer salvage: PLACEHOLDER - %s (object %d) was lost" % (
            b"this page" if p in lost_pages else b"the content of this page", p)
        kept[cs] = (0, b"<< /Length 0 >>", b"BT /F1 14 Tf 40 700 Td (" + msg + b") Tj ET")
        kept[font] = (0, b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>", None)
        d = CONTENTS.sub(b"", d)
        d = re.sub(rb"/Resources\s*(\d+\s+\d+\s+R|<<(?:[^<>]|<<[^<>]*>>)*>>)", b"", d)
        d = d.rstrip()
        d = d[:-2] if d.endswith(b">>") else d
        d += b" /Contents %d 0 R /Resources << /Font << /F1 %d 0 R >> >> /AmanecerPlaceholder true >>" % (cs, font)
        kept[p] = (g, d, c)
        placeholders.append(p)
    if root is None:
        if pages_root is None:
            return None, dict(format="pdf", objects_found=count, objects_kept=len(kept),
                              reason="no catalog and no page survived", survived_fraction=round(len(kept) / max(1, count), 4))
        root = nxt
        kept[root] = (0, b"<< /Type /Catalog /Pages %d 0 R >>" % pages_root, None)
        notes.append("document catalog rebuilt")
    m = re.match(rb"%PDF-(\d\.\d)", data[:16])
    out = bytearray(b"%PDF-" + (m.group(1) if m else b"1.7") + b"\n%\xe2\xe3\xcf\xd3\n")
    offs = {}
    for n in sorted(kept):
        g, d, c = kept[n]
        offs[n] = (len(out), g)
        out += b"%d %d obj\n" % (n, g)
        if c is None:
            out += d.strip() + b"\nendobj\n"
        else:
            d2 = re.sub(rb"/Length\s+\d+(\s+\d+\s+R)?", b"/Length %d" % len(c), d.strip())
            out += d2 + b"\nstream\n" + c + b"\nendstream\nendobj\n"
    size = max(offs) + 1
    x = len(out)
    out += b"xref\n0 %d\n0000000000 65535 f \n" % size
    for n in range(1, size):
        if n in offs:
            out += b"%010d %05d n \n" % offs[n]
        else:
            out += b"0000000000 00000 f \n"
    info = re.search(rb"/Info\s+(\d+)\s+\d+\s+R", data)
    tr = b"<< /Size %d /Root %d 0 R" % (size, root)
    if info and int(info.group(1)) in kept:
        tr += b" /Info %s 0 R" % info.group(1)
    out += b"trailer\n" + tr + b" >>\nstartxref\n%d\n%%%%EOF\n" % x
    eof = data.rfind(b"%%EOF")
    rep = dict(format="pdf", objects_found=len(numbers), objects_kept=len(kept),
               lost={str(k): v for k, v in sorted(why_lost.items())}, framing_checked_only=checked_only,
               pages_kept=len(pages), pages_with_content=len(pages) - len(placeholders),
               pages_lost_listed_in_page_tree=len(lost_pages),
               pages_placeholder=len(placeholders), placeholder_page_objects=placeholders,
               placeholder_note="pages whose content stream was lost; kept so page numbering survives, "
                                "drawn with a visible notice and marked /AmanecerPlaceholder; not recovered content"
               if placeholders else None, notes=notes,
               survived_fraction=round(len(numbers.intersection(kept).difference(placeholders)) /
                                       max(1, len(numbers)), 4),
               verified_by="object syntax; FlateDecode streams by zlib's Adler-32",
               logical_end=eof + 5 + (1 if data[eof + 5:eof + 6] == b"\n" else 0) if eof >= 0 else None)
    return bytes(out), rep
