"""Where a partly encrypted file is unreadable, and what the encryption pattern looks like.

Two kinds of evidence, used together:
  * structure: each format's own checks (ZIP member CRC-32, PNG chunk CRC-32, SQLite page
    layout, PDF object syntax, JPEG marker rules) say which bytes are verified. This is the only
    evidence that can call bytes good. See the per-format modules.
  * randomness: ciphertext looks like uniform random bytes. In text and other low-entropy content
    a run of random-looking bytes marks ciphertext. Compressed data (deflate, JPEG scans, ZIP
    members) also looks random, so randomness alone never marks bytes as encrypted in those; it
    only describes the pattern once the structure checks have found the damage.

`classify` names the layout of the damaged runs with the pattern classes of
research/intermittent-encryption.md: full, head-only, head-percent, fixed stripe, head + stripe,
percent-spread, fixed count at computed offsets, size-tiered skip, growing gap, random/irregular.
"""
from __future__ import annotations

import math
import struct
from collections import Counter

from ..core import native
from ..core.entropy import entropy
from ..fs.ntfs import rust_selected

TEXT_BYTES = frozenset([9, 10, 13] + list(range(32, 127)))


def looks_random(b: bytes) -> bool:
    """True for a window that is plausibly uniform random (ciphertext or compressed data)."""
    n = len(b)
    if n < 16:
        return False
    distinct = len(set(b))
    # expected distinct values among n uniform bytes: 256 * (1 - (255/256)^n)
    expect = 256 * (1 - (255 / 256) ** n)
    return distinct >= 0.80 * expect and entropy(b) >= min(7.0, 0.85 * math.log2(n))


def is_text_window(b: bytes) -> bool:
    """Plain text: every byte is printable ASCII or whitespace, or the window is valid UTF-8 (a
    multi-byte character cut at either edge is allowed). Random bytes pass with probability about
    0.37 per byte, so an 8-byte window of ciphertext passes about 3 times in 10,000."""
    if not b:
        return True
    if all(x in TEXT_BYTES for x in b):
        return True
    lo = 0
    while lo < min(3, len(b)) and 0x80 <= b[lo] <= 0xBF:      # tail of a character cut at the start
        lo += 1
    hi = len(b)
    for k in range(1, min(4, len(b) - lo) + 1):             # head of a character cut at the end
        c = b[hi - k]
        if c >= 0xC0:
            need = 2 if c < 0xE0 else 3 if c < 0xF0 else 4
            if k < need:
                hi -= k
            break
        if c < 0x80:
            break
    try:
        t = b[lo:hi].decode("utf-8")
    except UnicodeDecodeError:
        return False
    return all(c.isprintable() or c in "\t\r\n" for c in t)


def runs(flags, gran: int, size: int):
    """[(start, length)] of consecutive True windows."""
    out, start = [], None
    for i, f in enumerate(flags):
        if f and start is None:
            start = i
        elif not f and start is not None:
            out.append((start * gran, min(size, i * gran) - start * gran))
            start = None
    if start is not None:
        out.append((start * gran, size - start * gran))
    return out


def text_damage(data: bytes, gran: int = 8, slack: int = 8):
    """Runs of a text file that are not text (ciphertext), at `gran`-byte resolution; runs closer
    than `slack` bytes are merged (a few random bytes can look like text by chance)."""
    if rust_selected() and 0 < gran <= len(data) and slack >= 0:
        try:
            from amanecer_engine import salvage_text_damage
        except ImportError:
            pass
        else:
            return salvage_text_damage(data, gran, min(slack, len(data)),
                                       lambda offset, length: _text_at(data, offset, length))
    nat = native.get()
    if nat is not None and gran > 0:
        # 1 text, 0 not, 2: valid UTF-8 with non-ASCII characters, judged here by Python
        flags = [v == 0 or (v == 2 and not _text_at(data, k * gran, gran))
                 for k, v in enumerate(nat.text_flags(data, gran))]
    else:
        flags = [not _text_at(data, i, gran) for i in range(0, len(data), gran)]
    rs = merge(runs(flags, gran, len(data)), slack)
    # inside a long ciphertext run, a short window can pass as text by chance (about 3 in 10,000):
    # close gaps of up to 64 bytes between runs that are each much longer than the gap
    out = []
    for s, n in rs:
        if out:
            ps, pn = out[-1]
            g = s - (ps + pn)
            if g <= 64 and pn >= 16 * g and n >= 16 * g:
                out[-1] = (ps, s + n - ps)
                continue
        out.append((s, n))
    return out


def _text_at(data: bytes, i: int, gran: int) -> bool:
    """is_text_window for data[i:i+gran], letting a UTF-8 character that straddles the window edge
    be completed from the neighbouring bytes (but never skipping bytes inside the window)."""
    w = data[i:i + gran]
    if all(x in TEXT_BYTES for x in w):
        return True
    lo = i
    while lo > max(0, i - 3) and 0x80 <= data[lo] <= 0xBF:
        lo -= 1
    if 0x80 <= data[lo] <= 0xBF:
        return False
    hi = min(len(data), i + gran)
    while hi < min(len(data), i + gran + 3) and 0x80 <= data[hi] <= 0xBF:
        hi += 1
    try:
        t = data[lo:hi].decode("utf-8")
    except UnicodeDecodeError:
        return False
    return all(c.isprintable() or c in "\t\r\n" for c in t)


def random_runs(data: bytes, gran: int = 64):
    nat = native.get()
    if nat is not None and gran > 0:
        def th(n):
            if n < 16:
                return (1e300, 1e300)
            return 0.80 * (256 * (1 - (255 / 256) ** n)), min(7.0, 0.85 * math.log2(n))
        # 2: entropy within 1e-9 of the threshold, decided by the Python version
        flags = [v == 1 or (v == 2 and looks_random(data[k * gran:(k + 1) * gran]))
                 for k, v in enumerate(nat.random_flags(data, gran, th(gran), th(len(data) % gran or gran)))]
    else:
        flags = [looks_random(data[i:i + gran]) for i in range(0, len(data), gran)]
    return runs(flags, gran, len(data))


def merge(rs, slack: int = 0):
    out = []
    for s, n in sorted(rs):
        if out and s <= out[-1][0] + out[-1][1] + slack:
            ps, pn = out[-1]
            out[-1] = (ps, max(ps + pn, s + n) - ps)
        else:
            out.append((s, n))
    return out


def invert(rs, size: int):
    out, pos = [], 0
    for s, n in merge(rs):
        if s > pos:
            out.append((pos, s - pos))
        pos = max(pos, s + n)
    if pos < size:
        out.append((pos, size - pos))
    return out


def covered(rs) -> int:
    return sum(n for _s, n in merge(rs))


def _near(a, b, tol):
    return abs(a - b) <= tol


def classify(rs, size: int, tol: int | None = None) -> dict:
    """Name the encryption layout from the damaged runs `rs` of a file of `size` bytes."""
    rs = merge(rs)
    enc = covered(rs)
    frac = enc / size if size else 0.0
    base = dict(encrypted_bytes=enc, encrypted_fraction=round(frac, 4), runs=len(rs))
    if not rs:
        return dict(pattern="none", **base)
    if frac >= 0.98:
        return dict(pattern="full", **base)
    tol = tol if tol is not None else max(64, size // 500)
    if len(rs) == 1:
        s, n = rs[0]
        if s <= tol:
            p = "head-percent" if 0.05 <= frac and _near(round(frac * 20) / 20, frac, 0.02) else "head-only"
            return dict(pattern=p, head=n, **base)
        return dict(pattern="single-region", start=s, length=n, **base)
    L1 = Counter(n for _s, n in rs[1:]).most_common(1)[0][0]
    head = rs[0][1] if rs[0][0] <= tol and rs[0][1] > L1 + tol and len(rs) > 2 else 0
    body = rs[1:] if head else rs
    lens = [n for _s, n in body]
    gaps = [body[i + 1][0] - (body[i][0] + body[i][1]) for i in range(len(body) - 1)]
    L = Counter(lens).most_common(1)[0][0]
    same_len = sum(1 for x in lens if _near(x, L, tol)) >= max(2, int(0.8 * len(lens)))
    if gaps and same_len:
        G = Counter(gaps).most_common(1)[0][0]
        same_gap = sum(1 for g in gaps if _near(g, G, tol)) >= max(1, int(0.8 * len(gaps)))
        steps = [gaps[i + 1] - gaps[i] for i in range(len(gaps) - 1)]
        if len(gaps) >= 3 and not same_gap and all(st > 0 for st in steps):
            d = Counter(steps).most_common(1)[0][0]
            if sum(1 for st in steps if _near(st, d, tol)) >= 0.7 * len(steps):
                return dict(pattern="growing-gap", chunk=L, first_gap=gaps[0], gap_step=d, head=head, **base)
        if same_gap:
            period = L + G
            starts = [s for s, _n in body]
            if len(body) <= 6 and len(body) >= 2:
                # fixed count at computed offsets: starts at floor(size / div) * i
                div = len(body)
                if all(_near(s, (size // div) * i, tol) for i, s in enumerate(starts)):
                    return dict(pattern="fixed-count", chunks=len(body), chunk=L, divisor=div, head=head, **base)
            nblocks = size / period if period else 0
            if 5 <= nblocks <= 200 and _near(round(nblocks) * period, size, tol) and head == 0:
                return dict(pattern="percent-spread", blocks=round(nblocks), block=period,
                            percent=round(100 * L / period, 1), **base)
            name = "head+stripe" if head else "fixed-stripe"
            if G >= 8 * L and G >= (1 << 20) // 4:
                name = "size-tiered-skip" if not head else "head+size-tiered-skip"
            return dict(pattern=name, chunk=L, skip=G, head=head, **base)
    return dict(pattern="irregular", head=head, **base)


# ---- metadata appended or prepended by encrypting software -----------------------------------
# Markers and sizes from research/intermittent-encryption.md (the summary table). A marker only
# identifies the layout; the bytes are never trusted as file content.
TRAILER_MARKERS = [
    (b"~~!!~~!", "trailer magic '~~!!~~!' (percent-mode family, table row 'Cactus')"),
    (b"LYNX", "trailer tag 'LYNX' in a 116-byte footer (table row 'Lynx')"),
    (b"HERMES", "footer marker 'HERMES' (table row 'Ryuk')"),
    (struct.pack("<I", 0x02010201), "footer marker 0x02010201 (table row 'Mallox v12')"),
]
HEADER_MARKERS = [(b"FIDEL.CA", 1024, "prepended 1024-byte header 'FIDEL.CA' (table row 'Cuba')")]
FOOTER_SIZES = {58: "58-byte footer (table row 'RansomHub')", 0x40C: "0x40C-byte footer (table row 'Rhysida')",
                0x86: "0x86-byte key footer (table row 'LockBit 3.0')", 116: "116-byte footer ('Lynx')",
                144: "144-byte footer ('DarkSide')", 132: "132-byte footer ('BlackMatter')"}


def prepended_header(data: bytes):
    for m, n, why in HEADER_MARKERS:
        if data[:len(m)] == m and len(data) > n:
            return n, why
    return 0, None


def trailer_markers(data: bytes, window: int = 0x1000):
    tail = data[-window:]
    out = []
    for m, why in TRAILER_MARKERS:
        i = tail.rfind(m)
        if i >= 0:
            out.append(dict(marker=m.hex(), offset=len(data) - len(tail) + i, meaning=why))
    return out


def trailer_length(data: bytes, logical_end: int | None):
    """Bytes after the format's own end (logical_end) are appended metadata. Returns
    (length, description)."""
    if logical_end is None or logical_end >= len(data):
        return 0, None
    n = len(data) - logical_end
    why = FOOTER_SIZES.get(n, f"{n} bytes after the format's end")
    return n, why
