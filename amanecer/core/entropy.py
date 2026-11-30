"""Where bytes look like ciphertext, without knowing a stripe size.

Three cheap tests per 4 KiB chunk:
* the chunk does not compress (deflate level 1 saves under 3%): ciphertext, but equally compressed
  or random content (JPEG, ZIP members, PNG data) — the test cannot tell them apart;
* the chunk is mostly ASCII text but holds a run of three or more control / high bytes: a stripe of
  ciphertext inside text (random bytes form such runs within a few bytes; ASCII text never does);
* a random-looking 256-byte window (most byte values distinct) sits next to text or zeros: a stripe
  that starts or ends inside the chunk.

None proves encryption. The repair marks such ranges *unconfirmed*, so a file there is called
`intact (checksums)` only when its own checksums cover every byte and pass (PNG, ZIP-based formats);
otherwise it is `unconfirmed` (see fs/files.py for every status).
"""
from __future__ import annotations

import math
import re
import zlib
from collections import Counter

from . import native

CHUNK = 4096
_WEIRD = re.compile(rb"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\xff]{3,}")
_PRINT = bytes(range(32, 127)) + b"\t\n\r"
_DEL_PRINT = bytes(c for c in range(256) if c in _PRINT)


def entropy(b: bytes) -> float:
    """Shannon entropy in bits per byte (8.0 for uniform random bytes)."""
    if not b:
        return 0.0
    n = len(b)
    return -sum(c / n * math.log2(c / n) for c in Counter(b).values())


def ciphertext_like(b: bytes) -> bool:
    if not b or b.count(0) == len(b):
        return False
    if len(zlib.compress(b, 1)) >= len(b) * 0.97:
        return True
    nat = native.get()
    if nat is not None:
        return nat.cipher_mixed(b)
    return _mixed_py(b)


def _mixed_py(b: bytes) -> bool:
    ascii_share = 1 - len(b.translate(None, _DEL_PRINT)) / len(b)
    if ascii_share >= 0.9 and _WEIRD.search(b) is not None:
        return True
    # mixed chunks: a random-looking 256-byte window next to text or zeros (a stripe that starts or
    # ends inside this chunk, e.g. over the end of a small text file and its slack)
    kinds = set()
    for k in range(0, len(b), 256):
        w = b[k:k + 256]
        if len(w) < 64:
            continue
        if w.count(0) == len(w):
            kinds.add("zero")
        elif len(set(w)) >= min(120, len(w) * 15 // 32):
            kinds.add("random")
        elif 1 - len(w.translate(None, _DEL_PRINT)) / len(w) >= 0.95:
            kinds.add("text")
    return "random" in kinds and ("text" in kinds or "zero" in kinds)


def flagged(read, lo: int, hi: int, chunk: int = CHUNK):
    """[(offset, length)] of ciphertext-like chunks in [lo, hi), merged. (Compressing chunks on
    worker threads was measured slower: the rest of the test holds the GIL.)"""
    from ..fs.ntfs import rust_selected
    if chunk == CHUNK and 0 <= lo < hi and rust_selected():
        try:
            from amanecer_engine import repair_ciphertext_ranges
        except ImportError:
            pass
        else:
            result = repair_ciphertext_ranges(read, lo, hi)
            if result is not None:
                return result
    out = []
    pos = lo - lo % chunk
    while pos < hi:
        if ciphertext_like(read(pos, chunk)):
            a, b = max(pos, lo), min(pos + chunk, hi)
            if out and out[-1][0] + out[-1][1] == a:
                out[-1] = (out[-1][0], b - out[-1][0])
            else:
                out.append((a, b - a))
        pos += chunk
    return out
