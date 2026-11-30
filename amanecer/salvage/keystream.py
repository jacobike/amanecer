"""Keystream reuse: when every encrypted chunk of a file was XORed with the same keystream (a stream
cipher restarted with the same key and nonce for each chunk), plaintext zeros give the keystream
away: each chunk that encrypted zeros reads as the keystream itself, so the same random-looking
bytes appear several times in the file. research/intermittent-encryption.md describes builds that
do this (one 64-byte keystream for every chunk; one key and IV for every 1 MB chunk).

Method:
  1. find random-looking 64-byte windows (at 16-byte alignment) that occur at least 3 times;
     extend each to the left and right while every occurrence agrees: that is a stretch of the
     keystream, at an unknown offset within the chunk;
  2. place it on the chunks: (a) at the start of each run of random-looking bytes, using the
     offset the occurrences show inside their own runs, or (b) when the occurrences are evenly
     spaced, at every position of that period;
  3. XOR, giving a candidate file.
The candidate is never trusted by itself: the caller re-runs the format salvage on it and keeps
the result only if more content passes the format's CRC-32 checks (ZIP members, PNG chunks).
"""
from __future__ import annotations

from collections import Counter, defaultdict
from functools import reduce
from math import gcd

from .regions import looks_random, random_runs

W = 64


def _repeats(data: bytes, min_count: int = 3, cap: int = 64 << 20):
    seen = defaultdict(list)
    n = min(len(data), cap)
    for p in range(0, n - W + 1, 16):
        w = data[p:p + W]
        seen[w].append(p)
    out = []
    for w, ps in seen.items():
        if len(ps) >= min_count and looks_random(w):
            # drop overlapping hits of the same window
            ps2 = [ps[0]]
            for q in ps[1:]:
                if q >= ps2[-1] + W:
                    ps2.append(q)
            if len(ps2) >= min_count:
                out.append(ps2)
    return out


def _extend(data: bytes, occ):
    a = 0
    while all(o - a - 1 >= 0 for o in occ) and len({data[o - a - 1] for o in occ}) == 1:
        a += 1
    b = W
    while all(o + b < len(data) for o in occ) and len({data[o + b] for o in occ}) == 1:
        b += 1
    return a, b


def candidates(data: bytes, max_candidates: int = 4):
    """Yield (description, candidate bytes)."""
    reps = sorted(_repeats(data), key=len, reverse=True)[:max_candidates]
    if not reps:
        return
    rr = random_runs(data, 16)
    for occ in reps:
        a, b = _extend(data, occ)
        key = data[occ[0] - a:occ[0] + b]
        # (a) align on runs of random-looking bytes
        starts = [s for s, _n in rr]
        deltas = []
        for o in occ:
            r = max((s for s in starts if s <= o - a), default=None)
            if r is not None:
                deltas.append(o - a - r)
        if deltas:
            d = Counter(deltas).most_common(1)[0][0]
            out = bytearray(data)
            for s, n in rr:
                p = s + d
                if d < n:
                    seg = key[:max(0, min(len(key), len(data) - p))]
                    out[p:p + len(seg)] = bytes(x ^ y for x, y in zip(out[p:p + len(seg)], seg))
            yield f"keystream of {len(key)} bytes seen {len(occ)} times, applied at {len(rr)} random runs", bytes(out)
        # (b) evenly spaced occurrences: apply at every period
        if len(occ) >= 3:
            P = reduce(gcd, [occ[i + 1] - occ[i] for i in range(len(occ) - 1)])
            if P >= len(key):
                out = bytearray(data)
                q0 = (occ[0] - a) % P
                for p in range(q0, len(data), P):
                    seg = key[:max(0, min(len(key), len(data) - p))]
                    out[p:p + len(seg)] = bytes(x ^ y for x, y in zip(out[p:p + len(seg)], seg))
                yield f"keystream of {len(key)} bytes seen {len(occ)} times, applied every {P} bytes", bytes(out)
