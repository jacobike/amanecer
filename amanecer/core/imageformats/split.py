"""Split raw images: NAME.001, NAME.002, ... (also NAME.000 first, and NAME.aa, NAME.ab, ... as
written by `split`). Segments are concatenated in order; each may have any size."""
from __future__ import annotations

import bisect
import glob
import os
import re

from ..image import BaseImage, RawImage


def segment_files(path: str) -> list[str]:
    base, ext = os.path.splitext(path)
    e = ext[1:]
    if re.fullmatch(r"\d{3,}", e):
        found = {}
        for p in glob.glob(glob.escape(base) + "." + "[0-9]" * len(e)):
            found[int(os.path.splitext(p)[1][1:])] = p
        start, out = int(e), []
        while start in found:
            out.append(found[start])
            start += 1
        return out
    if re.fullmatch(r"[a-z]{2}", e):
        out, k = [], 0
        while True:
            name = base + "." + chr(97 + k // 26) + chr(97 + k % 26)
            if not os.path.exists(name):
                return out
            out.append(name)
            k += 1
    return [path]


def is_split(path: str) -> bool:
    e = os.path.splitext(path)[1][1:]
    if not (re.fullmatch(r"0*[01]", e) and len(e) >= 3) and e != "aa":
        return False
    return len(segment_files(path)) > 1


class SplitImage(BaseImage):
    def __init__(self, path: str):
        self.path, self.notes = path, []
        self.segments = segment_files(path)
        self._parts = [RawImage(p) for p in self.segments]
        self._starts, pos = [], 0
        for p in self._parts:
            self._starts.append(pos)
            pos += p.size
        self.size = pos
        self.kind = f"split raw ({len(self.segments)} segments)"

    def _read(self, offset: int, length: int) -> bytes:
        out, pos, end = [], offset, offset + length
        while pos < end:
            i = bisect.bisect_right(self._starts, pos) - 1
            p, s = self._parts[i], self._starts[i]
            k = min(end - pos, s + p.size - pos)
            if k <= 0:
                break
            out.append(p._read(pos - s, k))
            pos += k
        return b"".join(out)

    def info(self):
        return dict(kind=self.kind, path=self.path, size=self.size, segments=self.segments)

    def close(self):
        for p in self._parts:
            p.close()
