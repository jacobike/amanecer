"""A FileMap translates offsets inside a (lost) container file to offsets on
the host image. Unmapped file ranges read as zeros and are reported as gaps."""
from __future__ import annotations

import bisect
from dataclasses import dataclass, field


@dataclass(order=True)
class Extent:
    file_offset: int
    length: int
    host_offset: int
    source: str = field(default="", compare=False)   # how this extent was established
    confidence: float = field(default=1.0, compare=False)

    @property
    def file_end(self) -> int:
        return self.file_offset + self.length


class FileMap:
    def __init__(self, image, extents=None, name: str = ""):
        self.image = image
        self.name = name
        self.extents: list[Extent] = []
        for e in extents or []:
            self.add(e)

    def add(self, e: Extent) -> None:
        if e.length <= 0:
            return
        # Refuse overlaps in file space: earlier (higher-priority) extents win.
        for x in self.extents:
            if e.file_offset < x.file_end and x.file_offset < e.file_end:
                if e.file_offset < x.file_offset:
                    self.add(Extent(e.file_offset, x.file_offset - e.file_offset, e.host_offset,
                                    e.source, e.confidence))
                if e.file_end > x.file_end:
                    d = x.file_end - e.file_offset
                    self.add(Extent(x.file_end, e.file_end - x.file_end, e.host_offset + d,
                                    e.source, e.confidence))
                return
        bisect.insort(self.extents, e)

    def locate(self, file_offset: int):
        i = bisect.bisect_right([x.file_offset for x in self.extents], file_offset) - 1
        if i >= 0 and self.extents[i].file_offset <= file_offset < self.extents[i].file_end:
            return self.extents[i]
        return None

    def host_offset(self, file_offset: int) -> int | None:
        e = self.locate(file_offset)
        return None if e is None else e.host_offset + (file_offset - e.file_offset)

    def read(self, file_offset: int, length: int) -> bytes:
        out = bytearray(length)
        pos = file_offset
        while pos < file_offset + length:
            e = self.locate(pos)
            if e is None:
                nxt = [x.file_offset for x in self.extents if x.file_offset > pos]
                pos = min(nxt + [file_offset + length])
                continue
            n = min(e.file_end, file_offset + length) - pos
            if e.host_offset < 0:               # the assembler's "unplaced" placeholder holds no bytes
                pos += n
                continue
            out[pos - file_offset:pos - file_offset + n] = self.image.read(e.host_offset + pos - e.file_offset, n)
            pos += n
        return bytes(out)

    def mapped(self, file_offset: int, length: int) -> int:
        """Bytes of [file_offset, file_offset+length) that are mapped."""
        tot = 0
        for e in self.extents:
            a, b = max(e.file_offset, file_offset), min(e.file_end, file_offset + length)
            tot += max(0, b - a)
        return tot

    def to_json(self):
        return [dict(file_offset=e.file_offset, length=e.length, host_offset=e.host_offset,
                     source=e.source, confidence=round(e.confidence, 3)) for e in self.extents]
