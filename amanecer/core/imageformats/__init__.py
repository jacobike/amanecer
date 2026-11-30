"""Readers for forensic and virtual-disk input images, all pure Python and read-only.

Each reader is a core.image.BaseImage. ChunkedImage below is the shared part for formats that
store the media in fixed-size, independently decodable chunks (EWF, AFF4)."""
from __future__ import annotations

from collections import OrderedDict

from ..image import BaseImage


MAX_CHUNK = 1 << 26                 # 64 MiB: larger chunks only come from a damaged or hostile header


class ChunkedImage(BaseImage):
    """Subclasses set chunk_size and size and implement _chunk(i) -> bytes of chunk i (may be
    short or raise; then the chunk reads as zeros and is recorded in bad_chunks)."""

    chunk_size = 32768
    cache_chunks = 512

    def _init_cache(self):
        self._cache = OrderedDict()
        self.bad_chunks = {}

    def chunk(self, i: int) -> bytes:
        c = self._cache.get(i)
        if c is not None:
            self._cache.move_to_end(i)
            return c
        try:
            c = self._chunk(i)
        except Exception as e:      # a damaged chunk must not stop the whole read
            self.bad_chunks[i] = str(e) or type(e).__name__
            c = b""
        want = min(self.chunk_size, self.size - i * self.chunk_size)
        if len(c) < want:
            self.bad_chunks.setdefault(i, f"short chunk ({len(c)} of {want} bytes)")
            c = bytes(c) + bytes(want - len(c))
        c = bytes(c[:want])
        self._cache[i] = c
        if len(self._cache) > self.cache_chunks:
            self._cache.popitem(last=False)
        return c

    def _read(self, offset: int, length: int) -> bytes:
        cs, out = self.chunk_size, []
        pos, end = offset, offset + length
        while pos < end:
            i, w = divmod(pos, cs)
            c = self.chunk(i)
            k = min(end - pos, cs - w)
            out.append(c[w:w + k])
            pos += k
        return b"".join(out)

    def iter_chunks(self):
        for i in range(-(-self.size // self.chunk_size)):
            yield i, self.chunk(i)
