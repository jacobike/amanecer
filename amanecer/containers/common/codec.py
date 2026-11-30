"""Decompression of compressed blocks (qcow2 clusters, stream-optimized VMDK grains).

Codecs: "zlib" (RFC 1950), "deflate" (raw RFC 1951, qcow2 compression type 0), "zstd" (qcow2
compression type 1; needs Python 3.14's compression.zstd or the zstandard package) and
"vmdk-grain" (a VMDK grain marker's Size field, then a zlib stream).

`inflate` never raises. It returns None unless the bytes hold a *complete* stream of that codec:
the stream must reach its end (and, for zlib, its Adler-32 must match). Garbage after a fragment
boundary often decodes for a while, so a stream that merely produced enough output is not
accepted. That is what makes a compressed block usable as placement evidence.
"""
from __future__ import annotations

import zlib


def _zstd():
    try:
        from compression import zstd           # Python 3.14+

        def dec(b, n):
            d = zstd.ZstdDecompressor()
            out = d.decompress(b, max_length=n + 1)
            return (out, d.unused_data) if d.eof else None
        return dec
    except ImportError:
        pass
    try:
        import zstandard                         # type: ignore

        def dec(b, n):
            d = zstandard.ZstdDecompressor().decompressobj()
            out = d.decompress(b)
            return (out, d.unused_data) if d.eof else None
        return dec
    except ImportError:
        return None


_ZSTD = _zstd()
HAVE_ZSTD = _ZSTD is not None


def _native_inflater():
    from ...fs.ntfs import rust_selected
    if rust_selected():
        try:
            from amanecer_engine import inflate_container
            return inflate_container
        except ImportError:
            pass
    return None


def can_decode_zstd() -> bool:
    return HAVE_ZSTD or _native_inflater() is not None


def _zstd_frames(data: bytes, out_len: int) -> bytes | None:
    if _ZSTD is None:
        return None
    frames, size = [], 0
    while True:
        got = _ZSTD(data, out_len - size)
        if got is None:
            return None
        chunk, remaining = got
        frames.append(chunk)
        size += len(chunk)
        magic = int.from_bytes(remaining[:4], "little")
        # qcow2 can store multiple frames. The descriptor rounds to a sector,
        # so the next bytes may also be padding or an adjacent compressed cluster.
        if size >= out_len or (magic != 0xFD2FB528 and magic & 0xFFFFFFF0 != 0x184D2A50):
            return b"".join(frames)
        if len(remaining) >= len(data):
            return None
        data = remaining


def inflate(data: bytes, codec: str, out_len: int, exact: bool = False) -> bytes | None:
    """Decompress `data` (trailing bytes after the stream are ignored) to at most out_len bytes.
    None if it is not one complete stream, if it would produce more than out_len bytes, or (with
    exact) if it does not produce exactly out_len bytes."""
    native = _native_inflater()
    if native is not None and 0 <= out_len <= 32 << 20:
        try:
            return native(data, codec, out_len, exact)
        except (TypeError, OverflowError):
            pass
    if codec == "vmdk-grain":
        if len(data) < 6:
            return None
        n = int.from_bytes(data[:4], "little")
        if not 0 < n <= len(data) - 4:
            return None
        data, codec = data[4:4 + n], "zlib"
    try:
        if codec in ("zlib", "deflate"):
            d = zlib.decompressobj(15 if codec == "zlib" else -15)
            out = d.decompress(data, out_len + 1)
            if not d.eof:
                return None
        elif codec == "zstd":
            out = _zstd_frames(data, out_len)
            if out is None:
                return None
        else:
            return None
    except Exception:
        return None
    if len(out) > out_len or (exact and len(out) != out_len):
        return None
    return out
