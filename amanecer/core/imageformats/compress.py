"""Block decompressors that AFF4 needs and the standard library lacks: Snappy (raw format, per
google/snappy format_description.txt) and LZ4 block format (per lz4 lz4_Block_format.md).
If the `snappy` or `lz4` Python packages are installed they are used instead; the pure-Python
versions give the same output."""
from __future__ import annotations

from .. import native


SNAPPY_MAX = 1 << 28        # a block stating more is refused (AFF4 chunks are 32 KiB to a few MiB)


def snappy_decompress(src: bytes) -> bytes:
    try:
        import snappy  # type: ignore
        return snappy.uncompress(src)
    except ImportError:
        pass
    nat = native.get()
    if nat is not None:
        return nat.snappy_decompress(src)
    try:
        return _snappy_py(src)
    except IndexError:
        raise ValueError("snappy: truncated input") from None


def _snappy_py(src: bytes) -> bytes:
    pos, n, shift = 0, 0, 0
    while True:                       # preamble: uncompressed length, little-endian varint
        b = src[pos]
        pos += 1
        n |= (b & 0x7F) << shift
        shift += 7
        if b < 0x80:
            break
        if shift > 28:
            raise ValueError("snappy: length preamble too long")
    if n > SNAPPY_MAX:
        raise ValueError("snappy: stated length too large")
    out = bytearray()
    L = len(src)
    while pos < L:
        tag = src[pos]
        pos += 1
        t = tag & 3
        if t == 0:                    # literal
            ln = tag >> 2
            if ln >= 60:
                k = ln - 59
                ln = int.from_bytes(src[pos:pos + k], "little")
                pos += k
            ln += 1
            if pos + ln > L or len(out) + ln > n:
                raise ValueError("snappy: literal runs past the input or the stated length")
            out += src[pos:pos + ln]
            pos += ln
            continue
        if t == 1:
            ln = ((tag >> 2) & 7) + 4
            off = ((tag >> 5) << 8) | src[pos]
            pos += 1
        elif t == 2:
            ln = (tag >> 2) + 1
            off = int.from_bytes(src[pos:pos + 2], "little")
            pos += 2
        else:
            ln = (tag >> 2) + 1
            off = int.from_bytes(src[pos:pos + 4], "little")
            pos += 4
        if off == 0 or off > len(out):
            raise ValueError("snappy: bad copy offset")
        if len(out) + ln > n:
            raise ValueError("snappy: output longer than its stated length")
        start = len(out) - off
        if off >= ln:
            out += out[start:start + ln]
        else:
            for i in range(ln):       # copies may overlap their own output
                out.append(out[start + i])
    if len(out) != n:
        raise ValueError(f"snappy: length {len(out)} != {n}")
    return bytes(out)


def lz4_block_decompress(src: bytes, max_out: int) -> bytes:
    try:
        import lz4.block  # type: ignore
        return lz4.block.decompress(src, uncompressed_size=max_out)
    except ImportError:
        pass
    nat = native.get()
    if nat is not None:
        return nat.lz4_block_decompress(src, max_out)
    try:
        return _lz4_py(src, max_out)
    except IndexError:
        raise ValueError("lz4: truncated input") from None


def _lz4_py(src: bytes, max_out: int) -> bytes:
    if not src:
        raise ValueError("lz4: empty block")      # as LZ4_decompress_safe
    out = bytearray()
    pos, L = 0, len(src)
    while True:                       # a block ends with a literals-only sequence
        tok = src[pos]
        pos += 1
        lit = tok >> 4
        if lit == 15:
            while True:
                b = src[pos]
                pos += 1
                lit += b
                if b != 255:
                    break
        if pos + lit > L or len(out) + lit > max_out:
            raise ValueError("lz4: literal runs past the input or the output")
        out += src[pos:pos + lit]
        pos += lit
        if pos >= L:
            break
        off = src[pos] | (src[pos + 1] << 8)
        pos += 2
        ml = tok & 15
        if ml == 15:
            while True:
                b = src[pos]
                pos += 1
                ml += b
                if b != 255:
                    break
        ml += 4
        if off == 0 or off > len(out):
            raise ValueError("lz4: bad match offset")
        if len(out) + ml > max_out:
            raise ValueError("lz4: output too long")
        start = len(out) - off
        if off >= ml:
            out += out[start:start + ml]
        else:
            for i in range(ml):       # copies may overlap their own output
                out.append(out[start + i])
    return bytes(out)
