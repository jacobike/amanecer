"""Read-only access to disk images. Reads past the end return zeros.

`Image(path)` opens any supported input transparently and returns an object with
`size`, `read(offset, n)`, `find_all(needle, align, start, end)` and `close()`:

  raw / dd            a plain file (memory-mapped)
  split raw           NAME.001, NAME.002, ... (give the first segment)
  EWF  .E01/.Ex01     Expert Witness Format v1 and v2, all segments (core/imageformats/ewf.py)
  AFF4                aff4:ImageStream / aff4:Map in a ZIP volume (core/imageformats/aff4.py)
  VMDK / VHD / VHDX   a virtual disk used as the *input* image (also qcow2 and VDI): its guest disk
  qcow2 / VDI         is read through the container's own block table (core/imageformats/vdisk.py)

`Image(path, fmt)` forces a format ("raw", "split", "ewf", "aff4", "vdisk"); "auto" detects it from
the file's own signature. Every command that takes an image goes through here.
"""
from __future__ import annotations

import mmap
import os


class BaseImage:
    """Generic parts of a read-only image: subclasses implement `_read(offset, n)` for
    0 <= offset < size and set `size`, `path`, `kind`."""

    kind = "raw"
    path = ""
    size = 0
    notes: list = []

    def _read(self, offset: int, length: int) -> bytes:
        raise NotImplementedError

    def read(self, offset: int, length: int) -> bytes:
        if length <= 0:
            return b""
        if offset < 0:
            return bytes(length)
        end = min(offset + length, self.size)
        data = self._read(offset, end - offset) if offset < self.size else b""
        if len(data) < length:
            data = bytes(data) + bytes(length - len(data))
        return bytes(data)

    def find_all(self, needle: bytes, align: int = 1, start: int = 0, end: int | None = None,
                 window: int = 16 << 20):
        """Yield offsets of `needle` (optionally only at `align`-aligned offsets), scanning in
        windows that overlap by len(needle) - 1."""
        end = self.size if end is None else min(end, self.size)
        pos, k = start, len(needle)
        while pos < end:
            n = min(window, end - pos)
            buf = self.read(pos, n + k - 1)[:max(0, min(n + k - 1, end - pos))]
            i = buf.find(needle)
            while 0 <= i < n:
                if (pos + i) % align == 0:
                    yield pos + i
                i = buf.find(needle, i + 1)
            pos += n

    def info(self) -> dict:
        return dict(kind=self.kind, path=self.path, size=self.size)

    def verify(self, log=print) -> dict:
        return dict(kind=self.kind, verified=None, reason="this format carries no stored hash")

    def close(self):
        pass

    def __enter__(self):
        return self

    def __exit__(self, *a):
        self.close()


def _device_size(fd: int) -> int:
    """Size in bytes of an open block or character device: seek to its end, else ask the driver
    (macOS DKIOCGETBLOCKSIZE x DKIOCGETBLOCKCOUNT, Linux BLKGETSIZE64). 0 if neither works."""
    try:
        n = os.lseek(fd, 0, os.SEEK_END)
        os.lseek(fd, 0, os.SEEK_SET)
        if n > 0:
            return n
    except OSError:
        pass
    import struct
    import sys
    try:
        import fcntl
        if sys.platform == "darwin":
            bs = struct.unpack("I", fcntl.ioctl(fd, 0x40046418, b"\0" * 4))[0]
            nb = struct.unpack("Q", fcntl.ioctl(fd, 0x40086419, b"\0" * 8))[0]
            return bs * nb
        if sys.platform.startswith("linux"):
            return struct.unpack("Q", fcntl.ioctl(fd, 0x80081272, b"\0" * 8))[0]
    except (OSError, ImportError, struct.error):
        pass
    return 0


class RawImage(BaseImage):
    kind = "raw"

    def __init__(self, path: str):
        import stat
        self.path = path
        self.notes = []
        self._f = open(path, "rb")
        st = os.fstat(self._f.fileno())
        self._mm = None
        if stat.S_ISBLK(st.st_mode) or stat.S_ISCHR(st.st_mode):
            # a disk device: st_size is 0, and mmap is not reliable on devices; read with pread
            self.size = _device_size(self._f.fileno())
            self.kind = "raw device"
            if self.size <= 0:
                self._f.close()
                raise ValueError(f"{path}: a device whose size cannot be determined; image it to a file "
                                 f"first (e.g. with dd) or check that it is readable")
            return
        self.size = st.st_size
        self._mm = mmap.mmap(self._f.fileno(), 0, access=mmap.ACCESS_READ) if self.size else None

    def _read(self, offset: int, length: int) -> bytes:
        if self._mm is not None:
            return self._mm[offset:offset + length]
        if self.size:
            # raw disk devices accept only sector-aligned reads: read whole 4 KiB blocks
            lo, hi = offset & ~4095, min(-(-(offset + length) // 4096) * 4096, self.size)
            buf = os.pread(self._f.fileno(), hi - lo, lo)
            return buf[offset - lo:offset - lo + length]
        return b""

    def find_all(self, needle: bytes, align: int = 1, start: int = 0, end: int | None = None, window=None):
        mm, end = self._mm, self.size if end is None else min(end, self.size)
        if mm is None:
            if self.size:
                yield from BaseImage.find_all(self, needle, align, start, end)
            return
        from . import native
        nat = native.get()
        if nat is not None and needle and align >= 1:
            # in 64 MiB windows, so a caller that stops early does not pay for the whole image
            W, k = 64 << 20, len(needle)
            for w in range(max(0, start), end, W):
                for h in nat.find_all(mm, needle, align, w, min(end, w + W + k - 1)):
                    if h < w + W:
                        yield h
            return
        # mmap.find can read one byte past `end`; when `end` is the end of a page-aligned file that
        # byte is unmapped and CPython (seen with 3.11) dies with SIGSEGV. Search the mmap up to
        # size - 1 and the last bytes from a copy.
        k = max(1, len(needle))
        safe = min(end, self.size - 1)
        i = start
        while i < safe:
            i = mm.find(needle, i, safe)
            if i < 0:
                break
            if i % align == 0:
                yield i
            i += 1
        t0 = max(start, safe - k + 1, 0)
        if t0 < end:
            tail = mm[t0:end]
            j = tail.find(needle)
            while j >= 0:
                if (t0 + j) % align == 0:
                    yield t0 + j
                j = tail.find(needle, j + 1)

    def close(self):
        if getattr(self, "_mm", None) is not None:
            self._mm.close()
            self._mm = None
        self._f.close()


FORMATS = ("auto", "raw", "split", "ewf", "aff4", "vdisk")


def detect(path: str) -> str:
    """The input format of `path`, from its own signature (and, for split raw, its name)."""
    from .imageformats import aff4, ewf, split, vdisk
    with open(path, "rb") as f:
        head = f.read(4096)
    if ewf.is_ewf(head):
        return "ewf"
    if aff4.is_aff4(path, head):
        return "aff4"
    if vdisk.is_vdisk(path, head):
        return "vdisk"
    if split.is_split(path):
        return "split"
    return "raw"


# Encrypted volumes: the command line registers, per input path, how to unlock it (crypto/unlock.py);
# Image() then returns the decrypted volume instead of the raw image.
_UNLOCK: dict = {}


def set_unlock(path: str, spec) -> None:
    """Open `path` through crypto.unlock.UnlockedImage(spec) from now on (None to stop)."""
    k = os.path.realpath(path)
    if spec is None:
        _UNLOCK.pop(k, None)
    else:
        _UNLOCK[k] = spec


def Image(path: str, fmt: str = "auto"):
    """Open an input image read-only, whatever its format (see the module docstring)."""
    img = _open_format(path, fmt)
    spec = _UNLOCK.get(os.path.realpath(path)) if _UNLOCK else None
    if spec is not None:
        import sys
        from ..crypto.unlock import UnlockedImage
        try:
            img = UnlockedImage(img, spec, log=lambda m: print(m, file=sys.stderr))
        except BaseException:
            img.close()
            raise
    return img


def _open_format(path: str, fmt: str = "auto"):
    if fmt in (None, "auto"):
        fmt = detect(path)
    if fmt == "raw":
        return RawImage(path)
    from .imageformats import aff4, ewf, split, vdisk
    opener = {"split": split.SplitImage, "ewf": ewf.open_ewf, "aff4": aff4.AFF4Image,
              "vdisk": vdisk.VDiskImage}.get(fmt)
    if opener is None:
        raise ValueError(f"unknown image format {fmt!r}; one of {', '.join(FORMATS)}")
    return opener(path)


def add_image_arg(parser, name: str = "image", help_text: str | None = None):
    """The image positional argument plus --image-format, for every command that reads an image."""
    parser.add_argument(name, help=help_text or "disk image: raw, split raw (.001), E01/Ex01, AFF4, "
                                                "or a VMDK/VHD/VHDX used as the input disk")
    parser.add_argument("--image-format", default="auto", choices=FORMATS,
                        help="force the input image format (default: detect from its signature)")
    from ..crypto.unlock import add_unlock_args
    add_unlock_args(parser)
    parser.set_defaults(_image_arg=name)


class CappedImage:
    """View of an image from a counterfeit-capacity medium of real size `capacity`.

    mode "discard": bytes at or beyond capacity were never stored; they read as
    zeros, are not searched, and give no evidence (see Assembler._check_at_host).
    mode "wrap": a write to x landed on x mod capacity, so reading x returns
    whatever was written there last; anchors then tell which pieces survived.
    """

    def __init__(self, image, capacity: int, mode: str = "discard"):
        self.inner, self.capacity, self.size, self.path = image, capacity, image.size, image.path
        self.mode = mode
        self.no_evidence_beyond = mode == "discard"

    def read(self, offset: int, length: int) -> bytes:
        if length <= 0:
            return b""
        out, pos, end = bytearray(), offset, offset + length
        while pos < end:
            if pos < self.capacity:
                k = min(end, self.capacity) - pos
                out += self.inner.read(pos, k)
            elif self.mode == "wrap":
                p = pos % self.capacity
                k = min(end - pos, self.capacity - p)
                out += self.inner.read(p, k)
            else:
                k = end - pos
                out += bytes(k)
            pos += k
        return bytes(out)

    def find_all(self, needle: bytes, align: int = 1, start: int = 0, end: int | None = None):
        """Find aligned logical starts of `needle` wholly inside [start, end).
        Wrapping searches include aliases and signatures spanning a physical boundary."""
        end = self.size if end is None else min(end, self.size)
        if self.mode != "wrap":
            yield from self.inner.find_all(needle, align, start, min(end, self.capacity))
            return
        period = self.capacity
        overlap = len(needle) - 1
        for index in range(start // period, -(-end // period)):
            base = index * period
            lo, hi = max(start, base), min(end, base + period)
            if lo >= hi:
                continue
            physical_align = align if base % align == 0 else 1
            for hit in self.inner.find_all(needle, physical_align, lo - base, hi - base):
                logical = hit + base
                if logical % align == 0:
                    yield logical
            # The physical search cannot see a signature split over this period's end.
            # Only yield starts in this period, after the starts already searched above.
            if overlap > 0 and hi < end:
                before = max(lo, hi - overlap)
                after = min(end, hi + overlap)
                for hit in BaseImage.find_all(self, needle, align, before, after):
                    if hit >= hi:
                        break
                    yield hit

    def stored(self, offset: int, length: int = 1) -> bool:
        return offset + length <= self.capacity

    def close(self):
        pass

    def __enter__(self):
        return self

    def __exit__(self, *a):
        pass
