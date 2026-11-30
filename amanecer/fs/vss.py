"""Volume Shadow Copies (VSS) on an NTFS volume: list the snapshots and read each one as an image.

Structures follow Joachim Metz, "Volume Shadow Snapshot (VSS) format", libvshadow documentation
(github.com/libyal/libvshadow, documentation/Volume Shadow Snapshot (VSS) format.asciidoc).
All on-disk values are little-endian; every block is 16 KiB (0x4000) and starts with a 128-byte
header: VSS identifier GUID {3808876b-c176-4e48-b7ae-04046e6cc752} (16), version (u32 @16),
record type (u32 @20), relative offset (u64 @24), current offset (u64 @32), next offset
(u64 @40), and for a store header the size of the store information (u64 @48).

  volume header   at volume offset 0x1e00 (in the last sector of $Boot): identifier, version,
                  record type 1, current offset, catalog offset (u64 @48), maximum size (@56),
                  volume identifier (@64), shadow-storage volume identifier (@80)
  catalog         record type 2, a linked list of 16 KiB blocks of 128-byte entries:
                    type 2: volume size (@8), store identifier (@16), sequence (@32), flags (@40),
                            creation time (FILETIME @48)
                    type 3: store block list offset (@8), store identifier (@16), store header
                            offset (@32), store block range list offset (@40), store bitmap
                            offset (@48), NTFS file reference of the store file (@56), allocated
                            size (@64), previous bitmap offset (@72)
  store header    record type 4; store information after the header: shadow copy and shadow
                  copy set identifiers (@16, @32), context, attribute flags, machine names
  block list      record type 3; 32-byte block descriptors: original offset (u64), relative
                  store data offset (u64), store data offset (u64), flags (u32: 0x1 forwarder,
                  0x2 overlay, 0x4 not used), allocation bitmap (u32, per 512-byte sector, overlay)
  block ranges    record type 5 (where the store file lies; not needed to read)
  bitmap          record type 6; one bit per 16 KiB volume block

Reading snapshot i at block b (libvshadow's read path, as documented):
  look b up in store i, then in each newer store; a regular descriptor gives the old data at its
  store data offset; a forwarder sends the lookup on to the next newer store at its relative
  offset; an overlay replaces the 512-byte sectors its allocation bitmap marks.
  If no store holds b, the block did not change after snapshot i: read it from the live volume,
  unless store i's bitmap says the block was not in use when the snapshot was taken (then it was
  never preserved and reads as zeros). libvshadow applies that bitmap only for the newest
  store; an older snapshot reads such a block through the newer stores and the live volume.
  amanecer follows libvshadow here (found by cross-checking, tests/forensic/).

The snapshot order is the catalog order (oldest first, as Windows writes it).
"""
from __future__ import annotations

import struct
import uuid
from dataclasses import dataclass, field

BLOCK = 0x4000
HEADER_OFFSET = 0x1E00
VSS_ID = uuid.UUID("3808876b-c176-4e48-b7ae-04046e6cc752").bytes_le

F_FORWARDER, F_OVERLAY, F_NOT_USED = 1, 2, 4


def _guid(b: bytes) -> str:
    return str(uuid.UUID(bytes_le=bytes(b)))


def filetime(v: int):
    import datetime
    if not v:
        return None
    return (datetime.datetime(1601, 1, 1, tzinfo=datetime.timezone.utc)
            + datetime.timedelta(microseconds=v // 10)).isoformat()


def _store_summary(store, blocks: int, overlays: int) -> dict:
    return dict(index=store.index, creation=filetime(store.creation), shadow_copy_id=store.shadow_id,
                shadow_copy_set_id=store.set_id, store_id=store.store_id, volume_size=store.volume_size,
                stored_blocks=blocks, stored_bytes=blocks * BLOCK, overlays=overlays,
                attributes=hex(store.attributes), machine=store.machine, notes=store.notes)


@dataclass
class Store:
    index: int
    store_id: str
    volume_size: int
    creation: int
    sequence: int
    flags: int
    block_list: int = 0
    header_offset: int = 0
    range_list: int = 0
    bitmap_offset: int = 0
    prev_bitmap_offset: int = 0
    shadow_id: str = ""
    set_id: str = ""
    attributes: int = 0
    machine: str = ""
    blocks: dict = field(default_factory=dict)       # original offset -> (store data offset, rel, flags)
    overlays: dict = field(default_factory=dict)     # original offset -> [(store data offset, bitmap)]
    bitmap: bytes = b""
    notes: list = field(default_factory=list)

    def summary(self) -> dict:
        return _store_summary(self, len(self.blocks), len(self.overlays))


def _block_header(buf: bytes, rtype: int | None = None):
    if len(buf) < 128 or buf[:16] != VSS_ID:
        return None
    ver, typ, rel, cur, nxt = struct.unpack_from("<IIQQQ", buf, 16)
    if rtype is not None and typ != rtype:
        return None
    return ver, typ, rel, cur, nxt


class VSSVolume:
    """The shadow copies of the NTFS volume at `base` in a byte source `read(offset, n)`."""

    def __init__(self, read, base: int = 0, volume_size: int | None = None, max_blocks: int = 1 << 20):
        self.read, self.base = read, base
        self.stores: list[Store] = []
        self.notes = []
        h = read(base + HEADER_OFFSET, 512)
        if h[:16] != VSS_ID or struct.unpack_from("<I", h, 20)[0] != 1:
            raise ValueError("no VSS volume header at 0x1e00")
        self.version = struct.unpack_from("<I", h, 16)[0]
        self.catalog_offset, self.max_size = struct.unpack_from("<QQ", h, 48)
        self.volume_id, self.storage_volume_id = _guid(h[64:80]), _guid(h[80:96])
        self.volume_size = volume_size
        if not self.catalog_offset:
            return
        entries, off, seen = [], self.catalog_offset, set()
        while off and off not in seen and len(seen) < 4096:
            seen.add(off)
            blk = read(base + off, BLOCK)
            hd = _block_header(blk, 2)
            if hd is None:
                self.notes.append(f"catalog block at {off:#x} is not a catalog block")
                break
            for p in range(128, BLOCK, 128):
                entries.append(blk[p:p + 128])
            off = hd[4]
        by_id, order = {}, []
        for e in entries:
            t = struct.unpack_from("<Q", e, 0)[0]
            if t == 2:
                vs, = struct.unpack_from("<Q", e, 8)
                sid = _guid(e[16:32])
                seq, fl, ct = struct.unpack_from("<QQQ", e, 32)
                st = Store(len(order), sid, vs, ct, seq, fl)
                by_id[sid] = st
                order.append(st)
            elif t == 3:
                sid = _guid(e[16:32])
                st = by_id.get(sid)
                if st is None:
                    continue
                st.block_list, = struct.unpack_from("<Q", e, 8)
                st.header_offset, st.range_list, st.bitmap_offset = struct.unpack_from("<QQQ", e, 32)
                st.prev_bitmap_offset, = struct.unpack_from("<Q", e, 72)
        self.stores = order
        for st in order:
            if self.volume_size is None:
                self.volume_size = st.volume_size
            self._load(st, max_blocks)

    def _chain(self, off: int, rtype: int, limit: int):
        seen = set()
        while off and off not in seen and len(seen) < limit:
            seen.add(off)
            blk = self.read(self.base + off, BLOCK)
            hd = _block_header(blk, rtype)
            if hd is None:
                yield off, None
                return
            yield off, blk
            off = hd[4]

    def _load(self, st: Store, max_blocks: int):
        if st.header_offset:
            blk = self.read(self.base + st.header_offset, BLOCK)
            if _block_header(blk, 4):
                info = blk[128:]
                st.shadow_id, st.set_id = _guid(info[16:32]), _guid(info[32:48])
                st.attributes, = struct.unpack_from("<I", info, 56)
                n, = struct.unpack_from("<H", info, 64)
                st.machine = info[66:66 + n].decode("utf-16-le", "replace")
            else:
                st.notes.append("store header block missing")
        for off, blk in self._chain(st.block_list, 3, max_blocks):
            if blk is None:
                st.notes.append(f"store block list breaks at {off:#x}")
                break
            for p in range(128, BLOCK, 32):
                orig, rel, data, fl, abm = struct.unpack_from("<QQQII", blk, p)
                if orig == 0 and rel == 0 and data == 0 and fl == 0:
                    continue
                if fl & F_NOT_USED:
                    continue
                if fl & F_OVERLAY:
                    st.overlays.setdefault(orig, []).append((data, abm))
                elif orig not in st.blocks:
                    st.blocks[orig] = (data, rel, fl)
        bm = bytearray()
        for off, blk in self._chain(st.bitmap_offset, 6, max_blocks):
            if blk is None:
                st.notes.append(f"store bitmap breaks at {off:#x}")
                break
            bm += blk[128:]
        st.bitmap = bytes(bm)

    # ---- reading a snapshot ----------------------------------------------------------------
    def _not_in_use(self, st: Store, off: int) -> bool:
        b = off // BLOCK
        if not st.bitmap or (b >> 3) >= len(st.bitmap):
            return False
        return bool((st.bitmap[b >> 3] >> (b & 7)) & 1)

    def read_block(self, index: int, off: int) -> bytes:
        """16 KiB of snapshot `index` at volume offset `off` (a multiple of BLOCK)."""
        st0 = self.stores[index]
        look, data = off, None
        for st in self.stores[index:]:
            d = st.blocks.get(look)
            if d is None:
                continue
            sdata, rel, fl = d
            if fl & F_FORWARDER:
                look = rel
                continue
            data = bytearray(self.read(self.base + sdata, BLOCK))
            break
        if data is None:
            if index == len(self.stores) - 1 and self._not_in_use(st0, off):
                data = bytearray(BLOCK)
            else:
                data = bytearray(self.read(self.base + look, BLOCK))
        for sdata, abm in st0.overlays.get(off, ()):
            ov = self.read(self.base + sdata, BLOCK)
            for s in range(32):
                if abm >> s & 1:
                    data[s * 512:(s + 1) * 512] = ov[s * 512:(s + 1) * 512]
        return bytes(data)

    def snapshot(self, index: int) -> "SnapshotVolume":
        return SnapshotVolume(self, index)


class SnapshotVolume:
    """Snapshot `index` as a byte source over the volume (offsets relative to the volume)."""

    def __init__(self, vss: VSSVolume, index: int):
        self.vss, self.index = vss, index
        self.size = vss.stores[index].volume_size or vss.volume_size or 0
        self._cache = {}

    def read(self, offset: int, length: int) -> bytes:
        out, pos, end = [], offset, offset + length
        while pos < end:
            b, w = divmod(pos, BLOCK)
            k = min(end - pos, BLOCK - w)
            if pos < 0 or pos >= self.size:
                out.append(bytes(k))
            else:
                blk = self._cache.get(b)
                if blk is None:
                    blk = self.vss.read_block(self.index, b * BLOCK)
                    if len(self._cache) > 1024:
                        self._cache.clear()
                    self._cache[b] = blk
                out.append(blk[w:w + k])
            pos += k
        return b"".join(out)


class ShadowImage:
    """A host image in which the NTFS volume at `base` reads as snapshot `index`; everything outside
    the volume reads from the image itself. Host offsets stay the same, so every command that takes
    an image can work on a shadow copy unchanged."""

    def __init__(self, image, vss: VSSVolume, index: int):
        self.inner, self.vss, self.index = image, vss, index
        self.snap = vss.snapshot(index)
        self.base, self.size, self.path = vss.base, image.size, getattr(image, "path", "")
        self.kind = f"shadow copy {index} of the volume at {vss.base:#x}"

    def read(self, offset: int, length: int) -> bytes:
        if length <= 0:
            return b""
        lo, hi = self.base, self.base + self.snap.size
        out, pos, end = [], offset, offset + length
        while pos < end:
            if lo <= pos < hi:
                k = min(end, hi) - pos
                out.append(self.snap.read(pos - lo, k))
            else:
                k = (min(end, lo) if pos < lo else end) - pos
                out.append(self.inner.read(pos, k))
            pos += k
        return b"".join(out)

    def find_all(self, needle: bytes, align: int = 1, start: int = 0, end: int | None = None):
        from ..core.image import BaseImage
        yield from BaseImage.find_all(self, needle, align, start, end)

    def close(self):
        pass

    def __enter__(self):
        return self

    def __exit__(self, *a):
        pass


class _NativeStore:
    def __init__(self, metadata):
        self.__dict__.update(metadata)

    def summary(self) -> dict:
        return _store_summary(self, self.stored_blocks, self.overlay_blocks)


class _NativeSnapshot:
    def __init__(self, volume, index):
        self.vss, self.index = volume, index
        self._snapshot = volume._native.snapshot(index)
        self._reference = None
        self.size = self._snapshot.size

    def read(self, offset: int, length: int) -> bytes:
        if length <= 0:
            return b""
        if offset < 0:
            missing = min(-offset, length)
            return bytes(missing) + self.read(0, length - missing)
        if offset + length < 1 << 64:
            data = self._snapshot.read(self.vss.read, offset, length)
            if data is not None:
                return data
        if self._reference is None:
            t = VSSVolume(self.vss.read, self.vss.base, self.vss.volume_size)
            self._reference = t.snapshot(self.index)
        return self._reference.read(offset, length)


class _NativeVolume:
    def __init__(self, native, read):
        self._native, self.read = native, read
        metadata = native.metadata()
        self.stores = [_NativeStore(store) for store in metadata.pop("stores")]
        self.__dict__.update(metadata)

    def snapshot(self, index: int) -> _NativeSnapshot:
        return _NativeSnapshot(self, index)


def open_volume(read, base: int = 0, volume_size: int | None = None) -> VSSVolume | _NativeVolume:
    """Use the selected VSS engine with the Python implementation as the reference."""
    from .ntfs import rust_selected
    if rust_selected():
        try:
            from amanecer_engine import VssVolume
        except ImportError:
            pass
        else:
            native = VssVolume.open(read, base, volume_size)
            if native is not None:
                return _NativeVolume(native, read)
    return VSSVolume(read, base, volume_size)


def find_shadow_volumes(image) -> list[VSSVolume | _NativeVolume]:
    """VSS on every NTFS volume found in the image (whole-disk or single-volume images)."""
    from . import ntfs
    from .partitions import find_ntfs_volumes
    bases = []
    if ntfs.parse_boot(image.read(0, 512)):
        bases.append(0)
    try:
        bases += [b for b in find_ntfs_volumes(image.read, image.size) if b not in bases]
    except Exception:
        pass
    out = []
    for b in bases:
        boot = ntfs.parse_boot(image.read(b, 512), b)
        try:
            out.append(open_volume(image.read, b, boot.volume_size if boot else None))
        except ValueError:
            continue
    return out
