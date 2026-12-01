"""Recover a guest volume (NTFS, ext2/3/4, XFS, FAT12/16/32, exFAT) when the container's block table is unknown.

Two situations need this:
* **headerless**: a deleted container whose headers, region tables and block table were overwritten
  on the host, while its payload blocks still lie in host free space;
* **repair**: a container file that is present but partly encrypted, so some or all of its block
  table entries are ciphertext.

Either way the guest's virtual disk is assembled *directly*: the layout is the identity on the
guest's virtual disk (virtual offset == "file" offset), and the shared Assembler places virtual
ranges at host offsets by the guest's own anchors, exactly as it places container fragments. What
the container format would have supplied is replaced by:

* the guest volume's position on its virtual disk, from the boot sector's hidden-sectors field
  (or a GPT found in free space);
* the guest's MFT record 0 found in free space, accepted only when its $DATA runlist starts at the
  boot sector's MFT cluster and it is followed by consecutively numbered records;
* for ext2/3/4, XFS, FAT12/16/32 and exFAT guests, the structures that name their own place in the volume
  (superblocks and their backups, AG headers, boot sector, FAT, root directory), found as the
  container assembler seeds a guest whose fragment 0 holds none (locate_fs_guests), and the
  guest's own maps of written blocks for the front-to-back model (fs_allocation);
* the container's block size, inferred from where anchor-confirmed placements start and stop
  (block boundaries are the only places where virtual-contiguous data is host-discontiguous for
  every fragment), and then used to clip every placement to one block;
* for repair, the block table entries that survive, which are fixed pieces, and the payload slots
  they do not claim, which play the part of host free space; consecutive blocks in consecutive
  slots are proposed as continuation candidates.
"""
from __future__ import annotations

import struct

from ...core.mapping import Extent, FileMap
from ...fs import ntfs
from .assemble import Assembler, Result, make_vreader
from .layout import Layout

MiB = 1 << 20
BOOT_SIG = b"\xeb\x52\x90NTFS    "
BLOCK_SIZES = [1 << k for k in range(16, 29)]          # 64 KiB (VMDK grain) .. 256 MiB (VHDX max)


class GuestLayout(Layout):
    """Identity layout over a guest virtual disk; blocks known to be absent are not needed."""

    def needed(self, a: int, b: int) -> bool:
        absent = self.details.get("absent_blocks")
        if not absent:
            return super().needed(a, b)
        bs = self.block_size
        b = min(b, self.virtual_size)
        return any(k not in absent for k in range(a // bs, -(-b // bs))) if b > a else False


class _Blocks(frozenset):
    """Block numbers that are written to a report in ascending order (a set's own order follows
    its hash table, which differs with how it was filled)."""

    def __repr__(self):
        return "{" + ", ".join(map(str, sorted(self))) + "}" if self else "set()"

    __str__ = __repr__


def guest_layout(virtual_size: int, block_size: int | None, kind: str = "guest", absent=(), creator="") -> Layout:
    return GuestLayout(kind, virtual_size, block_size or MiB, {}, virtual_size, creator,
                       details=dict(block_size_known=bool(block_size), absent_blocks=_Blocks(absent), no_container=True),
                       identity=True, metadata_end=0)


class GuestAssembler(Assembler):
    """Assembler over an identity layout, started from guest seeds instead of a container header.

    seeds: [(virtual_offset, length, host_offset, why)] small pieces located by structure (a boot
    sector, MFT record 0); they are fixed. known: larger pieces from a surviving block table.
    block: the container's block size if known; placements are then clipped to one block."""
    always_continue = True
    require_free = True
    # Placements are clipped to one block, so the gap's anchors may all lie in later blocks stored
    # elsewhere; a last-resort continuation is judged only by the anchors inside its own bounds.
    precheck_continuations = False

    def __init__(self, image, layout: Layout, volume_offset: int, seeds, host_free=None, cluster=4096,
                 log=print, known=(), block: int | None = None, host_limit=None, header_host: int = 0):
        super().__init__(image, header_host, lambda read: layout, host_free, cluster, log=log,
                         known=known, host_limit=host_limit)
        self.extra_volumes = [volume_offset]
        self.seeds = list(seeds)
        self.block = block
        self._L = layout
        self._next_block = set()
        # VHD dynamic disks store a 512-byte sector bitmap before every block: where one block ends on
        # the host, the next stored block's data starts 512 bytes later (set by assemble_guest when the
        # bytes before confirmed block starts are such bitmaps)
        self.sector_bitmap = False

    def _start(self):
        return self._L, self.h0, 0

    def _host_end(self):
        # No guest data lies past the host volume's last whole cluster (its backup boot sector does)
        return self.host_limit

    def _initial_map(self, res, h0, n0):
        fmap = self._base_map(FileMap(self.img))
        for f, n, h, why in self.seeds:
            if not self._host_overlaps(fmap, h, n):
                fmap.add(Extent(f, n, h, why, 0.5))
                self.log(f"seed: virtual [{f / MiB:.3f}, {(f + n) / MiB:.3f}) MiB at host {h / MiB:.3f} MiB via {why}")
        if self._gather(fmap, res):
            res.notes.append("guest file system located from its own structures (container block table unknown)")
        else:
            res.notes.append("guest seeds placed but no guest file system readable from them")
        return fmap

    def _edge_fixed(self, a, b):
        # Pieces from a surviving block table end where their block ends; so does a placement clipped
        # to a known block size that ends exactly on a block boundary.
        if a.source == "located" and b.source == "located":
            return True
        B = self.block
        return bool(B) and a.file_end % B == 0 and self._L.details.get("block_size_known") and \
            (a.source == "located" or b.source == "located")

    def _candidates(self, F, G, evid, fmap):
        """Besides votes and free-extent starts: the next stored block follows the previous one on the
        host, even where the guest skips unallocated blocks (containers store only written blocks, in
        the order they were first written). For the first specific anchors in the gap, the block
        holding each is proposed right after the block of the extent that ends nearest before it, with or
        without a 512-byte sector bitmap in between (VHD). Without a known block size, the common ones
        (64 KiB VMDK grains, 1 and 32 MiB VHDX blocks, 2 MiB VHD blocks) are each tried."""
        self._cur_fmap = fmap
        cands = super()._candidates(F, G, evid, fmap)
        B = self.block
        if self.sector_bitmap and B and F % B == 0:
            # a neighbour continuing across a block boundary skips the next block's sector bitmap
            cands = [((b + 512) if w == "continuation" and self._bitmap_at(b + F) else b, w) for b, w in cands]
        seen = {b for b, _w in cands}
        if not self._L.identity:
            return cands            # a dense layout: file offsets are not virtual ones
        prev = [e for e in fmap.extents if e.host_offset >= 0 and e.file_end <= F]
        if not prev:
            return cands
        a = max(prev, key=lambda e: e.file_end)
        firsts = [e for e in evid if F <= e.f < G and e.anchor.specific][:3]
        for g in ([self.block] if self.block else [1 << 16, 1 << 20, 2 << 20, 32 << 20]):
            hend = a.host_offset + (-(-a.file_end // g) * g - a.file_offset)   # where a's block ends
            for e in firsts:
                vb = e.f - e.f % g
                for d in (0, 512):
                    base = hend + d - vb
                    if base not in seen:
                        cands.append((base, "next-block"))
                        seen.add(base)
                        self._next_block.add(base)
        return cands

    def _bitmap_at(self, h):
        return is_sector_bitmap(self.img.read(h, 512))

    def _score(self, F, G, base, evid, at_free_start=False, continuation=False):
        # A block right after its predecessor is predicted by the container's structure, as a
        # free-extent start is by the host's: one specific check (MIN_WEAK) suffices to accept it.
        # It stays unconfirmed unless MIN_SUPPORT of evidence accumulates (see _unconfirmed).
        if base in self._next_block and not continuation:
            keep = self._min_accept
            self._min_accept = min(keep, self.MIN_WEAK)
            try:
                return super()._score(F, G, base, evid, at_free_start, continuation)
            finally:
                self._min_accept = keep
        return super()._score(F, G, base, evid, at_free_start, continuation)

    def _clip(self, pivot, lo, hi, base=0):
        B = self.block
        if B:
            k = pivot // B
            lo, hi = max(lo, k * B), min(hi, (k + 1) * B)
        # never across host space another placement already holds: with no block table, a run of
        # guest data on the host ends where another run begins
        hp = pivot + base
        for e in getattr(self, "_cur_fmap", None) and self._cur_fmap.extents or ():
            if e.host_offset < 0:
                continue
            he = e.host_offset + e.length
            if he <= hp:
                lo = max(lo, he - base)
            elif e.host_offset > hp:
                hi = min(hi, e.host_offset - base)
        return lo, max(lo, hi)

    def _unconfirmed(self, fmap, evid):
        # Pieces that continue each other on the host (split only by clipping) are one placement.
        ext = sorted(fmap.extents, key=lambda e: e.file_offset)
        merged = []
        for e in ext:
            p = merged[-1] if merged else None
            if (p is not None and p.file_end == e.file_offset and p.host_offset + p.length == e.host_offset
                    and not p.source.startswith("seed") and not e.source.startswith("seed")
                    and p.source.endswith("-weak") == e.source.endswith("-weak")):
                merged[-1] = Extent(p.file_offset, p.length + e.length, p.host_offset, p.source, p.confidence)
            else:
                merged.append(e)
        return super()._unconfirmed(FileMap(self.img, merged), evid)


# -- locating guests in free space ---------------------------------------------------------------
def _free_hits(img, needle, align, free, limit=None):
    for o, ln in (free or [(0, limit or img.size)]):
        yield from img.find_all(needle, align=align, start=o, end=o + ln)


def find_guest_boots(img, free, exclude=()):
    """[(host offset, Boot)] of NTFS boot sectors in free space (the host's own excluded)."""
    out = []
    for h in _free_hits(img, BOOT_SIG, 512, free):
        if h in exclude:
            continue
        b = ntfs.parse_boot(img.read(h, 512), 0)
        if b is not None and b.volume_size > MiB:
            out.append((h, b))
    return out


def _mft0_candidates(img, free, boot, min_run=8):
    """Host offsets of MFT record 0 copies whose $DATA starts at the boot sector's MFT cluster and
    which are followed by at least `min_run` consecutively numbered records (this rejects $MFTMirr,
    which holds only four; ntfs-3g numbers its unused reserved records 16-23 as 0)."""
    rs = boot.record_size
    out = []
    for hm in _free_hits(img, b"FILE", 512, free):     # 512: VHD block data follows a 512-byte bitmap
        if struct.unpack_from("<I", img.read(hm + 44, 4))[0] != 0:
            continue
        rec = ntfs.parse_record(img.read(hm, rs), 0, boot.bytes_per_sector)
        d = rec.data_attr() if rec else None
        if d is None or d.resident or not d.runs or d.runs[0][1] != boot.mft_lcn:
            continue
        # $Bitmap (record 6) holds one bit per cluster: its size ties this MFT to the boot sector's volume
        r6 = ntfs.parse_record(img.read(hm + 6 * rs, rs), 0, boot.bytes_per_sector)
        d6 = r6.data_attr() if r6 and img.read(hm + 6 * rs + 44, 4) == struct.pack("<I", 6) else None
        if d6 is not None:
            nclus = boot.total_sectors // boot.sectors_per_cluster
            if not (-(-nclus // 8) <= d6.data_size <= -(-nclus // 8) + 4096):
                continue
        run = 0
        for n in range(1, min_run + 1):
            x = img.read(hm + n * rs, 48)
            if x[:4] == b"FILE" and struct.unpack_from("<I", x, 44)[0] == n:
                run += 1
        if run >= min_run:
            out.append(hm)
    return out


def _gpt_disk(img, free, volume_size):
    """(partition start, disk size) from a GPT header in free space whose partition fits the volume."""
    for h in _free_hits(img, b"EFI PART", 512, free):
        g = img.read(h, 512)
        alt, = struct.unpack_from("<Q", g, 32)
        ent_lba, n_ent, ent_sz = struct.unpack_from("<QII", g, 72)
        if not (ent_sz >= 128 and 0 < n_ent <= 1024 and ent_lba == 2):
            continue
        ents = img.read(h + 512, min(n_ent, 128) * ent_sz)
        for k in range(min(n_ent, 128)):
            e = ents[k * ent_sz:(k + 1) * ent_sz]
            if e[:16] == bytes(16):
                continue
            first, last = struct.unpack_from("<QQ", e, 32)
            if volume_size <= (last - first + 1) * 512 <= volume_size + 2 * MiB:
                return first * 512, (alt + 1) * 512, h - 512
    return None


def is_sector_bitmap(x: bytes) -> bool:
    """A VHD sector bitmap of a fully or front-written block: 0xFF bytes, then possibly zeros."""
    if len(x) != 512 or x[0] != 0xFF:
        return False
    t = x.rstrip(b"\0")
    return t.count(0xFF) >= len(t) - 1 and len(t) >= 8


def bitmap_before_blocks(img, fmap, B) -> bool:
    """Do confirmed placements starting at block boundaries have a VHD sector bitmap right before
    them on the host? (At least two, and most of those whose preceding sector is readable.)"""
    yes = no = 0
    for x in fmap.extents:
        if x.host_offset < 512 or x.source.startswith("seed") or x.source.endswith("-weak") or x.file_offset % B:
            continue
        if is_sector_bitmap(img.read(x.host_offset - 512, 512)):
            yes += 1
        else:
            no += 1
    return yes >= 2 and yes > 2 * no


def guest_allocation(res, V):
    """(bitmap, cluster size, clusters) of the NTFS volume at V, its $Bitmap as read through
    `res`; None unless that bitmap marks NTFS's own files and the clusters of nearly every file
    extent as in use (a $Bitmap read through a wrong placement does not)."""
    from ...fs.files import open_volume
    vread = res.virtual_reader()
    try:
        vol = ntfs.Volume(vread, V)
        bm = vol._bitmap() if vol.bitmap_consistent() else None
    except (ValueError, struct.error, IndexError):
        return None
    cl = vol.boot.cluster
    nclus = vol.boot.total_sectors // vol.boot.sectors_per_cluster
    if not bm or len(bm) * 8 < nclus:
        bm = _records_bitmap(vol, nclus)       # $Bitmap unread: the clusters the MFT records claim
    if not bm:
        return None
    try:
        n = bad = 0
        for gf in open_volume(vread, V).files():
            for _vb, ln, vh in gf.extents or ():
                if vh is None or ln <= 0:
                    continue
                for c in {(vh - V) // cl, (vh + ln - 1 - V) // cl}:
                    n += 1
                    bad += not (0 <= c < nclus and (bm[c >> 3] >> (c & 7)) & 1)
    except (ValueError, struct.error, IndexError):
        return None
    if n == 0 or bad * 100 > n:
        return None
    return bm, cl, nclus, vol.boot.volume_size


def _records_bitmap(vol, nclus):
    """A cluster bitmap built from every in-use MFT record's non-resident attributes (what $Bitmap
    would say for the volume's live files); None if no record is readable."""
    bm = bytearray(-(-nclus // 8))
    seen = 0
    for n in range(vol.mft_record_count()):
        try:
            rec = vol.record(n)
        except (ValueError, struct.error, IndexError):
            continue
        if rec is None or not rec.in_use:
            continue
        seen += 1
        for a in rec.attrs:
            if a.resident or not a.runs:
                continue
            for _v, ln, h in ntfs.runs_to_extents(a.runs, vol.boot.cluster, 0):
                if h is None:
                    continue
                for c in range(h // vol.boot.cluster, min(nclus, (h + ln) // vol.boot.cluster)):
                    bm[c >> 3] |= 1 << (c & 7)
    for c in range(min(nclus, 16)):            # the boot sector's clusters belong to $Boot
        bm[c >> 3] |= 1 << (c & 7)
    return bytes(bm) if seen > 16 else None


def guest_free_blocks(alloc, V, B, ntfs_backup=True):
    """Virtual blocks of size B wholly inside the volume at V with no allocated cluster (for NTFS
    the block of the backup boot sector, which is in no cluster, is never free)."""
    bm, cl, nclus, vsz = alloc
    free = set()
    for k in range(-(-(V + 512) // B), (V + nclus * cl) // B):
        if (k * B - V) % cl or ((k + 1) * B - V) % cl:
            continue
        c0, c1 = (k * B - V) // cl, ((k + 1) * B - V) // cl
        if not any(bm[c0 >> 3:(c1 + 7) >> 3]) or not any((bm[c >> 3] >> (c & 7)) & 1 for c in range(c0, c1)):
            free.add(k)
    if ntfs_backup:
        free.discard((V + vsz - 512) // B)   # the backup boot sector is in no cluster
    return free


def dense_guest_layout(vsize: int, B: int, free, bitmaps: bool = False, kind: str = "guest-dense") -> Layout:
    """The container as most tools write it front to back (qemu-img convert, a VMDK filled in
    order): every needed block in virtual order, one after the other, and nothing for blocks that
    hold no allocated guest cluster; with `bitmaps` (VHD) a 512-byte sector bitmap before each."""
    step, pre = (B + 512, 512) if bitmaps else (B, 0)
    blocks, r = {}, 0
    for k in range(-(-vsize // B)):
        if k not in free:
            blocks[k] = r * step + pre
            r += 1
    L = Layout(kind, vsize, B, blocks, r * step, details=dict(block_size_known=True, no_container=True,
                                                             dense=True, sector_bitmaps=bitmaps))
    if bitmaps:
        L.checks = [(f - 512, 512, lambda x: True if is_sector_bitmap(x) else None, 0.5, "vhd-bitmap")
                    for f in blocks.values()]
    return L


def infer_block_size(spans, tolerance: int = 0):
    """A block size to clip placements to, from the anchor-confirmed spans of a first, unclipped pass.

    spans: [(v_first_ok, v_last_ok_end)], the virtual range each placement's confirming anchors cover.
    Within one placement the guest data is host-contiguous, so a confirmed span crosses a container
    block boundary only where two consecutive blocks happen to be stored consecutively. The result is
    the smallest power of two (64 KiB .. 256 MiB) that no confirmed span crosses. Where consecutive
    blocks are mostly stored consecutively (front-to-back containers) this overestimates or finds
    nothing; _try_dense then tries the formats' default sizes as well.
    Clipping to a divisor costs little, because a continuation of the same host run is proposed as
    a candidate at every clip point and scored like any other."""
    spans = [(a, b) for a, b in spans if b > a]
    if len(spans) < 4:
        return None
    for B in BLOCK_SIZES:
        if sum(1 for a, b in spans if (b - 1) // B > a // B) <= tolerance:
            return B
    return None


# -- the two entry points ------------------------------------------------------------------------
def locate_guests(img, free, exclude=()):
    """Guest NTFS volumes whose boot sector lies in `free`: dicts with the volume's virtual offset V,
    a virtual disk size, the boot sector copies, and the MFT record 0 candidates."""
    if ntfs.rust_selected() and not getattr(img, "capacity", None):
        try:
            from amanecer_engine import locate_ntfs_repair_guests
        except ImportError:
            pass
        else:
            free, exclude = list(free or ()), tuple(exclude)
            if all(start >= 0 and length >= 0 for start, length in free) and all(h >= 0 for h in exclude):
                located = locate_ntfs_repair_guests(img.read, img.size, free, exclude)
            else:
                located = None
            if located is not None:
                out = []
                for V, vsize, hosts, gpt, mft0 in located:
                    hits = [(h, ntfs.parse_boot(img.read(h, 512), 0)) for h in hosts]
                    out.append(dict(V=V, vsize=vsize, boot=hits[0][1], hits=hits, gpt=gpt, mft0=mft0))
                return out
    out = []
    groups = {}
    for h, b in find_guest_boots(img, free, exclude):
        groups.setdefault(img.read(h, 80), []).append((h, b))
    for _key, hits in groups.items():
        boot = hits[0][1]
        hidden = struct.unpack_from("<I", img.read(hits[0][0] + 0x1C, 4))[0] * 512
        gpt = _gpt_disk(img, free, boot.volume_size)
        V = hidden or (gpt[0] if gpt else 0)
        vsize = gpt[1] if gpt and gpt[0] == V else -(-(V + boot.volume_size + 512) // MiB) * MiB + MiB
        out.append(dict(V=V, vsize=vsize, boot=boot, hits=hits, gpt=gpt if gpt and gpt[0] == V else None,
                        mft0=_mft0_candidates(img, free, boot)))
    return out


FS_NAMES = {"ntfs": "NTFS", "ext4": "ext2/3/4", "xfs": "XFS", "fat12": "FAT12", "fat16": "FAT16", "fat32": "FAT32",
            "exfat": "exFAT"}
# per guest file system: the seed that places its primary structure (Assembler._seed_*), that
# structure's offset in the volume, and its name
FS_PRIMARY = {"ext4": ("seed-ext-superblock", 1024, "primary superblock"),
              "xfs": ("seed-xfs-sb0", 0, "AG 0 superblock"),
              "fat12": ("seed-fat12-boot", 0, "boot sector"),
              "fat16": ("seed-fat16-boot", 0, "boot sector"),
              "fat32": ("seed-fat32-boot", 0, "boot sector"),
              "exfat": ("seed-exfat-boot", 0, "boot region")}
_SEED_KIND = {v[0]: k for k, v in FS_PRIMARY.items()}
MAX_FS_GUESTS = 8               # reconstructions per host (best seed scores first)
MAX_SEED_SETS = 32              # seed combinations scored per located volume


def _gpt_partitions(img, free):
    """[(partition start, length, disk size, host offset of the disk's LBA 0)] for every partition of
    every GPT header found in free space."""
    out = []
    for h in _free_hits(img, b"EFI PART", 512, free):
        g = img.read(h, 512)
        alt, = struct.unpack_from("<Q", g, 32)
        ent_lba, n_ent, ent_sz = struct.unpack_from("<QII", g, 72)
        if not (ent_sz >= 128 and 0 < n_ent <= 1024 and ent_lba == 2) or h < 512:
            continue
        ents = img.read(h + 512, min(n_ent, 128) * ent_sz)
        for k in range(min(n_ent, 128)):
            e = ents[k * ent_sz:(k + 1) * ent_sz]
            if e[:16] == bytes(16):
                continue
            first, last = struct.unpack_from("<QQ", e, 32)
            if last >= first:
                out.append((first * 512, (last - first + 1) * 512, (alt + 1) * 512, h - 512))
    return out


def locate_fs_guests(img, free, exclude=(), cluster=4096, host_limit=None, log=print):
    """Guest ext2/3/4, XFS, FAT12/16/32 and exFAT volumes whose primary superblock or boot sector lies in
    `free`, as dicts for assemble_guest: kind, the volume's virtual offset V, a virtual disk size, the
    host offset of the volume's first byte, the GPT that places it (if any) and the seeds.

    The structures that name their own place in the volume are those the container assembler seeds
    a guest from when fragment 0 holds none (Assembler._seed_ext/_xfs/_fat): the primary superblock
    and backups that carry its UUID and name their group, each XFS AG's superblock with the AGF that
    names the AG, the FAT12/16/32 or exFAT boot sector with the first FAT and (exFAT) the root directory. The
    volume's start on the virtual disk is a GPT partition found in free space that fits its size, the
    partition start it records (FAT hidden sectors, exFAT PartitionOffset), or 0. Of the seed
    combinations for one volume, the one the guest's own specific anchors confirm best is kept; a
    volume none of whose combinations is confirmed is skipped."""
    from ...fs.guest import open_volume
    from .assemble import Result
    gpts = _gpt_partitions(img, free)
    parts = sorted({(st, ln) for st, ln, _d, _h in gpts})
    # Seeds are cut to the smallest container block (a 64 KiB VMDK grain or qcow2 cluster): the
    # bytes after a structure on the host need not follow it on the virtual disk. The assembly then
    # extends them by continuation where the guest's anchors agree.
    L = guest_layout(1 << 46, BLOCK_SIZES[0])
    A = GuestAssembler(img, L, 0, (), free, cluster, log=lambda *x: None, host_limit=host_limit)
    A.layout = L
    # MBRs in free space, read once: the assembler's own search (by each candidate partition's sector
    # count, one pass over free space per count) suits a container's few blocks, not a whole host
    mbrs = []
    for s in A._free_hits_at(b"\x55\xaa", 510, 512, 100000):
        m = img.read(s, 512)
        for i in range(4):
            e = m[446 + 16 * i:462 + 16 * i]
            st, ns = struct.unpack_from("<II", e, 8)
            if e[0] in (0, 0x80) and e[4] and st and ns:
                mbrs.append((st * 512, ns * 512, s))
    A._mbr_parts = lambda size, slack: [(st, n, A._block_range(0, s) + ("seed-mbr",))
                                        for st, n, s in mbrs if size <= n <= size + slack]
    groups = {}
    for V, seeds in A._seed_ext(parts) + A._seed_xfs(parts) + A._seed_fat(parts):
        prim = next((x for x in seeds if x[3] in _SEED_KIND), None)
        if prim is None:
            continue
        f0, _n, h0, why = prim
        kind = _SEED_KIND[why]
        hv = h0 + V - f0                       # host offset of the volume's first byte
        if hv < 0 or hv in exclude:
            continue
        try:
            vol = open_volume(lambda o, k, hv=hv: img.read(hv + o, k), 0)
        except (ValueError, struct.error, IndexError):
            continue
        if vol.kind != kind:
            continue
        gr = groups.setdefault((kind, hv, V), dict(kind=kind, V=V, host=hv, size=vol.volume_size,
                                                   ext_without_checksum=kind == "ext4" and not vol.csum, cands=[]))
        if seeds not in gr["cands"]:
            gr["cands"].append(seeds)
    out = []
    for (kind, hv, V), gr in groups.items():
        # a FAT32 or exFAT backup boot sector (sector 6 or 12) reads like the primary
        if kind in ("fat32", "exfat") and any((kind, hv - d, V) in groups for d in (6 * 512, 12 * 512)):
            continue
        size = gr["size"]
        gpt = next(((st, d, hh) for st, ln, d, hh in gpts if st == V and size <= ln <= size + MiB), None)
        vsize = gpt[1] if gpt else -(-(V + size) // MiB) * MiB + MiB
        L2 = guest_layout(vsize, None, f"guest-{kind}")
        A2 = GuestAssembler(img, L2, V, (), free, cluster, log=lambda *x: None, host_limit=host_limit)
        A2.layout = L2
        best = None
        for sd in gr["cands"][:MAX_SEED_SETS]:
            fm = FileMap(img)
            for x in list(sd) + ([(0, 1024, gpt[2], "seed-gpt")] if gpt else []):
                if not A2._host_overlaps(fm, x[2], x[1]):
                    fm.add(Extent(x[0], x[1], x[2], x[3]))
            sc = A2._seed_score(fm, A2._gather(fm, Result(hv, L2, fm, L2.file_size)))
            if best is None or sc > best[0]:
                best = (sc, sd)
        if best is None or best[0] <= 0:
            continue
        log(f"guest {FS_NAMES[kind]} volume: {FS_PRIMARY[kind][2]} at host {(hv + FS_PRIMARY[kind][1]) / MiB:.3f} MiB, "
            f"virtual offset {V / MiB:.3f} MiB, seeds confirmed by anchors (score {best[0]:.1f})")
        out.append(dict(kind=kind, V=V, vsize=vsize, host=hv, gpt=gpt, seeds=list(best[1]), score=best[0],
                        ext_without_checksum=gr["ext_without_checksum"]))
    out.sort(key=lambda g: -g["score"])
    return out[:MAX_FS_GUESTS]


def fs_allocation(res, V):
    """(bitmap, cluster size, clusters, volume size) of the ext/XFS/FAT volume at V as read through
    `res`: the clusters that hold the guest's data and metadata, and so are likely not all zeros. A
    front-to-back container stores exactly the blocks that are not all zeros, so what matters is
    which clusters were written, not the file system's own allocation map (ext's inode tables are
    allocated but mostly zero). Marked: every file extent, every anchor's range (superblocks,
    descriptor tables, bitmaps, inode slots in use, directory and tree blocks), and per kind the
    structures written at creation that no anchor covers: ext's reserved descriptor blocks, bitmaps
    and journal, XFS's AG headers and log, FAT's reserved region, FATs and every cluster the FAT
    marks in use. None if the volume does not open."""
    from ...fs.guest import open_volume
    vread = res.virtual_reader()
    try:
        vol = open_volume(vread, V)
        files = vol.files()
        anchors = vol.anchors(vread, 200000, None)
    except (ValueError, struct.error, IndexError):
        return None
    cl, vsz = vol.cluster, vol.volume_size
    nclus = vsz // cl
    if not (files or anchors) or nclus <= 0:
        return None
    bm = bytearray(-(-nclus // 8))

    def mark(v, n):
        if n <= 0:
            return
        for c in range(max(0, (v - V) // cl), min(nclus, (v + n - 1 - V) // cl + 1)):
            bm[c >> 3] |= 1 << (c & 7)
    try:
        if vol.kind == "ext4":
            _ext_written(vol, vread, V, bm, nclus, mark)
        elif vol.kind == "xfs":
            _xfs_written(vol, bm, nclus)
    except (ValueError, struct.error, IndexError, TypeError):
        pass
    for gf in files:
        for _f, ln, vh in gf.extents or ():
            if vh is not None:
                mark(vh, ln)
    for a in anchors:
        mark(a.vofs, a.length)
    try:
        if vol.kind == "ext4":
            rsv = struct.unpack_from("<H", vol.sb, 206)[0]
            gdtb = -(-vol.groups * vol.ds // vol.bs)
            for g in [0] + vol.backup_groups():
                mark(vol.sb_offset(g) - (1024 if g == 0 else 0), (1 + gdtb + rsv) * vol.bs)
            for g in range(vol.groups):
                d = vol.desc(g)
                for lo, hi in ((0, 32), (4, 36)):
                    b = vol._lohi(d, lo, hi)
                    if 0 < b < vol.blocks:
                        mark(V + b * vol.bs, vol.bs)
            jn = struct.unpack_from("<I", vol.sb, 224)[0]
            x = vol.inode(jn) if jn else None
            if x is not None:
                for _f, ln, vh in vol.extents(vol.block_map(jn, x), vol.size_of(x)):
                    if vh is not None:
                        mark(vh, ln)
        elif vol.kind == "xfs":
            for ag in range(vol.agcount):
                mark(vol.ag_off(ag), 8 * vol.bs)
        else:
            # the boot sectors (with their backups), and the pieces of each FAT that read non-zero:
            # an exFAT FAT holds chains only for fragmented files, and most of either stays zero
            bps = vol.bps
            mark(V, (24 if vol.kind == "exfat" else max(vol.backup_boot, vol.fsinfo) + 3) * bps)
            for k in range(vol.nfats):
                f0 = V + vol.fat_off + k * vol.fat_len
                for o in range(0, min(vol.fat_len, vol.fat_bytes), 4096):
                    if any(vread(f0 + o, 4096)):
                        mark(f0 + o, 4096)
            if vol.kind != "exfat":
                for c in range(2, vol.nclusters + 2):
                    v = vol.entry(c)
                    if v is None:
                        break
                    if v:
                        mark(vol.coff(c), vol.cluster)
            elif vol.bitmap:
                # exFAT: the allocation bitmap, one bit per cluster from cluster 2 (files stored
                # contiguously have no FAT chain, so the FAT says nothing about them)
                x = vread(vol.coff(vol.bitmap[0]), min(vol.bitmap[1], (vol.nclusters + 7) // 8))
                for i in range(min(vol.nclusters, len(x) * 8)):
                    if x[i >> 3] >> (i & 7) & 1:
                        mark(vol.coff(i + 2), vol.cluster)
    except (ValueError, struct.error, IndexError, TypeError):
        pass
    return bytes(bm), cl, nclus, vsz


def _ext_written(vol, vread, V, bm, nclus, mark):
    """Into bm (one bit per ext block from V): the blocks each group's block bitmap marks in use, where
    that bitmap is readable (and its checksum holds, with metadata_csum), except the inode tables,
    of which only the blocks holding in-use inodes are kept: mkfs allocates whole inode tables but
    writes nothing to them (lazy_itable_init), so the rest of each table stays all zeros."""
    from ...fs import ext4
    bs = vol.bs
    tables = []
    for g in range(vol.groups):
        d = vol.desc(g)
        if len(d) < 32:
            break
        tables.append((vol.inode_table(g), -(-vol.ipg * vol.isz // bs)))
        if struct.unpack_from("<H", d, 18)[0] & ext4.BG_BLOCK_UNINIT:
            continue
        bb = vol._lohi(d, 0, 32)
        if not 0 < bb < vol.blocks:
            continue
        x = vread(V + bb * bs, vol.bpg // 8)
        if not any(x) or (vol.csum and not vol._bitmap_ok(d, x, 0x18, 0x38, vol.bpg // 8)):
            continue
        b0 = g * vol.bpg + vol.first_data_block
        if b0 % 8 == 0:
            n = max(0, min(len(x), (nclus - b0 + 7) // 8))
            bm[b0 >> 3:(b0 >> 3) + n] = bytes(a | b for a, b in zip(bm[b0 >> 3:(b0 >> 3) + n], x[:n]))
        else:
            for i in range(min(vol.bpg, nclus - b0)):
                if x[i >> 3] >> (i & 7) & 1:
                    bm[(b0 + i) >> 3] |= 1 << ((b0 + i) & 7)
    for t, n in tables:
        for c in range(max(0, t), min(nclus, t + n)):
            bm[c >> 3] &= ~(1 << (c & 7)) & 0xFF
    for ino in vol.inodes_in_use():
        o = vol.inode_offset(ino)
        if o is not None:
            mark(o, vol.isz)


def _xfs_written(vol, bm, nclus):
    """Into bm (one bit per XFS block of the volume): every block of each AG that its by-block free
    space B+tree (AGF root 0) does not list as free, where that tree is readable. An AG whose tree
    does not read is left to the other marks."""
    bs, hdr = vol.bs, (56 if vol.v5 else 16)
    magic = b"AB3B" if vol.v5 else b"ABTB"
    for agno in range(vol.agcount):
        agf = vol.read(vol.ag_off(agno) + vol.sectsize, vol.sectsize)
        if agf[:4] != b"XAGF" or struct.unpack_from(">I", agf, 8)[0] != agno:
            continue
        root, level = struct.unpack_from(">I", agf, 16)[0], struct.unpack_from(">I", agf, 28)[0]
        free, stack, seen, ok = [], [(root, level - 1)], 0, True
        while stack and seen < 100000:
            agbno, lvl = stack.pop()
            seen += 1
            if not 0 < agbno < vol.agblocks or lvl < 0:
                ok = False
                break
            off = vol.ag_off(agno) + agbno * bs
            b = vol.read(off, bs)
            if not vol._sblock_check((magic,), vol.daddr(off), agno)(b) or struct.unpack_from(">H", b, 4)[0] != lvl:
                ok = False
                break
            n = struct.unpack_from(">H", b, 6)[0]
            if lvl == 0:
                for i in range(min(n, (bs - hdr) // 8)):
                    free.append(struct.unpack_from(">II", b, hdr + 8 * i))
            else:
                mx = (bs - hdr) // 12
                stack += [(struct.unpack_from(">I", b, hdr + mx * 8 + 4 * i)[0], lvl - 1) for i in range(min(n, mx))]
        if not ok:
            continue
        a0 = agno * vol.agblocks
        used = bytearray(b"\x01") * min(vol.agblocks, nclus - a0)
        for st, cnt in free:
            used[st:st + cnt] = bytes(len(used[st:st + cnt]))
        for i, u in enumerate(used):
            if u:
                c = a0 + i
                bm[c >> 3] |= 1 << (c & 7)
    # The internal log is allocated but mkfs leaves it zero (it is 64 MiB on any volume of 300 MiB or
    # more); only the records written since then are not, and anchors do not cover them.
    ls, lb = struct.unpack_from(">Q", vol.sb, 48)[0], struct.unpack_from(">I", vol.sb, 96)[0]
    lo = vol.fsb_off(ls) if ls else None
    if lo is not None:
        # written: from the log's start through the last 64 KiB that holds a log record header
        # (magic 0xFEEDBABE at a sector start), as far as the log reads
        head, step = 0, 64 << 10
        for o in range(0, lb * bs, step):
            x = vol.read(lo + o, min(step, lb * bs - o))
            if any(x[i:i + 4] == b"\xfe\xed\xba\xbe" for i in range(0, len(x), 512)):
                head = o + step
        c0 = (lo - vol.base) // bs
        for c in range(c0 + head // bs, min(nclus, c0 + lb)):
            bm[c >> 3] &= ~(1 << (c & 7)) & 0xFF


def assemble_guest(img, free, g, hm, cluster=4096, log=print, host_limit=None, known=(), absent=(),
                   block=None, vsize=None, kind="guest-ntfs", infer=True):
    """Assemble one guest volume `g` (from locate_guests) whose MFT record 0 lies at host `hm`
    (None: no copy found; the volume is then read from `known` pieces and the boot sector only).
    Without a known block size, a first unclipped pass yields one (infer_block_size) and the volume
    is assembled again with placements clipped to it."""
    V, fs = g["V"], g.get("kind", "ntfs")
    if fs == "ntfs":
        boot = g["boot"]
        vm = V + boot.mft_lcn * boot.cluster
        hits = g["hits"]
        hb = next((h for h, _b in hits if hm is not None and h < hm and hm - h == vm - V), hits[0][0])
        seeds = [(V, 512, hb, "seed-ntfs-boot")]
        if hm is not None:
            seeds.append((vm, boot.record_size * 8, hm, "seed-mft"))
    else:
        hb, seeds = g["host"], list(g["seeds"])
    if g.get("gpt"):
        seeds.append((0, 1024, g["gpt"][2], "seed-gpt"))
    vsize = vsize or g["vsize"]
    B, res, bm = block, None, False
    for _attempt in range(3):
        L = guest_layout(vsize, B or block, kind, absent)
        A = GuestAssembler(img, L, V, seeds, free, cluster, log=log, known=known, block=B,
                           host_limit=host_limit, header_host=hm if hm is not None else hb)
        A.sector_bitmap = bm
        res = A.run()
        if not infer or not res.guest_volumes:
            break
        if not B:
            B = infer_block_size([(a, b) for a, b, _s, _e in _spans(A, res)])
            if not B:
                break
            log(f"inferred block size {B >> 10} KiB; reassembling with placements clipped to it")
            continue
        if known or bm or not bitmap_before_blocks(img, res.fmap, B):
            break
        bm = True
        log("sector bitmaps precede the blocks (VHD); reassembling with continuations that skip them")
    dense = False
    if infer and not known and not absent and res.guest_volumes:
        res, A, B, bm, dense = _try_dense(img, free, V, seeds, vsize, cluster, log, host_limit,
                                          hm if hm is not None else hb, res, A, B, bm, fs)
    if fs != "ntfs" and infer and not dense and not block and not known and res.guest_volumes:
        B2, r2, A2 = _clip_choice(img, free, V, seeds, vsize, cluster, log, host_limit,
                                  hm if hm is not None else hb, kind, absent, known, res, A, B)
        if r2 is not res:
            res, A, B, bm = r2, A2, B2, False
    if fs == "ntfs":
        where = f"MFT record 0 at {hm / MiB:.3f} MiB; " if hm is not None else "no copy of MFT record 0 found; "
    else:
        where = f"{FS_PRIMARY[fs][2]} at host {hb / MiB:.3f} MiB; "
    res.notes.append(f"guest {FS_NAMES[fs]} volume at virtual {V / MiB:.3f} MiB; " + where
                     + (f"block size {B >> 10} KiB" + ("" if block else " (inferred)") if B
                        else "block size not inferred"))
    res.layout.details["mft0_host"] = hm
    res.layout.details["guest_fs"] = fs
    res.layout.details["anchor_host"] = hm if fs == "ntfs" else hb
    res.layout.details["block_size_used"] = B
    res.layout.details["sector_bitmaps"] = bm
    res.layout.details["dense"] = dense
    res.selfscore = _self_score(A, res)
    if g.get("ext_without_checksum") and not B and not known:
        res.unconfirmed = [(0, res.file_size)]
        res.notes.append("ext guest metadata has no checksums and the container block size is unknown; "
                         "recovered file placements are unconfirmed")
    return res


CLIP_PRIORS = (1 << 20, 2 << 20, 32 << 20)        # VHDX (qemu-img), VHD, VHDX (Hyper-V) block sizes


def _clip_choice(img, free, V, seeds, vsize, cluster, log, host_limit, h0, kind, absent, known, res, A, B):
    """For guests other than NTFS whose blocks are not stored front to back: the block size to clip
    placements to, chosen by the guest's anchors rather than taken from infer_block_size alone. One
    stray placement that runs across a block boundary (a continuation no anchor bounds) defeats the
    inference, or makes it settle on a multiple of the true size; with blocks stored in any order
    that leaves most of the guest unplaced. So the formats' common sizes are each tried, and the
    assembly whose confirmed placements the anchors agree with best is kept, the current one (with
    block size B, or unclipped) included. Returns (block size, result, assembler)."""
    s0 = _self_score(A, res)
    best = (_net(s0), B, res, A)
    log(f"block by block ({B >> 10 if B else 'no'} KiB blocks): anchors {s0[0]} match / {s0[1]} contradict")
    for B2 in CLIP_PRIORS:
        if B2 == B:
            continue
        L2 = guest_layout(vsize, B2, kind, absent)
        A2 = GuestAssembler(img, L2, V, seeds, free, cluster, log=lambda *x: None, known=known, block=B2,
                            host_limit=host_limit, header_host=h0)
        r2 = A2.run()
        sc = _self_score(A2, r2)
        log(f"placements clipped to {B2 >> 10} KiB blocks: anchors {sc[0]} match / {sc[1]} contradict")
        if r2.guest_volumes and _net(sc) > best[0]:
            best = (_net(sc), B2, r2, A2)
    return best[1], best[2], best[3]


DENSE_PRIORS = (64 << 10, 1 << 20, 2 << 20, 8 << 20, 16 << 20, 32 << 20)   # VMDK grain; VHDX (qemu-img by disk size, Hyper-V); VHD


DENSE_MARGIN = 0.05


def _try_dense(img, free, V, seeds, vsize, cluster, log, host_limit, h0, res, A, B, bm, fs="ntfs"):
    """The guest's blocks as a container written front to back stores them: every needed block in
    virtual order, one after the other (dense_guest_layout). Placed like the fragments of a file,
    they run to the ends of host free extents instead of block by block, and no block size has to
    be inferred from where placements stop: each likely size (the inferred one and the formats'
    defaults) is tried and the assembly the guest's anchors agree with best is kept, the
    block-by-block one included.
    For guests other than NTFS the written blocks are read from the guest's own maps (fs_allocation),
    which the block-by-block assembly may have left partly unreadable; or, if it left them unreadable
    altogether, every block is first taken as stored. The best front-to-back assembly then reads
    them again: while that changes which blocks are stored, the guest is assembled once more with
    the new set (at most DENSE_REFINE times), and kept if the anchors agree better.
    Returns (res, assembler, block size, bitmaps, dense)."""
    alloc = guest_allocation(res, V) if fs == "ntfs" else fs_allocation(res, V)
    if alloc is None and fs == "ntfs":
        return res, A, B, bm, False
    s0 = _self_score(A, res)
    # A front-to-back layout must do clearly better than block by block: where both explain the
    # anchors about equally, the guest's blocks may as well lie in any order (Hyper-V), and the
    # front-to-back assumption would place unanchored blocks by it alone.
    need = _net(s0) * (1 + DENSE_MARGIN) + 2
    log(f"block by block ({B >> 10 if B else 'no'} KiB blocks): anchors {s0[0]} match / {s0[1]} contradict")

    def free_of(al, B2):
        return guest_free_blocks(al, V, B2, fs == "ntfs") if al is not None else set()

    def dense(B2, bm2, fr, what=""):
        DL = dense_guest_layout(vsize, B2, fr, bm2)
        ds = [(DL.file_offset(f), n, h, w) for f, n, h, w in seeds if DL.file_offset(f) is not None]
        A2 = GuestAssembler(img, DL, V, ds, free, cluster, log=lambda *x: None, block=None,
                            host_limit=host_limit, header_host=h0)
        r2 = A2.run()
        sc = _self_score(A2, r2)
        log(f"front-to-back layout, {B2 >> 10} KiB blocks{' with sector bitmaps' if bm2 else ''}{what}: "
            f"anchors {sc[0]} match / {sc[1]} contradict")
        return dict(rank=_net(sc), ok=bool(r2.guest_volumes) and _net(sc) > need, res=r2, A=A2, B=B2, bm=bm2, free=fr)

    best = top = None
    tried = set()
    for B2 in ([B] if B else []) + [x for x in DENSE_PRIORS if x != B]:
        for bm2 in ((bm,) if B2 == B and bm else (False, True) if B2 == 2 << 20 else (False,)):
            if (B2, bm2) in tried:
                continue
            tried.add((B2, bm2))
            c = dense(B2, bm2, free_of(alloc, B2))
            if c["ok"] and (best is None or c["rank"] > best["rank"]):
                best = c
            if c["res"].guest_volumes and (top is None or c["rank"] > top["rank"]):
                top = c
    # The refinement starts from the best front-to-back assembly even when it does not yet beat the
    # block-by-block one: a guest with few specific anchors (ext2/3) may only become readable once the
    # stored blocks are re-read. The result must still beat block by block by the same margin.
    if fs != "ntfs" and top is not None:
        cur = top
        for _k in range(DENSE_REFINE):
            al2 = fs_allocation(cur["res"], V)
            fr2 = free_of(al2, cur["B"]) if al2 is not None else cur["free"]
            if fr2 == cur["free"]:
                break
            c = dense(cur["B"], cur["bm"], fr2, f" ({len(cur['free'] ^ fr2)} blocks' stored state re-read)")
            if not (c["res"].guest_volumes and c["rank"] > cur["rank"]):
                break
            cur = c
            if c["ok"] and (best is None or c["rank"] > best["rank"]):
                best = c
    if best is None:
        return res, A, B, bm, False
    return best["res"], best["A"], best["B"], best["bm"], True


DENSE_REFINE = 3


def _net(sc):
    return sc[0] - 2 * sc[1]


def recover_headerless(img, free, cluster=4096, log=print, host_limit=None, exclude=(), block=None, secrets=()):
    """Reconstructions of every guest volume found in host free space without its container: per
    NTFS volume one per MFT record 0 candidate (an older copy of the same disk gives another one);
    per ext2/3/4, XFS, FAT12/16/32 or exFAT volume one per primary superblock or boot sector whose seeds
    the guest's anchors confirm (locate_fs_guests). A reconstruction in which no guest volume is
    readable is dropped.
    secrets: keys of an encrypted qcow2; its guest is then also looked for through each
    decrypted view of the host they open (qcow2/headerless.py)."""
    results, decrypted = [], []
    if secrets:
        from ..qcow2.headerless import views
        for v in views(img, free, secrets, cluster, log):
            log(f"headerless: searching the host decrypted ({v.how})")
            for r in recover_headerless(v, free, cluster, log, host_limit, exclude, block):
                r.notes.append(f"read through decryption: {v.how}")
                decrypted.append(r)
    def assembled(host, *args, **kw):
        # one candidate whose metadata cannot be interpreted is passed over; the others are assembled
        try:
            return assemble_guest(*args, **kw)
        except (ValueError, struct.error, IndexError, OverflowError, ZeroDivisionError):
            log(f"guest candidate at host {host / MiB:.3f} MiB: cannot interpret guest metadata; skipped")
            return None

    for g in locate_guests(img, free, exclude):
        for hm in g["mft0"]:
            r = assembled(hm, img, free, g, hm, cluster, log, host_limit, block=block)
            if r is not None:
                results.append(r)
    for g in locate_fs_guests(img, free, exclude, cluster, host_limit, log):
        r = assembled(g["host"], img, free, g, None, cluster, log, host_limit, block=block,
                      kind=f"guest-{g['kind']}")
        if r is not None and r.guest_volumes:
            results.append(r)
    # Without a block table, data that was overwritten and freed again is placed as readily as the
    # guest's own: ciphertext-like (random) bytes are unconfirmed unless a file's checksums cover them.
    from ..repair import mark_ciphertext
    if results:
        mark_ciphertext(results, img, log, ranges=free)
    return decrypted + results


def _self_score(A, res):
    """(matching, contradicting) specific-anchor weight over the confirmed placements of `res`."""
    ok = bad = 0.0
    evid = A._gather(res.fmap, res)
    for e in evid:
        if not e.anchor.specific or e.anchor.weak:
            continue
        x = res.fmap.locate(e.f)
        if x is None or x.host_offset < 0:
            continue
        r = A._check_at_host(e, x.host_offset + e.f - x.file_offset)
        if r is True:
            ok += e.weight
        elif r is False:
            bad += e.weight
    return round(ok, 1), round(bad, 1)


def _spans(A, res):
    out = []
    evid = A._gather(res.fmap, res)
    for x in res.fmap.extents:
        if x.source.startswith("seed") or x.source.endswith("-weak"):
            continue
        ok = [e.f for e in evid if x.file_offset <= e.f < x.file_end and e.anchor.specific
              and A._check_at_host(e, x.host_offset + e.f - x.file_offset)]
        if ok:
            out.append((min(ok), max(ok) + 1, x.file_offset, x.file_end))
    return out
