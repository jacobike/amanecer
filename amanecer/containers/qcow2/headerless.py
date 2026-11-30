"""Plaintext views of an encrypted qcow2's clusters on a host whose qcow2 header is gone.

Headerless recovery (common/guest.py) finds the guest by its own structures in host free space,
which an encrypted qcow2 holds only as ciphertext. With the user's key, the clusters can be
decrypted where they lie, but every sector's IV is a sector number that the lost header and
block table would have told:

* LUKS (crypt_physical_offset): the sector's offset in the qcow2 *file*. The LUKS header itself
  lies in the file (by default right after the qcow2 header and tables, which is past what is
  usually overwritten) and is found by its magic and opened with the key. Within one fragment
  of the file, file offset = host offset - B for a constant B (a multiple of the host cluster,
  as both the fragment's host start and file offset are). B is found in each host free extent by
  trying every candidate on sampled sectors: the right one decrypts a sector's first 16 bytes to
  text or zeros (chance about 2.5e-7 for a wrong one), and two sectors must agree on it.
* Legacy AES (CBC, plain64 IV of the *guest* sector): only a sector's first 16 bytes depend on
  the IV, and P0 = D(C0) xor IV, IV = guest sector (8 bytes little-endian) + 8 zero bytes. A
  sector whose plaintext starts with 16 zero bytes therefore names its own guest sector:
  D(C0)[8:16] is zero and D(C0)[:8] is the sector number. Each host cluster with such a sector
  gets its guest address; a cluster between two that agree on a linear run (consecutive guest
  clusters stored consecutively, as qemu-img convert writes them) gets it by that run.

The views read decrypted bytes where the IV is known and the raw (cipher) bytes elsewhere, and
are searched like any image; headerless recovery then runs on them unchanged.
"""
from __future__ import annotations

import bisect
import struct

from ...core.image import BaseImage
from . import crypto

SECTOR = 512
MiB = 1 << 20
MAX_CANDIDATES = 1 << 22          # file offsets tried per sampled sector (host cluster steps)
SAMPLES = 512                     # sectors sampled per free extent
LUKS_MIN_EXTENT = 64 << 10
CACHE_CHUNKS = 512                # decrypted 1 MiB chunks kept


class DecryptedView(BaseImage):
    """A host image with sectors decrypted where their IV sector number is known.
    iv_of(host_sector) -> IV sector number or None (raw bytes)."""
    kind = "decrypted"

    def __init__(self, inner, cipher, iv_of, how: str, key: bytes):
        self.inner, self.cipher, self.iv_of, self.key = inner, cipher, iv_of, key
        self.size, self.path, self.how = inner.size, getattr(inner, "path", ""), how
        self._cache: dict = {}

    def _chunk(self, k: int) -> bytes:
        c = self._cache.get(k)
        if c is None:
            if len(self._cache) > CACHE_CHUNKS:
                self._cache.pop(next(iter(self._cache)))
            raw = bytearray(self.inner.read(k * MiB, MiB))
            s0 = k * MiB // SECTOR
            i = 0
            while i < len(raw) // SECTOR:
                iv = self.iv_of(s0 + i)
                if iv is None:
                    i += 1
                    continue
                # a run of sectors whose IVs follow one another is decrypted in one call
                j = i + 1
                while j < len(raw) // SECTOR and self.iv_of(s0 + j) == iv + (j - i):
                    j += 1
                raw[i * SECTOR:j * SECTOR] = decrypt_run(self.cipher, self.key, bytes(raw[i * SECTOR:j * SECTOR]), iv)
                i = j
            c = self._cache[k] = bytes(raw)
        return c

    def _read(self, offset: int, length: int) -> bytes:
        out = bytearray()
        while length > 0:
            k, a = divmod(offset, MiB)
            n = min(length, MiB - a)
            out += self._chunk(k)[a:a + n]
            offset += n
            length -= n
        return bytes(out)


def decrypt_run(sc: crypto.SectorCipher, key: bytes, data: bytes, s0: int) -> bytes:
    """Sectors s0, s0+1, ... decrypted in a few calls (one AES-ECB pass): CBC from the cipher
    blocks themselves, XTS with the tweaks of every block computed together (needs numpy)."""
    n = len(data) // SECTOR
    if n < 4:
        return sc.decrypt(data, s0)
    ivs = _ivs(sc, key, range(s0, s0 + n))
    if sc.chain == "cbc":
        d = _ecb(key, data, True)
        prev = bytearray(len(data))
        prev[16:] = data[:-16]
        for k in range(n):                       # each sector's first block takes the IV
            prev[k * SECTOR:k * SECTOR + 16] = ivs[16 * k:16 * k + 16]
        return _xor(d, bytes(prev))
    try:
        import numpy as np
    except ImportError:
        return sc.decrypt(data, s0)
    t = np.frombuffer(ivs, dtype="<u8").reshape(n, 2).copy()
    tw = np.empty((n, SECTOR // 16, 2), dtype="<u8")
    for j in range(SECTOR // 16):                # T_j = T_(j-1) * alpha in GF(2^128) (IEEE 1619)
        tw[:, j] = t
        carry = t[:, 1] >> np.uint64(63)
        t[:, 1] = (t[:, 1] << np.uint64(1)) | (t[:, 0] >> np.uint64(63))
        t[:, 0] = (t[:, 0] << np.uint64(1)) ^ (carry * np.uint64(0x87))
    T = tw.tobytes()
    return _xor(_ecb(key[:len(key) // 2], _xor(data, T), True), T)


# -- batched first-block decryption ---------------------------------------------------------------
def _ecb(key: bytes, data: bytes, decrypt: bool) -> bytes:
    Cipher, algorithms, modes = crypto._backend()
    c = Cipher(algorithms.AES(key), modes.ECB())
    op = c.decryptor() if decrypt else c.encryptor()
    return op.update(data) + op.finalize()


def _xor(a: bytes, b: bytes) -> bytes:
    return (int.from_bytes(a, "little") ^ int.from_bytes(b, "little")).to_bytes(len(a), "little")


def _ivs(sc: crypto.SectorCipher, key: bytes, sectors) -> bytes:
    """The 16-byte IV (CBC) or initial tweak (XTS) of each sector number."""
    plain = b"".join(struct.pack("<Q", s & (0xFFFFFFFF if sc.iv == "plain" else (1 << 64) - 1)) + bytes(8)
                     for s in sectors)
    if sc.chain == "xts":
        return _ecb(key[len(key) // 2:], plain, False)
    if sc.essiv is not None:
        return sc.essiv.update(plain)
    return plain


def first_blocks(sc: crypto.SectorCipher, key: bytes, c0: bytes, ivs: bytes) -> bytes:
    """First plaintext block of one sector (first cipher block c0) under each IV/tweak in `ivs`."""
    n = len(ivs) // 16
    if sc.chain == "xts":
        return _xor(_ecb(key[:len(key) // 2], _xor(c0 * n, ivs), True), ivs)
    return _xor(_ecb(key, c0, True) * n, ivs)


# -- LUKS ---------------------------------------------------------------------------------------------
def _luks_keys(img, free, secrets, log):
    """[(host offset, SectorCipher, master key, header)] for each LUKS1 header in free space that
    a secret opens."""
    out, seen = [], set()
    for o, ln in free or [(0, img.size)]:
        for h in img.find_all(crypto.LUKS_MAGIC, align=SECTOR, start=o, end=o + ln):
            b = img.read(h, 1024)
            if b in seen:
                continue
            seen.add(b)
            mk, lh, slot = crypto.luks_unlock(img.read, h, secrets)
            if mk is None:
                continue
            try:
                sc = crypto.SectorCipher(lh["cipher"], lh["mode"], mk)
            except ValueError as e:
                log(f"LUKS header at host {h / MiB:.3f} MiB: {e}")
                continue
            log(f"LUKS header at host {h / MiB:.3f} MiB opened with the given key (slot {slot})")
            out.append((h, sc, mk, lh))
    return out


# bytes of plain text or zeros -> "a", anything else -> "."; 16 such bytes in a row from a wrong
# key or IV have a chance of (99/256)**16, about 2.5e-7
_PLAIN = bytes(0x61 if b in (0, 9, 10, 13) or 32 <= b < 127 else 0x2E for b in range(256))


def _extent_hits(img, sc, mk, o, ln, max_file, cluster, ivcache):
    """[(host offset, B)] of sampled sectors in free extent [o, o+ln) whose first 16 bytes decrypt
    to text or zeros under exactly one candidate file offset (B = host - file offset)."""
    n_cand = min(MAX_CANDIDATES, max_file // cluster)
    step = max(SECTOR, (ln // SAMPLES) // SECTOR * SECTOR)
    out = []
    for x in range(-(-o // SECTOR) * SECTOR, o + ln - SECTOR + 1, step):
        c0 = img.read(x, 16)
        if c0.count(0) == 16:
            continue
        r = x % cluster                         # the file offset has the same position in a cluster
        sectors = range(r // SECTOR, (r + n_cand * cluster) // SECTOR, cluster // SECTOR)
        if r not in ivcache:
            ivcache[r] = _ivs(sc, mk, sectors)
        p = first_blocks(sc, mk, c0, ivcache[r]).translate(_PLAIN)
        hits = []
        i = p.find(b"a" * 16)
        while i >= 0 and len(hits) < 2:
            if i % 16 == 0:
                hits.append(i // 16)
            i = p.find(b"a" * 16, i + 1)
        if len(hits) == 1:
            out.append((x, x - sectors[hits[0]] * SECTOR))
    return out


def _segments(hits, o, end):
    """[(start, end, B)] over a free extent from its hits: each B that two hits agree on holds from
    halfway after the previous accepted hit with another B to halfway before the next one."""
    n = {}
    for _x, B in hits:
        n[B] = n.get(B, 0) + 1
    acc = [(x, B) for x, B in hits if n[B] >= 2 and x >= B]
    segs = []
    for x, B in acc:
        if segs and segs[-1][2] == B:
            segs[-1][1] = x
        else:
            segs.append([x, x, B])
    out = []
    for i, (a, b, B) in enumerate(segs):
        lo = o if i == 0 else (segs[i - 1][1] + a) // 2 // SECTOR * SECTOR
        hi = end if i == len(segs) - 1 else (b + segs[i + 1][0]) // 2 // SECTOR * SECTOR
        out.append((max(lo, B), hi, B))
    return out


def luks_views(img, free, secrets, cluster=4096, log=print):
    out = []
    keys = _luks_keys(img, free, secrets, log)
    if not keys:
        return out
    total = sum(ln for _o, ln in free) if free else img.size
    for h, sc, mk, _lh in keys:
        segs, ivcache = [], {}
        for o, ln in sorted(free or [(0, img.size)]):
            if ln >= LUKS_MIN_EXTENT:
                segs += _segments(_extent_hits(img, sc, mk, o, ln, min(total, img.size), cluster, ivcache), o, o + ln)
        if not segs:
            continue
        log(f"LUKS: file position of the clusters found in {len(segs)} host range(s)")
        starts = [a for a, _b, _B in segs]

        def iv_of(s, segs=segs, starts=starts):
            x = s * SECTOR
            i = bisect.bisect_right(starts, x) - 1
            if i >= 0 and x < segs[i][1]:
                return (x - segs[i][2]) // SECTOR
            return None
        out.append(DecryptedView(img, sc, iv_of, f"LUKS header at host {h / MiB:.3f} MiB", mk))
    return out


# -- legacy AES -------------------------------------------------------------------------------------
def legacy_views(img, free, secrets, cluster=4096, qcluster=65536, log=print):
    """Views for legacy AES, one per secret that names consistent guest sectors."""
    out = []
    for sec in secrets:
        key = sec[:16].ljust(16, b"\0")
        sc = crypto.SectorCipher("aes", "cbc-plain64", key)
        spc = qcluster // SECTOR
        guest = {}                         # host cluster start -> guest sector of its first sector
        W = 4 * MiB
        for o, ln in free or [(0, img.size)]:
            for w in range(o - o % SECTOR, o + ln, W):
                buf = img.read(w, min(W, o + ln - w))
                c0s = b"".join(buf[k:k + 16] for k in range(0, len(buf) - SECTOR + 1, SECTOR))
                d = _ecb(key, c0s, True)
                # a sector whose plaintext starts with zeros names itself: D(C0) = its sector number
                i = d.find(bytes(8), 8)
                while i >= 0:
                    k, r = divmod(i, 16)
                    if r == 8 and c0s[16 * k:16 * k + 16] != bytes(16):
                        sn, = struct.unpack_from("<Q", d, 16 * k)
                        h = w + k * SECTOR
                        hc = h - (sn % spc) * SECTOR
                        if sn < (1 << 40) and hc >= o and hc + qcluster <= o + ln + qcluster:
                            guest.setdefault(hc, sn - sn % spc)
                        i = d.find(bytes(8), 16 * (k + 1) + 8)
                    else:
                        i = d.find(bytes(8), i + 1)
        if len(guest) < 4:
            continue
        hs = sorted(guest)
        # clusters between two named ones that agree on a linear run
        for a, b in zip(hs, hs[1:]):
            if (b - a) % qcluster == 0 and guest[b] - guest[a] == (b - a) // SECTOR:
                for y in range(a + qcluster, b, qcluster):
                    guest.setdefault(y, guest[a] + (y - a) // SECTOR)
        log(f"legacy AES: guest address of {len(guest)} host cluster(s) found from their own sectors")
        hs = sorted(guest)

        def iv_of(s, guest=guest, hs=hs):
            x = s * SECTOR
            i = bisect.bisect_right(hs, x) - 1
            if i >= 0 and x < hs[i] + qcluster:
                return guest[hs[i]] + (x - hs[i]) // SECTOR
            return None
        out.append(DecryptedView(img, sc, iv_of, "legacy AES, guest sectors named by the clusters' own sectors", key))
    return out


def views(img, free, secrets, cluster=4096, log=print):
    """Every decrypted view the given secrets open (LUKS first, then legacy AES)."""
    if not secrets or not crypto.available():
        if secrets:
            log("decrypting needs the 'cryptography' package (pip install 'amanecer[crypto]')")
        return []
    secrets = list(secrets)
    return luks_views(img, free, secrets, cluster, log) + legacy_views(img, free, secrets, cluster, log=log)
