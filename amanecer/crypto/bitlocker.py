"""BitLocker (Windows 7 and later, fixed and removable volumes) unlocked with a key the user supplies.

Implemented from the published format documentation, not from anyone's code:
  * Joachim Metz, "BitLocker Drive Encryption (BDE) format specification", libbde documentation,
    https://github.com/libyal/libbde/blob/main/documentation/BitLocker%20Drive%20Encryption%20(BDE)%20format.asciidoc
  * Romain Coltel et al., dislocker (GPL-2.0), https://github.com/Aorimn/dislocker -- its README and
    format notes were used as a second description of the same structures; no code was copied.
Decryption of synthetic volumes is cross-checked against both tools (tests/crypto/README.md).

Layout, as far as this module needs it:
  volume header (sector 0)   "-FVE-FS-" at byte 3; bytes per sector at 11; at 176, 184, 192 the
                             offsets of the three FVE metadata blocks
  FVE metadata block         64-byte block header ("-FVE-FS-", version 2, encrypted volume size,
                             number of relocated volume-header sectors, the three block offsets,
                             the offset of the relocated original volume header), a 48-byte metadata
                             header (size, volume GUID, encryption method, creation time), then
                             metadata entries (size, type, value type, version, data)
  VMK entries                one per key protector: protection type (clear key, TPM, startup key,
                             recovery password, password ...), a stretch-key entry (salt) and an
                             AES-CCM-encrypted copy of the 256-bit volume master key
  FVEK entry                 the full-volume encryption key, AES-CCM-encrypted with the VMK
  sectors                    AES-CBC (IV = AES(FVEK, byte offset)) with or without the Elephant
                             diffuser, or AES-XTS (tweak = sector number); the first sectors of the
                             volume are stored, encrypted, at the relocated volume-header offset

All three metadata copies are tried, each one on its own, so one damaged copy (bad signature, bad
sizes, an AES-CCM tag that does not verify) does not stop the unlock. When even the volume header is
gone, the volume is scanned for metadata blocks. Not supported: Windows Vista volumes (a different
header), BitLocker To Go volumes formatted FAT by Vista, TPM-only protectors (the TPM is needed).
"""
from __future__ import annotations

import hashlib
import struct
import uuid
from dataclasses import dataclass, field

from . import primitives as P
from .keys import Secret, key_bytes

SIG = b"-FVE-FS-"
BDE_IDENTIFIER = uuid.UUID("4967d63b-2e29-4ad8-8399-f6a339e3d001")   # Windows 7+ volume header
METADATA_REGION = 64 * 1024
MAX_METADATA = 64 * 1024
MAX_RELOCATED_HEADER = 1 << 20
METHODS = {0x8000: ("aes-cbc-diffuser", 16), 0x8001: ("aes-cbc-diffuser", 32), 0x8002: ("aes-cbc", 16),
           0x8003: ("aes-cbc", 32), 0x8004: ("aes-xts", 16), 0x8005: ("aes-xts", 32)}
PROTECTION = {0x0000: "clear key", 0x0100: "TPM", 0x0200: "startup key", 0x0500: "TPM and PIN",
              0x0800: "recovery password", 0x2000: "password"}
# entry types / value types
E_VMK, E_FVEK, E_STARTUP_KEY, E_DESCRIPTION, E_VOLUME_HEADER = 0x0002, 0x0003, 0x0006, 0x0007, 0x000F
V_KEY, V_STRING, V_STRETCH, V_CCM, V_VMK, V_EXTERNAL, V_OFFSET_SIZE = 1, 2, 3, 5, 8, 9, 0x000F


class BitLockerError(ValueError):
    pass


@dataclass
class Entry:
    etype: int
    vtype: int
    data: bytes
    children: list = field(default_factory=list)


def parse_entries(buf: bytes, depth: int = 0) -> list[Entry]:
    """Metadata entries in `buf`; stops at the first entry whose size does not fit."""
    out, pos = [], 0
    while pos + 8 <= len(buf) and len(out) < 4096:
        size, etype, vtype, _ver = struct.unpack_from("<HHHH", buf, pos)
        if size < 8 or pos + size > len(buf):
            break
        data = bytes(buf[pos + 8:pos + size])
        e = Entry(etype, vtype, data)
        if depth < 4:
            nested_at = {V_STRETCH: 20, V_VMK: 28, V_EXTERNAL: 24}.get(vtype)
            if nested_at is not None and len(data) > nested_at:
                e.children = parse_entries(data[nested_at:], depth + 1)
        out.append(e)
        pos += size
    return out


def _ccm(e: Entry):
    """(nonce, tag, ciphertext) of an AES-CCM entry, or None."""
    if e.vtype != V_CCM or len(e.data) < 28 + 8:
        return None
    return e.data[:12], e.data[12:28], e.data[28:]


def _key_entry(plain: bytes | None) -> tuple[int, bytes] | None:
    """(method, key) from a decrypted key entry."""
    if not plain:
        return None
    ents = parse_entries(plain)
    if not ents or ents[0].vtype != V_KEY or len(ents[0].data) < 4 + 16:
        return None
    return struct.unpack_from("<I", ents[0].data)[0], ents[0].data[4:]


@dataclass
class Metadata:
    offset: int                      # of this block, from the volume start
    version: int
    encrypted_size: int
    header_sectors: int
    block_offsets: tuple
    header_offset: int
    volume_guid: str
    method: int
    entries: list
    header_size: int = 0             # bytes of relocated volume header (entry 0x000f if present)

    def vmks(self):
        for e in self.entries:
            if e.etype == E_VMK and e.vtype == V_VMK and len(e.data) >= 28:
                yield e

    def protectors(self) -> list[dict]:
        out = []
        for e in self.vmks():
            prot = struct.unpack_from("<H", e.data, 26)[0]
            out.append(dict(id=str(uuid.UUID(bytes_le=e.data[:16])), protection=PROTECTION.get(prot, f"{prot:#06x}")))
        return out

    def description(self) -> str | None:
        for e in self.entries:
            if e.etype == E_DESCRIPTION and e.vtype == V_STRING:
                return e.data.decode("utf-16-le", "replace").rstrip("\0")
        return None


def parse_metadata_block(buf: bytes, offset: int) -> Metadata:
    """One FVE metadata block (block header + metadata header + entries); BitLockerError if invalid."""
    if len(buf) < 112 or buf[:8] != SIG:
        raise BitLockerError(f"no FVE metadata block signature at {offset:#x}")
    version, = struct.unpack_from("<H", buf, 10)
    if version != 2:
        raise BitLockerError(f"FVE metadata block at {offset:#x} has version {version} (only Windows 7+ "
                             f"volumes, version 2, are supported)")
    enc_size, = struct.unpack_from("<Q", buf, 16)
    hdr_sectors, = struct.unpack_from("<I", buf, 28)
    offs = struct.unpack_from("<QQQ", buf, 32)
    hdr_off, = struct.unpack_from("<Q", buf, 56)
    msize, mver, mhsize, msize2 = struct.unpack_from("<IIII", buf, 64)
    if mhsize != 48 or msize < 48 or msize > MAX_METADATA or msize + 64 > len(buf) or msize2 != msize:
        raise BitLockerError(f"FVE metadata header at {offset:#x} has inconsistent sizes")
    guid = str(uuid.UUID(bytes_le=bytes(buf[80:96])))
    method, = struct.unpack_from("<I", buf, 100)
    ents = parse_entries(buf[112:64 + msize])
    md = Metadata(offset, version, enc_size, hdr_sectors, offs, hdr_off, guid, method, ents)
    for e in ents:
        if e.etype == E_VOLUME_HEADER and e.vtype == V_OFFSET_SIZE and len(e.data) >= 16:
            o, s = struct.unpack_from("<QQ", e.data)
            md.header_offset, md.header_size = o, s
    return md


def parse_volume_header(sec0: bytes) -> dict | None:
    """Fields of a Windows 7+ BitLocker volume header, or None if sec0 is not one."""
    if len(sec0) < 512 or sec0[3:11] != SIG:
        return None
    bps, = struct.unpack_from("<H", sec0, 11)
    offs = struct.unpack_from("<QQQ", sec0, 176)
    return dict(bytes_per_sector=bps if bps in (512, 1024, 2048, 4096) else 512, metadata_offsets=offs,
                guid=str(uuid.UUID(bytes_le=bytes(sec0[160:176]))))


def is_bitlocker(sec0: bytes) -> bool:
    return parse_volume_header(sec0) is not None


# --- key derivation -------------------------------------------------------------------------------
STRETCH_ROUNDS = 0x100000


def stretch(initial: bytes, salt: bytes, rounds: int | None = None) -> bytes:
    """The BitLocker key-stretching loop: SHA-256 over (last hash, initial hash, salt, counter)."""
    rounds = STRETCH_ROUNDS if rounds is None else rounds
    last = bytes(32)
    tail = initial + salt
    sha = hashlib.sha256
    for i in range(rounds):
        last = sha(last + tail + i.to_bytes(8, "little")).digest()
    return last


def recovery_password_key(text: str) -> bytes:
    """The 128-bit key of a 48-digit recovery password (8 groups of 6 digits, each divisible by 11)."""
    digits = "".join(ch for ch in text if ch.isdigit())
    stray = [ch for ch in text if not (ch.isdigit() or ch in "- \t\r\n")]
    if len(digits) != 48 or stray:
        raise BitLockerError("a recovery password is 48 digits in 8 groups of 6")
    out = b""
    for i in range(8):
        g = int(digits[6 * i:6 * i + 6])
        if g % 11 or g // 11 >= 1 << 16:
            raise BitLockerError(f"group {i + 1} of the recovery password is not valid (mistyped?)")
        out += (g // 11).to_bytes(2, "little")
    return out


def password_initial(pw: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(pw.decode("utf-8").encode("utf-16-le")).digest()).digest()


def parse_bek(raw: bytes) -> list[tuple[str, bytes]]:
    """[(key protector GUID, 256-bit startup key)] from a .BEK file."""
    if len(raw) < 48:
        raise BitLockerError("the .BEK file is too short")
    size, _ver, hsize = struct.unpack_from("<III", raw, 0)
    if hsize != 48 or size < 48 or size > len(raw):
        raise BitLockerError("the .BEK file does not have a BitLocker metadata header")
    out = []
    for e in parse_entries(raw[48:size]):
        if e.vtype == V_EXTERNAL and len(e.data) >= 24:
            g = str(uuid.UUID(bytes_le=e.data[:16]))
            for c in e.children:
                if c.vtype == V_KEY and len(c.data) >= 36:
                    out.append((g, c.data[4:36]))
    if not out:
        raise BitLockerError("no startup key in the .BEK file")
    return out


def _vmk_candidates(md: Metadata, secret: Secret | None):
    """Yield (protector description, VMK) for every protector the secret opens."""
    kind = secret.kind if secret is not None else None
    initial = None
    if kind == "recovery-password":
        initial = hashlib.sha256(recovery_password_key(secret.reveal().decode("ascii", "replace"))).digest()
        want = 0x0800
    elif kind == "password":
        initial = password_initial(secret.reveal())
        want = 0x2000
    bek = parse_bek(secret.reveal()) if kind == "bek" else None
    for e in md.vmks():
        gid = str(uuid.UUID(bytes_le=e.data[:16]))
        prot = struct.unpack_from("<H", e.data, 26)[0]
        ccms = [c for c in (_ccm(x) for x in e.children) if c]
        keys = []
        if kind is None and prot == 0x0000:              # protectors suspended: the key is in the clear
            keys = [c.data[4:] for c in e.children if c.vtype == V_KEY and len(c.data) >= 36]
        elif initial is not None and prot == want:
            for c in e.children:
                if c.vtype == V_STRETCH and len(c.data) >= 20:
                    keys.append(stretch(initial, c.data[4:20]))
        elif bek is not None and prot == 0x0200:
            keys = [k for g, k in bek if g == gid] or [k for _g, k in bek]
        for k in keys:
            for nonce, tag, ct in ccms:
                got = _key_entry(P.ccm_decrypt(k[:32], nonce, ct, tag))
                if got and len(got[1]) >= 32:
                    yield f"{PROTECTION.get(prot, hex(prot))} protector {gid}", got[1][:32]


def fvek_from_vmk(md: Metadata, vmk: bytes) -> tuple[int, bytes] | None:
    for e in md.entries:
        if e.etype == E_FVEK:
            c = _ccm(e)
            if c:
                got = _key_entry(P.ccm_decrypt(vmk, c[0], c[2], c[1]))
                if got:
                    return got
    return None


# --- sector cipher --------------------------------------------------------------------------------
_RA, _RB = (9, 0, 13, 0), (0, 10, 0, 25)
M32 = 0xFFFFFFFF


_PLAN: dict = {}


def _plan(n: int, which: str):
    """Per-word (index, neighbour 1, neighbour 2, rotation) for one diffuser pass over n words."""
    k = (n, which)
    if k not in _PLAN:
        if which == "a":
            _PLAN[k] = [(i, (i - 2) % n, (i - 5) % n, _RA[i % 4]) for i in range(n)]
        else:
            _PLAN[k] = [(i, (i + 2) % n, (i + 5) % n, _RB[i % 4]) for i in range(n)]
    return _PLAN[k]


def _diffuse(d: list, which: str, cycles: int, decrypt: bool) -> None:
    plan = _plan(len(d), which)
    if not decrypt:
        plan = plan[::-1]
    for _ in range(cycles):
        for i, a, b, r in plan:
            x = d[b]
            if r:
                x = ((x << r) | (x >> (32 - r))) & M32
            if decrypt:
                d[i] = (d[i] + (d[a] ^ x)) & M32
            else:
                d[i] = (d[i] - (d[a] ^ x)) & M32


def diffuser_a_decrypt(d: list) -> None:
    _diffuse(d, "a", 5, True)


def diffuser_b_decrypt(d: list) -> None:
    _diffuse(d, "b", 3, True)


def diffuser_a_encrypt(d: list) -> None:
    _diffuse(d, "a", 5, False)


def diffuser_b_encrypt(d: list) -> None:
    _diffuse(d, "b", 3, False)


def _xor_key(data: bytes, sk: bytes) -> bytes:
    k = sk * (len(data) // 32)
    return (int.from_bytes(data, "little") ^ int.from_bytes(k, "little")).to_bytes(len(data), "little")


class SectorCipher:
    """Encrypt / decrypt one sector of a BitLocker volume at a given byte offset."""

    def __init__(self, method: int, fvek: bytes, sector_size: int = 512):
        if method not in METHODS:
            raise BitLockerError(f"unsupported BitLocker encryption method {method:#06x}")
        self.mode, klen = METHODS[method]
        self.method, self.ss = method, sector_size
        if self.mode == "aes-xts":
            if len(fvek) < 2 * klen:
                raise BitLockerError("the FVEK is too short for AES-XTS")
            self.key = fvek[:2 * klen]
        else:
            if len(fvek) < klen:
                raise BitLockerError("the FVEK is too short")
            self.key = fvek[:klen]
            self.tweak = None
            if self.mode == "aes-cbc-diffuser":
                if len(fvek) < 32 + klen:
                    raise BitLockerError("the FVEK is too short for AES-CBC with the diffuser (no tweak key)")
                self.tweak = fvek[32:32 + klen]

    def _iv(self, offset: int) -> bytes:
        return P.ecb_encrypt(self.key, offset.to_bytes(16, "little"))

    def _sector_key(self, offset: int) -> bytes:
        b = bytearray(offset.to_bytes(16, "little"))
        k1 = P.ecb_encrypt(self.tweak, bytes(b))
        b[15] = 0x80
        return k1 + P.ecb_encrypt(self.tweak, bytes(b))

    def decrypt(self, offset: int, data: bytes) -> bytes:
        if self.mode == "aes-xts":
            return P.xts_decrypt(self.key, (offset // self.ss).to_bytes(16, "little"), data)
        plain = P.cbc_decrypt(self.key, self._iv(offset), data)
        if self.mode == "aes-cbc":
            return plain
        n = len(plain) // 4
        d = list(struct.unpack(f"<{n}I", plain))
        diffuser_b_decrypt(d)
        diffuser_a_decrypt(d)
        sk = self._sector_key(offset)
        return _xor_key(struct.pack(f"<{n}I", *d), sk)

    def encrypt(self, offset: int, data: bytes) -> bytes:
        if self.mode == "aes-xts":
            return P.xts_encrypt(self.key, (offset // self.ss).to_bytes(16, "little"), data)
        if self.mode == "aes-cbc-diffuser":
            sk = self._sector_key(offset)
            x = _xor_key(data, sk)
            n = len(x) // 4
            d = list(struct.unpack(f"<{n}I", x))
            diffuser_a_encrypt(d)
            diffuser_b_encrypt(d)
            data = struct.pack(f"<{n}I", *d)
        return P.cbc_encrypt(self.key, self._iv(offset), data)


# --- the volume -------------------------------------------------------------------------------------
class BitLockerVolume:
    """An unlocked BitLocker volume: `read(offset, n)` gives plaintext; `size`, `notes`, `info()`."""

    kind = "bitlocker"

    def __init__(self, vread, size: int, secret: Secret | None, log=lambda *a: None):
        P.check_available()
        self.vread, self.size, self.notes = vread, size, []
        sec0 = vread(0, 512)
        vh = parse_volume_header(sec0)
        self.ss = vh["bytes_per_sector"] if vh else 512
        cands = list(vh["metadata_offsets"]) if vh else []
        if not vh:
            self.notes.append("the BitLocker volume header is damaged; scanning the volume for metadata blocks")
        blocks, errors, seen = [], [], set()

        def try_block(o):
            if o in seen or not (0 < o < size) or len(seen) > 64:
                return
            seen.add(o)
            try:
                md = parse_metadata_block(vread(o, 64 + MAX_METADATA), o)
            except BitLockerError as e:
                errors.append(str(e))
                return
            blocks.append(md)
            for o2 in md.block_offsets:
                try_block(o2)

        for o in cands:
            try_block(o)
        if not blocks:
            for o in _scan_for_blocks(vread, size, self.ss):
                try_block(o)
        if not blocks:
            raise BitLockerError("no readable FVE metadata block (" + "; ".join(errors[:3]) + ")"
                                 if errors else "no FVE metadata block found: not a BitLocker volume?")
        blocks.sort(key=lambda m: m.offset)
        if errors:
            self.notes.append(f"{len(errors)} metadata copy(ies) unreadable: " + "; ".join(errors[:3]))
        self.metadata = blocks
        self.unlocked_with = None
        fvek, method = None, None
        if secret is not None and secret.kind == "fvek":
            fvek = key_bytes(secret, (16, 32, 64))
            method = blocks[0].method
            self.unlocked_with = "full-volume encryption key"
        else:
            if secret is not None and secret.kind not in ("recovery-password", "password", "bek", "vmk"):
                raise BitLockerError(f"a {secret.kind} cannot unlock BitLocker; use recovery-password, password, "
                                     f"bek, fvek or vmk")
            failed = []
            for md in blocks:
                if secret is not None and secret.kind == "vmk":
                    vmks = [("volume master key", key_bytes(secret, (32,)))]
                else:
                    vmks = _vmk_candidates(md, secret)
                for desc, vmk in vmks:
                    got = fvek_from_vmk(md, vmk)
                    if got:
                        method, fvek = got
                        self.unlocked_with = f"{desc} (metadata copy at {md.offset:#x})"
                        break
                if fvek:
                    break
                failed.append(md.offset)
            if fvek is None:
                prots = sorted({p["protection"] for m in blocks for p in m.protectors()})
                if secret is None:
                    raise BitLockerError("this BitLocker volume needs a key (--key-type and --key-file/--key-stdin); "
                                         f"its protectors: {', '.join(prots) or 'none readable'}")
                raise BitLockerError(f"the {secret.kind} does not open any key protector in "
                                     f"{len(blocks)} metadata copy(ies); protectors: {', '.join(prots) or 'none'}")
            if failed:
                self.notes.append(f"metadata copy(ies) at {', '.join(hex(o) for o in failed)} did not unlock; "
                                  "another copy did")
        if method not in METHODS:
            method = blocks[0].method
        self.method = method
        self.cipher = SectorCipher(method, fvek, self.ss)
        md = blocks[0]
        self.encrypted_size = md.encrypted_size
        self.header_offset = md.header_offset
        self.header_size = md.header_size or md.header_sectors * self.ss
        if not (0 < self.header_size <= MAX_RELOCATED_HEADER and self.header_size % self.ss == 0
                and 0 < self.header_offset and self.header_offset + self.header_size <= size):
            alt = md.header_sectors * self.ss
            if 0 < alt <= MAX_RELOCATED_HEADER and 0 < self.header_offset and self.header_offset + alt <= size:
                self.header_size = alt
            else:
                self.notes.append("the relocated volume header's offset or size is invalid; the first sectors "
                                  "are read in place")
                self.header_size = 0
        self.reserved = sorted({(m.offset, METADATA_REGION) for m in blocks} |
                               {(o, METADATA_REGION) for m in blocks for o in m.block_offsets if o} |
                               ({(self.header_offset, self.header_size)} if self.header_size else set()))
        log(f"BitLocker volume unlocked with the {self.unlocked_with}; {METHODS[method][0]} "
            f"{METHODS[method][1] * 8}-bit")
        head = self.read(0, 512)
        if head[510:512] != b"\x55\xaa" and head[3:11] not in (b"NTFS    ", b"MSDOS5.0", b"EXFAT   "):
            self.notes.append("the decrypted volume header is not a known file-system boot sector: wrong raw key, "
                              "or the volume is damaged")

    def info(self) -> dict:
        md = self.metadata[0]
        return dict(encryption="bitlocker", method=METHODS[self.method][0], key_bits=METHODS[self.method][1] * 8,
                    volume_guid=md.volume_guid, description=md.description(), unlocked_with=self.unlocked_with,
                    metadata_copies=[m.offset for m in self.metadata], protectors=md.protectors(),
                    sector_size=self.ss, encrypted_size=self.encrypted_size)

    def _sector(self, voff: int) -> bytes:
        ss = self.ss
        if self.header_size and voff < self.header_size:
            phys = self.header_offset + voff
            return self.cipher.decrypt(phys, self.vread(phys, ss))
        for o, n in self.reserved:
            if o <= voff < o + n:
                return bytes(ss)
        raw = self.vread(voff, ss)
        if self.encrypted_size and voff >= self.encrypted_size:
            return raw                   # beyond the converted part of a partly encrypted volume
        return self.cipher.decrypt(voff, raw)

    def read(self, offset: int, length: int) -> bytes:
        if length <= 0:
            return b""
        ss = self.ss
        end = min(offset + length, self.size)
        out = bytearray()
        s = (max(offset, 0) // ss) * ss
        while s < end:
            out += self._sector(s)
            s += ss
        lo = max(offset, 0) - (max(offset, 0) // ss) * ss
        data = bytes(out[lo:lo + max(0, end - max(offset, 0))])
        if offset < 0:
            data = bytes(min(-offset, length)) + data
        return data + bytes(length - len(data))


def _scan_for_blocks(vread, size: int, ss: int, limit: int = 1 << 30):
    """Offsets of FVE metadata block signatures (sector-aligned) in the first `limit` bytes."""
    W = 4 << 20
    for w in range(0, min(size, limit), W):
        buf = vread(w, W)
        i = buf.find(SIG)
        while i >= 0:
            if i % ss == 0 and w + i > 0:
                yield w + i
            i = buf.find(SIG, i + 1)
