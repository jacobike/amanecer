"""qcow2 encryption: the legacy AES method and LUKS, with a key the user supplies.

References:
- QEMU docs/interop/qcow2.txt: header field crypt_method (1 = AES, 2 = LUKS) and the "Full disk
  encryption header pointer" extension (type 0x0537be77: u64 offset, u64 length of the LUKS header
  inside the qcow2 file).
- QEMU block/qcow2.c, crypto/block-qcow.c: legacy AES is AES-128-CBC per 512-byte sector, the key is
  the passphrase's first 16 bytes (zero padded), the IV "plain64" of the *guest* sector number.
  LUKS images (crypto/block-luks.c) encrypt each 512-byte sector with the IV of its *host* (file)
  sector number (qcow2 sets crypt_physical_offset for LUKS).
- LUKS1 on-disk format specification 1.2.3 (cryptsetup project): the phdr, eight key slots, PBKDF2
  key derivation, the anti-forensic (AF) splitter with stripes, and the master key digest.

The cipher code comes from the `cryptography` package, an optional dependency
(`pip install amanecer[crypto]`). Without it, an encrypted image is located and reported, and its
guest stays unreadable. The secret is never logged or written to a report.
"""
from __future__ import annotations

import hashlib
import struct

LUKS_MAGIC = b"LUKS\xba\xbe"
EXT_CRYPTO_HEADER = 0x0537BE77
SECTOR = 512
KEY_ACTIVE = 0x00AC71F3


class CryptoUnavailable(RuntimeError):
    pass


def _backend():
    try:
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    except ImportError as e:            # pragma: no cover - depends on the environment
        raise CryptoUnavailable("decrypting needs the 'cryptography' package: pip install 'amanecer[crypto]'") from e
    return Cipher, algorithms, modes


def available() -> bool:
    if _native_cipher() is not None:
        return True
    try:
        _backend()
        return True
    except CryptoUnavailable:
        return False


def _native_cipher():
    from ...fs.ntfs import rust_selected
    if rust_selected():
        try:
            from amanecer_engine import SectorDecryptor
            return SectorDecryptor
        except ImportError:
            pass
    return None


def read_secret(path: str) -> list:
    """Candidate secrets from a passphrase or key file: its exact bytes, and without one trailing
    newline (a passphrase typed into a text file). The caller tries them in this order."""
    with open(path, "rb") as f:
        raw = f.read()
    out = [raw]
    for nl in (b"\r\n", b"\n"):
        if raw.endswith(nl) and raw[:-len(nl)] not in out:
            out.append(raw[:-len(nl)])
            break
    return out


class SectorCipher:
    """Encrypt/decrypt 512-byte sectors with a cipher spec as LUKS names them
    (aes + xts-plain64 / cbc-plain64 / cbc-plain / cbc-essiv:<hash>)."""

    def __init__(self, cipher: str, mode: str, key: bytes):
        if cipher.lower() != "aes":
            raise ValueError(f"cipher {cipher!r} is not supported (only aes)")
        m = mode.lower()
        self.chain, _, iv = m.partition("-")
        if self.chain not in ("xts", "cbc") or not iv:
            raise ValueError(f"cipher mode {mode!r} is not supported")
        self.iv, _, ivhash = iv.partition(":")
        if self.iv not in ("plain64", "plain", "essiv"):
            raise ValueError(f"IV generator {self.iv!r} is not supported")
        self._key = key
        self._essiv_key = hashlib.new(ivhash or "sha256", key).digest() if self.iv == "essiv" else None
        self._native = None
        self.alg = None
        native = _native_cipher()
        if native is not None:
            try:
                self._native = native(self.chain, self.iv, key, self._essiv_key)
            except ValueError:
                pass
        if self._native is None:
            self._setup_python()

    def _setup_python(self):
        if self.alg is not None:
            return
        Cipher, algorithms, modes = _backend()
        self._C, self._modes = Cipher, modes
        self.alg = algorithms.AES(self._key)
        self.essiv = None
        if self._essiv_key is not None:
            self.essiv = Cipher(algorithms.AES(self._essiv_key), modes.ECB()).encryptor()

    def _iv(self, sector: int) -> bytes:
        n = sector & (0xFFFFFFFF if self.iv == "plain" else 0xFFFFFFFFFFFFFFFF)
        b = struct.pack("<Q", n) + bytes(8)
        if self.essiv is not None:
            b = self.essiv.update(b)
        return b

    def _run(self, data: bytes, first_sector: int, decrypt: bool) -> bytes:
        if decrypt and self._native is not None:
            return self._native.decrypt(data, first_sector & 0xffffffffffffffff)
        self._setup_python()
        out = bytearray(len(data))
        for k in range(0, len(data) - len(data) % SECTOR, SECTOR):
            iv = self._iv(first_sector + k // SECTOR)
            mode = self._modes.XTS(iv) if self.chain == "xts" else self._modes.CBC(iv)
            c = self._C(self.alg, mode)
            op = c.decryptor() if decrypt else c.encryptor()
            out[k:k + SECTOR] = op.update(data[k:k + SECTOR]) + op.finalize()
        return bytes(out)

    def decrypt(self, data: bytes, first_sector: int) -> bytes:
        return self._run(data, first_sector, True)

    def encrypt(self, data: bytes, first_sector: int) -> bytes:
        return self._run(data, first_sector, False)


# --- LUKS1 ---------------------------------------------------------------------------------------
def parse_luks(buf: bytes) -> dict | None:
    """The LUKS1 phdr (592 bytes, big-endian): magic, version, cipher name and mode, hash, payload
    offset, key bytes, master key digest/salt/iterations, UUID, eight key slots. None if not LUKS1."""
    if len(buf) < 592 or buf[:6] != LUKS_MAGIC:
        return None
    ver, = struct.unpack_from(">H", buf, 6)
    s = lambda a, n: buf[a:a + n].split(b"\0")[0].decode("ascii", "replace")
    h = dict(version=ver, cipher=s(8, 32), mode=s(40, 32), hash=s(72, 32))
    if ver != 1:
        return h
    h["payload_offset"], h["key_bytes"] = struct.unpack_from(">II", buf, 104)
    h["mk_digest"], h["mk_salt"] = buf[112:132], buf[132:164]
    h["mk_iter"], = struct.unpack_from(">I", buf, 164)
    h["uuid"] = s(168, 40)
    slots = []
    for i in range(8):
        o = 208 + 48 * i
        active, it = struct.unpack_from(">II", buf, o)
        salt = buf[o + 8:o + 40]
        km, stripes = struct.unpack_from(">II", buf, o + 40)
        slots.append(dict(active=active == KEY_ACTIVE, iterations=it, salt=salt, key_offset=km, stripes=stripes))
    h["slots"] = slots
    return h


def _diffuse(block: bytes, hname: str) -> bytes:
    ds = hashlib.new(hname).digest_size
    out = bytearray()
    for j in range(-(-len(block) // ds)):
        out += hashlib.new(hname, struct.pack(">I", j) + block[j * ds:(j + 1) * ds]).digest()[:len(block[j * ds:])]
    return bytes(out)


def af_merge(material: bytes, key_bytes: int, stripes: int, hname: str) -> bytes:
    """LUKS anti-forensic merge: d = H(d xor s_i) over the first stripes-1 stripes, key = d xor s_last."""
    from ...fs.ntfs import rust_selected
    if rust_selected() and key_bytes >= 0 and stripes >= 0:
        try:
            from amanecer_engine import luks_af_merge
        except ImportError:
            pass
        else:
            key = luks_af_merge(material, key_bytes, stripes, hname)
            if key is not None:
                return key
    d = bytes(key_bytes)
    for i in range(stripes - 1):
        s = material[i * key_bytes:(i + 1) * key_bytes]
        d = _diffuse(bytes(a ^ b for a, b in zip(d, s)), hname)
    last = material[(stripes - 1) * key_bytes:stripes * key_bytes]
    return bytes(a ^ b for a, b in zip(d, last))


MAX_PBKDF2_ITER = 50_000_000
MAX_STRIPES = 64_000


def luks_unlock(read, offset: int, secrets) -> tuple:
    """(master key, header dict, slot index) for the LUKS1 header at `offset` (read: file reader),
    trying each secret on each active slot; (None, header, None) when no secret opens it."""
    h = parse_luks(read(offset, 4096))
    if h is None or h.get("version") != 1:
        return None, h, None
    kb, hn = h["key_bytes"], h["hash"].lower()
    if not (16 <= kb <= 64) or hn not in hashlib.algorithms_available:
        return None, h, None
    for sec in secrets:
        for i, sl in enumerate(h["slots"]):
            if not sl["active"] or not (0 < sl["stripes"] <= MAX_STRIPES) or not 0 < sl["iterations"] <= MAX_PBKDF2_ITER:
                continue
            ukey = hashlib.pbkdf2_hmac(hn, sec, sl["salt"], sl["iterations"], kb)
            n = kb * sl["stripes"]
            n = -(-n // SECTOR) * SECTOR
            enc = read(offset + sl["key_offset"] * SECTOR, n)
            mat = SectorCipher(h["cipher"], h["mode"], ukey).decrypt(enc, 0)
            mk = af_merge(mat, kb, sl["stripes"], hn)
            if hashlib.pbkdf2_hmac(hn, mk, h["mk_salt"], h["mk_iter"], 20) == h["mk_digest"]:
                return mk, h, i
    return None, h, None


# --- what the qcow2 layout uses --------------------------------------------------------------------
class Qcow2Decryptor:
    """decrypt(file_offset, virtual_offset, data) for sector-aligned stored clusters."""

    def __init__(self, cipher: SectorCipher, physical: bool):
        self.cipher, self.physical = cipher, physical

    def __call__(self, file_offset: int, voffset: int, data: bytes) -> bytes:
        return self.cipher.decrypt(data, (file_offset if self.physical else voffset) // SECTOR)


def legacy_aes(secret: bytes) -> Qcow2Decryptor:
    key = secret[:16].ljust(16, b"\0")
    return Qcow2Decryptor(SectorCipher("aes", "cbc-plain64", key), physical=False)


def legacy_aes_check(dec: Qcow2Decryptor, sample: list) -> bool:
    """Legacy AES has no key check. A key is taken as right when some stored cluster's first sector
    decrypts to something structured: a run of zeros or a boot/partition signature. `sample` is
    [(file_offset, virtual_offset, bytes of one sector)]."""
    for fo, vo, b in sample:
        p = dec(fo, vo, b)
        if p.count(0) >= 256 or p[510:512] == b"\x55\xaa" or p[3:11] in (b"NTFS    ", b"EXFAT   "):
            return True
    return False


def describe(h: dict | None) -> dict:
    """Report-safe facts about a LUKS header (no key material, no salts)."""
    if not h:
        return {}
    out = {k: h[k] for k in ("version", "cipher", "mode", "hash", "key_bytes", "uuid", "mk_iter") if k in h}
    if "slots" in h:
        out["active_slots"] = [i for i, s in enumerate(h["slots"]) if s["active"]]
    return out
