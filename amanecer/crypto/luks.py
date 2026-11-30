"""LUKS1 and LUKS2 volumes unlocked with a passphrase, key file or volume key the user supplies.

Implemented from the published specifications:
  * Clemens Fruhwirth, "LUKS On-Disk Format Specification", version 1.2.3 (LUKS1)
  * Milan Broz, "LUKS2 On-Disk Format Specification", version 1.1.x (LUKS2)
both at https://gitlab.com/cryptsetup/cryptsetup/-/wikis/Specification. Test volumes are made by
`cryptsetup` in a throwaway container (tests/crypto/make_luks.sh).

Supported: cipher aes with modes xts-plain64, xts-plain, cbc-essiv:sha256, cbc-plain, cbc-plain64,
ecb; key slots with PBKDF2 (any hashlib hash) and, for LUKS2, Argon2id (Argon2i is not offered by
`cryptography`, so such a slot is reported, not opened); LUKS2 segment sector sizes 512-4096 and
iv_tweak. Both LUKS2 binary headers are read and checksum-checked; the secondary one is used when the
primary is damaged. Not supported: serpent/twofish/camellia ciphers, LUKS2 reencryption in progress,
detached headers, integrity (dm-integrity) segments.
"""
from __future__ import annotations

import base64
import hashlib
import json
import struct

from . import primitives as P
from .keys import Secret, key_bytes

MAGIC = b"LUKS\xba\xbe"
LUKS1_ACTIVE = 0x00AC71F3
LUKS2_SECONDARY = (0x4000, 0x8000, 0x10000, 0x20000, 0x40000, 0x80000, 0x100000, 0x200000, 0x400000)
MAX_STRIPES, MAX_ITER = 1 << 16, 1 << 26


class LuksError(ValueError):
    pass


def is_luks(head: bytes) -> bool:
    return head[:6] == MAGIC and head[6:8] in (b"\x00\x01", b"\x00\x02")


def _cstr(b: bytes) -> str:
    return b.split(b"\0", 1)[0].decode("ascii", "replace")


def _hash(name: str):
    name = name.lower().replace("-", "")
    if name not in {"sha1", "sha256", "sha512", "sha224", "sha384", "ripemd160", "sha3_256", "sha3_512"}:
        raise LuksError(f"unsupported LUKS hash {name!r}")
    try:
        hashlib.new(name)
    except ValueError as e:
        raise LuksError(f"hash {name!r} is not available in this Python") from e
    return name


def af_merge(data: bytes, key_size: int, stripes: int, hname: str) -> bytes:
    """The anti-forensic merge (LUKS1 spec, section 2.4)."""
    if stripes < 1 or len(data) < key_size * stripes:
        raise LuksError("key material area is too short")
    dsize = hashlib.new(hname).digest_size

    def diffuse(b: bytes) -> bytes:
        out = bytearray()
        for i in range(-(-len(b) // dsize)):
            chunk = b[i * dsize:(i + 1) * dsize]
            out += hashlib.new(hname, i.to_bytes(4, "big") + chunk).digest()[:len(chunk)]
        return bytes(out)

    d = bytes(key_size)
    for i in range(stripes - 1):
        blk = data[i * key_size:(i + 1) * key_size]
        d = diffuse(bytes(x ^ y for x, y in zip(d, blk)))
    last = data[(stripes - 1) * key_size:stripes * key_size]
    return bytes(x ^ y for x, y in zip(d, last))


def af_split(key: bytes, stripes: int, hname: str, rnd) -> bytes:
    """Inverse of af_merge, for the synthetic writer and tests."""
    ks = len(key)
    dsize = hashlib.new(hname).digest_size

    def diffuse(b):
        out = bytearray()
        for i in range(-(-len(b) // dsize)):
            chunk = b[i * dsize:(i + 1) * dsize]
            out += hashlib.new(hname, i.to_bytes(4, "big") + chunk).digest()[:len(chunk)]
        return bytes(out)

    blocks, d = [], bytes(ks)
    for _ in range(stripes - 1):
        b = rnd(ks)
        blocks.append(b)
        d = diffuse(bytes(x ^ y for x, y in zip(d, b)))
    blocks.append(bytes(x ^ y for x, y in zip(d, key)))
    return b"".join(blocks)


class SectorCipher:
    """dm-crypt sector cipher for "aes-<mode>-<iv>" with a given data-unit size."""

    def __init__(self, cipher: str, mode: str, key: bytes, sector_size: int = 512, iv_shift: int = 0):
        if cipher.lower() != "aes":
            raise LuksError(f"cipher {cipher!r} is not supported (only aes)")
        P.check_available()
        m = mode.lower()
        self.ss, self.iv_shift = sector_size, iv_shift
        if m in ("xts-plain64", "xts-plain"):
            if len(key) not in (32, 64):
                raise LuksError("AES-XTS needs a 256- or 512-bit key")
            self.kind = m
        elif m in ("cbc-plain", "cbc-plain64", "cbc-essiv:sha256", "ecb"):
            if len(key) not in (16, 24, 32):
                raise LuksError("AES-CBC needs a 128-, 192- or 256-bit key")
            self.kind = m
            if m == "cbc-essiv:sha256":
                self.essiv = hashlib.sha256(key).digest()
        else:
            raise LuksError(f"cipher mode {mode!r} is not supported")
        self.key = key

    def _iv(self, n: int) -> bytes:
        if self.kind == "xts-plain" or self.kind == "cbc-plain":
            return (n & 0xFFFFFFFF).to_bytes(16, "little")
        if self.kind == "cbc-essiv:sha256":
            return P.ecb_encrypt(self.essiv, n.to_bytes(16, "little"))
        return (n & 0xFFFFFFFFFFFFFFFF).to_bytes(16, "little")

    def decrypt(self, n: int, data: bytes) -> bytes:
        """Decrypt one data unit whose IV sector number is n."""
        if self.kind == "ecb":
            return P.ecb_decrypt(self.key, data)
        if self.kind.startswith("xts"):
            return P.xts_decrypt(self.key, self._iv(n), data)
        return P.cbc_decrypt(self.key, self._iv(n), data)

    def encrypt(self, n: int, data: bytes) -> bytes:
        if self.kind == "ecb":
            return P.ecb_encrypt(self.key, data)
        if self.kind.startswith("xts"):
            return P.xts_encrypt(self.key, self._iv(n), data)
        return P.cbc_encrypt(self.key, self._iv(n), data)

    def decrypt_area(self, data: bytes) -> bytes:
        """Decrypt a key-material area: 512-byte units numbered from 0."""
        return b"".join(self.decrypt(i, data[i * 512:(i + 1) * 512]) for i in range(-(-len(data) // 512)))


def _split_cipher(spec: str) -> tuple[str, str]:
    if "-" not in spec:
        return spec, "cbc-plain"
    c, m = spec.split("-", 1)
    return c, m


def _pbkdf2(hname, pw, salt, it, n):
    if not (1 <= it <= MAX_ITER) or not (1 <= n <= 512):
        raise LuksError("PBKDF2 parameters out of range")
    return hashlib.pbkdf2_hmac(hname, pw, salt, it, n)


# --- LUKS1 ---------------------------------------------------------------------------------------
def parse_luks1(h: bytes) -> dict:
    if len(h) < 592 or h[:6] != MAGIC or h[6:8] != b"\x00\x01":
        raise LuksError("not a LUKS1 header")
    cipher, mode, hspec = _cstr(h[8:40]), _cstr(h[40:72]), _cstr(h[72:104])
    payload, kbytes = struct.unpack_from(">II", h, 104)
    digest, dsalt = h[112:132], h[132:164]
    diter, = struct.unpack_from(">I", h, 164)
    slots = []
    for i in range(8):
        act, it, = struct.unpack_from(">II", h, 208 + 48 * i)
        salt = h[216 + 48 * i:248 + 48 * i]
        kmo, stripes = struct.unpack_from(">II", h, 248 + 48 * i)
        slots.append(dict(index=i, active=act == LUKS1_ACTIVE, iterations=it, salt=salt, offset=kmo * 512,
                          stripes=stripes))
    if kbytes not in (16, 24, 32, 48, 64):
        raise LuksError(f"LUKS1 key size {kbytes} is not valid")
    return dict(version=1, cipher=cipher, mode=mode, hash=hspec, payload=payload * 512, key_bytes=kbytes,
                digest=digest, digest_salt=dsalt, digest_iter=diter, uuid=_cstr(h[168:208]), slots=slots)


def _luks1_check(hd, mk) -> bool:
    return _pbkdf2(_hash(hd["hash"]), mk, hd["digest_salt"], hd["digest_iter"], 20) == hd["digest"]


def unlock_luks1(vread, hd: dict, secret: Secret) -> tuple[bytes, str]:
    hname = _hash(hd["hash"])
    if secret.kind == "master-key":
        mk = key_bytes(secret, (hd["key_bytes"],))
        if not _luks1_check(hd, mk):
            raise LuksError("the volume key does not match this LUKS1 header's digest")
        return mk, "volume key"
    if secret.kind not in ("passphrase", "keyfile"):
        raise LuksError(f"a {secret.kind} cannot unlock LUKS; use passphrase, keyfile or master-key")
    pw = secret.reveal()
    for s in hd["slots"]:
        if not s["active"]:
            continue
        if not (1 <= s["stripes"] <= MAX_STRIPES):
            continue
        dk = _pbkdf2(hname, pw, s["salt"], s["iterations"], hd["key_bytes"])
        n = hd["key_bytes"] * s["stripes"]
        area = vread(s["offset"], -(-n // 512) * 512)
        try:
            plain = SectorCipher(hd["cipher"], hd["mode"], dk).decrypt_area(area)
        except LuksError:
            raise
        mk = af_merge(plain, hd["key_bytes"], s["stripes"], hname)
        if _luks1_check(hd, mk):
            return mk, f"key slot {s['index']}"
    raise LuksError("the passphrase / key file does not open any active LUKS1 key slot")


# --- LUKS2 ---------------------------------------------------------------------------------------
def parse_luks2_at(vread, off: int) -> dict:
    b = vread(off, 4096)
    if b[:6] not in (MAGIC, b"SKUL\xba\xbe") or b[6:8] != b"\x00\x02":
        raise LuksError(f"no LUKS2 header at {off:#x}")
    hsize, seq = struct.unpack_from(">QQ", b, 8)
    if not (0x4000 <= hsize <= 0x400000) or hsize % 4096:
        raise LuksError(f"LUKS2 header at {off:#x} has an invalid size")
    csum_alg = _cstr(b[72:104])
    full = vread(off, hsize)
    stored = full[0x1C0:0x1C0 + 64]
    zeroed = full[:0x1C0] + bytes(64) + full[0x200:]
    try:
        h = hashlib.new(csum_alg.replace("-", ""), zeroed).digest()
    except ValueError as e:
        raise LuksError(f"LUKS2 checksum algorithm {csum_alg!r} unknown") from e
    if h != stored[:len(h)]:
        raise LuksError(f"LUKS2 header at {off:#x}: checksum mismatch (damaged)")
    js = full[4096:hsize].split(b"\0", 1)[0]
    try:
        meta = json.loads(js.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as e:
        raise LuksError(f"LUKS2 header at {off:#x}: JSON area is not valid") from e
    if not isinstance(meta, dict):
        raise LuksError("LUKS2 JSON metadata is not an object")
    return dict(version=2, offset=off, seqid=seq, hdr_size=hsize, uuid=_cstr(b[0xA8:0xD0]),
                label=_cstr(b[24:72]), json=meta)


def parse_luks2(vread) -> tuple[dict, list[str]]:
    """The newest valid LUKS2 header (primary or secondary) and notes on damaged copies."""
    good, notes = [], []
    try:
        good.append(parse_luks2_at(vread, 0))
    except LuksError as e:
        notes.append(str(e))
    for o in LUKS2_SECONDARY:
        try:
            good.append(parse_luks2_at(vread, o))
            break
        except LuksError:
            continue
    if not good:
        raise LuksError("no valid LUKS2 header copy (" + "; ".join(notes) + ")")
    if notes:
        notes.append(f"using the LUKS2 header copy at {good[-1]['offset']:#x}")
    return max(good, key=lambda h: (h["seqid"], -h["offset"])), notes


def _b64(s) -> bytes:
    try:
        return base64.b64decode(str(s), validate=False)
    except (ValueError, TypeError) as e:
        raise LuksError("bad base64 in LUKS2 metadata") from e


def _int(v, lo=0, hi=1 << 62) -> int:
    try:
        n = int(v)
    except (TypeError, ValueError) as e:
        raise LuksError(f"bad number {v!r} in LUKS2 metadata") from e
    if not lo <= n <= hi:
        raise LuksError(f"number {n} out of range in LUKS2 metadata")
    return n


def _kdf(kdf: dict, pw: bytes, n: int) -> bytes:
    t = kdf.get("type")
    salt = _b64(kdf.get("salt", ""))
    if t == "pbkdf2":
        return _pbkdf2(_hash(kdf.get("hash", "sha256")), pw, salt, _int(kdf.get("iterations"), 1, MAX_ITER), n)
    if t == "argon2id":
        P.check_available()
        try:
            from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
        except ImportError as e:
            raise LuksError("Argon2id key slots need cryptography >= 44") from e
        mem = _int(kdf.get("memory"), 8, 4 << 20)
        return Argon2id(salt=salt, length=n, iterations=_int(kdf.get("time"), 1, 1 << 16),
                        lanes=_int(kdf.get("cpus"), 1, 64), memory_cost=mem).derive(pw)
    raise LuksError(f"key-slot KDF {t!r} is not supported")


def _digest_check(dg: dict, mk: bytes) -> bool:
    if dg.get("type") != "pbkdf2":
        return False
    want = _b64(dg.get("digest", ""))
    return _pbkdf2(_hash(dg.get("hash", "sha256")), mk, _b64(dg.get("salt", "")),
                   _int(dg.get("iterations"), 1, MAX_ITER), len(want) or 32) == want


def unlock_luks2(vread, hd: dict, secret: Secret) -> tuple[bytes, str, dict]:
    j = hd["json"]
    segs = j.get("segments") or {}
    seg = segs.get("0") if isinstance(segs, dict) else None
    if not isinstance(seg, dict) or seg.get("type") != "crypt":
        raise LuksError("LUKS2 volume has no crypt segment 0 (reencryption in progress or unsupported)")
    digests = [d for d in (j.get("digests") or {}).values() if isinstance(d, dict)
               and "0" in [str(x) for x in d.get("segments", [])]]
    if not digests:
        raise LuksError("LUKS2 volume has no digest for segment 0")
    if secret.kind == "master-key":
        mk = key_bytes(secret, (16, 32, 64))
        if any(_digest_check(d, mk) for d in digests):
            return mk, "volume key", seg
        raise LuksError("the volume key does not match this LUKS2 header's digest")
    if secret.kind not in ("passphrase", "keyfile"):
        raise LuksError(f"a {secret.kind} cannot unlock LUKS; use passphrase, keyfile or master-key")
    allowed = {str(k) for d in digests for k in d.get("keyslots", [])}
    skipped = []
    for kid, ks in sorted((j.get("keyslots") or {}).items()):
        if str(kid) not in allowed or not isinstance(ks, dict) or ks.get("type") != "luks2":
            continue
        try:
            ksize = _int(ks.get("key_size"), 16, 64)
            af, area, kdf = ks.get("af") or {}, ks.get("area") or {}, ks.get("kdf") or {}
            if af.get("type") != "luks1" or area.get("type") != "raw":
                skipped.append(f"key slot {kid}: unsupported area / AF type")
                continue
            stripes = _int(af.get("stripes"), 1, MAX_STRIPES)
            c, m = _split_cipher(str(area.get("encryption", "")))
            dk = _kdf(kdf, secret.reveal(), _int(area.get("key_size"), 16, 64))
            n = ksize * stripes
            data = vread(_int(area.get("offset")), -(-n // 512) * 512)
            plain = SectorCipher(c, m, dk).decrypt_area(data)
            mk = af_merge(plain, ksize, stripes, _hash(af.get("hash", "sha256")))
        except LuksError as e:
            skipped.append(f"key slot {kid}: {e}")
            continue
        if any(_digest_check(d, mk) for d in digests):
            return mk, f"key slot {kid}", seg
    raise LuksError("the passphrase / key file does not open any LUKS2 key slot"
                    + (" (" + "; ".join(skipped) + ")" if skipped else ""))


# --- the volume ------------------------------------------------------------------------------------
class LuksVolume:
    """An unlocked LUKS payload: read(offset, n) gives the plaintext of the data segment."""

    kind = "luks"

    def __init__(self, vread, size: int, secret: Secret | None, log=lambda *a: None):
        P.check_available()
        if secret is None:
            raise LuksError("this LUKS volume needs a key (--key-type passphrase|keyfile|master-key and "
                            "--key-file/--key-stdin)")
        self.vread, self.notes = vread, []
        head = vread(0, 4096)
        if head[:6] == MAGIC and head[6:8] == b"\x00\x01":
            hd = parse_luks1(head)
            mk, how = unlock_luks1(vread, hd, secret)
            self.version, self.ss, self.data_offset, self.iv_tweak = 1, 512, hd["payload"], 0
            self.cipher = SectorCipher(hd["cipher"], hd["mode"], mk)
            self.size = max(0, size - self.data_offset)
            self._info = dict(cipher=f"{hd['cipher']}-{hd['mode']}", key_bits=len(mk) * 8, uuid=hd["uuid"])
        else:
            hd, notes = parse_luks2(vread)
            self.notes += notes
            mk, how, seg = unlock_luks2(vread, hd, secret)
            c, m = _split_cipher(str(seg.get("encryption", "")))
            self.version = 2
            self.ss = _int(seg.get("sector_size", 512), 512, 4096)
            if self.ss & (self.ss - 1):
                raise LuksError("LUKS2 sector size is not a power of two")
            self.data_offset = _int(seg.get("offset"))
            self.iv_tweak = _int(seg.get("iv_tweak", 0))
            self.cipher = SectorCipher(c, m, mk, self.ss)
            ssize = seg.get("size", "dynamic")
            avail = max(0, size - self.data_offset)
            self.size = avail if ssize == "dynamic" else min(avail, _int(ssize))
            self._info = dict(cipher=f"{c}-{m}", key_bits=len(mk) * 8, uuid=hd["uuid"], label=hd["label"],
                              sector_size=self.ss)
        self.unlocked_with = how
        log(f"LUKS{self.version} volume unlocked with {how}; {self._info['cipher']} {self._info['key_bits']}-bit")

    def info(self) -> dict:
        return dict(encryption=f"luks{self.version}", unlocked_with=self.unlocked_with,
                    data_offset=self.data_offset, **self._info)

    def read(self, offset: int, length: int) -> bytes:
        if length <= 0:
            return b""
        ss, start = self.ss, max(offset, 0)
        end = min(offset + length, self.size)
        out = bytearray()
        s = (start // ss) * ss
        if s < end:
            raw = self.vread(self.data_offset + s, -(-(end - s) // ss) * ss)
            for i in range(0, len(raw), ss):
                # the IV counts 512-byte sectors whatever the segment's sector size (cryptsetup does not
                # set dm-crypt's iv_large_sectors for LUKS2), plus the segment's iv_tweak
                out += self.cipher.decrypt((s + i) // 512 + self.iv_tweak, raw[i:i + ss])
        data = bytes(out[start - s:start - s + max(0, end - start)])
        if offset < 0:
            data = bytes(min(-offset, length)) + data
        return data + bytes(length - len(data))
