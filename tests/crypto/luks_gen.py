#!/usr/bin/env python3
"""Minimal synthetic LUKS1 / LUKS2 writer (PBKDF2 key slots), for unit tests that must run without
cryptsetup. The cryptsetup-made volumes of make_luks.sh are the independent check; this writer only
mirrors the specification so the tests are self-contained. Synthetic data only."""
from __future__ import annotations

import base64
import hashlib
import json
import os
import random
import struct
import sys
import uuid

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
from amanecer.crypto import luks as L     # noqa: E402


def _enc_payload(cipher, plain, ss):
    out = bytearray()
    for i in range(0, len(plain), ss):
        out += cipher.encrypt(i // 512, plain[i:i + ss])
    return bytes(out)


def luks1(plain: bytes, passphrase: bytes, mode="xts-plain64", key_bytes=64, seed=1, iters=1000, stripes=4000):
    R = random.Random(seed)
    mk = R.randbytes(key_bytes)
    salt, dsalt = R.randbytes(32), R.randbytes(32)
    km_off = 8                       # sectors
    km_len = -(-key_bytes * stripes // 512)
    payload = -(-(km_off + km_len) // 8) * 8 + 8
    h = bytearray(payload * 512)
    h[0:8] = L.MAGIC + b"\x00\x01"
    h[8:11], h[40:40 + len(mode)], h[72:78] = b"aes", mode.encode(), b"sha256"
    struct.pack_into(">II", h, 104, payload, key_bytes)
    h[112:132] = hashlib.pbkdf2_hmac("sha256", mk, dsalt, iters, 20)
    h[132:164] = dsalt
    struct.pack_into(">I", h, 164, iters)
    h[168:204] = str(uuid.UUID(bytes=R.randbytes(16))).encode()
    for i in range(8):
        struct.pack_into(">II", h, 208 + 48 * i, 0x0000DEAD, 0)
        struct.pack_into(">II", h, 248 + 48 * i, km_off + i * 0, stripes)
    struct.pack_into(">II", h, 208, L.LUKS1_ACTIVE, iters)
    h[216:248] = salt
    dk = hashlib.pbkdf2_hmac("sha256", passphrase, salt, iters, key_bytes)
    af = L.af_split(mk, stripes, "sha256", R.randbytes)
    af += bytes(-len(af) % 512)
    kc = L.SectorCipher("aes", mode, dk)
    h[km_off * 512:km_off * 512 + len(af)] = b"".join(kc.encrypt(i, af[i * 512:(i + 1) * 512])
                                                    for i in range(len(af) // 512))
    data = L.SectorCipher("aes", mode, mk)
    return bytes(h) + _enc_payload(data, plain, 512), mk


def luks2(plain: bytes, passphrase: bytes, mode="xts-plain64", key_bytes=64, seed=1, iters=1000, stripes=4000,
          sector_size=512):
    R = random.Random(seed)
    mk = R.randbytes(key_bytes)
    hsize = 0x4000
    area_off, area_len = 0x8000, -(-key_bytes * stripes // 4096) * 4096
    data_off = -(-(area_off + area_len) // (1 << 20)) * (1 << 20)
    salt, dsalt = R.randbytes(32), R.randbytes(32)
    digest = hashlib.pbkdf2_hmac("sha256", mk, dsalt, iters, 32)
    meta = {
        "keyslots": {"0": {"type": "luks2", "key_size": key_bytes,
                           "af": {"type": "luks1", "stripes": stripes, "hash": "sha256"},
                           "area": {"type": "raw", "offset": str(area_off), "size": str(area_len),
                                    "encryption": f"aes-{mode}", "key_size": key_bytes},
                           "kdf": {"type": "pbkdf2", "hash": "sha256", "iterations": iters,
                                   "salt": base64.b64encode(salt).decode()}}},
        "tokens": {},
        "segments": {"0": {"type": "crypt", "offset": str(data_off), "size": "dynamic", "iv_tweak": "0",
                           "encryption": f"aes-{mode}", "sector_size": sector_size}},
        "digests": {"0": {"type": "pbkdf2", "keyslots": ["0"], "segments": ["0"], "hash": "sha256",
                          "iterations": iters, "salt": base64.b64encode(dsalt).decode(),
                          "digest": base64.b64encode(digest).decode()}},
        "config": {"json_size": str(hsize - 4096), "keyslots_size": str(data_off - area_off)}}
    out = bytearray(data_off)
    uid = str(uuid.UUID(bytes=R.randbytes(16))).encode()
    for copy, (off, magic) in enumerate(((0, L.MAGIC), (hsize, b"SKUL\xba\xbe"))):
        b = bytearray(hsize)
        b[0:8] = magic + b"\x00\x02"
        struct.pack_into(">QQ", b, 8, hsize, 1)
        b[72:78] = b"sha256"
        b[104:168] = R.randbytes(64)
        b[168:168 + len(uid)] = uid
        struct.pack_into(">Q", b, 256, off)
        js = json.dumps(meta).encode()
        b[4096:4096 + len(js)] = js
        b[0x1C0:0x1E0] = hashlib.sha256(bytes(b)).digest()
        out[off:off + hsize] = b
    dk = hashlib.pbkdf2_hmac("sha256", passphrase, salt, iters, key_bytes)
    af = L.af_split(mk, stripes, "sha256", R.randbytes)
    af += bytes(-len(af) % 512)
    kc = L.SectorCipher("aes", mode, dk)
    out[area_off:area_off + len(af)] = b"".join(kc.encrypt(i, af[i * 512:(i + 1) * 512]) for i in range(len(af) // 512))
    data = L.SectorCipher("aes", mode, mk, sector_size)
    return bytes(out) + _enc_payload(data, plain, sector_size), mk
