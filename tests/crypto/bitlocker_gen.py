#!/usr/bin/env python3
"""Synthetic BitLocker (Windows 7+ layout) volume writer, for tests only. Synthetic data only.

Takes a plaintext volume image (e.g. a small NTFS made by mkntfs) and writes the BitLocker volume
Windows would have produced for it, following the libbde format documentation: a "-FVE-FS-" volume
header, three FVE metadata copies, the original first sectors relocated (encrypted) to the
volume-header offset, key protectors (recovery password, password, startup key .BEK, clear key) and
every other sector encrypted with the FVEK.

The regions the metadata and the relocated header occupy must be zero in the plaintext (Windows
reserves them as files); the writer picks such regions. amanecer's reader and dislocker/libbde both read
those regions back as zeros.

  python3 tests/crypto/bitlocker_gen.py PLAIN OUT --method aes-xts-128 \\
      [--recovery-password-out FILE] [--password-file FILE] [--bek-out FILE] [--clear-key] \\
      [--fvek-out FILE] [--damage 1,2]
"""
from __future__ import annotations

import argparse
import hashlib
import os
import random
import struct
import sys
import uuid
import zlib

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
from amanecer.crypto import bitlocker as B          # noqa: E402
from amanecer.crypto import primitives as P         # noqa: E402

METHOD_IDS = {"aes-cbc-diffuser-128": 0x8000, "aes-cbc-diffuser-256": 0x8001, "aes-cbc-128": 0x8002,
              "aes-cbc-256": 0x8003, "aes-xts-128": 0x8004, "aes-xts-256": 0x8005}
FILETIME = 0x01DB5E0000000000          # a fixed synthetic timestamp (late 2024)


def entry(etype, vtype, data, version=1):
    return struct.pack("<HHHH", 8 + len(data), etype, vtype, version) + data


def key_entry(method, key, etype=0):
    return entry(etype, B.V_KEY, struct.pack("<I", method) + key)


class Gen:
    def __init__(self, seed):
        self.R = random.Random(seed)
        self.counter = 0

    def rnd(self, n):
        return self.R.randbytes(n)

    def ccm(self, key, plain, etype=0):
        self.counter += 1
        nonce = struct.pack("<QI", FILETIME, self.counter)
        ct, tag = P.ccm_encrypt(key, nonce, plain)
        return entry(etype, B.V_CCM, nonce + tag + ct)


def recovery_password(R):
    groups = [R.randrange(0, 1 << 16) * 11 for _ in range(8)]
    return "-".join(f"{g:06d}" for g in groups)


def build(plain: bytes, method: int, *, recovery=None, password=None, bek=False, clear=False, seed=1,
          sector=512, damage=(), description="SYNTHETIC-TEST-VOLUME"):
    """(BitLocker volume bytes, {"bek": bytes|None, "fvek": bytes, "vmk": bytes})."""
    g = Gen(seed)
    size = len(plain)
    assert size % 65536 == 0
    mode, klen = B.METHODS[method]
    if mode == "aes-xts":
        fvek = g.rnd(2 * klen)
    elif mode == "aes-cbc-diffuser":
        fvek = g.rnd(klen) + bytes(32 - klen) + g.rnd(klen) + bytes(32 - klen)
    else:
        fvek = g.rnd(klen)
    vmk = g.rnd(32)
    vol_guid = uuid.UUID(bytes=g.rnd(16)).bytes_le
    # reserved regions: three metadata blocks and the relocated header, where the plaintext is zero
    hdr_size = 16 * sector
    free = [o for o in range(size // 4, size - 65536, 65536) if plain[o:o + 65536].count(0) == 65536]
    if len(free) < 4:
        raise SystemExit("the plaintext volume needs at least four zeroed 64 KiB regions past its first quarter")
    step = max(1, len(free) // 4)
    m1, m2, m3, hoff = free[0], free[step], free[2 * step], free[3 * step if 3 * step < len(free) else -1]
    assert len({m1, m2, m3, hoff}) == 4
    ents = b""
    protectors = []
    extra = {"bek": None, "fvek": fvek, "vmk": vmk, "recovery_password": None, "method": method}

    def vmk_entry(prot, nested):
        gid = g.rnd(16)
        return gid, entry(B.E_VMK, B.V_VMK, gid + struct.pack("<QHH", FILETIME, 0, prot) + nested)

    if recovery is not None:
        salt = g.rnd(16)
        k = B.stretch(hashlib.sha256(B.recovery_password_key(recovery)).digest(), salt)
        nested = entry(0, B.V_STRETCH, struct.pack("<I", 0x1000) + salt) + g.ccm(k, key_entry(0x2000, vmk))
        protectors.append(vmk_entry(0x0800, nested)[1])
        extra["recovery_password"] = recovery
    if password is not None:
        salt = g.rnd(16)
        k = B.stretch(B.password_initial(password), salt)
        nested = entry(0, B.V_STRETCH, struct.pack("<I", 0x1000) + salt) + g.ccm(k, key_entry(0x2000, vmk))
        protectors.append(vmk_entry(0x2000, nested)[1])
    if bek:
        sk = g.rnd(32)
        gid, e = vmk_entry(0x0200, g.ccm(sk, key_entry(0x2000, vmk)))
        protectors.append(e)
        ext = entry(B.E_STARTUP_KEY, B.V_EXTERNAL, gid + struct.pack("<Q", FILETIME) + key_entry(0x2002, sk))
        ext += entry(B.E_DESCRIPTION, B.V_STRING, "SYNTHETIC.BEK".encode("utf-16-le") + b"\0\0")
        hdr = struct.pack("<IIII", 48 + len(ext), 1, 48, 48 + len(ext)) + vol_guid + struct.pack("<IIQ", 1, 0, FILETIME)
        extra["bek"] = hdr + ext
    if clear:
        ck = g.rnd(32)
        protectors.append(vmk_entry(0x0000, key_entry(0x2000, ck) + g.ccm(ck, key_entry(0x2000, vmk)))[1])
    ents += b"".join(protectors)
    ents += g.ccm(vmk, key_entry(method, fvek), etype=B.E_FVEK)
    ents += entry(B.E_VOLUME_HEADER, B.V_OFFSET_SIZE, struct.pack("<QQ", hoff, hdr_size))
    ents += entry(B.E_DESCRIPTION, B.V_STRING, description.encode("utf-16-le") + b"\0\0")
    msize = 48 + len(ents)
    mhdr = struct.pack("<IIII", msize, 1, 48, msize) + vol_guid + struct.pack("<IIQ", g.counter + 1, method, FILETIME)

    def block():
        # block size in 16-byte units, version 2; encrypted volume size; relocated header sectors
        bh = B.SIG + struct.pack("<HHHH", -(-(64 + msize) // 16), 2, 4, 1) + struct.pack("<Q", size)
        bh += struct.pack("<II", 0, 16)
        bh += struct.pack("<QQQQ", m1, m2, m3, hoff)
        assert len(bh) == 64
        body = bh + mhdr + ents
        # metadata validation, right after the block (16-byte aligned): size, version 2, CRC-32
        val = struct.pack("<HHI", 8, 2, zlib.crc32(body))
        return body + bytes(-len(body) % 16) + val

    cipher = B.SectorCipher(method, fvek, sector)
    out = bytearray(size)
    for s in range(0, size, sector):
        out[s:s + sector] = cipher.encrypt(s, plain[s:s + sector])
    # relocated original volume header, encrypted at its new place
    for s in range(0, hdr_size, sector):
        out[hoff + s:hoff + s + sector] = cipher.encrypt(hoff + s, plain[s:s + sector])
    blk = block()
    for i, m in enumerate((m1, m2, m3), 1):
        out[m:m + 65536] = bytes(65536)
        b = bytearray(blk)
        if i in damage:
            b[0:8] = b"DAMAGED!" if i % 2 else b[0:8]
            if i % 2 == 0:
                b[200:260] = bytes(60)                 # breaks entries / tags, keeps the signature
        out[m:m + len(b)] = b
    # the BitLocker volume header (sector 0), built from the plaintext NTFS boot sector's geometry
    vh = bytearray(sector)
    vh[0:3] = b"\xeb\x58\x90"
    vh[3:11] = B.SIG
    vh[11:13] = struct.pack("<H", sector)
    vh[13] = plain[13] or 8
    vh[21] = 0xF8
    vh[160:176] = B.BDE_IDENTIFIER.bytes_le
    vh[176:200] = struct.pack("<QQQ", m1, m2, m3)
    vh[510:512] = b"\x55\xaa"
    out[0:sector] = vh
    for s in range(sector, hdr_size, sector):
        out[s:s + sector] = bytes(sector)        # the rest of the relocated area: not used
    return bytes(out), extra


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("plain")
    ap.add_argument("out")
    ap.add_argument("--method", default="aes-xts-128", choices=METHOD_IDS)
    ap.add_argument("--recovery-password-out")
    ap.add_argument("--password-file")
    ap.add_argument("--bek-out")
    ap.add_argument("--fvek-out", help="FVEK as hex (and FILE.dislocker in dislocker's -k format)")
    ap.add_argument("--clear-key", action="store_true")
    ap.add_argument("--damage", default="", help="comma list of metadata copies (1-3) to damage")
    ap.add_argument("--seed", type=int, default=1)
    a = ap.parse_args()
    with open(a.plain, "rb") as f:
        plain = f.read()
    rp = recovery_password(random.Random(a.seed + 100)) if a.recovery_password_out else None
    pw = open(a.password_file, "rb").read().rstrip(b"\n") if a.password_file else None
    method = METHOD_IDS[a.method]
    vol, extra = build(plain, method, recovery=rp, password=pw, bek=bool(a.bek_out), clear=a.clear_key,
                       seed=a.seed, damage={int(x) for x in a.damage.split(",") if x})
    with open(a.out, "xb") as f:
        f.write(vol)
    if rp:
        with open(a.recovery_password_out, "x") as f:
            f.write(rp + "\n")
    if a.bek_out:
        with open(a.bek_out, "xb") as f:
            f.write(extra["bek"])
    if a.fvek_out:
        with open(a.fvek_out, "x") as f:
            f.write(extra["fvek"].hex() + "\n")
        with open(a.fvek_out + ".dislocker", "xb") as f:        # dislocker -k: method (2 bytes) + 64-byte key
            f.write(struct.pack("<H", method) + extra["fvek"].ljust(64, b"\0"))


if __name__ == "__main__":
    main()
