#!/usr/bin/env python3
"""Fuzz targets for the encrypted-volume parsers: BitLocker volume header + FVE metadata (+ .BEK
files) and LUKS1 / LUKS2 headers (binary header, JSON metadata, key slots). Same driver and options
as fuzz_parsers.py; needs the optional `cryptography` package.

  python3 tests/fuzz/fuzz_crypto.py [--target bitlocker] [--seconds 60]
  python3 tests/fuzz/fuzz_crypto.py --replay FILE ...

Seeds are synthetic volumes made on the fly by tests/crypto/bitlocker_gen.py (clear-key protector, so
no key stretching per input) and tests/crypto/luks_gen.py (few AF stripes, 1 PBKDF2 iteration).
Mutations go to the metadata (where the parsers look), not to the encrypted data. KDF cost limits
are lowered for the run so a mutated iteration count shows up as a parse result, not as a hang.
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, ROOT)
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(ROOT, "tests", "crypto"))
import fuzz_parsers as FP  # noqa: E402

PLAIN = bytes(1 << 20)


def _bl_seed():
    import bitlocker_gen as G
    vol, x = G.build(PLAIN, 0x8004, clear=True, bek=True, seed=11)
    from amanecer.crypto import bitlocker as B
    md = B.parse_volume_header(vol[:512])["metadata_offsets"]
    return (vol, tuple(md), x["bek"])


def _bl_mut(R, seed):
    vol, offs, bek = seed
    b = bytearray(vol)
    where = R.choice((0,) + offs)
    n = 512 if where == 0 else 1024
    b[where:where + n] = FP.mutate_bytes(R, bytes(b[where:where + n]), max_len=n)
    return (bytes(b), offs, bek)


def _bl_run(inp):
    from amanecer.crypto.bitlocker import BitLockerVolume
    vol = inp[0]
    v = BitLockerVolume(lambda o, n: vol[o:o + n].ljust(n, b"\0") if o >= 0 else bytes(n),
                        len(vol), None)
    v.read(0, 8192)
    v.info()


def _bek_seed():
    return _bl_seed()[2]


def _bek_run(data):
    from amanecer.crypto import bitlocker as B
    B.parse_bek(data)


def _luks_seed(ver):
    import luks_gen
    mk = luks_gen.luks1 if ver == 1 else luks_gen.luks2
    vol, _k = mk(bytes(64 * 1024), b"synthetic", iters=1, stripes=4)
    return vol


def _luks_mut(ver):
    def mut(R, vol):
        b = bytearray(vol)
        if ver == 1:
            lo, hi = 0, 4096
        else:
            lo, hi = R.choice(((0, 512), (4096, 0x4000), (0x4000, 0x4200), (0x5000, 0x8000)))
        b[lo:hi] = FP.mutate_bytes(R, bytes(b[lo:hi]), max_len=hi - lo)
        if ver == 2 and R.random() < 0.5:           # keep the checksum right half the time, so the JSON is parsed
            import hashlib
            for off in (0, 0x4000):
                hdr = bytearray(b[off:off + 0x4000])
                hdr[0x1C0:0x200] = bytes(64)
                b[off + 0x1C0:off + 0x1E0] = hashlib.sha256(bytes(hdr)).digest()
        return bytes(b)
    return mut


def _luks_run(vol):
    from amanecer.crypto import keys, luks
    luks.MAX_ITER = 1 << 12                       # bounded KDF cost while fuzzing
    luks.MAX_STRIPES = 1 << 10
    v = luks.LuksVolume(lambda o, n: vol[o:o + n].ljust(n, b"\0") if o >= 0 else bytes(n),
                        len(vol), keys.Secret("passphrase", b"synthetic"))
    v.read(0, 4096)


def targets():
    return {
        "bitlocker:metadata": (_bl_seed, _bl_run, _bl_mut, (ValueError,)),
        "bitlocker:bek": (_bek_seed, _bek_run, FP.mutate_bytes, (ValueError,)),
        "luks:1": (lambda: _luks_seed(1), _luks_run, _luks_mut(1), (ValueError,)),
        "luks:2": (lambda: _luks_seed(2), _luks_run, _luks_mut(2), (ValueError,)),
    }


if __name__ == "__main__":
    FP.targets = targets
    sys.exit(FP.main())
