#!/usr/bin/env python3
"""Compare a decrypted BitLocker volume with the plaintext it was made from.

  compare_plain.py PLAIN DECRYPTED BITLOCKER_IMAGE
  compare_plain.py PLAIN amanecer:KEYTYPE:KEYFILE BITLOCKER_IMAGE    # decrypt with amanecer first

Prints "identical" or "identical except reserved" (the metadata / relocated-header regions, which
every reader returns as zeros), or the first differing offsets. Exit 0 on a match.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))


def main():
    plain_p, dec_p, bl_p = sys.argv[1:4]
    plain = open(plain_p, "rb").read()
    from amanecer.core.image import RawImage
    from amanecer.crypto.bitlocker import BitLockerVolume
    from amanecer.crypto.keys import read_secret
    img = RawImage(bl_p)
    if dec_p.startswith("amanecer:"):
        _, kt, kf = dec_p.split(":", 2)
        vol = BitLockerVolume(img.read, img.size, read_secret(kt, kf))
        dec = vol.read(0, vol.size)
    else:
        if not os.path.exists(dec_p) or os.path.getsize(dec_p) == 0:
            print("no output (tool refused or failed)")
            return 1
        dec = open(dec_p, "rb").read()
        vol = BitLockerVolume(img.read, img.size, _any_key(bl_p))
    reserved = vol.reserved
    if len(dec) < len(plain):
        print(f"short output: {len(dec)} of {len(plain)} bytes")
        return 1
    bad = []
    for s in range(0, len(plain), 512):
        if dec[s:s + 512] != plain[s:s + 512]:
            if any(o <= s < o + n for o, n in reserved) and dec[s:s + 512] == bytes(512):
                continue
            bad.append(s)
    if bad:
        print(f"{len(bad)} sectors differ, first at {bad[0]:#x}")
        return 1
    print("identical (reserved metadata regions read as zeros)")
    return 0


def _any_key(bl_p):
    """Third-party outputs only need the reserved-region list: open with the FVEK file next to
    the image (written by bitlocker_gen.py --fvek-out)."""
    from amanecer.crypto.keys import read_secret
    m = os.path.basename(bl_p)[3:-4]
    d = os.path.dirname(os.path.abspath(bl_p))
    for cand in (f"fvek-{m}.hex",):
        p = os.path.join(d, cand)
        if os.path.exists(p):
            return read_secret("fvek", p)
    rp = os.path.join(d, f"rp-{m}.txt")
    return read_secret("recovery-password", rp)


if __name__ == "__main__":
    sys.exit(main())
