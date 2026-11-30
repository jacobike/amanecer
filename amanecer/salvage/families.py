"""Which catalogued partial-encryption layout a file fits (`amanecer salvage --identify`), and the
one layout whose footer gives the exact ciphertext positions (Medusa).

Everything here comes from public analyses collected in research/intermittent-encryption.md; the
"row" in each match names the row of that file's summary table. Evidence and confidence:
  high    a parsed footer whose fields agree with the file (size, interval), or an exact marker
          with the layout it belongs to
  medium  a marker or a footer size alone
  low     only the shape of the damaged regions (several families share most shapes)

MedusaLocker (row "MedusaLocker") is a different family from Medusa. Its v3 configuration
(Cyderes, "MedusaLocker v3 Ransomware Explained") sets nEncryptionBlockBytes 750,016,
nEncryptionSkipBytes 250,048 and nEncryptionLimitBytes 7,707,136. These are configuration values,
so other builds may differ: the stripe is inferred from the file, and only a match to the v3
defaults is named "v3". No footer or marker in the file is documented (CISA AA22-181A, VMware TAU).

Medusa (row "Medusa"; KIISC journal, "A Method for Recovering Files Infected by Medusa
Ransomware", koreascience.or.kr JAKO202623839645258): 4096-byte AES-256-CBC blocks with the same
key and IV; files under 8 KB fully encrypted; otherwise cycles of N blocks (N > 1, chosen by file
size) with only the first block of each cycle encrypted, and the final cycle's first and last
block; PKCS#7 padding only when the last block is shorter than 4096 bytes; a 344-byte footer with
a signature, the original size, N, the encrypted file key and a SHA-512 of the public key. The
paper's figure with the footer's field offsets could not be read, so the footer is recognised by
content: an integer equal to the original size (the body length minus 0-16 bytes of padding) and
a small integer N next to it, confirmed by the predicted ciphertext blocks looking random and
the others not. The paper also describes key recovery by brute-forcing a weak seed; that is not
implemented here.
"""
from __future__ import annotations

import struct

from . import regions

MEDUSA_FOOTER = 344
MEDUSA_BLOCK = 4096


def medusa_regions(orig: int, n: int):
    """Ciphertext byte ranges of the original file, per the published layout. The last range runs
    to the end of the padded body."""
    nb = -(-orig // MEDUSA_BLOCK)
    if orig < 8192:
        idx = list(range(nb))
    else:
        idx = [i for i in range(nb) if i % n == 0]
        if nb - 1 not in idx:
            idx.append(nb - 1)
    out = []
    for i in idx:
        s = i * MEDUSA_BLOCK
        ln = min(MEDUSA_BLOCK, orig - s)
        if ln < MEDUSA_BLOCK:
            ln = (ln // 16 + 1) * 16           # PKCS#7: 1-16 bytes of padding
        out.append((s, ln))
    return out


def medusa_footer(data: bytes):
    """-> dict(original_size, interval, regions, confidence, evidence) or None."""
    if len(data) < MEDUSA_FOOTER + 16:
        return None
    body = len(data) - MEDUSA_FOOTER
    foot = data[body:]
    best = None
    for fmt, w in (("<Q", 8), ("<I", 4)):
        for o in range(0, MEDUSA_FOOTER - w + 1):
            v, = struct.unpack_from(fmt, foot, o)
            if not (body - 16 <= v <= body) or v == 0:
                continue
            # padding must make the body length exact
            last = v % MEDUSA_BLOCK
            pad = 0 if last == 0 else 16 - last % 16
            if v + pad != body:
                continue
            for d in (w, -w, 2 * w, -2 * w, 4, -4, 8, -8):
                q = o + d
                if not (0 <= q <= MEDUSA_FOOTER - 4):
                    continue
                n, = struct.unpack_from("<I", foot, q)
                if 2 <= n <= 1 << 16 or (v < 8192 and n in (0, 1)):
                    score = _fit(data, v, max(n, 2))
                    if best is None or score > best[0]:
                        best = (score, v, n, o, q)
    if best is None:
        return None
    score, v, n, o, q = best
    if score < 0.6:
        return None
    return dict(family_row="Medusa", original_size=v, interval=n, regions=medusa_regions(v, max(n, 2)),
                confidence="high" if score >= 0.9 else "medium",
                evidence=f"344-byte footer: original size {v} at footer offset {o}, interval {n} at {q}; "
                         f"{score:.0%} of predicted blocks fit (cipher blocks random, others not)")


def _fit(data: bytes, orig: int, n: int) -> float:
    regs = medusa_regions(orig, n)
    enc = {s // MEDUSA_BLOCK for s, _l in regs}
    nb = -(-orig // MEDUSA_BLOCK)
    good = total = 0
    for i in range(min(nb, 4096)):
        blk = data[i * MEDUSA_BLOCK:min(orig, (i + 1) * MEDUSA_BLOCK)]
        if len(blk) < 256:
            continue
        r = sum(1 for k in range(0, len(blk) - 63, 256) if regions.looks_random(blk[k:k + 64]))
        frac = r / max(1, len(range(0, len(blk) - 63, 256)))
        total += 1
        if i in enc:
            good += frac >= 0.9
        else:
            good += 1 if frac < 0.9 else 0.5      # compressed plaintext also looks random
    return good / total if total else 0.0


# shapes in the catalogue, as (row, test on classify() output)
def _shape_matches(p: dict):
    pat, out = p.get("pattern"), []
    ch, sk, hd = p.get("chunk"), p.get("skip"), p.get("head")
    if pat in ("fixed-stripe", "head+stripe") and ch == 64 and sk in (128, 192, 6336):
        out.append(("Black Basta", "64-byte chunks, skip %s" % sk + (", head %d" % hd if hd else "")))
    if pat == "fixed-stripe" and ch == 16 and sk == 16:
        out.append(("LockFile", "every other 16 bytes"))
    if pat in ("fixed-stripe", "head+stripe") and ch and sk and ch == 0x100000 and sk == 0x200000:
        out.append(("RansomHub", "1 MiB encrypted, 2 MiB skipped"))
    if pat in ("fixed-stripe",) and ch and ch == sk and ch == 0x100000:
        out.append(("Play", "alternating 1 MiB chunks"))
    if pat == "fixed-stripe" and ch == 4096:
        out.append(("Hive (Go)", "4 KiB encrypted blocks with skips"))
    if pat in ("fixed-stripe", "size-tiered-skip") and ch in (1_000_000, 0xF4240):
        out.append(("Lynx", "1,000,000-byte blocks"))
    if pat in ("fixed-stripe", "head+stripe") and ch and sk and ch >= 2 * sk and ch >= 1 << 16:
        exact = abs(ch - 750_016) <= 64 and abs(sk - 250_048) <= 64
        out.append(("MedusaLocker" + (" v3 (default config)" if exact else " (config-dependent stripe)"),
                    f"{ch}-byte encrypted blocks with {sk}-byte skips (encrypted blocks longer than the skips)"))
    if pat == "growing-gap":
        out.append(("Interlock", "linearly growing gaps"))
    if pat == "fixed-count":
        out.append(("Rhysida", f"{p.get('chunks')} chunks at size/{p.get('divisor')} offsets"))
    if pat == "percent-spread":
        out.append(("BlackCat/ALPHV, Mallox v1, Royal", f"{p.get('percent')}% of each of {p.get('blocks')} blocks"))
    if pat == "head-only" and hd in (4096, 0x80000, 0x100000, 0x200000):
        out.append(("LockBit 2.0 / DarkSide / BlackMatter / REvil / Qilin", f"head of {hd} bytes"))
    if pat in ("size-tiered-skip", "head+size-tiered-skip") and ch == 0x100000:
        out.append(("Cuba", "1 MiB encrypted then a size-tiered skip"))
    return out


def identify(data: bytes, pattern: dict | None = None, trailer: dict | None = None) -> list[dict]:
    out = []
    pre, why = regions.prepended_header(data)
    if pre:
        out.append(dict(family_row="Cuba", confidence="high", evidence=why))
    for m in regions.trailer_markers(data):
        row = m["meaning"].split("row '")[-1].rstrip("')") if "row '" in m["meaning"] else m["meaning"]
        out.append(dict(family_row=row, confidence="high", evidence=m["meaning"]))
    md = medusa_footer(data)
    if md:
        out.append({k: v for k, v in md.items() if k != "regions"})
    if trailer and trailer.get("length") in regions.FOOTER_SIZES:
        out.append(dict(family_row=regions.FOOTER_SIZES[trailer["length"]], confidence="medium",
                        evidence=f"{trailer['length']} bytes after the format's own end"))
    for row, ev in _shape_matches(pattern or {}):
        out.append(dict(family_row=row, confidence="low", evidence="damage shape: " + ev))
    return out
