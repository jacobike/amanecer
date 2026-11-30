"""File-type evidence shared by every format: leading magic bytes and trailing markers per
extension, and a plausibility test for text. Add a format here and every container gains
anchors for it."""
from __future__ import annotations

MAGIC = {
    "jpg": [b"\xff\xd8\xff"], "jpeg": [b"\xff\xd8\xff"], "png": [b"\x89PNG"], "gif": [b"GIF8"],
    "pdf": [b"%PDF"], "zip": [b"PK\x03\x04"], "docx": [b"PK\x03\x04"], "xlsx": [b"PK\x03\x04"],
    "pptx": [b"PK\x03\x04"], "odt": [b"PK\x03\x04"], "doc": [b"\xd0\xcf\x11\xe0"], "xls": [b"\xd0\xcf\x11\xe0"],
    "ppt": [b"\xd0\xcf\x11\xe0"], "msg": [b"\xd0\xcf\x11\xe0"], "bmp": [b"BM"], "exe": [b"MZ"], "dll": [b"MZ"],
    "tif": [b"II*\0", b"MM\0*"], "tiff": [b"II*\0", b"MM\0*"], "rtf": [b"{\\rtf"], "7z": [b"7z\xbc\xaf"],
    "rar": [b"Rar!"], "pst": [b"!BDN"], "ost": [b"!BDN"], "sqlite": [b"SQLite format 3"],
    "mp3": [b"ID3", b"\xff\xfb"], "wav": [b"RIFF"], "avi": [b"RIFF"],
    "evtx": [b"ElfFile"], "lnk": [b"L\0\0\0"],
}
# Not every file of these names is of that type. ".db" is SQLite, but also Windows' Thumbs.db (OLE)
# and Berkeley DB; XML need not start with a declaration ("<!DOCTYPE"); HTML may follow a CGI header.
# Those are checked as text (TEXT) or not at all. OLE names (doc, xls, ppt, msg) are text files
# on other systems (Tcl message catalogues, plain-text ".doc"): a text start is no evidence either
# way for them (`signature_check`).
OLE_NAMES = {"doc", "xls", "ppt", "msg"}
# Bytes a complete file of this type ends with: (window, marker). The marker must occur within the
# last `window` bytes. ZIP: end-of-central-directory record (comment up to 42 bytes allowed).
TAIL = {
    "pdf": (32, b"%%EOF"), "jpg": (2, b"\xff\xd9"), "jpeg": (2, b"\xff\xd9"), "png": (12, b"IEND\xaeB`\x82"),
    "gif": (1, b";"), "zip": (64, b"PK\x05\x06"), "docx": (64, b"PK\x05\x06"), "xlsx": (64, b"PK\x05\x06"),
    "pptx": (64, b"PK\x05\x06"), "odt": (64, b"PK\x05\x06"),
}
TEXT = {"txt", "csv", "log", "ini", "xml", "html", "htm", "json", "md", "bat", "ps1", "cfg"}


_NONPRINT = bytes(c for c in range(256) if not (c in (9, 10, 13) or 32 <= c < 127 or c >= 128))


def signature_check(ext: str, head: bytes):
    """True / False: the start of a file named *.ext has / lacks its type's signature;
    None: no evidence (not a catalogued type, or an OLE name holding text)."""
    sigs = MAGIC.get(ext)
    if not sigs:
        return None
    if any(head.startswith(s) for s in sigs):
        return True
    if ext in OLE_NAMES and is_text(head[:512]):
        return None
    return False


def _utf16_text(b: bytes) -> bool:
    """UTF-16 text (Windows writes some CSV and INF files so): every other byte zero, the rest text."""
    if b[:2] in (b"\xff\xfe", b"\xfe\xff"):
        b = b[2:]
    if len(b) < 32:
        return False
    lo, hi = b[0::2], b[1::2]
    if hi.count(0) < len(hi) * 0.95:
        lo, hi = hi, lo                                     # big-endian
    if hi.count(0) < len(hi) * 0.95:
        return False
    return lo.count(0) == 0 and is_text(lo)


def is_text(b: bytes) -> bool:
    if not b:
        return False
    if b.count(0) >= len(b) * 0.3 and _utf16_text(b[:len(b) // 2 * 2]):
        return True
    printable = len(b.translate(None, _NONPRINT))          # bytes left after deleting control bytes
    if len(b) >= 64 and max(b.count(b[:1]), b.count(b[-1:]), b.count(b[len(b) // 2:len(b) // 2 + 1])) > len(b) * 0.9:
        return False                                        # a fill pattern (0xFF, 0xF6, spaces), not text
    return printable / len(b) > 0.97 and b.count(0) < len(b) * 0.01
