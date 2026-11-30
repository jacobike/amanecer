"""Keys supplied by the user, read from a file or stdin, never from argv, never logged.

Key kinds (`--key-type`):
  recovery-password  BitLocker 48-digit recovery password (dashes and spaces ignored)
  password           BitLocker user password (UTF-8 text; one trailing newline removed)
  bek                BitLocker startup key file (.BEK), as written to a USB stick by Windows
  fvek / vmk         BitLocker full-volume encryption key / volume master key, hex or raw bytes
  passphrase         LUKS passphrase (one trailing newline removed, like `cryptsetup` reading a tty)
  keyfile            LUKS key file, used byte for byte (like `cryptsetup --key-file`)
  master-key         LUKS volume (master) key, hex or raw bytes
"""
from __future__ import annotations

import os
import sys

KINDS = ("recovery-password", "password", "bek", "fvek", "vmk", "passphrase", "keyfile", "master-key")
MAX_KEY_BYTES = 1 << 20          # an 8 MiB key file is already absurd; LUKS caps key files at 8 MiB


class Secret:
    """Bytes that never print: repr/str give the kind only, so a traceback or a log line cannot leak them."""

    __slots__ = ("kind", "_b")

    def __init__(self, kind: str, data: bytes):
        self.kind, self._b = kind, bytes(data)

    def reveal(self) -> bytes:
        return self._b

    def __repr__(self):
        return f"<Secret {self.kind}, redacted>"

    __str__ = __repr__

    def __reduce__(self):
        raise TypeError("a Secret cannot be pickled")


def read_secret(kind: str, source: str, stdin=None) -> Secret:
    """Read a key of `kind` from the file `source`, or from stdin when source is "-"."""
    if kind not in KINDS:
        raise ValueError(f"unknown key type {kind!r}; one of {', '.join(KINDS)}")
    if source == "-":
        s = stdin if stdin is not None else sys.stdin
        raw = s.buffer.read(MAX_KEY_BYTES + 1) if hasattr(s, "buffer") else s.read(MAX_KEY_BYTES + 1)
        if isinstance(raw, str):
            raw = raw.encode("utf-8")
    else:
        if not os.path.isfile(source):
            raise ValueError(f"key file {source!r} is not a readable file")
        with open(source, "rb") as f:
            raw = f.read(MAX_KEY_BYTES + 1)
    if len(raw) > MAX_KEY_BYTES:
        raise ValueError("key input is larger than 1 MiB; that is not a key")
    if kind in ("password", "passphrase", "recovery-password"):
        if raw.endswith(b"\r\n"):
            raw = raw[:-2]
        elif raw.endswith(b"\n"):
            raw = raw[:-1]
    if not raw:
        raise ValueError(f"the {kind} read from {'stdin' if source == '-' else 'the key file'} is empty")
    return Secret(kind, raw)


def prompt_secret(kind: str) -> Secret:
    import getpass
    s = getpass.getpass(f"{kind}: ")
    if not s:
        raise ValueError(f"no {kind} entered")
    return Secret(kind, s.encode("utf-8"))


def key_bytes(secret: Secret, sizes=(16, 32, 64)) -> bytes:
    """A raw key given as hex text (any whitespace, optional 0x, ':' or '-' separators) or as raw bytes."""
    b = secret.reveal()
    try:
        t = b.decode("ascii").strip().lower().replace(":", "").replace("-", "").replace(" ", "")
        t = "".join(t.split())
        if t.startswith("0x"):
            t = t[2:]
        h = bytes.fromhex(t)
        if len(h) in sizes:
            return h
    except (UnicodeDecodeError, ValueError):
        pass
    if len(b) in sizes:
        return b
    raise ValueError(f"the {secret.kind} must be {' / '.join(str(s * 8) for s in sizes)} bits, as hex or raw bytes")
