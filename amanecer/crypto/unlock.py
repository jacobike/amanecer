"""Find an encrypted volume on an input image and expose its plaintext as a read-only image.

`UnlockedImage(inner, spec)` is a `core.image.BaseImage`: the decrypted volume, starting at offset 0
(the file system's boot sector), read-only, nothing cached on disk. Every command that opens its input
through `core.image.Image` gets it when the user passes `--unlock` (see `add_unlock_args`).
"""
from __future__ import annotations

import struct
from dataclasses import dataclass

from ..core.image import BaseImage
from . import bitlocker, luks
from .keys import KINDS, Secret, prompt_secret, read_secret


@dataclass
class UnlockSpec:
    scheme: str = "auto"            # auto | bitlocker | luks
    secret: Secret | None = None
    offset: int | None = None       # byte offset of the encrypted volume on the input; None = find it


def candidates(read, size: int) -> list[tuple[int, int]]:
    """(offset, length) of the whole image and of every MBR / GPT partition."""
    out = [(0, size)]
    s0 = read(0, 512)
    if s0[510:512] == b"\x55\xaa" and not bitlocker.is_bitlocker(s0):
        hdr = read(512, 512)
        if hdr[:8] == b"EFI PART":
            ent_lba, n, esz = struct.unpack_from("<QII", hdr, 72)
            if 128 <= esz <= 4096:
                ents = read(ent_lba * 512, min(n * esz, 128 * 1024))
                for i in range(min(n, len(ents) // esz)):
                    e = ents[i * esz:(i + 1) * esz]
                    if e[:16] == bytes(16):
                        continue
                    first, last = struct.unpack_from("<QQ", e, 32)
                    if first and last >= first:
                        out.append((first * 512, (last - first + 1) * 512))
        else:
            for i in range(4):
                e = s0[446 + 16 * i:462 + 16 * i]
                start, count = struct.unpack_from("<II", e, 8)
                if e[4] and start and count:
                    out.append((start * 512, count * 512))
    return [(o, min(n, size - o)) for o, n in out if 0 <= o < size]


def find_encrypted(read, size: int) -> list[tuple[int, int, str]]:
    found = []
    for o, n in candidates(read, size):
        head = read(o, 4096)
        if bitlocker.is_bitlocker(head):
            found.append((o, n, "bitlocker"))
        elif luks.is_luks(head):
            found.append((o, n, "luks"))
    return found


class UnlockedImage(BaseImage):
    kind = "unlocked"

    def __init__(self, inner, spec: UnlockSpec, log=lambda *a: None):
        self.inner, self.path = inner, getattr(inner, "path", "")
        self.notes = []
        found = find_encrypted(inner.read, inner.size)
        if spec.offset is not None:
            pick = [f for f in found if f[0] == spec.offset] or [(spec.offset, inner.size - spec.offset, spec.scheme)]
        else:
            pick = [f for f in found if spec.scheme in ("auto", f[2])]
        if not pick:
            raise ValueError(f"{self.path}: no {'' if spec.scheme == 'auto' else spec.scheme + ' '}encrypted volume "
                             f"found (whole image, MBR or GPT partitions); give --unlock-offset if it is elsewhere")
        if len(pick) > 1:
            self.notes.append("several encrypted volumes: opening the one at "
                              f"{pick[0][0]:#x}; others at {', '.join(hex(p[0]) for p in pick[1:])} "
                              "(choose with --unlock-offset)")
        off, length, scheme = pick[0]
        if scheme == "auto":
            head = inner.read(off, 4096)
            scheme = "bitlocker" if bitlocker.is_bitlocker(head) else "luks" if luks.is_luks(head) else "bitlocker"
        self.volume_offset = off

        def vread(o, n, _off=off):
            return inner.read(_off + o, n)
        cls = bitlocker.BitLockerVolume if scheme == "bitlocker" else luks.LuksVolume
        self.vol = cls(vread, length, spec.secret, log)
        self.size = self.vol.size
        self.notes += self.vol.notes
        self.kind = f"{scheme} (unlocked, read-only)"

    def _read(self, offset: int, length: int) -> bytes:
        return self.vol.read(offset, length)

    def info(self) -> dict:
        d = dict(self.inner.info()) if hasattr(self.inner, "info") else {}
        return dict(d, kind=self.kind, size=self.size, encrypted_volume_offset=self.volume_offset,
                    encryption=self.vol.info(), notes=self.notes)

    def verify(self, log=print) -> dict:
        return self.inner.verify(log) if hasattr(self.inner, "verify") else BaseImage.verify(self, log)

    def close(self):
        self.inner.close()


SCHEMES = ("auto", "bitlocker", "luks")


def add_unlock_args(parser) -> None:
    g = parser.add_argument_group("encrypted volumes (keys are read from a file or stdin, never argv)")
    g.add_argument("--unlock", choices=SCHEMES, metavar="{auto,bitlocker,luks}",
                   help="open a BitLocker or LUKS volume on the input with the key given below, and read "
                        "its plaintext (read-only, nothing written)")
    g.add_argument("--key-type", choices=KINDS,
                   help="what the key is: " + ", ".join(KINDS) + " (BitLocker without a key: clear-key only)")
    k = g.add_mutually_exclusive_group()
    k.add_argument("--key-file", metavar="PATH", help="read the key from this file")
    k.add_argument("--key-stdin", action="store_true", help="read the key from standard input")
    k.add_argument("--key-prompt", action="store_true", help="ask for the key on the terminal (not echoed)")
    g.add_argument("--unlock-offset", type=lambda x: int(x, 0), metavar="BYTES",
                   help="byte offset of the encrypted volume (default: the whole image or a partition)")


def spec_from_args(a) -> UnlockSpec | None:
    if not getattr(a, "unlock", None):
        if any(getattr(a, k, None) for k in ("key_file", "key_stdin", "key_prompt")):
            raise ValueError("a key was given without --unlock")
        return None
    secret = None
    if a.key_file or a.key_stdin or a.key_prompt:
        if not a.key_type:
            raise ValueError("--key-type is required with a key (e.g. recovery-password, passphrase)")
        secret = prompt_secret(a.key_type) if a.key_prompt else read_secret(a.key_type, "-" if a.key_stdin else a.key_file)
    elif a.key_type:
        raise ValueError("--key-type given without --key-file, --key-stdin or --key-prompt")
    return UnlockSpec(a.unlock, secret, a.unlock_offset)
