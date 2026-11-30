"""Block-cipher primitives over the optional `cryptography` package, with one clear error when it is
missing. Only AES is offered: it is what BitLocker always uses and what nearly every LUKS volume uses."""
from __future__ import annotations


class CryptoUnavailable(ValueError):
    pass


def _c():
    try:
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    except ImportError as e:
        raise CryptoUnavailable("opening an encrypted volume needs the optional 'cryptography' package: "
                                "pip install 'amanecer[crypto]'") from e
    return Cipher, algorithms, modes


def check_available() -> None:
    _c()


def ecb_encrypt(key: bytes, data: bytes) -> bytes:
    Cipher, algorithms, modes = _c()
    e = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
    return e.update(data) + e.finalize()


def ecb_decrypt(key: bytes, data: bytes) -> bytes:
    Cipher, algorithms, modes = _c()
    d = Cipher(algorithms.AES(key), modes.ECB()).decryptor()
    return d.update(data) + d.finalize()


def cbc_decrypt(key: bytes, iv: bytes, data: bytes) -> bytes:
    Cipher, algorithms, modes = _c()
    d = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
    return d.update(data) + d.finalize()


def cbc_encrypt(key: bytes, iv: bytes, data: bytes) -> bytes:
    Cipher, algorithms, modes = _c()
    e = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
    return e.update(data) + e.finalize()


def xts_decrypt(key: bytes, tweak: bytes, data: bytes) -> bytes:
    Cipher, algorithms, modes = _c()
    d = Cipher(algorithms.AES(key), modes.XTS(tweak)).decryptor()
    return d.update(data) + d.finalize()


def xts_encrypt(key: bytes, tweak: bytes, data: bytes) -> bytes:
    Cipher, algorithms, modes = _c()
    e = Cipher(algorithms.AES(key), modes.XTS(tweak)).encryptor()
    return e.update(data) + e.finalize()


def ccm_decrypt(key: bytes, nonce: bytes, ciphertext: bytes, tag: bytes) -> bytes | None:
    """AES-CCM (no associated data); None when the tag does not verify (wrong key or damaged data)."""
    _c()
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives.ciphers.aead import AESCCM
    try:
        return AESCCM(key, tag_length=len(tag)).decrypt(nonce, ciphertext + tag, None)
    except (InvalidTag, ValueError):
        return None


def ccm_encrypt(key: bytes, nonce: bytes, plaintext: bytes) -> tuple[bytes, bytes]:
    """(ciphertext, 16-byte tag)."""
    _c()
    from cryptography.hazmat.primitives.ciphers.aead import AESCCM
    out = AESCCM(key, tag_length=16).encrypt(nonce, plaintext, None)
    return out[:-16], out[-16:]
