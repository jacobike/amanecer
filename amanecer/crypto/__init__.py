"""Encrypted volumes opened with keys the user supplies: BitLocker (bitlocker.py), LUKS1/LUKS2 (luks.py).

Nothing here guesses or brute-forces a key. A key is read from a file or from stdin (never from the
command line, where it would land in shell history and the process list), is held only in memory, and
is never logged, printed or written to a report: reports name the *kind* of key that worked and the
key protector's identifier, never the key.

`unlock.UnlockedImage` turns an unlocked volume into a read-only `core.image.BaseImage`, so every
command that reads an image (recover, file listing, shadow copies, salvage of the guest, ...) works on
the plaintext without knowing it was encrypted. The ciphers come from the optional `cryptography`
package (`pip install amanecer[crypto]`).
"""
