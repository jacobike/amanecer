# Encrypted volumes: BitLocker and LUKS

amanecer opens a BitLocker or LUKS volume **only with a key you supply**. It never guesses,
brute-forces or "recovers" a key. With the key, every command that reads an image (`recover`,
`repair`, `shadows`, `image info/convert`, and anything added later through `core.image.Image`)
reads the plaintext, read-only, as if the input were the decrypted volume. The
standalone `amanecer` command includes cryptography. The Python reference at
`python -m amanecer` uses the `cryptography` package from the `[crypto]` extra.

```
amanecer image info disk.img --unlock auto --key-type recovery-password --key-file rp.txt
amanecer recover disk.img -o out/ --unlock bitlocker --key-type bek --key-file 'E:\\4A1B....BEK'
amanecer shadows list disk.img --unlock bitlocker --key-type password --key-prompt
amanecer recover luks.img -o out/ --unlock luks --key-type passphrase --key-stdin < pass.txt
amanecer image convert disk.img plain.raw --unlock auto --key-type fvek --key-file fvek.hex
```

## Keys

Keys are read from a file (`--key-file`), from standard input (`--key-stdin`) or from the terminal
without echo (`--key-prompt`). There is deliberately no option that takes the key itself: it would
end up in the shell history and in the process list. Keys stay in memory, are never logged, never
printed, never written to a report (reports name the protector that worked, e.g. "recovery
password protector c324c985-..."), and are dropped when the command ends.

| `--key-type` | Volume | Content of the file |
|---|---|---|
| `recovery-password` | BitLocker | the 48-digit recovery password (dashes and spaces optional) |
| `password` | BitLocker | the user password, UTF-8 (a trailing newline is ignored) |
| `bek` | BitLocker | the startup key file (`*.BEK`) as Windows wrote it |
| `fvek` / `vmk` | BitLocker | the full-volume encryption key / volume master key, hex or raw |
| `passphrase` | LUKS | the passphrase (one trailing newline is ignored, as cryptsetup does on a terminal) |
| `keyfile` | LUKS | a key file, used byte for byte (like `cryptsetup --key-file`) |
| `master-key` | LUKS | the volume key, hex or raw (`cryptsetup luksDump --dump-volume-key`) |

A BitLocker volume whose protectors are suspended (a "clear key" protector) opens with
`--unlock bitlocker` and no key.

`--unlock auto` looks for the volume on the whole image and on every MBR or GPT partition; give
`--unlock-offset BYTES` when it is elsewhere. The unlocked image is the volume itself (its file
system starts at offset 0); other partitions of the same disk are not visible in that run.

## BitLocker

Implemented from Joachim Metz's *BitLocker Drive Encryption (BDE) format specification* (libbde
documentation) and checked against the descriptions in dislocker (Romain Coltel et al.); no code
from either was used.

- Windows 7 and later volumes (metadata version 2), fixed and removable.
- AES-CBC 128/256 with and without the Elephant diffuser, AES-XTS 128/256.
- Recovery password, user password, startup key (.BEK), clear key, raw VMK, raw FVEK.
- **All three metadata copies** are read independently. A copy with a broken signature, bad sizes
  or an AES-CCM tag that does not verify is skipped and the next one is tried; the report notes
  which copy unlocked the volume. If the volume header is gone, the volume is scanned for metadata
  blocks.
- The relocated first sectors (the original boot sector) are read from where BitLocker moved them;
  the metadata areas themselves read as zeros, as in dislocker and libbde.
- Sectors beyond the "encrypted volume size" of a volume whose conversion was interrupted are read
  as plaintext.

Not supported: Windows Vista volumes, BitLocker To Go readers for FAT volumes made by Vista,
TPM-based protectors (the TPM is needed; use the recovery password), network unlock.

Speed: AES-XTS and plain AES-CBC run at the speed of the `cryptography` package; the Elephant
diffuser (Windows 7 and earlier defaults) is pure Python, about 4 MB/s.

## LUKS

Implemented from the LUKS1 (1.2.3) and LUKS2 on-disk format specifications (cryptsetup project).

- LUKS1 and LUKS2; AES in `xts-plain64`, `xts-plain`, `cbc-essiv:sha256`, `cbc-plain`, `cbc-plain64`,
  `ecb`; LUKS2 sector sizes 512-4096 and `iv_tweak`.
- Key slots with PBKDF2 (any hash), and for LUKS2 Argon2id (`cryptography` >= 44). Argon2i slots
  are reported as unsupported (the `cryptography` package offers Argon2id only).
- Both LUKS2 header copies are checksum-checked; when the primary is damaged the secondary is used.

Not supported: Serpent, Twofish and other non-AES ciphers, detached headers, reencryption in
progress, dm-integrity segments. VeraCrypt is not supported.

## How this was validated, and what that does not prove

- **LUKS:** volumes made by `cryptsetup` 2.7.5 (`tests/crypto/make_luks.sh`, offline
  `reencrypt --encrypt` of a synthetic ext4; LUKS1 by `cryptsetup convert`) for LUKS2 XTS (512 and
  4096-byte sectors, PBKDF2 and Argon2id, passphrase and key file), CBC-ESSIV, CBC-plain64, and
  LUKS1 XTS and CBC-ESSIV: the plaintext read by amanecer equals the original ext4, byte for byte,
  with the passphrase or key file and with the dumped volume key.
- **BitLocker:** two kinds of test volume. Two volumes were encrypted by Windows 11
  (`tests/realwin/media/bitlocker.ps1`): XTS-AES 128 with a recovery password and a .BEK, and
  AES-CBC 256 with a recovery password and a user password. From each, amanecer and dislocker
  return all 40 files with the hashes Windows recorded, and so does libbde with the recovery
  passwords (`tests/realwin/bitlocker/`, [results](../research/validation.md#bitlocker-volumes-written-by-windows)); the images are
  not in the repository. The other volumes are written by `tests/crypto/bitlocker_gen.py`, from
  the libbde documentation, over a synthetic NTFS made by mkntfs. Each generated volume (all six
  methods; recovery password, password, .BEK and FVEK) was decrypted by **dislocker 0.7.3** and **libbde 20240502 (bdemount)**: both tools' output equals
  the original NTFS byte for byte, outside the reserved metadata areas, which all three readers
  return as zeros (`tests/crypto/crosscheck_bitlocker.sh`, results in `tests/crypto/README.md`).
  This shows that amanecer agrees with two independent implementations on the structures the
  writer emits. The Windows 11 volumes cover two methods on one build. Neither set shows that
  every volume Windows writes is read: other builds, the diffuser methods as Windows writes them,
  other metadata area sizes and a volume mid-conversion are not tested. Treat a first real-world
  volume as a test, and compare with dislocker or libbde when it matters.
