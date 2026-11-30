# Encrypted-volume test data and cross-checks

Synthetic data only: every plaintext volume is made by mkntfs / mkfs.ext4 from generated files, and
every key, password and recovery password is made up for the test.

| File | What it does |
|---|---|
| `Dockerfile` | Debian trixie with cryptsetup 2.7.5, dislocker 0.7.3, libbde-utils 20240502, ntfs-3g, python3-cryptography |
| `bitlocker_gen.py` | writes a BitLocker (Windows 7+ layout) volume over a plaintext volume, from the libbde documentation: three metadata copies with CRC-32 validation, recovery-password / password / startup-key / clear-key protectors, relocated volume header, any of the six methods; `--damage` breaks metadata copies |
| `crosscheck_bitlocker.sh` | makes an 8 MiB NTFS, encrypts it with every method, and decrypts with dislocker (recovery password, password, .BEK, FVEK), libbde (`bdeinfo`, `bdemount`) and amanecer (all four key kinds); compares with the original |
| `compare_plain.py` | the comparison: identical outside the reserved metadata areas, which every reader returns as zeros |
| `make_luks.sh` | LUKS1/LUKS2 volumes made by cryptsetup (offline `reencrypt --encrypt`; LUKS1 by `convert`) over a synthetic ext4 |
| `luks_gen.py` | a minimal LUKS1/LUKS2 writer for the unit tests, which must run without Docker |

```
docker build -t amanecer-crypto-test tests/crypto
docker run --rm --device /dev/fuse --cap-add SYS_ADMIN -v "$PWD":/src:ro -v "$WORK":/work \
    amanecer-crypto-test sh /src/tests/crypto/crosscheck_bitlocker.sh
docker run --rm -v "$PWD":/src:ro -v "$WORK":/work amanecer-crypto-test sh /src/tests/crypto/make_luks.sh
AMANECER_LUKS_DIR="$WORK/luks" python -m unittest tests.test_crypto
```

## Results (2026-11-27)

BitLocker, 8 MiB NTFS, byte comparison of the decrypted volume with the original:

| Method | dislocker 0.7.3 (rp / pw / .BEK / FVEK) | libbde bdemount (rp) | amanecer (rp / pw / .BEK / FVEK) |
|---|---|---|---|
| AES-XTS 128 | identical x4 | identical | identical x4 |
| AES-XTS 256 | identical x4 | identical | identical x4 |
| AES-CBC 128 | identical x4 | identical | identical x4 |
| AES-CBC 256 | identical x4 | identical | identical x4 |
| AES-CBC 128 + diffuser | identical x4 | identical | identical x4 |
| AES-CBC 256 + diffuser | identical x4 | identical | identical x4 |
| copies 1 and 2 damaged | refuses (reads copy 1 only) | - | identical (copy 3) |

`bdeinfo` 20240502 also opened every volume with the password (`-p`) and the startup key (`-s`).
The older libbde 20190102 (Debian bookworm) refuses AES-XTS 256 ("tweak key value too small"), a
limitation of that version.

LUKS, 16 MiB ext4, decrypted payload equal to the original with the passphrase / key file and with
the dumped volume key: LUKS2 aes-xts-plain64 (512-byte sectors, PBKDF2), LUKS2 aes-xts-plain64
(4096-byte sectors, Argon2id, key file), LUKS2 aes-cbc-essiv:sha256, LUKS2 aes-cbc-plain64, LUKS1
aes-xts-plain64, LUKS1 aes-cbc-essiv:sha256.

## What this does not show

The BitLocker volumes in this folder come from the project's own writer, not from Windows. Two
independent readers agree with amanecer on them, which checks the key derivation, AES-CCM key
unwrapping, the sector ciphers (including the diffuser) and the header relocation, but not
structures the writer never emits. Two volumes encrypted by Windows 11 (XTS-AES 128 and AES-CBC
256) are tested separately: `tests/realwin/media/bitlocker.ps1` makes them and
`tests/realwin/bitlocker/crosscheck.sh` compares amanecer, dislocker and libbde on them
([results](../../research/validation.md#bitlocker-volumes-written-by-windows)).
