#!/bin/sh
# Make LUKS1/LUKS2 test volumes with cryptsetup, offline (no device mapper needed), from a small ext4
# holding synthetic files. Run inside a throwaway container:
#
#   docker build -t amanecer-crypto-test tests/crypto
#   docker run --rm -v "$WORK":/work amanecer-crypto-test sh /src/tests/crypto/make_luks.sh   (with -v "$PWD":/src:ro)
#
# Writes to /work/luks: plain.img (the 16 MiB ext4), NAME.img (32 MiB, encrypted in place by
# `cryptsetup reencrypt --encrypt`), NAME.key (the passphrase or key file), NAME.vk (volume key, hex),
# manifest.txt. Synthetic keys only.
set -eu
D=/work/luks
rm -rf "$D" && mkdir -p "$D/src/docs" && cd "$D"
printf 'synthetic note\n' > src/note.txt
head -c 300000 /dev/urandom > src/docs/blob.bin
printf '#!/bin/sh\necho synthetic\n' > src/docs/run.sh
truncate -s 32M plain.img
mkfs.ext4 -q -F -b 4096 -d src -L SYNTH plain.img 16M
printf 'synthetic-passphrase-1' > pass.txt
head -c 512 /dev/urandom > keyfile.bin
: > manifest.txt
mk() {  # name, key file, cryptsetup options...
  n=$1; k=$2; shift 2; echo "== $n"
  cp plain.img "$n.img"
  case $n in
    l1-*) # LUKS1 offline encryption needs the device mapper; make LUKS2 with PBKDF2, then convert
          cryptsetup reencrypt --encrypt --reduce-device-size 16M --key-file "$k" -q --type luks2 \
              --pbkdf pbkdf2 --pbkdf-force-iterations 1000 "$@" "$n.img"
          cryptsetup convert --type luks1 -q "$n.img" ;;
    *)    cryptsetup reencrypt --encrypt --reduce-device-size 16M --key-file "$k" -q "$@" "$n.img" ;;
  esac
  cp "$k" "$n.key"
  cryptsetup luksDump --dump-volume-key --batch-mode --key-file "$k" "$n.img" 2>/dev/null \
    | sed -n '/MK dump:\|Volume key:/,$p' | sed 's/^.*://' | tr -d ' \t\n' > "$n.vk"
  echo "$n $* " >> manifest.txt
}
mk l2-xts      pass.txt    --type luks2 --pbkdf pbkdf2 --pbkdf-force-iterations 1000
mk l2-xts4k    keyfile.bin --type luks2 --sector-size 4096 --pbkdf argon2id --pbkdf-memory 32 --pbkdf-force-iterations 4 --pbkdf-parallel 1
mk l2-essiv    pass.txt    --type luks2 --cipher aes-cbc-essiv:sha256 --key-size 256 --pbkdf pbkdf2 --pbkdf-force-iterations 1000
mk l1-xts      pass.txt
mk l1-essiv    pass.txt    --cipher aes-cbc-essiv:sha256 --key-size 256
mk l2-plain64  pass.txt    --type luks2 --cipher aes-cbc-plain64 --key-size 256 --pbkdf pbkdf2 --pbkdf-force-iterations 1000
truncate -s 16M plain.img
rm -rf src pass.txt keyfile.bin
ls -la
