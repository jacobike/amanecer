#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Rebuild the deleted-file fixtures (ext2/3/4, exFAT). Needs a privileged Linux
# container for loop mounts:
#   docker run --rm --privileged -v "$PWD/tests/fixtures/deleted":/out alpine:3.20 sh /out/build.sh
# Each image is 4 MiB; two files are written, synced and deleted:
#   payload.bin  40960 bytes = concat(sha256(b"amanecer-fixture-%d" % i) for i in 0..1279)
#   note.txt     4200 bytes  = b"deleted fixture note\n" * 200
# Output: <fs>-deleted.img.gz (gzip -9n). Synthetic data only.
# Afterwards: python3 tests/fixtures/deleted/make_ext2_kept.py derives ext2kept-deleted.img.gz
# (the ext2 image with the deleted block maps and directory-slack names kept).
set -eu
apk add -q e2fsprogs exfatprogs python3 >/dev/null
OUT=/out
python3 - <<'P'
import hashlib
d = b"".join(hashlib.sha256(b"amanecer-fixture-%d" % i).digest() for i in range(1280))
open("/tmp/payload.bin", "wb").write(d)
open("/tmp/note.txt", "wb").write(b"deleted fixture note\n" * 200)
P
mkimg() {
  fs=$1; img=/tmp/$fs.img; mnt=/mnt/$fs
  truncate -s 4M "$img"
  case $fs in
    exfat) mkfs.exfat "$img" >/dev/null ;;
    *) E2FSPROGS_FAKE_TIME=1700000000 mke2fs -q -F -t "$fs" -b 1024 \
         -U 11111111-2222-3333-4444-555555555555 \
         -E hash_seed=11111111-2222-3333-4444-555555555555,root_owner=0:0 "$img" ;;
  esac
  mkdir -p "$mnt"; mount -o loop "$img" "$mnt"
  cp /tmp/payload.bin "$mnt/payload.bin"; cp /tmp/note.txt "$mnt/note.txt"; sync
  rm "$mnt/payload.bin" "$mnt/note.txt"; sync
  umount "$mnt"
  gzip -9n -c "$img" > "$OUT/$fs-deleted.img.gz"
}
for fs in ext2 ext3 ext4 exfat; do mkimg "$fs"; done
ls -la "$OUT"
