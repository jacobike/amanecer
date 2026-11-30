#!/bin/sh
# Runs INSIDE amanecer-test with --privileged (loop mounts; ntfs-3g through FUSE). Synthetic only.
#   $1 = file system (ntfs | ext4 | xfs | fat32 | exfat), $2 = folder with src/del, src/keep, src/frag
#   writes $2/<fs>.raw
# The kernel (or ntfs-3g) does the deleting, so the on-disk traces are the real ones: ext4 zeroes
# the inode's extents and size, XFS frees the inode, FAT marks 0xE5 and frees the chain.
set -eu
fs=$1; w=$2
img="${w:?}/${fs:?}.raw"
rm -f "${img:?}"
case "$fs" in
  xfs) truncate -s 320M "$img"; mkfs.xfs -q -f "$img" ;;
  ntfs) truncate -s 96M "$img"; mkntfs -q -F -f -s 512 -c 4096 "$img" >/dev/null ;;
  ext4) truncate -s 96M "$img"; mkfs.ext4 -q -b 4096 "$img" ;;
  fat32) truncate -s 96M "$img"; mkfs.fat -F 32 -s 8 "$img" >/dev/null ;;
  exfat) truncate -s 96M "$img"; mkfs.exfat -c 4096 "$img" >/dev/null ;;
esac
mkdir -p /m
if [ "$fs" = ntfs ]; then ntfs-3g "$img" /m; else mount -o loop "$img" /m; fi
mkdir -p /m/fill /m/docs/sub /m/keep
# 1. fillers, then every other one removed: holes the next files fragment into
i=0
while [ $i -lt 48 ]; do head -c 16384 /dev/urandom > /m/fill/f$i; i=$((i + 1)); done
sync
i=1
while [ $i -lt 48 ]; do rm -f "/m/fill/f$i"; i=$((i + 2)); done
sync
# 2. the files to delete (fragmented ones first, into the holes), and the ones to keep
for f in "$w"/src/frag/*; do cp "$f" /m/docs/; sync; done
for f in "$w"/src/del/*; do cp "$f" /m/docs/; done
cp "$w"/src/sub/* /m/docs/sub/
cp "$w"/src/keep/* /m/keep/
sync
# 3. delete them, then write new data that reuses part of the freed space
rm -rf /m/docs/*
sync
head -c 196608 /dev/urandom > /m/keep/newer.bin
sync
if [ "$fs" = ntfs ]; then umount /m || fusermount -u /m; else umount /m; fi
echo "$fs done"
