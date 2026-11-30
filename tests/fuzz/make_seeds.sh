#!/bin/sh
# Build the fuzz seed images with open-source tools only, without mounting anything. Runs in the
# tests/gen Docker image (docker build -t amanecer-test tests/gen):
#
#   docker run --rm -v "$PWD":/src -w /src amanecer-test sh tests/fuzz/make_seeds.sh
#
# Writes raw images to /tmp/seeds inside the container, then tests/fuzz/pack_seeds.py turns each
# into a small sparse seed under tests/fuzz/corpus/ (only the non-zero 512-byte sectors).
set -eu
W=/tmp/seeds
rm -rf /tmp/seeds && mkdir -p /tmp/seeds/tree/sub
i=0
while [ $i -lt 12 ]; do
  yes "synthetic data $i" | head -c $((i * 3000 + 17)) > "$W/tree/file$i.bin"
  printf 'synthetic text file %s\n' "$i" > "$W/tree/sub/note$i.txt"
  i=$((i + 1))
done
yes "big synthetic file" | head -c 300000 > "$W/tree/sub/big.bin"
mkdir -p "$W/out"

# ext2/3/4 populated from the tree (mkfs -d); small block size keeps the images small
truncate -s 4M "$W/out/ext4.raw" && mkfs.ext4 -q -b 1024 -d "$W/tree" "$W/out/ext4.raw"
truncate -s 4M "$W/out/ext4-nocsum.raw" && mkfs.ext4 -q -b 1024 -O ^metadata_csum -d "$W/tree" "$W/out/ext4-nocsum.raw"
truncate -s 4M "$W/out/ext2.raw" && mkfs.ext2 -q -b 1024 -d "$W/tree" "$W/out/ext2.raw"

# XFS populated from a protofile (no mount)
{
  echo "dummy"; echo "0 0"; echo "d--755 0 0"
  for f in "$W"/tree/file*.bin; do echo "$(basename "$f") ---644 0 0 $f"; done
  echo "sub d--755 0 0"
  for f in "$W"/tree/sub/*; do echo "$(basename "$f") ---644 0 0 $f"; done
  echo "\$"; echo "\$"
} > "$W/proto"
truncate -s 300M "$W/out/xfs.raw" && mkfs.xfs -q -f -p "$W/proto" "$W/out/xfs.raw"

# FAT32 and exFAT (empty root: the parsers still walk the boot region, FAT and root directory)
truncate -s 40M "$W/out/fat32.raw" && mkfs.fat -F 32 -n FUZZ "$W/out/fat32.raw" > /dev/null
truncate -s 8M "$W/out/exfat.raw" && mkfs.exfat -L FUZZ "$W/out/exfat.raw" > /dev/null

# NTFS without mounting: mkntfs makes the system files ($MFT, $Bitmap, root index)
truncate -s 8M "$W/out/ntfs.raw" && mkntfs -q -F -f -L fuzz "$W/out/ntfs.raw" > /dev/null 2>&1

# containers holding the ext4 volume
qemu-img convert -q -f raw -O qcow2 "$W/out/ext4.raw" "$W/out/c.qcow2"
qemu-img convert -q -f raw -O qcow2 -o compat=0.10 -c "$W/out/ext4.raw" "$W/out/c-v2c.qcow2"
qemu-img convert -q -f raw -O vmdk "$W/out/ext4.raw" "$W/out/c.vmdk"
qemu-img convert -q -f raw -O vmdk -o subformat=streamOptimized "$W/out/ext4.raw" "$W/out/c-stream.vmdk"
qemu-img convert -q -f raw -O vdi "$W/out/ext4.raw" "$W/out/c.vdi"
qemu-img convert -q -f raw -O vpc "$W/out/ext4.raw" "$W/out/c.vhd"
qemu-img convert -q -f raw -O vhdx "$W/out/ext4.raw" "$W/out/c.vhdx"
# qcow2 with an internal snapshot taken before a write
qemu-img convert -q -f raw -O qcow2 "$W/out/ext4.raw" "$W/out/c-snap.qcow2"
qemu-img snapshot -c first "$W/out/c-snap.qcow2"
qemu-io -f qcow2 -c "write -P 0x5a 1M 64k" "$W/out/c-snap.qcow2" > /dev/null
ls -la "$W/out"
python3 tests/fuzz/pack_seeds.py "$W/out" tests/fuzz/corpus
