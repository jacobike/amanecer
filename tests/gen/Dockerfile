# Test environment for building and verifying synthetic cases. Open-source tools only.
# libvhdi-utils (libyal, LGPL) reads VHD/VHDX differencing disks: an independent check of the
# .avhdx and VHD differencing files tests/gen/diffgen.py writes.
FROM ubuntu:24.04
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      ntfs-3g qemu-utils fdisk dosfstools exfatprogs exfat-fuse sleuthkit e2fsprogs xfsprogs python3 libvhdi-utils && rm -rf /var/lib/apt/lists/*
