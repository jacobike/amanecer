# Cross-check environment for forensic image formats and Volume Shadow Copies.
# Open-source tools only: libewf (ewfacquire, ewfverify, pyewf), libvshadow (vshadowinfo, vshadowmount),
# ntfs-3g. Run with --network none.
FROM ubuntu:24.04
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      ewf-tools libvshadow-utils python3 python3-libewf python3-libvshadow ntfs-3g qemu-utils \
      && rm -rf /var/lib/apt/lists/*
