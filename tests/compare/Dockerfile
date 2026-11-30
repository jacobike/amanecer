# Other open-source tools, for comparison runs. Offline use only (run with --network none).
FROM ubuntu:24.04
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      testdisk sleuthkit ntfs-3g qemu-utils python3 foremost scalpel libvhdi-utils libvmdk-utils \
      libqcow-utils pst-utils pff-tools qpdf zip unzip sqlite3 python3-dfvfs libpng-tools git ca-certificates tmux \
      && rm -rf /var/lib/apt/lists/*
# RecuperaBit (GPL-3.0): NTFS reconstruction from MFT records found anywhere in raw space.
# Pinned commit; the clone is the only network use, at build time.
ARG RECUPERABIT_COMMIT=master
RUN git clone https://github.com/Lazza/RecuperaBit /opt/recuperabit && cd /opt/recuperabit \
      && git checkout "$RECUPERABIT_COMMIT" && git rev-parse HEAD > /opt/recuperabit.commit
