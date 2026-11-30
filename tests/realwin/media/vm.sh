#!/bin/sh
# Throwaway Windows VM for the ReFS host cases (refs.ps1). QEMU TCG emulation of the x64
# Windows 11 Enterprise Evaluation ISO; no network device at any time.
#
#   vm.sh WORKDIR install     Setup onto the system disk alone (unattended), then powers off
#   vm.sh WORKDIR run         boots with the OUT and host disks until refs.ps1 writes DONE.txt
#
# WORKDIR holds win.iso; the script creates sys.qcow2, out.raw and the host disks there.
set -eu
W=$1; MODE=$2
HERE=$(cd "$(dirname "$0")" && pwd)
cd "$W"
FW=$(dirname "$(command -v qemu-system-x86_64)")/../share/qemu/edk2-x86_64-code.fd
[ -f vars.fd ] || cp "$(dirname "$FW")/edk2-i386-vars.fd" vars.fd
[ -f sys.qcow2 ] || qemu-img create -q -f qcow2 sys.qcow2 64G
if [ ! -f cfg.iso ]; then
    rm -rf cfg && mkdir cfg && cp "$HERE/autounattend.xml" cfg/ && cp "$HERE/refs.ps1" cfg/run.ps1
    hdiutil makehybrid -quiet -iso -joliet -default-volume-name CFG -o cfg.iso cfg
fi
for d in out.raw:512M refs4k.raw:4G refs64k.raw:12G devdrv.raw:50G; do
    [ -f "${d%%:*}" ] || mkfile -n "${d##*:}" "${d%%:*}"
done
Q="qemu-system-x86_64 -machine q35 -accel tcg,thread=multi -cpu Skylake-Client-v4 -smp 8 -m 8G
   -drive if=pflash,format=raw,readonly=on,file=$FW -drive if=pflash,format=raw,file=vars.fd
   -nic none -display none -vnc 127.0.0.1:7 -monitor unix:mon.sock,server,nowait -usb -device usb-tablet
   -device ahci,id=ahci -drive id=sys,if=none,file=sys.qcow2,format=qcow2 -device ide-hd,drive=sys,bus=ahci.0,bootindex=1
   -drive id=cfg,if=none,media=cdrom,file=cfg.iso -device ide-cd,drive=cfg,bus=ahci.1"
if [ "$MODE" = install ]; then   # Setup reboots by itself; refs.ps1 powers off at first logon
    # the CD asks "press any key to boot from CD": keep pressing Enter for the first minute
    ( i=0; while [ $i -lt 30 ]; do sleep 2; echo "sendkey ret" | nc -U mon.sock >/dev/null 2>&1; i=$((i + 1)); done ) &
    exec $Q -drive id=win,if=none,media=cdrom,file=win.iso -device ide-cd,drive=win,bus=ahci.2,bootindex=0
fi
H="-device ahci,id=ahci2"
i=0
for f in out.raw refs4k.raw refs64k.raw devdrv.raw; do
    H="$H -drive id=h$i,if=none,format=raw,file=$f,cache=writeback -device ide-hd,drive=h$i,bus=ahci2.$i"
    i=$((i + 1))
done
n=0
while [ $n -lt 30 ]; do
    $Q $H -no-reboot
    n=$((n + 1))
    if strings out.raw | grep -q '^DONE'; then echo "done after $n boots"; break; fi
done
