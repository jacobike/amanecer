#!/bin/sh
# Runs INSIDE amanecer-compare (offline, --network none). One tool per call, so the caller can score
# and delete each tool's output before the next one runs (disk budget).
#   $1 = tool, $2 = image (read-only), $3 = output dir, $4 = container file name, $5 = qemu format,
#   $6 = byte offset of the host volume (0; non-zero for a partitioned host disk, e.g. Windows-built cases)
tool=$1; img=$2; out=$3; name=$4; fmt=$5; voff=${6:-0}
mkdir -p "${out:?}"
cd "${out:?}" || exit 1
whole=$img
# a host volume inside a partitioned disk: TSK takes a sector offset; ntfsundelete needs the volume
# itself, given as a read-only loop device (the container runs --privileged)
tsko=$((voff / 512))
if [ "$voff" != 0 ] && [ "$tool" = ntfsundelete ]; then img=$(losetup -f --show -r -o "$voff" "$whole" 2>/dev/null); fi
pr=wholespace
[ "$voff" != 0 ] && pr=partition_none,wholespace     # whole disk, not PhotoRec's default first partition
case "$tool" in
ntfsundelete)
  # recover the deleted container by name from its surviving MFT record, then cut it to the
  # size the record gives (ntfsundelete pads to whole clusters)
  ntfsundelete "$img" -u -m "$name" -d "${out:?}" -f >"${out:?}/tool.log" 2>&1
  inode=$(fls -o "$tsko" -r -d "$whole" 2>/dev/null | grep -F "$name" | head -1 | sed -E 's/^[^0-9]*([0-9]+).*/\1/')
  if [ -n "$inode" ] && [ -s "${out:?}/${name:?}" ]; then
    size=$(istat -o "$tsko" "$whole" "$inode" 2>/dev/null | grep 'Type: \$DATA' | grep -o ' size: [0-9]*' | head -1 | awk '{print $2}')
    [ -n "$size" ] && truncate -s "$size" "${out:?}/${name:?}"
  fi ;;
tsk)
  # The Sleuth Kit: every deleted entry with fls, extracted with icat (the container among them)
  inode=$(fls -o "$tsko" -r -d "$whole" 2>/dev/null | grep -F "$name" | head -1 | sed -E 's/^[^0-9]*([0-9]+).*/\1/')
  if [ -n "$inode" ]; then icat -o "$tsko" -r "$whole" "$inode" > "${out:?}/${name:?}" 2>"${out:?}/tool.log"; fi ;;
photorec)
  photorec /log /d "${out:?}/photorec" /cmd "$whole" "$pr",fileopt,everything,enable,search >/dev/null 2>&1 ;;
foremost)
  # pass 1: every built-in type (-t all); pass 2: the VM disk headers foremost does not ship, with a
  # maximum length of 700 MB (just above the largest true container: a favour to the carver)
  foremost -q -t all -i "$whole" -o "${out:?}/carved" >"${out:?}/tool.log" 2>&1
  printf 'vhdx\ty\t700000000\tvhdxfile\nvmdk\ty\t700000000\tKDMV\nqcow2\ty\t700000000\tQFI\\xfb\nvhd\ty\t700000000\tconectix\n' >"${out:?}/vm.conf"
  foremost -q -c "${out:?}/vm.conf" -i "$whole" -o "${out:?}/carved-vm" >>"${out:?}/tool.log" 2>&1 ;;
scalpel)
  # the shipped configuration with the types of the guest's files (and common ones) enabled, plus the
  # VM disk headers as for foremost
  sed -E 's/^#[[:space:]]*((gif|jpg|png|pdf|zip|doc|htm|txt)[[:space:]]+[yn][[:space:]]+[0-9])/\1/' /etc/scalpel/scalpel.conf > "${out:?}/s.conf"
  printf 'vhdx\ty\t700000000\tvhdxfile\nvmdk\ty\t700000000\tKDMV\nqcow2\ty\t700000000\tQFI\\xfb\nvhd\ty\t700000000\tconectix\n' >>"${out:?}/s.conf"
  scalpel -q 4096 -c "${out:?}/s.conf" -o "${out:?}/carved" "$whole" >"${out:?}/tool.log" 2>&1 ;;
recuperabit)
  # RecuperaBit: find MFT records anywhere, rebuild every NTFS it finds, restore all of each
  cmds=""
  for p in $(seq 0 40); do cmds="$cmds
restore $p 5
restore $p -1"; done
  printf '\n%s\nquit\n' "$cmds" | PYTHONPATH=/opt/recuperabit/src timeout 3000 python3 -m recuperabit.cli \
      -o "${out:?}/rb" "$whole" >"${out:?}/tool.log" 2>&1 || true ;;
esac
echo done
