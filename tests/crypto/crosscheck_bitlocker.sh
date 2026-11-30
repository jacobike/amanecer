#!/bin/sh
# Cross-check amanecer's BitLocker reader against dislocker and libbde, on synthetic volumes made by
# tests/crypto/bitlocker_gen.py from a small mkntfs volume. Run inside a throwaway container:
#
#   docker build -t amanecer-crypto-test tests/crypto
#   docker run --rm --device /dev/fuse --cap-add SYS_ADMIN -v "$PWD":/src:ro -v "$WORK":/work \
#       amanecer-crypto-test sh /src/tests/crypto/crosscheck_bitlocker.sh
#
# Synthetic keys only: the recovery passwords and passwords below are made up for the test and are
# passed to dislocker / bdeinfo on their command lines, which is fine for throwaway test data (amanecer
# itself only reads keys from files or stdin).
set -eu
W=/work
cd "$W"
rm -rf "$W/bl" && mkdir "$W/bl" && cd "$W/bl"
truncate -s 8M plain.img
mkntfs -F -Q -q -s 512 -c 4096 -L SYNTHETIC plain.img
printf 'synthetic file one\n' > one.txt
head -c 200000 /dev/urandom > two.bin
ntfscp -q plain.img one.txt one.txt
ntfscp -q plain.img two.bin two.bin
printf 'synthetic-passw0rd' > pw.txt
echo "tool,method,key,result" > results.csv
for m in aes-xts-128 aes-xts-256 aes-cbc-128 aes-cbc-256 aes-cbc-diffuser-128 aes-cbc-diffuser-256; do
  python3 /src/tests/crypto/bitlocker_gen.py plain.img "bl-$m.img" --method "$m" \
      --recovery-password-out "rp-$m.txt" --password-file pw.txt --bek-out "k-$m.bek" --fvek-out "fvek-$m.hex"
  RP=$(cat "rp-$m.txt")
  # dislocker: recovery password, user password, .BEK, FVEK
  for k in rp pw bek fvek; do
    out="dis-$m-$k.img"
    case $k in
      rp)   dislocker-file -q -V "bl-$m.img" -p"$RP" -- "$out" >/dev/null 2>&1 || true ;;
      pw)   dislocker-file -q -V "bl-$m.img" -u"synthetic-passw0rd" -- "$out" >/dev/null 2>&1 || true ;;
      bek)  dislocker-file -q -V "bl-$m.img" -f "k-$m.bek" -- "$out" >/dev/null 2>&1 || true ;;
      fvek) dislocker-file -q -V "bl-$m.img" -k "fvek-$m.hex.dislocker" -- "$out" >/dev/null 2>&1 || true ;;
    esac
    r=$(python3 /src/tests/crypto/compare_plain.py plain.img "$out" "bl-$m.img" 2>&1 || true)
    echo "dislocker,$m,$k,$r" >> results.csv
  done
  # libbde: bdeinfo (unlock + metadata) and bdemount (decryption)
  if bdeinfo -r "$RP" "bl-$m.img" > "bdeinfo-$m.txt" 2>&1; then r="bdeinfo ok: $(grep -i 'encryption method' "bdeinfo-$m.txt" | tr -s ' \t' ' ' | head -1)"; else r="bdeinfo failed: $(tail -1 "bdeinfo-$m.txt")"; fi
  echo "libbde,$m,rp,$r" >> results.csv
  mkdir -p "mnt-$m"
  if bdemount -r "$RP" "bl-$m.img" "mnt-$m" >/dev/null 2>&1; then
    cp "mnt-$m/bde1" "bde-$m.img"; umount "mnt-$m" 2>/dev/null || fusermount -u "mnt-$m" 2>/dev/null || true
    r=$(python3 /src/tests/crypto/compare_plain.py plain.img "bde-$m.img" "bl-$m.img" 2>&1 || true)
  else r="bdemount unavailable (no FUSE?)"; fi
  echo "libbde-bdemount,$m,rp,$r" >> results.csv
  # amanecer, every key kind
  for k in recovery-password:rp-$m.txt password:pw.txt bek:k-$m.bek fvek:fvek-$m.hex; do
    kt=${k%%:*}; kf=${k#*:}
    r=$(python3 /src/tests/crypto/compare_plain.py plain.img "amanecer:$kt:$kf" "bl-$m.img" 2>&1 || true)
    echo "amanecer,$m,$kt,$r" >> results.csv
  done
done
# damaged metadata copies: copy 1 signature destroyed, copy 2 entries destroyed -> copy 3 must work
python3 /src/tests/crypto/bitlocker_gen.py plain.img bl-damaged.img --method aes-xts-128 \
    --recovery-password-out rp-damaged.txt --damage 1,2 --seed 7
RP=$(cat rp-damaged.txt)
dislocker-file -q -V bl-damaged.img -p"$RP" -- dis-damaged.img >/dev/null 2>&1 || true
echo "dislocker,damaged-1-2,rp,$(python3 /src/tests/crypto/compare_plain.py plain.img dis-damaged.img bl-damaged.img 2>&1 || true)" >> results.csv
echo "amanecer,damaged-1-2,rp,$(python3 /src/tests/crypto/compare_plain.py plain.img amanecer:recovery-password:rp-damaged.txt bl-damaged.img 2>&1 || true)" >> results.csv
cat results.csv
