#!/bin/bash
# inside amanecer-crypto-test: decrypt the Windows-made BitLocker volumes with amanecer, dislocker and
# libbde, mount each plaintext with ntfs-3g and hash the files against Windows' own hashes.
cd /b
score() {   # $1 plaintext volume image -> "matched/total"
  mkdir -p /mnt/p; umount /mnt/p 2>/dev/null
  ntfs-3g -o ro "$1" /mnt/p 2>/dev/null || { echo "mount-failed"; return; }
  python3 - "$2" <<'PY'
import hashlib,json,sys
T=json.load(open("/b/bitlocker.json",encoding="utf-8-sig"))
v=[x for x in T["volumes"] if x["letter"]==sys.argv[1]][0]
ok=0
for rel,h in v["files"].items():
    try: ok+=hashlib.sha256(open("/mnt/p/"+rel,"rb").read()).hexdigest()==h
    except OSError: pass
print(f"{ok}/{len(v['files'])}")
PY
  umount /mnt/p
}
for job in "X 16777216 recovery-password rp-X.txt" "X 16777216 bek x.bek" "Y 478150656 recovery-password rp-Y.txt" "Y 478150656 password pw.txt"; do
  set -- $job
  rm -f am.raw
  (cd /src && python3 -m amanecer image convert /in/bl.raw /b/am.raw --unlock bitlocker --unlock-offset $2 --key-type $3 --key-file /b/$4 >/b/am-$1-$3.log 2>&1)
  echo "amanecer $1 $3: $(score am.raw $1)  $(grep -io 'xts\|cbc[^ ]*\|protector[^,]*' am-$1-$3.log | head -2 | tr '\n' ' ')"
  rm -f am.raw
done
# dislocker / libbde on a copy of each partition (they take no offset in file mode reliably)
for v in "X 16777216 440" "Y 478150656 0"; do
  set -- $v
  if [ "$3" = 440 ]; then dd if=/in/bl.raw of=/b/part.raw bs=1M skip=16 count=440 status=none
  else dd if=/in/bl.raw of=/b/part.raw bs=512 skip=$(($2/512)) status=none; fi
  RP=$(tr -d '\n' < rp-$1.txt)
  mkdir -p /mnt/d; dislocker -r -V /b/part.raw -p"$RP" -- /mnt/d >/b/dis-$1.log 2>&1 && \
    echo "dislocker $1 rp: $(score /mnt/d/dislocker-file $1)"; umount /mnt/d 2>/dev/null
  if [ "$1" = X ]; then dislocker -r -V /b/part.raw -f /b/x.bek -- /mnt/d >>/b/dis-$1.log 2>&1 && \
    echo "dislocker X bek: $(score /mnt/d/dislocker-file X)"; umount /mnt/d 2>/dev/null; fi
  if [ "$1" = Y ]; then dislocker -r -V /b/part.raw -u"$(cat pw.txt)" -- /mnt/d >>/b/dis-$1.log 2>&1 && \
    echo "dislocker Y pw: $(score /mnt/d/dislocker-file Y)"; umount /mnt/d 2>/dev/null; fi
  mkdir -p /mnt/l; bdemount -r "$RP" /b/part.raw /mnt/l >/b/bde-$1.log 2>&1 && \
    echo "libbde $1 rp: $(score /mnt/l/bde1 $1)"; umount /mnt/l 2>/dev/null
  bdeinfo -r "$RP" /b/part.raw 2>/dev/null | grep -i -E "encryption method|protector|volume identifier" | head -4
  rm -f /b/part.raw
done
