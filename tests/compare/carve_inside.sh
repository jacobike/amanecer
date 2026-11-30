#!/bin/sh
# Runs INSIDE the comparison container (offline): PhotoRec, foremost and scalpel on one image.
#   $1 = image (read-only), $2 = output dir
# Image for these tools: tests/compare/Dockerfile.carve. Writes <tool>/ and times.txt.
img=$1; out=$2
mkdir -p "${out:?}"
t0=$(date +%s.%N)
mkdir -p "${out:?}/photorec"
(cd "${out:?}/photorec" && photorec /log /d "${out:?}/photorec/recup" /cmd "$img" ${PHOTOREC_PART:-partition_none},${PHOTOREC_SPACE:-wholespace},fileopt,everything,enable,search >/dev/null 2>&1)
t1=$(date +%s.%N)
foremost -Q -t all -i "$img" -o "${out:?}/foremost" >/dev/null 2>&1
t2=$(date +%s.%N)
# scalpel ships every rule commented out: enable them all
sed -E 's/^#[[:space:]]*([a-zA-Z0-9]+[[:space:]]+[yn][[:space:]]+[0-9])/\1/' /etc/scalpel/scalpel.conf > /tmp/scalpel.conf
# scalpel writes every header hit up to the rule's maximum size (tens of GB on a large image): it runs
# under a time limit and a free-space guard, its output is hashed and deleted right away
scalpel -c /tmp/scalpel.conf -o "${out:?}/scalpel" "$img" >/dev/null 2>&1 &
pid=$!
while kill -0 $pid 2>/dev/null; do
  free=$(df -Pk "${out:?}" | awk 'NR==2 {print $4}')
  if [ "$free" -lt 12582912 ] || [ $(du -sk "${out:?}/scalpel" 2>/dev/null | cut -f1) -gt 4194304 ]; then
    kill $pid; echo "scalpel stopped: free-space or 4 GB output guard" > "${out:?}/scalpel.stopped"
  fi
  sleep 1
done
t3=$(date +%s.%N)
echo "photorec $(echo "$t1 - $t0" | bc)" > "${out:?}/times.txt"
echo "foremost $(echo "$t2 - $t1" | bc)" >> "${out:?}/times.txt"
echo "scalpel $(echo "$t3 - $t2" | bc)" >> "${out:?}/times.txt"
rm -f "${out:?}/foremost/audit.txt" "${out:?}/scalpel/audit.txt"
find "${out:?}/scalpel" -type f -exec sha256sum {} + > "${out:?}/scalpel.sha256" 2>/dev/null
rm -rf "${out:?}/scalpel"
find "${out:?}/photorec" -name report.xml -delete
