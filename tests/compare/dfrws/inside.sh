#!/bin/sh
# inside the container, offline: $1 image (ro), $2 out, $3 year. Scores each tool, deletes scalpel output.
set -eu
img=$1; out=$2; y=$3; S="python3 -I /tools/score.py /tools/targets.json $y"
if [ ! -f "$img" ] || [ ! -r "$img" ]; then
  echo "Cannot read benchmark image: $img" >&2
  exit 1
fi
mkdir -p "${out:?}/photorec"
t0=$(date +%s)
(cd "${out:?}/photorec" && photorec /log /d "${out:?}/photorec/recup" /cmd "$img" partition_none,options,paranoid,keep_corrupted_file_no,fileopt,everything,enable,search)
t1=$(date +%s)
foremost -Q -t all -i "$img" -o "${out:?}/foremost"
rm -f "${out:?}/foremost/audit.txt"
t2=$(date +%s)
sed -E 's/^#[[:space:]]*([a-zA-Z0-9]+[[:space:]]+[yn][[:space:]]+[0-9])/\1/' /etc/scalpel/scalpel.conf > /tmp/scalpel.conf
scalpel -c /tmp/scalpel.conf -o "${out:?}/scalpel" "$img" &
pid=$!
while kill -0 $pid 2>/dev/null; do
  k=$(du -sk "${out:?}/scalpel" 2>/dev/null | cut -f1)
  if [ "${k:-0}" -gt 4194304 ]; then      # cap scalpel's output at 4 GB
    if kill "$pid" 2>/dev/null; then
      echo stopped > "${out:?}/scalpel.stopped"
    fi
  fi
  sleep 1
done
wait "$pid" || test -e "${out:?}/scalpel.stopped"
t3=$(date +%s)
rm -f "${out:?}/scalpel/audit.txt" "${out:?}/photorec/photorec.log"
find "${out:?}/photorec" -name report.xml -delete
photorec_score=$($S "${out:?}/photorec")
foremost_score=$($S "${out:?}/foremost")
scalpel_score=$($S "${out:?}/scalpel")
echo "{\"photorec\": $photorec_score, \"foremost\": $foremost_score, \"scalpel\": $scalpel_score, \"seconds\": [$((t1-t0)), $((t2-t1)), $((t3-t2))], \"scalpel_stopped\": $([ -e "${out:?}/scalpel.stopped" ] && echo true || echo false)}" > "${out:?}/score.json"
rm -rf "${out:?}/scalpel"
