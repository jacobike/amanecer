#!/bin/sh
# Runs INSIDE amanecer-compare. TestDisk 7.1 has no command-line mode for NTFS undelete, so its
# curses interface is driven through tmux: Continue -> detected table -> Advanced -> Undelete, then the
# cursor is moved to the deleted container and it is copied ("c") into the output directory.
#   $1 = image (read-only), $2 = output dir, $3 = container file name
img=$1; out=$2; name=$3
cd "${out:?}" || exit 1
tmux kill-server 2>/dev/null
tmux new-session -d -s t -x 200 -y 50 "testdisk /log $img"
k() { tmux send-keys -t t "$@"; sleep 2; }
screen() { tmux capture-pane -p -t t; }
k Enter            # Continue (read-only media)
k Enter            # partition table type: TestDisk's own detection (None here)
k Enter            # main menu: [Advanced]
k Right; k Right; k Enter    # [Boot] -> [List] -> [Undelete] on the host NTFS
sleep 20
i=0                # page down until the container is on screen, then step onto it
while [ $i -lt 400 ] && ! screen | grep -qF "/$name "; do tmux send-keys -t t NPage; sleep 0.3; i=$((i + 1)); done
while [ $i -lt 800 ] && ! screen | grep -E "^>" | grep -qF "/$name "; do tmux send-keys -t t Down; sleep 0.1; i=$((i + 1)); done
if screen | grep -E "^>" | grep -qF "/$name "; then
  echo "found $name after $i moves" > tool.log
  k c                 # copy the current file; the next screen asks for the destination
  sleep 2; screen >> tool.log
  k C                 # accept the current directory (the output dir)
  # wait for the copy to finish: the deleted-file list (with its key help) is back on screen
  j=0
  while [ $j -lt 900 ]; do
    sleep 3; j=$((j + 1))
    screen | grep -q "C to copy the selected files" && break
  done
  screen >> tool.log
else
  echo "container not in TestDisk's deleted-file list" > tool.log
fi
tmux kill-server 2>/dev/null
# TestDisk recreates the original path below the destination; bring the file up
f=$(find "${out:?}" -name "$name" -type f | head -1)
[ -n "$f" ] && [ "$f" != "${out:?}/$name" ] && mv "$f" "${out:?}/$name"
echo done
