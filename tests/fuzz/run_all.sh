#!/bin/sh
# Every target of fuzz_parsers.py in its own process, in parallel (one per CPU). Linux; e.g.
#   docker run --rm -v "$PWD":/src -w /src python:3.12 sh tests/fuzz/run_all.sh 120
# Logs go to tests/fuzz/findings/<target>.log, saved inputs next to them.
set -u
SECS=${1:-60}
mkdir -p tests/fuzz/findings
python3 tests/fuzz/fuzz_parsers.py --list | xargs -P "$(nproc)" -I{} sh -c \
  'python3 tests/fuzz/fuzz_parsers.py --target "{}" --seconds '"$SECS"' > "tests/fuzz/findings/$(echo "{}" | tr ":/" "__").log" 2>&1'
grep -h "FINDING\|fails:\|Traceback\|Error" tests/fuzz/findings/*.log | sed 's/  -> .*//' | sort | uniq -c
