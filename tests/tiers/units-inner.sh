#!/usr/bin/env bash
# Runs INSIDE the Linux test image, in a writable copy of the repo (cwd).
# stdin: one unit item name per line. stdout: one line per item:
#   U <item> PASS|FAIL|SKIP <seconds> <passed-assertions> <note...>
# A file passes when it exits 0 and prints no FAIL line (as tests/run.php
# judges it); NEEDS-LINUX here (we ARE on Linux) is a SKIP, which blocks.
while read -r item; do
  [[ -z "$item" ]] && continue
  files=$(ls tests/test_${item}.php tests/test_${item}.py tests/private/test_${item}.php tests/private/test_${item}.py 2>/dev/null)
  if [[ -z "$files" ]]; then echo "U $item FAIL 0 0 no file tests/test_${item}.php|.py"; continue; fi
  t0=$(date +%s); res=PASS; note=""; passed=0
  for f in $files; do
    case $f in *.py) cmd=(python3 "$f");; *) cmd=(php "$f");; esac
    out=$(timeout 900 "${cmd[@]}" 2>&1); rc=$?
    passed=$((passed + $(printf '%s\n' "$out" | grep -cE '^\s*(PASS|ok)\b')))
    if [[ $rc -eq 124 ]]; then res=FAIL; note="timed out after 900s ($f)"; break; fi
    if printf '%s\n' "$out" | grep -q 'NEEDS-LINUX'; then res=SKIP; note=$(printf '%s\n' "$out" | grep -m1 'NEEDS-LINUX' | cut -c1-140); fi
    fl=$(printf '%s\n' "$out" | sed 's/\x1b\[[0-9;]*m//g' | grep -m1 -E '^\s*FAIL\b')
    if [[ -n "$fl" || $rc -ne 0 ]]; then res=FAIL; note=${fl:-"exit $rc: $(printf '%s\n' "$out" | tail -1)"}; note=$(echo "$note" | sed 's/^\s*//' | cut -c1-160); break; fi
  done
  echo "U $item $res $(( $(date +%s) - t0 )) $passed $note"
done
