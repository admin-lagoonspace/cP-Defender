#!/bin/bash
# Elementor Pro gate: both engines over genuine Elementor + Elementor Pro.
#
# Elementor Pro is paid code. It is never committed: the trees are read in
# place from a fixture folder mounted read-only at /fix (SG_FIX overrides),
# on this machine C:\tmp\genuine-fixtures. Only the folder names and file
# counts below are in the repo.
#
# Fails closed: a missing fixture folder, a tree whose file count moved, an
# engine that reads fewer than 1,000 files, or any finding is exit 1. A
# missing /fix is a failure, never a skip: plugin_gate.py cannot fetch Pro,
# so without this check no gate has seen it (130 of 174 prod sites run
# Elementor, and Pro is in the paid set).
#
# Run inside the test image (scripts/preflight.py and tests/tiers/run.sh do):
#   docker run --rm --entrypoint bash -v <repo>:/src:ro -v <fixtures>:/fix:ro \
#     serverscrub-test:tier-<tag> /src/scripts/elementor_pro_gate.sh
set -euo pipefail
SRC=$(cd "$(dirname "$0")/.." && pwd)
FIX=${SG_FIX:-/fix}
TREES="elementor-4.1.1:elementor:2945 elementor-pro-3.9.1:elementor-pro:831"

[[ -d $FIX ]] || { echo "FAIL fixture folder $FIX is not mounted: the Elementor Pro gate did not run"; exit 1; }
W=$(mktemp -d); trap 'rm -rf "$W"' EXIT
mkdir -p "$W/site/wp-content/plugins"; rc=0
for pair in $TREES; do
  IFS=: read -r src slug want <<<"$pair"
  [[ -d $FIX/$src ]] || { echo "FAIL fixture $FIX/$src missing"; exit 1; }
  n=$(find "$FIX/$src" -type f | wc -l)
  [[ $n -eq $want ]] || { echo "FAIL $FIX/$src has $n files, expected $want"; rc=1; }
  cp -r "$FIX/$src" "$W/site/wp-content/plugins/$slug"
done
for eng in "php $SRC/tests/gate/gate_php.php" "python3 $SRC/tests/gate/gate_monitor.py"; do
  erc=0; out=$($eng "$W/site" 2>&1) || erc=$?
  sum=$(printf '%s\n' "$out" | tail -1)
  hits=$(printf '%s\n' "$out" | head -n -1 | grep -c '^{' || true)
  read_n=$(printf '%s\n' "$sum" | grep -oE '"read": ?[0-9]+' | grep -oE '[0-9]+$' || true)
  if [[ $erc -ne 0 || ${read_n:-0} -lt 1000 || $hits -ne 0 ]]; then
    echo "FAIL ${eng%% *}: exit $erc, $hits finding(s), $sum"
    printf '%s\n' "$out" | head -n -1 | grep '^{' | head -10 || true
    rc=1
  else
    echo "PASS ${eng%% *}: silent on Elementor 4.1.1 + Pro 3.9.1 ($sum)"
  fi
done
[[ $rc -eq 0 ]] && echo "ELEMENTOR PRO GATE PASSED" || echo "ELEMENTOR PRO GATE FAILED"
exit $rc
