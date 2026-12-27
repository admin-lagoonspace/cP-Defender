#!/usr/bin/env bash
# CRITICAL — the cPanel-shaped Linux environment: seed (/var/cpanel/users,
# userdata, WordPress installs, addon domains, maildirs, /home/virtfs), install
# with this tree, then the whole unit suite, on AlmaLinux 8 / PHP 7.4 /
# sqlite 3.26 — the production server's floor. The same step scripts/preflight.py
# runs ("docker cPanel environment"), so the gate and preflight agree.
. "$(dirname "$0")/lib.sh"
tier_images || { bad "build test images"; tier_result; exit 1; }
# compose.yml masks python/ php/ logs/ (Windows interpreters, read-only logs):
# their mount points must exist in the tree. All three are .gitignored.
mkdir -p "$TIER_REPO/python" "$TIER_REPO/php" "$TIER_REPO/logs"
# The genuine Elementor Pro tree, read-only at /fix, as tests/tiers/run.sh and
# preflight's Docker step mount it: the suite's elementor_pro_gate fails
# closed without it (it did, in the first 4.42.6 gate).
FIX_H=${SG_PRO_FIXTURES:-C:/tmp/genuine-fixtures}; FIX_MOUNT=()
[[ -d $FIX_H ]] && FIX_MOUNT=(-v "$(tier_hostpath "$FIX_H"):/fix:ro")
n="${TIER_TAG}-suite"; echo "$n" >> "$TIER_TMP/.containers"
timeout 3600 docker run --rm --name "$n" "${TIER_NOPHONE[@]}" ${FIX_MOUNT[@]+"${FIX_MOUNT[@]}"} -v "$TIER_REPO_H:/opt/serverscrub-src:ro" \
  -v /opt/serverscrub-src/python -v /opt/serverscrub-src/php -v /opt/serverscrub-src/logs \
  "$TIER_IMG_TEST" test > "$TIER_TMP/suite.txt" 2>&1; rc=$?
plain() { sed 's/\x1b\[[0-9;]*m//g' "$TIER_TMP/suite.txt"; }
[[ $rc -eq 0 ]] && ok "install + whole suite on Linux exit 0" || bad "install + suite exit $rc: $(plain | grep -m3 -E '^\s*(FAIL|CRASH)' | tr '\n' ' ' | cut -c1-200)"
f=$(plain | grep -cE '^\s*(FAIL|CRASH)\b'); [[ $f -eq 0 ]] && ok "no FAIL or CRASH line" || bad "$f FAIL/CRASH line(s)"
tier_result
