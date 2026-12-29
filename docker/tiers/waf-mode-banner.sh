#!/usr/bin/env bash
# MAJOR (SERV-248) — after Apply Mode switches the WAF to Blocking, the banner
# and the card agree at once. Production 4.43.1: the card said "Blocking", the
# amber banner kept "only watching" from an hourly check made before the switch.
#   1. the real backend (PHP 7.4): DetectionOnly, hourly check, setMode('on');
#      its payloads are dumped (tests/test_serv248_waf_mode_health.php)
#   2. the real app.js (node): loadWAF, Apply Mode, banner and card asserted
#   3. control: the same UI against the old server (stale check) must fail
. "$(dirname "$0")/lib.sh"
tier_image serverscrub-test Dockerfile --build-arg PHP_STREAM=7.4 && TIER_IMG_TEST=$TIER_LAST_IMAGE \
  || { bad "build test image"; tier_result; exit 1; }
NODE_IMG="${SG_TIER_NODE_IMAGE:-node:20-alpine}"
docker image inspect "$NODE_IMG" >/dev/null 2>&1 || docker pull -q "$NODE_IMG" >/dev/null 2>&1 \
  || { bad "node image $NODE_IMG not available"; tier_result; exit 1; }
docker run --rm "${TIER_NOPHONE[@]}" -v "$TIER_REPO_H:/src:ro" -v "$TIER_TMP_H:/t" --entrypoint bash "$TIER_IMG_TEST" -c "$TIER_SRC_COPY
  cd /w && mkdir -p logs && SERV248_DUMP=/t/p php tests/test_serv248_waf_mode_health.php" > "$TIER_TMP/php.txt" 2>&1
n=$(grep -c '^FAIL' "$TIER_TMP/php.txt"); p=$(grep -c '^PASS' "$TIER_TMP/php.txt")
[[ $n -eq 0 && $p -gt 0 && -s "$TIER_TMP/p/post_stats.json" ]] && ok "backend: $p checks, payloads dumped" \
  || { bad "backend: $n FAIL, e.g. $(grep -m2 '^FAIL\|Fatal' "$TIER_TMP/php.txt" | tr '\n' ' ' | cut -c1-200)"; tier_result; exit 1; }
docker run --rm -v "$TIER_REPO_H:/src:ro" -v "$TIER_TMP_H:/t" "$NODE_IMG" node /src/tests/ui/waf_mode_banner.js /src/frontend/js/app.js /t/p > "$TIER_TMP/ui.txt" 2>&1; rc=$?
grep '^FAIL' "$TIER_TMP/ui.txt" | sed 's/^/  /' | head -5
[[ $rc -eq 0 ]] && ok "UI: $(grep -m1 '^RESULT' "$TIER_TMP/ui.txt")" || bad "UI exit $rc: $(grep -m1 '^FAIL' "$TIER_TMP/ui.txt" | cut -c1-200)"
docker run --rm -v "$TIER_REPO_H:/src:ro" -v "$TIER_TMP_H:/t" "$NODE_IMG" node /src/tests/ui/waf_mode_banner.js /src/frontend/js/app.js /t/p --control > "$TIER_TMP/ctl.txt" 2>&1; rc=$?
[[ $rc -eq 1 ]] && grep -q '^FAIL AFTER THE SWITCH' "$TIER_TMP/ctl.txt" && ok "control: against the old server's stale check the UI test fails, as it must" \
  || bad "control did not fail on the stale check (exit $rc): the UI test cannot see the defect"
tier_result
