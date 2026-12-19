#!/usr/bin/env bash
# Shakaal 18 Dec 2026 — attacks on the .serverscrub-noscan trust rules (prints results; unclassified).
. "$(dirname "$0")/lib.sh"
tier_images || { bad "build test images"; tier_result; exit 1; }
c=$(tier_run_plain nsb "$TIER_IMG_TEST") || { bad "start"; tier_result; exit 1; }
tier_exec "$c" "$TIER_SRC_COPY
  command -v setfacl >/dev/null || dnf -qy install acl >/dev/null 2>&1
  sysctl -n fs.protected_hardlinks 2>/dev/null | sed 's/^/R protected_hardlinks = /'
  RACE_N=\${RACE_N:-400} php /w/docker/tiers/inner/noscan-break.php" > "$TIER_TMP/r.txt" 2>&1
grep "^R \|Fatal\|Parse" "$TIER_TMP/r.txt"
tier_result
