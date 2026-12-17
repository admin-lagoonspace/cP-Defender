#!/usr/bin/env bash
# CRITICAL — on plain Apache (no cPanel) the WAF the installer reports is the
# WAF Apache loads: wraps docker/waf-plain-httpd.sh in the systemd image, the
# same check scripts/preflight.py runs. Needs network (dnf httpd mod_security).
. "$(dirname "$0")/lib.sh"
tier_images || { bad "build test images"; tier_result; exit 1; }
c=$(tier_run_sysd wafplain --tmpfs /tmp:exec -v "$TIER_REPO_H:/opt/serverscrub-src:ro") || { bad "start container"; tier_result; exit 1; }
tier_exec "$c" 'for i in $(seq 1 60); do s=$(systemctl is-system-running 2>/dev/null); [ "$s" = running ] || [ "$s" = degraded ] && break; sleep 1; done'
timeout 1800 docker exec "$c" bash /opt/serverscrub-src/docker/waf-plain-httpd.sh > "$TIER_TMP/wp.txt" 2>&1; rc=$?
grep -E '^(ok|FAIL)' "$TIER_TMP/wp.txt" | sed 's/^/  /' | grep FAIL | head -8
l=$(grep -m1 '^WAFPLAIN' "$TIER_TMP/wp.txt")
[[ $rc -eq 0 && "$l" == *" fail 0" ]] && ok "docker/waf-plain-httpd.sh: $l" || bad "docker/waf-plain-httpd.sh exit $rc: ${l:-no result line}"
tier_result
