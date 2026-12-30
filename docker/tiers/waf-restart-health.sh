#!/usr/bin/env bash
# MAJOR (SERV-262) — after a FULL httpd restart the WAF banner is right within
# 15 s: wraps docker/waf-restart-health.sh in the systemd image. Needs
# network (dnf httpd mod_security).
. "$(dirname "$0")/lib.sh"
tier_images || { bad "build test images"; tier_result; exit 1; }
c=$(tier_run_sysd wafrestart --tmpfs /tmp:exec -v "$TIER_REPO_H:/opt/serverscrub-src:ro") || { bad "start container"; tier_result; exit 1; }
tier_exec "$c" 'for i in $(seq 1 60); do s=$(systemctl is-system-running 2>/dev/null); [ "$s" = running ] || [ "$s" = degraded ] && break; sleep 1; done'
timeout 900 docker exec "$c" bash /opt/serverscrub-src/docker/waf-restart-health.sh > "$TIER_TMP/wr.txt" 2>&1; rc=$?
grep -E '^(ok|FAIL)' "$TIER_TMP/wr.txt" | sed 's/^/  /' | grep FAIL | head -8
l=$(grep -m1 '^WAFRESTART' "$TIER_TMP/wr.txt")
[[ $rc -eq 0 && "$l" == *" fail 0" ]] && ok "docker/waf-restart-health.sh: $l" || bad "docker/waf-restart-health.sh exit $rc: ${l:-no result line}"
tier_result
