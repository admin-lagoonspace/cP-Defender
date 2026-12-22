#!/usr/bin/env bash
# CRITICAL (SERV-184) — Elementor and Elementor Pro editor saves pass the WAF
# in Blocking mode and are not even logged in Watching mode; rule 30105 above
# all, which fired on a genuine save on prod on 21 Dec 2026. Wraps
# docker/waf-elementor-saves.sh in the systemd image, as scripts/preflight.py
# does. Needs network (dnf httpd mod_security php).
. "$(dirname "$0")/lib.sh"
tier_images || { bad "build test images"; tier_result; exit 1; }
c=$(tier_run_sysd wafelem --tmpfs /tmp:exec -v "$TIER_REPO_H:/opt/serverscrub-src:ro") || { bad "start container"; tier_result; exit 1; }
tier_exec "$c" 'for i in $(seq 1 60); do s=$(systemctl is-system-running 2>/dev/null); [ "$s" = running ] || [ "$s" = degraded ] && break; sleep 1; done'
timeout 1800 docker exec "$c" bash /opt/serverscrub-src/docker/waf-elementor-saves.sh > "$TIER_TMP/we.txt" 2>&1; rc=$?
grep '^FAIL' "$TIER_TMP/we.txt" | sed 's/^/  /' | head -8
l=$(grep -m1 '^WAFELEMENTOR' "$TIER_TMP/we.txt")
[[ $rc -eq 0 && "$l" == *" fail 0" ]] && ok "docker/waf-elementor-saves.sh: $l" || bad "docker/waf-elementor-saves.sh exit $rc: ${l:-no result line}"
tier_result
