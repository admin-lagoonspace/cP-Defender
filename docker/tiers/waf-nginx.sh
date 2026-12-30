#!/usr/bin/env bash
# CRITICAL (SERV-143) — the WAF in a real nginx answers like the one in Apache:
# no forged cookie or padding skips a body check, editor saves pass, floods are
# refused, Watching refuses nothing. Wraps docker/waf-nginx.sh in the systemd
# image. Needs network (dnf, and the pinned ModSecurity sources); the module
# build alone takes about 7 minutes.
. "$(dirname "$0")/lib.sh"
tier_images || { bad "build test images"; tier_result; exit 1; }
c=$(tier_run_sysd wafnginx --tmpfs /tmp:exec -v "$TIER_REPO_H:/opt/serverscrub-src:ro") || { bad "start container"; tier_result; exit 1; }
tier_exec "$c" 'for i in $(seq 1 60); do s=$(systemctl is-system-running 2>/dev/null); [ "$s" = running ] || [ "$s" = degraded ] && break; sleep 1; done'
timeout 3000 docker exec "$c" bash /opt/serverscrub-src/docker/waf-nginx.sh > "$TIER_TMP/wn.txt" 2>&1; rc=$?
grep '^FAIL' "$TIER_TMP/wn.txt" | sed 's/^/  /' | head -12
# SERV-223/272: the shipped exceptions ran, in both modes (11 checks each).
g=$(grep -cE '^(ok|FAIL) +\[(on|detectiononly|watching)\] (Livewire|the Livewire|a CF7|the same message|SQL injection to CF7|Elementor global|PURGE)' "$TIER_TMP/wn.txt" || true)
[[ $g -ge 22 ]] && ok "the shipped-exception checks ran on nginx: $g" || bad "the shipped-exception checks ran on nginx: $g of 22"
l=$(grep -m1 '^WAFNGINX' "$TIER_TMP/wn.txt")
[[ $rc -eq 0 && "$l" == *" fail 0" ]] && ok "docker/waf-nginx.sh: $l" || bad "docker/waf-nginx.sh exit $rc: ${l:-no result line}"
tier_result
