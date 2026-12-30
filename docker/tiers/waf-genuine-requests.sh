#!/usr/bin/env bash
# MAJOR (SERV-223/249/252/263) - genuine requests (licence check, cache PURGE
# from the server, Contact Form 7 and other form plugins, Elementor global
# classes, WHMCS client area, admin-ajax) pass the WAF in Blocking mode, and
# the same paths still refuse SQL injection, PHP code and <script>. Wraps
# docker/waf-genuine-requests.sh in the systemd image. Needs network (dnf).
. "$(dirname "$0")/lib.sh"
tier_images || { bad "build test images"; tier_result; exit 1; }
c=$(tier_run_sysd wafgen --tmpfs /tmp:exec -v "$TIER_REPO_H:/opt/serverscrub-src:ro") || { bad "start container"; tier_result; exit 1; }
tier_exec "$c" 'for i in $(seq 1 60); do s=$(systemctl is-system-running 2>/dev/null); [ "$s" = running ] || [ "$s" = degraded ] && break; sleep 1; done'
timeout 1800 docker exec -e SG_DISCOVER="${SG_DISCOVER:-}" "$c" bash /opt/serverscrub-src/docker/waf-genuine-requests.sh > "$TIER_TMP/wg.txt" 2>&1; rc=$?
[[ -n ${SG_DISCOVER:-} ]] && { tail -40 "$TIER_TMP/wg.txt"; tier_result; exit 0; }
# SERV-249: PURGE from an address that is NOT the server's is still refused.
ip=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$c")
o=$(docker run --rm --entrypoint curl "$TIER_IMG_SYSD" -s -m 20 -o /dev/null -w '%{http_code}' -X PURGE -H 'Host: example.test' "http://$ip/blog/" 2>/dev/null || echo none)
[[ $o == 403 ]] && ok "PURGE from an outside address is still refused: $o" || bad "PURGE from an outside address: $o (want 403)"
o=$(docker run --rm --entrypoint curl "$TIER_IMG_SYSD" -s -m 20 -o /dev/null -w '%{http_code}' -H 'Host: example.test' "http://$ip/blog/" 2>/dev/null || echo none)
[[ $o == 200 ]] && ok "GET from the same outside address is unaffected: $o" || bad "GET from an outside address: $o (want 200)"
grep '^FAIL' "$TIER_TMP/wg.txt" | sed 's/^/  /' | head -12
l=$(grep -m1 '^WAFGENUINE' "$TIER_TMP/wg.txt")
[[ $rc -eq 0 && "$l" == *" fail 0" ]] && ok "docker/waf-genuine-requests.sh: $l" || bad "docker/waf-genuine-requests.sh exit $rc: ${l:-no result line}"
tier_result
