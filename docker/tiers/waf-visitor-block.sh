#!/usr/bin/env bash
# CRITICAL -- SERV-195: visitors behind Cloudflare blocked at the web server.
#
# Shakaal, 4.42.3 findings 91/92: through Cloudflare the sign-in guard counted
# the edge (never blockable, so the attacker never was), and the flood guard
# and Bot Shield firewalled visitor addresses that never connect here, shown
# as blocked. Wraps docker/waf-visitor-block.sh in serverscrub-waf (httpd,
# mod_security2, mod_ssl, nginx in front like ea-nginx), config generated
# from this tree, in Blocking and Detection only: the listed visitor is
# refused before PHP over HTTP and HTTPS, directly and through nginx; other
# visitors through the same edge are served; the header from a non-Cloudflare
# address is ignored; lifting the block serves it again.
. "$(dirname "$0")/lib.sh"
tier_images || { bad "build test images"; tier_result; exit 1; }
for m in on detectiononly; do
  docker run --rm -v "$TIER_REPO_H:/src:ro" -v "$TIER_TMP_H:/t" --entrypoint bash "$TIER_IMG_WAF" -c \
    "mkdir -p /w && cd /src && tar --exclude=./python --exclude=./php --exclude=./.git -cf - backend tests | tar -xf - -C /w && php /w/tests/tiers/lib/wafconf.php /t/vb-$m.conf $m && php /w/tests/tiers/lib/vbrules.php /t/vb-rules.conf /etc/sg-vb.txt" >/dev/null 2>&1 \
    && ok "config generated ($m)" || bad "config generated ($m)"
done
for m in on detectiononly; do
  [[ -s "$TIER_TMP/vb-$m.conf" ]] || continue
  out="$TIER_TMP/vb-$m.txt"
  timeout 600 docker run --rm --cap-add NET_ADMIN "${TIER_NOPHONE[@]}" -v "$TIER_REPO_H:/src:ro" -v "$TIER_TMP_H:/t" --entrypoint bash "$TIER_IMG_WAF" \
    -c "tr -d '\r' < /src/docker/waf-visitor-block.sh > /tmp/s.sh && bash /tmp/s.sh /t/vb-$m.conf /t/vb-rules.conf" > "$out" 2>&1; rc=$?
  grep '^FAIL' "$out" | sed 's/^/  /' | head -8
  l=$(grep -m1 '^WAFVB' "$out")
  [[ $rc -eq 0 && "$l" == *" fail 0" ]] && ok "$m: $l" || bad "$m: exit $rc, ${l:-no result line: $(tail -1 "$out" | cut -c1-120)}"
done
tier_result
