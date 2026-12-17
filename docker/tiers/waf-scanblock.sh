#!/usr/bin/env bash
# CRITICAL — scanner blocking (rules 30120-30131) with the real module.
#
# Prod, 16 Dec 2026: a scan spread over 51 addresses of one /24 made 75% of
# all traffic, each address under every per-address limit, every 404 booting
# WordPress. Wraps docker/waf-scanblock.sh in serverscrub-waf (httpd,
# mod_security2, CRS, php-cgi), config generated from this tree at test scale,
# in Blocking and Detection only: a refused request never runs PHP; a crawler
# at a steady rate is not refused; a burst and a /24 spread are; the cut-off
# user agent and secret probes are, real Chrome and look-alikes are not; this
# server is exempt; Elementor/WooCommerce requests meet no scanner rule.
. "$(dirname "$0")/lib.sh"
tier_images || { bad "build test images"; tier_result; exit 1; }
for m in on detectiononly; do
  docker run --rm -e SG_SCANBLOCK_TEST=1 -v "$TIER_REPO_H:/src:ro" -v "$TIER_TMP_H:/t" --entrypoint bash "$TIER_IMG_WAF" -c \
    "mkdir -p /w && cd /src && tar --exclude=./python --exclude=./php --exclude=./.git -cf - backend tests | tar -xf - -C /w && php /w/tests/tiers/lib/wafconf.php /t/sb-$m.conf $m" >/dev/null 2>&1 \
    && ok "config generated ($m)" || bad "config generated ($m)"
done
for m in on detectiononly; do
  [[ -s "$TIER_TMP/sb-$m.conf" ]] || continue
  out="$TIER_TMP/sb-$m.txt"
  timeout 600 docker run --rm "${TIER_NOPHONE[@]}" -v "$TIER_REPO_H:/src:ro" -v "$TIER_TMP_H:/t" --entrypoint bash "$TIER_IMG_WAF" \
    -c "tr -d '\r' < /src/docker/waf-scanblock.sh > /tmp/s.sh && bash /tmp/s.sh /t/sb-$m.conf" > "$out" 2>&1; rc=$?
  grep '^FAIL' "$out" | sed 's/^/  /' | head -8
  l=$(grep -m1 '^WAFSCAN' "$out")
  [[ $rc -eq 0 && "$l" == *" fail 0" ]] && ok "$m: $l" || bad "$m: exit $rc, ${l:-no result line: $(tail -1 "$out" | cut -c1-120)}"
done
tier_result
