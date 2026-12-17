#!/usr/bin/env bash
# CRITICAL — scanner blocking at the SHIPPED limits must not refuse real
# visitors. waf-scanblock.sh proves the rules at test scale (10/10 s); this
# runs the defaults (60/60 s per address, 300/60 s per /24, 600 s) against
# real traffic shapes: a shop page with missing thumbnails, normal browsing
# with a few dead assets, a shared office/CGNAT address, a crawler re-checking
# dead links, a CDN /24. A refused real visitor is a site down for 10 minutes
# on every site of the server. Control: a scanner burst is still refused.
. "$(dirname "$0")/lib.sh"
tier_images || { bad "build test images"; tier_result; exit 1; }
for m in on detectiononly; do
  docker run --rm -v "$TIER_REPO_H:/src:ro" -v "$TIER_TMP_H:/t" --entrypoint bash "$TIER_IMG_WAF" -c \
    "mkdir -p /w && cd /src && tar --exclude=./python --exclude=./php --exclude=./.git -cf - backend tests | tar -xf - -C /w && php /w/tests/tiers/lib/wafconf.php /t/sr-$m.conf $m" >/dev/null 2>&1 \
    && grep -q 'more than 60 missing pages in 60 s' "$TIER_TMP/sr-$m.conf" && ok "default-limit config ($m)" || { bad "default-limit config ($m)"; continue; }
  out="$TIER_TMP/sr-$m.txt"
  timeout 900 docker run --rm "${TIER_NOPHONE[@]}" -v "$TIER_REPO_H:/src:ro" -v "$TIER_TMP_H:/t" --entrypoint bash "$TIER_IMG_WAF" \
    -c "tr -d '\r' < /src/docker/tiers/inner/scanblock-real.sh > /tmp/r.sh && bash /tmp/r.sh /t/sr-$m.conf" > "$out" 2>&1
  while read -r _ what code; do
    if [[ $what == scanner-burst-70 ]]; then check "$m: scanner burst still refused" test "$code" = 403
    else check "$m: real traffic not refused: $what (got $code)" test "$code" != 403; fi
  done < <(grep '^R ' "$out")
  [[ $(grep -c '^R ' "$out") -eq 7 ]] || bad "$m: expected 7 results, got $(grep -c '^R ' "$out"): $(tail -2 "$out" | tr '\n' ' ' | cut -c1-160)"
done
tier_result
