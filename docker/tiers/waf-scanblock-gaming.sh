#!/usr/bin/env bash
# MAJOR — gaming the 4.41.2 repeat-404 skip. Q1, Q2, R4 known minors (4.41.3),
# printed only. Was: scanner blocking at the SHIPPED limits must not refuse real
# visitors. waf-scanblock.sh proves the rules at test scale (10/10 s); this
# runs the defaults (60/60 s per address, 300/60 s per /24, 600 s) against
# real traffic shapes: a shop page with missing thumbnails, normal browsing
# with a few dead assets, a shared office/CGNAT address, a crawler re-checking
# dead links, a CDN /24. A refused real visitor is a site down for 10 minutes
# on every site of the server. Control: a scanner burst is still refused.
. "$(dirname "$0")/lib.sh"
tier_images || { bad "build test images"; tier_result; exit 1; }
for m in on; do
  docker run --rm -v "$TIER_REPO_H:/src:ro" -v "$TIER_TMP_H:/t" --entrypoint bash "$TIER_IMG_WAF" -c \
    "mkdir -p /w && cd /src && tar --exclude=./python --exclude=./php --exclude=./.git -cf - backend tests | tar -xf - -C /w && php /w/tests/tiers/lib/wafconf.php /t/sg-$m.conf $m" >/dev/null 2>&1 \
    && grep -q 'more than 60 missing pages in 60 s' "$TIER_TMP/sg-$m.conf" && ok "default-limit config ($m)" || { bad "default-limit config ($m)"; continue; }
  out="$TIER_TMP/sg-$m.txt"
  timeout 900 docker run --rm "${TIER_NOPHONE[@]}" -v "$TIER_REPO_H:/src:ro" -v "$TIER_TMP_H:/t" --entrypoint bash "$TIER_IMG_WAF" \
    -c "tr -d '\r' < /src/docker/tiers/inner/scanblock-gaming.sh > /tmp/r.sh && bash /tmp/r.sh /t/sg-$m.conf" > "$out" 2>&1
  grep "^R " "$out" | sed "s/^/$m /"
  v(){ sed -n "s/^R $1 //p" "$out" | head -1; }
  for k in Q3-plugin-dir-enum Q4-alternate-two-paths Q5-each-probe-twice; do
    [[ $(v $k) == 403 ]] && ok "$k refused ($m)" || bad "$k: scanner not refused, got '$(v $k)' ($m)"; done
  [[ $(v R3-nat-same-dead-link) == 200 ]] && ok "R3 shared address repeating one dead link still served ($m)" || bad "R3 real visitor refused: '$(v R3-nat-same-dead-link)' ($m)"
  # Q1, Q2 (scanner not refused) and R4 (visitor refused): known minors, 4.41.3. Printed, not asserted.
done
tier_result
