#!/usr/bin/env bash
# CRITICAL — a request the WAF refuses never reaches PHP; real sites still work.
#
# Real httpd + mod_security2 + CRS + PHP (FastCGI) in serverscrub-waf, the WAF
# config generated from this tree. 2 modes x 2 rule orders x with/without the
# cPanel error-page Alias, ~60 probes each (inner/errordoc-site.sh):
#   - our denies (PEAR config-create/install, ../ template, POST bodies) and, in
#     Blocking, CRS denies: 403 and the canary index.php never runs — also for a
#     site whose own .htaccess says "ErrorDocument 403 /index.php", an addon
#     docroot inside public_html, a WordPress in a subfolder, Basic-auth dirs
#   - benign: front page, pages, Elementor save_builder (+HTML widget), Woo
#     checkout and add_to_cart, a classic post that mentions "config-create",
#     WordPress's themed 404, the 401 prompt, a static site's own 403 page
# Incidents: 4.40.5 (WordPress ran after our 403 on 40/52 sites, attack echoed
# in a 301), 4.40.6 (CRS-first + site ErrorDocument ran PHP), 4.40.5 classic
# editor save refused.
. "$(dirname "$0")/lib.sh"
tier_images || { bad "build test images"; tier_result; exit 1; }
for m in on detectiononly; do
  docker run --rm -v "$TIER_REPO_H:/src:ro" -v "$TIER_TMP_H:/t" --entrypoint bash "$TIER_IMG_WAF" -c \
    "mkdir -p /w && cd /src && tar --exclude=./python --exclude=./php --exclude=./.git -cf - backend tests | tar -xf - -C /w && php /w/tests/tiers/lib/wafconf.php /t/waf-$m.conf $m" >/dev/null 2>&1 \
    && ok "config generated ($m)" || bad "config generated ($m)"
done
for m in on detectiononly; do for o in ours crsfirst; do for a in alias noalias; do
  [[ -s "$TIER_TMP/waf-$m.conf" ]] || continue
  out="$TIER_TMP/m-$m-$o-$a.txt"
  timeout 300 docker run --rm "${TIER_NOPHONE[@]}" -v "$TIER_REPO_H:/src:ro" -v "$TIER_TMP_H:/t" --entrypoint bash "$TIER_IMG_WAF" \
    -c "bash /src/docker/tiers/inner/errordoc-site.sh /t/waf-$m.conf $m-$o-$a $o $a" > "$out" 2>&1
  grep -q "httpd -t: Syntax OK" "$out" && ok "$m/$o/$a: Apache accepts the generated config" || bad "$m/$o/$a: Apache refused the config ($(grep -m1 -iE 'error|syntax' "$out" | cut -c1-120))"
  n=$(awk -F'|' 'NF>=7 && ($4=="ok"||$4=="BAD")' "$out" | wc -l)
  b=$(awk -F'|' 'NF>=7 && $4=="BAD"' "$out" | wc -l)
  if [[ $n -ge 55 && $b -eq 0 ]]; then ok "$m/$o/$a: $n probes, PHP never ran after a deny, real traffic passed"
  else bad "$m/$o/$a: $b of $n probes wrong"; awk -F'|' 'NF>=7 && $4=="BAD" {print "       " $2 " " $3 " " $5 " " $6 " " $7}' "$out" | head -12; fi
done; done; done
tier_result
