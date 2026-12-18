#!/usr/bin/env bash
# CRITICAL — judges Shakaal's evasion scenario (inner/scanblock-evasion.sh,
# committed unchanged; waf-scanblock-evasion.sh only prints) at the SHIPPED
# limits. 4.41.1 re-check, 17 Dec 2026: /cand-N.php/x.css probes were never
# counted (a web-shell hunt without limit), and 65 clicks on one dead page
# behind one office address, or AhrefsBot re-checking 75 dead links, refused
# the address on every site for 10 minutes.
. "$(dirname "$0")/lib.sh"
tier_images || { bad "build test images"; tier_result; exit 1; }
for m in on detectiononly; do
  docker run --rm -v "$TIER_REPO_H:/src:ro" -v "$TIER_TMP_H:/t" --entrypoint bash "$TIER_IMG_WAF" -c \
    "mkdir -p /w && cd /src && tar --exclude=./python --exclude=./php --exclude=./.git -cf - backend tests | tar -xf - -C /w && php /w/tests/tiers/lib/wafconf.php /t/sh-$m.conf $m" >/dev/null 2>&1 \
    && grep -q 'more than 60 missing pages in 60 s' "$TIER_TMP/sh-$m.conf" && ok "default-limit config ($m)" || { bad "default-limit config ($m)"; continue; }
  out="$TIER_TMP/sh-$m.txt"
  timeout 900 docker run --rm "${TIER_NOPHONE[@]}" -v "$TIER_REPO_H:/src:ro" -v "$TIER_TMP_H:/t" --entrypoint bash "$TIER_IMG_WAF" \
    -c "tr -d '\r' < /src/docker/tiers/inner/scanblock-evasion.sh > /tmp/r.sh && bash /tmp/r.sh /t/sh-$m.conf" > "$out" 2>&1
  while read -r _ what code; do
    case "$what" in
      E1-*|E2-*|E4-*) check "$m: scanner refused: $what (got $code)" test "$code" = 403 ;;
      *)              check "$m: not refused: $what (got $code)" test "$code" != 403 ;;
    esac
  done < <(grep '^R ' "$out")
  [[ $(grep -c '^R ' "$out") -eq 6 ]] || bad "$m: expected 6 results, got $(grep -c '^R ' "$out"): $(tail -2 "$out" | tr '\n' ' ' | cut -c1-160)"
done
tier_result
