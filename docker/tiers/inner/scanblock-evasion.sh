#!/usr/bin/env bash
# Inner part of docker/tiers/waf-scanblock-real.sh. $1 = config generated with
# the SHIPPED defaults (60 missing pages / 60 s per address, 300 per /24,
# refused 600 s). Reuses the site set-up of docker/waf-scanblock.sh (lines up
# to the helpers), then asks: are real visitors refused?
set -uo pipefail
CONF=${1:?config}
tr -d '\r' < /src/docker/waf-scanblock.sh | awk '/^# 1\. A visitor reading real pages/{exit} {print}' | sed 's/^set -euo pipefail/set -uo pipefail/' > /tmp/setup.sh
. /tmp/setup.sh "$CONF"
UA='Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36'
res() { printf 'R %s %s\n' "$1" "$2"; }
GB='Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)'
# E1. Scanner probing scripts with a static-looking PATH_INFO suffix.
for i in $(seq 1 70); do get 127.0.21.1 "/cand-$i.php/x.css" >/dev/null; done
res E1-php-pathinfo-css-suffix "$(get 127.0.21.1 /)"
# E2. Scanner borrowing Googlebot's name for script probes.
for i in $(seq 1 70); do get 127.0.22.1 "/cand-$i.php" "$GB" >/dev/null; done
res E2-googlebot-ua-php "$(get 127.0.22.1 / "$GB")"
# E3. Scanner borrowing Googlebot's name for directory probes (by design uncounted).
for i in $(seq 1 70); do get 127.0.23.1 "/admin-$i/" "$GB" >/dev/null; done
res E3-googlebot-ua-dirs "$(get 127.0.23.1 / "$GB")"
# E4. Scanner probing with a query-string image name.
for i in $(seq 1 70); do get 127.0.24.1 "/cand-$i.php?x=a.png" >/dev/null; done
res E4-php-query-png "$(get 127.0.24.1 /)"
# R1. 65 people behind one NAT click a dead page link within a minute.
for i in $(seq 1 65); do get 127.0.25.1 "/spring-sale-2025/" >/dev/null; done
res R1-nat-65-clicks-dead-page "$(get 127.0.25.1 /)"
# R2. AhrefsBot re-checking 75 dead permalinks at ~1.3/s.
AH='Mozilla/5.0 (compatible; AhrefsBot/7.0; +http://ahrefs.com/robot/)'
for i in $(seq 1 75); do get 127.0.26.1 "/old-$i/" "$AH" >/dev/null; sleep 0.75; done
res R2-ahrefsbot-75-dead "$(get 127.0.26.1 / "$AH")"
httpd -k stop >/dev/null 2>&1 || true
