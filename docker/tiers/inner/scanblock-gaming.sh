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
# Q1. Same path, enumeration in the query string (?id=N), all 404.
for i in $(seq 1 70); do get 127.0.31.1 "/old-shop/?id=$i" >/dev/null; done
res Q1-query-enum-same-path "$(get 127.0.31.1 /)"
# Q2. Plugin enumeration via readme.txt (wpscan-style), 70 slugs.
for i in $(seq 1 70); do get 127.0.32.1 "/wp-content/plugins/slug-$i/readme.txt" >/dev/null; done
res Q2-plugin-readme-enum "$(get 127.0.32.1 /)"
# Q3. Plugin enumeration via directory (wpscan passive/aggressive), 70 slugs.
for i in $(seq 1 70); do get 127.0.33.1 "/wp-content/plugins/slug-$i/" >/dev/null; done
res Q3-plugin-dir-enum "$(get 127.0.33.1 /)"
# Q4. Two scanner paths alternated (each differs from the last).
for i in $(seq 1 35); do get 127.0.34.1 "/a-shell.php" >/dev/null; get 127.0.34.1 "/b-shell.php" >/dev/null; done
res Q4-alternate-two-paths "$(get 127.0.34.1 /)"
# Q5. Shell hunt with a repeat between probes: probe, probe again (repeat), next probe.
for i in $(seq 1 70); do get 127.0.35.1 "/s$i.php" >/dev/null; get 127.0.35.1 "/s$i.php" >/dev/null; done
res Q5-each-probe-twice "$(get 127.0.35.1 /)"
# R3. Office: 65 clicks on ONE dead link interleaved with real pages.
for i in $(seq 1 65); do get 127.0.36.1 "/spring-sale/" >/dev/null; get 127.0.36.1 /about/ >/dev/null; done
res R3-nat-same-dead-link "$(get 127.0.36.1 /)"
# R4. Office: two dead links in a newsletter, clicked alternately 65 times.
for i in $(seq 1 33); do get 127.0.37.1 "/spring-sale/" >/dev/null; get 127.0.37.1 "/summer-sale/" >/dev/null; done
res R4-nat-two-dead-links "$(get 127.0.37.1 /)"
httpd -k stop >/dev/null 2>&1 || true
