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

# A. One shopper opens ONE shop page whose 70 product thumbnails are missing
#    (restored or migrated site), as a browser does: page + 70 image requests.
get 127.0.11.10 / >/dev/null
for i in $(seq 1 70); do get 127.0.11.10 "/wp-content/uploads/2024/05/product-$i-300x300.jpg" >/dev/null; done
res shopper-one-page-then-home "$(get 127.0.11.10 /)"

# B. One visitor browsing normally: 16 pages in a minute, each page with 4
#    missing assets (a removed plugin's css/js still enqueued, favicon sizes).
for p in $(seq 1 16); do
  get 127.0.12.11 / >/dev/null
  for a in plugin.css plugin.js favicon-32.png favicon-192.png; do get 127.0.12.11 "/wp-content/plugins/old-plugin/$a" >/dev/null; done
done
res visitor-16-pages-4-missing-assets "$(get 127.0.12.11 /)"

# C. An office / CGNAT / proxy address: 30 people behind one address, each
#    opening 1 page with 3 missing assets inside a minute.
for u in $(seq 1 30); do get 127.0.13.12 / >/dev/null; for a in 1 2 3; do get 127.0.13.12 "/missing-$u-$a.png" >/dev/null; done; done
res shared-address-30-people "$(get 127.0.13.12 /)"

# D. Googlebot-style crawler re-checking 75 dead links of a migrated site at
#    ~1.3/s (Search Console 404 recrawl), then a real page.
for i in $(seq 1 75); do get 127.0.14.13 "/old-permalink-$i/" "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)" >/dev/null; sleep 0.75; done
res googlebot-75-dead-links-75s "$(get 127.0.14.13 / 'Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)')"

# E. A CDN / reverse-proxy /24 (REMOTE_ADDR is the proxy): 40 proxy addresses
#    each pass on 8 visitor 404s in a minute; then a fresh address of that /24
#    that has made no 404 at all.
for h in $(seq 1 40); do for i in $(seq 1 8); do get 127.0.7.$h "/cdn-miss-$h-$i.webp" >/dev/null; done; done
res cdn-24-fresh-address "$(get 127.0.7.200 /)"

# G. This server's OWN public address (WordPress loopback: wp-cron, Site Health,
#    a broken-link checker plugin checking its own site). The panel says "This
#    server is always exempt".
SELF=$(hostname -I 2>/dev/null | awk "{print \$1}")
[[ -n $SELF ]] || SELF=$(awk '/32 host/{print f} {f=$2}' /proc/net/fib_trie | grep -v "^127\." | head -1); echo "SELF=$SELF"
for i in $(seq 1 70); do get "$SELF" "/broken-internal-link-$i/" >/dev/null; done
res server-own-address "$(get "$SELF" /wp-cron.php)"

# F. Control: a real scanner burst at default limits is refused.
for i in $(seq 1 70); do get 127.0.15.14 "/wp-$i.php" >/dev/null; done
res scanner-burst-70 "$(get 127.0.15.14 /)"
httpd -k stop >/dev/null 2>&1 || true
