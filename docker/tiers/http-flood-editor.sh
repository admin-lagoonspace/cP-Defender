#!/usr/bin/env bash
# CRITICAL — the HTTP flood guard never firewalls somebody editing their own
# WordPress site, nor this server's own address, and still blocks real floods.
# On 21 Dec 2026 it did the first to a customer and the second to the server.
# Real install, real scheduler with cron's own environment (PATH=/usr/bin:/bin,
# where `ip` does not exist), real firewall, both log folders; first as plain
# Linux, then shaped as cPanel (account list, hard-linked domain logs).
. "$(dirname "$0")/lib.sh"
tier_images || { bad "build test images"; tier_result; exit 1; }
srv=$(TIER_SYSD_IMAGE=$TIER_IMG_SYSD_WAF tier_run_sysd srv --cap-add NET_ADMIN) || { bad "server"; tier_result; exit 1; }
sleep 5; P=$(tier_pass); I=/usr/local/serverscrub
tier_exec "$srv" "$TIER_SRC_COPY
  cd /w && bash install.sh --mode standalone --admin-user owner --admin-pass '$P' --no-waf-pkg </dev/null >/t/install.log 2>&1" \
  && ok "install" || bad "install: $(tail -3 "$TIER_TMP/install.log" | tr '\n' ' ' | cut -c1-200)"
OWN=203.0.113.24
tier_exec "$srv" "ip addr add $OWN/32 dev lo"
tier_exec "$srv" "env -i PATH=/usr/bin:/bin sh -c 'command -v ip'" >/dev/null && echo "   note: ip IS in cron's PATH on this image" || ok "\`ip\` is not in cron's PATH here, as on prod"
SQL="define(\"SG_ROOT\",\"$I\"); require \"$I/backend/config/config.php\"; require_once \"$I/backend/lib/Database.php\";"

phase() {   # name, log folder
  local n=$1 d=$2 k=$3 r fw
  local E=198.51.100.$((k+1)) F=198.51.100.$((k+2)) A=198.51.100.$((k+3)) PR=198.51.100.$((k+4)) S=198.51.100.$((k+5))
  tier_exec "$srv" "mkdir -p $d; rm -f /usr/local/apache/domlogs/{,*/}*_log /var/log/nginx/domains/{,*/}*_log; g=/w/docker/tiers/inner/flood-logs.php
    php \$g editor $E > $d/shop.example-ssl_log; php \$g flood $F > $d/blog.example-ssl_log
    php \$g admin302 $A > $d/news.example-ssl_log; php \$g own $OWN > $d/self.example-ssl_log
    php \$g probes $PR > $d/probed.example-ssl_log; php \$g shopper $S >> $d/shop.example-ssl_log
    [ -d /var/cpanel/users ] && { mkdir -p $d/acct; rm -f $d/acct/*; ln $d/shop.example-ssl_log $d/acct/; }
    cd / && env -i PATH=/usr/bin:/bin SHELL=/bin/sh HOME=/root \$(command -v php) $I/backend/cron/scheduler.php --force httpflood" > "$TIER_TMP/run.txt" 2>&1
  r=$(tier_exec "$srv" "php -r '$SQL foreach (Database::fetchAll(\"SELECT ip_address, blocked, block_error, kind FROM http_flood_offenders\") as \$x) echo \$x[\"ip_address\"], \"=\", \$x[\"blocked\"], \" \", \$x[\"block_error\"], \" kind:\", \$x[\"kind\"], \"\\n\";'" 2>&1)
  fw=$(tier_exec "$srv" "nft list ruleset 2>/dev/null; iptables-save 2>/dev/null; ipset save 2>/dev/null; firewall-cmd --list-all 2>/dev/null; for s in \$(firewall-cmd --get-ipsets 2>/dev/null); do firewall-cmd --ipset=\$s --get-entries; done")
  echo "   $n: $(echo $r | cut -c1-200) | $(grep -m1 'http flood:' "$TIER_TMP/run.txt")"
  [[ "$r" == *"$F=1"* && "$fw" == *"$F"* ]] && ok "$n: a real flood is in the firewall" || bad "$n: FLOOD NOT BLOCKED: $(tail -3 "$TIER_TMP/run.txt" | tr '\n' ' ' | cut -c1-250)"
  [[ "$r" == *"$A=1"* && "$fw" == *"$A"* ]] && ok "$n: so is a flood of wp-admin without a session" || bad "$n: wp-admin flood without a session not blocked"
  [[ "$r" != *"$E="* && "$fw" != *"$E"* ]] && ok "$n: the editor at work is not" || bad "$n: EDITOR FIREWALLED"
  # SERV-217: web-shell probes answered 301, no user agent; a WooCommerce shopper beside them.
  [[ "$r" =~ $PR=1[^$'\n']*kind:shell_probe && "$fw" == *"$PR"* ]] && ok "$n: web-shell path probes answered 301 are in the firewall" || bad "$n: SHELL PROBER NOT BLOCKED: $(echo "$r" | grep "$PR" | cut -c1-200)"
  [[ "$r" != *"$S="* && "$fw" != *"$S"* ]] && ok "$n: a WooCommerce shopper is not counted" || bad "$n: SHOPPER COUNTED"
  # the address is on lo, so only a rule naming it would show it here
  [[ "$r" != *"$OWN="* && "$fw" != *"$OWN"* ]] && ok "$n: nor is this server's own address" || bad "$n: THE SERVER BLOCKED ITSELF"
}
phase "plain Linux, nginx log"  /var/log/nginx/domains 10
phase "plain Linux, Apache log" /usr/local/apache/domlogs 20
tier_exec "$srv" "useradd -m acct 2>/dev/null; mkdir -p /var/cpanel/users; echo USER=acct > /var/cpanel/users/acct; echo 'shop.example: acct' > /etc/userdomains"
phase "cPanel, nginx log"  /var/log/nginx/domains 30
phase "cPanel, Apache log" /usr/local/apache/domlogs 40
tier_result
