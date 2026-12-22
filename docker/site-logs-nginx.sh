#!/usr/bin/env bash
# ServerScrub SERV-185 -- per-site logs from Apache AND ea-nginx, on a
# cPanel-shaped box. Since 18 Dec 279 of 386 production sites log only to
# /var/log/nginx/domains. Proves, with the real paths:
#   1. a PEAR config-create write on an nginx-only site is detected;
#   2. Bot Shield reads the nginx domain log;
#   3. the panel's coverage says what each feature watches and that
#      ModSecurity in Apache does not see the nginx-only site.
# Prints "SITELOGS pass N fail M"; exit 1 on any failure.
set -euo pipefail
SRC=${SRC:-/opt/serverscrub-src}
pass=0; fail=0
ok() { if eval "$1"; then pass=$((pass+1)); echo "  ok   $2"; else fail=$((fail+1)); echo "  FAIL $2"; fi; }

bash "$SRC/docker/seed-cpanel.sh" 4 >/dev/null
cp /etc/trueuserdomains /etc/userdomains
mkdir -p /var/log/nginx/domains /usr/local/apache/domlogs/acct4
now=$(date +%s)
st() { date -u -d "@$1" '+%d/%b/%Y:%H:%M:%S +0000'; }
ATT='/?+config-create+/%3C?=1;?%3E+/home/acct3/public_html/wp-content/uploads/x.php'
# acct3.test logs ONLY to nginx (ea-nginx's combined + trailing field).
{ for i in $(seq 1 300); do echo "203.0.113.5 - - [$(st $((now-30)))] \"GET /style.css?v=$i HTTP/1.1\" 200 99 \"-\" \"Mozilla/5.0\" \"-\""; done
  echo "198.51.100.9 - - [$(st $((now-25)))] \"GET /wp-login.php HTTP/1.1\" 200 99 \"-\" \"sqlmap/1.8\" \"-\""
  echo "192.0.2.9 - - [$(st $((now-2)))] \"GET $ATT HTTP/1.1\" 200 512 \"-\" \"curl/8\" \"-\""; } > /var/log/nginx/domains/acct3.test-ssl_log
echo "1 99 ." > /var/log/nginx/domains/acct3.test-bytes_log
# acct4.test logs only to Apache, per-account folder.
echo "203.0.113.6 - - [$(st $((now-10)))] \"GET / HTTP/1.1\" 200 99 \"-\" \"Mozilla/5.0\"" > /usr/local/apache/domlogs/acct4/acct4.test
mkdir -p /home/acct3/public_html/wp-content/uploads
echo '<?php echo 1;' > /home/acct3/public_html/wp-content/uploads/x.php
touch -d "@$now" /home/acct3/public_html/wp-content/uploads/x.php

echo "== 1. PEAR write on the nginx-only site (default folders, real cPanel account file)"
r=$(cd "$SRC" && SG_ROOT=$(mktemp -d) python3 -c '
import importlib.util,sys
s=importlib.util.spec_from_file_location("m", "backend/daemon/monitor.py"); m=importlib.util.module_from_spec(s); s.loader.exec_module(m)
print(m.pear_written("/home/acct3/public_html/wp-content/uploads/x.php"))')
ok '[[ "$r" == *pear_installer_write* ]]' "PEAR config-create write on an nginx-only site is detected ($r)"

echo "== 2 and 3. Bot Shield and coverage"
out=$(cd "$SRC" && php -r '
require_once "tests/bootstrap.php"; require_once "backend/lib/BotShield.php"; require_once "backend/lib/SiteLogs.php"; require_once "backend/lib/HttpFlood.php";
$b = (new BotShield())->analyzeLogs();
$sq = array_filter($b["findings"] ?? [], function ($f) { return stripos($f["user_agent"], "sqlmap") !== false; });
echo "bot_found=", count($sq), "\nbot_log=", $b["log_file"] ?? "", "\n";
$c = SiteLogs::coverage();
foreach ($c["rows"] as $r) { echo "row ", $r["site"], " waf=", $r["waf"]["sees"], " pear=", $r["features"]["pear"], " bot=", $r["features"]["bot"], " nginx=", $r["nginx_logs"], " apache=", $r["apache_logs"], "\n"; }
echo "blind=", $c["waf_blind"], " nginx_only=", $c["nginx_only"], "\n";
echo "flood=", implode(",", HttpFlood::logFiles()), "\n";
$m = SiteLogs::measure("acct3.test"); echo "measure nginx=", $m["nginx_requests"], " apache=", $m["apache_requests"], "\n";')
echo "$out" | grep -v "^row acct[12]\|^row addons\|^row deep" | sed 's/^/    /'
ok '[[ "$out" == *"bot_found=1"* ]]' 'Bot Shield finds the scanner in the nginx domain log'
ok '[[ "$out" == *"bot_log="*"nginx"* ]]' 'and says it read nginx logs'
ok '[[ "$out" == *"row acct3.test waf=no pear=watched"* ]]' 'coverage: nginx-only site is watched by PEAR, and ModSecurity in Apache does not see it'
ok '[[ "$out" == *"row acct4.test waf=yes"* ]]' 'coverage: the Apache site is seen'
ok '[[ "$out" == *"bot=not watched: no access log"* ]]' 'a site with no log is "not watched", with the reason'
ok '[[ "$out" == *"flood="*"/usr/local/apache/domlogs/acct4/acct4.test"* && "$out" == *"/var/log/nginx/domains/acct3.test-ssl_log"* ]]' 'HTTP flood reads both layouts'
ok '[[ "$out" != *"bytes_log"* ]]' 'no byte log is read'
ok '[[ "$out" == *"measure nginx=302 apache=0"* ]]' 'measured: 302 requests in the last hour, none seen by Apache'
echo "SITELOGS pass $pass fail $fail"
[[ $fail -eq 0 ]]
