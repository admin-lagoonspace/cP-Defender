#!/usr/bin/env bash
# ServerScrub — rules 30110-30113 against REAL httpd + mod_security2.
#
# tests/test_waf_pear_lfi.php emulates ModSecurity's decoding; this runs the
# module. $1 = the config the test wrote (sandbox/waf-pear.conf). Needs httpd,
# mod_security and curl (AlmaLinux: dnf install httpd mod_security curl).
# Prints "WAFPEAR pass N fail M"; exit 1 on any failure.
set -euo pipefail
CONF=${1:?config}
install -d /var/www/pear/wp-admin /etc/httpd/conf.d
echo ok > /var/www/pear/index.html
echo ok > /var/www/pear/wp-admin/admin-ajax.php
cp "$CONF" /etc/httpd/conf.d/zz-serverscrub-waf.conf
cat > /etc/httpd/conf.d/zz-pear-vhost.conf <<'V'
Listen 8099
<VirtualHost *:8099>
    DocumentRoot /var/www/pear
    <Directory /var/www/pear>
        Require all granted
        AllowOverride None
    </Directory>
    # A POST to a static file is answered 405 by Apache without the WAF; let
    # it through to a 200 so only ModSecurity decides.
    <Location />
        SetHandler default-handler
    </Location>
</VirtualHost>
V
httpd -t 2>&1 | tail -1
httpd -k start
for _ in 1 2 3 4 5 6 7 8 9 10; do curl -s -o /dev/null http://127.0.0.1:8099/ && break; sleep 0.5; done
pass=0; fail=0
want() {  # want CODE METHOD URL [BODY] -- label
  local code=$1 m=$2 u=$3 b=${4-} got
  if [[ $m == POST ]]; then got=$(curl -s -o /dev/null -w '%{http_code}' -X POST --data-raw "$b" "http://127.0.0.1:8099$u" || true)
  else got=$(curl -s -o /dev/null -w '%{http_code}' -g "http://127.0.0.1:8099$u" || true); fi
  if [[ $got == "$code" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $m $u ${b:+[$b]} want $code got $got"; fi
}
T='templates%252f%252e%252e%252f%252e%252e%252fwp-links-opml'
want 403 POST "/?page_id=12&pagename=$T"
want 403 GET  "/?pagename=a%25252f%25252e%25252e%25252fx"
want 403 POST "/?page_id=12" "pagename=$T"
want 403 GET  "/?template=../../wp-config"
want 403 POST "/?+config-create+/%3C?=1;?%3E+/home/u/public_html/x.php"
want 403 GET  "/?+install+--installroot+/tmp+http://x.test/a.tgz"
want 403 GET  "/?x=1&c=+config-create+/a"
want 403 GET  "/index.php?page=../../usr/share/pear/pearcmd"
want 403 POST "/" "file=/usr/local/lib/php/pearcmd.php"
want 200 GET  "/?s=how+to+install+wordpress"
want 200 GET  "/?download=123"
want 200 GET  "/?download"
want 200 GET  "/?pagename=about-us"
want 200 GET  "/?pagename=services%2Fweb-design"
want 200 GET  "/?elementor-preview=42&ver=1700000000"
want 200 POST "/wp-admin/admin-ajax.php" "action=elementor_ajax&actions=%7B%22save%22%3A%7B%7D%7D"
want 200 GET  "/?template=elementor_canvas"
want 200 POST "/" "content=%3Ca+href%3D%22..%2Fabout%22%3E"
httpd -k stop || true
echo "WAFPEAR pass $pass fail $fail"
[[ $fail -eq 0 ]]
