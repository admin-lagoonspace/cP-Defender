#!/usr/bin/env bash
# SERV-184 (critical): Elementor and Elementor Pro editor saves pass the WAF in
# Blocking mode, and no ServerScrub rule -- 30105 above all -- even logs them.
#
# Prod, 21 Dec 2026: rule 30105 ("XSS in a large request body", libinjection)
# fired, in Watching mode, on a genuine logged-in Elementor save to
# admin-ajax.php. In Blocking mode that is a refused save: the editor shows
# an error and the page is lost. The saves come from docker/elementor-saves.php
# and are sent as the editor sends them: same field order (action LAST), a
# browser's headers, a logged-in WordPress session's cookies, and the
# admin-ajax.php URL with and without the query strings that translation
# plugins add.
#
# Then the controls: the same requests carrying an attack outside the page
# field, or the page field sent anywhere but the editor's exact request,
# must still be refused, so the fix cannot be "turn 30105 off".
#
# Runs in the systemd test image (docker/tiers/waf-elementor-saves.sh).
set -euo pipefail
pass=0; fail=0
check() { if eval "$2"; then pass=$((pass + 1)); echo "ok   $1"; else fail=$((fail + 1)); echo "FAIL $1"; fi; }

dnf -y -q install httpd mod_security php php-fpm rsync >/dev/null 2>&1
dnf -y -q remove mod_security_crs >/dev/null 2>&1 || true
install -d /var/www/html/wp-admin /var/www/html/blog/wp-admin
# What WordPress answers after the WAF: the length of the page it was given,
# so a pass also proves the whole page reached PHP.
for f in /var/www/html/wp-admin/admin-ajax.php /var/www/html/blog/wp-admin/admin-ajax.php /var/www/html/save.php; do
  printf '<?php echo "saved ", strlen($_POST["actions"] ?? ""), " ", $_POST["action"] ?? "-", "\\n";' > "$f"
done
systemctl start php-fpm httpd

rm -rf /root/sg && cp -a /opt/serverscrub-src /root/sg && rm -rf /root/sg/python /root/sg/php /root/sg/database
cd /root/sg
bash install.sh --mode standalone --admin-user owner --admin-pass 'Probe-pass-123' \
     --no-rootkit-tools --no-csf </dev/null >/root/install.log 2>&1 || tail -20 /root/install.log
sgphp() { (cd /usr/local/serverscrub && php -r 'define("SG_API", 1); require "backend/config/mode.php";
    foreach (glob("backend/lib/*.php") as $f) { require_once $f; } '"$1" "${@:2}"); }
out=$(sgphp '$r = WAFInstaller::install(); echo ($r["success"] ?? false) ? "ok" : ("error: " . ($r["error"] ?? "?"));' 2>&1 | tail -1)
check "the WAF installs: $out" "[[ \$out == ok ]]"
sgphp 'WAFInstaller::setMode("on");' >/dev/null 2>&1 || true
systemctl restart httpd; sleep 2
check "the WAF is in Blocking mode (SecRuleEngine On)" "grep -qi '^ *SecRuleEngine On\$' /etc/serverscrub/waf/serverscrub-waf.conf"
check "and refuses an attack, so a 200 below is not a WAF that is off" \
  "[[ \$(curl -s -o /dev/null -w '%{http_code}' 'http://127.0.0.1/?+config-create+/tmp/x.php') == 403 ]]"

php /root/sg/docker/elementor-saves.php /tmp/els
UA='Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36'
CK='wordpress_sec_5c3b8f0e1a2d4c6b9e7f=admin%7C1766400000%7CZx9QkLmNoPqRsTuVwXyZ0123456789abcdefABCDEF%7C9b1e0c3a5f7d2e4b6a8c0e1f3a5b7c9d1e3f5a7b9c0d2e4f6a8b0c2d4e6f8a0b; wordpress_logged_in_5c3b8f0e1a2d4c6b9e7f=admin%7C1766400000%7CZx9QkLmNoPqRsTuVwXyZ0123456789abcdefABCDEF%7C4c6e8a0b2d4f6a8c0e2b4d6f8a0c2e4b6d8f0a2c4e6b8d0f2a4c6e8b0d2f4a6c; wp-settings-1=libraryContent%3Dbrowse%26editor%3Dhtml%26posts_list_mode%3Dlist%26hidetb%3D1; wp-settings-time-1=1766313600; elementor_admin_tabs=%7B%22active%22%3A%22elementor-panel-elements%22%7D'
code=""; ids=""
send() { # file url -> sets code, ids
  : > /var/log/httpd/error_log
  code=$(curl -s -m 60 -o /tmp/resp -w '%{http_code}' -H 'Host: example.test' -H 'Expect:' \
    -H "User-Agent: $UA" -H 'Accept: application/json, text/javascript, */*; q=0.01' \
    -H 'Accept-Language: en-CA,en;q=0.9' -H 'Origin: https://example.test' \
    -H 'Referer: https://example.test/wp-admin/post.php?post=42&action=elementor' \
    -H 'X-Requested-With: XMLHttpRequest' -H "Cookie: $CK" \
    -H 'Content-Type: application/x-www-form-urlencoded; charset=UTF-8' \
    --data-binary "@$1" "http://127.0.0.1$2" || echo TIMEOUT)
  # ServerScrub's own rules (301xx) and the OWASP anomaly verdict (949110):
  # what refuses, or would refuse in Blocking. Sub-threshold OWASP warnings
  # are not counted: they refuse nothing.
  ids=$( { grep -ao 'id "\(301[0-9][0-9]\|949110\)"' /var/log/httpd/error_log || true; } | sort -u | tr -d '"' | tr '\n' ' ')
}
# Both modes: the prod event was in Watching mode, where a false positive is
# only a log line -- but the same line is a refused save in Blocking.
for mode in detectiononly on; do
  sgphp 'WAFInstaller::setMode($argv[1]);' "$mode" >/dev/null 2>&1 || true
  systemctl restart httpd; sleep 2
  for f in /tmp/els/*; do
    n=${f##*/}; len=$(php -r 'parse_str(file_get_contents($argv[1]), $q); echo strlen($q["actions"]);' "$f")
    for u in /wp-admin/admin-ajax.php /blog/wp-admin/admin-ajax.php '/wp-admin/admin-ajax.php?lang=en' '/wp-admin/admin-ajax.php?wpml_lang=fr&lang=fr'; do
      send "$f" "$u"
      check "[$mode] $n ($(stat -c %s "$f") B) to $u: 200, whole page reached PHP, no ServerScrub rule or OWASP verdict: $code ${ids:-none}" \
        "[[ \$code == 200 && -z \$ids ]] && grep -q '^saved $len elementor_ajax' /tmp/resp"
    done
  done
done
check "the WAF is back in Blocking mode for the controls" "grep -qi '^ *SecRuleEngine On\$' /etc/serverscrub/waf/serverscrub-waf.conf"

# Controls: what the editor exemption must NOT cover.
php -r 'parse_str(file_get_contents("/tmp/els/elpro_page_large"), $q); $q["_nonce"] = "<script>alert(document.cookie)</script>"; echo http_build_query($q);' > /tmp/c_nonce
send /tmp/c_nonce /wp-admin/admin-ajax.php
check "[on] control: XSS in _nonce beside a large Pro save is refused: $code $ids" "[[ \$code == 403 ]]"
php -r 'parse_str(file_get_contents("/tmp/els/elpro_page_large"), $q); $q["action"] = "my_plugin_save"; echo http_build_query($q) . "&x=" . rawurlencode("<script>alert(document.cookie)</script>");' > /tmp/c_other
send /tmp/c_other /wp-admin/admin-ajax.php
check "[on] control: the same large body under another action, with XSS, is refused by 30105: $code $ids" "[[ \$code == 403 && \$ids == *30105* ]]"
php -r 'parse_str(file_get_contents("/tmp/els/elpro_page_large"), $q); $q["actions"] = "<script>alert(document.cookie)</script>" . $q["actions"]; echo http_build_query($q);' > /tmp/c_path
send /tmp/c_path /save.php/wp-admin/admin-ajax.php
check "[on] control: XSS in actions via PATH_INFO (/save.php/wp-admin/admin-ajax.php) is refused: $code $ids" "[[ \$code == 403 ]]"
send /tmp/c_path '/wp-admin/admin-ajax.php?action=x'
check "[on] control: a second action in the query string loses the exemption: $code $ids" "[[ \$code == 403 ]]"
php -r 'parse_str(file_get_contents("/tmp/els/el_core_page"), $q); $q["actions"] = str_replace("Plumbing", "<?php system(\$_GET[1]); ?>", $q["actions"]); echo http_build_query($q);' > /tmp/c_php
send /tmp/c_php /wp-admin/admin-ajax.php
check "[on] control: PHP code in the page field of a real save is still refused: $code $ids" "[[ \$code == 403 ]]"
send /tmp/c_path '/wp-admin/admin-ajax.php?actions=x'
check "[on] control: an \"actions\" field in the query string loses the exemption: $code $ids" "[[ \$code == 403 ]]"
echo "WAFELEMENTOR pass $pass fail $fail"
[[ $fail -eq 0 ]]
