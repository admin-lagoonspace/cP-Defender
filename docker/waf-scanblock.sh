#!/usr/bin/env bash
# ServerScrub — scanner blocking (rules 30120-30131) against REAL httpd +
# mod_security2 + CRS + php-fpm, with a WordPress-style site whose index.php
# answers 404 for unknown pages and writes a canary line whenever PHP runs.
#
# $1 = a serverscrub-waf.conf generated with the TEST limits (more than 10
# missing pages in 10 s per address, 25 per /24, refused 60 s). Requests come
# from 127.0.1.x / 127.0.2.x (curl --interface); 127.0.0.1 is the exempt
# server itself. Checks: a refused request never runs PHP; a crawler following
# dead links at a steady rate is never refused; a burst is; a /24 spread is;
# the cut-off user agent and secret probes are, real Chrome and look-alike
# paths are not; the exempt address never is. Prints "WAFSCAN <mode> pass N
# fail M"; exit 1 on any failure. Needs httpd mod_security mod_security_crs
# php-fpm curl.
set -euo pipefail
CONF=${1:?config}
MODE=$(sed -n 's/^[[:space:]]*SecRuleEngine[[:space:]]\+\(On\|DetectionOnly\|Off\)[[:space:]]*$/\1/p' "$CONF" | head -1)
W=/var/www/sb; C=/tmp/sb-canary.log
install -d $W/about $W/wp-content/uploads /run/php-fpm
cat > $W/index.php <<'P'
<?php
file_put_contents('/tmp/sb-canary.log', ($_SERVER['REQUEST_URI'] ?? '') . "\n", FILE_APPEND);
$u = parse_url($_SERVER['REQUEST_URI'] ?? '/', PHP_URL_PATH);
if ($u !== '/' && $u !== '/index.php') { http_response_code(404); echo 'not found'; exit; }
echo 'home';
P
echo about > $W/about/index.html
cat > $W/.htaccess <<'H'
# BEGIN WordPress
RewriteEngine On
RewriteBase /
RewriteRule ^index\.php$ - [L]
RewriteCond %{REQUEST_FILENAME} !-f
RewriteCond %{REQUEST_FILENAME} !-d
RewriteRule . /index.php [L]
# END WordPress
ErrorDocument 403 /index.php
H
chown -R apache:apache $W; : > $C; chmod 666 $C
rm -f /etc/httpd/conf.d/welcome.conf /etc/httpd/conf.d/cpalias.conf
cp "$CONF" /etc/httpd/conf.d/zz-serverscrub-waf.conf
cat > /etc/httpd/conf.d/zz-sb-vhost.conf <<'V'
Listen 8097
<VirtualHost *:8097>
    DocumentRoot /var/www/sb
    DirectoryIndex index.php index.html
    <Directory /var/www/sb>
        Require all granted
        AllowOverride All
    </Directory>
</VirtualHost>
V
# PHP: php-fpm where it is installed (AlmaLinux's php.conf points Apache at
# it); otherwise php-cgi over FastCGI, as in the serverscrub-waf test image.
if command -v php-fpm >/dev/null 2>&1; then
  [[ -f /run/php-fpm/php-fpm.pid ]] || php-fpm -D
elif command -v php-cgi >/dev/null 2>&1; then
  pgrep -f 'php-cgi .*-b 127.0.0.1:9000' >/dev/null || { PHP_FCGI_CHILDREN=4 PHP_FCGI_MAX_REQUESTS=0 setsid php-cgi -d cgi.force_redirect=0 -b 127.0.0.1:9000 >/dev/null 2>&1 & }
  printf 'ProxyFCGIBackendType GENERIC\n<FilesMatch "\\.php$">\n    SetHandler "proxy:fcgi://127.0.0.1:9000"\n</FilesMatch>\n' > /etc/httpd/conf.d/00-sb-php-fcgi.conf
  sleep 1
else
  echo "FAIL no php-fpm or php-cgi in this image"; echo "WAFSCAN ${MODE} pass 0 fail 1"; exit 1
fi
httpd -k stop >/dev/null 2>&1 || true; sleep 1
# Counters of an earlier run (SecDataDir /tmp; files are named per collection).
rm -f /tmp/apache-user.dir /tmp/apache-user.pag /tmp/apache-resource.dir /tmp/apache-resource.pag 2>/dev/null || true
httpd -t 2>&1 | tail -1
httpd -k start
for _ in 1 2 3 4 5 6 7 8 9 10; do curl -s -o /dev/null http://127.0.0.1:8097/about/ && break; sleep 0.5; done
pass=0; fail=0
get() {  # get SRC URL [UA] -> status
  curl -s -o /dev/null -w '%{http_code}' --interface "$1" -A "${3:-Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36}" -g "http://127.0.0.1:8097$2" || true
}
expect() {  # expect WANT GOT LABEL
  if [[ $2 == "$1" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL $3: want $1 got $2"; fi
}
refused() {  # refused SRC URL [UA] -- 403 and PHP did not run
  local b a got; b=$(wc -l < $C); got=$(get "$@"); a=$(wc -l < $C)
  if [[ $got == 403 && $a == "$b" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL refused $2 from $1: got $got, PHP ran $((a-b))"; fi
}

# 1. A visitor reading real pages is never refused.
for i in $(seq 1 30); do s=$(get 127.0.1.2 /about/); [[ $s == 200 ]] || break; done
expect 200 "$s" "30 real pages from one address"
# 2. A crawler following dead links at a steady rate: 16 at 1.5 s (24 s), never more than 7 in a 10 s window.
last=""; for i in $(seq 1 16); do last=$(get 127.0.1.3 "/old-post-$i/"); [[ $last == 404 ]] || break; sleep 1.5; done
expect 404 "$last" "a crawler at a steady rate, 16 dead links in 24 s, is still answered"
# 3. A burst: the 12th 404 inside 10 s, and everything after, is refused without PHP.
first=0; for i in $(seq 1 20); do s=$(get 127.0.1.4 "/scan-$i.php"); if [[ $s == 403 ]]; then first=$i; break; fi; done
if [[ $first -ge 11 && $first -le 13 ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL burst: first refusal at request $first (want 12)"; fi
refused 127.0.1.4 /about/
refused 127.0.1.4 "/?p=1"
# 4. The server itself is exempt.
for i in $(seq 1 20); do s=$(get 127.0.0.1 "/exempt-$i/"); done
expect 404 "$s" "20 missing pages from this server's own address"
# 5. A scan spread over a /24: 10 addresses, 3 each (none near its own limit), 30 > 25.
#    The addresses that took part are refused; a FRESH address of the same /24
#    is not (4.41.1, Shakaal: a CDN or NAT /24 must not refuse its other users).
#    Changed on purpose: this asserted that 127.0.2.77, which made no request,
#    was refused.
for h in $(seq 1 10); do for i in 1 2 3; do get 127.0.2.$h "/spread-$h-$i/" >/dev/null; done; done
refused 127.0.2.1 /about/
refused 127.0.2.10 /about/
expect 200 "$(get 127.0.2.77 /about/)" "a fresh address of the refused /24 that made no missing-page request"
# 5b. Missing images, styles and scripts never count: 40 from one address.
for i in $(seq 1 40); do get 127.0.6.1 "/wp-content/uploads/x-$i.jpg" >/dev/null; get 127.0.6.1 "/old/s-$i.css" >/dev/null; done
expect 200 "$(get 127.0.6.1 /about/)" "80 missing assets from one address (a page with dead thumbnails)"
# 5c. A self-declared crawler's dead permalinks do not count; its .php probes do.
for i in $(seq 1 20); do get 127.0.6.2 "/gone-$i/" 'Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)' >/dev/null; done
expect 200 "$(get 127.0.6.2 /about/ 'Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)')" "20 dead permalinks from Googlebot"
for i in $(seq 1 14); do get 127.0.6.3 "/probe-$i.php" 'Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)' >/dev/null; done
refused 127.0.6.3 /about/ 'Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)'
expect 200 "$(get 127.0.3.1 /about/)" "the next /24 is not affected"
# 6. The cut-off user agent; real Chrome is not.
refused 127.0.4.1 /about/ "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"
expect 200 "$(get 127.0.4.2 /about/ 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36')" "real Chrome"
# 7. Secret and backup probes, each from a fresh address; look-alikes are not refused.
n=10; for u in /.env /.env.production /api/.env /.git/config /.git/HEAD /.svn/entries /.aws/credentials /.ssh/id_rsa \
               /.docker/config.json /.zsh_history /.bash_history /.npmrc /.yarnrc.yml /wp-content/.DS_Store /www.zip \
               /backup.tar.gz /public_html.zip /dump.sql /db.sql.gz /%2Eenv /.ENV; do
  n=$((n+1)); refused 127.0.5.$n "$u"
done
n=100; for u in /environment/ /git-guide/ /about/ /wp-content/uploads/backup-plan.pdf /envelope.php /.well-known/security.txt; do
  n=$((n+1)); s=$(get 127.0.5.$n "$u"); if [[ $s == 403 ]]; then fail=$((fail+1)); echo "FAIL look-alike $u refused"; else pass=$((pass+1)); fi
done
# 7b. 4.41.2: the probe for the twin-folder back doors, <seg>/<seg>/cache.php.
n=150; for u in /images/images/cache.php /cgi-bin/cgi-bin/cache.php /wp-admin/css/colors/ocean/ocean/cache.php \
               /wp-includes/blocks/image/image/cache.php /IMAGES/images/cache.php /images/images/cache%2Ephp; do
  n=$((n+1)); refused 127.0.5.$n "$u"
done
n=170; for u in /images/cache.php /a/b/cache.php /wp-content/cache/cache.php /images/images/mycache.php; do
  n=$((n+1)); s=$(get 127.0.5.$n "$u"); if [[ $s == 403 ]]; then fail=$((fail+1)); echo "FAIL look-alike $u refused"; else pass=$((pass+1)); fi
done
# 8. Elementor and WooCommerce traffic from a judged address: none of it
#    meets a scanner rule (CRS may refuse in Blocking; that is not ours).
for u in "/wp-admin/admin-ajax.php|action=elementor_ajax&actions=%7B%22save_builder%22%3A%7B%7D%7D&editor_post_id=1" \
         "/?wc-ajax=add_to_cart|product_id=12&quantity=1" "/?wc-ajax=checkout|billing_first_name=Ann&billing_email=ann%40example.com&payment_method=cod" \
         "/wp-json/wc/store/v1/cart|" "/wp-json/elementor/v1/globals|"; do
  p=${u%%|*}; d=${u#*|}
  if [[ -n $d ]]; then curl -s -o /dev/null --interface 127.0.6.1 -d "$d" "http://127.0.0.1:8097$p" || true
  else curl -s -o /dev/null --interface 127.0.6.1 "http://127.0.0.1:8097$p" || true; fi
done
n=$(grep 'client 127.0.6.1' /var/log/httpd/error_log | grep -c 'id "301[23][0-9]"' || true)
expect 0 "$n" "Elementor/WooCommerce requests meeting a scanner rule"
grep -c 'id "3013[01]"' /var/log/httpd/error_log | sed 's/^/NOTE triggers logged: /'
httpd -k stop || true
echo "WAFSCAN ${MODE} pass $pass fail $fail"
[[ $fail -eq 0 ]]
