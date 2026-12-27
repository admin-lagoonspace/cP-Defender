#!/usr/bin/env bash
# MAJOR (SERV-218) — on plain Linux the flood guard reads the web servers' own
# default access logs: AlmaLinux 9, Rocky 8 (PHP 7.4), Ubuntu 22.04, Debian 12,
# nginx and Apache each, real servers writing real logs. Before, it read only
# cPanel's per-site folders and saw nothing off cPanel. Then what install.sh
# does (nginx's logs made root's), a real logrotate run and an nginx reload,
# logs still written and read; then uninstall puts every owner and logrotate's
# file back. Needs network (packages).
. "$(dirname "$0")/lib.sh"
SEND='send() { local ip=$1 port=$2 path=$3 ua=$4 host=${5:-localhost}; curl -s -o /dev/null -m 5 --interface "$ip" -H "Host: $host" -A "$ua" "http://127.0.0.1:$port$path" || true; }
ips() { for a in 192.0.2.20 192.0.2.21 192.0.2.22 66.249.66.1; do ip addr add $a/32 dev lo 2>/dev/null || true; done; }
traffic() {
  local p
  for port in 80 8080; do
    for i in $(seq 1 120); do send 192.0.2.20 $port /missing-$i "Mozilla/5.0 Firefox/133.0"; done
    for i in $(seq 1 60); do send 192.0.2.21 $port / "Mozilla/5.0 (X11; Linux x86_64) Firefox/133.0"; done
    for p in /wp_filemanager.php /abc_hello_world.php /222.php /wso.php /alfa-rex.php /up.php /c99.php /shell.php /mini.php /priv8.php /1.php; do
      send 66.249.66.1 $port $p "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"
      send 192.0.2.22 $port $p "" news.example
    done
  done
}
logins() { local port; for port in 80 8080; do for i in $(seq 1 20); do curl -s -o /dev/null -m 5 --interface 192.0.2.23 -H "Host: news.example" -d "log=admin&pwd=x$i" "http://127.0.0.1:$port/wp-login.php" || true; done; done; }
orig() { stat -c "%n %u:%g %a" /var/log/nginx /var/log/nginx/*access*log; md5sum /etc/logrotate.d/nginx; }'
run_distro() {   # name image install-and-start nginx-log(read|refused)
  local n=$1 img=$2 setup=$3 ngx=$4 c
  c=$(tier_run_plain "$n" "$img" --cap-add NET_ADMIN) || { bad "$n: start container"; return; }
  if ! tier_exec "$c" "set -e; $setup" > "$TIER_TMP/$n-setup.txt" 2>&1; then bad "$n: install nginx, Apache and PHP: $(tail -3 "$TIER_TMP/$n-setup.txt" | tr '\n' ' ' | cut -c1-200)"; return; fi
  tier_exec "$c" "$SEND
    ip addr add 192.0.2.23/32 dev lo 2>/dev/null || true
    ips; traffic; sleep 1
    $TIER_SRC_COPY
    STAGE=before NGINX_LOG=$ngx php /w/docker/tiers/inner/linux-logs-check.php
    orig > /root/orig.txt
    php /w/docker/tiers/inner/linux-logs-apply.php apply
    logrotate -f /etc/logrotate.d/nginx; sleep 1
    traffic; logins; nginx -s reload; sleep 1; logins; sleep 1
    STAGE=after NGINX_LOG=read php /w/docker/tiers/inner/linux-logs-check.php
    php /w/docker/tiers/inner/linux-logs-apply.php restore
    orig > /root/back.txt
    if [ -s /root/orig.txt ] && ! sort /root/orig.txt /root/back.txt | uniq -u | grep -q .; then echo 'PASS uninstall restores the folder, log owners and logrotate file'; else echo 'FAIL uninstall restore:'; sort /root/orig.txt /root/back.txt | uniq -u | head -6; fi
    if curl -s -o /dev/null -m 5 http://127.0.0.1/; then echo 'PASS nginx still serving'; else echo 'FAIL nginx stopped'; fi" > "$TIER_TMP/$n.txt" 2>&1
  grep -E '^\s+[a-z].*: read ' "$TIER_TMP/$n.txt" | head -2
  local p f; p=$(grep -c 'PASS' "$TIER_TMP/$n.txt"); f=$(grep -c 'FAIL' "$TIER_TMP/$n.txt")
  grep 'FAIL' "$TIER_TMP/$n.txt" | head -5 | sed 's/^/  /'
  [[ $p -ge 14 && $f -eq 0 ]] && ok "$n: $p checks" || bad "$n: $p passed, $f failed: $(tail -2 "$TIER_TMP/$n.txt" | tr '\n' ' ' | cut -c1-200)"
}
EL='sed -i "s/^Listen 80$/Listen 8080/" /etc/httpd/conf/httpd.conf; echo "ServerName localhost" >> /etc/httpd/conf/httpd.conf
  printf "<VirtualHost *:8080>\n ServerName news.example\n DocumentRoot /var/www/html\n CustomLog logs/news.example-access_log combined\n</VirtualHost>\n" > /etc/httpd/conf.d/news.conf
  echo ok > /var/www/html/index.html   # EL answers / with 403 when it is empty: a real site has a page
  httpd -k start; nginx; sleep 1'
DEB='export DEBIAN_FRONTEND=noninteractive; apt-get -qq update >/dev/null; apt-get -qq install -y nginx apache2 logrotate php-cli php-sqlite3 php-mbstring iproute2 curl >/dev/null
  sed -i "s/^Listen 80$/Listen 8080/" /etc/apache2/ports.conf; sed -i "s/<VirtualHost \*:80>/<VirtualHost *:8080>/" /etc/apache2/sites-enabled/000-default.conf
  printf "<VirtualHost *:8080>\n ServerName news.example\n DocumentRoot /var/www/html\n</VirtualHost>\n" > /etc/apache2/sites-enabled/news.conf
  apachectl start; nginx; sleep 1'
run_distro alma9  almalinux:9   "dnf -y -q install nginx httpd php-cli php-pdo php-mbstring iproute procps-ng logrotate >/dev/null; $EL" read
run_distro rocky8 rockylinux:8  "dnf -y -q module enable php:7.4 >/dev/null; dnf -y -q install nginx httpd php-cli php-pdo php-json php-mbstring iproute procps-ng logrotate >/dev/null; $EL" refused
run_distro ubuntu ubuntu:22.04  "$DEB" refused
run_distro debian debian:12     "$DEB" refused
tier_result
