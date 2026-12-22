#!/usr/bin/env bash
# ServerScrub SERV-185 -- does ModSecurity (in Apache) see requests that
# nginx answers itself? Real nginx in front of real httpd + mod_security 2.9,
# laid out like cPanel ea-nginx: nginx logs to /var/log/nginx/domains/<site>,
# Apache to /usr/local/apache/domlogs/<site>. Ground truth is ModSecurity's
# own audit log; SiteLogs::measure() must report the same gap.
# Needs: httpd mod_security nginx php-cli curl. Prints "WAFNGINX pass N fail M".
set -euo pipefail
SRC=${SRC:-/opt/serverscrub-src}
pass=0; fail=0
ok() { if eval "$1"; then pass=$((pass+1)); echo "  ok   $2"; else fail=$((fail+1)); echo "  FAIL $2"; fi; }
rpm -q nginx >/dev/null 2>&1 || dnf -q -y install nginx >/dev/null
mkdir -p /var/www/site/cached /usr/local/apache/domlogs /var/log/nginx/domains /var/cache/nginx/sg
echo 'body{}' > /var/www/site/style.css
echo 'page' > /var/www/site/index.html
echo 'cached page' > /var/www/site/cached/index.html
: > /var/log/modsec_sg_audit.log; chown apache /var/log/modsec_sg_audit.log
cat > /etc/httpd/conf.d/zz-sg185.conf <<'A'
Listen 8099
<VirtualHost 127.0.0.1:8099>
    ServerName site.test
    DocumentRoot /var/www/site
    <Directory /var/www/site>
        Require all granted
    </Directory>
    CustomLog /usr/local/apache/domlogs/site.test combined
    SecRuleEngine On
    SecAuditEngine On
    SecAuditLogParts ABH
    SecAuditLog /var/log/modsec_sg_audit.log
    SecRule REQUEST_URI|ARGS_NAMES "@contains config-create" "id:1185001,phase:1,deny,status:403,log,msg:'SG185 probe'"
    SecRule REQUEST_URI "@contains sg-seen" "id:1185002,phase:1,pass,log,auditlog,msg:'SG185 seen'"
</VirtualHost>
A
cat > /etc/nginx/nginx.conf <<'N'
user nginx;
worker_processes 1;
error_log /var/log/nginx/error.log;
pid /run/nginx.pid;
events { worker_connections 64; }
http {
    log_format cp_combined '$remote_addr - $remote_user [$time_local] "$request" $status $body_bytes_sent "$http_referer" "$http_user_agent" "$upstream_addr"';
    proxy_cache_path /var/cache/nginx/sg keys_zone=sg:1m;
    server {
        listen 8090;
        server_name site.test;
        root /var/www/site;
        access_log /var/log/nginx/domains/site.test cp_combined;
        location ~* \.(css|js|png)$ { }
        location /cached/ { proxy_pass http://127.0.0.1:8099; proxy_cache sg; proxy_cache_valid 200 10m; add_header X-Cache $upstream_cache_status; }
        location / { proxy_pass http://127.0.0.1:8099; }
    }
}
N
setenforce 0 2>/dev/null || true
httpd -k start; nginx
sleep 2
C() { curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:8090$1"; }
echo "== requests through nginx"
a=$(C '/?sg-seen=1'); b=$(C '/style.css?sg-seen=2'); c=$(C '/style.css?+config-create+/x'); d=$(C '/?+config-create+/x')
e1=$(C '/cached/?'); e2=$(C '/cached/?')
echo "    proxied=$a static=$b static-attack=$c proxied-attack=$d cache-miss=$e1 cache-hit=$e2"
sleep 1
audit=$(grep -c '^--[0-9a-f]*-A--' /var/log/modsec_sg_audit.log || true)
ok '[[ "$d" == 403 ]]' 'an attack nginx passes on is refused by ModSecurity (403)'
ok '[[ "$c" == 200 ]]' 'the same attack on a static path is answered by nginx (200): ModSecurity never ran'
ok '! grep -q "style.css" /var/log/modsec_sg_audit.log' 'the ModSecurity audit log has no trace of the static requests'
ok '! grep -q "style.css" /usr/local/apache/domlogs/site.test' 'and the Apache log has none either'
ok '[[ $(grep -c "GET /cached/" /usr/local/apache/domlogs/site.test) == 1 ]]' 'a cache hit is not seen either: 2 requests, Apache saw 1'
n=$(grep -c . /var/log/nginx/domains/site.test); ap=$(grep -c . /usr/local/apache/domlogs/site.test)
echo "    nginx logged $n, Apache logged $ap, ModSecurity audited $audit"
echo 'site.test: siteacct' > /etc/userdomains
m=$(cd "$SRC" && php -r 'require_once "backend/lib/SiteLogs.php"; SiteLogs::$dirs=["/usr/local/apache/domlogs","/var/log/nginx/domains"];
$m=SiteLogs::measure("site.test"); echo $m["nginx_requests"]," ",$m["apache_requests"]," ",$m["unseen_by_apache"],"\n";
$c=SiteLogs::coverage(); echo $c["rows"][0]["waf"]["sees"]," ",var_export($c["nginx_modsec"],true),"\n";')
echo "    measure/coverage: $m"
ok '[[ "$(echo "$m" | head -1)" == "$n $ap $((n-ap))" ]]' "SiteLogs::measure reports nginx $n, Apache $ap, unseen $((n-ap)) -- matching the logs"
ok '[[ "$(echo "$m" | sed -n 2p)" == "partly false" ]]' 'coverage says "partly" and that nginx runs no ModSecurity'
echo "WAFNGINX pass $pass fail $fail"
[[ $fail -eq 0 ]]
