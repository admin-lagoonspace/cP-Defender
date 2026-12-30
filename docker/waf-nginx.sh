#!/usr/bin/env bash
# SERV-143: the WAF in a real nginx (no Apache), built and configured by the
# product, answers as the Apache one does. The unit test
# tests/test_waf_nginx_parity.php holds the config; only libmodsecurity can say
# what it does with it.
#
# Runs in the systemd test image (docker/tiers/waf-nginx.sh). Prints
# "WAFNGINX pass N fail M"; exit 1 on any failure.
set -euo pipefail
pass=0; fail=0
check() { if eval "$2"; then pass=$((pass + 1)); echo "ok   $1"; else fail=$((fail + 1)); echo "FAIL $1"; fi; }

dnf -y -q install nginx php php-fpm >/dev/null 2>&1
dnf -y -q remove httpd mod_security >/dev/null 2>&1 || true
rm -rf /etc/httpd /etc/apache2
W=/usr/share/nginx/html
install -d $W/wp-admin
# Answers how much of the body PHP got, whatever the format.
cat > $W/index.php <<'PHP'
<?php echo "php ", strlen(file_get_contents("php://input")), " ", strlen($_POST["actions"] ?? $_POST["content"] ?? ""), "\n";
PHP
cp $W/index.php $W/wp-admin/admin-ajax.php; cp $W/index.php $W/save.php
# Scripts the requests below are sent to: a 404 is not "passed on".
cp $W/index.php $W/wp-admin/post.php; cp $W/index.php $W/wp-admin/nav-menus.php
rm -f /etc/nginx/conf.d/*.conf
cat > /etc/nginx/nginx.conf <<'NGX'
user nginx;
worker_processes 1;
include /usr/share/nginx/modules/*.conf;
events { worker_connections 256; }
http {
    include /etc/nginx/mime.types;
    include /etc/nginx/conf.d/*.conf;
    server {
        listen 80 default_server;
        root /usr/share/nginx/html;
        index index.php;
        location / { try_files $uri $uri/ /index.php?$args; }
        location ~ ^(.+\.php)(/.*)?$ {
            include fastcgi_params;
            fastcgi_param SCRIPT_FILENAME $document_root$1;
            fastcgi_param PATH_INFO $2;
            fastcgi_pass php;
        }
    }
    upstream php { server unix:/run/php-fpm/www.sock; }
}
NGX
sed -i 's/^listen.acl_users.*/listen.acl_users = apache,nginx/; s/^user = .*/user = nginx/; s/^group = .*/group = nginx/' /etc/php-fpm.d/www.conf
printf 'post_max_size=200M\nupload_max_filesize=200M\nmemory_limit=512M\nmax_input_vars=30000\n' > /etc/php.d/99-t.ini
systemctl restart php-fpm nginx

rm -rf /root/sg && cp -a /opt/serverscrub-src /root/sg && rm -rf /root/sg/python /root/sg/php /root/sg/database
cd /root/sg
bash install.sh --mode standalone --admin-user owner --admin-pass 'Probe-pass-123' \
     --no-rootkit-tools --no-csf </dev/null >/root/install.log 2>&1 || tail -20 /root/install.log
N=/usr/local/serverscrub/backend/install/nginx-waf.sh
bash "$N" build > /root/build.log 2>&1 || tail -5 /root/build.log
for _ in $(seq 1 180); do s=$(bash "$N" status); [[ $s == *'"state":"building"'* ]] || break; sleep 5; done
echo "     $s"
check "the module is built and loaded" "[[ \$s == *'\"state\":\"ok\"'* ]]"
check "and reads JSON" "[[ \$s == *'\"json\":\"yes\"'* ]]"
sgphp() { (cd /usr/local/serverscrub && php -r 'define("SG_API", 1); require "backend/config/mode.php";
    foreach (glob("backend/lib/*.php") as $f) { require_once $f; } '"$1" "${@:2}"); }
out=$(sgphp '$r = WAFInstaller::install(); echo ($r["success"] ?? false) ? "ok" : ("error: " . ($r["error"] ?? "?"));' 2>&1 | tail -1)
check "the WAF installs into nginx: $out" "[[ \$out == ok ]]"
check "nginx accepts the whole config, OWASP rules included" "nginx -t >/dev/null 2>&1"

ticks() { local t=0 p; for p in $(pgrep -x nginx); do t=$((t + $(awk '{print $14+$15}' "/proc/$p/stat" 2>/dev/null || echo 0))); done; echo $t; }
CODE=""; MS=0; IDS=""
# Rule ids a request set off, as the product sees them. ModSecurity 3 in nginx
# writes a refusal to error.log (NGX_LOG_ERR) but a match that refuses nothing
# -- every match in Watching mode -- only at NGX_LOG_INFO, below nginx's default
# level, so error.log alone showed none in Watching (29 failures). The audit
# log, which WAF.php reads, has them in both modes.
AUDIT=/var/log/nginx/modsec_audit.log
logs_clear() { : > /var/log/nginx/error.log; : > "$AUDIT" 2>/dev/null || true; }
# The audit record is written in nginx's log phase, just after the response:
# wait until the file stops growing (at most 1 s).
ids() { local a b=-1 i; for i in 1 2 3 4 5 6 7 8 9 10; do a=$(stat -c %s "$AUDIT" 2>/dev/null || echo 0); [[ $a == "$b" ]] && break; b=$a; sleep 0.1; done
        { grep -aoh '\[id "[0-9]*"\]' /var/log/nginx/error.log "$AUDIT" 2>/dev/null || true; } | sort -u | tr -dc '0-9\n' | tr '\n' ' '; }
send() { # url file ctype [curl args...]
  local u=$1 f=$2 t=$3; shift 3; local c0; c0=$(ticks); logs_clear
  CODE=$(curl -s -m 90 -o /tmp/resp -w '%{http_code}' -H 'Host: example.test' -H 'Expect:' -H "Content-Type: $t" "$@" --data-binary "@$f" "http://127.0.0.1$u") || true
  MS=$(( ($(ticks) - c0) * 1000 / $(getconf CLK_TCK) ))
  IDS=$(ids); }
F='application/x-www-form-urlencoded'; J='application/json'
php -r '
  $w=function($n,$s){file_put_contents("/tmp/b_$n",$s);}; $p=str_repeat("a",20000); $p70=str_repeat("a",70000); $p200=str_repeat("a",200000);
  $sqli="1%27%20UNION%20SELECT%20user_login%2Cuser_pass%20FROM%20wp_users--%20-";
  $w("sqli","q=$sqli"); $w("sqli20","pad=$p&q=$sqli"); $w("sqli70","pad=$p70&q=$sqli"); $w("sqli200","pad=$p200&q=$sqli");
  $w("php200","pad=$p200&q=".rawurlencode("<?php system(1);")); $w("lfi200","pad=$p200&q=../../../../etc/passwd"); $w("pear200","pad=$p200&f=pearcmd");
  $a=[]; for($i=0;$i<1500;$i++)$a[]="f$i=1"; $a[]="q=../../../../etc/passwd%3Bcat%20/etc/passwd"; $w("field1501",implode("&",$a));
  $a=[]; for($i=0;$i<26000;$i++)$a[]="fld$i=1"; $w("f26000",implode("&",$a));
  $a=[]; for($i=0;$i<2000;$i++)$a[]="f$i=".str_repeat("x",700); $w("f2000long",implode("&",$a));
  $w("amp",str_repeat("&",1500000)); $w("name",str_repeat("n",5000)."=1"); $w("form3m","q=".str_repeat("a",3000000)); $w("form11m","action=elementor_ajax&actions=".str_repeat("a",11000000));
  $u="1\x27 UNION SELECT user_login,user_pass FROM wp_users-- -"; $w("j",json_encode(["q"=>$u])); $w("j20",json_encode(["pad"=>$p,"q"=>$u])); $w("jtpl",json_encode(["template"=>"../../wp-config"]));
  $w("j3m",json_encode(["pad"=>str_repeat("a",3000000)])); $w("menu",implode("&",array_map(function($i){return "menu-item-title%5B$i%5D=Page+$i";},range(1,900))));
  $w("a10m",str_repeat("a",2000000)); $w("elflood","action=elementor_ajax&actions=".str_repeat("%3C",3000000));
  $h="<!-- wp:paragraph --><p>Hello <a href=\"/x/\">world</a></p><!-- /wp:paragraph -->"; $w("gb",json_encode(["id"=>42,"content"=>$h]));
  $w("gbx",json_encode(["id"=>42,"content"=>$h."<iframe src=\"https://maps.example/\"></iframe><script>gtag(1)</script>"]));
  $w("gbt",json_encode(["title"=>"<script>alert(document.cookie)</script>","content"=>$h])); $w("gbs",json_encode(["content"=>$h.$u]));
  $w("form","name=Ana+Silva&email=ana%40example.com&message=Hello");'
CK='Cookie: wordpress_logged_in_x=1'
deny()  { if [[ $mode == on ]]; then check "[on] $1 is refused: $CODE $IDS" "[[ \$CODE == 403 || \$CODE == 413 ]]"; else check "[watching] $1 is passed on and logged: $CODE $IDS" "[[ \$CODE == 200 && -n \$IDS ]]"; fi; }
allow() { check "[$mode] $1 passes, logged by none of our rules: $CODE $IDS" "[[ \$CODE == 200 && ! \$IDS =~ (^|\ )30[0-9]{3} && ! \$IDS == *949110* ]]"; }
fast()  { check "[$mode] $1 costs under 2 s of nginx CPU: $MS ms" "[[ \$MS -lt 2000 ]]"; }

php /root/sg/docker/elementor-saves.php /tmp/els
# SERV-223/249/263/272: the shipped exceptions on ModSecurity 3 (parity with
# Apache; docker/waf-genuine-requests.sh has the full set there).
php -r '
  $w=function($n,$s){file_put_contents("/tmp/g_$n",$s);};
  $notes="<p>Website setup &amp; copy editing; <a href=\"https://example.org/b?id=7\" target=\"_blank\">brief</a>.</p><p>Net 30 - start date Monday.</p><p><img src=\"https://example.org/l.png\" alt=\"l\"></p><p>Q: can you <set> up email? Our <form> is blank.</p>";
  $lw2=["fingerprint"=>["id"=>"Xy12","name"=>"app.filament.resources.invoice-resource.pages.create-invoice","locale"=>"en","path"=>"admin/invoices/create","method"=>"GET","v"=>"acj"],
        "serverMemo"=>["children"=>[],"errors"=>[],"htmlHash"=>"3f9a","data"=>["data"=>["number"=>"INV-0142","notes"=>$notes]],"dataMeta"=>[],"checksum"=>"9c1e"],
        "updates"=>[["type"=>"syncInput","payload"=>["id"=>"k3j","name"=>"data.notes","value"=>$notes]]]];
  $w("lw2",json_encode($lw2));
  $snap=json_encode(["data"=>["data"=>[["notes"=>$notes],["s"=>"arr"]]],"memo"=>["id"=>"Xy12","name"=>"create-invoice"],"checksum"=>"9c1e"]);
  $w("lw3",json_encode(["_token"=>"Zk3x9QmN","components"=>[["snapshot"=>$snap,"updates"=>["data.notes"=>$notes],"calls"=>[]]]]));
  $w("lw3x",json_encode(["_token"=>"Zk3x9QmN","components"=>[["snapshot"=>$snap,"updates"=>["data.notes"=>"<script>alert(document.cookie)</script>"],"calls"=>[]]]]));
  $w("cf7","_wpcf7=123&your-email=dana%40example.org&your-message=".rawurlencode("Q: can you <set> up email for us? Our <form> on /contact is blank."));
  $w("cf7x","_wpcf7=123&your-message=".rawurlencode("1\x27 UNION SELECT user_login,user_pass FROM wp_users-- -"));
  $w("el",json_encode(["items"=>["g-1"=>["id"=>"g-1","variants"=>[["props"=>["color"=>["\$\$type"=>"color","value"=>"#fff"]]]]]],"order"=>["g-1"],"changes"=>["added"=>[],"deleted"=>[],"modified"=>["g-1"]]]));
  $w("empty","");'
LWH=(-H 'X-Livewire: true' -H "$CK")
genuine_set() {
  send /livewire/message/app.filament.resources.invoice-resource.pages.create-invoice /tmp/g_lw2 "$J" "${LWH[@]}"; allow "Livewire 2 invoice form"
  send /livewire/update /tmp/g_lw3 "$J" "${LWH[@]}"; allow "Livewire 3 invoice form"
  send /livewire/update /tmp/g_lw3x "$J" "${LWH[@]}"; deny "Livewire 3 with <script> in a field"
  send '/livewire/update?q=%3Cimg%20src%3Dx%20onerror%3Dalert(1)%3E' /tmp/g_lw3 "$J" "${LWH[@]}"; deny "Livewire 3 with an XSS query string"
  send /save.php /tmp/g_lw2 "$J" "${LWH[@]}"; deny "the Livewire body on another path"
  send /wp-json/contact-form-7/v1/contact-forms/12/feedback /tmp/g_cf7 "$F"; allow "a CF7 message that 941160 scores elsewhere"
  send /save.php /tmp/g_cf7 "$F"; deny "the same message on another path"
  send /wp-json/contact-form-7/v1/contact-forms/12/feedback /tmp/g_cf7x "$F"; deny "SQL injection to CF7"
  send '/wp-json/elementor/v1/global-classes?context=preview' /tmp/g_el "$J" -X PUT -H "$CK"; allow "Elementor global classes PUT"
  send /blog/ /tmp/g_empty "$F" -X PURGE; allow "PURGE from the server itself"
  send /blog/ /tmp/g_empty "$F" -X PURGE -H 'X-Forwarded-For: 203.0.113.9'; deny "PURGE through the proxy for an outside client"
}
for mode in detectiononly on; do
  sgphp 'WAFInstaller::setMode($argv[1]);' "$mode" >/dev/null 2>&1 || true
  systemctl restart nginx; sleep 2
  for f in sqli sqli20 sqli70 sqli200 php200 lfi200 field1501; do send /save.php /tmp/b_$f "$F"; deny "$f"; fast "$f"; done
  for u in /wp-admin/admin-ajax.php /wp-admin/post.php /wp-json/wp/v2/posts; do send $u /tmp/b_sqli70 "$F" -H "$CK"; deny "70 KB of padding with a forged login cookie to $u"; done
  send '/serverscrub/?x=1' /tmp/b_sqli "$F"; deny "an attack on a path under /serverscrub"
  for f in j j20 j3m; do send /save.php /tmp/b_$f "$J"; deny "JSON $f"; done
  send /save.php /tmp/b_j "$J" -H 'Transfer-Encoding: chunked'; deny "JSON sent chunked"
  for f in f26000 f2000long amp name form3m; do send /save.php /tmp/b_$f "$F"; deny "flood $f"; fast "flood $f"; done
  send /wp-admin/admin-ajax.php /tmp/b_form11m "$F"; deny "an 11 MB editor form"; fast "an 11 MB editor form"
  send /wp-admin/admin-ajax.php /tmp/b_elflood "$F"; fast "9 MB of < in the Elementor field"
  for f in pear200 jtpl; do t=$F; [[ $f == jtpl ]] && t=$J; send /save.php /tmp/b_$f "$t"; check "[$mode] $f is refused in every mode: $CODE $IDS" "[[ \$CODE == 403 ]]"; done
  for u in '/wp-json/wp/v2/pages/42?_locale=user' '/?rest_route=/wp/v2/pages/42&_locale=user'; do
    for f in gb gbx; do send "$u" /tmp/b_$f "$J" -H 'X-HTTP-Method-Override: PUT'; allow "Gutenberg $f to $u"; done
    for f in gbt gbs; do send "$u" /tmp/b_$f "$J"; deny "Gutenberg $f to $u"; done
  done
  send /save.php /tmp/b_gbx "$J"; deny "the same HTML in JSON to another script"
  for f in /tmp/els/*; do for u in /wp-admin/admin-ajax.php '/wp-admin/admin-ajax.php?lang=en'; do send "$u" "$f" "$F; charset=UTF-8" -H "$CK"; allow "${f##*/} to $u"; done; done
  for u in /about-us/ /contact/ /checkout/; do send $u /tmp/b_form "$F"; allow "a form post to $u"; done
  send /wp-admin/nav-menus.php /tmp/b_menu "$F"; allow "a 900-item menu"
  genuine_set
  # Uploads: whole, however large; malformed or too much text is not.
  for n in 5 100; do
    head -c $((n * 1048576)) /dev/zero | tr '\0' 'b' > /tmp/up.bin; c0=$(ticks); logs_clear
    CODE=$(curl -s -m 120 -o /tmp/resp -w '%{http_code}' -H 'Host: example.test' -H 'Expect:' -F "content=</tmp/b_form" -F "file=@/tmp/up.bin;type=image/jpeg" http://127.0.0.1/save.php) || true
    IDS=$(ids); MS=$(( ($(ticks) - c0) * 1000 / $(getconf CLK_TCK) ))
    allow "a $n MB upload"
    echo "     [$mode] $n MB upload: $MS ms nginx CPU, worker peak $(awk '/VmHWM/{print $2/1024 " MB"}' "/proc/$(pgrep -x nginx | tail -1)/status")"
  done
  logs_clear
  CODE=$(curl -s -m 60 -o /dev/null -w '%{http_code}' -H 'Host: example.test' -F "pad=</tmp/b_sqli20" --form-string "q=1' UNION SELECT user_login,user_pass FROM wp_users-- -" http://127.0.0.1/save.php) || true
  IDS=$(ids); deny "SQL injection behind padding in an upload"
done
echo "WAFNGINX pass $pass fail $fail"
[[ $fail -eq 0 ]]
