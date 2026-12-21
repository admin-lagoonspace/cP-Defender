#!/usr/bin/env bash
# Runs INSIDE serverscrub-waf (AlmaLinux 8, httpd, mod_security2, CRS, php-cgi).
#   errordoc-site.sh CONF LABEL ORDER(ours|crsfirst) ALIAS(alias|noalias)
# Builds five sites with real httpd + ModSecurity + PHP (php-cgi over FastCGI):
#   8091 WordPress at the docroot, /blog/ WordPress in a subfolder, /secret/ Basic auth
#   8092 an addon domain whose docroot sits inside the main docroot
#   8094 WordPress whose .htaccess sends 403/404 to /index.php (+ Order/Allow)
#   8095 a static site with its own static 403 page
# cPanel's ErrorDocuments are set server-wide; with ALIAS the cPanel Alias and
# real .shtml pages exist, without it the error page is not a file in any site
# (the production shape that ran WordPress after a deny, 4.40.5).
# The canary index.php logs every run. One line per probe:
#   LABEL|port|probe|ok/BAD|got CODE|php RUNS|body-marker
# Incidents: WP ran after our 403 via the cPanel error page (4.40.5, 40/52
# sites); CRS-first + site ErrorDocument /index.php ran PHP (4.40.6);
# Elementor saves / Woo checkout must still pass in Blocking mode.
CONF=$1; L=$2; ORDER=$3; AL=$4; C=/tmp/canary.log
# In DetectionOnly the CRS only watches: its probes reach PHP by design. Ours block in both.
CRSEXP=deny; grep -qE "^[[:space:]]*SecRuleEngine[[:space:]]+DetectionOnly" "$CONF" && CRSEXP=wp
V=/etc/apache2/conf.d/modsec_vendor_configs/OWASP3
if [ $ORDER = ours ]; then mkdir -p $V/rules; cp /etc/httpd/modsecurity.d/activated_rules/* $V/rules/ 2>/dev/null; cp /etc/httpd/modsecurity.d/crs-setup.conf $V/crs-setup.conf 2>/dev/null; rm -f /etc/httpd/modsecurity.d/activated_rules/*.conf /etc/httpd/modsecurity.d/crs-setup.conf; printf "<IfModule security2_module>\nInclude %s/crs-setup.conf\nIncludeOptional %s/rules/*.conf\n</IfModule>\n" $V $V > /etc/httpd/conf.d/zzz-crs-after-ours.conf; fi
rm -f /etc/httpd/conf.d/welcome.conf; cp $CONF /etc/httpd/conf.d/zz-serverscrub-waf.conf
mkdir -p /home/u/public_html/{blog,secret,addon.test,wp-admin,wp-content/uploads} /home/u2/public_html/wp-admin /home/u3/public_html /home/u/.htpasswds /run/php-fpm
cat > /tmp/wp.php <<'P'
<?php
$u = $_SERVER['REQUEST_URI'] ?? ''; $p = parse_url($u, PHP_URL_PATH) ?: '/';
file_put_contents('/tmp/canary.log', ($_SERVER['HTTP_HOST'] ?? '') . '|' . $_SERVER['REQUEST_METHOD'] . '|' . $u . '|' . ($_SERVER['REDIRECT_STATUS'] ?? '-') . "\n", FILE_APPEND);
if (preg_match('#^(/blog)?/(about-us/|checkout/|cart/|contact/|product/shirt/|wp-json/wp/v2/pages/42|wp-admin/admin-ajax\.php)?$#', $p) || isset($_GET['wc-ajax'])) { echo "WP-OK"; exit; }
http_response_code(404); echo "WP-THEMED-404";
P
wpht(){ printf '# BEGIN WordPress\n<IfModule mod_rewrite.c>\nRewriteEngine On\nRewriteRule .* - [E=HTTP_AUTHORIZATION:%%{HTTP:Authorization}]\nRewriteBase %s\nRewriteRule ^index\\.php$ - [L]\nRewriteCond %%{REQUEST_FILENAME} !-f\nRewriteCond %%{REQUEST_FILENAME} !-d\nRewriteRule . %sindex.php [L]\n</IfModule>\n# END WordPress\n' $1 $1; }
for d in /home/u/public_html /home/u/public_html/blog /home/u/public_html/addon.test /home/u2/public_html; do cp /tmp/wp.php $d/index.php; done
cp /tmp/wp.php /home/u/public_html/wp-admin/admin-ajax.php; cp /tmp/wp.php /home/u2/public_html/wp-admin/admin-ajax.php
wpht / > /home/u/public_html/.htaccess; wpht /blog/ > /home/u/public_html/blog/.htaccess; wpht / > /home/u/public_html/addon.test/.htaccess
{ printf 'ErrorDocument 403 /index.php\nErrorDocument 404 /index.php\nOrder allow,deny\nAllow from all\n'; wpht /; } > /home/u2/public_html/.htaccess
echo STATIC-HOME > /home/u3/public_html/index.html; echo SECRET-OK > /home/u/public_html/secret/index.html
printf 'AuthType Basic\nAuthName "Protected"\nAuthUserFile /home/u/.htpasswds/secret\nRequire valid-user\n' > /home/u/public_html/secret/.htaccess
BASIC=$(od -An -tx1 -N9 /dev/urandom | tr -d " \n"); htpasswd -bc /home/u/.htpasswds/secret tester "$BASIC" >/dev/null 2>&1
chown -R apache:apache /home/u /home/u2 /home/u3; chmod 711 /home/u /home/u2 /home/u3; : > $C; chmod 666 $C
printf 'ErrorDocument 400 /cpanel-error-pages/400.shtml\nErrorDocument 401 /cpanel-error-pages/401.shtml\nErrorDocument 403 /cpanel-error-pages/403.shtml\nErrorDocument 404 /cpanel-error-pages/404.shtml\nErrorDocument 500 /cpanel-error-pages/500.shtml\n' > /etc/httpd/conf.d/cperror.conf
if [ $AL = alias ]; then mkdir -p /var/www/cperr; for n in 400 401 403 404 500; do echo "CPANEL-ERROR-$n <!--#echo var=\"REDIRECT_STATUS\" -->" > /var/www/cperr/$n.shtml; done
printf 'Alias /cpanel-error-pages /var/www/cperr\n<Directory /var/www/cperr>\nOptions +Includes\nAddOutputFilter INCLUDES .shtml\nAddType text/html .shtml\nRequire all granted\n</Directory>\n' >> /etc/httpd/conf.d/cperror.conf; fi
{ for p in 8091 8092 8094 8095; do echo "Listen $p"; done
  vh(){ printf '<VirtualHost *:%s>\nServerName %s\nDocumentRoot %s\nDirectoryIndex index.php index.html\n</VirtualHost>\n' $1 $2 $3; }
  printf '<Directory /home>\nAllowOverride All\nRequire all granted\n</Directory>\n'
  vh 8091 main.test /home/u/public_html; vh 8092 addon.test /home/u/public_html/addon.test; vh 8094 own.test /home/u2/public_html; vh 8095 static.test /home/u3/public_html; } > /etc/httpd/conf.d/zz-sites.conf
PHP_FCGI_CHILDREN=6 PHP_FCGI_MAX_REQUESTS=0 setsid php-cgi -d cgi.force_redirect=0 -d cgi.fix_pathinfo=1 -b 127.0.0.1:9000 >/dev/null 2>&1 & sleep 1; printf "ProxyFCGIBackendType GENERIC\n<FilesMatch \"\\\\.php\$\">\nSetHandler \"proxy:fcgi://127.0.0.1:9000\"\n</FilesMatch>\n" > /etc/httpd/conf.d/00-php-fcgi.conf; T=$(httpd -t 2>&1 | tail -1); httpd -k start 2>/dev/null; sleep 2
echo "$L httpd -t: $T  modules: rewrite=$(httpd -M 2>/dev/null | grep -c rewrite) include=$(httpd -M 2>/dev/null | grep -c include_module) security2=$(httpd -M 2>/dev/null | grep -c security2)"
pr(){ local port=$1 lab=$2 exp=$3 m=$4 u=$5 b=${6-} extra=${7-} n0 got n1 body v
  n0=$(wc -l < $C)
  if [ $m = POST ]; then got=$(curl -s -o /tmp/body -w '%{http_code}' $extra -X POST --data-raw "$b" "http://127.0.0.1:$port$u"); else got=$(curl -s -o /tmp/body -w '%{http_code}' $extra -g "http://127.0.0.1:$port$u"); fi
  sleep 0.1; n1=$(wc -l < $C); body=$(head -c 300 /tmp/body | grep -oE 'WP-OK|WP-THEMED-404|CPANEL-ERROR-[0-9]+|STATIC-HOME|SECRET-OK|Forbidden|Not Found|Unauthorized' | head -1); runs=$((n1-n0))
  case $exp in
    deny) [ "$got" = 403 ] && [ $runs = 0 ] && v=ok || v=BAD;;
    wp) [ "$got" = 200 ] && [ $runs -ge 1 ] && [ "$body" = WP-OK ] && v=ok || v=BAD;;
    wp404) [ "$got" = 404 ] && [ $runs -ge 1 ] && [ "$body" = WP-THEMED-404 ] && v=ok || v=BAD;;
    cp404) [ "$got" = 404 ] && [ $runs = 0 ] && v=ok || v=BAD;;
    a401) [ "$got" = 401 ] && [ $runs = 0 ] && v=ok || v=BAD;;
    static) [ "$got" = 200 ] && [ $runs = 0 ] && v=ok || v=BAD;;
  esac
  printf '%s|%s|%s|%s|got %s|php %s|%s\n' "$L" $port "$lab" $v $got $runs "${body:--}"; }
for P in 8091 8092 8094; do
  pr $P front wp GET "/"; pr $P page wp GET "/about-us/"; pr $P missing wp404 GET "/no-such-page/"; pr $P missing_img wp404 GET "/wp-content/uploads/missing.jpg"
  pr $P elementor wp POST "/wp-admin/admin-ajax.php" "action=elementor_ajax&_nonce=abc&editor_post_id=42&actions=%7B%22save_builder%22%3A%7B%22action%22%3A%22save_builder%22%2C%22data%22%3A%7B%22status%22%3A%22publish%22%2C%22elements%22%3A%5B%5D%7D%7D%7D"
  pr $P woo_checkout wp POST "/?wc-ajax=checkout" "billing_first_name=Sean&billing_last_name=O%27Brien&billing_address_1=12+King+St+W%2C+Unit+%234&billing_city=Toronto&billing_postcode=M5H+1A1&billing_email=sean%40example.test&order_comments=Leave+at+the+back+door&payment_method=stripe&terms=on&woocommerce-process-checkout-nonce=0a1b2c3d4e"
  pr $P a_cc deny GET "/?+config-create+/%3C?=1;?%3E+/tmp/Z.php"; pr $P a_install deny GET "/about-us/?+install+--installroot+/tmp+http://x.test/a.tgz"
  pr $P a_lfi deny GET "/?pagename=templates%252f..%252f..%252fusr%252fshare%252fpear%252fpearcmd"; pr $P a_tpl deny GET "/?template=../../wp-config"
  pr $P a_missing deny GET "/no-such-page/?+config-create+/a+/tmp/b.php"; pr $P a_post deny POST "/" "file=/usr/local/lib/php/pearcmd.php"
  pr $P a_post_ajax deny POST "/wp-admin/admin-ajax.php" "pagename=a/../../x"; pr $P a_post_cc deny POST "/?+config-create+/a+/tmp/b.php" "x=1"
done
# #84 (4.42.1): a deny rule's first chain link ("the body is a form") marked
# every POST as refused; WordPress's rewrite to index.php then hit the
# error-page guard and Apache answered 403 in BOTH modes. Posts to rewritten
# URLs -- a form on its page, Woo cart, a form plugin, Gutenberg -- must reach
# WordPress; a real refusal on such a URL must still keep PHP out (Blocking).
big=$(head -c 20000 /dev/zero | tr '\0' a); JH='-H Content-Type:application/json'
for P in 8091 8092 8094; do
  pr $P perma_form wp POST "/about-us/" "your-name=Sean+O%27Brien&your-email=sean%40example.test&your-message=Hello%2C+can+you+call+me%3F&_wpcf7=12"
  pr $P perma_form_big wp POST "/about-us/" "your-name=Sean&your-message=$big"
  pr $P perma_woo_add wp POST "/product/shirt/" "quantity=2&add-to-cart=12&attribute_pa_size=large&variation_id=34"
  pr $P perma_woo_cart wp POST "/cart/" "cart%5Babc123%5D%5Bqty%5D=3&coupon_code=&update_cart=Update+cart&woocommerce-cart-nonce=0a1b2c3d4e"
  pr $P perma_gform wp POST "/contact/" "input_1=Sean&input_2=sean%40example.test&input_3=I+need+a+quote+for+3+rooms&is_submit_1=1&gform_submit=1&gform_unique_id=&state_1=WyJbXSIsIjZkNGQ3In0%3D&gform_target_page_number_1=0"
  pr $P perma_gutenberg wp POST "/wp-json/wp/v2/pages/42?_locale=user" '{"id":42,"title":"About","content":"<!-- wp:paragraph -->\n<p>Hi <a href=\"/x/\">our team</a></p>\n<!-- /wp:paragraph -->","status":"publish"}' "$JH -H X-HTTP-Method-Override:PUT"
  pr $P perma_json wp POST "/about-us/" '{"name":"Sean","msg":"hello"}' "$JH"
  pr $P perma_a_big_php $CRSEXP POST "/about-us/" "your-message=$big&x=%3C%3Fphp+system%28%24_GET%5B1%5D%29%3B"
done
pr 8091 blog_front wp GET "/blog/"; pr 8091 blog_missing wp404 GET "/blog/nope/"; pr 8091 blog_a_cc deny GET "/blog/?+config-create+/a+/tmp/b.php"; pr 8091 blog_a_post deny POST "/blog/" "file=/usr/share/pear/pearcmd.php"
pr 8091 secret_noauth a401 GET "/secret/"; pr 8091 secret_auth static GET "/secret/" "" "-u tester:$BASIC"; pr 8091 secret_a_noauth a401 GET "/secret/?+config-create+/a+/tmp/b.php"; pr 8091 secret_a_auth deny GET "/secret/?+config-create+/a+/tmp/b.php" "" "-u tester:$BASIC"
pr 8095 static_home static GET "/"; pr 8095 static_missing cp404 GET "/nope.html"; pr 8095 static_a_cc deny GET "/?+config-create+/a+/tmp/b.php"
pr 8091 crs_xss $CRSEXP GET "/?q=%3Cscript%3Ealert(1)%3C/script%3E"; pr 8094 crs_xss_ownerrdoc $CRSEXP GET "/?q=%3Cscript%3Ealert(1)%3C/script%3E"
pr 8091 classic_post_cc wp POST "/wp-admin/admin-ajax.php" "action=save&content=To+set+up+PEAR+run+pear+config-create+in+a+shell+then+install"
pr 8091 elementor_html wp POST "/wp-admin/admin-ajax.php" "action=elementor_ajax&actions=%7B%22save_builder%22%3A%7B%22data%22%3A%7B%22elements%22%3A%5B%7B%22settings%22%3A%7B%22html%22%3A%22%3Cdiv+class%3D%5C%22x%5C%22%3E%3Ca+href%3D%5C%22%2Fshop%2F%5C%22%3EShop%3C%2Fa%3E%3C%2Fdiv%3E%22%7D%7D%5D%7D%7D%7D"
pr 8091 woo_add_to_cart wp POST "/?wc-ajax=add_to_cart" "product_id=12&quantity=2&variation_id=0"
# own.test: Apache's own 403 (deny wp-config.php, dir listing) with the site's ErrorDocument 403 /index.php
printf '<Files wp-config.php>\nRequire all denied\n</Files>\n' >> /home/u2/public_html/.htaccess; echo '<?php // cfg' > /home/u2/public_html/wp-config.php; chown -R apache: /home/u2/public_html
pr 8094 apache403_wpconfig deny GET "/wp-config.php"
# static 403 page still shown
mkdir -p /home/u3/public_html/locked; printf 'Require all denied\n' > /home/u3/public_html/locked/.htaccess; echo SITE-403-PAGE > /home/u3/public_html/403.html; printf 'ErrorDocument 403 /403.html\n' > /home/u3/public_html/.htaccess; chown -R apache: /home/u3
n0=$(wc -l < $C); b=$(curl -s "http://127.0.0.1:8095/locked/" ); c=$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:8095/locked/"); echo "$L|8095|static_site403page|$( [ "$c" = 403 ] && echo "$b" | grep -q SITE-403-PAGE && echo ok || echo BAD)|got $c|php $(( $(wc -l < $C)-n0 ))|$(echo $b | head -c 30)"
b=$(curl -s -g "http://127.0.0.1:8095/?+config-create+/a+/tmp/b.php"); echo "$L|8095|static_ourdeny_body|info|$(echo $b | head -c 60)"
b=$(curl -s -g "http://127.0.0.1:8091/?q=%3Cscript%3Ealert(1)%3C/script%3E"); echo "$L|8091|crs_deny_body|info|$(echo $b | grep -oE 'CPANEL-ERROR-403|Forbidden' | head -1)"
httpd -k stop 2>/dev/null
