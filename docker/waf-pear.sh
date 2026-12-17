#!/usr/bin/env bash
# ServerScrub — rules 30110-30113 against REAL httpd + mod_security2.
#
# tests/test_waf_pear_lfi.php emulates ModSecurity's decoding; this runs the
# module. $1 = a generated serverscrub-waf.conf, in DetectionOnly or On: the
# attacks must be refused in BOTH (4.40.4 only warned in DetectionOnly), the
# benign requests and Elementor saves must pass in both. With
# mod_security_crs installed its CRS loads first, as on cPanel. Needs httpd,
# mod_security, curl (AlmaLinux 9: dnf install httpd mod_security
# mod_security_crs curl). Prints "WAFPEAR <mode> pass N fail M"; exit 1 on any
# failure.
set -euo pipefail
CONF=${1:?config}
MODE=$(sed -n 's/^[[:space:]]*SecRuleEngine[[:space:]]\+\(On\|DetectionOnly\|Off\)[[:space:]]*$/\1/p' "$CONF" | head -1)
install -d /var/www/pear/wp-admin /etc/httpd/conf.d
echo ok > /var/www/pear/index.html
echo ok > /var/www/pear/wp-admin/admin-ajax.php
# WooCommerce's Store API paths, as files so only ModSecurity decides.
install -d /var/www/pear/wp-json/wc/store/v1/cart
echo ok > /var/www/pear/wp-json/wc/store/v1/cart/add-item
echo ok > /var/www/pear/wp-json/wc/store/v1/checkout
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
httpd -k stop >/dev/null 2>&1 || true; sleep 1
httpd -k start
for _ in 1 2 3 4 5 6 7 8 9 10; do curl -s -o /dev/null http://127.0.0.1:8099/ && break; sleep 0.5; done
pass=0; fail=0
# WAF_SRC=127.0.1.x sends every request from that address, so ServerScrub's
# scanner blocking (39000-39011), which exempts this server's own 127.0.0.1,
# judges the Elementor and WooCommerce traffic as well.
curl() { command curl ${WAF_SRC:+--interface "$WAF_SRC"} "$@"; }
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
want 200 POST "/" "content=Use+pear+config-create+then+install+the+package"
# Elementor saves from a signed-in editor: a section of widgets (~20 KB, body
# inspected) and a long page (> 64 KB, rule 30100 skips the body).
EL=$(python3 - <<'PY' 2>/dev/null || true
import json, urllib.parse
w = {"id": "a1b2c3", "elType": "widget", "widgetType": "text-editor",
     "settings": {"editor": "<p>Fresh bread every morning. <a href=\"/about/\">About us</a></p><h2>Our story</h2>"}}
def body(n):
    data = {"save_builder": {"action": "save_builder", "data": {"status": "publish", "elements": [
        {"id": "s%d" % i, "elType": "section", "elements": [{"id": "c%d" % i, "elType": "column", "elements": [w] * 3}]} for i in range(n)]}}}
    return "action=elementor_ajax&_nonce=0123456789&editor_post_id=42&actions=" + urllib.parse.quote(json.dumps(data))
print(body(20)); print(body(120))
PY
)
if [[ -n $EL ]]; then
  SMALL=$(sed -n 1p <<<"$EL"); BIG=$(sed -n 2p <<<"$EL")
  el() {  # want CODE BODY (from a file: a 130 KB argument is past ARG_MAX)
    local got; printf '%s' "$2" > /tmp/el.body
    got=$(curl -s -o /dev/null -w '%{http_code}' -X POST -b 'wordpress_logged_in_abc=editor%7C1' \
      -H 'Content-Type: application/x-www-form-urlencoded' --data-binary @/tmp/el.body "http://127.0.0.1:8099/wp-admin/admin-ajax.php" || true)
    if [[ $got == "$1" ]]; then pass=$((pass+1)); else fail=$((fail+1)); echo "FAIL Elementor save (${#2} bytes) want $1 got $got"; fi
  }
  el 200 "$BIG"
  if [[ $MODE == DetectionOnly ]]; then el 200 "$SMALL"
  else printf '%s' "$SMALL" > /tmp/el.body
       got=$(curl -s -o /dev/null -w '%{http_code}' -X POST -b 'wordpress_logged_in_abc=editor%7C1' --data-binary @/tmp/el.body http://127.0.0.1:8099/wp-admin/admin-ajax.php || true)
       echo "NOTE On + CRS, Elementor save of ${#SMALL} bytes: $got (CRS decides in On; not our rules)"; fi
else
  echo "NOTE python3 missing: Elementor saves not tried"; fail=$((fail+1))
fi
# WooCommerce, the other plugin most production sites run: shop pages, cart,
# checkout (an apostrophe in a name, a "../" in an order note, an address
# with a slash) and the Store API. Our rules must never refuse these; in On
# the CRS decides too, so a refusal there is reported with the rule that made
# it and fails only when it is one of ours (3011x).
woo() {  # woo METHOD URL [BODY] [CONTENT_TYPE]
  local m=$1 u=$2 b=${3-} ct=${4:-application/x-www-form-urlencoded} got ours
  : > /tmp/woo.body; [[ -n $b ]] && printf '%s' "$b" > /tmp/woo.body
  local before; before=$(grep -c 'id "3011' /var/log/httpd/error_log 2>/dev/null || true)
  if [[ $m == POST ]]; then got=$(curl -s -o /dev/null -w '%{http_code}' -X POST -H "Content-Type: $ct" --data-binary @/tmp/woo.body "http://127.0.0.1:8099$u" || true)
  else got=$(curl -s -o /dev/null -w '%{http_code}' -g "http://127.0.0.1:8099$u" || true); fi
  ours=$(( $(grep -c 'id "3011' /var/log/httpd/error_log 2>/dev/null || true) - before ))
  if [[ $ours -gt 0 ]]; then fail=$((fail+1)); echo "FAIL WooCommerce $m $u: refused by a ServerScrub rule ($got)"
  elif [[ $got == 200 ]]; then pass=$((pass+1))
  elif [[ $MODE == On ]]; then pass=$((pass+1)); echo "NOTE On + CRS, WooCommerce $m $u: $got (CRS, not our rules)"
  else fail=$((fail+1)); echo "FAIL WooCommerce $m $u: want 200 got $got"; fi
}
woo GET  "/?post_type=product&s=blue+shirt"
woo GET  "/?orderby=price-desc&paged=2&filter_size=xl"
woo GET  "/?add-to-cart=123&quantity=2&variation_id=456&attribute_pa_size=large"
woo POST "/?wc-ajax=add_to_cart" "product_id=123&quantity=1&product_sku=TS-01"
woo POST "/?wc-ajax=update_order_review" "security=0123456789&payment_method=stripe&country=CA&state=ON&postcode=M5V+2T6&s_address=12+Main+St+Apt%2F4&has_full_address=true"
woo POST "/?wc-ajax=checkout" "billing_first_name=Siobhan&billing_last_name=O%27Brien&billing_company=O%27Brien+%26+Sons&billing_address_1=12+Main+St%2C+Unit+3%2F4&billing_city=Toronto&billing_postcode=M5V+2T6&billing_phone=%2B1+416+555+0100&billing_email=s.obrien%40example.test&order_comments=Leave+it+at+the+back+door+-+../garage+if+raining&payment_method=cod&woocommerce-process-checkout-nonce=0123456789&_wp_http_referer=%2Fcheckout%2F"
woo POST "/wp-json/wc/store/v1/cart/add-item" '{"id":123,"quantity":2,"variation":[{"attribute":"pa_size","value":"large"}]}' application/json
woo POST "/wp-json/wc/store/v1/checkout" '{"billing_address":{"first_name":"Siobhan","last_name":"O'"'"'Brien","address_1":"12 Main St, Unit 3/4","city":"Toronto","postcode":"M5V 2T6","country":"CA","email":"s.obrien@example.test"},"customer_note":"Ring twice","payment_method":"cod"}' application/json
woo POST "/wp-admin/admin-ajax.php" "action=woocommerce_get_refreshed_fragments"
# The CRS keeps the operator's mode: a plain XSS probe, which none of our rules
# matches, is refused in On and only logged in DetectionOnly.
if [[ -d /etc/httpd/modsecurity.d/activated_rules ]]; then
  if [[ $MODE == On ]]; then want 403 GET "/?q=%3Cscript%3Ealert(1)%3C/script%3E"; else want 200 GET "/?q=%3Cscript%3Ealert(1)%3C/script%3E"; fi
else echo "NOTE no CRS installed: the CRS-mode check was not run"; fi
httpd -k stop || true
echo "WAFPEAR ${MODE} pass $pass fail $fail"
[[ $fail -eq 0 ]]
