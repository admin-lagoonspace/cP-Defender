#!/usr/bin/env bash
# Shakaal 42be1ca: what the editor exemptions (30145 Elementor actions, 30148 REST content) let through, and to which scripts.
H=(-H "Host: example.test"); U="Content-Type: application/x-www-form-urlencoded"; J="Content-Type: application/json"
q(){ printf '%-44s %s\n' "$1" "$(curl -s -o /dev/null -w '%{http_code}' "${H[@]}" "${@:2}")"; }
php_='<?php system($_GET[1]); ?>'; xss='<script>alert(document.cookie)</script>'; sq="1' UNION SELECT user_login,user_pass FROM wp_users-- -"
el(){ printf '{"save_builder":{"action":"save_builder","data":{"status":"publish","elements":[{"id":"a1","elType":"widget","settings":{"title":"%s"},"elements":[],"widgetType":"heading"}]}}}' "$1"; }
for M in on detectiononly; do
php /usr/local/serverscrub/backend/cli/serverscrub.php waf mode $M >/dev/null 2>&1; systemctl reload httpd; sleep 2; echo "== $M"
for k in php_ xss sq; do v=${!k}; vj=${v//\"/\\\"}
  q "elementor actions $k" -H "$U" --data-urlencode action=elementor_ajax --data-urlencode _nonce=a1 --data-urlencode editor_post_id=42 --data-urlencode "actions=$(el "$vj")" http://127.0.0.1/wp-admin/admin-ajax.php
  q "pathinfo /save.php/wp-admin/admin-ajax.php $k" -H "$U" --data-urlencode action=elementor_ajax --data-urlencode "actions=$v" http://127.0.0.1/save.php/wp-admin/admin-ajax.php
  q "control /save.php actions=$k" -H "$U" --data-urlencode action=x --data-urlencode "actions=$v" http://127.0.0.1/save.php
  q "rest_route /save.php?rest_route JSON content $k" -H "$J" --data-binary "{\"content\":\"$vj\"}" 'http://127.0.0.1/save.php?rest_route=/wp/v2/posts'
  q "pathinfo /save.php/wp-json/wp/v2/posts $k" -H "$J" --data-binary "{\"content\":\"$vj\"}" http://127.0.0.1/save.php/wp-json/wp/v2/posts
  q "real /wp-json/wp/v2/posts content $k" -H "$J" --data-binary "{\"content\":\"$vj\"}" http://127.0.0.1/wp-json/wp/v2/posts
  q "control /save.php JSON content $k" -H "$J" --data-binary "{\"content\":\"$vj\"}" http://127.0.0.1/save.php
done
q "elementor actions traversal" -H "$U" --data-urlencode action=elementor_ajax --data-urlencode "actions=$(el '../../../../etc/passwd')" http://127.0.0.1/wp-admin/admin-ajax.php
q "elementor actions shell" -H "$U" --data-urlencode action=elementor_ajax --data-urlencode "actions=$(el ';cat /etc/passwd;')" http://127.0.0.1/wp-admin/admin-ajax.php
q "elementor xss in _nonce" -H "$U" --data-urlencode action=elementor_ajax --data-urlencode "_nonce=$xss" --data-urlencode "actions=$(el hi)" http://127.0.0.1/wp-admin/admin-ajax.php
done
