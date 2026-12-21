#!/usr/bin/env bash
# Shakaal ed46881: Gutenberg saves as @wordpress/api-fetch sends them (userLocale middleware adds ?_locale=user;
# httpV1 turns PUT into POST + X-HTTP-Method-Override), with Custom HTML / Embed content; Elementor URL variants.
H=(-H "Host: example.test" -H "Cookie: wordpress_logged_in_abc=admin%7C1%7Cx" -H "X-WP-Nonce: abc123")
q(){ printf '%-58s %s\n' "$1" "$(curl -s -o /dev/null -w '%{http_code}' "${H[@]}" "${@:2}")"; }
ifr='<!-- wp:html -->\n<iframe src=\"https://www.google.com/maps/embed?pb=!1m18\" width=\"600\" height=\"450\" style=\"border:0;\" allowfullscreen=\"\" loading=\"lazy\"></iframe>\n<!-- /wp:html -->'
scr='<!-- wp:html -->\n<script async src=\"https://www.googletagmanager.com/gtag/js?id=G-ABC\"></script>\n<!-- /wp:html -->'
txt='<!-- wp:paragraph -->\n<p>Hello <a href=\"/x/\">world</a></p>\n<!-- /wp:paragraph -->'
for M in on; do php /usr/local/serverscrub/backend/cli/serverscrub.php waf mode $M >/dev/null 2>&1; systemctl reload httpd; sleep 2
for k in txt ifr scr; do b="{\"id\":42,\"content\":\"${!k}\",\"status\":\"publish\"}"
  q "gb $k /wp-json/wp/v2/pages/42" -H 'Content-Type: application/json' --data-binary "$b" http://127.0.0.1/wp-json/wp/v2/pages/42
  q "gb $k /wp-json/wp/v2/pages/42?_locale=user (api-fetch)" -H 'Content-Type: application/json' -H 'X-HTTP-Method-Override: PUT' --data-binary "$b" 'http://127.0.0.1/wp-json/wp/v2/pages/42?_locale=user'
  q "gb $k ?rest_route=...&_locale=user (plain permalinks)" -H 'Content-Type: application/json' --data-binary "$b" 'http://127.0.0.1/index.php?rest_route=/wp/v2/pages/42&_locale=user'
  q "gb $k /wp-json/wp/v2/posts/7/autosaves?_locale=user" -H 'Content-Type: application/json' --data-binary "$b" 'http://127.0.0.1/wp-json/wp/v2/posts/7/autosaves?_locale=user'
  q "gb $k /wp-json/wp/v2/wp_block/9?_locale=user (reusable)" -H 'Content-Type: application/json' --data-binary "$b" 'http://127.0.0.1/wp-json/wp/v2/blocks/9?_locale=user'
done; done
