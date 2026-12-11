#!/bin/bash
# self_healing_dropper false-positive sweep over a WIDE corpus (SERV-43).
#
# Downloads the latest-stable zip of each slug below from wordpress.org (themes
# and plugins), builds realistic paths under /home/acct/public_html/wp-content,
# and runs shd_probe.sh (v4.39.2 vs candidate, scanner vs monitor) over every
# .php file. Needs the network; not part of tests/run.php.
#
#   CORPUS=/corpus bash tests/shakaal/shd_wide.sh
set -euo pipefail
REPO="${REPO:-/opt/serverscrub-src}"
CORPUS="${CORPUS:-/tmp/shd-wide}"
ZIPS="${ZIPS:-$CORPUS/zips}"   # zip cache; may live on a slower bind mount
PLUGINS="${PLUGINS:-seo-by-rank-math litespeed-cache updraftplus beaver-builder-lite-version
siteorigin-panels ultimate-addons-for-gutenberg kadence-blocks essential-addons-for-elementor-lite
header-footer-elementor all-in-one-wp-migration duplicator wp-super-cache w3-total-cache
wp-fastest-cache autoptimize contact-form-7 akismet really-simple-ssl wp-mail-smtp redirection
wp-optimize better-wp-security advanced-custom-fields google-site-kit mailpoet the-events-calendar
popup-maker wp-file-manager loco-translate insert-headers-and-footers code-snippets sg-cachepress
breeze all-in-one-seo-pack polylang translatepress-multilingual wp-statistics wp-smushit
ewww-image-optimizer wpvivid-backuprestore backwpup all-in-one-wp-security-and-firewall
sucuri-scanner ninja-forms formidable mailchimp-for-wp query-monitor user-role-editor tablepress
ninjafirewall hummingbird-performance jetpack-boost woocommerce-gateway-stripe wp-migrate-db
health-check wordpress-importer classic-editor elementor woocommerce wordpress-seo jetpack wordfence wpforms-lite}"
THEMES="${THEMES:-astra generatepress kadence oceanwp hello-elementor neve blocksy storefront
twentytwentyfour twentytwentyfive}"

mkdir -p "$ZIPS" "$CORPUS/x"
CASES="$CORPUS/cases.tsv"; : > "$CASES"; : > "$CORPUS/versions.tsv"
fetch() {  # fetch <plugin|theme> <slug>
    local kind=$1 slug=$2 z="$ZIPS/$1-$2.zip" d="$CORPUS/x/$1-$2"
    if [ ! -s "$z" ]; then
        curl -fsSL -o "$z" "https://downloads.wordpress.org/$kind/$slug.latest-stable.zip" \
          || curl -fsSL -o "$z" "https://downloads.wordpress.org/$kind/$slug.zip" \
          || { echo "DOWNLOAD FAILED $kind $slug" >&2; rm -f "$z"; return 0; }
    fi
    [ -d "$d" ] || { mkdir -p "$d.tmp"; unzip -qo "$z" -d "$d.tmp"; mv "$d.tmp" "$d"; }
    local top; top=$(ls "$d" | head -1 || true)
    local ver
    if [ "$kind" = theme ]; then ver=$(grep -m1 -iE '^\s*Version:' "$d/$top/style.css" 2>/dev/null | sed 's/.*: *//' | tr -d '\r' || true);
    else ver=$(grep -m1 -iE 'Stable tag:' "$d/$top/readme.txt" 2>/dev/null | sed 's/.*: *//' | tr -d '\r' || true); fi
    local n=0
    while IFS= read -r f; do
        printf '/home/acct/public_html/wp-content/%ss/%s\t%s\n' "$kind" "${f#$d/}" "$f" >> "$CASES"; n=$((n+1))
    done < <(find "$d" -type f -name '*.php')
    printf '%s\t%s\t%s\t%d\n' "$kind" "$slug" "${ver:-?}" "$n" >> "$CORPUS/versions.tsv"
}
for s in $PLUGINS; do fetch plugin "$s"; done
for s in $THEMES; do fetch theme "$s"; done
cat "$CORPUS/versions.tsv"
echo "php files: $(wc -l < "$CASES")"
QUIET=1 bash "$REPO/tests/shakaal/shd_probe.sh" "$CASES"
