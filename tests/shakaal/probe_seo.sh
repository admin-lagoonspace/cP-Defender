#!/bin/sh
# Shakaal probe runner: WP + plugins + id_ID translations + phpMyAdmin + Adminer + legit Indonesian pages + a static site.
set -e
C=/tmp/corpus; mkdir -p $C/plugins $C/tools $C/id-pages $C/static-site; cd $C
[ -d wordpress ] || curl -fsSL https://wordpress.org/latest.tar.gz | tar xz
V=$(php -r 'include "wordpress/wp-includes/version.php"; echo $wp_version;')
for p in akismet woocommerce contact-form-7 wordpress-seo elementor classic-editor jetpack all-in-one-seo-pack litespeed-cache w3-total-cache wordfence wp-super-cache redirection wp-fastest-cache seo-by-rank-math; do
  [ -d plugins/$p ] || (curl -fsSL -o /tmp/$p.zip https://downloads.wordpress.org/plugin/$p.latest-stable.zip && cd plugins && unzip -qo /tmp/$p.zip) || echo "no $p"
done
[ -d id_ID ] || (mkdir id_ID && curl -fsSL -o /tmp/id.zip https://downloads.wordpress.org/translation/core/$V/id_ID.zip && unzip -qo /tmp/id.zip -d id_ID) || echo "no id_ID"
[ -d tools/pma ] || (curl -fsSL -o /tmp/pma.zip https://files.phpmyadmin.net/phpMyAdmin/5.2.1/phpMyAdmin-5.2.1-all-languages.zip && unzip -qo /tmp/pma.zip -d tools && mv tools/phpMyAdmin-* tools/pma) || echo "no pma"
[ -f tools/adminer.php ] || curl -fsSL -o tools/adminer.php https://github.com/vrana/adminer/releases/download/v4.8.1/adminer-4.8.1.php || echo "no adminer"
# Legitimate Indonesian pages: a shop's registration page, a news story, a cached copy of each.
printf '<html><head><title>Daftar Akun - Toko Batik Sari</title></head><body><form>Nama</form></body></html>' > id-pages/daftar.html
printf '<html><head><title>Polisi Tangkap Bandar Togel di Surabaya - Berita Jatim</title></head><body>Judi online dan togel ilegal.</body></html>' > id-pages/berita.html
mkdir -p id-pages/wp-content/cache/supercache/x && cp id-pages/berita.html id-pages/wp-content/cache/supercache/x/index.html
printf '<html><head><title>Berita</title></head><body><a>Daftar akun</a> <p>Satgas berantas situs slot dan togel; link alternatif diblokir Kominfo.</p></body></html>' > id-pages/kominfo.html
printf "<html><head><title>Kominfo Blokir 800 Situs Slot Gacor - Berita Nasional</title></head><body><nav><a>Masuk</a> <a>Daftar</a></nav><p>Situs slot gacor menjanjikan maxwin dan bocoran RTP slot.</p></body></html>" > id-pages/news-nav.html
printf "<html><head><title>Mengenal Modus Judi Online</title></head><body><nav><a>Masuk</a></nav><p>Pelaku memakai istilah gacor, maxwin, scatter hitam dan bocoran RTP untuk menjebak korban.</p></body></html>" > id-pages/explainer.html
if [ ! -f static-site/p4999.html ]; then
  head -c 45000 /dev/urandom | base64 > /tmp/body
  i=0; while [ $i -lt 5000 ]; do { echo "<html><head><title>Page $i</title><script>var x=1;</script></head><body><pre>"; cat /tmp/body; echo "</pre></body></html>"; } > static-site/p$i.html; i=$((i+1)); done
fi
cd /opt/serverscrub-src && php -d memory_limit=1G tests/shakaal/probe_seo.php $C
