#!/bin/sh
# Shakaal probe: phpMyAdmin, Adminer and WP id_ID translations against the new rules.
C=/tmp/corpus2; mkdir -p $C; cd $C
curl -fsSL -o pma.zip https://files.phpmyadmin.net/phpMyAdmin/5.2.1/phpMyAdmin-5.2.1-all-languages.zip && unzip -qo pma.zip && rm pma.zip
curl -fsSL -o adminer.php https://github.com/vrana/adminer/releases/download/v4.8.1/adminer-4.8.1.php
U=$(curl -fsSL 'https://api.wordpress.org/translations/core/1.0/' | php -r '$j=json_decode(stream_get_contents(STDIN),true); foreach($j["translations"] as $t) if($t["language"]==="id_ID"){echo $t["package"];break;}')
echo "id_ID package: $U"; [ -n "$U" ] && curl -fsSL -o id.zip "$U" && mkdir -p id_ID && unzip -qo id.zip -d id_ID && rm id.zip
ls; find $C -name '*.php' | wc -l; grep -ril "daftar akun\|link alternatif" id_ID | head -3
cd /opt/serverscrub-src && php -d memory_limit=1G tests/shakaal/probe_seo.php $C 2>&1 | grep -v "^static site"
