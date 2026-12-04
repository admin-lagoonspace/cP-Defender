#!/bin/sh
# Shakaal probe runner: same corpus as probe_seo.sh (WP + 15 plugins + id pages) plus pma/adminer/id_ID, then seed + SEO probes.
sh /opt/serverscrub-src/tests/shakaal/probe_seo.sh
C=/tmp/corpus
[ -d $C/tools/pma ] || true
cd $C/tools 2>/dev/null && { [ -f adminer.php ] || curl -fsSL -o adminer.php https://github.com/vrana/adminer/releases/download/v4.8.1/adminer-4.8.1.php; }
cd /opt/serverscrub-src && php -d memory_limit=1G tests/shakaal/probe_seed.php $C && php tests/shakaal/probe_prerender.php
