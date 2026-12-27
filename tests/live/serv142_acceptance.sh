#!/bin/bash
# SERV-142 acceptance on testlinux: own helper socket, own SG_ROOT, fake nginx root.
set -euo pipefail
A=/root/sg142-acc; SRC="$(cd "$(dirname "$0")/../.." && pwd)"
rm -rf $A; mkdir -p $A/{database,logs,quarantine,fake} ; cp -r $SRC/backend $SRC/frontend $A/; cp $SRC/VERSION $A/
cp "${SG_SITEINV:?path to SERV-137 SiteInventory.php}" $A/backend/lib/SiteInventory.php
id sgo142a >/dev/null 2>&1 || useradd -m sgo142a; id sgo142b >/dev/null 2>&1 || useradd -m sgo142b
F=$A/fake
mkdir -p $F/etc/nginx/sites-enabled $F/home/sgo142a/public_html $F/home/sgo142b/public_html $F/srv/sg142/a-shop $F/srv/sg142/server
mkdir -p /home/sgo142a/public_html /home/sgo142b/public_html /srv/sg142/a-shop
chown -R sgo142a: $F/home/sgo142a /home/sgo142a $F/srv/sg142/a-shop /srv/sg142/a-shop; chown -R sgo142b: $F/home/sgo142b /home/sgo142b
cat > $F/etc/nginx/nginx.conf <<'N'
http { include /etc/nginx/sites-enabled/*; }
N
cat > $F/etc/nginx/sites-enabled/a <<'N'
server { listen 80; server_name a142.test www.a142.test; root /home/sgo142a/public_html; }
server { listen 80; server_name shop142.test; root /srv/sg142/a-shop; }
N
cat > $F/etc/nginx/sites-enabled/b <<'N'
server { listen 80; server_name b142.test; root /home/sgo142b/public_html; }
N
cat > $F/etc/nginx/sites-enabled/srv <<'N'
server { listen 80; server_name srv142.test; root /srv/sg142/server; }
N
cat > $A/backend/config/mode.php <<M
<?php
define('INSTALL_MODE', 'standalone');
define('QUARANTINE_DIR', '$A/quarantine');
define('SG_INSTALL_MARKER', '$A/installed-at');
require_once __DIR__ . '/../lib/SiteInventory.php';
SiteInventory::setRoot('$F');
SiteInventory::setCacheFile('$A/database/site-inventory.json');
M
python3 "$(dirname "$0")/serv142_acceptance.py" $A
