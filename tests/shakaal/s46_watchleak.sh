#!/bin/bash
# Are watches on deleted folders given back? WordPress deletes the old plugin
# folder on every update; if the monitor's count never shrinks, the cap fills.
# Only empty directories this script created are removed (rmdir).
set -uo pipefail
SRC=/opt/serverscrub-src; DEST=/usr/local/serverscrub; DB=$DEST/database/serverscrub.db; q() { sqlite3 "$DB" "$1"; }; LOG=/tmp/monitor.log
/usr/local/bin/seed-cpanel.sh 8 >/dev/null 2>&1
( cd $SRC && bash install.sh --mode standalone --admin-user admin --admin-pass dockertest-not-a-real-password ) >/tmp/install.log 2>&1
for b in /usr/bin/clamscan /usr/bin/clamdscan; do [ -e $b ] && mv $b $(mktemp -d)/; done
F11='<?php /* shakaal SERV-46 1.1 fixture, inert */'; H11=$(printf '%s' "$F11" | sha256sum | cut -c1-64)
python3 - $DEST/backend/data/learned-seed.json $H11 <<'PY'
import json,sys; p,h=sys.argv[1:]; j=json.load(open(p)); j.append({"kind":"exact","value":h,"from":"web-shell-kit-2026-12b","source_sha256":h,"learned_at":"2026-12-11"}); json.dump(j,open(p,"w"))
PY
q "INSERT OR REPLACE INTO settings(key,value) VALUES ('license_protection_ok','1'),('license_flag_at',strftime('%s','now')),('license_status','Active'),('scan_paths','/home'),('rt_watch_autosize','0'),('rt_max_watches','2500')"
SG_ROOT=$DEST python3 $DEST/backend/daemon/monitor.py > $LOG 2>&1 &
for i in $(seq 1 120); do grep -qE 'Engine:' $LOG && break; sleep 1; done; sleep 5; grep -E 'folders watched' $LOG | cut -c1-160
P=/home/acct3/public_html/wp-content/plugins
for round in 1 2 3; do
  d=$P/fake-plugin; mkdir -p $d; for i in $(seq 1 900); do mkdir -p $d/s$i; done; chown -R acct3:acct3 $d; sleep 20
  c1=$(q "SELECT value FROM settings WHERE key='rt_watch_count'")
  for i in $(seq 1 900); do rmdir $d/s$i; done; rmdir $d; sleep 20
  echo "round $round: count after create=$c1 after delete=$(q "SELECT value FROM settings WHERE key='rt_watch_count'")"
done
grep -c 'watch cap' $LOG | sed 's/^/cap warnings: /'
# A December-shaped drop now: new hex folder with a fixture, and a nested chain.
d=/home/acct4/public_html/wp-content/brab12cd; mkdir -p $d/sub; printf '%s' "$F11" > $d/index.php; printf '%s' "$F11" > $d/sub/x.php; chown -R acct4:acct4 $d
sleep 40
echo "drop: top=$([ -e $d/index.php ] && echo left || echo contained) nested=$([ -e $d/sub/x.php ] && echo left || echo contained)"
grep 'watch cap' $LOG | tail -2 | cut -c1-160
