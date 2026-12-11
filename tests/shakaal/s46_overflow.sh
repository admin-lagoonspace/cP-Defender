#!/bin/bash
# Does a December-scale burst (N files) overflow the monitor's inotify queue?
# BUSY=1 first copies a large plugin tree (backlog), then the burst.
set -uo pipefail
SRC=/opt/serverscrub-src; DEST=/usr/local/serverscrub; DB=$DEST/database/serverscrub.db; q() { sqlite3 "$DB" "$1"; }; LOG=/tmp/monitor.log
N=${N:-12000}
/usr/local/bin/seed-cpanel.sh 22 >/dev/null 2>&1
( cd $SRC && bash install.sh --mode standalone --admin-user admin --admin-pass dockertest-not-a-real-password ) >/tmp/install.log 2>&1
for b in /usr/bin/clamscan /usr/bin/clamdscan; do [ -e $b ] && mv $b $(mktemp -d)/; done
echo "max_queued_events=$(cat /proc/sys/fs/inotify/max_queued_events) N=$N BUSY=${BUSY:-0}"
F11='<?php /* shakaal SERV-46 1.1 fixture, inert */'; H11=$(printf '%s' "$F11" | sha256sum | cut -c1-64)
python3 - $DEST/backend/data/learned-seed.json $H11 <<'PY'
import json,sys; p,h=sys.argv[1:]; j=json.load(open(p)); j.append({"kind":"exact","value":h,"from":"web-shell-kit-2026-12b","source_sha256":h,"learned_at":"2026-12-11"}); json.dump(j,open(p,"w"))
PY
q "INSERT OR REPLACE INTO settings(key,value) VALUES ('license_protection_ok','1'),('license_flag_at',strftime('%s','now')),('license_status','Active'),('scan_paths','/home'),('auto_quarantine','0')"
SG_ROOT=$DEST python3 $DEST/backend/daemon/monitor.py > $LOG 2>&1 &
for i in $(seq 1 120); do grep -qE 'Engine:' $LOG && break; sleep 1; done; sleep 5
if [ "${BUSY:-0}" = 2 ]; then for z in woocommerce.11.3.1 jetpack.16.4 elementor.4.4.2 wpforms-lite.2.0.5.3 updraftplus.1.26.16 wordfence.9.2.0; do t=$(mktemp -d); unzip -q /corpus/r5/zips/$z.zip -d $t; cp -r $t/* /home/acct3/public_html/wp-content/plugins/; done; chown -R acct3:acct3 /home/acct3/public_html/wp-content/plugins; echo "backlog: $(find /home/acct3/public_html/wp-content/plugins -type f | wc -l) files copied"; fi
if [ "${BUSY:-0}" = 1 ]; then t=$(mktemp -d); unzip -q /corpus/r5/zips/woocommerce.11.3.1.zip -d $t; cp -r $t/woocommerce /home/acct3/public_html/wp-content/plugins/; chown -R acct3:acct3 /home/acct3/public_html/wp-content/plugins; echo "backlog: $(find $t -name '*.php' | wc -l) php files copied"; fi
per=$(( N / 20 )); T0=$(date +%s)
for a in $(seq 3 22); do d=/home/acct$a/public_html/wp-content/uploads/k; mkdir -p $d; for i in $(seq 1 $per); do printf '%s' "$F11" > $d/f$i.php; done; chown -R acct$a:acct$a $d; done
echo "burst written in $(( $(date +%s)-T0 ))s"
prev=-1; for i in $(seq 1 90); do left=$(ls /home/acct*/public_html/wp-content/uploads/k/ 2>/dev/null | grep -c '^f'); [ $left = 0 ] && break; [ $left = $prev ] && [ $i -gt 30 ] && { st=$((st+1)); [ $st -ge 12 ] && break; } || st=0; prev=$left; sleep 10; done
echo "left=$left of $N after $(( $(date +%s)-T0 ))s; quarantined=$(q "SELECT count(*) FROM threats WHERE threat_name LIKE 'SG.Learned.exact.web-shell%' AND status='quarantined'")"
grep -ciE 'overflow' $LOG | sed 's/^/overflow log lines: /'; grep -iE 'overflow|rescan|missed' $LOG | head -3 | cut -c1-200
