#!/bin/bash
# SERV-46 AC17: v4.39.2 -> candidate. auto_prevent on, settings and findings
# unchanged, monitor restarts with ATTRIB (a chmod burst gets repaired).
set -uo pipefail
SRC=/opt/serverscrub-src; DEST=/usr/local/serverscrub; DB=$DEST/database/serverscrub.db; q() { sqlite3 "$DB" "$1"; }
/usr/local/bin/seed-cpanel.sh 8 >/dev/null 2>&1
B=$(mktemp -d); unzip -q $SRC/dist/serverscrub-4.39.2.zip -d $B
( cd $B/serverscrub && bash install.sh --mode standalone --admin-user admin --admin-pass dockertest-not-a-real-password ) > /tmp/i1.log 2>&1; echo "baseline exit $? $(cat $DEST/VERSION)"
q "INSERT OR REPLACE INTO settings(key,value) VALUES ('auto_quarantine','1'),('scan_schedule','weekly'),('policy_high_action','quarantine'),('rt_max_watches','12345'),('license_protection_ok','1'),('license_flag_at',strftime('%s','now')),('license_status','Active'),('scan_paths','/home');"
q "INSERT INTO threats(file_path,threat_name,severity,status,detected_at) VALUES ('/home/acct3/public_html/x.php','SG.Test.keep','high','active',datetime('now'))" 2>&1 | head -2
q "SELECT key||'='||value FROM settings WHERE key NOT LIKE 'license%' AND key NOT LIKE 'sg_mig%' ORDER BY key" > /tmp/pre
pre_thr=$(q "SELECT * FROM threats ORDER BY id" | sha256sum | cut -c1-12); echo "threats before: $(q 'SELECT count(*) FROM threats')"
( cd $SRC && bash install.sh --mode standalone ) > /tmp/i2.log 2>&1; echo "upgrade exit $? FAIL lines $(grep -c '\[FAIL\]' /tmp/i2.log)"
echo "auto_prevent=$(q "SELECT value FROM settings WHERE key='auto_prevent'") harden_php_exec=$(q "SELECT coalesce((SELECT value FROM settings WHERE key='harden_php_exec'),'(absent)')")"
for k in auto_quarantine scan_schedule policy_high_action rt_max_watches; do echo "  $k=$(q "SELECT value FROM settings WHERE key='$k'")"; done
echo "changed/added settings:"; q "SELECT key||'='||value FROM settings WHERE key NOT LIKE 'license%' AND key NOT LIKE 'sg_mig%' ORDER BY key" > /tmp/post; echo "  pre-existing keys changed: $(comm -23 /tmp/pre /tmp/post | wc -l) [$(comm -23 /tmp/pre /tmp/post | cut -c1-50 | tr "\n" " ")]  added: $(comm -13 /tmp/pre /tmp/post | wc -l)"
echo "threats unchanged: $([ "$pre_thr" = "$(q 'SELECT * FROM threats ORDER BY id' | sha256sum | cut -c1-12)" ] && echo yes || echo NO)"
q "PRAGMA integrity_check"; ls -ld $DEST/database | cut -c1-40
for b in /usr/bin/clamscan /usr/bin/clamdscan; do [ -e $b ] && mv $b $(mktemp -d)/; done
SG_ROOT=$DEST python3 $DEST/backend/daemon/monitor.py > /tmp/m.log 2>&1 &
for i in $(seq 1 120); do grep -qE 'Engine:|polling:' /tmp/m.log && break; sleep 1; done; sleep 5; grep -E 'Engine' /tmp/m.log | head -2 | cut -c1-150
R=/home/acct3/public_html/wp-content/plugins/pp; mkdir -p $R; for i in $(seq 1 25); do echo x > $R/f$i.php; done; chown -R acct3:acct3 $R; sleep 3
runuser -u acct3 -- bash -c "for i in \$(seq 1 25); do chmod 444 $R/f\$i.php; done"; sleep 25
echo "ATTRIB after upgrade: $(find $R -type f -perm 644 | wc -l)/25 back to 644, rows=$(q "SELECT count(*) FROM prevent_actions WHERE kind='permission'")"
