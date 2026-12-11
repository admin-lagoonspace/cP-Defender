#!/bin/bash
# Scan-only official-file suppression, no monitor, no learning: 12 plugins, two scans.
set -uo pipefail
SRC=/opt/serverscrub-src; DEST=/usr/local/serverscrub; DB=$DEST/database/serverscrub.db; Z=/corpus/s46off; q() { sqlite3 "$DB" "$1"; }
scan() { php $DEST/backend/cli/serverscrub.php scan $1 --full >/dev/null 2>&1; local J; J=$(q "SELECT MAX(id) FROM scan_jobs"); for i in $(seq 1 1800); do case $(q "SELECT status FROM scan_jobs WHERE id=$J") in running|queued|pending) sleep 1;; *) break;; esac; done; }
/usr/local/bin/seed-cpanel.sh 4 >/dev/null 2>&1
( cd $SRC && bash install.sh --mode standalone --admin-user admin --admin-pass dockertest-not-a-real-password ) >/tmp/install.log 2>&1
for b in /usr/bin/clamscan /usr/bin/clamdscan; do [ -e $b ] && mv $b $(mktemp -d)/; done
q "INSERT OR REPLACE INTO settings(key,value) VALUES ('license_protection_ok','1'),('license_flag_at',strftime('%s','now')),('license_status','Active'),('auto_quarantine','0')"
R=/home/acct3/public_html/wp-content/plugins; mkdir -p $R
for z in $(cd $Z && ls *.zip | grep -v akismet); do t=$(mktemp -d); unzip -q $Z/$z -d $t; cp -r $t/* $R/; done; chown -R acct3:acct3 $R
for n in 1 2; do q "DELETE FROM threats"; scan /home/acct3; echo "scan $n: findings=$(q "SELECT count(*) FROM threats WHERE file_path LIKE '$R/%'") cache=$(ls $DEST/cache/plugin-checksums 2>/dev/null | wc -l)"
  q "SELECT threat_name,replace(file_path,'$R/','') FROM threats WHERE file_path LIKE '$R/%'" | cut -c1-150; done
php -r 'require "/usr/local/serverscrub/backend/lib/bootstrap.php";' 2>/dev/null
for f in contact-form-7/modules/stripe/api.php cookie-law-info/lite/admin/class-admin.php; do echo "verify $f: $(cd $DEST && php -r '$b=getcwd()."/backend"; foreach (["config.php","lib/Database.php","lib/Prevent.php","lib/OfficialChecksums.php"] as $x) { if (is_file("$b/$x")) require_once "$b/$x"; } var_export(OfficialChecksums::verify($argv[1], file_get_contents($argv[1])));' $R/$f 2>&1 | tail -1 | cut -c1-150)"; done
