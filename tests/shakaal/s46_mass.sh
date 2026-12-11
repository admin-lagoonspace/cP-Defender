#!/bin/bash
# SERV-46 1.12 mass bound in one scan job: exact-hash and whole-file lock are
# exempt; a 1.5 shape rule is held from the 500th. ENGINE=pattern|clamav
set -uo pipefail
SRC=/opt/serverscrub-src; DEST=/usr/local/serverscrub; DB=$DEST/database/serverscrub.db; q() { sqlite3 "$DB" "$1"; }
/usr/local/bin/seed-cpanel.sh 22 >/dev/null 2>&1
( cd $SRC && bash install.sh --mode standalone --admin-user admin --admin-pass dockertest-not-a-real-password ) >/tmp/install.log 2>&1
echo "clam after install: $(ls /usr/bin/clamscan /usr/local/bin/clamscan /usr/bin/clamdscan 2>/dev/null | tr "\n" " ")"
if [ "${ENGINE:-pattern}" = pattern ]; then for b in /usr/bin/clamscan /usr/bin/clamdscan; do [ -e $b ] && mv $b $(mktemp -d)/; done; fi
if [ "${ENGINE:-pattern}" = clamav ]; then printf "%s\n" "#!/bin/bash" "case \"\$*\" in *-V*|*--version*) echo \"ClamAV 1.0.7/27000/Thu Dec 10 2026\";; esac" "exit 0" > /usr/bin/clamscan; chmod 755 /usr/bin/clamscan; fi
echo "engine=${ENGINE:-pattern} clamscan=$(command -v clamscan || echo none)"
F11='<?php /* shakaal SERV-46 1.1 fixture, inert */'; H11=$(printf '%s' "$F11" | sha256sum | cut -c1-64)
python3 - $DEST/backend/data/learned-seed.json $H11 <<'PY'
import json,sys; p,h=sys.argv[1:]; j=json.load(open(p)); j.append({"kind":"exact","value":h,"from":"web-shell-kit-2026-12b","source_sha256":h,"learned_at":"2026-12-11"}); json.dump(j,open(p,"w"))
PY
q "INSERT OR REPLACE INTO settings(key,value) VALUES ('license_protection_ok','1'),('license_flag_at',strftime('%s','now')),('license_status','Active'),('auto_quarantine','0'),('policy_high_action','delete')"
LOCK='<FilesMatch ".(py|exe|phtml|php|PHP|php7|php8|suspected)$">
Order allow,deny
Deny from all
</FilesMatch>
<FilesMatch ".*">
Order allow,deny
Allow from all
</FilesMatch>'
for a in $(seq 3 22); do d=/home/acct$a/public_html/wp-content; mkdir -p $d/uploads/k
  for i in $(seq 1 30); do printf '%s' "$F11" > $d/uploads/k/f$i.php; mkdir -p $d/lk$i; printf '%s\n' "$LOCK" > $d/lk$i/.htaccess
    h=$(printf 'br%05x' $((a*1000+i))); mkdir -p $d/$h; echo "<?php // shakaal $a $i" > $d/$h/index.php; done
  chown -R acct$a:acct$a $d; done
echo "planted: 600 exact, 600 lock, 600 br<hex>"
t=$(date +%s); php $DEST/backend/cli/serverscrub.php scan /home --full > /tmp/scan.out 2>&1; JOB=$(q "SELECT MAX(id) FROM scan_jobs"); for i in $(seq 1 1200); do st=$(q "SELECT status FROM scan_jobs WHERE id=$JOB"); case $st in running|queued|pending) sleep 1;; *) break;; esac; done; echo "scan job $JOB $st in $(( $(date +%s)-t ))s"
q "SELECT threat_name,status,count(*) FROM threats WHERE threat_name LIKE 'SG.Learned.exact.web-shell%' OR threat_name LIKE '%lock_htaccess%' OR threat_name LIKE '%hex_dropper%' GROUP BY 1,2"
echo "left on disk: exact=$(ls /home/acct*/public_html/wp-content/uploads/k/f*.php 2>/dev/null | wc -l) lock=$(ls /home/acct*/public_html/wp-content/lk*/.htaccess 2>/dev/null | wc -l) hex=$(ls /home/acct*/public_html/wp-content/br*/index.php 2>/dev/null | wc -l)"
q "SELECT key||'='||substr(value,1,150) FROM settings WHERE key='scan_mass_last_trip'"
q "SELECT * FROM scan_jobs WHERE id=$JOB" | cut -c1-300; grep -c clamscan /tmp/scan.out; ls -t $DEST/logs 2>/dev/null | head -3
