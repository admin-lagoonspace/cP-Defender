#!/bin/bash
# SERV-46 round 2: official-file suppression (12 plugins) and .htaccess rules
# 1-4, through the scanner and the monitor. auto_quarantine on, as production.
set -uo pipefail
SRC=/opt/serverscrub-src; DEST=/usr/local/serverscrub; DB=$DEST/database/serverscrub.db; LOG=/tmp/monitor.log; Z=/corpus/s46off
q() { sqlite3 "$DB" "$1"; }
idle() { local pid s=0 a b; pid=$(pgrep -f monitor.py | head -1); a=$(awk '{print $14+$15+$16+$17}' /proc/$pid/stat); while [ $s -lt $1 ]; do sleep 3; b=$(awk '{print $14+$15+$16+$17}' /proc/$pid/stat); [ "$a" = "$b" ] && s=$((s+3)) || { s=0; a=$b; }; done; }
scan() { php $DEST/backend/cli/serverscrub.php scan $1 --full >/dev/null 2>&1; local J; J=$(q "SELECT MAX(id) FROM scan_jobs"); for i in $(seq 1 1800); do case $(q "SELECT status FROM scan_jobs WHERE id=$J") in running|queued|pending) sleep 1;; *) break;; esac; done; }
/usr/local/bin/seed-cpanel.sh 10 >/dev/null 2>&1
( cd $SRC && bash install.sh --mode standalone --admin-user admin --admin-pass dockertest-not-a-real-password ) >/tmp/install.log 2>&1
for b in /usr/bin/clamscan /usr/bin/clamdscan; do [ -e $b ] && mv $b $(mktemp -d)/; done
q "INSERT OR REPLACE INTO settings(key,value) VALUES ('license_protection_ok','1'),('license_flag_at',strftime('%s','now')),('license_status','Active'),('scan_paths','/home'),('auto_quarantine','1')"
PL=$(cd $Z && ls *.zip | grep -v akismet | sed 's/\.zip$//')
put() { local d=$1/wp-content/plugins t; mkdir -p $d; for pv in $PL; do t=$(mktemp -d); unzip -q $Z/$pv.zip -d $t; cp -r $t/* $d/; done; chown -R $(stat -c %U $1):$(stat -c %U $1) $d; }
plug() { q "SELECT count(*) FROM threats WHERE file_path LIKE '$1/wp-content/plugins/%'"; }

echo "== monitor, cold checksum cache"
SG_ROOT=$DEST python3 $DEST/backend/daemon/monitor.py > $LOG 2>&1 &
for i in $(seq 1 120); do grep -qE 'Engine:' $LOG && break; sleep 1; done; sleep 5
T=$(date +%s); put /home/acct3/public_html; idle 30; echo "  acct3: findings=$(plug /home/acct3/public_html) idle after $(( $(date +%s)-T ))s"
q "SELECT threat_name,replace(file_path,'/home/acct3/public_html/wp-content/plugins/',''),status FROM threats WHERE file_path LIKE '/home/acct3/%' LIMIT 12" | cut -c1-160
echo "== scan (fetches checksums)"; T=$(date +%s); put /home/acct4/public_html; scan /home/acct4; echo "  acct4 scan: findings=$(plug /home/acct4/public_html) in $(( $(date +%s)-T ))s"
q "SELECT threat_name,replace(file_path,'/home/acct4/public_html/wp-content/plugins/',''),status FROM threats WHERE file_path LIKE '/home/acct4/%' LIMIT 12" | cut -c1-160
echo "== monitor, warm cache"; put /home/acct5/public_html; idle 30; echo "  acct5: findings=$(plug /home/acct5/public_html)"
q "SELECT threat_name,replace(file_path,'/home/acct5/public_html/wp-content/plugins/',''),status FROM threats WHERE file_path LIKE '/home/acct5/%' LIMIT 12" | cut -c1-160
echo "  official files on disk intact: acct3 $(find /home/acct3/public_html/wp-content/plugins -type f | wc -l) acct4 $(find /home/acct4/public_html/wp-content/plugins -type f | wc -l) acct5 $(find /home/acct5/public_html/wp-content/plugins -type f | wc -l)"

LOCK='<FilesMatch ".(py|exe|phtml|php|PHP|php7|php8|suspected)$">
Order allow,deny
Deny from all
</FilesMatch>
<FilesMatch "^(index.php|wp-login.php)$">
Order allow,deny
Allow from all
</FilesMatch>'
ht_case() { # ht_case <acct> <mode: scan|monitor>
  local R=/home/$1/public_html; t=$(mktemp -d); unzip -q $Z/akismet.5.7.2.zip -d $t; mkdir -p $R/wp-content/plugins $R/wp-content/themes/mytheme $R/wp-includes/x1 $R/wp-content/plugins/contact-form-7
  [ -e $R/wp-content/plugins/akismet ] || cp -r $t/akismet $R/wp-content/plugins/; AK=$(sha256sum < $t/akismet/.htaccess)
  chown -R $1:$1 $R; [ $2 = monitor ] && { idle 20; }
  printf '%s\n' "$LOCK" > $R/wp-content/plugins/contact-form-7/.htaccess
  printf '%s\n' "$LOCK" > $R/wp-content/themes/mytheme/.htaccess
  printf '%s\n' "$LOCK" > $R/wp-includes/x1/.htaccess
  printf '%s\n' "$LOCK" > $R/.htaccess
  printf '%s\n' "$LOCK" > $R/wp-content/plugins/akismet/.htaccess
  for f in $SRC/tests/fixtures/htaccess/*.htaccess; do n=$(basename $f .htaccess); mkdir -p $R/wp-content/plugins/fx-$n; cp $f $R/wp-content/plugins/fx-$n/.htaccess; done
  chown -R $1:$1 $R
  [ $2 = scan ] && scan /home/$1 || { sleep 5; idle 30; }
  for p in wp-content/plugins/contact-form-7 wp-content/themes/mytheme wp-includes/x1 . ; do printf "  %-34s %s\n" "$p/.htaccess" "$([ -e $R/$p/.htaccess ] && { cmp -s <(printf '%s\n' "$LOCK") $R/$p/.htaccess && echo LEFT || echo replaced; } || echo quarantined)"; done
  echo "  akismet .htaccess: $([ "$(sha256sum < $R/wp-content/plugins/akismet/.htaccess 2>/dev/null)" = "$AK" ] && echo restored-official || echo NOT-official) $(stat -c '%a %U' $R/wp-content/plugins/akismet/.htaccess 2>/dev/null)"
  ok=0; bad=""; for f in $SRC/tests/fixtures/htaccess/*.htaccess; do n=$(basename $f .htaccess); cmp -s $f $R/wp-content/plugins/fx-$n/.htaccess && ok=$((ok+1)) || bad="$bad $n"; done; echo "  fixtures untouched: $ok/$(ls $SRC/tests/fixtures/htaccess | wc -l)$bad"
  q "SELECT threat_name,status,count(*) FROM threats WHERE file_path LIKE '$R/%' AND file_path LIKE '%.htaccess' GROUP BY 1,2"
  id=$(q "SELECT id FROM prevent_actions WHERE path='$R/wp-content/plugins/akismet/.htaccess' AND status='done' ORDER BY id DESC LIMIT 1"); [ -n "$id" ] && echo "  akismet undo: $(php $DEST/backend/cli/serverscrub.php prevent-undo $id) -> $(cmp -s <(printf '%s\n' "$LOCK") $R/wp-content/plugins/akismet/.htaccess && echo lock-back || echo other)"
}
echo "== .htaccess via monitor (acct7)"; ht_case acct7 monitor
grep -ciE 'overflow|lost' $LOG | sed 's/^/overflow lines: /'; grep -ciE 'error|traceback' $LOG | sed 's/^/error lines: /'
pkill -f monitor.py; sleep 3
echo "== .htaccess via scan (acct6, monitor stopped)"; ht_case acct6 scan
echo "learned rows: $(python3 -c 'import json,sys;print(len(json.load(open(sys.argv[1]))))' $DEST/database/learned-signatures.json 2>/dev/null || echo 0); SG.Learned findings under plugins: $(q "SELECT count(*) FROM threats WHERE threat_name LIKE 'SG.Learned.%' AND file_path LIKE '%/wp-content/plugins/%' AND file_path NOT LIKE '%.htaccess'")"
echo "official-file actions (non-.htaccess, plugins): $(q "SELECT count(*) FROM threats WHERE file_path LIKE '/home/acct_/public_html/wp-content/plugins/%' AND file_path NOT LIKE '%.htaccess' AND file_path NOT LIKE '%/fx-%'")"
