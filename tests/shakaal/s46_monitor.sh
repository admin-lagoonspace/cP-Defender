#!/bin/bash
# SERV-46 P1 with the monitor running: R6.3 gate (install/update 7 plugins +
# core update, zero findings/actions), AC3 (10 s quarantine), AC12 (wp-config
# 60 s), AC9 (permission burst), AC6 (burst + mass bound). Nothing deleted:
# what WordPress removes is moved aside.
set -uo pipefail
SRC=/opt/serverscrub-src; DEST=/usr/local/serverscrub; DB=$DEST/database/serverscrub.db
CLI="php $DEST/backend/cli/serverscrub.php"; LOG=/tmp/monitor.log; C=/corpus
banner() { echo; echo "==== $* ===="; }
q() { sqlite3 "$DB" "$1"; }
ASIDE=$(mktemp -d /tmp/aside.XXXX); aside() { for p in "$@"; do [ -e "$p" ] && mv "$p" "$(mktemp -d "$ASIDE/x.XXXX")/"; done; return 0; }
settle() { local s=0 last now; last=$(stat -c %s $LOG); while [ $s -lt $1 ]; do sleep 2; now=$(stat -c %s $LOG); [ "$now" = "$last" ] && s=$((s+2)) || { s=0; last=$now; }; done; }
idle() { [ "${SKIPIDLE:-0}" = 1 ] && return 0; local pid s=0 a b; pid=$(pgrep -f monitor.py | head -1); a=$(awk "{print \$14+\$15+\$16+\$17}" /proc/$pid/stat); while [ $s -lt $1 ]; do sleep 3; b=$(awk "{print \$14+\$15+\$16+\$17}" /proc/$pid/stat); [ "$a" = "$b" ] && s=$((s+3)) || { s=0; a=$b; }; done; }
counts() { echo "threats=$(q 'SELECT count(*) FROM threats') actions=$(q 'SELECT count(*) FROM prevent_actions') by_status=[$(q "SELECT status||':'||count(*) FROM threats GROUP BY status" | tr '\n' ' ')]"; }

/usr/local/bin/seed-cpanel.sh 22 >/dev/null 2>&1
( cd $SRC && bash install.sh --mode standalone --admin-user admin --admin-pass dockertest-not-a-real-password ) >/tmp/install.log 2>&1
echo "install exit $? version $(cat $DEST/VERSION) auto_prevent=$(q "SELECT value FROM settings WHERE key='auto_prevent'")"
for b in /usr/bin/clamscan /usr/bin/clamdscan /usr/local/bin/clamscan /usr/local/bin/clamdscan; do aside $b; done
python3 -c 'import inotify_simple' && echo inotify ok

zip() { for d in $C/s46 $C/r5/zips $C/e2e $C/wide-zips $C/wide4-zips; do for f in $d/$1.$2.zip $d/$1-$2.zip; do [ -s $f ] && { echo $f; return; }; done; done
  mkdir -p $C/s46; curl -fsSL -o $C/s46/$1.$2.zip "https://downloads.wordpress.org/plugin/$1.$2.zip" && echo $C/s46/$1.$2.zip; }
wpzip() { ls $C/s46/wp-$1-en_US.zip 2>/dev/null || { curl -fsSL -o $C/s46/wp-$1-en_US.zip https://downloads.wordpress.org/release/wordpress-$1.zip && echo $C/s46/wp-$1-en_US.zip; }; }
read CUR OLD < <(python3 -c '
import json,urllib.request
s=json.load(urllib.request.urlopen("https://api.wordpress.org/core/stable-check/1.0/",timeout=30))
vs=sorted(s,key=lambda v:[int(x) for x in v.split(".")]); cur=[v for v in vs if s[v]=="latest"][-1]
br=cur.split(".")[:2]; prev=[v for v in vs if v.split(".")[:2]==br and v!=cur]
print(cur, prev[-1] if prev else [v for v in vs if v.split(".")[:2]!=br][-1])')
echo "core update $OLD -> $CUR"
# acct4: a real WordPress at the older version
WP=/home/acct4/public_html; aside $WP; t=$(mktemp -d); unzip -q $(wpzip $OLD) -d $t; mv $t/wordpress $WP
sed 's/database_name_here/x/' $WP/wp-config-sample.php > $WP/wp-config.php; chown -R acct4:acct4 $WP
PL="elementor:3.25.11:4.4.2 woocommerce:10.0.0:11.3.1 wpforms-lite:1.9.7.3:2.0.5.3 jetpack:14.0:16.4 updraftplus:1.25.1:1.26.16 wpvivid-backuprestore:0.9.100:0.9.140 wp-file-manager:7.2.1:latest"
for s in $PL; do IFS=: read sl o n <<< "$s"; for v in $o $n; do zip $sl $v >/dev/null || echo "NO ZIP $sl $v"; done; done
wpzip $CUR >/dev/null

# Test seed row (AC1/AC6): an inert fixture's sha256 under the shipped kit list.
F11='<?php /* shakaal SERV-46 1.1 fixture, inert */'
H11=$(printf '%s' "$F11" | sha256sum | cut -c1-64)
python3 - $DEST/backend/data/learned-seed.json $H11 <<'PY'
import json,sys; p,h=sys.argv[1:]; j=json.load(open(p))
j.append({"kind":"exact","value":h,"from":"web-shell-kit-2026-12b","source_sha256":h,"learned_at":"2026-12-11"}); json.dump(j,open(p,"w"),indent=1)
PY
q "INSERT OR REPLACE INTO settings(key,value) VALUES ('license_protection_ok','1'),('license_flag_at',strftime('%s','now')),('license_status','Active'),('scan_paths','/home'),('policy_high_action','delete'),('auto_quarantine','0'); DELETE FROM threats;"
echo "auto_prevent=$(q "SELECT value FROM settings WHERE key='auto_prevent'") auto_quarantine=0 policy_high_action=delete"

banner "start monitor"
SG_ROOT=$DEST python3 $DEST/backend/daemon/monitor.py > $LOG 2>&1 &
for i in $(seq 1 180); do grep -qE 'Engine:|polling:' $LOG && break; sleep 1; done; sleep 5
grep -E 'Engine|ATTRIB|cap|coverage|watch' $LOG | head -5 | cut -c1-160
settle 10; echo "baseline: $(counts)"

if [ "${PART:-all}" != act ]; then
banner "R6.3 gate: plugins via the upgrader shape, monitor on"
U=$WP/wp-content/upgrade; P=$WP/wp-content/plugins; mkdir -p $U
stage() { aside $U/$1-tmp; mkdir -p $U/$1-tmp; unzip -qo $(zip $1 $2) -d $U/$1-tmp; chown -R acct4:acct4 $U/$1-tmp; }
T0=$(date +%s)
for s in $PL; do IFS=: read sl o n <<< "$s"
  stage $sl $o && aside $P/$sl && mv $U/$sl-tmp/$sl $P/$sl && aside $U/$sl-tmp; idle 15
  stage $sl $n && aside $P/$sl && mv $U/$sl-tmp/$sl $P/$sl && aside $U/$sl-tmp; idle 15      # update: delete + move_dir
  stage $sl $n && mkdir -p $P/$sl && cp -r $U/$sl-tmp/$sl/. $P/$sl/ && aside $U/$sl-tmp; idle 15  # reinstall copy_dir
  echo "  $sl $o -> $n: $(counts)"
done
# Backups and file-manager use (shapes the plugins write)
B=$WP/wp-content/updraft; mkdir -p $B; echo 'deny from all' > $B/.htaccess; : > $B/index.html; printf '<configuration/>' > $B/web.config
echo zipdata > $B/backup_2026-12-11-0100_site_abc123-db.gz
B=$WP/wp-content/wpvividbackups; mkdir -p $B; printf '<IfModule mod_rewrite.c>\r\nRewriteEngine On\r\nRewriteRule .* - [F,L]\r\n</IfModule>' > $B/.htaccess; echo '<?php // Silence is golden.' > $B/index.php; echo z > $B/wpvivid-x_2026-12-11_backup_all.zip
echo 'hello' > $WP/wp-content/uploads/fm-upload.txt; echo '/* edited in file manager */' >> $P/wp-file-manager/file_folder_manager.php
chown -R acct4:acct4 $WP/wp-content; settle 10; echo "  backups+fm: $(counts)"
# Core update as update_core() does it, monitor on
touch $WP/.maintenance; t=$(mktemp -d); unzip -q $(wpzip $CUR) -d $t; cp -r $t/wordpress/. $WP/
n=0; for f in $(php -r '@include $argv[1]; foreach ($_old_files as $f) echo $f, "\n";' $t/wordpress/wp-admin/includes/update-core.php 2>/dev/null); do [ -e "$WP/$f" ] && { aside "$WP/$f"; n=$((n+1)); }; done; echo "  _old_files removed: $n"
aside $WP/.maintenance; chown -R acct4:acct4 $WP; settle 15
echo "  core $OLD->$CUR: $(counts)"
echo "  core-check now: $($CLI core-check --install $WP | cut -c1-110)"
touch -d '-1 hour' $WP/wp-includes/version.php; find $WP/wp-content/upgrade -exec touch -d '-1 hour' {} + 2>/dev/null
echo "  core-check later: $($CLI core-check --install $WP | cut -c1-200)"
echo "  due: $($CLI core-check --due | cut -c1-120)"
idle 30; echo "  monitor idle after $(( $(date +%s)-T0 ))s"
echo "GATE: $(counts) in $(( $(date +%s)-T0 ))s"
q "SELECT threat_name,replace(file_path,'$WP/',''),status FROM threats LIMIT 15"; q "SELECT kind,status,replace(path,'$WP/','') FROM prevent_actions LIMIT 15"
q "DELETE FROM threats; DELETE FROM prevent_actions;"
fi; [ "${PART:-all}" = gate ] && exit 0; idle 15

banner "AC3: 1.1 fixture quarantined within 10 s (auto_quarantine off, delete policy)"
f=/home/acct7/public_html/wp-content/uploads/f11.php; printf '%s' "$F11" > $f; chown acct7:acct7 $f; chmod 640 $f; t=$(date +%s.%N)
for i in $(seq 1 240); do [ -e $f ] || break; sleep 0.5; done
echo "  gone after $(python3 -c "import time;print(round(time.time()-$t,1))")s; row: $(q "SELECT threat_name||' '||status FROM threats WHERE file_path='$f'")"
id=$(q "SELECT id FROM prevent_actions WHERE path='$f'"); echo "  action $id: $(q "SELECT kind||' '||status||' '||action FROM prevent_actions WHERE id=$id")"
echo "  undo: $($CLI prevent-undo $id)  bytes=$([ "$(cat $f 2>/dev/null)" = "$F11" ] && echo same || echo DIFF) mode=$(stat -c %a $f 2>/dev/null) owner=$(stat -c %U $f 2>/dev/null)"
aside $f; settle 6

banner "AC12 via monitor: wp-config tail stripped within 60 s"
W=$WP/wp-config.php; chmod 0400 $W; t=$(date +%s)
STUB='if (isset($_GET["bak"])) { echo "<form method=post enctype=multipart/form-data><input type=file name=f></form>"; }'
{ cat $W; for i in 1 2 3 4 5; do echo "$STUB"; done; } > /tmp/wc; cat /tmp/wc > $W
for i in $(seq 1 90); do grep -q bak $W || break; sleep 1; done
echo "  bak lines=$(grep -c bak $W) after $(( $(date +%s)-t ))s mode=$(stat -c %a $W) owner=$(stat -c %U $W) lint=$(php -l $W >/dev/null 2>&1 && echo ok || echo FAIL)"

banner "AC9: permission burst as the account user"
R=/home/acct5/public_html; mkdir -p $R/wp-content/plugins/pp; for i in $(seq 1 30); do mkdir -p $R/wp-content/plugins/pp/d$i; echo x > $R/wp-content/plugins/pp/f$i.php; done; chown -R acct5:acct5 $R
mkdir -p /home/acct6/public_html/wp-content/uploads/x; chown -R acct6:acct6 /home/acct6/public_html/wp-content
sleep 3
runuser -u acct6 -- chmod 444 /home/acct6/public_html/wp-config.php /home/acct6/public_html/.htaccess 2>/dev/null; runuser -u acct6 -- chmod 555 /home/acct6/public_html/wp-content/uploads/x
runuser -u acct5 -- bash -c "cd $R/wp-content/plugins/pp && for i in \$(seq 1 30); do chmod 555 d\$i; chmod 444 f\$i.php; sleep 0.3; done"
sleep 20; settle 6
echo "  dirs 755: $(find $R/wp-content/plugins/pp -mindepth 1 -type d -perm 755 | wc -l)/30  files 644: $(find $R/wp-content/plugins/pp -type f -perm 644 | wc -l)/30  rows=$(q "SELECT count(*) FROM prevent_actions WHERE kind='permission' AND path LIKE '$R/%'")"
echo "  singles: wp-config $(stat -c %a /home/acct6/public_html/wp-config.php) htaccess $(stat -c %a /home/acct6/public_html/.htaccess 2>/dev/null) uploads/x $(stat -c %a /home/acct6/public_html/wp-content/uploads/x)"
id=$(q "SELECT id FROM prevent_actions WHERE kind='permission' AND path LIKE '$R/%' LIMIT 1"); p=$(q "SELECT path FROM prevent_actions WHERE id=$id")
echo "  undo perm: $($CLI prevent-undo $id) -> $(stat -c %a $p)"

banner "AC6: 2,000 1.1 copies + 1,600 lock files over 20 accounts; 600 br<hex> burst"
q "DELETE FROM threats; DELETE FROM prevent_actions;"

LOCK='<FilesMatch ".(py|exe|phtml|php|PHP|php7|php8|suspected)$">
Order allow,deny
Deny from all
</FilesMatch>
<FilesMatch ".*">
Order allow,deny
Allow from all
</FilesMatch>'
T0=$(date +%s)
for a in $(seq 3 22); do d=/home/acct$a/public_html/wp-content; mkdir -p $d/uploads/k
  for i in $(seq 1 100); do printf '%s' "$F11" > $d/uploads/k/f$i.php; done
  for i in $(seq 1 80); do mkdir -p $d/lk$i; printf '%s\n' "$LOCK" > $d/lk$i/.htaccess; done
  chown -R acct$a:acct$a $d; done
echo "  written in $(( $(date +%s)-T0 ))s"
for i in $(seq 1 120); do left=$(( $(find /home/acct*/public_html/wp-content/uploads/k -name 'f*.php' | wc -l) + $(find /home/acct*/public_html/wp-content -path '*/lk*/.htaccess' | wc -l) )); [ $left = 0 ] && break; sleep 5; done
idle_real() { SKIPIDLE=0 idle "$@"; }
echo "  left=$left after $(( $(date +%s)-T0 ))s; $(counts)"
q "SELECT threat_name,status,count(*) FROM threats GROUP BY 1,2" | head
grep -ciE 'mass|bound' $LOG | sed 's/^/  mass log lines: /'
q "DELETE FROM threats;"; T0=$(date +%s)
for a in $(seq 3 22); do for i in $(seq 1 30); do h=$(printf 'br%05x' $((a*1000+i))); d=/home/acct$a/public_html/wp-content/$h; mkdir -p $d; echo "<?php // shakaal $a $i" > $d/index.php; done; chown -R acct$a:acct$a /home/acct$a/public_html/wp-content; done
sleep 60; settle 20
echo "  hex burst: remaining=$(find /home/acct*/public_html/wp-content -maxdepth 2 -path '*/br*/index.php' | wc -l)/600 $(counts) in $(( $(date +%s)-T0 ))s"
q "SELECT threat_name,status,count(*) FROM threats GROUP BY 1,2" | head
grep -iE 'mass|bound' $LOG | tail -3 | cut -c1-200
idle_real 30; echo "  FINAL after idle: ac6 left=$(( $(find /home/acct*/public_html/wp-content/uploads/k -name "f*.php" | wc -l) + $(find /home/acct*/public_html/wp-content -path "*/lk*/.htaccess" | wc -l) )) hex left=$(find /home/acct*/public_html/wp-content -maxdepth 2 -path "*/br*/index.php" | wc -l) watch_count=$(q "SELECT value FROM settings WHERE key='rt_watch_count'")"; grep -iE "overflow|lost|rescan" $LOG | head -5 | cut -c1-200
banner "end"; grep -ciE 'error|traceback' $LOG | sed 's/^/monitor error lines: /'; grep -iE 'error|traceback' $LOG | sort | uniq -c | sort -rn | head -5 | cut -c1-200
q "PRAGMA integrity_check"
