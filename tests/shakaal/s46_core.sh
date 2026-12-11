#!/bin/bash
# SERV-46 P1 acceptance 10, 11, 12 and undo, through the installed CLI.
# Real WordPress zips from wordpress.org (current, previous branch, de_DE).
set -uo pipefail
SRC=/opt/serverscrub-src; DEST=/usr/local/serverscrub; DB=$DEST/database/serverscrub.db
CLI="php $DEST/backend/cli/serverscrub.php"; CACHE=/corpus; mkdir -p $CACHE
H=/home/acct3/public_html
banner() { echo; echo "==== $* ===="; }
q() { sqlite3 "$DB" "$1"; }
ASIDE=$(mktemp -d /tmp/aside.XXXX); aside() { for p in "$@"; do [ -e "$p" ] && mv "$p" "$(mktemp -d "$ASIDE/x.XXXX")/"; done; return 0; }
no_clam() { for b in /usr/bin/clamscan /usr/bin/clamdscan /usr/local/bin/clamscan /usr/local/bin/clamdscan; do aside "$b"; done; }

/usr/local/bin/seed-cpanel.sh 8 >/dev/null 2>&1
( cd $SRC && bash install.sh --mode standalone --admin-user admin --admin-pass dockertest-not-a-real-password ) >/tmp/install.log 2>&1
echo "install exit $? version $(cat $DEST/VERSION) auto_prevent=$(q "SELECT value FROM settings WHERE key='auto_prevent'")"
no_clam

read CUR OLD < <(python3 - <<'PY'
import json,urllib.request
s=json.load(urllib.request.urlopen('https://api.wordpress.org/core/stable-check/1.0/',timeout=30))
vs=sorted(s,key=lambda v:[int(x) for x in v.split('.')])
cur=[v for v in vs if s[v]=='latest'][-1]
br=cur.split('.')[:2]; old=[v for v in vs if v.split('.')[:2]!=br][-1]
print(cur,old)
PY
)
echo "versions: current=$CUR older=$OLD"
get() { local z=$CACHE/wp-$1-$2.zip u; [ "$2" = en_US ] && u=https://downloads.wordpress.org/release/wordpress-$1.zip || u=https://downloads.wordpress.org/release/$2/wordpress-$1.zip
  [ -s $z ] || curl -fsSL -o $z.part "$u" && { [ -s $z ] || mv $z.part $z; }; echo $z; }
mkwp() { # mkwp <dir> <version> <locale>
  local d=$1 t; t=$(mktemp -d); unzip -q "$(get $2 $3)" -d $t; mv $t/wordpress $d
  sed -e "s/database_name_here/x/" $d/wp-config-sample.php > $d/wp-config.php; chmod 0640 $d/wp-config.php
  mkdir -p $d/wp-content/uploads/2026/12; echo '<?php // site code' > $d/wp-content/themes/mine.php; echo img > $d/wp-content/uploads/2026/12/a.jpg
  chown -R acct3:acct3 $d; }
snap() { ( cd $1 && find wp-content wp-config.php -printf '%p %m %U %G\n' | sort; find wp-content wp-config.php -type f -exec sha256sum {} + | sort ) | sha256sum | cut -c1-16; }
md5api() { php -r '$j=json_decode(file_get_contents($argv[1]),true);echo $j["checksums"][$argv[2]]??"none";' "$1" "$2"; }

core_case() { # core_case <tag> <version> <locale>
  local tag=$1 v=$2 l=$3 d=$H/$1; banner "core restore $tag ($v $l)"; mkwp $d $v $l
  curl -fsSL "https://api.wordpress.org/core/checksums/1.0/?version=$v&locale=$l" -o /tmp/ck-$tag.json
  local before; before=$(snap $d)
  for f in wp-includes/blocks/index.php index.php; do echo '/* shakaal-mod */' >> $d/$f; chmod 444 $d/$f; done
  echo '<?php /* shakaal extra */' > $d/wp-includes/x.php; chown acct3:acct3 $d/wp-includes/x.php
  local modhash; modhash=$(sha256sum $d/index.php | cut -c1-64)
  $CLI core-check --install $d | python3 -c 'import json,sys;j=json.load(sys.stdin);print({k:(len(v) if isinstance(v,list) else v) for k,v in j.items() if k!="detail"},j["detail"][:80])'
  for f in wp-includes/blocks/index.php index.php; do
    [ "$(md5sum < $d/$f | cut -c1-32)" = "$(md5api /tmp/ck-$tag.json $f)" ] && m=match || m=MISMATCH
    echo "  $f checksum=$m mode=$(stat -c %a $d/$f) owner=$(stat -c %U:%G $d/$f)"; done
  [ -e $d/wp-includes/x.php ] && echo "  x.php STILL PRESENT" || echo "  x.php gone"
  [ "$before" = "$(snap $d)" ] && echo "  wp-content+wp-config unchanged" || echo "  WP-CONTENT/CONFIG CHANGED"
  q "SELECT id,kind,status,action,replace(path,'$d/',''),threat_id,substr(detail,1,90) FROM prevent_actions WHERE path LIKE '$d/%' ORDER BY id" | sed 's/^/  row /'
  banner "undo $tag"
  for id in $(q "SELECT id FROM prevent_actions WHERE path LIKE '$d/%' AND status='done' AND kind!='permission' ORDER BY id"); do
    echo "  undo $id: $($CLI prevent-undo $id)"; done
  [ "$(sha256sum $d/index.php | cut -c1-64)" = "$modhash" ] && echo "  index.php back to pre-restore bytes, mode $(stat -c %a $d/index.php) $(stat -c %U $d/index.php)" || echo "  index.php NOT restored by undo"
  [ -e $d/wp-includes/x.php ] && echo "  x.php back $(stat -c '%a %U' $d/wp-includes/x.php)" || echo "  x.php NOT back"
  id=$(q "SELECT id FROM prevent_actions WHERE path LIKE '$d/%' AND reverted_at IS NOT NULL LIMIT 1"); echo "  undo twice: $($CLI prevent-undo $id)"
}
core_case wpcur $CUR en_US
core_case wpold $OLD en_US
core_case wpde $CUR de_DE

banner "undo refused after the file changed again"
d=$H/wpcur; echo '/* again */' >> $d/index.php
$CLI core-check --install $d >/dev/null; id=$(q "SELECT max(id) FROM prevent_actions WHERE kind='core_restore' AND path='$d/index.php'")
echo '/* operator edit */' >> $d/index.php; h=$(sha256sum < $d/index.php)
echo "  undo: $($CLI prevent-undo $id)"; [ "$h" = "$(sha256sum < $d/index.php)" ] && echo "  operator edit kept" || echo "  OPERATOR EDIT LOST"

banner "core safety"
d=$H/wpcur
touch $d/.maintenance; echo '/* m */' >> $d/index.php; h=$(sha256sum < $d/index.php)
echo "  maintenance: $($CLI core-check --install $d | cut -c1-120)"; [ "$h" = "$(sha256sum < $d/index.php)" ] && echo "  unchanged"; aside $d/.maintenance
n=0; for f in $(cd $d && find wp-includes -name '*.php' | head -60); do echo '/* d */' >> $d/$f; n=$((n+1)); done
h=$(find $d/wp-includes -name '*.php' -exec cat {} + | sha256sum)
echo "  $n files differ: $($CLI core-check --install $d | cut -c1-140)"
[ "$h" = "$(find $d/wp-includes -name '*.php' -exec cat {} + | sha256sum)" ] && echo "  nothing restored" || echo "  SOMETHING RESTORED"
q "SELECT type,severity,substr(description,1,90) FROM security_events WHERE description LIKE '%differs in%' ORDER BY id DESC LIMIT 1"
d=$H/wpnet; mkwp $d 7.0.9 en_US; echo '/* n */' >> $d/index.php; h=$(sha256sum < $d/index.php)
echo "  network off: $(https_proxy=http://127.0.0.1:9 http_proxy=http://127.0.0.1:9 HTTPS_PROXY=http://127.0.0.1:9 $CLI core-check --install $d | cut -c1-140)"
[ "$h" = "$(sha256sum < $d/index.php)" ] && echo "  unchanged" || echo "  CHANGED"
d=$H/wpxx; mkwp $d $CUR en_US; echo "\$wp_local_package = 'xx_XX';" >> $d/wp-includes/version.php; touch -d '-2 hours' $d/wp-includes/version.php
echo '/* x */' >> $d/index.php; h=$(sha256sum < $d/index.php)
echo "  locale xx_XX: $($CLI core-check --install $d | cut -c1-140)"; [ "$h" = "$(sha256sum < $d/index.php)" ] && echo "  unchanged" || echo "  CHANGED"

banner "wp-config strip"
d=$H/wpold; W=$d/wp-config.php
STUB='if (isset($_GET["bak"])) { echo "<form method=post enctype=multipart/form-data><input type=file name=f></form>"; }'
for i in 1 2 3 4 5; do echo "$STUB" >> $W; done; chmod 0400 $W; chown acct3:acct3 $W; pre=$(sha256sum < $W)
echo "  check: $($CLI wpconfig-check $W | cut -c1-140)"
echo "  lint: $(php -l $W 2>&1 | head -1)  mode=$(stat -c %a $W) owner=$(stat -c %U:%G $W) bak_left=$(grep -c bak $W)"
echo "  ends: $(grep -v '^\s*$' $W | tail -1 | cut -c1-60)"
id=$(q "SELECT max(id) FROM prevent_actions WHERE kind='wpconfig_repair' AND path='$W'"); echo "  undo: $($CLI prevent-undo $id)"
[ "$pre" = "$(sha256sum < $W)" ] && echo "  backup restored to stub bytes, mode $(stat -c %a $W)" || echo "  UNDO DID NOT RESTORE"
for case in twice lintfail comment; do
  W=$H/wp$case-config/wp-config.php; mkdir -p $(dirname $W)
  case $case in
    twice) { cat $d/wp-config-sample.php; grep wp-settings $d/wp-config-sample.php; echo "$STUB"; } > $W ;;
    lintfail) sed "s#^require_once ABSPATH . 'wp-settings.php';#if (true) { require_once ABSPATH . 'wp-settings.php';#" $d/wp-config-sample.php > $W; echo '}' >> $W; echo "$STUB" >> $W ;;
    comment) { cat $d/wp-config-sample.php; echo '// trailing note'; echo '?>'; } > $W ;;
  esac
  chown acct3:acct3 $W; h=$(sha256sum < $W); echo "  $case: lint=$(php -l $W >/dev/null 2>&1 && echo ok || echo FAIL) $($CLI wpconfig-check $W | cut -c1-120)"
  [ "$h" = "$(sha256sum < $W)" ] && echo "    unchanged" || echo "    CHANGED"
done
banner "backups kept"; q "SELECT kind,status,count(*) FROM prevent_actions GROUP BY 1,2"
ls -ld $DEST/database; q "PRAGMA integrity_check"
