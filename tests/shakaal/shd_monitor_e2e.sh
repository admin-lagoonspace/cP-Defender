#!/bin/bash
# SERV-43 acceptance 6: the real-time monitor, running, while plugins are
# installed and updated the way WordPress's upgrader does it.
#
#   WHICH=candidate|baseline  bash shd_monitor_e2e.sh
#
# candidate = the mounted tree; baseline = dist/serverscrub-4.39.2.zip. The
# baseline run is the positive control: if v4.39.2 does not take Elementor
# files here, this harness cannot see the bug and its "0" on the candidate
# means nothing.
#
# WordPress itself is not running (no wp-cli, no PHP-FPM site). An install is
# simulated as WP_Upgrader does it with the direct filesystem: unzip into
# wp-content/upgrade/<tmp>/, then either rename into plugins/ (move_dir, WP
# 6.2+) or copy file by file (copy_dir, the fallback, and what an update over
# a deleted destination does). Both are exercised.
#
# Needs the network (wordpress.org zips; pip for inotify_simple via install.sh).
set -uo pipefail
WHICH="${WHICH:-candidate}"
SRC=/opt/serverscrub-src
DEST=/usr/local/serverscrub
DB="$DEST/database/serverscrub.db"
CACHE="${CACHE:-/corpus/e2e}"
ACCT=acct3
WP=/home/$ACCT/public_html
LOG=/tmp/monitor.log

banner() { echo; echo "==== $* ===="; }
# Nothing is deleted: what WordPress would delete is moved out of the watched
# tree, which the monitor sees the same way (neither event triggers a scan).
ASIDE=$(mktemp -d /tmp/aside.XXXX)
aside() { for p in "$@"; do [ -e "$p" ] && mv "$p" "$(mktemp -d "$ASIDE/x.XXXX")/"; done; return 0; }

/usr/local/bin/seed-cpanel.sh 8 >/dev/null 2>&1
/usr/local/bin/seed-logs.sh >/dev/null 2>&1 || true
banner "install $WHICH"
if [ "$WHICH" = baseline ]; then
    BASEDIR=$(mktemp -d) && unzip -q "$SRC/dist/serverscrub-4.39.2.zip" -d "$BASEDIR"
    ( cd "$BASEDIR/serverscrub" && bash install.sh --mode standalone --admin-user admin --admin-pass dockertest-not-a-real-password ) > /tmp/install.log 2>&1
else
    ( cd "$SRC" && bash install.sh --mode standalone --admin-user admin --admin-pass dockertest-not-a-real-password ) > /tmp/install.log 2>&1
fi
echo "install exit $? ; version $(cat $DEST/VERSION)"
grep -i inotify_simple /tmp/install.log | head -2
python3 -c 'import inotify_simple' 2>/dev/null && echo "inotify_simple: present" || echo "inotify_simple: MISSING (polling engine)"

# Fetch packages first, so download time is not monitor time.
mkdir -p "$CACHE"
get() { local z="$CACHE/$1.$2.zip"; [ -s "$z" ] || { curl -fsSL -o "$z.part" "https://downloads.wordpress.org/plugin/$1.$2.zip" && mv "$z.part" "$z"; } || return 1; }
OLD_WOO=10.0.0; OLD_WF=8.0.0; OLD_WPF=1.9.0; OLD_JP=14.0; OLD_YO=24.0
for pv in elementor:4.4.2 elementor:3.25.11 woocommerce:11.3.1 woocommerce:$OLD_WOO wordfence:9.2.0 wordfence:$OLD_WF \
          wpforms-lite:2.0.5.3 wpforms-lite:$OLD_WPF jetpack:16.4 jetpack:$OLD_JP wordpress-seo:29.0 wordpress-seo:$OLD_YO; do
    get "${pv%%:*}" "${pv##*:}" || echo "DOWNLOAD FAILED $pv"
done
ls "$CACHE"

# A licence the monitor accepts, a narrow watch path, and nothing else changed:
# the threat policy stays at its defaults (critical = delete), as on a server.
sqlite3 "$DB" "INSERT OR REPLACE INTO settings(key,value) VALUES
  ('license_protection_ok','1'),('license_flag_at',strftime('%s','now')),('license_status','Active'),
  ('scan_paths','$WP');"
sqlite3 "$DB" "DELETE FROM threats;"
# AUTOQ=1: auto_quarantine on, as a server that contains threats runs. The
# install default is off, and then every finding is LEFT IN PLACE.
[ "${AUTOQ:-0}" = 1 ] && sqlite3 "$DB" "INSERT OR REPLACE INTO settings(key,value) VALUES ('auto_quarantine','1');"
echo "auto_quarantine=$(sqlite3 "$DB" "SELECT value FROM settings WHERE key='auto_quarantine'")"
echo "policy_high_action=$(sqlite3 "$DB" "SELECT value FROM settings WHERE key='policy_high_action'")"

banner "start monitor"
SG_ROOT=$DEST python3 $DEST/backend/daemon/monitor.py > $LOG 2>&1 &
MPID=$!
for i in $(seq 1 60); do grep -qE 'Engine:|polling:' $LOG && break; sleep 1; done
sleep 5
grep -E 'starting v|Engine|profile=|Watch paths' $LOG

U=$WP/wp-content/upgrade; P=$WP/wp-content/plugins
mkdir -p $U $P
stage() { aside "$U/$1-tmp"; mkdir -p "$U/$1-tmp"; unzip -qo "$CACHE/$1.$2.zip" -d "$U/$1-tmp"; }
install_move() { stage $1 $2 && aside "$P/$1" && mv "$U/$1-tmp/$1" "$P/$1" && aside "$U/$1-tmp"; echo "  $1 $2 installed (move_dir)"; }
install_copy() { stage $1 $2 && aside "$P/$1" && mkdir -p "$P/$1" && cp -r "$U/$1-tmp/$1/." "$P/$1/" && aside "$U/$1-tmp"; echo "  $1 $2 installed (copy_dir)"; }
update_over() { stage $1 $2 && cp -r "$U/$1-tmp/$1/." "$P/$1/" && aside "$U/$1-tmp"; echo "  $1 -> $2 updated (copy over existing files)"; }
settle() { # wait until the monitor's log has been quiet for $1 seconds
    local q=0 last; last=$(stat -c %s $LOG)
    while [ $q -lt $1 ]; do sleep 2; local now; now=$(stat -c %s $LOG); if [ "$now" = "$last" ]; then q=$((q+2)); else q=0; last=$now; fi; done; }

banner "plugin operations"
T0=$(date +%s)
install_move elementor 4.4.2;            settle 10
aside "$P/elementor"; install_copy elementor 3.25.11; settle 10
update_over elementor 4.4.2;             settle 10
stage elementor 4.4.2; aside "$P/elementor"; mv "$U/elementor-tmp/elementor" "$P/elementor"; echo "  elementor 4.4.2 re-installed over deleted destination (WP update, move_dir)"; settle 10
for s in woocommerce:$OLD_WOO:11.3.1 wordfence:$OLD_WF:9.2.0 wpforms-lite:$OLD_WPF:2.0.5.3 jetpack:$OLD_JP:16.4 wordpress-seo:$OLD_YO:29.0; do
    IFS=: read slug old new <<< "$s"
    if [ -s "$CACHE/$slug.$old.zip" ]; then install_copy $slug $old; settle 10; update_over $slug $new; else install_copy $slug $new; fi
    settle 10
done
echo "plugin operations took $(( $(date +%s) - T0 ))s"

banner "R2(a) fixture into mu-plugins (positive control)"
mkdir -p $WP/wp-content/mu-plugins
cp $SRC/tests/fixtures/self-healing-dropper/a-db-dropin.txt $WP/wp-content/mu-plugins/shakaal-r2a.php
# The monitor is rate-limited (balanced: 25 files/s) and works its queue in
# order, so the fixture is seen only after every plugin file before it. Wait
# for it, up to 30 minutes, rather than for a fixed time.
T1=$(date +%s)
for i in $(seq 1 1800); do
    n=$(sqlite3 "$DB" "SELECT COUNT(*) FROM threats WHERE file_path LIKE '%shakaal-r2a.php'")
    [ "$n" -gt 0 ] && break; sleep 1
done
echo "fixture detected after $(( $(date +%s) - T1 ))s (rows: $n)"
settle 10
echo "-- fixture: $( [ -f $WP/wp-content/mu-plugins/shakaal-r2a.php ] && echo 'still in place' || echo 'gone from mu-plugins')"
kill $MPID 2>/dev/null; wait $MPID 2>/dev/null

banner "RESULTS ($WHICH, v$(cat $DEST/VERSION))"
echo "-- threats by rule:"
sqlite3 "$DB" "SELECT threat_name, severity, COUNT(*) FROM threats GROUP BY 1,2 ORDER BY 3 DESC;"
echo "-- self_healing_dropper rows:"
sqlite3 "$DB" "SELECT id, threat_name, status, action_taken, replace(file_path,'$WP/','') FROM threats WHERE threat_name LIKE '%self_healing_dropper%';"
echo "-- all threat rows under plugins/:"
sqlite3 "$DB" "SELECT threat_name, action_taken, replace(file_path,'$WP/','') FROM threats WHERE file_path LIKE '%/wp-content/plugins/%';"
QD=$(sqlite3 "$DB" "SELECT value FROM settings WHERE key='quarantine_dir'"); QD=${QD:-$DEST/quarantine}
echo "-- quarantine dir $QD: $(find "$QD" -type f 2>/dev/null | wc -l) files"; find "$QD" -type f 2>/dev/null | head -20
echo "-- key files present and byte-identical to the 4.4.2 / current zips:"
mkdir -p /tmp/ref
for pv in elementor.4.4.2 woocommerce.11.3.1 wordfence.9.2.0; do unzip -qo "$CACHE/$pv.zip" -d /tmp/ref; done
for f in elementor/core/files/uploads-manager.php elementor/includes/template-library/sources/local.php \
         woocommerce/includes/admin/class-wc-admin-settings.php woocommerce/includes/emails/class-wc-email.php \
         wordfence/lib/wfConfig.php wordfence/lib/wfUtils.php wordfence/waf/bootstrap.php wordfence/lib/wordfenceClass.php; do
    if [ ! -f "$P/$f" ]; then echo "  MISSING  $f"; elif cmp -s "$P/$f" "/tmp/ref/$f"; then echo "  present  $f"; else echo "  CHANGED  $f"; fi
done
echo "-- whole-plugin file counts vs zip (missing files):"
for slug in elementor woocommerce wordfence wpforms-lite jetpack wordpress-seo; do
    ref=$(unzip -Z1 "$(ls $CACHE/$slug.*.zip | sort -V | tail -1)" | grep -v '/$' | wc -l)
    have=$(find "$P/$slug" -type f | wc -l)
    echo "  $slug: zip=$ref on-disk=$have"
done
echo "-- monitor log: THREAT / error lines"
grep -E 'THREAT|Policy applied|ERROR|Traceback' $LOG | sed "s#$WP/##" | head -40
echo "-- monitor log: policy actions"; grep -E 'Policy applied|Learned|quarantin' $LOG | sed "s#$WP/##" | cut -c1-200 | head -30 || true
