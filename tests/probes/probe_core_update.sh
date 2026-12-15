#!/usr/bin/env bash
# SERV-84: WordPress's own updater, on the official packages, under the live
# monitor and the core check. wp_core_update.php runs the real update_core().
#
#   bash tests/probes/probe_core_update.sh finish|cli|toolkit|stopped|local [dir with the zips]
#
# finish   7.0 to 7.2 from the "new-bundled" package, as the background updater does
# cli      the same from the full package, as WP-CLI and the dashboard's "reinstall" do
# toolkit  files copied straight over the site, nothing in wp-content/upgrade
# stopped  one core file the account cannot write: the updater stops after its first copy
# local    a German site
#
# Run it inside the docker test image with the product installed. MONITOR=off
# leaves the monitor out, to tell its effect from WordPress's own.
# Last line: PROBE-COMPLETE checks=N failed=N.
set -uo pipefail
MODE=${1:?usage: probe_core_update.sh finish|cli|toolkit|stopped|local [zips]}
Z=${2:-/opt/core}
DEST=${DEST:-/usr/local/serverscrub}; DB=$DEST/database/serverscrub.db
HERE=$(cd "$(dirname "$0")" && pwd)
U=acct7; R=/home/$U/public_html/upd; LOG=/tmp/coreupd-mon.log; M=""
N=0; BAD=0
q()  { sqlite3 -cmd '.timeout 20000' "$DB" "$1"; }
ck() { N=$((N + 1)); if [ "$2" = "$3" ]; then echo "  ok   $1"; else BAD=$((BAD + 1)); echo "  FAIL $1: got '$2', want '$3'"; fi; }
trap '[ -z "$M" ] || kill $M 2>/dev/null' EXIT
old=$Z/wordpress-7.0.zip; new=$Z/wordpress-7.2-new-bundled.zip
[ "$MODE" = local ] && { old=$Z/wordpress-7.0-de_DE.zip; new=$Z/wordpress-7.2-de_DE.zip; }
[ "$MODE" = cli ] && new=$Z/wordpress-7.2.zip
for f in "$old" "$new"; do [ -s "$f" ] || { echo "no $f"; exit 3; }; done

q "INSERT OR REPLACE INTO settings(key,value) VALUES('license_protection_ok','1'),('license_flag_at',strftime('%s','now')),('license_status','Active'),('auto_quarantine','1'),('auto_prevent','1'),('core_http_count','0')"
q "DELETE FROM threats; DELETE FROM prevent_actions; DELETE FROM core_queue; DELETE FROM core_verify"
q "DELETE FROM core_pending; DELETE FROM core_update" 2>/dev/null
rm -rf "$R" /tmp/coreupd-old; mkdir -p "$R" /tmp/coreupd-old
unzip -qo "$old" -d /tmp/coreupd-old; cp -r /tmp/coreupd-old/wordpress/. "$R/"; chown -R $U: "$R"
# This container has no network. The lists and zips wordpress.org would send are
# put in the product's cache, as after any earlier check.
python3 - "$DEST/cache/wp-core" "$old" "$new" <<'PY'
import hashlib, json, os, re, shutil, sys, zipfile
d = sys.argv[1]; os.makedirs(d, exist_ok=True)
for z in sys.argv[2:]:
    zf = zipfile.ZipFile(z); m = re.search(r'-(\d+\.\d+)(?:-([a-z]{2}_[A-Z]{2}))?', os.path.basename(z))
    v, l = m.group(1), m.group(2) or 'en_US'
    s = {n.split('/', 1)[1]: hashlib.md5(zf.read(n)).hexdigest() for n in zf.namelist() if not n.endswith('/')}
    json.dump(s, open('%s/checksums-%s-%s.json' % (d, v, l), 'w'))
    shutil.copy(z, '%s/wordpress-%s%s.zip' % (d, v, '' if l == 'en_US' else '-' + l))
json.dump(['7.0', '7.2'], open(d + '/releases.json', 'w'))
PY
[ "$MODE" = stopped ] && chown root: "$R/wp-includes/user.php"

if [ "${MONITOR:-on}" = on ]; then
    SG_ROOT=$DEST python3 $DEST/backend/daemon/monitor.py > $LOG 2>&1 & M=$!
    for i in $(seq 1 90); do grep -qE 'Engine:|polling:' $LOG && break; sleep 1; done
    sleep 3
fi
if [ "$MODE" = toolkit ]; then
    unzip -qo "$new" -d /tmp/coreupd-new; runuser -u $U -- cp -r /tmp/coreupd-new/wordpress/. "$R/"; rm -rf /tmp/coreupd-new
else
    # Seconds between unpacking and copying: time for the monitor to read the package.
    SLOW=${SLOW:-15} runuser -u $U -- php "$HERE/wp_core_update.php" "$R" "$new" 2>/tmp/coreupd.err | grep RESULT
fi
[ -z "$M" ] || { for i in $(seq 1 40); do a=$(awk '{print $14+$15}' /proc/$M/stat); sleep 3; b=$(awk '{print $14+$15}' /proc/$M/stat); [ $((b - a)) -le 2 ] && break; done; sleep 31; }
echo "  ..   the monitor queued $(q "SELECT COUNT(*) FROM core_queue") site(s); moved so far: $(q "SELECT COUNT(*) FROM threats WHERE file_path LIKE '$R/%'")"
[ -n "$M" ] || q "INSERT OR REPLACE INTO core_queue(install_path,last_write,paths) VALUES('$R',strftime('%s','now'),'[\"wp-admin/includes/update-core.php\"]')"

# The core check at 20 minutes, 61 minutes, 2 hours and 25 hours.
at() { php -r '
    require "'$DEST'/backend/config/config.php"; require "'$DEST'/backend/lib/CoreIntegrity.php";
    $n = time() + (int) $argv[1];
    if ((new ReflectionMethod("CoreIntegrity", "runDue"))->getNumberOfParameters() > 1) { echo json_encode(CoreIntegrity::runDue(300, $n)); }
    else { exec("find '$R' -newermt 1970-01-02 -exec touch -d \"-" . (int) $argv[1] . " seconds\" {} +"); Database::query("UPDATE core_queue SET last_write=last_write-?", [$argv[1]]); echo json_encode(CoreIntegrity::runDue()); }' "$1" 2>&1 | tail -1; }
ver() { grep -o "wp_version = '[^']*'" "$R/wp-includes/version.php" | cut -d"'" -f2; }
md() { md5sum < "$1" | cut -c1-32; }
newu=$(unzip -p "$new" wordpress/wp-admin/includes/update-core.php | md5sum | cut -c1-32)
for t in 1200 3700 7200 90100; do
    echo "  ..   +$t s: $(at $t)"
    ck "after $t s the new update-core.php is in place" "$(md "$R/wp-admin/includes/update-core.php")" "$newu"
    [ "$MODE" = stopped ] && { case $t in 1200) w=0 ;; 90100) w=2 ;; *) w=1 ;; esac; ck "reports of an unfinished update after $t s" "$(q "SELECT COUNT(*) FROM prevent_actions WHERE kind='core_mixed'")" $w; }
done
ck 'restored files'    "$(q "SELECT COUNT(*) FROM prevent_actions WHERE kind='core_restore'")" 0
ck 'files moved'       "$(q "SELECT COUNT(*) FROM threats WHERE file_path LIKE '$R/%'")" 0
if [ "$MODE" = stopped ]; then
    ck 'the site is still 7.0' "$(ver)" 7.0
    q "SELECT detail FROM prevent_actions WHERE kind='core_mixed' LIMIT 1" | sed 's/^/  ..   /'
else
    ck 'the site is 7.2' "$(ver)" 7.2
    rm -rf /tmp/coreupd-new; unzip -qo "$new" -d /tmp/coreupd-new
    ck 'core files that are not the new release' "$(cd /tmp/coreupd-new/wordpress && find . -type f ! -path './wp-content/*' -exec cmp -s {} "$R/{}" \; -o -type f ! -path './wp-content/*' -print | wc -l)" 0
    echo "  ..   full check: $(php $DEST/backend/cli/serverscrub.php core-check --install "$R" | cut -c1-60)"
fi
echo "PROBE-COMPLETE mode=$MODE checks=$N failed=$BAD"
[ "$BAD" = 0 ]
