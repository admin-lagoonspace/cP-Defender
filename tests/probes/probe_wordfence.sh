#!/usr/bin/env bash
# SERV-85: a genuine Wordfence rewriting its own data files under the live
# monitor, beside files that must still be found.
#
#   bash tests/probes/probe_wordfence.sh <folder with an unpacked wordfence/>
#
# Wordfence's firewall runs for real (its auto_prepend bootstrap, under PHP's own
# web server); no WordPress and no network. Run it inside the docker test image
# with the product installed. Last line: PROBE-COMPLETE checks=N failed=N.
set -uo pipefail
WF=${1:?usage: probe_wordfence.sh <folder with wordfence/>}
DEST=${DEST:-/usr/local/serverscrub}; DB=$DEST/database/serverscrub.db; LEARNED=$DEST/database/learned-signatures.json
U=acct7; W=/home/$U/public_html/wfs; L=$W/wp-content/wflogs; LOG=/tmp/wf-mon.log; M=""; S=""
N=0; BAD=0
q()  { sqlite3 -cmd '.timeout 20000' "$DB" "$1"; }
ck() { N=$((N + 1)); if [ "$2" = "$3" ]; then echo "  ok   $1"; else BAD=$((BAD + 1)); echo "  FAIL $1: got '$2', want '$3'"; fi; }
trap 'kill $M $S 2>/dev/null' EXIT
[ -f "$WF/wordfence/waf/bootstrap.php" ] || { echo "no wordfence in $WF"; exit 3; }
q "INSERT OR REPLACE INTO settings(key,value) VALUES('license_protection_ok','1'),('license_flag_at',strftime('%s','now')),('license_status','Active'),('auto_quarantine','1'),('auto_prevent','1'),('policy_high_action','quarantine'),('policy_medium_action','quarantine')"
q "DELETE FROM threats; DELETE FROM security_events"; rm -f "$LEARNED"
rm -rf "$W"; mkdir -p "$W/wp-content/plugins" "$W/gallery"; cp -r "$WF/wordfence" "$W/wp-content/plugins/"
cat > "$W/wordfence-waf.php" <<'P'
<?php
if (file_exists(__DIR__.'/wp-content/plugins/wordfence/waf/bootstrap.php')) {
	define("WFWAF_LOG_PATH", __DIR__.'/wp-content/wflogs/');
	include_once __DIR__.'/wp-content/plugins/wordfence/waf/bootstrap.php';
}
P
# Every storage file is written, with runs of 500 and more base64 and hex characters.
cat > "$W/index.php" <<'P'
<?php
$s = wfWAF::getInstance()->getStorageEngine();
$n = (int) ($_GET['n'] ?? 0);
foreach (['', 'livewaf', 'synced', 'transient'] as $c) {
    $s->setConfig('zz', "'" . base64_encode(str_repeat(hash('sha256', "$n$c", true), 24)) . "'", $c);
    $s->setConfig('zh', hash('sha512', "$n$c") . hash('sha512', "a$n$c"), $c);
    $s->setConfig('zr', '<?php ev' . 'al(base64_' . 'decode($_POST["x"]));', $c);
}
echo 'WAF ', get_class($s), ' ', substr((string) $s->getConfig('zh', '', 'transient'), 0, 8), "\n";
P
chown -R $U: "$W"
SG_ROOT=$DEST python3 "$DEST/backend/daemon/monitor.py" > $LOG 2>&1 & M=$!
for i in $(seq 1 90); do grep -qE 'Engine:|polling:' $LOG && break; sleep 1; done; sleep 3
runuser -u $U -- php -d auto_prepend_file="$W/wordfence-waf.php" -S 127.0.0.1:8099 -t "$W" > /tmp/wfsrv.log 2>&1 & S=$!
sleep 1
ok=0
for i in $(seq 1 ${CYCLES:-10}); do
    h=$(php -r 'echo substr(hash("sha512", $argv[1] . "transient"), 0, 8);' $i)
    curl -s -m 20 -d 'x=<?php eval(base64_decode($_POST[1]));' "http://127.0.0.1:8099/?n=$i&f=../../../../etc/passwd&u=1%20UNION%20SELECT%201,2--" | grep -q "WAF wfWAFStorageFile $h" && ok=$((ok + 1))
    sleep 4
done
ck 'cycles in which the firewall loaded and read back what it wrote' "$ok" "${CYCLES:-10}"
ls "$L" | sed 's/^/  ..   wflogs: /'
ck 'findings on Wordfence data files' "$(q "SELECT COUNT(*) FROM threats WHERE file_path LIKE '$L/%'")" 0
ck 'fingerprints learned' "$(python3 -c "import json,os;f='$LEARNED';print(len(json.load(open(f))) if os.path.exists(f) else 0)")" 0

# ── The other side. Inert: the shell is never requested. ───────────────────
B=$(head -c 900 /dev/zero | tr '\0' 'Q')
put() { printf '%s' "$2" > "$1.tmp"; chown $U: "$1.tmp"; mv "$1.tmp" "$1"; }
for i in 1 2 3 4 5; do
    put "$W/gallery/weak.php" "<?php \$x$i = '$B';"
    put "$W/gallery/shell.php" "<?php /* $i */ \$x = '$B'; \$_GE""T['a'](\$_PO""ST['b']);"
    sleep 6
done
ck 'a file that is only encoded, written 5 times: quarantined' "$(q "SELECT COUNT(*) FROM threats WHERE file_path='$W/gallery/weak.php' AND status='quarantined'")" 2
ck 'and then left in place' "$(test -f "$W/gallery/weak.php" && echo yes)" yes
ck 'never critical, never recurring' "$(q "SELECT COUNT(*) FROM threats WHERE file_path='$W/gallery/weak.php' AND (severity='critical' OR threat_name LIKE '%recurring%')")" 0
ck 'alerts about it' "$(q "SELECT COUNT(*) FROM security_events WHERE type='weak_file_returns'")" 1
ck 'a shell written back 5 times: removed each time' "$(q "SELECT COUNT(*) FROM threats WHERE file_path='$W/gallery/shell.php' AND status IN ('quarantined','deleted')"),$(test -f "$W/gallery/shell.php" && echo there)" 5,
ck 'critical and recurring, once in the name' "$(q "SELECT COUNT(*) FROM threats WHERE file_path='$W/gallery/shell.php' AND severity='critical' AND threat_name LIKE '%.recurring' AND threat_name NOT LIKE '%.recurring.recurring'")" 4
ck 'learned from' "$(grep -c 'c99_shell' "$LEARNED" 2>/dev/null | sed 's/^[1-9].*/yes/')" yes
ck 'nothing learned from the weak one' "$(grep -c 'long_b64\|hex_str' "$LEARNED" 2>/dev/null)" 0
kill $S 2>/dev/null; S=""

# ── A scan of the same site ─────────────────────────────────────────────────
php "$DEST/backend/cli/serverscrub.php" scan "$W" > /tmp/wfscan.log 2>&1
for i in $(seq 1 60); do st=$(q "SELECT status FROM scan_jobs ORDER BY id DESC LIMIT 1"); case $st in running|queued|pending) sleep 2 ;; *) break ;; esac; done
ck 'the scan finished' "$st" done
q "SELECT '  ..   files read: ' || files_scanned || ' ' || COALESCE(stop_reason,'') FROM scan_jobs ORDER BY id DESC LIMIT 1"
ck 'a scan: findings on Wordfence data files' "$(q "SELECT COUNT(*) FROM threats WHERE file_path LIKE '$L/%'")" 0
ck 'a scan: findings on the Wordfence plugin' "$(q "SELECT COUNT(*) FROM threats WHERE file_path LIKE '$W/wp-content/plugins/%'")" 0
q "SELECT threat_name || ' ' || status || ' ' || file_path FROM threats WHERE file_path NOT LIKE '$W/gallery/%'" | head -5 | sed 's/^/  ..   /'
echo "PROBE-COMPLETE checks=$N failed=$BAD"
[ "$BAD" = 0 ]
