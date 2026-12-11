#!/bin/bash
# Elementor release gate (SERV-43, user requirement): the Elementor versions
# production runs must draw ZERO findings from ANY rule, in the live monitor
# (install each, update between them) and in a full scan of each.
#
#   PART=sweep|monitor|scan  CACHE=/corpus/r5/zips  bash shd_elementor_gate.sh
#
#   sweep    every file of every version through monitor.scan() (the daemon's
#            exact verdict, its excludes included) and Heuristics::evaluate()
#            at a realistic path. Fast and exhaustive.
#   monitor  candidate installed, monitor running with auto_quarantine=1 and
#            the default policy; a fresh install of each version (move_dir),
#            then the update chain oldest -> newest the way WP_Upgrader does it
#            (old directory removed, new one copied in file by file). R2(a)
#            fixture last, as the positive control. PROFILE (default
#            thorough) only changes the rate, not the verdicts.
#   scan     no ClamAV; for each version a clean account holding only that
#            Elementor, full CLI scan, every finding listed.
set -uo pipefail
PART="${PART:-sweep}"
VERSIONS="${VERSIONS:-3.25.11 3.34.0 4.1.1 4.1.4 4.2.0 4.2.2 4.2.3 4.3.2 4.4.2}"
SRC=/opt/serverscrub-src; DEST=/usr/local/serverscrub; DB="$DEST/database/serverscrub.db"
CACHE="${CACHE:-/corpus/r5/zips}"
ASIDE=$(mktemp -d /tmp/aside.XXXX)
aside() { for p in "$@"; do [ -e "$p" ] && mv "$p" "$(mktemp -d "$ASIDE/x.XXXX")/"; done; return 0; }

for v in $VERSIONS; do
    z="$CACHE/elementor.$v.zip"
    [ -s "$z" ] || { curl -fsSL -o "$z.part" "https://downloads.wordpress.org/plugin/elementor.$v.zip" && mv "$z.part" "$z"; } \
        || echo "DOWNLOAD FAILED elementor $v"
done

/usr/local/bin/seed-cpanel.sh 8 >/dev/null 2>&1; /usr/local/bin/seed-logs.sh >/dev/null 2>&1 || true
install_candidate() {
    ( cd "$SRC" && bash install.sh --mode standalone --admin-user admin --admin-pass dockertest-not-a-real-password ) >/tmp/install.log 2>&1
    echo "install candidate exit $? (flow check: $(grep -c storedPayloadToFile $DEST/backend/lib/Heuristics.php))"
}
no_clam() {
    local a; a=$(mktemp -d)
    for b in /usr/local/cpanel/3rdparty/bin/clamscan /usr/local/cpanel/3rdparty/bin/clamdscan \
             /usr/bin/clamscan /usr/bin/clamdscan /usr/local/bin/clamscan /usr/local/bin/clamdscan; do
        [ -e $b ] && mv $b $a/
    done
    echo "clamscanBin(): $(php -r 'require "'$DEST'/backend/config/config.php"; foreach (["Database","Logger","Heuristics","Scanner"] as $c) require_once SG_ROOT."/backend/lib/$c.php"; var_export(Scanner::clamscanBin());' 2>&1 | tail -1)"
}

case "$PART" in
sweep)
    W=$(mktemp -d)
    cat > $W/m.py <<'PY'
import importlib.util, os, sys, tempfile
os.environ.setdefault('SG_ROOT', tempfile.mkdtemp())
s = importlib.util.spec_from_file_location('m', sys.argv[1] + '/backend/daemon/monitor.py')
m = importlib.util.module_from_spec(s); s.loader.exec_module(m)
root = sys.argv[2]; n = 0; hits = []
for d, ds, fs in os.walk(root):
    for f in fs:
        p = os.path.join(d, f)
        if not m.interesting(p): continue
        n += 1
        r = m.scan(p)
        if r: hits.append((r, p))
print('  monitor.scan(): %d files inspected, %d findings' % (n, len(hits)))
for r, p in hits: print('    MONITOR %s %s  %s' % (r[0], r[1], p.split('/plugins/', 1)[1]))
PY
    cat > $W/s.php <<'PHP'
<?php
require $argv[1] . '/backend/lib/Heuristics.php';
$n = 0; $hits = [];
$it = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($argv[2], FilesystemIterator::SKIP_DOTS));
foreach ($it as $f) {
    $f = (string)$f; $n++;
    $r = Heuristics::evaluate($f, (string)file_get_contents($f));
    if ($r) $hits[] = sprintf("    SCANNER-HEUR %s %s%s  %s", $r['name'], $r['severity'],
        $r['also'] ? ' also=' . implode(',', $r['also']) : '', explode('/plugins/', $f, 2)[1]);
}
printf("  Heuristics::evaluate(): %d files, %d findings\n%s", $n, count($hits), $hits ? implode("\n", $hits) . "\n" : '');
PHP
    for v in $VERSIONS; do
        echo "== elementor $v"
        R=/home/acctE/public_html/wp-content/plugins; aside /home/acctE; mkdir -p $R
        unzip -qo "$CACHE/elementor.$v.zip" -d $R || { echo "  NO ZIP"; continue; }
        echo "  files: $(find $R -type f | wc -l), php: $(find $R -name '*.php' | wc -l)"
        python3 $W/m.py "$SRC" $R/elementor
        php $W/s.php "$SRC" $R/elementor
    done
    ;;
monitor)
    install_candidate
    ACCT=acct3; WP=/home/$ACCT/public_html; P=$WP/wp-content/plugins; U=$WP/wp-content/upgrade; LOG=/tmp/monitor.log
    sqlite3 "$DB" "INSERT OR REPLACE INTO settings(key,value) VALUES
      ('license_protection_ok','1'),('license_flag_at',strftime('%s','now')),('license_status','Active'),
      ('scan_paths','$WP'),('auto_quarantine','1'),('rt_profile','${PROFILE:-thorough}');"
    sqlite3 "$DB" "DELETE FROM threats;"
    SG_ROOT=$DEST python3 $DEST/backend/daemon/monitor.py > $LOG 2>&1 & MPID=$!
    for i in $(seq 1 60); do grep -q 'Engine:' $LOG && break; sleep 1; done; sleep 3
    grep -E 'profile=|Engine' $LOG
    mkdir -p $P $U
    stage() { aside "$U/el-tmp"; mkdir -p "$U/el-tmp"; unzip -qo "$CACHE/elementor.$1.zip" -d "$U/el-tmp"; }
    marker() { # a harmless file whose detection order tells us the queue has drained up to here
        echo "<?php // marker $1" > $WP/wp-content/mu-plugins/zz-marker-$1.php; }
    T0=$(date +%s); mkdir -p $WP/wp-content/mu-plugins
    for v in $VERSIONS; do
        stage $v; aside "$P/elementor"; mv "$U/el-tmp/elementor" "$P/elementor"; echo "  fresh install $v (move_dir)"; sleep 20
    done
    first=1; prev=""
    for v in $VERSIONS; do
        stage $v
        if [ $first = 1 ]; then aside "$P/elementor"; mv "$U/el-tmp/elementor" "$P/elementor"; echo "  chain start $v"; first=0
        else aside "$P/elementor"; mkdir -p "$P/elementor"; cp -r "$U/el-tmp/elementor/." "$P/elementor/"; echo "  update $prev -> $v (copy_dir)"; fi
        prev=$v; sleep 20
    done
    echo "  operations took $(( $(date +%s) - T0 ))s"
    cp $SRC/tests/fixtures/self-healing-dropper/a-db-dropin.txt $WP/wp-content/mu-plugins/shakaal-r2a.php
    T1=$(date +%s)
    for i in $(seq 1 2400); do
        [ "$(sqlite3 "$DB" "SELECT COUNT(*) FROM threats WHERE file_path LIKE '%shakaal-r2a.php'")" -gt 0 ] && break; sleep 1
    done
    echo "  positive control detected after $(( $(date +%s) - T1 ))s"; sleep 15
    kill $MPID; wait $MPID 2>/dev/null
    echo "-- threats (all rules):"
    sqlite3 "$DB" "SELECT threat_name, severity, action_taken, replace(file_path,'$WP/','') FROM threats ORDER BY id"
    echo "-- elementor findings: $(sqlite3 "$DB" "SELECT COUNT(*) FROM threats WHERE file_path LIKE '%/plugins/elementor/%'")"
    last=${VERSIONS##* }; REF=$(mktemp -d); unzip -qo "$CACHE/elementor.$last.zip" -d $REF
    miss=0; diffc=0
    while IFS= read -r f; do
        rel=${f#$REF/}
        if [ ! -f "$P/$rel" ]; then miss=$((miss+1)); echo "  MISSING $rel"; elif ! cmp -s "$f" "$P/$rel"; then diffc=$((diffc+1)); fi
    done < <(find $REF -type f)
    echo "-- elementor $last on disk vs zip: $(find $REF -type f | wc -l) files, missing=$miss, changed=$diffc"
    echo "-- monitor errors:"; grep -E 'ERROR|Traceback|overflow|dropped|full' $LOG | head -10 || true
    ;;
scan)
    install_candidate; no_clam
    ACCT=acct4; P=/home/$ACCT/public_html/wp-content/plugins
    for v in $VERSIONS; do
        aside "$P/elementor"; mkdir -p $P; unzip -qo "$CACHE/elementor.$v.zip" -d $P
        sqlite3 "$DB" "DELETE FROM threats;"
        php $DEST/backend/cli/serverscrub.php scan /home/$ACCT --full >/dev/null
        job=$(sqlite3 "$DB" "SELECT MAX(id) FROM scan_jobs")
        for i in $(seq 1 900); do [ "$(sqlite3 "$DB" "SELECT status FROM scan_jobs WHERE id=$job")" != running ] && break; sleep 1; done
        echo "== elementor $v: job $job $(sqlite3 "$DB" "SELECT status||' files='||files_scanned||' threats='||threats_found FROM scan_jobs WHERE id=$job")"
        sqlite3 "$DB" "SELECT '    '||threat_name||' '||severity||'  '||replace(file_path,'$P/','') FROM threats WHERE scan_job_id=$job"
    done
    echo "learned store after all scans:"; python3 -c "import json;d=json.load(open('$DEST/database/learned-signatures.json'));r=d if isinstance(d,list) else d.get('signatures',d.get('rows',[]));print('  entries:',len(r))" 2>/dev/null || echo "  none"
    ;;
esac
