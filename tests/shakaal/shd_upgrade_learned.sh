#!/bin/bash
# SERV-43: does the upgrade carry v4.39.2's false positives forward through
# the learned-signature store?
#
# Every critical finding is fingerprinted (LearnedSignatures::learn) before the
# threat policy runs. So a server where v4.39.2 flagged Elementor/WooCommerce/
# Wordfence has learned hashes, variants and IOC hosts from legitimate plugin
# files. This installs 4.39.2 with no ClamAV, scans an account holding the
# plugins (it learns), upgrades to the candidate over it, and scans again.
#
#   CACHE=/corpus/r5/zips bash shd_upgrade_learned.sh
set -uo pipefail
SRC=/opt/serverscrub-src
DEST=/usr/local/serverscrub
DB="$DEST/database/serverscrub.db"
LEARNED="$DEST/database/learned-signatures.json"
CACHE="${CACHE:-/corpus/r5/zips}"
ACCT=acct5
WP=/home/$ACCT/public_html
P=$WP/wp-content/plugins

/usr/local/bin/seed-cpanel.sh 8 >/dev/null 2>&1
/usr/local/bin/seed-logs.sh >/dev/null 2>&1 || true
BASEDIR=$(mktemp -d); unzip -q "$SRC/dist/serverscrub-4.39.2.zip" -d "$BASEDIR"
( cd "$BASEDIR/serverscrub" && bash install.sh --mode standalone --admin-user admin --admin-pass dockertest-not-a-real-password ) > /tmp/i1.log 2>&1
echo "baseline install exit $?"
# install.sh package-installs ClamAV when it finds no clamscan, so ClamAV is
# taken away AFTER every install, and checked before every scan.
no_clam() {
    local a; a=$(mktemp -d)
    for b in /usr/local/cpanel/3rdparty/bin/clamscan /usr/local/cpanel/3rdparty/bin/clamdscan \
             /usr/bin/clamscan /usr/bin/clamdscan /usr/local/bin/clamscan /usr/local/bin/clamdscan; do
        [ -e $b ] && mv $b $a/
    done
    echo "  clamscanBin(): $(php -r 'require "'$DEST'/backend/config/config.php"; foreach (["Database","Logger","Heuristics","Scanner"] as $c) require_once SG_ROOT."/backend/lib/$c.php"; var_export(Scanner::clamscanBin());' 2>&1 | tail -1)"
}
no_clam
mkdir -p $P
for pv in elementor.4.4.2 woocommerce.11.3.1 wordfence.9.2.0; do unzip -qo "$CACHE/$pv.zip" -d $P; done

scan() {
    php $DEST/backend/cli/serverscrub.php scan /home/$ACCT --full >/dev/null
    local job; job=$(sqlite3 "$DB" "SELECT MAX(id) FROM scan_jobs")
    for i in $(seq 1 900); do [ "$(sqlite3 "$DB" "SELECT status FROM scan_jobs WHERE id=$job")" != running ] && break; sleep 1; done
    echo "  job $job ($(cat $DEST/VERSION), Heuristics has flow check: $(grep -c storedPayloadToFile $DEST/backend/lib/Heuristics.php))"
    sqlite3 "$DB" "SELECT '    '||threat_name, severity, COUNT(*) FROM threats WHERE scan_job_id=$job GROUP BY 1,2 ORDER BY 3 DESC"
}
summarize_learned() {
    python3 - "$LEARNED" <<'PY'
import json, sys, collections
try: d = json.load(open(sys.argv[1]))
except Exception as e: print('  learned store: unreadable or absent (%s)' % e); sys.exit()
rows = d if isinstance(d, list) else d.get('signatures', d.get('rows', []))
c = collections.Counter((r.get('kind', r.get('type', '?')), r.get('from', '?')) for r in rows)
print('  learned entries: %d' % len(rows))
for (k, f), n in sorted(c.items()): print('    %-8s from %-40s %d' % (k, f, n))
iocs = sorted(set(str(r.get('host', r.get('value', ''))) for r in rows if r.get('kind', r.get('type')) == 'ioc'))
if iocs: print('    ioc hosts: %s' % ', '.join(iocs[:10]))
PY
}

echo "== scan on 4.39.2"; scan; summarize_learned
# Put the plugin files back as the zip has them, in case policy moved any.
for pv in elementor.4.4.2 woocommerce.11.3.1 wordfence.9.2.0; do unzip -qo "$CACHE/$pv.zip" -d $P; done

echo "== upgrade to candidate"
( cd "$SRC" && bash install.sh --mode standalone ) > /tmp/i2.log 2>&1
echo "upgrade exit $? ; [FAIL] lines: $(grep -c '\[FAIL\]' /tmp/i2.log)"
summarize_learned
no_clam
echo "== scan on candidate, same files"; scan
echo "  rows from learned fingerprints taken from self_healing_dropper:"
sqlite3 "$DB" "SELECT '    '||threat_name||'  '||replace(file_path,'$P/','') FROM threats WHERE scan_job_id=(SELECT MAX(id) FROM scan_jobs) AND threat_name LIKE 'SG.Learned.%self_healing_dropper%'"
echo "== does the candidate's own evaluate() fire on them? (expected: no)"
php -r 'require "'$DEST'/backend/lib/Heuristics.php"; $n=0; foreach (["elementor/core/files/uploads-manager.php","wordfence/lib/wfConfig.php","woocommerce/includes/emails/class-wc-email.php"] as $f) { $r = Heuristics::evaluate("'$P'/$f", file_get_contents("'$P'/$f")); echo "  $f: ", $r ? $r["name"] : "none", "\n"; }'
