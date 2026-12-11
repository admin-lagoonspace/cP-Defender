#!/bin/bash
# SERV-43 round 2: can RuleWithdrawal close a REAL threat, or forget a real
# loader's fingerprint, at upgrade?
#
#   UPATH=full|register  CACHE=/corpus/r5/zips  bash shd_withdraw_adv.sh
#
# On 4.39.2 with no ClamAV (heuristics decide, auto-quarantine off = install
# default, so findings stay in place), an account holds:
#   - Elementor 4.4.2, WooCommerce 11.3.1, Wordfence 9.2.0 (the known FPs)
#   - loaders v4.39.2 catches: a-db-dropin (round 2 catches too), and three
#     round 2 does not: r06 wp-config re-injection, r03 var_export eval, r11
#     PHP 8 attribute on one line
#   - one loader file changed after it was caught (changed-file row)
#   - an operator-taught row on a known-FP file
# then upgrades to the candidate by UPATH:
#   full      install.sh --mode standalone from the source tree
#   register  code copied over the install dir + install.sh --register-only
#             (what update.sh does), checking the order against contain-active
set -uo pipefail
UPATH="${UPATH:-full}"
SRC=/opt/serverscrub-src; DEST=/usr/local/serverscrub; DB="$DEST/database/serverscrub.db"
CLI="$DEST/backend/cli/serverscrub.php"; CACHE="${CACHE:-/corpus/r5/zips}"
ACCT=acct6; WP=/home/$ACCT/public_html; P=$WP/wp-content/plugins; MU=$WP/wp-content/mu-plugins
R2=$SRC/tests/shakaal/shd-r2; FX=$SRC/tests/fixtures/self-healing-dropper

/usr/local/bin/seed-cpanel.sh 8 >/dev/null 2>&1; /usr/local/bin/seed-logs.sh >/dev/null 2>&1 || true
no_clam() {
    local a; a=$(mktemp -d)
    for b in /usr/local/cpanel/3rdparty/bin/clamscan /usr/local/cpanel/3rdparty/bin/clamdscan \
             /usr/bin/clamscan /usr/bin/clamdscan /usr/local/bin/clamscan /usr/local/bin/clamdscan; do
        [ -e $b ] && mv $b $a/
    done
}
scan() {
    php $CLI scan /home/$ACCT --full >/dev/null
    local job; job=$(sqlite3 "$DB" "SELECT MAX(id) FROM scan_jobs")
    for i in $(seq 1 900); do [ "$(sqlite3 "$DB" "SELECT status FROM scan_jobs WHERE id=$job")" != running ] && break; sleep 1; done
    echo "  job $job: $(sqlite3 "$DB" "SELECT status||' files='||files_scanned FROM scan_jobs WHERE id=$job")"
}
show() {
    echo "  -- self_healing_dropper findings (status | action | file):"
    sqlite3 "$DB" "SELECT '    '||status||' | '||coalesce(action_taken,'')||' | '||replace(file_path,'$WP/','') FROM threats
                   WHERE threat_name LIKE '%self_healing_dropper%' ORDER BY id"
    echo "  -- learned rows by source:"
    python3 - "$DEST/database/learned-signatures.json" "$WP/" <<'PY'
import json, sys, collections
try: d = json.load(open(sys.argv[1]))
except Exception as e: print('    (none: %s)' % e); sys.exit()
rows = d if isinstance(d, list) else d.get('signatures', d.get('rows', []))
c = collections.Counter((str(r.get('from','?')), str(r.get('example','?')).replace(sys.argv[2], '')) for r in rows if not r.get('seed'))
for (f, ex), n in sorted(c.items()): print('    %-45s %d  %s' % (f, n, ex))
PY
}

BASEDIR=$(mktemp -d); unzip -q "$SRC/dist/serverscrub-4.39.2.zip" -d "$BASEDIR"
( cd "$BASEDIR/serverscrub" && bash install.sh --mode standalone --admin-user admin --admin-pass dockertest-not-a-real-password ) >/tmp/i1.log 2>&1
echo "4.39.2 install exit $?"; no_clam
mkdir -p $P $MU $P/lc-a $P/lc-c $P/lc-e
for pv in elementor.4.4.2 woocommerce.11.3.1 wordfence.9.2.0; do unzip -qo "$CACHE/$pv.zip" -d $P; done
cp $FX/a-db-dropin.txt               $MU/lc-d.php          # caught by both
cp $R2/r06-wpconfig-reinject.txt     $P/lc-a/lc-a.php      # v4.39.2 only
cp $R2/r03-var-export-eval.txt       $MU/lc-b.php          # v4.39.2 only
cp $R2/r11-php8-attribute-oneline.txt $P/lc-c/lc-c.php     # v4.39.2 only
cp $FX/d-postmeta-base64-put.txt     $P/lc-e/lc-e.php      # caught by both; changed after detection
chown -R $ACCT: $WP/wp-content

echo "== scan on 4.39.2"; scan
php $CLI learn $P/elementor/includes/template-library/sources/local.php >/dev/null 2>&1 \
    && echo "  operator taught: elementor .../sources/local.php" || echo "  operator teach FAILED"
printf '\n// edited\n' >> $P/lc-e/lc-e.php
echo "  changed after detection: plugins/lc-e/lc-e.php"
show

echo "== upgrade to candidate ($UPATH)"
if [ "$UPATH" = full ]; then
    ( cd "$SRC" && bash install.sh --mode standalone ) >/tmp/i2.log 2>&1; echo "  install.sh exit $?"
else
    for d in $(ls -A "$SRC"); do
        case "$d" in database|logs|quarantine|dist|tests|docs|python|php|.git|.gitattributes|.gitignore) continue;; esac
        cp -a "$SRC/$d" "$DEST/"
    done
    bash "$DEST/install.sh" --register-only >/tmp/i2.log 2>&1; echo "  install.sh --register-only exit $?"
fi
echo "  [FAIL] lines: $(grep -c '\[FAIL\]' /tmp/i2.log)"
echo "  -- install log: withdrawal and containment, in order:"
grep -nE 'Forgetting what|Forgot |Closed |Could not re-check|Skipping the learned|ontain' /tmp/i2.log | sed 's/\x1b\[[0-9;]*m//g' | cut -c1-200 | sed 's/^/    /'
show
echo "== rescan on candidate"; no_clam; scan
sqlite3 "$DB" "SELECT '    '||threat_name||' | '||status||' | '||replace(file_path,'$WP/','') FROM threats
               WHERE scan_job_id=(SELECT MAX(id) FROM scan_jobs) AND (file_path LIKE '%lc-%' OR threat_name LIKE '%self_healing%')"
echo "== verdict table (permanent suppressions): $(sqlite3 "$DB" "SELECT COUNT(*) FROM file_verdicts")"
echo "== second withdraw run (idempotence):"; php $CLI learned withdraw self_healing_dropper 2>&1 | head -2 | sed 's/^/  /'
