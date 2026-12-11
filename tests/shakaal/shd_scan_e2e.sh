#!/bin/bash
# SERV-43 acceptance 7: a full scan on a server with NO ClamAV, so the
# scanner falls through to runPatternScan() and Heuristics::evaluate() decides.
#
#   WHICH=candidate|baseline CACHE=/corpus/e2e bash shd_scan_e2e.sh
#
# An account gets Elementor 4.4.2, WooCommerce, Wordfence, WPForms Lite,
# Jetpack and Yoast (unzipped from wordpress.org) plus one R2(a) fixture in
# mu-plugins. Expected on the candidate: exactly one self_healing_dropper
# threat, and it is the fixture. The baseline run shows what v4.39.2 did.
# Zips are expected in $CACHE (shd_monitor_e2e.sh downloads them).
set -uo pipefail
WHICH="${WHICH:-candidate}"
SRC=/opt/serverscrub-src
DEST=/usr/local/serverscrub
DB="$DEST/database/serverscrub.db"
CACHE="${CACHE:-/corpus/e2e}"
ACCT=acct4
WP=/home/$ACCT/public_html

/usr/local/bin/seed-cpanel.sh 8 >/dev/null 2>&1
/usr/local/bin/seed-logs.sh >/dev/null 2>&1 || true
if [ "$WHICH" = baseline ]; then
    BASEDIR=$(mktemp -d) && unzip -q "$SRC/dist/serverscrub-4.39.2.zip" -d "$BASEDIR"
    ( cd "$BASEDIR/serverscrub" && bash install.sh --mode standalone --admin-user admin --admin-pass dockertest-not-a-real-password ) > /tmp/install.log 2>&1
else
    ( cd "$SRC" && bash install.sh --mode standalone --admin-user admin --admin-pass dockertest-not-a-real-password ) > /tmp/install.log 2>&1
fi
echo "install exit $? ; version $(cat $DEST/VERSION)"

echo "== removing ClamAV"
CLAM_ASIDE=$(mktemp -d); for b in /usr/local/cpanel/3rdparty/bin/clamscan /usr/local/cpanel/3rdparty/bin/clamdscan; do [ -e $b ] && mv $b $CLAM_ASIDE/; done
for b in clamscan clamdscan; do command -v $b && echo "  STILL PRESENT: $b"; done
php -r 'require "'$DEST'/backend/config/config.php"; foreach (["Database","Logger","Heuristics","Scanner"] as $c) require_once SG_ROOT."/backend/lib/$c.php"; var_dump(Scanner::clamscanBin());' 2>&1 | tail -1

echo "== populating $WP"
P=$WP/wp-content/plugins; mkdir -p $P $WP/wp-content/mu-plugins
for pv in elementor.4.4.2 woocommerce.11.3.1 wordfence.9.2.0 wpforms-lite.2.0.5.3 jetpack.16.4 wordpress-seo.29.0; do
    unzip -qo "$CACHE/$pv.zip" -d $P || echo "  MISSING ZIP $pv"
done
cp $SRC/tests/fixtures/self-healing-dropper/a-db-dropin.txt $WP/wp-content/mu-plugins/shakaal-r2a.php
chown -R $ACCT: $WP/wp-content 2>/dev/null || true
echo "  php files in account: $(find /home/$ACCT -name '*.php' | wc -l)"

echo "== full scan"
T0=$(date +%s.%N)
php $DEST/backend/cli/serverscrub.php scan /home/$ACCT --full
JOB=$(sqlite3 "$DB" "SELECT MAX(id) FROM scan_jobs")
for i in $(seq 1 900); do
    st=$(sqlite3 "$DB" "SELECT status FROM scan_jobs WHERE id=$JOB")
    [ "$st" != running ] && break; sleep 1
done
T1=$(date +%s.%N)
echo "job $JOB status=$st wall=$(echo "$T1 - $T0" | bc)s"
sqlite3 -header "$DB" "SELECT id, scan_type, status, files_scanned, threats_found, error_message FROM scan_jobs WHERE id=$JOB" 2>/dev/null \
  || sqlite3 -header "$DB" "SELECT * FROM scan_jobs WHERE id=$JOB"
echo "-- engine (scan log):"; grep -iE 'pattern|clam|engine' $DEST/logs/scan_$JOB.log 2>/dev/null | head -5
echo "-- threats by rule:"
sqlite3 "$DB" "SELECT threat_name, severity, action_taken, COUNT(*) FROM threats WHERE scan_job_id=$JOB GROUP BY 1,2,3 ORDER BY 4 DESC"
echo "-- self_healing_dropper:"
sqlite3 "$DB" "SELECT id, severity, action_taken, replace(file_path,'$WP/','') FROM threats WHERE scan_job_id=$JOB AND threat_name LIKE '%self_healing_dropper%'"
echo "-- every threat (path, rule, action):"
sqlite3 "$DB" "SELECT replace(file_path,'$WP/',''), threat_name, action_taken FROM threats WHERE scan_job_id=$JOB"
echo "-- 7 key files present?"
for f in elementor/core/files/uploads-manager.php elementor/includes/template-library/sources/local.php \
         woocommerce/includes/admin/class-wc-admin-settings.php woocommerce/includes/emails/class-wc-email.php \
         wordfence/lib/wfConfig.php wordfence/lib/wfUtils.php wordfence/waf/bootstrap.php; do
    [ -f "$P/$f" ] && echo "  present  $f" || echo "  MISSING  $f"
done
echo "-- fixture: $( [ -f $WP/wp-content/mu-plugins/shakaal-r2a.php ] && echo 'still in place' || echo 'removed from mu-plugins')"
