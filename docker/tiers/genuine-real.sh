#!/usr/bin/env bash
# CRITICAL — genuine plugin and core files are never taken, damaged or reported
# as malware, with auto-quarantine ON (the setting that acts).
#
# The copies are NOT in the repository (proprietary code from a customer
# server). Point SG_GENUINE_DIR at a folder holding: elementor, elementor-pro,
# wpforms-lite, loginizer, wp-optimize (plugin folders), wp-core/wp-includes
# (WordPress 7.2, AI client included) and single/godaddy-sso.php. Mounted
# read-only; the scan runs on a copy inside a throwaway container. Without
# SG_GENUINE_DIR this scenario SKIPs, which is never GREEN.
. "$(dirname "$0")/lib.sh"
G="${SG_GENUINE_DIR:-}"
if [[ -z $G || ! -d $G ]]; then skip "SG_GENUINE_DIR not set: genuine copies are kept outside the repository"; tier_result; exit 3; fi
GH=$(cygpath -m "$G" 2>/dev/null || echo "$G")
tier_images || { bad "build test images"; tier_result; exit 1; }
c=$(tier_run_plain gen "$TIER_IMG_TEST" -v "$GH:/g:ro") || { bad "start container"; tier_result; exit 1; }
P=$(tier_pass)
tier_exec "$c" "$TIER_SRC_COPY
  cd /w && bash install.sh --mode standalone --admin-user owner --admin-pass '$P' --no-waf-pkg </dev/null >/t/install.log 2>&1" \
  && ok "install from this tree" || { bad "install: $(tail -3 "$TIER_TMP/install.log" | tr '\n' ' ' | cut -c1-200)"; tier_result; exit 1; }
tier_exec "$c" '
set -u; D=/usr/local/serverscrub; DB=$D/database/serverscrub.db; H=/home/gacct/public_html
id gacct >/dev/null 2>&1 || useradd -m gacct >/dev/null 2>&1
mkdir -p $H/wp-content/plugins $H/wp-content/mu-plugins
cp -a /g/wp-core/wp-includes $H/
for p in elementor elementor-pro wpforms-lite loginizer wp-optimize; do cp -a /g/$p $H/wp-content/plugins/; done
cp -a /g/single/godaddy-sso.php $H/wp-content/mu-plugins/sso.php
# SERV-133: genuine Composer libraries in vendor/<name>/<name>/, in a plugin
# whose official list (seeded) does not have them -- what 4.41.2 quarantined.
if [ -d /g/composer ]; then
  V=$H/wp-content/plugins/mailer-x; mkdir -p $V/vendor; cp -a /g/composer/. $V/vendor/
  printf "<?php\n/*\nPlugin Name: Mailer X\nVersion: 2.0\n*/\n" > $V/mailer-x.php
  mkdir -p $D/cache/plugin-checksums/mailer-x
  echo "{\"mailer-x.php\":[\"$(sha256sum $V/mailer-x.php | cut -c1-64)\"]}" > $D/cache/plugin-checksums/mailer-x/2.0.json
  echo "R composer $(find $V/vendor -type f | wc -l)"
fi
chown -R gacct: /home/gacct
(cd $H && find . -type f -print0 | sort -z | xargs -0 sha256sum) > /t/before.sha
echo "R files $(wc -l < /t/before.sha)"
php /src/docker/tiers/inner/sq.php $DB "update settings set value='\''1'\'' where key='\''auto_quarantine'\''"
echo "R auto_quarantine $(php /src/docker/tiers/inner/sq.php $DB "select value from settings where key='\''auto_quarantine'\''")"
php $D/backend/cli/serverscrub.php scan /home/gacct --full >/t/scan.log 2>&1
for i in $(seq 1 900); do s=$(php /src/docker/tiers/inner/sq.php $DB "select status from scan_jobs order by id desc limit 1"); [ "$s" = done ] || [ "$s" = failed ] || [ "$s" = error ] && break; sleep 3; done
echo "R scan_status $s"
echo "R scanned $(php /src/docker/tiers/inner/sq.php $DB "select files_scanned from scan_jobs order by id desc limit 1")"
echo "R threats $(php /src/docker/tiers/inner/sq.php $DB "select count(*) from threats where file_path not like '\''%/plugins/mailer-x/%'\''")"
# SERV-133: the Composer twins may be reported (twin folder + not in the list
# is one sign each), never taken, and only under the report-only names.
echo "R composer_taken $(php /src/docker/tiers/inner/sq.php $DB "select count(*) from threats where file_path like '\''%/plugins/mailer-x/%'\'' and (status<>'\''active'\'' or action_taken not like '\''%Left in place%'\'' and action_taken not like '\''flagged%'\'')")"
echo "R composer_reported $(php /src/docker/tiers/inner/sq.php $DB "select count(*) from threats where file_path like '\''%/plugins/mailer-x/%'\''")"
php /src/docker/tiers/inner/sq.php $DB "select status, threat_name, file_path from threats" " | " > /t/threats.txt
echo "R quarantined $(php /src/docker/tiers/inner/sq.php $DB "select count(*) from threats where status='\''quarantined'\''")"
(cd $H && find . -type f -print0 | sort -z | xargs -0 sha256sum) > /t/after.sha
echo "R changed $(diff /t/before.sha /t/after.sha | grep -c "^[<>]")"
' > "$TIER_TMP/r.txt" 2>&1
r(){ sed -n "s/^R $1 //p" "$TIER_TMP/r.txt" | head -1; }
echo "  files=$(r files) auto_quarantine=$(r auto_quarantine) scan=$(r scan_status) scanned=$(r scanned) threats=$(r threats) quarantined=$(r quarantined) changed=$(r changed)"
[[ $(r scan_status) == done ]] && ok "full scan finished" || bad "scan status: $(r scan_status)"
[[ $(r scanned) -ge $(( $(r files) * 9 / 10 )) ]] && ok "scan read the genuine tree ($(r scanned) of $(r files) files)" || bad "scan read only $(r scanned) of $(r files) files"
[[ $(r quarantined) == 0 ]] && ok "no genuine file quarantined" || bad "$(r quarantined) genuine file(s) QUARANTINED"
[[ $(r changed) == 0 ]] && ok "every genuine file byte-identical and in place" || bad "$(r changed) line(s) of the tree hash list changed (taken or damaged)"
if [[ -n $(r composer) ]]; then
  [[ $(r composer_taken) == 0 ]] && ok "Composer twins ($(r composer) files): none taken, $(r composer_reported) reported only" || bad "$(r composer_taken) Composer twin finding(s) not left in place"
fi
[[ $(r threats) == 0 ]] && ok "no genuine file reported as a threat" || bad "$(r threats) report(s) on genuine files: $(head -3 "$TIER_TMP/threats.txt" | tr '\n' ' ' | cut -c1-240)"
cp "$TIER_TMP/threats.txt" "${SG_GENUINE_REPORT:-/dev/null}" 2>/dev/null || true
tier_result
