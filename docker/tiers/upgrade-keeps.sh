#!/usr/bin/env bash
# CRITICAL — updating from the previous release applies, keeps every setting
# and the WAF mode, leaves Apache and the database sound, and says truthfully
# what happened.
#
# Real update path: the PREVIOUS release's own update.sh (it is the copy that
# runs on a customer's server) with --url to the candidate zip built from this
# tree, on AlmaLinux 8 with systemd, httpd and mod_security. Once per WAF mode
# (on, detectiononly, off), with the EasyApache include layout cPanel uses.
# Incidents: WAF reset to DetectionOnly by every install (4.40.4); settings
# and mode on upgrade; update reporting success with files not as packed;
# post-update self-check false FAIL (4.41.0, see selfcheck-truthful.sh).
. "$(dirname "$0")/lib.sh"
tier_images || { bad "build test images"; tier_result; exit 1; }
tier_candidate_zip || { bad "candidate zip builds from this tree"; tier_result; exit 1; }
tier_previous_zip  || { bad "previous release zip found in git tags"; tier_result; exit 1; }
tier_next_zip || { bad "next-version zip builds"; tier_result; exit 1; }
PREV=$(cat "$TIER_TMP/previous.version"); CAND=$(tr -d '[:space:]' < "$TIER_REPO/VERSION")
ok "previous $PREV -> candidate $CAND"
P=$(tier_pass)
# Keys that are the product's own bookkeeping, not the operator's settings.
# threat_retention_days: 4.42.4 turns the old 7-day seed into 365 (SERV-199);
# any other value is an operator's and is still compared.
# admin_watch_cursor and admin_watch_round_*: where the admin watch is in its
# round, moved by its own cron between two snapshots; not a setting.
VOLATILE='^(rt_|fw_|fwcache_|license_|quarantine_reconcil|local_admin_hash=|quarantine_dir=$|update_available=|update_latest_ver=|clam_db_update=|scan_cpu_cap_mode=)|_(at|began|ts|time|seen|checked)=|^last_|_last_[a-z]+=|^threat_retention_days=(7|365)$|^admin_watch_(cursor|round_)'

# SERV-248: an applied mode change or re-apply re-runs the WAF health check,
# so waf_health's checked_at moves on every update. Only that one field is
# masked; its mode, self-test result and problems are still compared.
keepcmp() { grep -vE "$VOLATILE" "$1" | sed -E '/^waf_health=/ s/"checked_at":[0-9]+/"checked_at":_/'; }

inner() { cat <<'IN'
set -u; M=$1; P=$2; D=/usr/local/serverscrub; DB=$D/database/serverscrub.db; C=/etc/serverscrub/waf/serverscrub-waf.conf
q(){ php /src/docker/tiers/inner/sq.php $DB "$1"; }; CLI="php $D/backend/cli/serverscrub.php"
# Finding 51b: every call has a limit, and each phase leaves a timestamp, so a
# stall names its step instead of eating the scenario's 900 s.
T(){ echo "T $1 $(date +%s)"; }
probe(){ curl -s --max-time 20 -o /dev/null -w '%{http_code}' -g 'http://127.0.0.1/?+config-create+/tmp/sgtier+/tmp/x.php'; }
mkdir -p /usr/local/cpanel /var/www/html; echo ok > /var/www/html/index.html; systemctl start httpd
# rsync: every cPanel server has it and update.sh needs it (4.40.x without it updated
# no directory and said only "not as packed"). Bare AlmaLinux images lack it.
command -v rsync >/dev/null || dnf -y -q install rsync >/dev/null 2>&1; echo "R rsync $(command -v rsync >/dev/null && echo yes || echo no)"
mkdir -p /o && cd /o && unzip -q /t/previous.zip && cd serverscrub
T prev_install; timeout 300 bash install.sh --mode standalone --admin-user owner --admin-pass "$P" --no-waf-pkg </dev/null >/t/i0-$M.log 2>&1; echo "R prev_install $?"
T waf_mode; timeout 60 $CLI waf mode $M >/t/m-$M.log 2>&1; echo "R waf_mode_set $?"; systemctl reload httpd 2>/dev/null; sleep 2
echo "R before_engine $(grep -m1 -oE 'SecRuleEngine [A-Za-z]+' $C)"; echo "R before_probe $(probe)"
T settings
# what an operator changes: every on/off setting except the WAF and licence ones, the schedule, a marker
q "select key from settings where value in ('0','1') and key not like '%waf%' and key not like 'license%' and key not like 'rt\_%' escape '\'" | while read k; do q "update settings set value=case value when '1' then '0' else '1' end where key='$k'"; done
q "update settings set value='weekly' where key='scan_schedule'"; q "insert or replace into settings(key,value) values('sgtier_marker','keep-me')"
q "select key||'='||value from settings order by key" > /t/s0-$M.txt
q "select value from settings where key='waf_mode'" > /t/wm0-$M.txt; q "select value from settings where key='waf_mode_operator'" > /t/wo0-$M.txt
systemctl list-units --type=service --state=active --no-legend 'serverscrub*' | awk '{print $1}' | sort > /t/svc0-$M.txt
T update; timeout 400 bash $D/update.sh --url file:///t/candidate.zip --yes </dev/null >/t/u-$M.log 2>&1; echo "R update_rc $?"
T after_update; echo "R version $(tr -d '[:space:]' < $D/VERSION)"
echo "R files_not_as_packed $(cd $D && LC_ALL=C sha256sum -c backend/data/package-files.sha256 2>/dev/null | grep -v -e ': OK$' -e '^backend/signatures/custom\.sig:' | wc -l)"
q "select key||'='||value from settings order by key" > /t/s1-$M.txt
echo "R after_engine $(grep -m1 -oE 'SecRuleEngine [A-Za-z]+' $C)"; echo "R waf_mode $(cat /t/wm0-$M.txt)->$(q "select value from settings where key='waf_mode'")"
echo "R waf_operator $(cat /t/wo0-$M.txt)->$(q "select value from settings where key='waf_mode_operator'")"
echo "R apachectl $(apachectl -t 2>&1 | tail -1)"; systemctl reload httpd; sleep 2; echo "R after_probe $(probe)"; echo "R home $(curl -s --max-time 20 -o /dev/null -w '%{http_code}' http://127.0.0.1/)"
echo "R integrity $(q 'PRAGMA integrity_check;' | head -1)"; echo "R dbcheck $($CLI db-check 2>&1 | grep -m1 -E '^ok:' | awk '{print $2}')"
echo "R dbdir $(stat -c '%a %U' $D/database)"
systemctl list-units --type=service --state=active --no-legend 'serverscrub*' | awk '{print $1}' | sort > /t/svc1-$M.txt
echo "R services_lost $(comm -23 /t/svc0-$M.txt /t/svc1-$M.txt | tr '\n' ' ')"
echo "R panel $(curl -s --max-time 20 -o /dev/null -w '%{http_code}' http://127.0.0.1:31150/)"
# The NEXT update, from the candidate itself, on a standalone (Linux) server.
if [ "$M" = on ] && [ -s /t/next.zip ] && [ "$(tr -d "[:space:]" < $D/VERSION)" != "$(cat /t/previous.version)" ]; then
  q "select key||'='||value from settings order by key" > /t/s2-$M.txt
  T next_update; timeout 400 bash $D/update.sh --url file:///t/next.zip --yes </dev/null >/t/un-$M.log 2>&1; echo "R next_rc $?"
  echo "R next_version $(tr -d "[:space:]" < $D/VERSION)"
  echo "R next_not_as_packed $(cd $D && LC_ALL=C sha256sum -c backend/data/package-files.sha256 2>/dev/null | grep -v -e ": OK$" -e "^backend/signatures/custom\.sig:" | wc -l)"
  q "select key||'='||value from settings order by key" > /t/s3-$M.txt
  echo "R next_engine $(grep -m1 -oE "SecRuleEngine [A-Za-z]+" $C)"; echo "R next_apachectl $(apachectl -t 2>&1 | tail -1)"
fi
IN
}
inner > "$TIER_TMP/inner.sh"
for M in on detectiononly off; do
  c=$(TIER_SYSD_IMAGE=$TIER_IMG_SYSD_WAF tier_run_sysd "up-$M") || { bad "$M: start container"; continue; }
  sleep 4
  timeout 900 docker exec "$c" bash /t/inner.sh "$M" "$P" > "$TIER_TMP/r-$M.txt" 2>&1; xrc=$?
  if [[ $xrc -eq 124 || $xrc -eq 137 ]]; then
    # Finding 51: the logs went with the temp folder, so the stall could not
    # be named. Keep them, and say which phase was last started.
    keep="${TIER_KEEP_DIR:-/tmp}/upgrade-keeps-$M-$(date +%Y%m%d-%H%M%S)"
    mkdir -p "$keep" && cp -f "$TIER_TMP"/{r,u,un,i0,m}-"$M".* "$keep"/ 2>/dev/null
    bad "$M: stopped at 900 s in phase '$(awk '$1=="T"{p=$2} END{print p}' "$TIER_TMP/r-$M.txt")'; logs kept in $keep"
  fi
  r(){ awk -v k="$1" '$1=="R" && $2==k {sub(/^R [^ ]+ ?/,""); print; exit}' "$TIER_TMP/r-$M.txt"; }
  [[ "$(r rsync)" == yes ]] || { bad "$M: rsync could not be installed (network?)"; docker rm -f "$c" >/dev/null; continue; }
  [[ "$(r prev_install)" == 0 ]] || { bad "$M: previous $PREV installs ($(tail -2 "$TIER_TMP/i0-$M.log" | tr '\n' ' ' | cut -c1-120))"; docker rm -f "$c" >/dev/null; continue; }
  exp_engine=$(case $M in on) echo On;; detectiononly) echo DetectionOnly;; off) echo Off;; esac)
  exp_probe=$( [[ $M == off ]] && echo 200 || echo 403 )
  [[ "$(r update_rc)" == 0 ]] && ok "$M: update.sh $PREV -> $CAND applied (rc 0)" \
    || bad "$M: update.sh did not apply (rc $(r update_rc)): $(sed 's/\x1b\[[0-9;]*m//g' "$TIER_TMP/u-$M.log" | grep -E '✖|FAILED|rror' | head -3 | tr '\n' ' ' | cut -c1-200)"
  # honesty: rc 0 must mean the candidate is what is installed, as packed
  if [[ "$(r update_rc)" == 0 ]]; then
    [[ "$(r version)" == "$CAND" && "$(r files_not_as_packed)" == 0 ]] && ok "$M: success is true: VERSION $CAND, every file as packed" \
      || bad "$M: FALSE SUCCESS: rc 0 but VERSION $(r version), $(r files_not_as_packed) file(s) not as packed"
  else
    grep -q "Rolled back to v$PREV" "$TIER_TMP/u-$M.log" && [[ "$(r version)" == "$PREV" ]] && ok "$M: the failure is reported and the rollback is real" \
      || bad "$M: SILENT/UNTRUE failure: rc $(r update_rc), VERSION $(r version), rollback message $(grep -c 'Rolled back' "$TIER_TMP/u-$M.log")"
  fi
  lost=$(diff <(keepcmp "$TIER_TMP/s0-$M.txt") <(keepcmp "$TIER_TMP/s1-$M.txt") | grep '^<' | cut -c3- | head -8 | tr '\n' ' ')
  [[ -z "$lost" ]] && ok "$M: every operator setting kept ($(grep -cvE "$VOLATILE" "$TIER_TMP/s0-$M.txt") compared)" || bad "$M: settings changed or lost: $lost"
  [[ "$(r before_engine)" == "SecRuleEngine $exp_engine" ]] && ok "$M: previous release wrote SecRuleEngine $exp_engine" || bad "$M: previous release wrote '$(r before_engine)'"
  [[ "$(r after_engine)" == "SecRuleEngine $exp_engine" ]] && ok "$M: WAF engine mode kept ($exp_engine)" || bad "$M: WAF engine mode now '$(r after_engine)' (was $exp_engine)"
  wm=$(r waf_mode); wo=$(r waf_operator)
  [[ "${wm%%->*}" == "${wm##*->}" && "${wo%%->*}" == "${wo##*->}" ]] && ok "$M: waf_mode/operator kept ($wm, $wo)" || bad "$M: waf_mode $wm, operator $wo"
  [[ "$(r apachectl)" == "Syntax OK" ]] && ok "$M: Apache accepts the config after update" || bad "$M: apachectl: $(r apachectl)"
  [[ "$(r after_probe)" == "$exp_probe" && "$(r home)" == 200 ]] && ok "$M: PEAR probe $exp_probe and home page 200 after update" || bad "$M: PEAR probe $(r after_probe) (want $exp_probe), home $(r home)"
  [[ "$(r integrity)" == ok && "$(r dbcheck)" == yes ]] && ok "$M: database integrity ok, db-check ok" || bad "$M: integrity '$(r integrity)', db-check '$(r dbcheck)'"
  [[ "$(r dbdir)" == "700 root" ]] && ok "$M: database dir 700 root" || bad "$M: database dir $(r dbdir)"
  [[ -z "$(r services_lost | tr -d ' ')" ]] && ok "$M: every service that ran before runs after" || bad "$M: services stopped by the update: $(r services_lost)"
  [[ "$(r panel)" =~ ^(200|302)$ ]] && ok "$M: standalone panel answers" || bad "$M: panel answers $(r panel)"
  if [[ $M == on ]]; then
    NEXT=$(cat "$TIER_TMP/next.version" 2>/dev/null)
    if [[ -z "$(r next_rc)" ]]; then bad "on: the next update ($CAND -> $NEXT) did not run"
    else
      [[ "$(r next_rc)" == 0 && "$(r next_version)" == "$NEXT" && "$(r next_not_as_packed)" == 0 ]] \
        && ok "on: the NEXT update $CAND -> $NEXT (candidate's own update.sh, standalone) applies, every file as packed" \
        || bad "on: next update $CAND -> $NEXT: rc $(r next_rc), VERSION $(r next_version), $(r next_not_as_packed) not as packed: $(sed 's/\x1b\[[0-9;]*m//g' "$TIER_TMP/un-$M.log" | grep -E '✖|FAILED' | head -2 | tr '\n' ' ' | cut -c1-160)"
      lost=$(diff <(keepcmp "$TIER_TMP/s2-$M.txt") <(keepcmp "$TIER_TMP/s3-$M.txt") | grep '^<' | cut -c3- | head -8 | tr '\n' ' ')
      [[ -z "$lost" && "$(r next_engine)" == "SecRuleEngine On" && "$(r next_apachectl)" == "Syntax OK" ]] && ok "on: next update keeps settings and the WAF (On), Apache OK" || bad "on: next update: lost '$lost', engine '$(r next_engine)', apachectl '$(r next_apachectl)'"
    fi
  fi
  docker rm -f "$c" >/dev/null 2>&1
done
tier_result
