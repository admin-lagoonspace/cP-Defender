#!/usr/bin/env bash
# MAJOR — the post-install / post-update self-check (test.sh, run by install.sh and so by every update) tells the truth.
#
# Prod, 16 Dec 2026, after the 4.41.0 update: the self-check said FAIL 8
# ("Table missing: scan_jobs" ...) on a healthy database, because the `php` it
# found first was php-cgi, which ignores -r. A self-check that cries wolf
# trains the operator to ignore it; one that passes a broken install is worse.
#   1. healthy install, php = php-cli   -> no FAIL
#   2. healthy install, php = php-cgi   -> no FAIL (no false alarm)
#   3. a table really dropped           -> FAIL naming that table (no false pass)
. "$(dirname "$0")/lib.sh"
tier_images || { bad "build test images"; tier_result; exit 1; }
c=$(tier_run_plain sc "$TIER_IMG_WAF") || { bad "start container"; tier_result; exit 1; }
P=$(tier_pass)
tier_exec "$c" "$TIER_SRC_COPY
  cd /w && bash install.sh --mode standalone --admin-user owner --admin-pass '$P' --no-waf-pkg </dev/null >/t/install.log 2>&1" \
  && ok "install from this tree" || { bad "install from this tree: $(tail -3 "$TIER_TMP/install.log" | tr '\n' ' ' | cut -c1-200)"; tier_result; exit 1; }
D=/usr/local/serverscrub
run_check() { tier_exec "$c" "cd /w && PATH=$1:\$PATH bash /w/test.sh </dev/null 2>&1 | sed 's/\x1b\[[0-9;]*m//g'" > "$TIER_TMP/sc-$2.txt"; }
fails() { grep -cE '^\s*(\[FAIL\]|✖)' "$TIER_TMP/sc-$1.txt"; }
tier_exec "$c" "[ -f /w/test.sh ]" || { bad "test.sh ships with the package"; tier_result; exit 1; }
tier_exec "$c" "mkdir -p /opt/cli /opt/cgi && ln -sf \$(command -v php) /opt/cli/php && ln -sf \$(command -v php-cgi) /opt/cgi/php && /opt/cgi/php -v | head -1 | grep -qi cgi" \
  || { bad "php-cgi present in the image"; tier_result; exit 1; }
run_check /opt/cli cli
n=$(fails cli); [[ $n -eq 0 ]] && ok "healthy install, php-cli: self-check has no FAIL" || bad "healthy install, php-cli: $n FAIL line(s): $(grep -m3 -E '\[FAIL\]|✖' "$TIER_TMP/sc-cli.txt" | tr '\n' ' ' | cut -c1-200)"
run_check /opt/cgi cgi
n=$(fails cgi); [[ $n -eq 0 ]] && ok "healthy install, php = php-cgi first on PATH: no false FAIL" || bad "healthy install, php = php-cgi first on PATH: $n false FAIL line(s), e.g. $(grep -m2 -E '\[FAIL\]|✖' "$TIER_TMP/sc-cgi.txt" | tr '\n' ' ' | cut -c1-160)"
tier_exec "$c" "php /src/docker/tiers/inner/sq.php $D/database/serverscrub.db 'DROP TABLE cron_log;'" >/dev/null 2>&1
run_check /opt/cli drop
grep -qE '(\[FAIL\]|✖).*cron_log' "$TIER_TMP/sc-drop.txt" && ok "a really missing table (cron_log) is reported" || bad "a dropped table was NOT reported by the self-check"
tier_result
