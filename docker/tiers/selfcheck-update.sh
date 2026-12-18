#!/usr/bin/env bash
# MAJOR — the self-check that runs INSIDE an update tells the truth.
#
# Prod, 16-17 Dec 2026: after the 4.41.0 and again after the 4.41.1 update the
# self-check printed FAIL 8 ("Table missing ..." + sessions) on a healthy
# server. selfcheck-truthful runs the tree's test.sh by hand; this runs the
# real path: the PREVIOUS release installed, then its own update.sh applying
# the candidate, and counts FAIL lines in the update's output, with the PHP
# that comes first on PATH being (A) a normal CLI, (B) php-cgi, (C) a CLI
# without pdo_sqlite (php -n). A real CLI with sqlite exists in every case.
. "$(dirname "$0")/lib.sh"
tier_images || { bad "build test images"; tier_result; exit 1; }
tier_candidate_zip || { bad "candidate zip builds"; tier_result; exit 1; }
tier_previous_zip  || { bad "previous release zip"; tier_result; exit 1; }
PREV=$(cat "$TIER_TMP/previous.version"); ok "previous $PREV -> candidate"
P=$(tier_pass)
inner() { cat <<'IN'
set -u; K=$1; P=$2; D=/usr/local/serverscrub
mkdir -p /usr/local/cpanel /opt/cgi /opt/nosql; systemctl start httpd
command -v rsync >/dev/null || dnf -y -q install rsync >/dev/null 2>&1
ln -sf "$(command -v php-cgi)" /opt/cgi/php
printf '#!/bin/sh\nexec /usr/bin/php -n "$@"\n' > /opt/nosql/php; chmod +x /opt/nosql/php
echo "R nosql_sapi $(/opt/nosql/php -r 'echo PHP_SAPI, extension_loaded("pdo_sqlite")?"+sqlite":"";')"
case $K in cgi) export PATH=/opt/cgi:$PATH;; esac   # nosql: only for the update (an install needs extensions)
echo "R php_first $(command -v php)"
mkdir -p /o && cd /o && unzip -q /t/previous.zip && cd serverscrub
bash install.sh --mode standalone --admin-user owner --admin-pass "$P" --no-waf-pkg </dev/null >/t/i-$K.log 2>&1; echo "R prev_install $?"
[[ $K == nosql ]] && export PATH=/opt/nosql:$PATH; echo "R php_update $(command -v php)"
bash $D/update.sh --url file:///t/candidate.zip --yes </dev/null >/t/u-$K.log 2>&1; echo "R update_rc $?"
sed 's/\x1b\[[0-9;]*m//g' /t/u-$K.log > /t/uc-$K.log
echo "R selfcheck_ran $(grep -c 'Self-check:' /t/uc-$K.log)"
echo "R fails $(grep -cE '^\s*(\[FAIL\]|✖)' /t/uc-$K.log)"
echo "R passes $(grep -cE '^\s*(\[PASS\]|✔)' /t/uc-$K.log)"
IN
}
for K in ${SC_CASES:-plain cgi nosql}; do
  c=$(TIER_SYSD_IMAGE=$TIER_IMG_SYSD_WAF tier_run_sysd "su-$K") || { bad "$K: start container"; continue; }
  inner > "$TIER_TMP/inner.sh"
  docker exec "$c" bash /t/inner.sh "$K" "$P" > "$TIER_TMP/r-$K.txt" 2>&1
  r(){ sed -n "s/^R $1 //p" "$TIER_TMP/r-$K.txt" | head -1; }
  echo "  $K: php first=$(r php_first) update-php=$(r php_update) nosql=$(r nosql_sapi) update_rc=$(r update_rc) selfcheck=$(r selfcheck_ran) pass=$(r passes) fail=$(r fails)"
  [[ $(r update_rc) == 0 ]] || bad "$K: update rc $(r update_rc)"
  [[ $(r selfcheck_ran) -ge 1 ]] && ok "$K: the new self-check ran in the update" || bad "$K: no 'Self-check:' line in the update output (old test.sh ran?)"
  [[ $(r fails) == 0 ]] && ok "$K: healthy update, self-check has no FAIL" \
    || bad "$K: $(r fails) FAIL line(s) after a healthy update: $(docker exec "$c" sh -c "grep -m3 -E '\[FAIL\]|✖' /t/uc-$K.log" | tr '\n' ' ' | cut -c1-220)"
  docker rm -f "$c" >/dev/null 2>&1
done
tier_result
