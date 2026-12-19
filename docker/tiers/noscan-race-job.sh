#!/usr/bin/env bash
# Shakaal 18 Dec 2026: does one account's folder/link swap loop abort a whole scan job?
. "$(dirname "$0")/lib.sh"
tier_images || { bad "images"; tier_result; exit 1; }
c=$(tier_run_plain rj "$TIER_IMG_TEST") || { bad "start"; tier_result; exit 1; }
P=$(tier_pass)
tier_exec "$c" "$TIER_SRC_COPY
  cd /w && bash install.sh --mode standalone --admin-user owner --admin-pass '$P' --no-waf-pkg </dev/null >/t/install.log 2>&1" || { bad "install"; tier_result; exit 1; }
tier_exec "$c" '
D=/usr/local/serverscrub; DB=$D/database/serverscrub.db
for u in aaa zzz; do useradd -m $u; mkdir -p /home/$u/public_html; done
printf "%s\n" "<?php eval(base64_decode(\$_POST[\"x\"])); ?>" > /home/zzz/public_html/shell.php
mkdir -p /home/aaa/public_html/site/a/s1/s2 /home/aaa/public_html/other/t
for i in $(seq 1 50); do mkdir -p /home/aaa/public_html/site/a/s1/d$i; echo x > /home/aaa/public_html/site/a/s1/d$i/f.txt; done
ln -s /home/aaa/public_html/other /home/aaa/public_html/site/b
chown -R aaa: /home/aaa; chown -R zzz: /home/zzz
for mode in norace race; do
  sqlite3 $DB "delete from threats"
  pid=""
  if [ $mode = race ]; then pid=$(runuser -u aaa -- bash -c "nohup python3 -c \"import ctypes,os
l=ctypes.CDLL(None,use_errno=True); os.chdir(\x27/home/aaa/public_html/site\x27)
while 1: l.renameat2(-100,b\x27a\x27,-100,b\x27b\x27,2)\" >/dev/null 2>&1 & echo \$!"); fi
  for k in 1 2 3; do
    php $D/backend/cli/serverscrub.php scan /home --full >/t/scan-$mode-$k.log 2>&1
    for i in $(seq 1 200); do s=$(sqlite3 $DB "select status from scan_jobs order by id desc limit 1"); case $s in running|queued|pending) sleep 2;; *) break;; esac; done
    echo "R $mode-$k status=$s zzz_threats=$(sqlite3 $DB "select count(*) from threats where file_path like '\''/home/zzz/%'\''") err=$(sqlite3 $DB "select substr(coalesce(error_message,\x27\x27),1,120) from scan_jobs order by id desc limit 1" 2>/dev/null)"
    sqlite3 $DB "delete from threats"
  done
  [ -n "$pid" ] && kill $pid
done' > "$TIER_TMP/r.txt" 2>&1
grep "^R \|Fatal" "$TIER_TMP/r.txt" | cut -c1-220
tier_result
