#!/bin/bash
# SERV-43: a full scan after 4.39.2 -> candidate upgrade did not finish.
# Isolate it. MODE:
#   upgrade   4.39.2 install, scan, upgrade to candidate, scan   (the failing path)
#   base2     4.39.2 install, scan, scan                         (second scan, old code)
#   cand2     candidate install, scan, scan                      (second scan, new code)
#   upgrade0  4.39.2 install, NO scan, upgrade, scan             (is the first scan needed?)
# Samples the running scan every 15s: files_scanned, worker CPU time, open
# files, what the worker log says. Gives up on a scan after LIMIT seconds.
set -uo pipefail
MODE="${MODE:-upgrade}"; LIMIT="${LIMIT:-300}"
SRC=/opt/serverscrub-src; DEST=/usr/local/serverscrub; DB="$DEST/database/serverscrub.db"
CACHE="${CACHE:-/corpus/r5/zips}"; ACCT=acct5; P=/home/$ACCT/public_html/wp-content/plugins

/usr/local/bin/seed-cpanel.sh 8 >/dev/null 2>&1; /usr/local/bin/seed-logs.sh >/dev/null 2>&1 || true
inst_base() { local d; d=$(mktemp -d); unzip -q "$SRC/dist/serverscrub-4.39.2.zip" -d "$d"; ( cd "$d/serverscrub" && bash install.sh --mode standalone --admin-user admin --admin-pass dockertest-not-a-real-password ) >/tmp/i-base.log 2>&1; echo "install 4.39.2 exit $?"; }
inst_cand() { ( cd "$SRC" && bash install.sh --mode standalone --admin-user admin --admin-pass dockertest-not-a-real-password ) >/tmp/i-cand.log 2>&1; echo "install candidate exit $? (flow check present: $(grep -c storedPayloadToFile $DEST/backend/lib/Heuristics.php))"; }
CLAM_ASIDE=$(mktemp -d); for b in /usr/local/cpanel/3rdparty/bin/clamscan /usr/local/cpanel/3rdparty/bin/clamdscan; do [ -e $b ] && mv $b $CLAM_ASIDE/; done
mkdir -p $P; for pv in elementor.4.4.2 woocommerce.11.3.1 wordfence.9.2.0; do unzip -qo "$CACHE/$pv.zip" -d $P; done
echo "files under /home/$ACCT: $(find /home/$ACCT -type f | wc -l), php: $(find /home/$ACCT -name '*.php' | wc -l)"

scan() {
    php $DEST/backend/cli/serverscrub.php scan /home/$ACCT --full >/dev/null 2>/tmp/scan-cli.err || { echo "  scan CLI failed: $(cat /tmp/scan-cli.err)"; return; }
    local job t0 pid; job=$(sqlite3 "$DB" "SELECT MAX(id) FROM scan_jobs"); t0=$(date +%s)
    echo "  job $job started"
    while :; do
        local st; st=$(sqlite3 "$DB" "SELECT status||' files='||files_scanned||' threats='||threats_found FROM scan_jobs WHERE id=$job")
        case "$st" in running*) ;; *) echo "  job $job: $st after $(( $(date +%s) - t0 ))s"; break;; esac
        local el=$(( $(date +%s) - t0 ))
        if [ $(( el % 15 )) -eq 0 ] && [ $el -gt 0 ]; then
            pid=$(pgrep -f "scan.php --job-id=$job" | head -1)
            local cpu="-"; [ -n "$pid" ] && cpu=$(awk '{print $14+$15}' /proc/$pid/stat 2>/dev/null)
            local of="-"; [ -n "$pid" ] && of=$(ls -l /proc/$pid/fd 2>/dev/null | grep -oE '/home/[^ ]+' | tail -1)
            echo "  t=${el}s $st pid=$pid cpu_ticks=$cpu open=${of#/home/$ACCT/}"
        fi
        if [ $el -ge $LIMIT ]; then
            echo "  GAVE UP on job $job after ${LIMIT}s: $st"
            echo "  worker log tail:"; tail -n 8 $DEST/logs/scan_$job.log 2>/dev/null | cut -c1-200 | sed 's/^/    /'
            echo "  app log tail:"; tail -n 8 $DEST/logs/$(date +%F).log 2>/dev/null | cut -c1-200 | sed 's/^/    /'
            [ -n "$pid" ] && { echo "  wchan: $(cat /proc/$pid/wchan 2>/dev/null)"; ls -l /proc/$pid/fd 2>/dev/null | awk '{print $NF}' | sed 's/^/    fd /' | tail -12; }
            break
        fi
        sleep 1
    done
}
case "$MODE" in
    upgrade)  inst_base; echo "== scan 1"; scan; inst_cand; echo "== scan 2"; scan ;;
    base2)    inst_base; echo "== scan 1"; scan; echo "== scan 2"; scan ;;
    cand2)    inst_cand; echo "== scan 1"; scan; echo "== scan 2"; scan ;;
    upgrade0) inst_base; inst_cand; echo "== scan 1"; scan ;;
esac
