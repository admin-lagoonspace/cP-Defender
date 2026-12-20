#!/usr/bin/env bash
# Mail Shield acceptance on real Exim + clamd (SERV-115). Docker only.
#   docker run --rm -v "<repo>:/opt/serverscrub-src:ro" serverscrub-mail mail-test
# Prints the e2e assertions and a final "MAILSHIELD pass N fail M" line.
set -euo pipefail

clamd-ctl start >/dev/null
/scripts/buildeximconf >/dev/null
/usr/sbin/exim -bd -q1m </dev/null >/dev/null 2>&1 &
disown || true
sleep 1

out=$(php /opt/serverscrub-src/docker/mail/e2e.php 2>&1) || true
printf '%s\n' "$out" | grep -E '^(PASS|FAIL)|Fatal|Warning|Notice' || true
pass=$(printf '%s\n' "$out" | grep -c '^PASS' || true)
fail=$(printf '%s\n' "$out" | grep -c -E '^FAIL|Fatal error' || true)
echo "MAILSHIELD pass ${pass} fail ${fail}"
[[ "$fail" -eq 0 && "$pass" -gt 0 ]]
