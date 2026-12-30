#!/usr/bin/env bash
# ServerScrub post-install smoke check (SERV-255 b). Read-only; 5-minute hard limit.
#   bash scripts/prod-smoke.sh [--conf tests/private/prod-smoke.conf]
# Prints PASS / FAIL / UNKNOWN / N/A per check (see scripts/prod_smoke.py).
# Exit 0 all pass, 1 any FAIL, 2 any UNKNOWN (a check that could not run is
# not a pass), 124 the 5-minute limit was hit.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
py=/usr/libexec/platform-python
[ -x "$py" ] || py="$(command -v python3 || true)"
if [ -z "$py" ]; then echo "UNKNOWN all: no Python 3 on this server"; exit 2; fi
rc=0
timeout --kill-after=10 300 "$py" -I "$here/prod_smoke.py" "$@" || rc=$?
if [ "$rc" -eq 124 ] || [ "$rc" -eq 137 ]; then
  echo "UNKNOWN the rest: the 5-minute limit was hit; checks not printed above did not run"
  exit 124
fi
exit "$rc"
