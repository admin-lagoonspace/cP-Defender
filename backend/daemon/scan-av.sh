#!/usr/bin/env bash
# ServerScrub -- runs the scanner's own ClamAV daemon for as long as a scan
# needs it, and not a minute longer (SERV-62).
#
#   scan-av.sh <binary> <config> <lease-file> <run-dir>
#
# Started by OwnClamd::start() as the main process of the transient unit
# serverscrub-scanav.service. Never enabled, never started by anything else.
#
# HOW IT KNOWS THE SCAN IS OVER
# -----------------------------
# Every scan worker using the daemon holds a shared flock on the lease file.
# The kernel drops that lock when the worker goes, whichever way it went:
# finished, cancelled, crashed or kill -9. So nothing has to remember to tell
# us. When an exclusive lock can be taken three times in a row, nobody is
# left, and the lock is KEPT while we shut down so a new scan cannot join a
# daemon that is on its way out.
#
# Only the child started here is ever signalled. The server's shared ClamAV
# service belongs to the mail system and is not looked at by this script.
set -euo pipefail

main() {
    local bin="$1" conf="$2" lease="$3" run="$4"
    local child idle=0

    "$bin" --config-file="$conf" &
    child=$!
    # shellcheck disable=SC2064
    trap "kill -TERM $child 2>/dev/null || true" EXIT
    # Stopped by systemd (TERM to the whole unit) is the normal end of a scan,
    # not a failure: without this, set -e turned the interrupted sleep into
    # exit 143 and the journal said "Failed with result 'exit-code'".
    # shellcheck disable=SC2064
    trap "kill -TERM $child 2>/dev/null || true; exit 0" TERM INT

    exec 9<>"$lease"
    while kill -0 "$child" 2>/dev/null; do
        sleep 5 9>&-
        if flock -n -x 9; then
            idle=$((idle + 1))
            if [[ $idle -ge 3 ]]; then
                echo "no scan is using this daemon, stopping"
                kill -TERM "$child" 2>/dev/null || true
                for _ in $(seq 1 10); do
                    kill -0 "$child" 2>/dev/null || break
                    sleep 1 9>&-
                done
                kill -KILL "$child" 2>/dev/null || true
                exit 0
            fi
            flock -u 9
        else
            idle=0
        fi
    done
    echo "the scan daemon exited on its own" >&2
    exit 1
}

# One call on the last line: bash has read the whole file before it runs any
# of it, so an update replacing this file mid-scan cannot feed it half of a
# newer one.
main "$@"; exit $?
