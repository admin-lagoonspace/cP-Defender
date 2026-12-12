#!/usr/bin/env bash
# Start / stop / query the test clamd (SERV-52). Docker image only.
#
#   clamd-ctl start   load the database and wait for PONG (up to 180 s)
#   clamd-ctl stop    SIGTERM, then wait for the socket to go
#   clamd-ctl status  exit 0 when clamd answers PING
set -euo pipefail

CONF=/etc/clamd.d/scan.conf
SOCK=$(awk '$1=="LocalSocket"{print $2}' "$CONF")
PIDF=$(awk '$1=="PidFile"{print $2}' "$CONF")

ping_ok() {
    [[ -S "$SOCK" ]] || return 1
    python3 - "$SOCK" <<'PY'
import socket, sys
s = socket.socket(socket.AF_UNIX)
s.settimeout(3)
try:
    s.connect(sys.argv[1]); s.sendall(b"zPING\0")
    sys.exit(0 if s.recv(16).startswith(b"PONG") else 1)
except Exception:
    sys.exit(1)
PY
}

case "${1:-status}" in
    start)
        ping_ok && { echo "clamd already running"; exit 0; }
        mkdir -p "$(dirname "$SOCK")" "$(dirname "$PIDF")"
        chown clamscan:clamscan "$(dirname "$SOCK")"
        touch /var/log/clamd.scan && chown clamscan:clamscan /var/log/clamd.scan
        clamd -c "$CONF"
        for _ in $(seq 1 180); do
            ping_ok && { echo "clamd up"; exit 0; }
            sleep 1
        done
        echo "clamd did not answer PING within 180 s" >&2
        tail -5 /var/log/clamd.scan >&2 || true
        exit 1
        ;;
    stop)
        if [[ -f "$PIDF" ]]; then kill "$(cat "$PIDF")" 2>/dev/null || true; fi
        pkill -x clamd 2>/dev/null || true
        for _ in $(seq 1 30); do
            pgrep -x clamd >/dev/null || { rm -f "$SOCK"; echo "clamd stopped"; exit 0; }
            sleep 1
        done
        echo "clamd did not stop" >&2; exit 1
        ;;
    status)
        ping_ok && { echo "clamd running"; exit 0; }
        echo "clamd not running"; exit 1
        ;;
    *) echo "usage: clamd-ctl start|stop|status" >&2; exit 2 ;;
esac
