#!/usr/bin/env bash
# ServerScrub sending limit on Postfix (SERV-139): install | remove | status.
#
# Adds ServerScrub's milter to smtpd_milters AND non_smtpd_milters (PHP
# mail() goes through pickup and never meets smtpd), with a per-milter
# default_action=accept so that if the milter is down mail flows (the panel
# then says the limit is NOT enforced). Other milters and the global
# milter_default_action are left as they are.
#
# main.cf is copied before the first change; `remove` puts that copy back
# byte for byte when main.cf is exactly as this script left it, and otherwise
# removes only its own entries and says so.
#
#   postfix-sendlimit.sh install <install_dir> [log_dir]
#   postfix-sendlimit.sh remove  <install_dir>
set -euo pipefail

ACTION="${1:-}"
INSTALL_DIR="${2:-/usr/local/serverscrub}"
LOG_DIR="${3:-${INSTALL_DIR}/logs}"
MAINCF="${SG_POSTFIX_MAINCF:-$(postconf -h config_directory 2>/dev/null || echo /etc/postfix)/main.cf}"
BK_DIR="${INSTALL_DIR}/backups/postfix"
UNIT="${SG_SENDLIMIT_UNIT:-/etc/systemd/system/serverscrub-sendlimit.service}"
PORT="${SG_SENDLIMIT_PORT:-10039}"
CPANEL_DIR="${SG_CPANEL_DIR:-/usr/local/cpanel}"   # tests point this elsewhere
ADDR="inet:127.0.0.1:${PORT}"
ENTRY="{ ${ADDR}, default_action=accept }"

say() { echo "  [sendlimit] $*"; }

need_postfix() {
  if [[ -d "$CPANEL_DIR" ]]; then say "cPanel server: Exim's own limits apply, nothing to do"; exit 0; fi
  if ! command -v postconf >/dev/null 2>&1; then say "Postfix not installed, nothing to do"; exit 0; fi
  [[ -f "$MAINCF" ]] || { say "no ${MAINCF}: Postfix not configured, nothing done"; exit 0; }
}

# The value with our entry added, unless it is there already.
with_ours() {
  local cur="$1"
  if [[ "$cur" == *"${ADDR}"* ]]; then printf '%s' "$cur"; return; fi
  if [[ -z "${cur// /}" ]]; then printf '%s' "$ENTRY"; else printf '%s, %s' "$cur" "$ENTRY"; fi
}

# The value with our entry taken out, whichever form it is in.
without_ours() {
  printf '%s' "$1" | sed -E "s/\{[^}]*${ADDR//./\\.}[^}]*\}//g; s/${ADDR//./\\.}//g; s/,[[:space:]]*,/,/g; s/^[[:space:],]+//; s/[[:space:],]+\$//"
}

# The group that may open clamd's socket: virusgroup on AlmaLinux/RHEL
# (EPEL clamd, socket dir 0710), clamav on Debian/Ubuntu. Mail Shield's scan
# runs inside the milter; without the group a non-root milter gets "scan=down"
# for every message and delivers it unscanned. Given to the service only
# (SupplementaryGroups), so no system account is changed and removing the unit
# removes the membership.
clam_group() {
  local g
  for g in virusgroup clamav clamscan; do
    if getent group "$g" >/dev/null 2>&1; then printf '%s' "$g"; return 0; fi
  done
  return 0
}

install_it() {
  need_postfix
  mkdir -p "$BK_DIR"; chmod 700 "$BK_DIR"
  [[ -f "$BK_DIR/main.cf.orig" ]] || cp -p "$MAINCF" "$BK_DIR/main.cf.orig"
  local s n
  s="$(postconf -h smtpd_milters 2>/dev/null || true)"
  n="$(postconf -h non_smtpd_milters 2>/dev/null || true)"
  postconf -e "smtpd_milters = $(with_ours "$s")" "non_smtpd_milters = $(with_ours "$n")"
  sha256sum "$MAINCF" | awk '{print $1}' > "$BK_DIR/main.cf.ours.sha256"

  if command -v systemctl >/dev/null 2>&1 && [[ -d "$(dirname "$UNIT")" ]]; then
    local cg groups_line=""
    cg="$(clam_group)"
    if [[ -n "$cg" ]]; then
      groups_line="SupplementaryGroups=${cg}"
      say "the milter joins group ${cg} to reach clamd's socket"
    else
      say "no ClamAV group on this server: Mail Shield's virus scan reports the engine as down until ClamAV is installed and this is re-run"
    fi
    cat > "$UNIT" <<UNITEOF
[Unit]
Description=ServerScrub sending limit (Postfix milter)
After=network.target
Before=postfix.service

[Service]
Type=simple
User=root
${groups_line}
Environment="SG_ROOT=${INSTALL_DIR}"
Environment="SG_SENDLIMIT_PORT=${PORT}"
ExecStart=/usr/bin/python3 ${INSTALL_DIR}/backend/daemon/sendlimit_milter.py
Restart=on-failure
RestartSec=5
StandardOutput=append:${LOG_DIR}/sendlimit.log
StandardError=append:${LOG_DIR}/sendlimit.log

[Install]
WantedBy=multi-user.target
UNITEOF
    chmod 644 "$UNIT"
    systemctl daemon-reload
    systemctl enable serverscrub-sendlimit >/dev/null 2>&1 || true
    systemctl restart serverscrub-sendlimit || say "the milter did not start: mail still flows, the limit is NOT enforced"
  fi
  postfix reload >/dev/null 2>&1 || say "postfix reload failed: the milter applies after Postfix's next start"
  say "installed on ${ADDR} (smtpd and non-smtpd; fails open)"
}

remove_it() {
  if [[ -f "$UNIT" ]]; then
    systemctl disable --now serverscrub-sendlimit >/dev/null 2>&1 || true
    rm -f "$UNIT"
    systemctl daemon-reload >/dev/null 2>&1 || true
  fi
  command -v postconf >/dev/null 2>&1 && [[ -f "$MAINCF" ]] || { say "no Postfix configuration to restore"; return 0; }
  if [[ -f "$BK_DIR/main.cf.orig" && -f "$BK_DIR/main.cf.ours.sha256" ]] \
     && [[ "$(sha256sum "$MAINCF" | awk '{print $1}')" == "$(cat "$BK_DIR/main.cf.ours.sha256")" ]]; then
    cp -p "$BK_DIR/main.cf.orig" "$MAINCF"
    say "main.cf restored byte for byte from before ServerScrub"
  else
    local p v
    for p in smtpd_milters non_smtpd_milters; do
      v="$(without_ours "$(postconf -h "$p" 2>/dev/null || true)")"
      # Nothing left: take the line out rather than leave "smtpd_milters =".
      if [[ -z "${v// /}" ]]; then postconf -X "$p"; else postconf -e "$p = $v"; fi
    done
    say "main.cf was changed since install: only ServerScrub's milter entries were removed"
  fi
  postfix reload >/dev/null 2>&1 || true
  # A later install takes a fresh copy of whatever main.cf is then.
  rm -f "$BK_DIR/main.cf.ours.sha256" "$BK_DIR/main.cf.orig"
}

case "$ACTION" in
  install) install_it ;;
  remove)  remove_it ;;
  *) echo "usage: $0 install|remove <install_dir> [log_dir]" >&2; exit 2 ;;
esac
