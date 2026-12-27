#!/usr/bin/env bash
# ServerScrub — Mailbox Lock on plain Linux (SERV-194).
#
#   mailbox-lock-setup.sh <install-dir>     put the deny passdb in place
#   mailbox-lock-setup.sh --remove          take it out again (uninstall)
#
# cPanel locks through its own suspend_login/suspend_outgoing and needs none
# of this; on cPanel the script does nothing. Elsewhere Dovecot must consult
# /etc/serverscrub/mailbox-locked BEFORE its real passdb. The snippet is only
# left in place if Dovecot accepts it and puts it first; otherwise it is
# removed again and Lock says "not available" instead of claiming a lock.
set -euo pipefail

DENY=/etc/serverscrub/mailbox-locked
DST=/etc/dovecot/conf.d/09-serverscrub-mailbox-lock.conf

say() { echo "  mailbox-lock: $*"; }

if [[ -d /usr/local/cpanel ]]; then exit 0; fi
if ! command -v doveconf >/dev/null 2>&1; then say "Dovecot not installed: nothing to set up"; exit 0; fi

if [[ "${1:-}" == "--remove" ]]; then
  [[ -f "$DST" ]] || exit 0
  n="$(grep -vc '^#' "$DENY" 2>/dev/null || true)"
  rm -f "$DST"
  doveadm reload >/dev/null 2>&1 || true
  say "removed the Dovecot deny passdb"
  if [[ "${n:-0}" != "0" ]]; then say "WARNING: ${n} mailbox(es) locked by ServerScrub can sign in again (list kept in $DENY)"; fi
  exit 0
fi

SRC="${1:?usage: mailbox-lock-setup.sh <install-dir> | --remove}/backend/install"
[[ -d /etc/dovecot/conf.d ]] || { say "no /etc/dovecot/conf.d: Lock will say not available"; exit 0; }

install -d -m 0755 /etc/serverscrub
if [[ ! -f "$DENY" ]]; then
  printf '# ServerScrub: mailboxes locked by an operator. One per line. Do not edit by hand.\n' > "$DENY"
  chmod 0644 "$DENY"
fi

ver="$(dovecot --version 2>/dev/null | awk '{print $1}' || true)"
case "$ver" in
  2.4*|2.5*|3.*) snip=dovecot24-mailbox-lock.conf ;;
  *)             snip=dovecot-mailbox-lock.conf ;;
esac
if cmp -s "$SRC/$snip" "$DST" 2>/dev/null; then exit 0; fi
install -m 0644 "$SRC/$snip" "$DST"

# Accepted, and the first passdb Dovecot asks.
first="$(doveconf -n 2>/dev/null | awk '/^[[:space:]]*passdb([[:space:]]|$)/{n++} n==1' || true)"
if printf '%s\n' "$first" | grep -q "$DENY"; then
  doveadm reload >/dev/null 2>&1 || true
  say "Dovecot ${ver:-?} reads $DENY first"
else
  rm -f "$DST"
  doveadm reload >/dev/null 2>&1 || true
  say "WARNING: Dovecot ${ver:-?} did not put the deny list first; removed again, Lock will say not available"
fi
