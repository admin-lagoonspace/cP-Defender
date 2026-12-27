#!/usr/bin/env bash
# SERV-194 acceptance 4 on real Dovecot + Postfix. Prints "MAILBOX pass N fail M".
#
#   Linux phase   Dovecot's own distro layout (conf.d), the deny passdb put in
#                 place by backend/install/mailbox-lock-setup.sh, the same
#                 script install.sh runs. AlmaLinux 8 = Dovecot 2.3,
#                 Debian trixie = Dovecot 2.4 (docker/Dockerfile.mailbox-deb).
#   cPanel phase  (AlmaLinux only) a cPanel account layout and a uapi binary
#                 with cPanel's documented response shape (uapi-stub.py). Not
#                 cPanel: it proves ServerScrub's exec, parsing, read-back and
#                 kick, against real Dovecot.
set -euo pipefail

SRC=/opt/serverscrub-src
APP=/opt/serverscrub-mbw
MB='office-qzvk@lin.test'
PW='correct-horse-battery'
pass=0; fail=0
ok()  { echo "PASS $*"; pass=$((pass+1)); }
bad() { echo "FAIL $*"; fail=$((fail+1)); }
DV="$(dovecot --version | awk '{print $1}')"
echo "Dovecot ${DV}, $(postconf -h mail_version 2>/dev/null | sed 's/^/Postfix /')"

rm -rf "$APP"; mkdir -p "$APP"
(cd "$SRC" && tar --exclude=.git -cf - backend VERSION) | (cd "$APP" && tar -xf -)
mkdir -p "$APP/database" "$APP/logs"
sswatch() { php "$APP/backend/cron/mailbox-watch.php" >/dev/null; }
sscli()   { php "$APP/backend/cli/mailbox-watch.php" "$@" 2>&1 || true; }

# ── Dovecot, configured through conf.d as a distro ships it ─────────────────
id vmail >/dev/null 2>&1 || useradd -r -u 5000 -d /var/vmail -s /usr/sbin/nologin vmail
mkdir -p /var/vmail/lin.test/office-qzvk/{cur,new,tmp} /var/log
printf 'Subject: kept\r\n\r\nthis message must survive the lock\r\n' > /var/vmail/lin.test/office-qzvk/cur/1700000000.M1P1.h:2,S
chown -R vmail:vmail /var/vmail
mkdir -p /etc/dovecot/conf.d.dist; mv /etc/dovecot/conf.d/* /etc/dovecot/conf.d.dist/ 2>/dev/null || true
touch /var/log/maillog; chmod 0666 /var/log/maillog
case "$DV" in
  2.4*) cat > /etc/dovecot/dovecot.conf <<CONF
dovecot_config_version = 2.4.0
dovecot_storage_version = 2.4.0
protocols = imap pop3
listen = 127.0.0.1
ssl = no
auth_allow_cleartext = yes
auth_mechanisms = plain login
mail_driver = maildir
mail_path = /var/vmail/%{user | domain}/%{user | username}
mail_uid = vmail
mail_gid = vmail
first_valid_uid = 1
log_path = /var/log/maillog
!include_try conf.d/*.conf
passdb passwd-file {
  passwd_file_path = /etc/dovecot/users
}
userdb static {
  fields {
    uid = vmail
    gid = vmail
    home = /var/vmail/%{user | domain}/%{user | username}
  }
}
service auth {
  unix_listener /var/spool/postfix/private/auth {
    mode = 0660
    user = postfix
    group = postfix
  }
}
CONF
  ;;
  *) cat > /etc/dovecot/dovecot.conf <<CONF
protocols = imap pop3
listen = 127.0.0.1
ssl = no
disable_plaintext_auth = no
auth_mechanisms = plain login
mail_location = maildir:/var/vmail/%d/%n
first_valid_uid = 1
log_path = /var/log/maillog
!include_try conf.d/*.conf
passdb {
  driver = passwd-file
  args = scheme=SHA512-CRYPT /etc/dovecot/users
}
userdb {
  driver = static
  args = uid=vmail gid=vmail home=/var/vmail/%d/%n
}
service auth {
  unix_listener /var/spool/postfix/private/auth {
    mode = 0660
    user = postfix
    group = postfix
  }
}
CONF
  ;;
esac
HASH=$(doveadm pw -s SHA512-CRYPT -p "$PW")
{ echo "${MB}:${HASH}::::::"; echo "colleague@lin.test:${HASH}::::::"; } > /etc/dovecot/users
chmod 0644 /etc/dovecot/users

# Lock not set up yet: refused, not claimed.
mkdir -p /var/spool/postfix/private; chown postfix /var/spool/postfix/private 2>/dev/null || true
dovecot
sswatch
out=$(sscli lock "$MB" --yes)
case "$out" in *"not locked: not available"*) ok "before setup, Lock says not available instead of claiming a lock";; *) bad "pre-setup lock said: $out";; esac

# The installer's own step.
setup=$(bash "$APP/backend/install/mailbox-lock-setup.sh" "$APP")
echo "$setup"
[ -f /etc/dovecot/conf.d/09-serverscrub-mailbox-lock.conf ] && ok "mailbox-lock-setup.sh installed the deny passdb for Dovecot $DV" \
                                                            || bad "setup did not install: $setup"

# ── Postfix: submission on 587, SASL through Dovecot, log in the same file ──
postconf -e 'inet_interfaces = 127.0.0.1' 'inet_protocols = ipv4' 'mydestination =' 'relayhost = [192.0.2.1]:25' \
    'smtpd_sasl_type = dovecot' 'smtpd_sasl_path = private/auth' 'smtpd_sasl_auth_enable = yes' \
    'smtpd_tls_security_level = none' 'maillog_file = /var/log/maillog' \
    'smtpd_recipient_restrictions = permit_sasl_authenticated,reject' 'defer_transports = smtp'
grep -q '^postlog' /etc/postfix/master.cf || echo 'postlog   unix-dgram n  -       n       -       1       postlogd' >> /etc/postfix/master.cf
grep -q '^587 ' /etc/postfix/master.cf || echo '587 inet n - n - - smtpd -o smtpd_sasl_auth_enable=yes' >> /etc/postfix/master.cf
postfix start >/dev/null 2>&1 || true
sleep 2

probe() {
  python3 - "$1" "$PW" <<'PY'
import imaplib, poplib, smtplib, sys
u, p = sys.argv[1], sys.argv[2]
r = []
try:
    c = imaplib.IMAP4('127.0.0.1', 143); c.login(u, p); c.logout(); r.append('imap=ok')
except Exception: r.append('imap=refused')
try:
    c = poplib.POP3('127.0.0.1', 110); c.user(u); c.pass_(p); c.quit(); r.append('pop=ok')
except Exception: r.append('pop=refused')
try:
    s = smtplib.SMTP('127.0.0.1', 587, timeout=10); s.ehlo(); s.login(u, p); s.quit(); r.append('smtp=ok')
except Exception: r.append('smtp=refused')
print(' '.join(r))
PY
}

# Sessions open at the moment of the lock: IMAP idle, and SMTP that has sent once.
hold_sessions() {
  python3 - "$1" "$PW" > /tmp/held.out 2>&1 <<'PY' &
import imaplib, smtplib, sys, time
u, p = sys.argv[1], sys.argv[2]
c = imaplib.IMAP4('127.0.0.1', 143); c.login(u, p); c.select('INBOX')
s = smtplib.SMTP('127.0.0.1', 587, timeout=10); s.ehlo(); s.login(u, p)
s.sendmail(u, ['x@example.net'], 'Subject: one\r\n\r\nfirst\r\n')
time.sleep(8)
try:
    c.noop(); print('imap-session=alive')
except Exception: print('imap-session=ended')
try:
    s.sendmail(u, ['x@example.net'], 'Subject: two\r\n\r\nsecond\r\n'); print('smtp-session=sent')
except Exception: print('smtp-session=ended')
PY
}

run_phase() {   # $1 = label, $2 = mailbox; lock / probe / unlock / verify
  local label="$1" mb="$2"
  before=$(probe "$mb")
  [ "$before" = "imap=ok pop=ok smtp=ok" ] && ok "$label: before the lock the mailbox signs in by IMAP, POP and SMTP" \
                                            || bad "$label: setup, expected all ok, got: $before"
  hash_before=$(sha256sum /etc/dovecot/users | cut -d' ' -f1)
  mail_before=$(find /var/vmail -type f -path '*office-qzvk*' \( -path '*/cur/*' -o -path '*/new/*' \) -exec sha256sum {} + | sort | sha256sum)
  out=$(sscli lock "$mb")
  case "$out" in *"needs --yes"*) ok "$label: lock without --yes (the confirmation) refuses";; *) bad "$label: lock without --yes said: $out";; esac
  hold_sessions "$mb"; held=$!; sleep 3
  out=$(sscli lock "$mb" --yes)
  case "$out" in *"locked (read back"*) ok "$label: lock is reported only after reading it back";; *) bad "$label: lock said: $out";; esac
  wait "$held" || true
  grep -q 'imap-session=ended' /tmp/held.out && ok "$label: an IMAP session open at the time is ended" || bad "$label: $(tr '\n' ' ' < /tmp/held.out)"
  case "$label" in
    # On cPanel an open SMTP session is stopped by Exim checking suspend_outgoing per
    # message. This container's MTA is Postfix, so that cannot be shown here.
    cPanel*) echo "SKIP $label: open SMTP session needs real cPanel Exim (suspend_outgoing per message)" ;;
    *) grep -q 'smtp-session=ended' /tmp/held.out && ok "$label: an SMTP session that had already sent can send no more" || bad "$label: $(tr '\n' ' ' < /tmp/held.out)" ;;
  esac
  during=$(probe "$mb")
  [ "$during" = "imap=refused pop=refused smtp=refused" ] && ok "$label: LOCKED, IMAP, POP and SMTP sign-in refused" || bad "$label: while locked got: $during"
  [ "$(probe colleague@lin.test)" = "imap=ok pop=ok smtp=ok" ] && ok "$label: another mailbox on the domain is untouched" || bad "$label: colleague affected"
  out=$(sscli unlock "$mb" --yes)
  case "$out" in *"unlocked (read back"*) ok "$label: unlock reported after reading it back";; *) bad "$label: unlock said: $out";; esac
  # The stub's change reaches Dovecot through a passwd-file it re-reads at most
  # once a second (ServerScrub's Linux unlock waits for that itself).
  case "$label" in cPanel*) sleep 2 ;; esac
  after=$(probe "$mb")
  [ "$after" = "imap=ok pop=ok smtp=ok" ] && ok "$label: UNLOCKED, IMAP, POP and SMTP sign in again with the same password" || bad "$label: after unlock got: $after"
  [ "$(sha256sum /etc/dovecot/users | cut -d' ' -f1)" = "$hash_before" ] && ok "$label: the user database and its hash are byte-identical" || bad "$label: users file changed"
  [ "$(find /var/vmail -type f -path '*office-qzvk*' \( -path '*/cur/*' -o -path '*/new/*' \) -exec sha256sum {} + | sort | sha256sum)" = "$mail_before" ] && ok "$label: every message file is intact" || bad "$label: mail changed"
  if grep -q "$(echo "$HASH" | cut -c1-24)" "$APP"/logs/* /var/log/maillog 2>/dev/null; then bad "$label: a hash reached a log"; else ok "$label: no hash in any log"; fi
}

sswatch
run_phase "Linux/Dovecot $DV" "$MB"
n=$(php -r '$d=new PDO("sqlite:'"$APP"'/database/serverscrub.db");echo $d->query("SELECT COUNT(*) FROM mbw_action WHERE result IN (\"locked\",\"unlocked\") AND by_who LIKE \"cli:%\"")->fetchColumn();')
[ "$n" = 2 ] && ok "lock and unlock are each logged with who ran them" || bad "action log count $n"

out=$(bash "$APP/backend/install/mailbox-lock-setup.sh" --remove)
[ ! -f /etc/dovecot/conf.d/09-serverscrub-mailbox-lock.conf ] && ok "uninstall removes the deny passdb" || bad "remove: $out"

# ── cPanel phase (RHEL family only) ────────────────────────────────────────
if [ ! -f /etc/debian_version ]; then
  mkdir -p /usr/local/cpanel/bin /var/cpanel/users /home/acme/etc/lin.test /home/acme/mail/lin.test
  install -m 0755 "$SRC/docker/mailbox/uapi-stub.py" /usr/local/cpanel/bin/uapi
  echo "DNS=lin.test" > /var/cpanel/users/acme
  grep -q '^acme:' /etc/passwd || useradd -m -d /home/acme acme
  echo "office-qzvk:x:5000:5000::/home/acme/mail/lin.test/office-qzvk:/home/acme" > /home/acme/etc/lin.test/passwd
  # cPanel's Dovecot reads its own deny state; here the stub writes the list
  # this Dovecot reads, put back in front for the phase.
  install -m 0644 "$APP/backend/install/$( [ "${DV#2.4}" != "$DV" ] && echo dovecot24 || echo dovecot)-mailbox-lock.conf" /etc/dovecot/conf.d/09-serverscrub-mailbox-lock.conf
  : > /etc/serverscrub/mailbox-locked; doveadm reload; sleep 2
  rm -f "$APP/database/serverscrub.db"*
  sswatch
  st=$(php "$APP/backend/cli/mailbox-watch.php" status | grep -o '"platform": "[a-z]*"')
  [ "$st" = '"platform": "cpanel"' ] && ok "cPanel layout detected" || bad "platform: $st"
  # Already barred from sending before the lock: must stay barred after Unlock.
  /usr/local/cpanel/bin/uapi --user=acme Email suspend_outgoing email="$MB" >/dev/null
  run_phase "cPanel-shaped uapi" "$MB" || true
  so=$(/usr/local/cpanel/bin/uapi --output=json --user=acme Email list_pops_with_disk email=office-qzvk domain=lin.test \
       | python3 -c 'import json,sys;r=[x for x in json.load(sys.stdin)["result"]["data"] if x["email"]!="Main Account"][0];print(r["suspended_login"],r["suspended_outgoing"])')
  [ "$so" = "0 1" ] && ok "cPanel: UNLOCK RESTORES EXACTLY, sending suspended before the lock is still suspended after" || bad "cPanel state after unlock: $so"
fi

echo "MAILBOX pass $pass fail $fail"
[ "$fail" -eq 0 ]
