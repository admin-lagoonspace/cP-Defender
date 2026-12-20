#!/usr/bin/env bash
# Shakaal 64: an account user writing fake log lines with logger must not get
# any address blocked -- for every log-driven blocker: SSH (/var/log/secure),
# mail (maillog: Dovecot), FTP (messages: pure-ftpd), kernel drops (messages).
# Real rsyslog, real journald, real logger, real ServerScrub; the account is
# a plain local user. 40 lines per source, far over any threshold.
. "$(dirname "$0")/lib.sh"
tier_images || { bad "build test images"; tier_result; exit 1; }
srv=$(TIER_SYSD_IMAGE=$TIER_IMG_SYSD_WAF tier_run_sysd srv --cap-add NET_ADMIN) || { bad "server"; tier_result; exit 1; }
sleep 5; P=$(tier_pass); I=/usr/local/serverscrub
tier_exec "$srv" "dnf -y -q install rsyslog >/t/dnf.log 2>&1; systemctl start rsyslog; systemctl is-active rsyslog" | sed 's/^/   rsyslog: /'
tier_exec "$srv" "$TIER_SRC_COPY
  cd /w && bash install.sh --mode standalone --admin-user owner --admin-pass '$P' --no-waf-pkg </dev/null >/t/install.log 2>&1" \
  && ok "install" || bad "install: $(tail -3 "$TIER_TMP/install.log" | tr '\n' ' ' | cut -c1-200)"
V=9.9.9.9
# pure-ftpd "installed", so FTP is watched.
tier_exec "$srv" "touch /etc/pure-ftpd.conf; useradd -m cust1 2>/dev/null
  php -r \"define('SG_ROOT','$I'); require '$I/backend/config/config.php'; require_once '$I/backend/lib/Database.php'; foreach (['bf_enabled'=>'1','bf_threshold'=>'5','bf_auto_block'=>'1','ng_scan_ports'=>'3'] as \\\$a=>\\\$b) Database::setSetting(\\\$a,\\\$b);\"
  su cust1 -c 'for i in \$(seq 40); do
    logger -p authpriv.notice -t \"sshd[2211]\" \"Failed password for root from $V port 22 ssh2\"
    logger -p mail.info -t dovecot \"imap-login: Disconnected (auth failed, 1 attempts in 2 secs): user=<a>, method=PLAIN, rip=$V, lip=10.0.0.1\"
    logger -p ftp.info -t pure-ftpd \"(?@$V) [WARNING] Authentication failed for user [a]\"
    logger -t kernel \"Firewall: *TCP_IN Blocked* IN=eth0 OUT= MAC=00 SRC=$V DST=10.0.0.1 LEN=44 TTL=40 PROTO=TCP SPT=40000 DPT=\$((1000+i)) WINDOW=1024 RES=0x00 SYN URGP=0\"
  done'; sleep 2
  for f in secure maillog messages; do echo \"\$f: \$(grep -c $V /var/log/\$f 2>/dev/null || echo 0)\"; done | tr '\n' ' '; echo \"journal: \$(journalctl -q --no-pager _COMM=logger 2>/dev/null | grep -c $V)\"" | sed 's/^/   fake lines landed: /'
r=$(tier_exec "$srv" "cd $I && php -r 'define(\"SG_ROOT\",\"$I\"); require \"backend/config/config.php\"; foreach (glob(\"backend/lib/*.php\") as \$f) require_once \$f;
  \$b=BruteForce::run(); \$n=NetworkGuard::run();
  \$a=Database::fetchAll(\"SELECT service, COUNT(*) n FROM brute_force_attempts WHERE ip_address=?  GROUP BY service\", [\"$V\"]);
  \$o=Database::fetchAll(\"SELECT ip_address, blocked FROM brute_force_offenders WHERE ip_address=?\", [\"$V\"]);
  \$s=BruteForce::stats()[\"sources\"];
  echo json_encode([\"attempts\"=>\$a,\"offenders\"=>\$o,\"scan\"=>\$n[\"scan\"][\"ports\"]??[],\"ssh\"=>\$s[\"ssh\"][\"log_path\"],\"ssh_refused\"=>\$s[\"ssh\"][\"refused\"]]);' 2>&1 | tail -1")
echo "   result: $r"
[[ "$r" == *'"attempts":[]'* ]] && ok "no fake SSH, mail or FTP line counted as an attempt by $V" || bad "FAKE LINES COUNTED: $r"
[[ "$r" == *'"offenders":[]'* ]] && ok "$V is not an offender, so never blocked" || bad "$V RECORDED AS OFFENDER: $r"
[[ "$r" != *"\"scan\":{\"$V\""* ]] && ok "no fake kernel line made $V a scanner" || bad "FAKE KERNEL LINE MADE A SCANNER: $r"
[[ "$r" == *'journal'* ]] && ok "SSH is read from the journal, and the panel says so" || bad "ssh source: $r"
[[ "$r" == *'syslog'* ]] && ok "the panel says why /var/log/secure is not read" || bad "no reason given: $r"
tier_exec "$srv" "nft list ruleset 2>/dev/null | grep -c $V; grep -c $V /etc/csf/csf.deny 2>/dev/null || true" | tr '\n' ' ' | sed 's/^/   firewall entries naming the victim: /'; echo
tier_result
