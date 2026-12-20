# ServerScrub 4.42.0

[4.42.0] - 2026-12-19

### Added

- **Mail Shield scans script mail on Exim (SERV-146).** PHP mail() and
  sendmail never pass Exim's DATA ACL, where Mail Shield sat, so a hacked site
  mailing malware through PHP went out unscanned and the panel said "not
  scanned, only counted". Script mail now goes through the same inspector from
  acl_not_smtp (cPanel's custom_begin_outgoing_notsmtp_checkall; an operator's
  own rules there are kept). It is held only for confirmed malware (a ClamAV
  official signature or a ServerScrub fingerprint), with one-click release;
  every other hit is delivered with the X-ServerScrub-MailShield header, never
  re-subjected, and alerted once per user, script and rule. A local test
  message goes through the new block before Exim is restarted, because a
  broken acl_not_smtp would fail every PHP mail() on the server. The panel
  says exactly what script mail gets, and names the insertion point or virus
  scan when either is missing.

- **WordPress administrator watch, with a one-click lock-out (SERV-89,
  SERV-66).** In a live intrusion the attacker wrote a new password straight
  into the database on the site owner's existing account, logged in as the
  owner, installed WP File Manager and uploaded a control panel; nothing on
  disk was bad until the last step. A week earlier the same server carried
  22,148 administrators matching attacker patterns in 101 databases, and
  nothing surfaced them. The weekly database scan could see a bare MD5, but
  kept no memory, and WordPress replaces the MD5 at the next login, so the
  one strong sign was usually gone before it looked. Now every site's
  administrators are compared with the last check every 10 minutes
  (`backend/cron/admin-watch.php`, every minute from cron, niced, one
  connection at a time, 5 seconds per site, 5 minutes per round, resuming
  where it stopped): a bare MD5, the same hash on several sites, and email
  plus password changed within a day are critical; a changed email, a new
  administrator or rights given are high; a password changed in WordPress's
  own format is medium. A file manager installed within an hour of a login
  from a new address, or of a critical alert, is critical -- on a multisite
  also when it is activated on a sub-site or network-wide. The hash is never
  stored, only a keyed fingerprint. A site that cannot be read shows
  "administrators not checked" with its last good check, never "no changes".
  The lock-out is a button, never automatic: a root-only backup first, then
  per site in one transaction a random password, sessions and application
  passwords ended, resets cancelled, the last known email restored, rights
  removed and the file manager deactivated, each part optional. Undo and
  "Give access back" are beside it; the account is checked again after 1 and
  10 minutes and a reversal is one critical alert advising a new database
  password.

- **Mail Shield (SERV-115): attachment policy, ClamAV in the mail path,
  outbound holds and a mail quarantine.** In December a hand-written Exim block
  tagged phishing and refused malware for a month, about 19,800 messages, and
  nothing in the product knew it existed: not whether it was still there after
  a cPanel update, not what it refused. Mail Shield replaces it with one
  product-managed block in cPanel's `ACL_EXISCAN_BLOCK/custom_begin_exiscan`
  (never `/etc/exim.conf`). The hand-written block is backed up under
  `/home/serverscrub-backup/exim/` and restored byte-identical on disable; the
  defaults reproduce what it did (phishing tagged and delivered, malware
  refused). Off until an operator turns it on.
  - Executables, scripts, shortcuts, `invoice.pdf.exe` and MZ bytes under a
    document name are quarantined (inside zips too); macro documents,
    password-protected archives, HTML smuggling and disk images are flagged
    and delivered with `X-ServerScrub-MailShield` and a subject prefix. Each
    rule has its own action; an allow-list exempts senders, domains or a
    sha256 from the rules, never from malware.
  - Web-shell feed hits (rfxn, PHP-malware-finder) are report-only in mail
    whatever they do to files: tagged and delivered, never refused or held.
    Learned fingerprints are matched against attachments, report-only.
  - SMTP-authenticated mail is scanned too. A mailbox that sends malware,
    phishing or bulk (5x its own 7-day hourly median and 200/hour) is alerted
    and its further mail held until released, on by default; a transactional
    mailbox held is raised as critical. Script mail (PHP `mail()`) is never
    held and is not scanned, and the panel says so. Detections and holds are
    listed on Spam Monitor with one-click release; a banner shows on every
    page while any hold is active.
  - FAILS OPEN. While building it, one bad Exim argument made every message
    get "451 Temporary local problem". The block now delivers when the
    inspector cannot answer; clamd down or slow delivers unscanned, counted as
    such, with one alert per outage. Every Exim change is validated with a
    test message through `exim -bh` (Exim compiles an ACL on first use, so
    `-bV` alone passes a broken one) and rolled back without a restart if it
    fails. An hourly check puts the block back if a cPanel rebuild drops it.
  - Quarantine under `/home/serverscrub-mailquarantine`, 30 days, capped at
    2 GB / 5,000 messages (when full, quarantine hits are refused, not
    delivered). Release delivers once to the original recipients; delete logs
    each id first. Quarantined mail leaves Exim's queue, so MailGuard's frozen
    alert, `pruneStale()` and Exim's frozen timeout cannot touch it.
  - Counts (scanned, refused, quarantined, flagged, not scanned and why,
    released) come from Exim's log and the store only: "refused" needs Exim's
    own refusal line.
  - `serverscrub mail-shield status|enable|disable|check|move`; uninstall
    takes Mail Shield out of Exim and keeps quarantined mail.
  - Spam Monitor now recognises `dovecot_plain` logins as authenticated sends
    (only `*_login` was), needed for the per-mailbox baseline.
  - Exim on cPanel only, until 4.44.0: on plain Linux, or with another mail
    server, Mail Shield stays off and the page says why.

### Fixed

- **An account could get any address blocked by writing log lines.**
  Brute-force blocking (SSH, mail, FTP) and port-scan detection read
  `/var/log/secure`, `maillog`, `mail.log` and `messages`. Syslog fills
  these files, and any account or website script can write to syslog, so
  a made-up failure "from" any address counted against that address. This
  was already true in 4.41.3. Now no file fed by syslog is read for
  blocking. sshd, Dovecot, Postfix and pure-ftpd are read from the journal,
  using details an account cannot set (the sending user and service). Kernel
  drops are read only from the kernel. Daemons' own log files are read only
  where no account can write to them. The address is taken from where the
  daemon itself writes it, so a crafted user name or mail greeting cannot
  pick it. Where no such source exists the panel says so, and nothing is
  blocked from that log.

- **Anyone on the internet could get an address blocked through text they
  typed.** A trusted log still carries what clients send: mail recipients
  and greetings, FTP and SSH user names. The brute-force patterns searched
  anywhere in a line, so one mail to a crafted recipient wrote enough
  "failed logins" into Exim's log to block any address, with no login at
  all. This was already true in 4.41.3. Every mail, FTP, SSH and cPanel
  pattern now starts at the beginning of the daemon's own message and takes
  the address from the field the daemon writes. Exim's current log layout
  (`H=`) is now read, and Debian's pure-ftpd-mysql, -postgresql and -ldap
  services are watched.

- **The server's own connections out were blocked as attacks (SERV-164).**
  Port-scan detection and the connection-flood limit counted the server's
  own outgoing connections, such as WordPress update checks, as attacks on it.
  On a live server this blocked api.wordpress.org for three days, and every
  site lost update checks and plugin installs. Both now count only
  connections that came in, to a port the server listens on. The server's own
  addresses, its DNS resolvers and the update servers it calls are never
  acted on, and blocks the old rule left on them are lifted on the first run
  after the update. The detectors now also skip the operator's whitelist
  when recording; before, it was applied only when blocking.

- **Port-scan detection now sees port scans.** It saw none: a probe of a
  closed port is reset at once and leaves nothing in the socket table, so a
  scan of 4,000 ports by nmap or a plain connect scan counted 0. On servers
  where ServerScrub runs the firewall (nftables, or iptables with ipset), the
  kernel now remembers each new incoming connection attempt for 15 minutes,
  and an address trying many ports is recorded as a scan. Under CSF or
  firewalld, which own the rules, ServerScrub reads the firewall's own drop
  log, from the kernel only (the journal's kernel transport or
  `/dev/kmsg`, never a file that syslog feeds, which any account can write
  to). That needs CSF's `DROP_LOGGING = "1"` or firewalld's `LogDenied`
  turned on. CSF logs at most 30 drops a minute for all sources together,
  so a fast scan shows only its first few ports, and on a busy server a scan
  can go unseen. ServerScrub never changes either firewall's
  settings. With drop logging off, scans are not seen, and the firewall page
  says so and names the setting to change.

- **JetBackup's daemon was reported as a hidden PHP back door (SERV-165).**
  4.41.3's check for a detached, renamed PHP process matched any such
  process, including JetBackup's own (packaged PHP run as root by systemd,
  in JetBackup's own folder). It now needs a sign the attacker cannot fake:
  the process runs as an account, its working folder is gone, or that
  folder or its PHP binary is in a home or temporary folder. A process
  finding can now be marked not malware, and stays cleared after a restart;
  it was refused with "File is gone from disk".

- **JetBackup is now trusted, built in.** Its backup jobs run JetBackup's
  PHP as root inside the account being backed up, which the rule above
  would still have reported. Trust rests on what a look-alike cannot copy.
  A file is trusted only if a JetBackup package owns it and `rpm -V` (or
  `dpkg -V`) shows it unchanged. A process is trusted only if it runs as
  root from such a file, under JetBackup's own name, and not in a deleted
  folder or beside the hidden daemon's file. Folders are trusted only if
  JetBackup's own API lists them as local destinations, workspace or
  downloads. These are never flagged, recorded or quarantined, by the scan
  or the monitor, on cPanel and plain Linux, and no exclusion can remove
  this. Anything else that only looks like JetBackup is scanned like any
  other file: a JetBackup-like name, a file placed in JetBackup's folders,
  a cron line. A JetBackup package file that no longer matches its package
  is reported and left in place. A new critical test covers JetBackup,
  cPanel, CSF, Imunify360, CloudLinux, LiteSpeed, Softaculous, ClamAV,
  MariaDB, Exim, Dovecot and PHP-FPM processes and cron lines.

- **Mail Shield delivered EICAR when a web-shell feed matched it first.** On
  the test server EICAR, inbound and script-sent, was delivered with a
  report-only header: clamd's stream scan stops at the first match, which was
  rfxn's `{HEX}test.test.eicar.1040.UNOFFICIAL`, and feed hits never refuse
  mail (req 15). ClamAV's own `Eicar-Test-Signature` was never seen, and any
  real malware a web-shell feed matched first would have gone the same way.
  When a report-only feed matches first, the inspector now asks clamd for
  every match (`ALLMATCHSCAN`, on a private copy clamd can open), and a ClamAV
  malware or phishing match decides as usual; feed-only matches stay
  report-only. If clamd cannot list every match, the message is held in the
  quarantine for a human rather than passed as report-only. Checked against
  the real clamd on the test server: refused, `sig=Eicar-Test-Signature`.

- **Script-sent mail with malware is held, not refused (SERV-146).** PHP
  `mail()` has no SMTP client to refuse to; such a message now goes to the
  quarantine. Applies where the caller passes `--origin script` (the Postfix
  milter); Exim does not scan script mail yet.

- **WordPress database findings are re-checked by every sweep (SERV-136).**
  9,069 rogue-administrator findings stayed open on a live server when all
  but 6 of those users had been demoted: nothing ever re-checked an open
  finding, so the panel kept calling demoted users rogue administrators and
  the six real ones were buried. Each sweep now clears what it finds no
  longer true -- user gone or no longer an administrator, MD5 replaced,
  option or post gone -- as `cleared` with a one-line reason and the time,
  and reopens the same row, with its history, if it comes back. `accepted`
  and `resolved` stay the operator's. A site whose database could not be
  read, or a check that hit its limit, clears nothing and is marked "not
  re-checked on <date>". The panel lists open findings, with the cleared
  count one click away. A finding still true for other reasons now says
  what is true now, instead of a reason that no longer holds (a replaced
  MD5 was still named). The first sweep after the upgrade clears the
  backlog; the sweep log line gives the count (Gabbar: put the prod number
  here).

- **An administrator with a bare MD5 password is no longer "export it, then
  delete it".** That is what an attacker writes over the owner's own
  account; deleting it deleted the owner. The weekly scan now says lock it,
  do not delete it.

### Added

- **Mail Shield (SERV-115): attachment policy, ClamAV in the mail path,
  outbound holds and a mail quarantine.** In December a hand-written Exim block
  tagged phishing and refused malware for a month, about 19,800 messages, and
  nothing in the product knew it existed: not whether it was still there after
  a cPanel update, not what it refused. Mail Shield replaces it with one
  product-managed block in cPanel's `ACL_EXISCAN_BLOCK/custom_begin_exiscan`
  (never `/etc/exim.conf`). The hand-written block is backed up under
  `/home/serverscrub-backup/exim/` and restored byte-identical on disable; the
  defaults reproduce what it did (phishing tagged and delivered, malware
  refused). Off until an operator turns it on.
  - Executables, scripts, shortcuts, `invoice.pdf.exe` and MZ bytes under a
    document name are quarantined (inside zips too); macro documents,
    password-protected archives, HTML smuggling and disk images are flagged
    and delivered with `X-ServerScrub-MailShield` and a subject prefix. Each
    rule has its own action; an allow-list exempts senders, domains or a
    sha256 from the rules, never from malware.
  - Web-shell feed hits (rfxn, PHP-malware-finder) are report-only in mail
    whatever they do to files: tagged and delivered, never refused or held.
    Learned fingerprints are matched against attachments, report-only.
  - SMTP-authenticated mail is scanned too. A mailbox that sends malware,
    phishing or bulk (5x its own 7-day hourly median and 200/hour) is alerted
    and its further mail held until released, on by default; a transactional
    mailbox held is raised as critical. Script mail (PHP `mail()`) is never
    held and is not scanned, and the panel says so. Detections and holds are
    listed on Spam Monitor with one-click release; a banner shows on every
    page while any hold is active.
  - FAILS OPEN. While building it, one bad Exim argument made every message
    get "451 Temporary local problem". The block now delivers when the
    inspector cannot answer; clamd down or slow delivers unscanned, counted as
    such, with one alert per outage. Every Exim change is validated with a
    test message through `exim -bh` (Exim compiles an ACL on first use, so
    `-bV` alone passes a broken one) and rolled back without a restart if it
    fails. An hourly check puts the block back if a cPanel rebuild drops it.
  - Quarantine under `/home/serverscrub-mailquarantine`, 30 days, capped at
    2 GB / 5,000 messages (when full, quarantine hits are refused, not
    delivered). Release delivers once to the original recipients; delete logs
    each id first. Quarantined mail leaves Exim's queue, so MailGuard's frozen
    alert, `pruneStale()` and Exim's frozen timeout cannot touch it.
  - Counts (scanned, refused, quarantined, flagged, not scanned and why,
    released) come from Exim's log and the store only: "refused" needs Exim's
    own refusal line.
  - `serverscrub mail-shield status|enable|disable|check|move`; uninstall
    takes Mail Shield out of Exim and keeps quarantined mail.
  - Spam Monitor now recognises `dovecot_plain` logins as authenticated sends
    (only `*_login` was), needed for the per-mailbox baseline.

---

Full history: https://github.com/admin-lagoonspace/cP-Defender/blob/main/CHANGELOG.md
