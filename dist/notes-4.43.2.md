# ServerScrub 4.43.2

[4.43.2] - 2026-12-29

### Fixed
- **Mail Shield scanned no mail, and the panel said it was on (SERV-251).**
  Exim runs the inspector as `exim_user:exim_group`, which is mailnull:mail
  on cPanel. Its policy and learned-fingerprint files were given mailnull's
  own group, so the inspector could not read them. It ran with no policy and
  no virus scanner, and on production every message was logged `scan=none`.
  The files now take the group from `exim -bP exim_group` (fallback `mail`),
  which also covers plain-Linux Exim. Every rewrite fixes the group on
  existing files too, including the hourly check's. A probe now runs the
  real inspector as Exim does: Exim's uid and gid, and only the
  supplementary groups that list the Exim user. It runs on enable, hourly,
  and in the install self-check. The self-check FAILs and the panel shows
  ON BUT NOT SCANNING, in red, whenever the inspector does not scan.
- **The WAF page said Blocking and "only watching" at the same time
  (SERV-248).** After Apply Mode switched the WAF to Blocking on production,
  the engine card said Blocking. The amber banner above it kept "The WAF is
  only watching, not blocking", because it showed the hourly health check
  from before the switch. Every applied mode change now re-runs the check,
  from the panel, the header, the CLI or a re-apply. The page shows the new
  result at once. A change that fails leaves the check alone, and a check
  that cannot run says so instead of showing the old answer.
- **Damaged database indexes were found every night and left alone
  (SERV-245).** The nightly integrity check reported a wrong entry count in
  the blocked-IP index on production. It wrote a log line and one event,
  nothing on the dashboard said so, and lookups through that index can
  miss rows. Now every check's result is kept, and the dashboard shows a red
  banner while it fails. Damage confined to indexes is rebuilt with REINDEX,
  automatically at night (setting `db_auto_reindex`, on by default) or with
  one click, after a verified backup in `database/backups` (3 kept). With no
  room for the backup nothing is changed and the banner says why. Page or
  tree damage is never touched: the banner gives the manual steps.
  `serverscrub db-check --repair` does the same from the shell.
- **A scheduled scan started in the middle of an update and died
  (SERV-246).** The installer stops every scan before replacing the code;
  the cron did not know an update was running and started a new one after
  that stop. The scheduler and the minute customer-scan cron now start
  nothing while an update or install runs. A failed update clears the hold;
  a hold whose process is gone, or older than 30 minutes, is ignored.
- **A queue read that timed out showed "queue empty" (SERV-243).** Once
  every command was bounded, several callers took the empty output of a
  killed command as an answer. The Mail Queue page showed an empty queue,
  and cached it. The message view said "no longer in the queue". The frozen
  count was whatever grep saw before the kill. Firewall rules reported
  success while iptables, stuck on its lock, had applied nothing. Each of
  these now reports a timeout as failed or unknown and never caches it.
- **27 more commands could still hang the panel (SERV-243).** After 4.43.1,
  MailGuard, MailQueue, Firewall, OwnClamd and Scanner still ran 27
  commands with a plain exec(). That covered the queue view, the message
  view, holds and deletes, sending limits, firewall rules, CSF reloads,
  freshclam and the clamd unit start. Several ran inside a panel request,
  against the same Exim that ignored SIGTERM on production. All of them now
  go through the bounded runner, each with its own limit: 20 s for a queue
  count or a message, 60 s for a full queue listing, 10 s for one firewall
  rule, 120 s for a reload, 900 s for freshclam. A queue listing cut short
  is no longer read as "these messages are gone". A new critical test fails
  on any new command call outside the bounded runner.
- **A hung Exim test message made enable wait twice as long, and the alert
  said the wrong thing (SERV-243).** After the test message timed out, the
  rollback sent it again through the restored config. That doubled the time
  (193 s at the 90 s limit) and raised "ROLLBACK ALSO FAILS VALIDATION" over
  the operator's own block, restored byte for byte. Now the restored config
  gets `exim -bV` only. The alert and the panel say the block was restored,
  checked by reading it back, and that the test message was not re-sent.
- **The Mail Shield panel blamed "another change" for a missed status read
  (SERV-243).** One failed poll (a network blip or a 5xx) was reported as
  "Another Mail Shield change replaced this one". It now keeps polling and
  says when the status could not be read.

---

Full history: https://github.com/admin-lagoonspace/cP-Defender/blob/main/CHANGELOG.md
