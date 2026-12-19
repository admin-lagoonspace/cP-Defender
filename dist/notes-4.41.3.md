# ServerScrub 4.41.3

[4.41.3] - 2026-12-19

### Added

- **A site's own `.htaccess` holding the attacker's lock is cleaned.** The
  attacker's blocks are removed and every other line stays; the site is
  asked before and after and the file is put back if it answers worse. A
  file infected again is cleaned again after a wait, and after three times
  automatic cleaning of it stops with one critical alert. The cleaning can
  be undone, and works only while "Stop reinfection automatically" is on.

- **The PHP Hardening page says whether one site can read another's
  database password.** Two things make that possible together: Apache
  following a link one account makes into another (Symlink Protection off,
  cPanel's default) and a `wp-config.php` the other account can reach. The
  product said nothing about either. The page now shows link protection as
  on, off, protected another way (CloudLinux, kernel patch), does not apply
  (LiteSpeed, nginx) or could not be determined, and lists every
  `wp-config.php` another account can really read, judged on the file and
  every folder above it. Where PHP runs as a shared user that user counts as
  another account, and 600 is never advised there. Both open is one high
  warning. Advice only: nothing is changed, no file is read. Checked daily
  and by "Check again"; at most 5,000 sites and 60 seconds, the rest counted.
- **BackWPup's restore guard and GoDaddy's sign-on plugin are left alone.**
  A production site lost `uploads/backwpup-restore/index.php`, the three-line
  file BackWPup writes to answer 404, and GoDaddy's `mu-plugins/sso.php` was
  reported critical on every site that had it. Both are now known by their
  exact bytes at their own place. The same names with any other content,
  such as reading the request or running code, are judged as before. Restore the quarantined copy from
  the Quarantine page.
- **Quick scan reads every file in an account home, and says so.** It
  already walked whole homes, but `~/.trash` was skipped by name and programs
  in `~/logs`, `~/access-logs` and the stats folders were excluded with the
  logs. Both are now read and anything found there is only reported, labelled
  where it was found. Quick reads `public_html` first and mail last, and from
  mail only messages with an attachment that can run code (none over 25 MB),
  so a mail-heavy account no longer spends its file limit before reaching
  the rest of the home. The Scanner page says what each type covers, and a
  finished scan lists what it did not read. The built-in exclusions list no
  longer claims `.cache` is skipped: it has been read since 4.37.11.
- **Scrambled pages that show search engines a different site are found by
  what they do.** Two replaced `index.php` pages gave visitors an empty page
  and search engines a full one; until now only their exact copies were
  known. Code scrambled with jumps that fetches a page from elsewhere and
  chooses by the request what to show is now found under any name, by the
  scans and the monitor alike.
- **Small pages that download code and run it are found.** Two pages of
  about 1.6 KB at site roots fetched PHP from outside into a variable and ran
  it, and were missed by the scan and the monitor for days. The download
  flowing into the run is now the rule, whatever the file is called.
- **Confirmed malware that scans only reported is now taken, on two signs.**
  Nine rules that reported, and left live, files confirmed as malware by
  hand now act when a file shows two independent signs, one of them about
  what the code does: a request value reaching execution, decoded or
  downloaded code being run, hidden names, a place no code belongs, a
  disguised name, or a file that does nothing else. One sign is still only
  reported, so genuine plugins with one alarming trait stay. The finding
  lists its signs, the file is quarantined with a copy and never deleted,
  and the scans and the monitor give the same answer.
  A loader's payload hidden under a media name is moved with it, and two
  files that restore each other are moved together, or, where one is a
  theme's `functions.php`, left in place with one critical alert.
- **A hidden PHP daemon restarted by cron is found and taken out.** One
  account ran it and a second held a dormant copy, with no record in
  ServerScrub: 123-144 KB of PHP on one line under a hidden hex name in the
  home, `~/.cache` and `/tmp`, started every minute by a user crontab. Twelve
  copies of the family are now known by hash, and the shape is judged too:
  one-line PHP that forks, detaches and runs commands is quarantined (with a
  copy) under a hidden hex name or when cron runs it, and reported otherwise.
  The crontab line and a detached process running it are reported, never
  edited or stopped. An unreadable crontab folder or `/proc` reads "not
  checked". Scan and monitor.
### Changed

- **Deleting stuck queued mail is off for new installs, and has a switch.**
  Mail queued for 72 hours or more was deleted hourly, up to 500 messages a
  run, on every install, and the first pass could run minutes after
  installing. Deleted mail cannot be recovered, and the panel had no way to
  turn it off. New installs now start with it off; Mail > Settings has the
  switch and the age (24 hours to a year). A server that already had it on
  keeps it on. (SERV-101)

- **Country lookups are made on the server, from a local database.** Every
  reputation check sent the address, often a real visitor's, over plain
  HTTP to a free service whose terms forbid commercial use. Countries now
  come from DB-IP's free country database (CC BY 4.0, credited in the
  panel), fetched over HTTPS once a month by the reputation job. The network
  owner (ASN) came from the same service and is no longer shown.
- **The trial is 14 days.** It was 3. It still counts from the first
  install, so a server installed in the last 14 days without a licence runs
  again until day 14, and a licence ever entered still ends it. The
  installer's closing box and the install guide say 14 days too; the
  installer takes the number from the product rather than its own text.

### Fixed

- **Standalone sign-in: a try that cannot be counted is refused.** While the
  panel's database was busy for more than ten seconds (an update, a scan's
  writes, a clean-up), failed sign-ins were not counted and every try went
  ahead, so the limit on guessing was off for that time. Such a try now gets
  "busy, try again" (503 with Retry-After) before the password is looked at,
  and it is not counted against anybody, so nobody is locked out by it. The
  SSH tunnel still lets the owner in.

  Known issue, to be fixed in the next version: a website or other account
  on the server itself still gets its tries while they cannot be counted,
  one a second, as the owner's tunnel does.

- **Uninstall could leave ServerScrub running and its folder behind, and say it
  had removed it.** If the 15-minute scheduler had started just before the
  uninstall, it kept running against the deleted files, and its next log line
  made /usr/local/serverscrub again. Uninstall still returned success. Now
  uninstall removes the cron job and marks the install as going before it
  stops anything. It stops root's processes that run a program from the
  install folder, however they were started, but never one that only names
  the folder, and never itself or its own output pipe.
  It waits for each to exit and removes the folder twice if needed. If
  anything is left, it says "NOT fully removed" and exits 1. The scheduler
  will not start, or go on to its next task, during an uninstall, and the log
  no longer makes a removed folder again.

- **A web-shell kit's shell could be left behind when its php.ini was removed first.**
  The shell in a chain of random folders is reported only when the kit's
  php.ini or .htaccess is beside it, and that was checked on disk. The high
  policy deletes the kit php.ini, so a scan that reached it before the shell
  did not report the shell. Which file came first depended on the
  filesystem's listing order: Docker read the shell first, an AlmaLinux XFS
  host read the php.ini first. Kit config found during a scan now counts for
  its folder until the scan ends, even after the file is deleted.

- **Preflight runs at the same time no longer fail each other.** The
  lib-standalone check wrote every probe to one shared file,
  `%TEMP%/sg-libload/probe.php`, so concurrent preflights overwrote each
  other's probe and reported working libs as "failed to load" at random. Each
  run now uses its own temp folder (also for its SQLite file, which sat in the
  repo's `database/`) and removes it when it ends.
- **"Protected by its folder" is no longer said of a wp-config.php another
  account can read.** The folders above a file were judged by mode bits
  alone, so an access list on public_html letting an account through was
  missed. In testing, three files shown as protected were read by a second
  account. The web server's user was only counted when PHP ran as Apache's
  module, but Apache follows a link as that user under every handler. Folder
  access lists are now read (once per folder per check), and the web
  server's user is counted whenever it can reach the file: always when PHP
  runs as Apache's module, otherwise only while link protection is off or
  unknown. A folder whose list cannot be read gives "could not be
  determined".

- **Install no longer needs the `sqlite3` command, and uninstall takes its
  quarantine options again.** Nothing runs the command since install and
  uninstall read the database through PHP, but a server with no package
  for it was refused the install. `uninstall.sh --keep-quarantine` and
  `--delete-quarantine`, in its own usage and in INSTALL.md, were refused
  as unknown options since 4.40.4. Both are accepted again.
- **Genuine library files in look-alike folders are no longer quarantined.**
  4.41.2 quarantined a genuine library file of a mail plugin on production
  because the plugin's current file list no longer had it; Composer libraries
  often sit in folders named like their parent (phpmailer/phpmailer,
  dompdf/dompdf), and taking them breaks mail, PDFs and payments. Such a file
  is now only reported, and taken only when its own code shows it is
  malicious; one an older version of the plugin shipped is reported as left
  over, low. Files this rule already took are listed once after the update
  for you to check and restore; none is restored automatically.

- **The quick scan finds code attachments it used to miss.** Encoded
  attachment names, attachments that come after a large first part, and
  archives, disk images, web pages and SVG files sent as attachments are
  now looked at.

- **A plugin's own "no PHP here" `.htaccess` is no longer quarantined.**
  Since 4.40.0 a deny-only file listing PHP in several spellings
  (`php|PHP|Php|pHp|phtml`) was treated as an attacker's lock once it sat
  in a plugin, theme or core folder, and both the scan and the live monitor
  moved it, leaving that folder unprotected. Such a file locks nothing in,
  so it is now left alone. The lock without "suspected" is still caught by
  the `py` and `exe` its list carries. Files already quarantined can be put
  back with Undo in Settings.

- **The folder-watch limit goes to 5,000,000, and opening a page no longer
  resets it.** Opening the Monitor page wrote the profile's own number over
  the stored limit (Thorough: 100,000), and "Apply Limits" then stored it;
  a server raised to 1,000,000 was back at 100,000 without anyone choosing
  that. The monitor, the settings API and both fields now share one range,
  100 to 5,000,000; anything else is refused with the range and nothing from
  that request is stored. A save sends the limit only when it was edited, a
  profile that would lower it asks first, a failed load disables saving, and
  each change is logged with both numbers and who made it. The memory and
  kernel guards now always apply: a high setting used to switch the memory
  guard off. The guard counts the monitor's own memory per folder too. The
  installer no longer lowers the kernel's watch limit: it raised 8,000,000
  back down to 1,048,576 on every run. Beside both fields: "Watching X of Y
  folders", the limit in use and what decides it.
- **Plugins' "Silence is golden" files are no longer flagged in look-alike
  folders.** 4.41.2 flagged empty guard `index.php` files of Slider
  Revolution and Redux for review on several sites. A file of at most 1 KB
  that holds only comments, and at most a 403/404 header and an exit, is
  now left alone, whatever the plugin or folder; anything that runs code is
  judged as before. Such findings already in the panel are withdrawn by the
  next scan.

- **An incomplete scan says how much was not checked, and why.** The card
  said only "Last scan incomplete" and blamed a per-account limit whatever
  the cause, which could be read as clean or as failed. It now reads
  "Incomplete: N files not checked" in amber, with the reason for each
  account, and never shows a number it does not have. When an account
  stopped at a file, time or depth limit, its unread files have no count,
  so the card says "at least N"; the Clean tile turns amber and counts
  only files the scan read; the server-scan line no longer reads
  "stopped: 1 2 of 2 home dir(s)".

- **Bot shield reads Apache's log on AlmaLinux and Rocky, and says when it
  reads none.** Plain Apache there logs to `/var/log/httpd`, which bot shield
  never looked in, so it read nothing and showed zero requests as if it were
  watching. It now reads that log; with no readable log the panel shows "No
  log" and the analysis says bots are not watched. The result message also
  showed 0 every time, reading two fields the server never sent.
- **Brute-force protection reads mail and FTP failures beyond cPanel's
  defaults.** Mail failures on Debian and Ubuntu (`/var/log/mail.log`,
  including postfix SASL) and failed logins to vsftpd and proFTPD were never
  read, while the panel showed a found log with no attempts. They are read
  now, and an FTP server this version does not understand is shown as not
  watched. An access log that exists but is empty (cPanel's own
  `access_log`, where traffic goes to the domlogs) now reads "No log
  entries read" in amber, and the analysis warns instead of reporting
  "0 bot requests found" as a success.

  watched. A source that is not watched shows a dash instead of
  "0 in 24h".

- **Uninstall keeps the list of quarantined files' original paths without the
  `sqlite3` command.** Without that command, which the installer never adds,
  uninstall wrote no list and said "the database lists no quarantined
  files" about a database it had not opened; once the install folder was
  gone, a wrongly quarantined file could no longer be put back where it
  was. Install and uninstall now read the database through PHP, and a
  database that cannot be read is called unreadable. The PHP is one that
  answers as the command-line PHP, and the query goes in on its input:
  cPanel's `php` wrapper refuses a multi-line argument, which made a
  readable database look unreadable there and wrote no list again.

- **A site's own `.htaccess` is no longer moved because the lock is in it.**
  A file holding the attacker's PHP lock beside the owner's rules (a 410
  rule, WordPress's rewrites without their BEGIN/END lines, or an address
  limit on `wp-login.php`) was judged to be only the lock and quarantined,
  taking the owner's rules with it; losing the rewrites breaks every page
  but the home page. Such a file now stays, flagged. Removing only the lock
  lines is not part of this release.

- **A WordPress file rewritten after every repair raises an alarm instead.**
  Two sites had their official `index.php` put back 94 and 62 times in a day,
  each time infected again within minutes, and the panel only ever said
  "repaired". After three repairs of one file in 24 hours it is no longer
  repaired: the site reads not clean, one critical alert names the file and
  any process running inside that site, and nothing is stopped automatically.
  `core_repair_max` sets the number; 0 turns it off.

- **A folder that changes while it is scanned is read or named.** An
  account could make the scan miss one of its folders without any warning.
  The walk now checks which folder it actually opened and looks again; a
  folder it still cannot read is named and the account reads incomplete,
  never clean. The no-scan marker is checked by the folder's own path only,
  and never honoured at `/`.

---

Full history: https://github.com/admin-lagoonspace/cP-Defender/blob/main/CHANGELOG.md
