# Changelog

All notable changes to Sentinel Gate are documented here.

Versioning (X.Y.Z):
  Z (patch) — fixes, UI work on a feature that already shipped, docs, refactors
  Y (minor) — NEW features, or an architectural change
  X (major) — reserved

Bumping Y for a fix inflates the version and hides what actually changed.
`scripts/check-version-bump.sh` enforces this and `publish.sh` will refuse a
release where the bump and the commits disagree.

## [Unreleased]

_Work lands here through the week. Gabbar turns this into a dated heading on
Friday and bumps the version once for the whole batch. Do not add a version
heading or touch VERSION mid-week._

## [4.43.3] - 2026-12-30

### Added
- **A read-only smoke check after every install (SERV-255).** After an install, the only check that production was healthy was someone clicking around. `scripts/prod-smoke.sh` now checks, in at most five minutes and without changing anything: the self-check, WAF refusals in the last 30 minutes (and which of them look like our own traffic), the Mail Shield inspector as the mail server's own user, sites, mail banners, the billing site, the licence check, load and the scheduler. A check that cannot run says UNKNOWN, never PASS.
- **Release tests on the test server (SERV-255).** A gate run on the test server could not release anything, because only stamps signed on this PC were accepted. Its stamps are now accepted when signed with that server's key, and are still refused for other code or a forged host.

### Changed
- **Installs and updates download from serverscrub.com only (SERV-250).**
  Servers used to fall back to a GitHub copy of each release, and the release
  host itself was filled by a scheduled job pulling from GitHub, which once
  stopped for three weeks without anyone noticing. Now the panel, `update.sh`,
  `upgrade.sh` and `get.sh` read serverscrub.com alone, and the release
  manifest names no other host: the per-build copy and the release notes sit
  under `serverscrub.com/releases/v<version>/`. Each release is pushed straight
  to the host and counts as published only once both download paths serve the
  build with its exact SHA-256. The old scheduled pull keeps working until the
  host is switched over. The release status page reads serverscrub.com only,
  and its GitHub row is gone, so the privacy page no longer lists GitHub.
- **Downloads move to www.serverscrub.com (SERV-250).** New installs and
  updates use https://www.serverscrub.com/releases. The bare
  serverscrub.com/releases keeps answering with no redirect, so servers
  installed earlier keep updating, and a release now fails if that address
  does not serve it. Release uploads accept only the release host's pinned
  SSH key and stop with a clear message if it changes.

### Fixed
- **The dashboard's Protection tile said "Could not check" on plain-Linux
  installs (SERV-261).** The standalone panel's helper passes only the modules
  it lists to the product, and `protection` was not on that list, so
  `protection/summary` was refused with a 404 that the page reads as "could
  not check". It is on the list now. A test compares the list with every
  module the router answers and every module the page asks for, so the next
  module added cannot be missed the same way; the existing check had missed
  this one because its pattern did not see a route guarded by a role check.
- **The daily WordPress core check stopped the scheduler for up to 45 minutes (SERV-260).** The core check, started in the background at 04:30, kept the scheduler's lock open for as long as it ran, so every run in that window skipped everything: due scans, blocks, signature updates. Background jobs no longer keep the scheduler's lock, and the scheduler runs normally while the core check works. The core check still runs one at a time. On Debian and Ubuntu, background jobs (scans, the core check, the real-time monitor, mail redelivery) were started with a stray argument and no output, because of a shell syntax only bash understands; they now start correctly there too. An automatic update started by the scheduler no longer keeps the scheduler's lock either.
- **Scheduled times ran in UTC, not the server's time (SERV-265).** Every time of day in the settings (scan, database sweep, rootkit check and the rest) was read in UTC: on a server in Toronto, a 05:00 scan ran at midnight. Times are now the server's own local time, the same all year, and the settings page shows the zone beside each time. On the day the clocks change, a time that is skipped runs at the first valid minute and a time that repeats runs once. **Check your scheduled times after updating:** saved times are not converted; they are now read as the server's local time, which is what they were meant to be. A time you moved to make up for the old behaviour should be moved back. If the server's zone cannot be read, times run in UTC and the settings page says so.
- **A web shell named `.phar` was never scanned or watched (SERV-226).**
  The scan and the live monitor opened a file as PHP only by its name, and
  `.phar` was not one of the names, so a shell saved as `x.phar` was never
  read while the same file as `x.php` was quarantined. A `.phar` is now read
  as PHP by both. A real phar archive is opened byte by byte, never run: its
  start-up code gets every rule, as a `.php` file does, and a match in the
  code packed inside it is reported and left for you to decide. Genuine tools
  such as composer.phar, wp-cli.phar and phpunit.phar stay silent. Archives
  over 2,000 files, 20 MB of code or 10 seconds are listed as not fully
  read, and one that will not open as an archive is checked as PHP text and
  says so. Packed content is unpacked a little at a time and stopped at the
  limit, whatever size the archive claims, so a small crafted file cannot
  exhaust the server's memory; gzip and bzip2 archives are both opened. The
  scan and the live monitor now also run under a memory ceiling (settings
  `scan_memory_mb`, default 2048, and `rt_memory_mb`, default 1024).
- **The WAF banner could stay wrong for an hour after a switch to Blocking (SERV-262).**
  On cPanel the switch restarts Apache, and the health check that followed
  sometimes ran before Apache was back. It stored "the self-test could not be
  sent" and the amber banner said so until the hourly check. The check now
  waits for Apache, at most 10 seconds. The WAF page also re-checks when the
  stored result is for a different mode than the one in force (for example
  after a change made outside the panel), or when an unanswered self-test is
  more than 30 seconds old, so a page reload shows the WAF as it is. A
  self-test that still gets no answer is reported as not known, never as a pass.
- **WAF Blocking mode no longer refuses these genuine requests (SERV-223,
  SERV-249, SERV-252, SERV-263, SERV-272).** On the first day of Blocking the OWASP
  rules refused a cache plugin clearing its own site's cache from the server
  itself (every 15 minutes), ServerScrub's own licence check, and real
  Contact Form 7 messages. A week of Watching mode had also shown Elementor's
  global classes save and WHMCS support tickets on the refusal list. Any
  server switched to Blocking would have refused the same. ServerScrub now
  ships a narrow exception for each one. Each names one method, one path, the
  OWASP rules that caused the refusal and, where it can, the one field. It
  never touches the final verdict rules. SQL injection, PHP code and
  `<script>` sent to those same paths are still refused, as is the cache
  request from any other address. The exceptions cover:
  - cache clearing (PURGE), only from the server's own addresses, which are
    looked up again on every install, update and mode change;
  - the licence check;
  - the Contact Form 7 submit endpoint;
  - Elementor's global classes;
  - the message field of WHMCS new-ticket and reply pages.
  - Laravel Livewire component updates, as Filament admin panels send them
    (SERV-272). On a live billing app, one person creating an invoice was
    refused 11 times in 11 minutes. Only the four rules that caused it stand
    aside, and only for Livewire's own requests. Anything in the address
    line is still checked by all of them.

  Earlier hand-written copies of these rules in cPanel's `modsec2.user.conf`
  are now reported as no longer needed: in the install and update output, and
  on the WAF card. The file itself is never changed. WPForms, Gravity Forms
  and Elementor Pro forms, the WHMCS knowledgebase and client-area pages, and
  ordinary admin-ajax requests were tested and passed without any exception.

## [4.43.2] - 2026-12-29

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

## [4.43.1] - 2026-12-28

### Fixed
- **Turning Mail Shield on or off hung the WHM panel (SERV-231, critical).**
  Every command Mail Shield ran was wrapped in `timeout N` without a kill,
  and its output was read until the pipe closed. An Exim that ignored SIGTERM
  during the config self-test kept running, so the request never returned:
  one enable held the panel for 5.7 hours. The Docker Exim exits on TERM, so
  no test caught it. Each command now gets TERM at its limit and KILL 5
  seconds later, sent to its whole process group. Children that leave the
  group are killed as well; a real Exim does this for every `${run}` child,
  and one was found still running on the test server. Output is read without
  blocking and the call always returns within the limit plus 10 seconds.
  A timed-out step counts as failed, never done. Enable and repair roll back
  with the hand-written block restored byte for byte, and one alert names
  the step and the command. Disable still finishes, because removing our
  block must not be undone by a test message that never came back; it
  reports that the message was not verified. Enable, disable and repair now
  run as a background job. The panel gets an answer at once and polls until
  the job finishes. The same bounded runner now covers part of Firewall,
  MailGuard, MailQueue, MailShieldStore, NginxCache, OwnClamd, Scanner and
  MailboxInventory. Some commands in Firewall, MailGuard, MailQueue,
  OwnClamd and Scanner still run without a time limit in this release; they
  are bounded in 4.43.2.

## [4.43.0] - 2026-12-26

### Added
- **Senders of web-shell requests are blocked (SERV-47).** Shells planted in
  WordPress sites were used by POSTing to them, and the same senders came
  back after every clean-up because nothing read the requests. Every 15
  minutes the Apache logs are read from where the last run stopped. Each POST
  that reached a .php file gets the scanner's own verdict. A malicious file is
  contained as any indicator is, and its sender is blocked for 24 hours
  (1 hour to 7 days), never permanently. The Never block list, this server's
  addresses, anyone who used the panel, private addresses and proxy ranges
  are never blocked. Blocking stops at 30 an hour or 300 active, with one
  critical event. With no firewall it says "not blocked: no firewall". Each run
  reads at most 2 MB a log, 64 MB in all and 200 files, for 120 s. New
  installs block; upgrades start at report-only, which lists who would have
  been blocked.
- **PHP no longer runs from uploads and image folders (SERV-47).** When the
  setting is on, one Apache include denies .php, .phtml and .phar in every
  WordPress wp-content/uploads folder. It does the same in a site's other
  folders that hold no PHP today. Folders that hold PHP are left alone and
  listed. No .htaccess is changed. Apache's config test checks the file
  before it is used, and a rejected file never stays in conf.d. Apache is
  restarted gracefully, at most once a day automatically. On LiteSpeed or
  nginx nothing is written, and the panel says why. New installs have it on;
  upgrades have it off. `serverscrub harden-php preview` shows what would be
  covered and writes nothing.
- **Control-panel sign-ins are protected on plain Linux, as on cPanel
  (SERV-141).** Without cPanel nothing blocked panel guesses: our own panel
  slowed a guesser to one try a minute and never blocked it, and Webmin was
  not read at all. Failed sign-ins on our panel, and on Webmin/Virtualmin,
  HestiaCP, VestaCP, ISPConfig and phpMyAdmin when installed, now go to Brute
  Force: same threshold, same ladder, same firewall block, same list. aaPanel
  and CyberPanel are listed as found but "not watched", with the reason; other
  panels are not guessed at. On a test server, 30 bad passwords from one
  address on our panel, and 30 on Webmin, each ended in a firewalld block that
  dropped the address's packets.
- **Never blocked:** this server's addresses, the allow list, anyone who used
  the panel in the last day, and any address the owner signed in from in the
  last 30 days, so a shared address cannot lock the owner out. These are
  listed as "Never blocked" with the reason, not as a failed block.
- **A block is read back from the firewall.** If the address is not in the
  deny list afterwards it is "NOT blocked: <reason>" and the Firewall page
  does not list it. At most 100 blocks an hour (`bf_max_blocks_per_hour`),
  then report only; at most 50 MB of logs a run across all sources
  (`bf_max_bytes_per_run`). A panel log is read from its end when first seen,
  so history is not stamped as a fresh attack. A missing log, a changed
  format or Webmin logging switched off shows "not watched", never "no
  attacks".
- **Outdated plugins and themes are reported (SERV-123).** "Outdated
  applications" compared WordPress core with a minimum and nothing else, so
  the panel could say 0 while every plugin on a site was years old -- and old
  plugins are how attackers get in. Each night, after CMS discovery, every
  plugin and theme of every WordPress install found is read from its file
  header (8 KB, no recursion, no database) and checked against wordpress.org
  in batches of 100, inside the existing 200-a-day budget: at most 30
  requests a run, 1,000 slugs, oldest-checked first. Each is current,
  outdated, closed on wordpress.org, not on wordpress.org (premium: "cannot
  be checked", never "current"), unknown with the reason, or not checked
  (must-use plugins, drop-ins). When wordpress.org cannot be reached the last
  result stays with its date. The dashboard count now covers sites with
  outdated core, plugins or themes and says when it was checked; the CMS page
  has a per-site list; the morning report gives the top 10 and how many could
  not be checked. Report only: nothing is updated or disabled.
- **Site owners get their own page on plain Linux (SERV-142).** On cPanel each
  customer opens ServerScrub in their own cPanel; the standalone panel had one
  login, the administrator's, so a site owner got the root panel or nothing.
  The administrator now makes a login per owner (Settings, "Site owner
  logins"), mapped to one system user, with a password or a one-time
  set-password link (48 h). Linux passwords are never used. The owner signs
  in at `/owner.html` and sees only their home and the sites the inventory
  gives them: findings, quarantine with Restore for their own files, a scan
  request, applications and changed files. Scoping is decided as root: the
  helper lets an owner session reach `owner/` and nothing else, and owner
  sessions are signed with their own key. Passwords are stored as Argon2id
  (bcrypt where PHP lacks it); links as SHA-256. Disabling, deleting or a new
  password ends that login's sessions at once; deleting keeps the user's data.
  Owner sign-in is on for new installs and off after an update, with a switch.
  If the site list cannot be read the page says so instead of showing nothing.
  The page also shows the owner's own mail counts (24 h, 7 days, by script)
  from the same per-account data the Mail page reads (Exim, and Postfix with
  SERV-139). With no readable mail log it says "not counted", not 0.
  Failed owner sign-ins go to the same firewall ladder as the admin's
  (SERV-141's `recordPanelFailure`). A successful owner sign-in
  resets the slow-down but does not mark the address as the administrator's;
  the first testlinux run showed the 4th owner from one address got 429.
- **The WAF on servers that run nginx without Apache (SERV-143).** Such a
  server had no WAF: the card said "it needs Apache". The same rule set
  (OWASP CRS plus ServerScrub's own rules, same ids, same DetectionOnly and
  Blocking modes) now runs in nginx through ModSecurity 3 and its nginx module.
  The installer builds the module for the exact nginx installed, Debian and
  Ubuntu included, because the build carries the error-page guard below.
  Debian's packaged module is used only when the build fails. Pinned and
  checksummed sources, nginx's own release signature checked, at most 15
  minutes at nice 19, build tools removed afterwards. On AlmaLinux 8 it took 7
  minutes the first time and 1.5 minutes per nginx update after that.
  **nginx updates:** a module built for one nginx version stops the next one
  starting. A check before every nginx start turns the WAF off and lets nginx
  start without it. The module is then rebuilt, after the package update and
  hourly, once per nginx version. If the rebuild fails, nginx keeps serving
  and the panel shows "WAF OFF: module rebuild failed" with the reason.
  **Checks:** `nginx -t` runs before every change. If it refuses, the old
  config is restored and nothing is reloaded. A reload nginx did not apply is
  reported as such: it is checked against the running workers, because
  `systemctl reload` reports success even when nginx keeps its old config.
  The events page reads ModSecurity 3's log format, and shows severity as a
  word, not a number.
  **Refused requests never reach PHP through an error page.** On the test
  server `error_page 403 /err.php` ran err.php for every refused attack, GET
  and POST alike, as `ErrorDocument` did on cPanel. nginx has no setting that
  overrides a site's own error_page, so the module is patched with one line:
  after a refusal nginx serves its built-in 403 page. The build stops if the
  patch does not apply. A rebuild for the same nginx gets a new file name.
  A reload kept the old code under the same name, and under a new name it
  mixed old and new code. In both cases the panel says "restart nginx" rather
  than claiming the new code is running.
  **Uploads:** nginx refuses request bodies over 1 MB by default (413), before
  the WAF sees them, so a 5 MB upload failed. The http-level default is now
  128 MB, matching the WAF's limit on Apache. Sites and locations that set
  their own limit keep it, and so does an operator's existing http-level
  setting.
  **Large requests:** one big request could hold an nginx worker, and every
  connection on it, for over a minute. ModSecurity 3 had no regex match limit
  (now 1500, as on Apache). With SELinux enforcing, the regex compiler (JIT)
  is silently refused, because `httpd_execmem` is off by default. A 445 KB
  page-builder save then took 25 s. Even with JIT, 2 MB of short arguments
  took over 60 s. A first version read only the first 128 KB of a body, or
  16 KB without JIT, and a payload behind that much padding passed. It also
  skipped every body check for a request with a cookie named
  `wordpress_logged_in_`, which anyone can send. It never read past the
  1000th form field, and it refused ordinary Elementor and Gutenberg saves.
  Apache had all of this fixed in 4.42.1; nginx had its own copy of the
  rules. Now the nginx rules are written from the Apache ones, so a fix to
  one reaches both: whole bodies are read, floods and unreadable bodies are
  refused in Blocking, and the editor exemptions are the same.
  What still differs on nginx, because ModSecurity 3 works differently: a
  form body over 10 MB is refused in Blocking (Apache reads the first 10 MB
  and passes the rest), and a large upload is held in memory, not on disk,
  while it is checked. If the build has no JSON library, the panel says so.
  The WAF card says when SELinux refuses JIT and offers Allow and Undo,
  logged with who and when. JIT changes the speed, not what is checked.
  ServerScrub never changes the setting by itself. Apache is unchanged:
  EL8's mod_security was measurably no faster with JIT allowed.
  **Custom rules** added in the panel now go to the file nginx's WAF config
  includes, are checked with `nginx -t`, and are only reported live once
  nginx has applied them. Before this they went to an Apache folder that
  nginx never reads.
  Measured on the test site: about 3 ms added per request (median) and
  about 2.7 MB private memory per idle worker. cPanel and Apache servers are
  unchanged.
- **HTTP flood, scanner detection and Bot Shield read every site's own log
  on servers without cPanel (SERV-138).** Flood detection read only cPanel's
  domain logs, so on a plain Apache server it read 0 logs through 160 sqlmap
  and Nikto requests to a real site. Bot Shield read one main access log, and
  a site with its own CustomLog was never read. Both now read each site's log
  from the site list, the HTTPS and other access logs in /var/log/httpd,
  apache2 and nginx, and the main log: at most 2,000 logs and 50 MB a run. A
  log in another format, missing or unreadable is shown as "not watched" with
  the reason. When a log was rotated inside the window, the rotated copy is
  read too. This server's own addresses, read from the network interfaces,
  are never blocked. The monitor's PEAR-installer check reads the site logs
  too. Each log is read in the format its vhost declares (LogFormat,
  log_format), so a log that starts with the vhost name is no longer dropped
  line by line. A format without the client address, time, request and
  status is "not watched: format". The hourly Bot Shield run now reads only
  lines written since its last run, following a rotation by inode. It used to
  read the last 50,000 lines, which on a busy site skipped part of the hour.
- **Plain Linux servers have sites, domains and document roots (SERV-137).**
  Several features read cPanel's account and domain files directly: the
  scanner account list and document roots, CMS Guard, the own-domain check,
  the cleaner, the user report, mail, PHP hardening and the
  live monitor. Without cPanel all of them saw no sites. One site inventory
  now serves them all. It reads cPanel's files where they exist, exactly as
  before (proven against the previous answers). Elsewhere it reads Apache's
  and nginx's own site configuration, and the owner of a site's document
  root owns the site. A vhost that cannot be read, or whose document root
  does not exist, is listed with the reason. Settings shows the list and
  where it came from. It is rebuilt every 10 minutes, or at once when a
  configuration file changes. It reads configuration files only: 2,000 files,
  1 MB each.
- **Spam monitor and mail queue on Postfix (SERV-139, part 1).** On a plain
  Linux server running Postfix the queue page said "exim not found" for every
  action, and the spam monitor read no log and raised nothing, so a server
  relaying spam looked quiet. The MTA is now detected. On Postfix the queue
  page lists, reads, delivers, removes, holds and releases messages (at most
  10,000 per load). The spam monitor reads Postfix's log and credits each
  message once to the local user or authenticated login that sent it, with
  the Exim thresholds and wording, and the 72-hour clean-up works the same
  way. An MTA it cannot read is named ("not available: ..."), never shown as
  no problems.
- **Per-user sending limit on Postfix (SERV-139).** Nothing limited how much
  one account could send on a plain Linux server, so one hacked site could
  mail until the server was blacklisted. A ServerScrub milter now sees both
  SMTP logins and PHP mail(); over the hourly limit, mail is held and released
  as the hour allows, never bounced or deleted. If the milter is down mail
  still flows and the panel says the limit is NOT enforced. Uninstalling puts
  main.cf back as it was.
- **PHP settings per PHP-FPM pool on plain Linux (SERV-140, part 1).** cPanel
  servers get PHP hardening per account; plain Debian, Ubuntu, AlmaLinux and
  Rocky servers had nothing, because nothing read their FPM pools. Pools of
  the distribution and remi PHP are now found, with their user and settings.
  One setting can be changed in one pool: it is backed up, tested with that
  PHP's `php-fpm -t`, and that service alone is reloaded. A refused test
  leaves the file byte-identical. A failed reload puts the old file back. A
  pool run as the web server's user applies to every site on it and needs a
  confirmation. Version-named PHP binaries (/usr/bin/php8.2, remi) are found
  for scans, and remi's PEAR is locked like the others. The PHP Hardening
  page now has a PHP-FPM pools card. For each pool it shows the sites it
  serves, matched by the socket or port in the site's Apache or nginx
  configuration. It shows each setting's value and where it came from: the
  pool, php.ini, or PHP's default. It gives the same advice as on cPanel,
  with Apply and Undo. A shared pool says how many users it reaches.
  Sites that use mod_php, or a handler no pool matches, are listed rather
  than left out.
- **Planted mailboxes are now reported (SERV-194).** In early December a
  production server gained 160 mailboxes on 105 accounts in about 8 minutes,
  all named to one pattern; 27 of them later signed in and sent 167 messages
  over 17 days, and ServerScrub said nothing, because nothing in it looked at
  which mailboxes exist. A new watch, run every 5 minutes, reports two things:
  many mailboxes created at once (10 or more on 5 or more accounts within 10
  minutes, critical, one report per burst with its counts and shared name
  pattern), and a new mailbox with a random-looking name signing in from an
  address no other user of the account has used in 30 days (high; a name or
  an address alone is never reported). It never locks anything by itself:
  Lock and Unlock are the operator's, need a confirmation, keep mail and
  password, and are only called done after reading the state back. Mailboxes
  present on the first run are the baseline and raise nothing. Works on cPanel
  and on plain Linux with Dovecot and Postfix; a missing log or list shows as
  "not checked". The list is a Mailboxes tab on Spam Monitor (filter, select
  several, Lock, Unlock, Not suspicious, Accept batch, a one-time review of
  past bursts) and `serverscrub mailboxes`. On plain Linux the installer puts
  a deny list in front of Dovecot (2.3 and 2.4), and Lock also ends Postfix
  sessions that are already sending.

### Changed
- **Every release is now checked against genuine Elementor Pro.** The release
  checks could only test plugins they can download, so Elementor Pro, which is
  sold, was never part of them. Both detection engines now run over genuine
  Elementor and Elementor Pro before every release, and the release is blocked
  if either engine flags a file, or if the check cannot run.

### Fixed
- **PHP hidden behind an archive header is now quarantined (SERV-219).** It
  was only listed for review. It is now quarantined, by the scan and the live
  monitor alike. Real archives are left alone, and so are PHP's own phar
  archives in zip or tar format.
- **The nginx WAF test missed rule hits in Watching mode (SERV-143, test
  only).** The Docker test for the nginx WAF failed 29 checks. In 27 of
  them, the test was looking in the wrong place. In Watching mode, nginx's
  ModSecurity writes rule hits to the WAF audit log, which is what
  ServerScrub reads, but not to error.log, which is where the test looked.
  The test now reads both. The other 2 checks posted to a script the test
  site did not have. The test now passes all 142 checks. The product itself
  did not change.
- **On servers without cPanel, the flood guard read no web logs (SERV-218).**
  It only read cPanel's per-site log folders. A plain AlmaLinux, Rocky,
  Ubuntu or Debian server writes to Apache's and nginx's own access logs, so
  the flood guard, the 404-storm rule, the rate rule and the WordPress
  sign-in guard saw no traffic there. That made installs behave
  differently, which they never should.
  - These default access logs are now read on servers that have none of
    cPanel's log folders, including per-site and virtual-host logs.
  - Rotated copies and error logs are skipped.
  - On Debian, Ubuntu and Rocky 8, nginx's own setup let the web server
    user (which every website runs as) write its access logs, so any site
    could write lines into them. Install and upgrade now make them owned by
    root, and change the log rotation to match, so they stay that way.
    nginx still writes them. Uninstall puts the original owners and rotation
    settings back.
  - A web server log that a website could still write is not read, and both
    the flood and the WordPress sign-in panels now say which logs and why.
    Before, it was skipped without a word.
- **Requests probing for web shells are now counted and blocked, even when
  the site answers with a redirect (SERV-217).** On one server, five
  addresses with no user agent sent 4,389 requests to a single site, looking
  for web-shell file names. The site answered every one with a 301 redirect.
  The flood guard only counted 404 and 403 answers, so these requests were
  never counted and never blocked.
  - A list of web-shell probe paths now ships with the definitions. Matching
    requests count whatever the site answers.
  - 10 different probe paths from one address within 10 minutes blocks it
    for an hour. With no user agent, 5 are enough. All of these limits can
    be changed in settings.
  - Blocks go through the usual safeguards. The block reason names up to
    five of the paths.
  - If a probed file really exists and answers 200, it is reported as a
    critical "possible live web shell" and is not counted as noise.
  - Verified search engines, this server's own hosting software, and files
    a site really serves are never counted.
  - The flood page shows how many shell-path probes were seen and blocked.
- **PHP hidden in a JavaScript library's folder is now caught (SERV-201).**
  Two obfuscated PHP files were found inside a carousel library's dist folder,
  which normally holds only scripts, styles and pictures. Nothing reported
  them. Now PHP in such a folder is reported, and it is quarantined when it
  also shows signs of obfuscation. This applies to the scan and the live
  monitor alike. Silence guards are left alone, and so are WordPress build
  asset files (*.asset.php, as Elementor, WooCommerce and Jetpack ship them)
  when they hold nothing but their list of dependencies; a file of that name
  holding anything else is still reported.
- **Running the nginx WAF build again no longer switches the WAF off (SERV-143).**
  Retrying the build after it had already succeeded left the WAF off until
  nginx was restarted. It now does nothing when the module is already built
  and loaded for the running nginx.
- **A mistyped panel password no longer cuts off the administrator's SSH.**
  Since SERV-141, failed sign-ins on our panel (and, with SERV-142, a site
  owner's) feed the brute-force ladder. Its block drops the whole address,
  SSH included, and can end up permanent. The address the administrator
  SSHes in from was not exempt. So five wrong panel passwords from a new
  address locked him out of his own server, with only the console left.
  Addresses with a successful SSH sign-in in the last 30 days are now never
  blocked, for any service; the failures are still recorded and listed.
  Up to 1,000 addresses are kept. Sign-ins are read from sshd's journal
  entries (root), never from a syslog file an account can write to.
- **On plain Linux a site outside /home and /var/www was never scanned or watched.**
  The site list knew a site at /srv/site, but scans and the monitor walked only
  the scan paths. Whole-server scans (full, quick, scheduled) and the monitor
  now add every site folder outside them: at most 500, never a top-level
  folder, and a new site within a minute. The Monitor card lists them. A scan
  of one chosen folder is unchanged, and so is cPanel.
- **Web-shell request blocking read nothing on plain Linux.** It read only
  cPanel's domlogs, so a POST to a shell was never answered. Without domlogs
  it now reads the site and server logs flood detection reads (SERV-138). A
  request in a server-wide log is matched to the site that holds the file;
  a file present in more than 3 sites is not judged from that log.
- **The spam monitor reads Exim's log in the server's time zone (SERV-145).**
  Exim writes local time with no zone; it was read in PHP's zone, a separate
  setting. On a test server PHP was in UTC and the system in EST, so every
  send was filed five hours off: a burst in the last hour raised nothing, and
  on a server ahead of UTC old mail read as happening now. The server's zone
  is now used (or the line's own offset when Exim writes one).
- **WordPress sign-in attacks spread over many addresses are now blocked
  (SERV-183).** An attack from dozens of addresses, each trying only a few
  times, stayed under the per-address limit and had to be blocked by hand.
  ServerScrub now also watches each address range and each site, and blocks
  the attack. A range is blocked whole only when no customer, crawler,
  proxy, allow-listed address, backup server or service the server depends
  on is in it; otherwise only the attacking addresses are blocked. Every
  block says whether an address, a range or a site tripped it.
- **JetBackup's servers no longer need adding to the allow list.** They are
  found automatically, and no automatic block applies to them.
- **"Unblocked" is now true for a range.** The panel no longer reports a
  range unblocked while the firewall still holds it; a failed unblock stays
  listed and is retried. Ranges are labelled, and the WordPress sign-in card
  has an Unblock button for them.

## [4.42.5] - 2026-12-25

### Fixed
- **JetBackup's programs are checked even when the package database is
  failing (SERV-211).** ServerScrub keeps a daily record of JetBackup's
  package files and checks against it when rpm or dpkg cannot answer. The
  same applies on plain Linux installs.
- **The scan engine's service was logged as failed at the end of every
  scan.** When a scan finishes, ServerScrub stops serverscrub-scanav, which
  is normal. The engine's wrapper script then exited with code 143, so
  systemd wrote "Failed with result 'exit-code'" to the journal. That made a
  routine stop look the same as a real crash. A stop now exits with 0. If
  the engine dies on its own, the service is still recorded as failed.
- **The release check could change its own setting when asked to check a
  version (SERV-215).** Given a version together with the option that sets
  how many private tests a release needs, it set the number and reported
  success without checking the version. It now refuses that combination and
  leaves the number unchanged. Releases were not affected.
- **Quarantine clean-up no longer reports a clock fault after a pause
  (SERV-216).** When clean-up was switched back on after days off, the first
  run said "the clock has moved forward N days". It now says when the last
  clean-up was and that a pause or a server that was off is the usual reason.
  The safety is the same: nothing is deleted until three runs over two days
  agree.
- **The live monitor contains a file that runs encoded code even when it cannot
  reach the policy (SERV-214).** Plain encoded data is still left alone.
- **Hidden PHP in library folders and behind picture bytes is now caught
  (SERV-200).** Such files are quarantined by the scan and the live monitor.
  The known files from this incident are recognised by fingerprint.

## [4.42.4] - 2026-12-25

### Fixed
- **Visitors behind Cloudflare are now blocked correctly at the web server
  (SERV-195).** The panel calls such a block "blocked" only once it is in
  force, and otherwise says why not.
- **Verified search and AI crawlers are no longer counted as floods
  (SERV-196).** The flood guard counted Googlebot, then logged a failed block
  for each run: about 470 lines in a few hours, 26 at ERROR. GPTBot and
  ClaudeBot were blocked on cleaned sites' dead links. Verified crawlers are
  now left out, with one summary line per run.
- **Address ranges on the allow list now protect (SERV-202).** A range on
  the allow list was saved and shown but protected nothing: only exact
  addresses counted. Ranges now count for every guard and for manual blocks.
  Entries are checked on save, and a bad line is refused by number. The
  panel shows the blocks each entry prevented in the last 7 days.
- **A full scan skipped part of a site every night (SERV-203).** A scan path
  written with a doubled slash at its end gave folder names like "a//b",
  while Linux reports the folder opened as "a/b". The check that catches a
  folder swapped for a link read every folder below such a path as swapped,
  and named it "not walked": on one server 133 folders of one WordPress site,
  in every full scan. Paths now have one form from the scan path down, so
  those folders are walked; a folder really swapped is still refused and
  named.
- **Releases now require the complete test suite (SERV-198).** A release
  could pass its checks without every test having run. It is now refused
  unless all of them ran and passed.
- **ServerScrub's own logs were never rotated (SERV-197).** On one server
  monitor.log reached 134 MB, and the logs folder 256 MB, against a 50 MB
  cap. The cap was applied only by the Storage page's maintenance action,
  which renamed monitor.log aside; the monitor kept writing into the renamed
  file, and no renamed copy was ever removed. Every ServerScrub log is now
  checked by the scheduler: monitor.log against its setting, the others
  against 20 MB. The newest part goes to a numbered copy and the log is
  emptied in place, so the monitor keeps writing. There are at most 3 copies
  and they stay within the caps, oldest removed first. Other software's logs
  are never touched. The Storage page shows each log against its cap and
  says when rotation failed. Oversized logs from before are trimmed at the
  first check after the update.
- **Parts of the panel could not be used from the keyboard (SERV-171).** The
  six mail-queue tiles that open a list, the monitor's and scan's profile
  choices, and the country grid under geo-blocking answered only to a mouse
  click. They now take focus, answer Enter and Space, and show a focus ring.
  An axe-core run over all 19 pages also found 21 switches and fields with
  no name a screen reader could say, and a log list that could not be
  scrolled from the keyboard. Each has a name now. The run then showed no
  critical or serious finding on any page, and every one of 336 visible
  controls could take focus.
- **The sign-in limit test failed at random (SERV-153).** In 9 of 20 runs on
  a Linux test box it crashed at the restart step. The test's own panel,
  started again on the same port, exited because the port was not yet free,
  and the next try met "connection refused". The test now waits for the old
  server to let go of the port, starts the new one again if it exits, and
  reports a server that never comes up as a failure. The limit itself is
  checked exactly as before: 20 of 20 runs passed, and a build that allows 7
  tries in a burst still fails.
- **A full scan read the live MySQL data folder (SERV-210).** On one server
  the database data folder sat under /home, and the full scan read its live
  InnoDB files: scan 12711 ran at 21 KB/s for more than 15 hours, putting
  load on every customer's database for files no rule can judge. Database
  data folders are now found automatically and handled with a light check
  instead of a full read, and each is named under "Not scanned". The same
  applies on plain Linux installs.
- **Softaculous's sign-on files are no longer listed (SERV-204).** Every
  "sign in to WordPress" from cPanel writes a one-time file that deletes
  itself; each was listed, and each repeat as "returned". These files are no
  longer listed, and old rows for files that are gone are closed once.
- **JetBackup's daemon was reported while the package database was broken
  (SERV-205).** A broken rpm database answers "not owned by any package" for
  every file, and the check read that as "not JetBackup". A lookup that fails
  now counts as unknown, and genuine hosting software is not reported.
- **"Not malware" did not stick when a finding was closed outside the panel
  (SERV-206).** The same file at the same place was raised again hours later.
  Such a finding now counts as a verdict, and `serverscrub not-malware <id>`
  does from a shell what the panel's button does.
- **Mail Shield switched off no longer looks like a fault (SERV-207).** The
  card says it is off, mentions ClamAV only when your own Exim block calls it,
  and empty counts say how to get them.
- **A long encoded string alone no longer quarantines a file (SERV-209).** A
  site builder's contact-form handler keeps its form definitions as one base64
  string of JSON. Republishing the site wrote it again, the monitor quarantined
  it in the same second, and the live form stopped working. Such data files
  are no longer quarantined. Files already quarantined for this reason alone
  are listed once under Settings with a Restore button. None is restored
  automatically.
- **Quarantined files are kept for the time set in Settings.** A file
  quarantined automatically for a high or critical finding was deleted after
  five days, whatever the quarantine period said; on 22 December a customer's
  whole account backup went that way. Now nothing is deleted before the period
  you set, unless you chose deletion for that severity. Archives and findings
  that are only reported are never deleted on a schedule. Files already held
  get their dates redone on upgrade, never sooner. Each deletion is logged as a
  warning that names the files.
- **Dealt-with findings stay listed for a year (SERV-199).** They left the list
  after seven days, a period shown nowhere. The period is now in Settings, and
  the clean-up warns how many it removed.

## [4.42.3] - 2026-12-22

### Changed
- **Rewording the release notes no longer needs a new full test run.** 4.42.2
  was refused at publish over a wording change alone. Now a change to the
  release notes keeps the last green result, and the check names the commit it
  came from. Any other change still needs a full run.

### Fixed
- **Every block-editor save wrote a WAF error to the log.** One OWASP SQL rule
  could not finish on a page of a few dozen paragraphs and logged that for each
  save; it now stands aside on the page field alone, as 942100 already did.
- **A full scan no longer ends as 'error' because other jobs were writing when
  it finished.** A nightly scan read every account and was then marked failed,
  with no reason, because other scheduled jobs were busy at that moment. Its
  findings were kept, but the dashboard showed a failed scan. The end of a scan
  now waits its turn, and a scan that does fail says why.
- **A packed spam page in front of a site's own index.php is found**
  (SERV-193), by the scan and the live monitor, and reported as critical.
- **A cleaned site no longer goes on serving a removed spam page from the web
  cache** (SERV-193). On cPanel servers with nginx the account's cache is
  emptied when a file is quarantined or deleted.
- **WAF: a firewall gap was closed (SERV-187, SERV-188).** An update applies it
  to existing servers.
- **An archive is reported, never moved (SERV-56).** Our own rules could
  quarantine or delete a zip or backup, a customer's backup included. Scans,
  the live monitor and auto-quarantine now leave archives in place and the
  panel says "Reported, not moved". You can still quarantine or delete one
  yourself from its row.
- **The file that kept re-infecting index.php is now found (SERV-63).** On two
  sites a fake plugin rewrote index.php over and over; repairs stopped, but the
  plugin itself was missed. The scan and the live monitor now report it as
  critical, by what it does rather than its name. It is reported, never moved,
  and the repeated-repair alert names it. The check adds little to scan time.
- **The release gate check no longer reports a failed item that does not
  exist (SERV-156).** A release that passed everything showed "0/1 passed".
- **A site's own proxy is no longer blocked (SERV-192).** On 21 December the
  sign-in guard blocked a proxy in front of a customer site and its visitors
  got errors. The sign-in guard, HTTP flood, Bot Shield and the scanner now
  recognise such a proxy, and blocks of one made before the update are lifted
  once. Blocks an operator made stay.
- **HTTP flood and Bot Shield judge the right visitor behind Cloudflare**
  (SERV-192).
- **HTTP flood, Bot Shield and the WAF log no longer lose a visitor behind
  Cloudflare or a site's own proxy**; the visitor is counted and can be
  blocked as usual.
- **The panel no longer states things nobody checked (SERV-167 to 170).**
  - "Web attacks blocked" was always 0: it counted `block`, a word nothing has
    written since 4.33.0, and gave real refusals as "logged, not blocked". It
    now counts blocked, dropped and redirected requests, and gives events with
    no recorded outcome apart. "WAF Blocks" in the attack timeline counted
    every event; it counts the same outcomes now.
  - PHP hardening showed 0 critical, 0 high, 0 medium and 0 hardened on every
    server: the page read names the server does not send.
  - Settings, Module Status had switches for the firewall, the WAF and IP
    reputation that did nothing: turning one off changed nothing on the
    server. They are gone; Bot Shield's works and stays. The page now shows
    whether each module is really running, as measured, and why not. No
    protection was added or removed.
  - On a server with no firewall, brute force, Bot Shield and HTTP flood
    showed blocks with no note; they now say "not enforced" and why.
  - A list that could not be read said "none" (threats, events, WAF events,
    blocked addresses, bots, mail queue). It now says it could not be read.
  - File integrity said "system is clean" with no baseline; applications, the
    database sweep, open threats and mail senders showed 0 before any check.
    Each says "not checked yet".
  - The unresolved badges counted only the ten newest events. Mail on a server
    with no Exim was counted as a layer needing attention.
  - Per-day bars: axis labels read 1, 1, 1, 0, 0; a day that could not be
    counted was drawn as 0 and is now a gap. "Threats found" showed stopped
    threats and is named so.
- **The scanner list could hide the worst open finding (SERV-173).** The panel
  sorted by severity only within the page it held, so with more than 50
  findings a critical one could sit on page 2. The server now orders every
  page: open findings first, then by severity, then newest. The file column
  showed the account home as "~/" with the real path only on hover, which a
  phone does not have; it shows the full path. A quarantined file shows the
  day it was quarantined beside the day it is deleted, and "Quarantine
  selected" is off when nothing selected is open. Acting on many files at
  once now skips archives, as the scanner does; one can still be handled
  from its own row.
- **A new install on a server without cPanel no longer gets cPanel's firewall
  rules (SERV-173).** Existing installs keep theirs; an update removes none.
- **The dashboard and page buttons did not fit a phone (SERV-172).** At 375 px
  the per-day charts were cut off beside the alerts, and the scanner buttons
  made the page scroll sideways. They now stack and wrap.

## [4.42.2] - 2026-12-21

### Fixed
- **Bot Shield no longer firewalls people on one log line.** Every hour it
  blocked any address with a single matching request, on every site and port,
  for 24 hours: signed-in editors, allow-listed addresses and administrators
  included. A replay of one day on a production server named 208 addresses.
  - It now has HTTP flood's safeguards: allow list, addresses that used the
    panel, this server's own addresses (unreadable means nothing is blocked)
    and editors signed in to the site.
  - It needs repeated evidence within a day before it blocks. A request logged
    by nginx and Apache counts once. Requests of any age used to count, and old
    lines were read again every hour.
  - The first block lasts 1 hour, a repeat within 30 days 24 hours. An address
    whose block had ended could never be blocked again; now it can.
  - Well-known SEO and search crawlers are no longer blocked on sight: 138 of
    the 208. The HTTP flood limits still apply to them.
  - Each block records the requests behind it, in the log, the event and the
    Firewall page.
  - The Bot Shield switch in Settings did nothing. It now stops the hourly run
    and "Analyze Logs", and the page says so.
  - The scheduler log said "0 blocked, 0 already known" every hour, whatever
    had been blocked.
- **The HTTP flood guard no longer firewalls somebody editing their own
  WordPress site.** On 21 December it blocked a customer after 628 requests in
  five minutes of ordinary editing: the volume limit was 600 and counted every
  thumbnail. Ordinary page assets and genuine signed-in editing no longer count
  towards the limit, and the default is 3000 (a stored 600, the old default,
  moves to 3000 once). Real floods are still blocked, signed in or not. The
  not-found rule and endpoint reports keep their limits.
- **The guard no longer blocks the server's own address,** which it did on 20
  and 21 December. It asked the `ip` command, which cron cannot find, and
  took no answer for no addresses. It now reads them from the system's files.
  If none can be read it blocks nothing and says so, and the firewall refuses
  the server's own address whichever detector asks.
- **One request is counted once.** A request passed from nginx to Apache is in
  both logs of the site, and cPanel links each site log into the account's
  folder as well; the flood guard could count it two or three times.
- **WAF: a genuine Elementor save tripped our XSS rule 30105 (SERV-184).** On
  prod, on 21 Dec, rule 30105 ("XSS in a large request body") logged a
  logged-in Elementor save to admin-ajax.php. The WAF was in Watching mode, so
  it was only a log line. In Blocking mode the save would have been refused and
  the page lost. Saves on sites with a translation plugin (WPML, Polylang)
  were not recognised as Elementor saves, and two OWASP rules mistook ordinary
  page content (a form's dropdown, a phone number) for an attack. Genuine
  Elementor and Elementor Pro saves now pass, with or without a translation
  plugin; attacks are still refused.
  - New critical tier `waf-elementor-saves`, also a preflight step. Eight
    Elementor and Elementor Pro saves, built in Elementor 4.4.3's own field
    order, go through the real WAF in both modes, with and without `?lang=`.
    The tier fails if any is refused or logged by our rules or the OWASP
    verdict. It also checks that attacks sent alongside a save are still
    refused. On 4.42.1 it failed 18 checks, three of them 30105. These saves
    are built to the editor's format, not recorded from a browser.
- **Readers of per-site logs were blind to sites that log only to nginx
  (SERV-185).** Since 18 Dec, 279 of the 386 production sites log only to
  /var/log/nginx/domains (cPanel ea-nginx). The PEAR-installer write check read
  Apache's domlogs alone, so a config-create web shell on those sites was
  judged by its bytes only. Bot Shield read the server-wide access_log, which
  carries almost nothing on cPanel. HTTP flood listed both folders but stopped
  at the first one with files, so with nginx present it never read Apache's
  sites or cPanel's per-account folders. All of them now read one shared list
  (`SiteLogs`): both folders, per-account folders, each real folder once, byte
  logs skipped. The WAF page now has a per-site coverage card. For each feature it says "watched" or "not watched: <reason>",
  says whether ModSecurity in Apache sees the site (no, partly, yes or
  unknown), and can measure the last hour's gap for one site.
- **The WAF audit log no longer stores request bodies, and is capped at 400 MB
  (SERV-178).** Every refused request wrote its whole body to the audit log:
  a numeric Host header trips an OWASP rule, so about 100 such test requests
  with large bodies added about 1 GB, and nothing ever trimmed the file, on a
  server whose root filesystem has filled before. The log now keeps headers,
  the rule matches and the verdict (everything the events page reads) and no
  body: 200 refused 1 MB requests add under 1 MB in the Docker check. The
  scheduler empties it past 100 MB, keeps the newest 100 MB at most in a copy,
  3 copies in all, and makes no copy when the disk has no room for one: a copy
  of the whole log could itself fill the disk; the WAF health
  check warns when the filesystem holding it is over 90% full, or cannot tell.
  Applied on update when the WAF config is rewritten.
- **A site with a genuine form post over 2 MB can be excused from the 4.42.1
  limit, in the panel.** WAF > Large form posts takes a site and an optional
  path (an ACF options page, custom CSS in options.php, a billing admin
  template, a page builder save). Before, these got 413 with no way out:
  an exclusion for a site was written after the rule had already refused.
- Oversized form bodies are refused more consistently in Blocking mode.
- **Uninstall recognises more ways our own processes are started (SERV-155).**
  The php, python and shell options that take a value (`--php-ini`,
  `--define`, `-W`, `-X`, `--rcfile`, ...) are skipped when finding the
  script, so a scheduler started that way is stopped; `python -c` code is
  still never mistaken for one of ours.

### Changed
- Private working-document names moved out of the public `.gitignore` into
  each clone's own exclude file (SERV-181).
- The release gate no longer asks for a full test rerun when a release only
  adds or edits specs, design notes or `.gitignore` after testing.

## [4.42.1] - 2026-12-21

### Added

- **A cleaned `.htaccess` is one row in the threats list, and customers see
  its state (SERV-81).** Every scan and monitor event that found the lock in
  a site's `.htaccess` added its own open row, so one file was listed, and
  counted as outstanding, once per detection. Open rows for the same file now
  show as one, the newest, with "seen N times"; older rows stay on record.
  The customer's own panel lists the `.htaccess` files cleaned in their
  account with the state and the time only, never the removed text.

- **Cleaned .htaccess files have their own rows in the panel.** Each site
  .htaccess the attacker's lock was removed from shows once, with its state
  (waiting, held, cleaned, undone, quarantined after 3 strikes, kept by you),
  how often it was found, and what was removed, shown as plain text, with
  Undo, Clean now and Start again. At the third reinfection the file is now
  quarantined and replaced by the standard WordPress block (keeping cPanel's
  PHP handler) or, where it holds access rules, by the last cleaned version.

- **Files taken by 4.41.2's look-alike folder rule are listed for restore.**
  The automatic-actions panel lists them with a Restore button each.

### Fixed

- **CodeIgniter's view loader is no longer a "remote code loader"
  (SERV-179).** A live server raised SG.WP.remote_code_loader, critical, on
  the genuine HMVC third_party/MX/Loader.php of a CodeIgniter billing
  application, with a detail saying it "downloads PHP from a remote server".
  Its one eval is CodeIgniter's own short-tag view rewrite of a local view
  file -- the same line is in CodeIgniter's system/core/Loader.php, so every
  CodeIgniter 2/3 site could hit it. The rule took any eval of "?>" plus a
  web address in a nearby comment. Now the rule reads the file with its
  comments and docblocks blanked, in the scan, the ClamAV pass and the
  monitor alike: CodeIgniter's only web address is in a docblock. The
  first version of this fix asked for the address to be assigned to the
  very variable that was read, and lost loaders that keep it in an array
  or build it with sprintf, which 4.42.0 caught (Shakaal, 4.42.1 #83); the
  4.42.0 test is back, on code only. The production copy is confirmed
  silent against its own bytes.
  The detail now says "fetches from another server or takes from the
  request". The genuine CodeIgniter 3.1.13 and HMVC loaders are pinned in
  the tests and stay silent; the December 2026 loaders, eval of a downloaded
  address, of curl output and of a file named in the request are still
  critical. Nothing was taken on that server (report only).

- **A cloned site is no longer a critical "shared password hash" (SERV-177).**
  One night a live server raised 20 shared-hash alerts, 12 critical, each
  advising to lock the accounts; every one was a staging or client copy of a
  site, which carries its password with it. When every site has the same
  administrator (ID, login, email, registration time), the same first post
  date and a normal WordPress hash that was never seen to change, the alert
  is now low, says to change the password on one copy, offers no lock-out
  and sends no email. Open alerts of that kind are lowered on the next round.
  It stays critical when the administrators differ, when the hash is MD5, or
  when a hash changed to match another site's, which is how stolen database
  passwords were used in December.

- **On plain Linux every site owner is treated as an account (SERV-175).**
  Log lines a hosting account writes are never trusted for blocking, but off
  cPanel only users with a home under `/home` counted as accounts, so a site
  owner living in `/var/www/site` or `/srv/site` could still write a made-up
  failure. Now a user is an account if its home is under `/home`, it has a
  login shell (uid 1000 and up), or it owns a site folder (`/var/www/*`,
  `/srv/*` and the sites discovery found, at most 2,000 folders, by owner
  only). cPanel still uses its own account list.

- **A user name cannot pick the address Dovecot's failure is counted
  against (SERV-174).** Dovecot writes the user name first (`user=<...>`)
  and does not escape `>` in it, so a name carrying `>, rip=9.9.9.9, lip=...`
  could be read as the daemon's own fields when an unexpected field followed,
  and an innocent address be blocked. The daemon's fields are now read from
  the end of the line by their fixed order; a name holding `rip=` still counts
  the client's real address, and a line that does not parse counts nobody.
  A TLS error after the addresses (`TLS: Connection closed`,
  `TLS handshaking: SSL_accept() failed: ...`) is read as the daemon's too,
  so those failures are counted (Shakaal, 4.42.1 #72).

- **A front-end file that cannot load is caught before it ships.** A
  statement inside an array literal in the brute-force page's loader stopped
  app.js loading, so every page of the panel was blank; the only check was a
  bracket counter, and the brackets balanced. The check now also refuses a
  statement end inside `[ ]` or `( )`, parses every file with `node --check`
  where Node is installed, and says "not a full parse" where it is not.

- **The dashboard can tell "protected" from "nothing open" (panel review).**
  It said "Protected" in green when the only thing known was that the last
  scan left nothing open; on the reviewed server the live monitor was
  stopped, the WAF had no engine, no firewall was found and the virus
  definitions had never been updated. A new `protection/summary` gives one
  row per layer (live monitor, WAF, firewall, virus definitions, scanner),
  each ok, warn, off or unknown with its reason; "protected" is true only
  when every layer is verified. The headline figures now count outcomes:
  threats quarantined or deleted (not open or not-malware ones), WAF events
  that blocked (logged ones are given apart), and blocked addresses only
  where a firewall enforces them, otherwise "saved, not enforced" with the
  reason. A count that cannot be taken is shown as a dash, not 0. Firewall
  stats say whether their rules are enforced, and WAF scanner blocking says
  whether the engine it needs is running.
  The summary also has a mail row (the Exim log read, and when; it does
  not count on a server with no Exim) and names the page for each row.
  Summary figures for a module that has never run (application discovery,
  file integrity) say "not checked" instead of 0; the update status gives no
  next action when no check has ever run; Mail Guard's status says whether
  the Exim log is readable and when it was last read; the threat list can
  be ordered worst first across every page. The WAF banner no longer prints
  "Looked in: ." with no path.

- **Link protection on plain Apache and nginx shows the real setting
  (SERV-163).** The hardening page looked only for cPanel's SymlinkProtect,
  which the distribution's Apache does not have, so on a plain Linux server
  it said "off" whatever Apache did, and nginx showed "does not apply". Plain
  Apache is now judged from the Options each site folder gets: on where
  FollowSymLinks is off or SymLinksIfOwnerMatch is on; off, naming the site,
  where links are followed or the site's own .htaccess may turn that on. nginx
  is judged from disable_symlinks. A config this cannot follow is "could not
  be determined", never a guess. The advice for switching it on now names
  the server's own setting; WHM's appears only on cPanel. cPanel unchanged.

- **Debian and Ubuntu crontabs are read by the hidden-daemon check
  (SERV-162).** The check for a user crontab that restarts a hidden PHP
  daemon every minute read `/var/spool/cron/<user>`, where RHEL and cPanel
  keep crontabs. Debian and Ubuntu keep them in `/var/spool/cron/crontabs/`,
  so there it read nothing and still said "checked". Both places are read
  now, in the scan and the monitor, within the same limits (1,000 crontabs,
  64 KB each). A folder that cannot be listed, or a crontab that cannot be
  read, is reported as not checked, by path.

- **macOS metadata files are no longer quarantined as the vault kit's font
  payload (SERV-149).** A zip made on a Mac leaves `__MACOSX/.../._x.woff2`
  beside each font: about 550 bytes of AppleDouble metadata, no code. The
  kit-payload rule saw a hidden file named as a font that is not one and took
  nine on one site. A file whose content is a valid AppleDouble header with no
  PHP anywhere is now left alone, in the scan and the monitor. The `._` name
  and the `__MACOSX` folder excuse nothing; AppleDouble with PHP appended, or
  with a header that does not fit the file, is still taken. Those already
  quarantined are listed once under Settings (Show the files) to restore by
  hand; none is restored automatically.

- **One large request could hold an Apache worker and a CPU for over a
  minute (SERV-148).** The WAF inspected form bodies of up to 10 MB with no
  explicit regex limit. cPanel's ModSecurity has no regex JIT, and several
  OWASP CRS rules slow down sharply as a field grows. Measured on AlmaLinux 8
  with our ruleset, with no login needed: a 455 KB form took 15-26 s, a
  455 KB single value over 60 s, and a 455 KB text field in an upload over
  70 s. Now every body is read to 10 MB, as before, and the whole body still
  reaches the site, so no save is refused for its size. Reading only the
  first 16 KB was tried during this release: any payload behind 20 KB of
  padding then passed every rule, ServerScrub's own included (Shakaal,
  4.42.1 #74). Uploads keep 128 MB and 10 MB of form text, as before; an upload with
  more text, or one ModSecurity cannot parse, is refused (413) in Blocking
  mode and logged in Watching mode. A cap of 32 KB, refused in every mode,
  was tried during this release and refused a classic-editor save with a
  40 KB post whenever a field plugin made the form multipart (Shakaal,
  4.42.1 #71). Text in an upload is bounded another way (Shakaal, 4.42.1
  #73): one 455 KB multipart field still took 106 s and 2 MB held Apache
  for minutes, because two OWASP XSS rules (941140, 941170) and others cost
  the square of a field's length. Past 16 KB of form data, in a form, JSON
  body or upload, the OWASP attack rules (930-944) stand down for that
  request. Every field is checked instead by ServerScrub's own rules, by
  libinjection for XSS and SQL injection (linear; the engine behind OWASP
  941100 and 942100), and by new rules for path traversal, shell commands
  and PHP code. The OWASP checks for remote file inclusion, Java, Node.js
  and session fixation have no stand-in. The first version removed the
  OWASP rules' targets instead, which ModSecurity checks for every rule and
  every field: 9990 fields with 1 KB names cost 12 s of CPU (Shakaal,
  4.42.1 #76). Every JSON body up to 2 MB is now parsed into fields; before,
  a 62-byte JSON SQL injection passed. JSON past 2 MB cannot be checked, so
  it is refused (413) in Blocking mode and logged in Watching mode (#77):
  read raw, a SQL injection behind 2 MB of padding passed. A body of more
  than 25000 fields (a 900-item menu is 10,817, #80), of more than 1000
  fields with over 1 MB of data, or with a field name over 1 KB, or a run
  of empty fields, is refused (413) in Blocking mode and logged in Watching
  mode, with its rule id (#78). These requests keep no body in the audit
  log. Measured in Docker, every mode: path traversal, shell, PHP, PEAR,
  SQL injection and XSS behind 20 KB of padding refused in form, upload and
  JSON bodies, and every 10 MB shape tested, including the 12 s one,
  answered within 1.4 s of CPU -- except 10 MB of bare "&" (ten million
  empty fields), which ModSecurity itself takes 1.2-3 s to split before any
  rule can run, as in 4.42.0. An exclusion of 941100 or 942100 covers its
  stand-in too. Regex limits are set to 1500. A 5 MB upload, WooCommerce
  checkout, a 900-item menu save and ServerScrub's own refusals still work.
  The WAF card says what is checked, and what is not.

- **A forged WordPress login cookie switched off the WAF's body checks
  (Shakaal, 4.42.1 #75; since 4.37.2).** A rule skipped body inspection for
  any form or JSON body over 64 KB sent to admin-ajax.php, post.php or the
  REST API with a cookie whose name began wordpress_logged_in_. Only the
  name was checked, and anyone can send one: a padded SQL injection got 403
  without it and 200 with it. Its reason, slow OWASP rules on large editor
  saves, went with the change above. The rule is gone; a 414 KB and a 2 MB
  Elementor save pass in under 0.4 s without it.

- **Elementor and block-editor saves with ordinary content were refused in
  Blocking mode (Shakaal, 4.42.1 #79; since before 4.42.0).** A four-widget
  Elementor save -- a heading, a paragraph with a link, an image, a button --
  got 403 from OWASP rules 932370, 941160 and 941400; an HTML widget with a
  Maps iframe or a tracking script, or PHP in a Code Highlight widget, at
  every size. Now, for Elementor's own save request and a block-editor save,
  only the page field ("actions" or "content") is excused, and only from the
  OWASP XSS rules, two OWASP rules that misread page HTML (932370, 934100)
  and ServerScrub's XSS check. The page field is still checked for PHP code,
  SQL injection, path traversal and shell commands, so a PHP snippet in a
  Code Highlight widget is refused. The request must be exactly the
  editor's: a POST to /wp-admin/admin-ajax.php with one action,
  elementor_ajax, or a JSON POST to /wp-json/wp/v2/posts|pages/N (or
  ?rest_route= on the site's front page), as sent -- no extra path, double
  slash or encoded characters. The first version of this matched any path
  ending in admin-ajax.php and ?rest_route on any script: a PHP payload sent
  to /any-script.php/wp-admin/admin-ajax.php runs any-script.php and passed
  every check (Shakaal, 4.42.1 #81). No cookie is consulted: WordPress
  itself refuses both requests without a logged-in editor and a nonce.
  Tested in Docker on Elementor and Elementor Pro shaped saves of 8 KB to
  2 MB and Gutenberg saves, in both modes.

- **A 10 MB form body of empty fields cost up to 10 seconds of server CPU
  (Shakaal, 4.42.1 #85).** ModSecurity splits a form body into fields before
  any rule can look at it; ten million empty fields took 1.2-3.3 s, and 9.6 s
  on a loaded server, per unauthenticated request. A form body over 2 MB is
  now refused before it is read (Blocking) or passed without being read and
  logged (Watching), except on the three WordPress editor screens whose
  saves can be that large -- Elementor's admin-ajax.php, the classic
  editor's post.php and the menu editor -- which keep the 10 MB limit. On
  those three the split cost remains (1.8 s measured); the dashboard's WAF
  card says so. Tested in Docker: 10 MB shapes elsewhere answer in under
  20 ms of CPU, a 6 MB Elementor save passes, form, cart, Gutenberg and
  Elementor posts to rewritten addresses pass in both modes.

- **Every form post to a WordPress page address was refused, in Blocking
  and Watching mode alike (Shakaal, 4.42.1 #84; new in this week's work,
  4.42.0 was not affected).** A contact form posting to its own page,
  WooCommerce add-to-cart on /product/x/ and cart updates on /cart/, form
  plugins, and Gutenberg saves to /wp-json/... all got 403. Fourteen of the
  new large-body and flood rules set the "refused" mark on the first step of
  a rule whose first step matches ordinary traffic ("the body is a form").
  ModSecurity sets that mark as soon as the step matches; WordPress's
  .htaccess then rewrote the request to index.php, and the error-page guard
  (which keeps PHP out of a 403) refused it -- outside ModSecurity, so the
  mode did not matter. The mark is now set only by the step that completes
  a refusal, and only in Blocking mode; in Watching nothing is marked. The
  Gutenberg exemption now runs before the OWASP rules even on a server that
  loads them first (it came too late there, and saves with a link were
  refused). Tested on real Apache with WordPress's rewrite rules, 8 server
  layouts (both modes, both rule orders, with and without cPanel's error
  pages): form, large form, JSON, Woo cart, form plugin and Gutenberg posts
  to rewritten addresses reach WordPress; a refused attack on such an
  address still never runs PHP.

- **Gutenberg saves were refused in Blocking mode (Shakaal, 4.42.1 #82).**
  The block-editor exemption above matched /wp-json/wp/v2/posts|pages/N with
  nothing after it, but the real editor adds ?_locale=user to every call, so
  no real save qualified: a paragraph with a link, a Custom HTML iframe or a
  tracking script got 403. Updates also carry X-HTTP-Method-Override: PUT,
  which OWASP rule 920450 refuses (since before 4.42.0). Now the save
  qualifies with that one query argument, on any post type's route (pages,
  posts, reusable blocks, custom types; not users, comments, settings,
  plugins, themes or media), and through ?rest_route= with _locale only.
  For those requests alone, 920450 lets that one header through when it
  says PUT or PATCH. OWASP libinjection SQLi (942100) read a quoted link
  as SQL; on Gutenberg's page field it stands aside and ServerScrub's
  libinjection check reads it instead, refusing only when SQL words are
  also present (UNION SELECT, SLEEP(, a quote then OR/AND and a
  comparison, a stacked statement). PHP, shell, traversal and every other
  field keep every check. Tested in Docker in both modes: 64 genuine saves
  pass with no rule firing, 21 attacks and near-misses are refused.

- **Known limit: PHP in an Elementor Code Highlight widget is refused in
  Blocking mode.** Since #81 the PHP-tag check reads the page field of an
  editor save, so a widget that shows "<?php" source is refused by
  ServerScrub rule 30114 and OWASP 933100. A site that needs it can exempt
  exactly that, on its own host and the editor path:
  `serverscrub waf exclude add 30114 --domain=example.com
  --uri=/wp-admin/admin-ajax.php --reason="Code Highlight"`, and the same for
  933100. Every other site and path keeps both checks (verified in Docker).

- **The look-alike folder review event shows its files.** The event from the
  4.41.3 upgrade listed the files only in a field no page shows, and said to
  check them in Quarantine, where they could be found only by rule name. It
  now has a "Show the files" button that opens the list under Settings, with
  a Restore button per file. That list is read from the threats table, so it
  stays after the event is pruned. (Shakaal 1, 42)

- **Evidence under /root can be marked not to scan.** On AlmaLinux and RHEL 8
  the system user `operator` has /root as its home, so /root counted as a
  customer account and the marker there was ignored. /root no longer counts
  as an account. (Shakaal 1, 24)

- **The dashboard and sidebar count a repeatedly found .htaccess once.** The
  threats list already showed the open lock rows of one .htaccess as one
  threat (SERV-81 R33), but the dashboard's "N active" and the sidebar badge
  still counted every row. With one file found three times, the dashboard
  said 6 where the list said 4. They now use the same count. No rows are
  deleted.

- **Strikes on a reinfected `.htaccess` end only after 30 quiet days, and a
  rollback is no longer "kept by the administrator" (SERV-81).** Strikes were
  counted inside a 30-day window, so a file rewritten every 20 days never
  reached strike 3 and was cleaned for ever without the alert that something
  still writes it. An administrator's undo also took a strike away. A
  cleaning the site check put back was then reported as kept by the
  administrator, which nobody had said; it is now "Cleaning undone", is not a
  strike, and the same bytes are not tried again until the file or
  ServerScrub changes.

- **The dashboard no longer says "Protected" before it has read anything.**
  The scanner card shipped in the page as a green "Protected" with a tick,
  so that is what showed while the data loaded, while signed out, and for
  good if the script did not run. It now reads "Checking…" in grey until
  the server answers. The coverage figure beside it, a green "0%", is a
  grey dash until then. (SERV-134)

- **The WAF no longer promises a release that has shipped.** Beside
  Debian's or Ubuntu's own rule set, the WAF card and the refused install
  said running both was "planned for 4.41.1", while 4.41.1 was live and
  still refusing. It now says running both is not supported yet, with no
  version promised. (SERV-120)

- **The installer's mode prompt says where it runs and how to reach the
  panel.** Option 2 said "Works on any Linux distro", which the same
  installer then refuses, and pointed to `http://YOUR_SERVER_IP:31150`, an
  address a new install has not answered on since 4.41.1. It now lists the
  tested systems (the same string as the not-tested warning) and says the
  panel is reached through an SSH tunnel to 127.0.0.1:31150. INSTALL.md and
  the install KB and wiki page said the same two things and now match. (SERV-119)

- **The scan-engine test can now fail when a batch skips the dispatcher.**
  Its only guard looked for a method that no longer exists, so a batch sent
  straight to clamscan while the job was on clamd passed. A folder is now
  scanned end to end on a stand-in clamd, and the test fails if clamscan
  starts at all. Test only; the product did not change. (SERV-78)

- **Stopping a scan stops its clamscan too.** Every batch runs under
  `timeout`, which puts the client in a process group of its own, so Stop
  killed the worker and missed the clamscan. It ran on, using its CPU share,
  for up to 600 s, and the result only said "clamscan process(es) still
  present". Stop now ends the clients in the worker's session, and reports
  any it could not end. (SERV-79)

- **Uninstalling stops a running scan.** A scan worker is started from cron
  or the panel and leaves both with `setsid`, so it belonged to none of the
  services uninstall stopped. It kept running, with its clamscan, against a
  database and quarantine that had just been deleted. Uninstall now stops
  scans first through the product, then ends any worker of this install
  still running, with the processes in its session, and checks again after
  the cron file is gone. Another program's clamscan (cPanel's mail
  scanning) is left alone. (SERV-80)

- **Restore finds a quarantined file wherever its dated folder is.** For
  rows without a recorded path, the panel's Restore looked only on the day of
  the last clean-up and one day either side. A file quarantined earlier was
  "not on disk any more" while it sat in quarantine. It now looks in every
  dated folder, and refuses if two copies match. A restore that could not set
  the owner or mode, had to infer them, or could not check the copy now says
  so instead of "File restored". Restoring clears the old deadline. Each
  quarantined finding shows its deadline. Files over 512 MB are restored from
  the command line, and the panel says how.

- **New malware no longer waits behind a WordPress update.** A file written
  while plugins and core were updating took about 34 seconds to be contained,
  against 10. A core update's ~3,000 files went ahead of it, and so did each
  updating plugin's first 50 files. Those now go behind everything else as
  soon as the folder is seen to be updating. Inside an updating folder,
  newest and oldest files are read in turn, so a file dropped after the
  update is reached early. Every file is still read once, at the same 25 a
  second. The monitor card says "Monitor is behind by N s" when the oldest
  waiting file is more than a minute old.

- **WordPress sign-in brute force is counted and blocked, over HTTP and HTTPS
  (SERV-135).** One address sent about 500 sign-in tries in an hour and
  nothing blocked it. Nothing could: brute-force detection read SSH, cPanel,
  mail and FTP logs only, the HTTP flood check needs many addresses, and Bot
  Shield goes by user agent. Every minute a new check reads the bytes added
  to every site's access log, both `<domain>` (HTTP) and `<domain>-ssl_log`
  (HTTPS), and counts each POST to wp-login.php or xmlrpc.php whatever the
  answer. Over 20 tries in 10 minutes from one address, over all sites,
  blocks it for 60 minutes through the existing firewall path. This server's
  addresses, loopback, private ranges, the allow list and recent panel
  addresses are never blocked; each skip says why. A block is shown as
  blocked only when the address is read back from the firewall's deny list,
  otherwise "NOT blocked" with the reason. Author enumeration (5+ authors in
  10 minutes) is reported and adds to the count. Bounded at 50 MB of log and
  100 blocks an hour.

- **The uninstall instructions said quarantined files could not be traced.**
  The KB and the wiki still said the uninstaller never asks and that a
  quarantined file's original place is lost with the database. It asks
  about the quarantine, deletes it only on `--delete-quarantine` or a typed
  `delete`, and writes every original path to
  `/root/serverscrub-quarantine-originals-<date>.tsv` first. Both pages now
  say so. On the dashboard, a block made while CSF was live now also shows
  "not enforced" once TESTING is switched on, like the rows around it.

- **Blocks made while CSF is in TESTING mode were shown as blocked.** On a
  cPanel server without CSF, the installer adds `cpanel-csf` and leaves it in
  TESTING mode on purpose, so the operator can review it before it goes live.
  From then on every block goes through `csf -d`, which in TESTING mode exits
  0, so the database recorded `blocked=1`. CSF's TESTING cron then flushes the
  rule within minutes, and lfd does not run at all. The Brute Force table said
  "Blocked", the dashboard and firewall page counted those blocks, and the one
  banner that knew about TESTING only appeared when a block was *refused*,
  which never happens in TESTING mode. Before the install, ServerScrub's own
  nftables/iptables engine would have enforced the same blocks.

  The installer is unchanged and still leaves CSF in TESTING mode. What changed
  is what the panel claims. These now say "not enforced: CSF is in TESTING
  mode" beside the block or count: Brute Force rows and counts, its chart and
  its "detecting and blocking automatically" line; "Blocked by lfd", which is
  also no longer green, since lfd does not run in TESTING mode; the firewall
  page's counts and recently-blocked list, and the manual-block toast; the
  dashboard's Firewall card and "IPs blocked"; the overview cards, summary,
  donut legend, period bars and alerts; Bot Shield's counts and rows; the HTTP
  flood status line, findings ("will block"), toast and offender list; the
  dashboard's recent-events table; and the scheduler's log lines. The
  dashboard now shows a TESTING notice at the top, with the fix
  (`TESTING = "0"` in `/etc/csf/csf.conf`, then `csf -r`), until TESTING is
  off. If `csf.conf` can't be read, these places say the state could not be
  read, or "may not be enforcing", rather than showing the block as enforced.

  All of the above are read once per request, at display time, so switching
  TESTING off clears them on the next page load. The blocks written during
  TESTING are in `csf.deny`, so `csf -r` applies them. Two records keep the
  history instead, because those blocks really were unprotected while they
  were made. The security event written for each block keeps the qualifier in
  its description, as worded at the time, and the Events page shows it there.
  The dashboard's recent-events table replaces it, once CSF is live, with a
  neutral grey "made while CSF was in TESTING mode". The scheduler's log lines
  are not rewritten either.

  The Firewall page also said "CSF ✗ not found" right after a fresh install on
  those servers. The installer takes its one firewall measurement before it
  installs `cpanel-csf`, and the page showed that measurement until the
  scheduler took another. The page now checks the cached reading against
  whether `/usr/sbin/csf` exists, and when they disagree it trusts the disk and
  shows lfd's state as unknown until the next probe. The installer and its
  output are unchanged.

- **The KB and wiki said uninstall removes the quarantine, and that it removes
  ServerScrub's firewall rules under CSF.** Neither is true. The default
  quarantine (`/home/.serverscrub/quarantine`) stays on disk. The database
  goes, and with it the only record of where each file came from, so
  ServerScrub can't restore those files afterwards. With CSF, every
  "ServerScrub" line in `csf.deny`, permanent blocks included, stays. An
  operator who believed the docs had no reason to back up the database first.
  The uninstall sections now say what stays, what goes, and how to back up
  before uninstalling. They also give `grep ServerScrub /etc/csf/csf.deny` and
  `csf -dr <ip>` to find and remove leftover blocks. The wiki's path table no
  longer puts the quarantine under `/usr/local/serverscrub/`. The firewall row
  in both pages now says that on cPanel without CSF the installer adds
  `cpanel-csf` in TESTING mode, and that `--no-csf` declines it. The
  uninstaller's header comment said the same false thing and has been
  corrected. No behaviour changed.

- **An account's quick scan reports a root-run daemon in /dev/shm.** The full
  scan reported `php /dev/shm/.<hex>` run by root and detached to PID 1; a
  per-account scan did not, because it kept only processes in a scanned home
  or owned by a scanned account. A process outside every home owned by root,
  a system user or an owner that cannot be named belongs to no account, so
  every scan now reports it. Another customer's file or process still stays
  out. Report only: nothing is killed (Shakaal 31).

- **Automatic blocks say who made them.** Every block was recorded as
  "manual", so on a test server 20 Bot Shield blocks looked like the
  operator's own. Bot Shield, Brute Force and HTTP flood now record
  themselves as the source.

- **The spam monitor reads Exim's log in the server's time zone (SERV-145).**
  Exim writes local time with no zone; it was read in PHP's zone, a separate
  setting. On a test server PHP was in UTC and the system in EST, so every
  send was filed five hours off: a burst in the last hour raised nothing, and
  on a server ahead of UTC old mail read as happening now. The server's zone
  is now used (or the line's own offset when Exim writes one).

- **Local preflight on Windows no longer reports ~50 failures that are not
  the product's.** Eight tests fell back to an untried `python3`, which in a
  worktree on Windows is the Store stub ("Python was not found"); they now use
  `t_python()`, which tries each candidate, and preflight hands the suite its
  own interpreter (`PYTHON_BIN`). `test_monitor_account_open.py` was itself
  removed by Windows' antivirus (Wacatac.H!ml) from 26 checkouts, crashing
  `bash_locator.py`; its stand-in is now written from hex. The monitor SEO
  test's back-door stand-in, removed by the antivirus before it was read, is
  NEEDS-LINUX on Windows; it passes on Linux.

- **Tests no longer write back-door stand-ins to a Windows disk.**
  `test_twin_dir_composer_vendor.php` wrote three droppers before asking
  `t_hostile_skip()`, and the antivirus removed them; `test_genuine_by_hash.php`
  (six web shells) and `test_entry_registry_and_stash.php` (an eval of decoded
  request input) wrote theirs unasked. All three now write them only on Linux
  and say NEEDS-LINUX on Windows.

- **While sign-ins cannot be counted, only root's SSH tunnel is let through.**
  Any account on the server that reached the panel on 127.0.0.1, a web shell
  as a site user included, was taken for the owner's tunnel and got uncounted
  tries, one a second, for as long as the database was busy (finding 50).
  Only root's connection, the tunnel the install tells the owner to open,
  is let through now; every other account gets "busy, try again" like an
  address outside. A tunnel opened as another user is refused too, only
  while the database is busy.

## [4.42.0] - 2026-12-19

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
    mailbox held is raised as critical. Script mail (PHP `mail()`) is
    scanned too, from Exim's acl_not_smtp (SERV-146, below), and held only
    for confirmed malware; other hits are delivered with a header and
    alerted. Detections and holds are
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
  quarantine. Applies to Exim's script mail (acl_not_smtp, SERV-146) and
  where the caller passes `--origin script` (the Postfix milter).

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

## [4.41.3] - 2026-12-19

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
  never clean.

## [4.41.2] - 2026-12-18

### Added

- **"Not malware" can be undone in bulk.** 143 verdicts given in one go had
  to be withdrawn one click at a time. The verdict list now has a tick per row,
  "tick all" and **Undo selected** (up to 500 at once). Each verdict it could
  not withdraw is reported.
- **An attacker's entry registry, and every shell it lists, are taken out.**
  Prod, 17 Dec: `image/g_entry_registry.json` listed the shells planted at
  `<site>/<2-6 random chars>/index.php`. Beside it were `app.php`, `app.php.bak`,
  `.b26_sed_bak/` and a `log.txt`; nothing named any of them.
  - The registry is recognised by its JSON structure, whatever its name.
  - Each PHP file it lists as created is quarantined with a copy kept, as long as it is inside the
    account and not in the site root, wp-admin or wp-includes. A listed file that fails those checks
    is reported only.
  - The loader and backups beside the registry are quarantined. The print_r log is reported.
  - The monitor does the same.
- **A shell stash in a top-level folder is quarantined, no longer only reported.**
  Hex-named PHP files of 40-330 KB that ran eval on base64/rot13-decoded `$_POST`, plus a
  17 KB uploader, were listed as "suspected" (`eval_decoded_payload`) for three days.
  - `shell_stash_dir` (critical) acts on such a file in a folder one level below a site root,
    never a `wp-*` folder.
  - It acts on the `index.php` uploader only when two such files sit beside it.
  - At most 8 neighbours are read, 512 KB each.
- WP-Optimize's `uploads/wpo/server-signature/{on,off}/test.php` is no longer reported as
  PHP in uploads. Only the exact tester passes: one line more and it is reported again.
- **The "vault" attack kit in WordPress uploads is found and quarantined.** On
  one production site an attacker kept a hidden folder in uploads with a
  manifest of the site files it had changed, a history, and read-only PHP
  blobs named as images and backups. The payload was a "font" in a hidden
  .static folder and site snapshots sat four hidden hex folders deep. None of
  these names is a file the scan read, so nothing was reported. The manifest
  is now recognised by its structure, and with it every file in its folder,
  the fake font and the snapshots. All are quarantined with a copy kept and
  never learned from. The site files the manifest says it changed, if they
  still carry the kit's checksum, are listed for review and left in place.
  A second site had the same kit elsewhere: the manifest in var/cache/, the
  backups in runtime/cache/ and uploads/.static/vendor/, the payload at
  cache/.sys.ttc, and PHP under .woff2/.webp/.png names in nested hidden hex
  folders. Nothing depends on fixed paths any more: a manifest is
  recognised in any hidden folder, the backups by what it names, any hidden
  "font" that is not a font is the payload, and two or more hidden 6-hex
  folders in a row anywhere are the nest.
- **PHP moved into a copy-named folder in WordPress core is acted on.** PHP
  files with old dates were moved into new folders named like their parent
  (wp-admin/css/colors/ocean/ocean/, wp-includes/js/jcrop/jcrop/) under
  media names. No WordPress release has such a folder. PHP code in one inside
  wp-admin or wp-includes is now high and quarantined with a copy kept, even
  when the code shows nothing harmful. Plugins' own folders are never judged
  by this rule.
- **Three back doors the scan missed on that site are caught, and the
  probe for them is refused.** Each was an index.php in a copy-named folder
  inside a genuine plugin or theme (wpforms-lite/includes/includes/,
  twentytwentyfive/twentytwentyfive/, one-click-demo-import/assets/assets/).
  PHP in such a folder is now high and quarantined when the official file
  list of the installed version does not have it. Plugins do ship such
  folders (guzzle/guzzle, phpseclib/phpseclib), and those are left alone.
  Without a list (premium plugins, most themes) it is only reported. Both
  disguises are rules of their own: several evals decoding base64, hex and
  rot13 on one long line, and code built from one variable used hundreds
  of times that runs what it builds. Neither fired on 72,099 PHP files from
  63 popular plugins and WordPress core. The WAF refuses requests for
  cache.php in a copy-named folder (images/images/cache.php and the like),
  which public scanners use to look for this family.

### Fixed

- **"Cleared by" said "unknown" on every verdict.** The API read a user name
  the session does not carry. Verdicts, undo and prevent now record who did it.
- **Scanner blocking: fewer real visitors refused, and script probes
  disguised as static files are now counted.** Several people behind one
  office or carrier address following one dead link, and SEO crawlers
  re-checking dead links, are no longer refused.
- **firewalld: an operator's unsaved rules are kept.** Every ServerScrub
  firewalld change ended in a reload, which drops rules added without
  `--permanent`. Blocks, unblocks and uninstall now change the saved and
  running rules directly. The one reload the ipset needs is refused while
  unsaved rules exist, and a block then says why it could not be made
  (it used to give firewalld's bare "INVALID_IPSET").
- **A gate stamp must be signed.** A stamp listing every row as PASS could be
  written by hand. run.sh now signs it (HMAC-SHA256, with a key kept outside
  the repository), and check-gate refuses a stamp that is unsigned, edited,
  or signed with another key. Anyone who can read the key can still sign.
- **The self-check no longer reports a healthy install as broken.**
  - It takes a PHP that can open the database (CLI with pdo_sqlite).
  - A database it cannot read is one FAIL with the reason, not seven
    "Table missing".
  - Its first lines name the test.sh that ran, so a report after an update
    shows whether it was the new one.
- **An operator's incident-response folder was quarantined.** The daily
  scan took 21,621 files from it, including ServerScrub's own quarantine
  backups, although it was excluded: the ClamAV walk ignored exclusions
  (fixed below). A root-owned folder outside every account that holds a root-owned file
  named `.serverscrub-noscan` is now never scanned by any engine. The marker
  is ignored in an account's home or web root, and wherever anyone but root
  can write to it or to a folder above it. The panel's exclusions
  card says so and lists it among the automatic exclusions.
- **A restored file was taken again by the next antivirus scan.** A file put
  back with `quarantine restore --apply`, which marks it not malware, was
  quarantined again by the daily ClamAV scan an hour later. Marking a file
  not malware read the whole file, so a large one could run out of memory
  before the verdict was written. It now reads content only up to 4 MB. The
  quarantine step also checks the verdict itself, for every engine, so a
  finding recorded before the verdict cannot act on cleared bytes. We did
  not reproduce the production case; this closes the two ways we found.
- **Logs and statistics were quarantined.** The daily scan took
  logs/modsec2_*.gz, tmp/awstats/*.txt and tmp/analog/*/cache from accounts.
  They contain attack strings because they record attacks. An account's
  logs, access-logs and its awstats, analog and webalizer folders are now
  excluded by default. The file walk that feeds ClamAV had ignored every
  exclusion, including the operator's own; it now honours them.
- **Whole cPanel backups were quarantined for one hit inside.** An antivirus
  match on an archive (backup-*.tar.gz, .zip, .tar and the like) is now
  reported for a person to decide, and the archive stays where it is.
  ServerScrub's own rules that judge an archive by what it is, such as the
  vault kit's snapshots, still act.
- **A file cleared as not malware was reported again on the next site.**
  GoDaddy's sign-in mu-plugin was marked not malware on three sites and
  flagged on a fourth with the same bytes, because a verdict covered one
  full path. It now covers the same bytes at the same place in any site on
  the server: the same path from wp-content, wp-admin or wp-includes, or
  from the account's home. The same bytes anywhere else are still judged
  again.

## [4.41.1] - 2026-12-17

### Added

- **A release needs a green test gate for its own code.** 4.41.0 shipped
  with a major fault that the new tiered suites showed afterwards: the
  self-check after an update reported a healthy install as broken. No
  release was tied to a suite result. Every test now has a tier (critical,
  major, cosmetic; `tests/tiers/tiers.tsv`, an unclassified test fails the
  run). `bash tests/tiers/run.sh gate` runs critical and major on Linux and
  in Docker scenarios, and records its verdict for the commit it judged. The
  release script refuses to push unless that verdict is green for the code
  being released, allowing only the version bump since (in config.php and
  index.html only lines where the version changed), and the verdict must list
  every critical and major test as passed. The release commit is matched
  to the judged one by its files, not its history, because a release is a
  squashed commit on main; a file moved away counts as deleted there.
  An interrupted run gives no verdict and no stamp. Cosmetic results are
  reported and never block. See docs/testing/README.md.

- **Scanners are refused at the WAF, before WordPress runs.** A scan spread over
  51 addresses of one /24 made 75% of all traffic on a production server: each
  address stayed under every per-address limit, and every missing page booted
  WordPress in PHP. It was stopped by hand rules. Those are now part of the
  product (rules 30120-30135): more than 60 missing pages or scripts in 60
  seconds from one address refuses it for 10 minutes. Missing images,
  stylesheets, script files, fonts and media never count, so a page with dead
  thumbnails cannot refuse its visitor, and a search crawler's dead links do
  not count (its requests for .php files do; the crawler name is not verified,
  so it buys nothing more). A /24 counter can be switched on; it is off by
  default and then refuses only the addresses of that network that made
  missing-page requests themselves, never a fresh address behind the same CDN
  or NAT. The first cut counted every 404 and refused shoppers, Googlebot, a
  CDN /24 and the server's own address in testing; it was never released. The cut-off
  browser name `Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36`
  used by secret-file hunters is refused, as are requests for `.env`, `.git/`,
  shell histories, `.npmrc`, cloud and SSH keys and site backups such as
  `www.zip` or `dump.sql`. They block in Watching only too, like the PEAR
  rules, and the 403 is the static error page, never PHP. The window starts at
  the first missing page and does not slide, so a search crawler following dead
  links at a steady rate is not refused. The limits and a never-refuse list (IP
  addresses and networks only; anything else is refused and named) are on the
  WAF page. Every address of this server (interfaces, cPanel's main and added
  IPs, NAT public addresses) is exempt, so wp-cron and loopback requests are
  never refused. Refusals and the triggers appear on
  the WAF events page. Tested with the real module in docker/waf-scanblock.sh,
  with Elementor and WooCommerce traffic through docker/waf-pear.sh from an
  address the rules judge. A server that still has the hand rules (ids
  39000-39011) can keep them while it updates: the ids do not collide.
  The update names such a file and the command to retire it; it does not
  move it.

### Fixed

- **The self-check after an update reported a healthy install as broken.** On
  4.41.0 it said PASS 40 FAIL 8 on a cPanel server: all seven tables
  "missing" and the sign-in check failed with php-cgi's usage text. The
  tables were there and the panel answered. In the update's environment
  `php` was php-cgi, which cannot run the checks. The self-check now uses a
  PHP that says it is the command-line one, as the installer does, and if
  there is none it says that, once, instead of listing missing tables.
- **A PHP file written by the PEAR installer attack is caught when it appears.**
  On 3 December an attacker sent PHP's PEAR installer a request that wrote a
  web shell to a path the attacker named. The real-time monitor now checks
  each new PHP file against the account's Apache logs. If a request that was
  not refused named PEAR's `config-create` and that file's path, up to 5
  seconds before the file appeared, the file is treated as critical. It is
  moved to quarantine with a copy kept. A refused request, another file, or a
  request from earlier does not count. Only the end of each log is read.
- **The update's folder copy and its rollback no longer depend on rsync.** The
  updater copied each folder with rsync, and a copy that failed went
  unnoticed; the rollback used rsync too. 4.41.0 stops before anything
  changes when rsync is missing, and that check stays. Behind it, folders are
  now copied with rsync where it is installed and `cp` where it is not, and a
  copy that fails stops the update, names the folder and rolls back.

## [4.41.0] - 2026-12-16

### Changed

- **Standalone panel: reached through SSH.** It answers on the server itself
  (127.0.0.1:31150); `serverscrub panel` shows the one-line SSH command. A panel
  installed before moves after the update, only where SSH allows it, and is put
  back if it does not answer. For 30 days the old address says where it went, and
  you are asked once for a new password.
- Standalone: an update started from the panel finishes even when the panel
  restarts, and a changed panel address takes effect without a reboot.
- Standalone: a new admin password signs out every other session.
- Standalone installer: every character works in the admin password.
- **Standalone panel: failed sign-ins slow down,** for at most a minute. If you are
  made to wait, `serverscrub signin-limit clear` as root ends it.
  Each address, and each network (/24; IPv6 /48), is counted on its own, so
  failures from elsewhere never make the owner wait. Through the SSH tunnel
  each account on the server is counted on its own.

- **The standalone panel no longer runs as root.** The pages are served by a small program running as the user
  `serverscrub-web`, which cannot read the database, the sessions or the
  quarantine, and the work that needs root goes to a helper on a local socket
  that takes only three requests: status, sign-in, and a route for a signed-in
  administrator, each checked before anything runs. cPanel servers are not
  changed.
- **The update moves the panel without locking anybody out.** It keeps the
  address it had. It must answer within 10 seconds, and not as root, or the old
  service comes back and the reason is written to `logs/panel-switch.json`. An
  update started from the panel used to be killed when the panel restarted;
  now the move waits until the update has finished, and does nothing if the
  update failed.
- **After the move, a failed update never brings the old root panel back.** The
  old service is a way back from the first move only. `serverscrub panel status`
  now says what is actually listening on the port, and as which user.
- **Security hardening of file handling** in scans, the live monitor and the
  panel. A scan spends a limited number of engine runs on single files
  (`scan_single_runs_max`, default 50), and every engine run is checked against
  a known test file: if the engine does not report it, that run's answers are
  not used and the files are scanned by the other engine or reported as not
  scanned, never as clean.
- **A busy panel asks again.** When the standalone panel is at its limit, it
  answers "busy", and the page retries twice before it shows an error.
- **`serverscrub panel`** shows who can reach the panel and the SSH tunnel
  command. `serverscrub panel open --from ADDRESS` opens it over HTTPS (TLS 1.2
  or newer) to that address only, or to a range of at most a /24, with your
  certificate or a self-signed one whose fingerprint it prints. It closes by
  itself after 24 hours (`--hours`, at most a week), the panel says so to the
  administrator while it is open, and `panel close` ends it at once. New
  standalone installs answer on 127.0.0.1 only and open no firewall port.

### Fixed

- A sign-in request that is not made of text is answered as incomplete (400), no
  longer as a server error.
- An update started from the panel that stopped early (no channel reachable, an
  older version on offer, nothing to install) showed "running" for 15 minutes.
  It now ends at once with the reason, or as no update installed.
- An update whose set-up step failed still ended with "Update complete!" and
  showed success in the panel. It now ends as failed and says what to run.
- On a server without rsync, an update copied only its top-level files and
  still said success. It now stops first and names what to install; the
  installer installs rsync with the other tools.
- The installer and updater test suite now updates to a whole package and
  runs the set-up step as it runs on a server.
- **Scheduled tasks ran two or three times on AlmaLinux and CloudLinux.** The
  updater kept its backups of the cron file beside it, in /etc/cron.d, and cron
  runs every file there: one server ran the scheduler 255 times in a day
  instead of about 84. Backups now go to /usr/local/serverscrub/backups/cron;
  install and update move the old copies there, and uninstall removes them.
- **A server without cPanel now installs cleanly on AlmaLinux and Rocky 8 and 9,
  Debian 12 and 13, and Ubuntu 22.04 and 24.04.** On AlmaLinux 8 the installer
  asked dnf for `sqlite3`, which is called `sqlite` there, and for ClamAV, which
  is only in EPEL; dnf refused the whole list and the install stopped at "PHP not
  found". On Debian 12 it finished, but PHP had no mbstring, curl or zip, and
  apt's recommended packages had added exim4 (a mail server) and Apache. Package
  names now come from one place per distribution, Recommends are skipped, and
  the required pieces are checked by asking PHP what it loads. If one is still
  missing the installer stops and names it, before it changes anything else.
- **PHP older than 7.4 is refused, not accepted.** AlmaLinux 8's default PHP 7.2
  passed a check that compared only the major version. A server with no PHP gets
  the PHP 8.2 module on EL 8; a server whose PHP is too old is left alone,
  because websites may use it, and the installer says what to do.
- **EPEL is announced and can be refused** (`--no-epel`). It is added disabled
  and used only for ClamAV and rkhunter; ClamAV now installs with
  `clamav-freshclam`, the name EPEL uses today. chkrootkit is not in EPEL 8 or 9
  and no longer stops rkhunter from installing.
- **ModSecurity is installed only where Apache already is,** in detection only.
  Installing it had put Apache on servers that had none.
- **The real-time monitor no longer needs pip.** Its inotify module ships with
  the product; on a server without pip it had fallen back to polling.
- **New installs scan and watch `/var/www` as well as `/home`,** whichever
  exist. Existing installs keep their setting and are told.
- **Uninstall keeps the quarantine unless asked** (`--delete-quarantine`, or
  `delete` at the prompt), and first writes every quarantined file's original
  path to `/root/serverscrub-quarantine-originals-*.tsv`. It used to say "fully
  removed" while leaving the quarantine behind with no record of where the
  files came from. It also removes the panel port from ufw.
- Systems outside the tested eight are named as not tested; the installer asks,
  and without a terminal stops (`--any-os` to go ahead).
- **Uninstalling on a firewalld server left firewalld unable to load.** The
  uninstaller removed its address list but not the firewalld rule that used it,
  so the next reload failed with `INVALID_IPSET: sg_deny` and firewalld ran with
  no rules, at every boot after. Both are removed now, the uninstaller checks
  that firewalld is running and says so if it is not, and running it again
  repairs a server uninstalled by an earlier version.

- **A refused request no longer runs PHP on sites with their own 403 page.**
  In Blocking mode the ModSecurity rule set often refuses an attack before
  ServerScrub's rules see it. On a site whose `.htaccess` sends 403 errors to
  `index.php`, WordPress then ran for 4 of 8 test attacks and for every
  request refused by the rule set alone. The error page for a 403 must now be
  a static page: any other is refused, whoever refused the request, and the
  visitor still gets the 403. Static 403 pages and cPanel's own page still show.
  Tested against Apache, ModSecurity 2.9 and the rule set: PHP ran 14 times
  in Blocking mode before the change and 0 times after, and Elementor saves pass.
- **The WAF now says when it is not protecting the server.** From 1 to 10
  December the WAF refused no request on any account, and nothing in
  ServerScrub said so. An hourly check now reports, in the log and at the top
  of the WAF page: the engine off; Detection only; ServerScrub's own rules
  missing from the config or the config not loaded by Apache; and nothing
  refused in 24 hours while attack-shaped requests keep coming. Each check also
  sends one harmless copy of the 3 December attack to the server itself, which
  must be refused. A test request that could not be sent is reported as not
  known, never as fine.
- **ProjectSend's own files are no longer reported.** ProjectSend, a file-sharing
  app, keeps its upload, rename and delete helpers in `includes/functions.php`,
  and every scan reported it as a file manager left for review (the 2014
  release's `branding.php` as an upload page). A ProjectSend install is now
  recognised by the files it ships, and only the review is withdrawn: a file
  that would be removed is removed there too, and the same file outside
  ProjectSend is still reported. Checked on releases r1720 and r582.
- **Scans no longer spend their hours reading mailboxes.** cPanel keeps mail
  in Dovecot mdbox files of about 10 MB each, and every scan handed each one
  to ClamAV: about 5 seconds per file with attachments, so 20 GB of mail cost
  some three hours, looking for web malware that does not live there. Mail
  storage is now skipped (setting `scan_mail_storage`, `scan` to restore it).
  ServerScrub's own rules still look at those files; the log says, per
  account, how many files and megabytes ClamAV did not read. A test mailbox
  of 100 MB went from 64 to 9 seconds. Scan progress also shows the megabytes
  read, since a 10 MB mail file and a 2 KB PHP file were each counted as one file.
- **The WAF page's wording matches what it does.** "Detection only (log, do
  not block)" is now "Watching only", saying that ServerScrub's critical rules
  still block. The page no longer claims ModSecurity 3.0; cPanel runs 2.9.
- **A post that mentions "config-create" is no longer refused.** The WAF rule
  against PEAR's installer refused any parameter containing the word, so a
  classic-editor save of such a post got a 403. It now needs PEAR's own syntax:
  config-create followed by a path. The attack is still refused, in Blocking
  and in Detection only (checked on the real ModSecurity with the rule set).
- **The WAF events page was empty while the WAF was blocking.** It read the
  first audit log it found, an empty file, instead of the one ServerScrub's
  own WAF config writes to, and kept doing so even after the operator set the
  path. The operator's path comes first now, then ServerScrub's own log.
- **The WAF page's MODE tile always said "Unknown".** It shows the mode now.
- **More ways of stealing passwords from the WordPress login page are caught.**
  A changed wp-login.php, user.php or pluggable.php that sends the typed
  password anywhere (a stored setting, the database, a cookie, a redirect, a
  shell command, a lookup, a script in the form, among others) is now found by
  the scan and the live monitor alike. So is a theme or must-use plugin that
  keeps the login password even without the user name. Before, 17 of 85 test
  variants went unseen.
- **A database drop-in that decrypts and runs hidden code is now removed.** A
  `wp-content/db.php` found on a production server, loaded on every request,
  decrypted a block of code and ran it; 4.40.3 only reported it. Any db.php,
  object-cache.php or advanced-cache.php that decrypts code and runs it is now
  acted on by every scan and the live monitor, and the file that was found is
  recognised by its fingerprint everywhere. No genuine drop-in does this (93
  checked, from 532 plugin and core packages).
- **A fake plugin that runs code kept on a blockchain is now removed.** "HSEO"
  asked a blockchain node for its payload ("EtherHiding": no file on any server
  holds it), ran the answer with `eval()`, used a cloaking service and hid from
  signed-in users; 4.40.3 only reported it. Any file that fetches from a
  blockchain node or cloaking service and runs the answer (eval, assert, or an
  include of a temporary file) is now acted on by every scan and the monitor.
  None of 7,767 PHP files in 30 genuine web3 and crypto plugins does this, and
  no file in the genuine set names such a service.
  The file found on production is also in the shipped fingerprints.
- **Hidden gambling link blocks in pages are reported.** An attacker left 24
  static pages titled "NAGAWIN Game Online x ..." with their gambling links in
  a display:none block; 4.40.4 reports the redirecting .htaccess but not the
  pages. Hidden blocks of two or more gambling links are now reported, left in
  place for the owner. None of 251,365 genuine files matches.
- **Softaculous's wp-config.<time>.php copy is no longer reported.** Softaculous's
  WordPress manager writes wp-config.<10 digits>.php while the owner signs in and
  removes it a minute later; it was reported as a core-file look-alike. A plain
  wp-config under that name (defines, the table prefix, wp-settings.php) is
  passed by the scan and the monitor; request input, any other call, eval or
  include under the name is still reported.
- **Softaculous's one-time WordPress sign-on is named for what it is.** The
  `sapp-wp-signon.php` file Softaculous writes when someone signs in from cPanel
  (opened once with a `?pass=` token, then deleted) was reported as a suspected
  self-deleting dropper. It is now reported, at low severity, as Softaculous's
  sign-on and left in place. The same file that also runs code it is sent still acts.
- **Code examples in comments are no longer read as hidden code.** A Composer
  library bundled in many plugins (clue/stream-filter 1.6.0) was reported as
  "decodes hidden code and runs it" because its documentation comment shows a
  call to `assert()` next to `gzinflate()`. The check now looks only at code.
- **A genuine theme setup wizard is no longer flagged as obfuscated code.** The
  "decoded through a substitution table" rule fired on any file that had a long
  text, a text substitution and a call through a variable anywhere in it, even
  1,000 lines apart. It now asks that the substitution works on that long text
  and that its result is what gets called. A ThemeForest theme's setup file
  was flagged this way on two sites, and so was a cookie-consent plugin's admin file.

- **WAF on a server without cPanel.** With Apache and ModSecurity installed, the
  WAF is set up in the folder Apache reads (/etc/httpd/conf.d on AlmaLinux and
  Rocky). Checked with real Apache and ModSecurity, the distribution's own rule
  set removed, on every preflight.

- **On a server without Apache the WAF is not offered.** The panel says the WAF
  needs Apache; ServerScrub never installs a web server.

### Known limitations

- **Debian and Ubuntu with the distribution's ModSecurity rule set
  (`modsecurity-crs`): the WAF is not enabled.** Apache refuses two copies of
  the same rule set, so ServerScrub leaves Apache as it was and says so. The
  rest of ServerScrub works. Without that package the WAF works. Planned for
  4.41.1.

## [4.40.6] - 2026-12-16

### Fixed

- **A request the WAF refused still ran WordPress.** After 4.40.5 the WAF
  refused PEAR's installer with a 403, yet on 40 of 52 WordPress sites the
  visitor got a WordPress redirect that repeated the attack. cPanel shows its
  own page for a 403, at an address that is not a file in the site, so
  WordPress's standard `.htaccess` sent the error page to `index.php`, and
  WordPress ran with the attacker's address. The ModSecurity rule set's
  refusals in Blocking mode took the same route. ServerScrub's WAF config
  now stops any `.htaccess` from rewriting cPanel's error pages. After one of
  ServerScrub's own refusals, it also refuses the error page itself, so a
  site that sends its 403 page to PHP cannot run PHP for it either. Tested
  against Apache, ModSecurity 2.9 and PHP, with the WordPress `.htaccess`
  and cPanel's error pages: before the fix every refused request ran PHP
  (10 of 10 in Blocking, 8 of 8 in Detection only); after it, none did.
  Elementor saves still pass.

### Known limitations

- **One case is still open: Blocking mode, when the ModSecurity rule set refuses
  a request before ServerScrub's own rules do, on a site whose 403 page is its
  own PHP.** That PHP still runs for the refused request. A WAF in Detection
  only is not affected, because the rule set refuses nothing there. The fix is
  planned for 4.41.0.

## [4.40.5] - 2026-12-16

### Fixed

- **The WAF's own rules only warned while the WAF was in Detection only.** On
  the production server the WAF sat in Detection only, so 4.40.4's new PEAR and
  ../ rules matched the attack and let it through with a 200. No request was
  refused on any account from 1 to 10 December, when the site was taken over.
  ServerScrub's own critical rules now block in both Blocking and Detection
  only; with the WAF Off, no rule runs. The OWASP rule set still follows the
  mode chosen. Checked on the real ModSecurity with the rule
  set loaded: in both modes the attacks are refused and Elementor saves pass.
- **The panel said "Detection only" for a WAF that blocks nothing.** It now
  says "Watching only, not blocking", and the status starts with THE WAF IS
  ONLY WATCHING, NOT BLOCKING.
- **Installing or updating could reset the WAF to Detection only.** The
  installer always wrote Detection only, and an update re-applied whatever
  the config file said. The mode chosen in the panel or the CLI is now
  recorded separately and kept by installs and updates. A first install still
  starts in Detection only. A server whose choice was never recorded keeps the
  mode in its config file.

## [4.40.4] - 2026-12-15

### Fixed

- **Two genuine files were quarantined on production by 4.40.3.** cPanel WP
  Toolkit's own sign-in helper (`wp-content/mu-plugins/wp-toolkit/Login/LoginProcessor.php`,
  six sites) and the 404 stub WPForms puts in `wp-content/uploads/wpforms/cache/index.php`
  (four sites). The findings said "scans that use ClamAV only report this rule",
  and that was true only of the scan with ClamAV: the scan without it (also what a
  scan falls back to when ClamAV or its signatures are missing) and the live
  monitor acted on both rules. And 4.40.3 had fingerprinted the WP Toolkit file:
  the learned match took it again with or without ClamAV, on sites never acted on
  and straight after an operator restored it. Each file is now known by its exact
  bytes at its own place (sha256 on the shipped list, never by folder or shape: a
  first build that excused the folder and "a file of header() calls" let a login
  back door in the WP Toolkit folder be only reported and three upload shells
  through). Those bytes there are reported and left (WP Toolkit) or not a finding
  (WPForms); learned fingerprints never match them or are taken from them; the
  update forgets what 4.40.3 learned from them. One changed byte, or the same
  bytes elsewhere, is judged as 4.40.3 judged it. An operator's restore now also
  marks the bytes not malware and forgets what was learned from them (on the CLI
  `--keep-flagged` restores without that), so a restore is no longer undone by
  the next scan. Every rule marked report-only was checked against every path
  that acts: none of them is acted on.
- **A site sent to a gambling domain while its owner can still sign in is reported.**
  An attacker rewrote a site's .htaccess to let wp-admin, wp-login.php and the
  other WordPress paths through and send every other visitor to a gambling site;
  4.40.3 did not see it. Such an .htaccess is now reported high when the target
  is none of the account's domains (medium when they cannot be read, nothing
  when it is the owner's own), and left in place for the owner to decide. None
  of 118 genuine plugin .htaccess files matches.
- **The WAF refuses the PEAR take-over chain.** One IP took a site in 30
  seconds: a doubly encoded ../ in the theme's pagename parameter included
  pearcmd.php, and PEAR's config-create wrote a web shell. ServerScrub's own WAF
  rules now refuse requests naming pearcmd/peclcmd, a query string that is a
  PEAR command line, config-create in any parameter, and ../ in template
  parameters however many times it was encoded. Searches, download links,
  page names and Elementor saves pass; checked against the real ModSecurity.
  The WAF blocked nothing on any account from 1 to 10 December, so it was not
  enforcing when this attack came in. Checking for that is planned for 4.41.0.
  Already in this release: the WAF status and scheduler log name every domain
  or account whose cPanel include turns ModSecurity off or removes rules.
  Those files are only reported.
- **Websites can no longer run PEAR's installer.** The attacker reached
  pearcmd.php, which is on every PHP version's include path, through a theme's
  file include and used its config-create command to write a web shell.
  ServerScrub now keeps pearcmd.php and peclcmd.php owned by root and readable
  only by root, and checks again every hour because a PHP update resets them.
  root's own `pear` and `pecl` still work. Servers without them are left
  alone. Set pear_lock to 0 to turn this off.
- **A small uploader behind a key in the address is now removed.** An attacker
  who got in through a theme's file include and PEAR left a 1.3 KB hidden file
  that saved any upload once the visitor gave the key written in it; 4.40.3 did
  not find it for 12 days, and two file managers came in through it. Files under
  4 KB that compare a request value with such a key and save an upload, with no
  WordPress sign-in check, are quarantined (with a copy) by every scan and the
  monitor, even when the key is called a password; file managers stay with
  their own rules. The file found is in the shipped fingerprints. None of 191,602 genuine PHP files
  (Elementor included) matches.
- **`uninstall.sh --help` uninstalled ServerScrub.** The uninstaller read no
  options, so `--help` or any mistyped option ran the whole uninstall, data
  and quarantine included. `-h`/`--help` now prints the usage and exits; any
  other option prints it, says nothing was removed and exits 2.
- **Every file in the CDN's releases/latest/ answered 403.** The .htaccess the
  CDN sync writes there turns off FollowSymLinks, and Apache forbids the site's
  inherited rewrite rules where it is off. It now also turns rewriting off there.
  (Already fixed by hand on the CDN; this is the shipped copy.)
- **Scanner card says what is running, and the nightly sweep is retried.** The dashboard said "No complete server scan / Scan in progress" over four zeros while a folder scan ran, and named nothing. It now shows each running scan (path, files so far, started), the last complete server scan or why there is none ("the last 4 whole-server scans were stopped: 2 by request, 2 by an update"), and when the next runs. The four figures are the last scan that finished. A scheduled whole-server scan that was stopped was never started again, so a daily schedule had not finished one in weeks: it is now started again an hour later, at most three times the same day, never while an update runs (settings scan_retry_max, scan_retry_delay_minutes). The update's own resume also waits for the update to finish. A start the scanner refuses (another scan in the only slot) uses no try and is asked again 15 minutes later, and the card says it could not start. A Stop pressed in the panel is not undone: the next scheduled run starts the sweep.

## [4.40.3] - 2026-12-14

### Before you update

- **A server on 4.40.2 or older should be updated while no scan is running.** The
  updater already installed there cannot replace the scan engine while it runs:
  an update during a scan fails with "Text file busy" and rolls back cleanly, so
  the old version keeps working. If a scan has to go on, use `upgrade.sh`, which
  fetches the new updater first. From this version on, an update during a scan
  works.

### Fixed

- **Security fixes.** Update soon.
- **Bulk actions say what was really done.** More than 500 findings at a time are
  refused, with the number; before, the rest was left out without a word.
- **Automatic handling deleted files for good, genuine ones too.** "Critical" meant
  "delete": a login page whose owner had added a captcha check was named by an old
  rule and deleted without a copy, with wordpress.org reachable or not. Now
  everything taken away automatically is kept in quarantine and can be put back,
  whatever the severity, the rule or the "delete" setting says, and also when it
  returns. The one exception is a file that is, at that moment, an exact copy of
  malware an administrator confirmed or that ships with the product. A test tries
  every rule.
- **Older rules took genuine login, backup and cache plugins apart** when
  wordpress.org could not be asked. Ten rules that describe what such plugins do as
  well (reading session tokens, signing a user in from a link, writing a file from
  a setting, and so on) now need a second sign of another kind inside a plugin, a
  theme or a WordPress file; elsewhere they act as before. A block list that names a
  web shell's folder is no longer taken for the shell (WP Fastest Cache).
- **The sign-in files are protected whichever rule names them,** not only by the new
  rule: the official file is put back where that is possible, `user.php` and
  `pluggable.php` are never moved, and the finding says what to do.
- **A link in malware took genuine plugin files away.** When a web shell was
  confirmed, every web address in it was learned, and the next file with one of
  them was quarantined. One shell full of links taught t.me, gitlab.com and the
  sample text "site.com"; during a plugin update a genuine file was taken for the
  last of these, deleted when the update brought it back, and the site went down.
  Comparing with wordpress.org hid this only while it could be reached, and never
  for paid plugins. Now a learned address only reports, in a scan, in real time
  and for findings already on the list; another rule, or an exact copy of known
  malware, has to speak against the file as well. Addresses everybody uses and
  placeholders (`backend/data/common-hosts.json`) are neither learned nor matched.
  The update removes them from `learned-signatures.json`, writes them in the log,
  and keeps the fingerprints of the malware itself. Files an older version
  quarantined for an address alone are marked for review and no longer expire.
  "Not malware" on a file with such an address no longer forgets the malware.
- **Encoding alone never takes a file of a plugin or theme,** in its own folder or
  in WordPress's update folders, with wordpress.org or without: it is reported.
  A file that also runs what it decodes is taken there as before: eval, assert or
  include of the decoded text, or a call by a name written in character codes or
  given by the visitor (`HiddenRun.php`).
- **"Came back" is no longer a reason to delete.** A finding on a file that was
  removed before became critical, and so was deleted. It is now quarantined with
  a copy, unless the file is an exact copy of malware we shipped a fingerprint for
  or an administrator taught.
- **The panel says when a WordPress core file is gone, and asks before one is taken
  away.** The same holds for `wp-config.php` and for bulk actions; one click puts
  the official file back.
- **A failing preflight names the step.** Its output was held back until the end,
  so a run that was stopped from outside left rc 1 and an empty log.
- **A login page that keeps every password was missed.** Two changed wp-login.php,
  one adding each user name and password to a hidden file, one mailing them, hide
  nothing and encode nothing, so no rule spoke; only the comparison with
  wordpress.org did, where it could be reached. `login_password_stealer` follows
  the submitted password: in WordPress's own sign-in files, writing it to a file,
  mailing or sending it is critical; elsewhere, writing or mailing both fields of
  the WordPress login form is. Sending them to another server from a plugin is
  also how sign-on services work, so that is only reported. The same in a scan, in
  real time, and without wordpress.org. It also follows the password through
  `filter_input()`, a function, method or constructor of the file itself, and a
  theme's or must-use plugin's function that WordPress hands the password to
  (`authenticate`, `wp_authenticate`, `wp_authenticate_user`, `check_password`).
  With "Stop reinfection automatically" on, the official file is put back from the
  same verified download the core check uses, and the changed one is kept. Where
  that fails, wp-login.php is quarantined and the finding says that nobody can
  sign in until it is back, and which file to put there. `user.php` and
  `pluggable.php` stay and are reported: without them the site does not load. The
  finding also says to change the passwords of everybody who signed in.
- **A file restored from quarantine came back with mode 600**, so pictures and style
  sheets answered 403. It now has the mode, owner and group it had, whichever way it
  is restored; where none was recorded, 644 in a web folder and 600 for a file with
  passwords or outside a web folder.
- **Restore works for a file that was edited after it was detected, and for a site
  behind a symbolic link.** An older record of an edited file asks first
  (`--accept-changed`). A copy whose restore was refused has no deadline any more,
  and the finding says why it was refused.
- **The product quarantined its own files.** `ToolkitFolder.php` named the toolkit
  it looks for, and so matched the rule for it. With 4.40.2 running and the new
  package unpacked in /home, the file was gone within 25 seconds; `install.sh`
  copied the rest, reported success, and no command started any more. A full scan
  of /usr/local/serverscrub did the same to a running installation, and 4.40.2 did
  it to its own `Heuristics.php`. Now no shipped file matches any rule, of this
  version or of 4.40.2, and a test runs all of them over all files. Each package
  carries the sha256 of its files: an intact one is never a finding, wherever it
  lies, a changed one in the installation is reported (`product_file_changed`) and
  left, and anything else dropped into that folder is taken away as before.
  Quarantine and Delete in the panel refuse a product file too, whatever the
  finding is called, and say how to put the original back.
  Fingerprints 4.40.2 learned from its own files are forgotten at the update.
- **An install of an incomplete package reported success.** `install.sh` now checks
  every file before it changes anything, again when the monitor is stopped, and
  once more after copying. `update.sh` checks too and rolls back, and the final
  test starts the command line. A package without its file list is refused.
- **Every update during a scan was rolled back** with "Text file busy". The backup of
  `database/` was copied back over the program the scan daemon was running. That
  program is no longer part of the backup, and the database, which an update does
  not touch, is not written over either. The step runs in the updater that is
  already installed, so **updating FROM 4.40.2 or older with `update.sh` still needs
  a moment without a scan, or `upgrade.sh`, which fetches the new updater first**.

- **Scans used a sixteenth of the server.** `cpu_limit_percent` 50 was given to
  the kernel as half of one core. On an 8-core server our own clamd stood at
  47.6 % of a core while a third to a half of the machine was idle, every scan
  ran at 13 to 23 files/s, and 1.8 million files would have taken over a day.
  That limit is now where a scan starts and what it falls back to. While the
  server is quiet the daemon may use half of what is spare, up to a quarter of
  the cores (new setting `scan_cpu_share_max`, 25; 0 switches it off). It looks
  every few seconds, goes up in steps and comes down at once, and it always runs
  at the lowest priority. A batch is sent over up to four connections when more
  than one core is allowed, because clamd reads one file at a time on each. There
  is still one daemon, one copy of the signatures and the same 2.5 GB limit.
  In our tests the same files were read several times faster, with the same
  findings. What a server gains depends on its cores, its disks and what it has
  spare; a busy one may gain little. Scans on
  clamscan keep the old limit: one clamscan cannot use a second core.

- **WordPress's own files were removed, and stayed on the wanted list.** 4.39.2
  took WordPress 7.2's genuine `wp-includes/user.php` and `ms-functions.php`.
  Sites went down, and five days later the quarantine copies were deleted. The
  fingerprint learned from `user.php` outlived the corrected rule, so the monitor
  went on removing the official file wherever it lay outside a WordPress folder;
  Contact Form 7's `stripe/api.php` went the same way in a renamed plugins
  folder. Every update now forgets what this server learned by itself from a
  file wordpress.org publishes (`serverscrub learned withdraw-official`), and
  such a file is not learned again. What an operator taught stays.
- **Quarantine no longer deletes a file a site needs.** An official file, or the
  only copy of a file a live WordPress or plugin lacks, is kept past its
  deadline, marked for review and reported once. When wordpress.org cannot be asked,
  the file waits for the next clean-up.
- New: `serverscrub quarantine missing` lists official WordPress and plugin files
  that are gone from the sites, with the version to take them from and the
  quarantine copy if there is one. It restores nothing. It also runs at the end
  of an update.
- **Paid, encoded shop extensions stay where they are.** The new rule for packed
  shells took any file made of one encoded block that lay in no folder it knew.
  It did not know OpenCart's `catalog/` and `system/library/`, Laravel's `app/`
  or a script's own `core/` and `inc/`, and in a test it quarantined 54 of 104
  such files that 4.40.2 only reported. The folder alone is no sign any more.
- **A scan now finds a toolkit folder under any name.** Only the monitor did, and
  only for a folder that changed while it ran, so one that was there before the
  update stayed silent. Both now ask the same question, whichever of the two
  files came last, and a folder seen twice is one finding and one alert.
- New finding `htaccess_opens_scripts`: an `.htaccess` under wp-content, uploads or
  a picture folder that lets visitors run PHP together with Perl or shell
  scripts. 19 copies of one were found on one server, known by their exact
  bytes only. It is reported and stays in place.
- 42 more fingerprints of malware found since the last release.
- **One slow file cost a scan 200 files and four fifths of its speed.** When a
  batch passed its time limit, the whole rest of the job moved to clamscan, our
  own daemon stopped, and the batch was dropped. Now the answers given so far
  are kept, the file the engine was busy with is tried alone, the others go on,
  and the next batch uses the fast engine again. Only a file that fails alone,
  twice, is left out, and it is named in the scan log.
- A daemon that dies, freezes, or answers and finishes nothing is started again,
  up to three times an hour. clamscan fills in and a daemon is tried again later.
  A shared ClamAV service is never touched.
- A batch ends at 256 MB as well as at 200 files.
- The panel shows the engine of a running scan, its speed, and a warning when it
  is much slower than it was, with the reason if it is known.
- A file with a line break in its name was never read and counted as clean.
- **A login of its own no longer hides a file manager or upload page with a
  second bad sign** (it runs what it is sent, hides code, or has the name of a
  WordPress file). Without one it is still only reported.
- A call right after `>` was taken for a method and not seen by any rule.
- Code run through a made-up function name was missed when its base64 was broken
  into lines, the name was copied, or the result was saved and included.
- The one-time administrator is now known however the file names itself. One
  that stays, and an installer that loads a database dump first, are reported
  and not moved.
- **Encoded billing modules without their seller's mark were quarantined.** In a
  billing system's module folders this is a report now.
- PHP in `wp-admin/js` is reported like PHP in the other asset folders.
- One edited line in `version.php` switched the check of WordPress's own files
  off without a word. The daily report now says which site is not checked.
- **Two attacker control panels stayed on a site for 4 and 9 days.** One ran
  code behind the attacker's own login page, and a password check counted as
  proof that a file is its owner's. It no longer does when the same file runs
  what it is sent, downloads or decodes; such a file is quarantined
  (`shell_behind_login`). So is a file that is one block of encoded data and
  the code that runs it, when something else speaks against it: hidden function
  names, a WordPress file's name, or a folder no software keeps its code in
  (`packed_loader`).
- **Nothing ever looked at links.** A link to `/` in a web folder lets one hacked
  site read every customer's settings. The scan and the monitor now report a
  link that leads to `/`, to the homes, to another customer or to a system
  folder. It is read, never followed, and never removed automatically; one
  click removes the link alone, and Restore puts it back.
- Permissions were changed through a link: a finding on a link to a folder could
  have locked that folder. Links are left out now.
- The toolkit folder `RIMURU`, and any folder with command scripts the web
  server is told to run, are reported like `ALFA_DATA`.
- **A plugin could be lost in the middle of its own installation.** 4.40.2 took
  WooCommerce's genuine `class-wc-admin-menus.php` while 11.1.3 and 11.3.2 were
  being unpacked. The check against wordpress.org needs the plugin's version,
  the version is in the main file, and that file was not there yet. A finding
  inside a package now waits until the package has been quiet for 30 seconds
  and says what it is, ten minutes at most, in the monitor and in a scan.
- **A file wordpress.org publishes is never moved, deleted or learned from**,
  wherever it lies and whatever matched it. In its own place it is no finding;
  elsewhere it is reported. A fingerprint that matches one is reported to the
  administrator as wrong, and our release gate refuses to ship such a one.
- In a package wordpress.org has no list for (a paid plugin, a theme), one sign
  is reported and two independent ones are acted on.
- A script that only deletes itself is reported: installers and the sign-on
  files of hosting panels do that. It is acted on when it also runs supplied or
  hidden code, or creates an administrator or a key to sign in as one.
- Genuine files an earlier version took are listed at the next update and marked
  in the panel. Restore puts one back where the plugin misses it and is still
  the same version; otherwise it says to reinstall the plugin.
- **A file could be written so that reading it took a minute.** 2 MB of one
  word repeated took one old rule 35 seconds (in 4.40.2 as well: 90 of 144 such
  test files took it over a second, 20 minutes in all), and 1 MB of tiny
  functions took a new one 47. A few such files hold up a nightly scan for
  hours, and the live monitor reads nothing else meanwhile. Rules that look for
  one thing near another now read each part of the file once. The same 144
  files take 18 seconds in all in a scan, and no single rule takes over a
  second on 2 MB in the scan or the monitor. Verdicts on 32,926 genuine plugin
  and WordPress files are the same as before, in both engines.
- **One 1 MB file could still end a whole scan.** A few ordinary words and a
  short assignment repeated 170,000 times took PHP past its 128 MB, because
  every match was collected before any limit was asked about. No file after it
  was read, and on PHP 7.4 the scan stayed "running". Matches are now read one
  at a time up to a fixed number. A rule that stops early, or whose pattern
  fails, is listed as not having judged that file, and the scan goes on.
- **A dangerous call straight after a colon was not seen.** `case 'd':unlink(`
  and `a:eval(` without a space hid a file manager, an upload page or a decoded
  payload from both engines, because the rules refused any colon where they
  meant the `::` of a class method. Only `::` is refused now.
- **Working pages of a site's owner were quarantined.** A file manager whose
  login used `$_SESSION['uid']`, `!$_SESSION`, a login class or a cookie looked
  up in the database, and an upload form limited by a plain comparison of the
  file type or by a fixed ending such as `.pdf`, were taken for open ones. Both
  engines now only report them. One that asks nobody is still removed.
- **One crafted file could end a scan, and the job said "running" for ever
  (SERV-72).** A 400 KB file built for it used up PHP's memory in the rule
  checks; the worker died, nothing after that file was read, and the job never
  closed. The checks now have limits and stay under 40 MB on the same files. A
  file that goes over one is counted and named in the job's result, which then
  reads incomplete, not clean. If a worker dies all the same, the job is closed
  as an error that names the file it was reading.
- **With ClamAV installed, a scan skipped 26 of its own rules (SERV-73).** Only
  the web-shell-kit rules ran beside ClamAV, so a downloader scrambled with
  `goto` was left in place on every such server, and files ending in `.php0`,
  `.php8` or `.pht` were never opened by anything. All rules now run in every
  kind of scan, and the monitor, which lacked eight of them, has them all. The
  `goto` rule acts and recognises more spellings; the other newly running rules
  report only for now. A file that decodes hidden code and runs it is reported
  wherever it is, and quarantined in a folder nested three times inside itself
  (images/images/images), where a web-shell kit put its copies.
- **An upload page with no login was not found (SERV-74).** Any visitor could
  save a file under any name on the site. Both engines now find a page that
  prints an upload form, saves the file under the visitor's name for it and
  asks nobody who they are, in any folder, and quarantine it. A check in a
  comment does not count as one. A page that loads other code first, limits the
  file type, or cannot be followed is only reported.
- **PHP hidden in a .gif, .ico, .js, .css or .ttf file was not found
  (SERV-75).** No rule opened those names. The first 512 bytes are read now, and
  the rest only of a file that starts as PHP. The finding says that another
  file probably loads this one and has to be found too. A stylesheet built by
  PHP and an ordinary `index.php.bak` are left alone.
- **The ALFA hacker toolkit's folder was walked past (SERV-76).** It holds
  command scripts, links to the rest of the server and copies of other sites'
  settings files with their database passwords. The folder is one finding and
  stays; the scripts and the copied settings are quarantined, and the
  administrator gets one alert with how many passwords to change. Links are
  counted and never followed. Nothing outside the folder is touched, no
  password is written to a log or a row, and a customer's own page does not
  show the other accounts the files are named after.
- **A plugin was taken apart during its own update (SERV-77).** WordPress keeps
  the old version of a plugin in a backup folder until the new one works. Its
  genuine files matched one text pattern and were quarantined, and the rollback
  went with them. Both engines now recognise wordpress.org's own files there.
  For a premium plugin or a theme, one pattern alone only reports; the rules and
  fingerprints act there as anywhere.
- **An unfinished WordPress update was pushed back by our core repair
  (SERV-84).** On two sites an automatic update from 7.0 to 7.2 replaced one
  core file and stopped; the core check then put the 7.0 copy of that file back,
  and the same thing repeated about every 12 hours. A core file that is
  wordpress.org's own content of another release is no longer restored,
  quarantined or learned from; the product now ships the checksums of every
  release from 5.0 on to know. If a site is still a mix of two releases an hour
  after the update began, it is reported once a day, with what the update left
  behind. Content that belongs to no release is still repaired, also during an
  update, so a fake update folder does not switch the repair off. This does not
  make a failing update finish: in our test WordPress itself stopped, because
  one core file could not be written by the account. The report says so when
  that is the case.
- **A scan could take genuine encoded billing modules out of a live site
  (SERV-83).** On a server without ClamAV, with auto-quarantine on, the oldest
  pattern (`base64_decode_exec`: a decode and an `eval()` on one line) was
  enough to quarantine a file, and that is how such modules are sold. It now
  reports and says why. When a rule, a fingerprint or another pattern also
  matches, the file is still moved.
- **Hidden file managers were not found (SERV-82).** One-file managers, plain
  or scrambled with `goto`, sat as `index.php` or `about.php` in made-up folders;
  one was used to put a defaced home page back. The new `standalone_file_manager`
  rule, in every kind of scan and in the monitor, looks at what the request can
  make the file do: list, upload, delete, rename, write and chmod. It
  quarantines a file that asks nobody for a login, is scrambled, or lies in a
  folder only WordPress writes to. One with its own login, or a check by the site's software, is
  reported, since the owner may have installed it. Plugins, WP File Manager, phpMyAdmin
  and Tiny File Manager are not moved. Two more kinds found beside them are
  covered too: a long encoded string run through functions with made-up names,
  which is reported only when it has the marks of software sold encoded; and a
  working PHP script in a WordPress folder for stylesheets, pictures or scripts,
  at a path that no release has. And files that open the database with a
  password written into them, add an administrator and then delete themselves
  are now quarantined by the scan and the monitor; with ClamAV the scan did not
  report them at all. 29 more fingerprints ship.
- **Wordfence's own data files became "critical, returning malware"
  (SERV-85).** On one site the monitor quarantined a genuine file of
  `wp-content/wflogs` three times in 40 seconds: first for a run of encoded
  characters, then as critical because Wordfence had written it again, then by
  the fingerprint it had just learned from it. Data after an unconditional
  `exit` and `__halt_compiler()` at the top of a file cannot run, and is no longer
  judged as code. A finding that rests only on "something here is encoded" never
  becomes critical and is never learned from; after two quarantines in a day the
  file stays and you get one alert. A real shell that comes back is still
  critical, learned from and removed. The update forgets what was learned this
  way and marks the files already in quarantine for you to check; it restores
  none.

## [4.40.2] - 2026-12-13

### Fixed

- **Two malware rules excused files for something the files did not do
  (SERV-61).** The rule for password-free logins and the rule for self-rebuilding
  loaders each step aside for a genuine kind of file. Both checks were looser
  than the reason behind them, in the scanner and in the real-time monitor. They
  now check the reason itself. Everything 4.40.1 quarantined is still
  quarantined. Where a finding alone does not prove malice, it is reported and
  left for a person, by the scan, the monitor and contain-active alike; the
  operator's own Quarantine and Delete still work on it.
- **A script that writes administrators straight into the database was not
  found (SERV-68).** A 2.7 KB file with a random name in a web root inserted two
  new WordPress administrators for every visit, without loading WordPress. That
  file is now known by its hash, and the new `sql_admin_creator` rule, in the
  scan and in the monitor, finds its variants. Genuine recovery, import,
  migration and staging tools are not quarantined.
- **A 1.5 MB packed web shell was only reported, for its file name
  (SERV-69).** All but 5 KB of it was one line. That file is now known by its
  hash, and the new `packed_web_shell` rule runs in every kind of scan and in
  the monitor. Encoded modules of genuine software are not quarantined by it.
- **PHP that belongs to another customer is reported (SERV-69).** The shell was
  owned by a different account from the site it sat in. A PHP file in one
  customer's home owned by another customer account is now a finding that names
  the owner, for review.
- **181 more fingerprints ship (SERV-70).** All come from files confirmed as
  malware on a production server, 67 of them on December 13. Both engines treat
  an exact copy as confirmed malware. An existing server gets them with the
  update and keeps what it learned itself; the monitor picks them up without a
  restart. Coverage of more file types follows in the next update.
- **contain-active acted on rules that only report.** The scan and the monitor
  left some findings for review, and then `contain-active` quarantined them. It
  now lists them as report only.
- **Scans are fast on servers whose clamd is set up for mail (SERV-62).** 4.40.1
  uses the server's clamd only when it scans as much as clamscan does. On a
  production cPanel host it did not (`PhishingSignatures no`), so that host
  stayed on clamscan at about 4,000 files an hour. The scanner now starts a
  clamd of its own for a scan of more than two batches: same signatures and
  settings as our clamscan command, its own config, socket, log and process name,
  and gone within a minute of the last scan ending, however it ended. The
  server's shared clamd is never edited, restarted or signalled. Order: our own
  clamd, then the shared one, then clamscan, and the log says why each earlier
  one was not used. In docker (AlmaLinux 8, systemd, cgroup v2, real signature
  database, limit 30%): loading took 31 s, memory peaked near 1 GB, and
  detections were identical to clamscan's on the test set.

  It needs systemd, a clamd binary and 3 GB of free memory, and is killed by the
  kernel at 2.5 GB. If it dies or hangs mid-scan, the batch is re-scanned by
  clamscan and the job finishes there. `scan_own_clamd` = 0 turns it off.

  Found in testing, before release: on a loaded machine 12 of 142 starts stopped a
  healthy daemon, and the whole job ran on clamscan. The start took a missing
  `/run/serverscrub-scanav` to mean the daemon had exited, but systemd makes that
  directory a moment after it reports the unit started. Now systemd's own state for
  the unit decides. If that cannot be read, the directory may be missing for 60 s.

- **The CPU limit covers the process doing the scanning, and the panel says when
  it does not.** The shared clamd took 70-95% of a core against a limit of 30%
  while the panel said "In force". Our own clamd runs under a kernel CPU quota,
  read back from the kernel after it starts; if it is not there, the daemon is
  not used. The panel now reports on the running scan, or the last one and says
  so. Over the shared clamd it says the limit is not applied.

- **`PhishingScanURLs no` on the shared clamd was not noticed.** With it off, a
  mail file with a spoofed link that clamscan reports came back clean, with
  nothing in the log. That clamd is now refused by name. The cost: a server with
  that setting and less than 3 GB free goes back to clamscan's speed.

- **A clamscan that never ran counted as a clean batch.** On a server without
  systemd quotas but with cpulimit installed, we passed cpulimit an option
  (`-f`) the EPEL build does not have. It printed its usage and exited 1,
  clamscan did not start, and every file was counted as scanned. The option is
  fixed, cpulimit is now tried before it is used, and it limits clamscan itself
  and not only its wrapper. Any clamscan run that gives no answer (killed, no
  signatures, never started) now leaves its files "not scanned" and the job
  incomplete.

## [4.40.1] - 2026-12-12

### Fixed

- **File scans use clamd when it is running (SERV-52).** A full /home scan
  on a production host ran at about 1.5 files/s. Every batch of 200 files
  started a fresh clamscan, and every clamscan loaded the whole signature
  database before it read a single file -- while a clamd with that database
  already in memory sat on the same host unused. The scanner now checks once
  per job for clamdscan, a clamd config, its socket and a PING/PONG within
  5 s, and if all hold it hands each batch to clamd with `--fdpass` (clamd
  runs unprivileged and cannot open customer files itself). The clamd client
  keeps timeout, nice and ionice but not the CPU quota, which would only have
  capped the thin client. In docker, on the same 5,000-file tree with one
  worker: 115 files/s on clamd against 18.8 on clamscan, 6.1x.
  Docker has no systemd, so that clamscan ran without the 20% CPU quota it
  gets in production; the production gap should be wider, but has not yet
  been measured there.

  It is not used whenever it could scan less than clamscan: clamd limits
  below 50M/200M (a missing value counts as ClamAV's compiled default, and
  only 1.0+ is credited with the larger ones), a file type switched off, an
  ExcludePath, or DetectPUA on. Each falls back to clamscan with the reason
  in the log (`scan engine: clamscan (...)`). If clamd fails mid-batch, the
  detections it printed are kept, every file it did not report is re-scanned
  by clamscan, and the rest of the job stays on clamscan
  (`scan engine: clamd -> clamscan after batch error`). The runaway and
  orphan reapers now match `clamdscan` too -- 'clamdscan' does not contain
  'clamscan' -- and still never touch clamd. The orphan reaper also matches by
  session as well as process group: GNU timeout moves itself and its child
  into a group of its own, so matching the worker's group had never found a
  leftover clamscan either. `--multiscan` is not used: detections were
  identical with it, but it was no faster (119 against 115 files/s).

  A clamd that stops answering is a failure too. Before review, a batch
  timeout on the clamd path was "abandoned" as on the clamscan path: with
  clamd stopped mid-scan, 6 of 6 later batches were dropped, an EICAR file
  was never reported and the job said 601 files scanned. A timed-out clamd
  batch now goes to clamscan like any other failure. And no engine's
  abandoned batch counts as scanned any more -- clamscan's included, which
  4.40.0 counted in full -- only files an engine returned a result for; the
  rest are logged as not scanned and the account is reported incomplete.
  clamdscan 1.4's `ERROR: Can't access file` for a file deleted since the
  walk no longer pushes the job onto clamscan, and files over 50M are no
  longer sent to clamd, whose MaxFileSize may be larger: clamd flagged a
  51 MB file that clamscan skipped.

  The docker test image now carries ClamAV, clamd and the real signature
  database; `tests/probes/probe_clamd_engine.php` measures the speed and
  demonstrates parity, fallback and reaping there. The plugin installer does
  not install or enable clamd.

- **Two update checks in the same second no longer share a cache key.** Each
  check adds a one-off value to its request so a proxy cannot answer it with
  an old copy. That value was the time plus three random digits, so two checks
  in one second matched about 1 time in 900 and the second could be answered
  from the first one's cached reply. It is now random bytes.

### Changed

- **The release gate no longer fails on five official plugin files.** No
  detection rule changed in this release. The gate, which scans popular
  wordpress.org plugins before each release, stopped on five files: one each
  in Copy & Delete Posts 1.6.0, KiviCare 4.5.6 and Cookie Law Info 3.6.0, and
  two in WP Travel Engine 6.9.3. It looked up the official checksums live, and
  a failed lookup meant the file was not cleared. The exact hashes of those
  five files are now pinned in the gate. Installed servers are not affected by
  this: they clear official plugin files by checking them against the
  checksums wordpress.org publishes, as 4.40.0 did.

### Note for admins

- **A scan whose batches time out now ends `incomplete`, not `done`.** Files
  no engine returned a result for are no longer counted as scanned, on either
  engine. The dashboard's last-scan age and files-scanned read completed
  scans only, so a server whose nightly scan keeps hitting batch timeouts will
  show its last clean scan getting older. Look for `was abandoned` in the scan
  log if that happens.

### Known limitations

- **clamd can flag archives that clamscan does not.** The 50M cut-off is
  applied to the file on disk, but ClamAV's size limits also apply to the
  members inside an archive. clamd's compiled defaults (100M per file, 400M
  total) are higher than the limits clamscan is run with (50M/200M), so a small
  zip holding a 60 MB member, or 225 MB of members in total, is detected on
  clamd and passed on clamscan. The difference only ever adds detections; it
  never removes one.

- **A server that cannot fetch wordpress.org checksums may still flag those
  five plugin files.** Without the checksum list an official file cannot be
  told from a modified one, so it is reported, and the live monitor can
  quarantine it. If one of them is flagged, check that the server can reach
  downloads.wordpress.org, then restore the file from quarantine.

## [4.40.0] - 2026-12-11

### Added

- **Reinfection is now stopped automatically (SERV-45 phase 1).** The day
  after a December 2026 compromise was cleaned by hand, the attacker came
  back through files the clean-up had missed: an ALFA web shell under
  `.well-known`, a fake "WP Super Cache" plugin, hidden fifteen-digit PHP
  mailers in site roots, droppers in `br<hex>`/`x<hex>` folders under
  wp-content and wp-includes, a link injector in mu-plugins, typosquatted
  `wp-*.php` files beside wp-config, and 1,511 copies of a lock `.htaccess`
  that ServerScrub found nowhere because the SERV-39 rule also required an
  `index.php`-only allow. None of it was found, and nothing was contained
  until a human looked.
  - Six new rules (ALFA, unpacked file-manager shell, fake plugin dropper,
    hidden numeric mailer, hex dropper folder, mu-plugins link injector)
    and three report-only ones (numeric name alone, bare hex folder, root
    typosquat), in the scanner, the ClamAV walk and the live monitor alike.
    The lock `.htaccess` is found on its deny alone.
  - 126 more file fingerprints from the December 10 clean-up
    (`web-shell-kit-2026-12b`, hashes only; 16 of the 142 were already in
    the SERV-39 list). Each was screened against the empty file, every
    WordPress release from 6.0 to 7.2 and the plugin gate's corpus.
    Extensionless files are now read for the exact hash, up to 1 MiB.
  - **Stop reinfection automatically** (`auto_prevent`, on for new installs
    and on upgrade): these indicators are quarantined, never deleted, and
    kept at least 30 days. Exact fingerprints and whole-file lock
    `.htaccess` files are not held back by the 499-file mass-detection
    bound; a lock mixed with real rules is flagged and left. Every action is
    a row in Settings with an Undo button. With the setting off, findings
    are reported and the ordinary quarantine policy applies.
  - WordPress core integrity: core files are compared with wordpress.org's
    checksums after a write and daily; a modified core file is restored
    from the official zip (the old one backed up), extra PHP in core
    folders is quarantined, missing files are reported. Rate-limited and
    disk-bounded; an install mid-update is skipped.
  - `wp-config.php` repair: code appended after the `require_once` of
    wp-settings.php is cut, with a backup, only when the result passes
    `php -l`.
  - Permission locks: a burst of 20+ files or folders set to 0444/0555 in
    one account within a minute is put back to 0644/0755, capped at 5,000 a
    day per account; wp-config.php and .htaccess are never touched.
  - A morning email lists what was done, what was left in place, what came
    back, and what is not protected, and says so when a report failed.
  - The plugin gate: every SERV-45 rule runs over Elementor, WooCommerce,
    WPForms, Jetpack, UpdraftPlus, WPvivid, WP File Manager and WordPress
    core (27 pinned zips) and must find nothing. It is part of preflight and
    fails closed. Elementor Pro is not on wordpress.org; see
    `tests/gate/README.md`.

### Changed

- **A lock .htaccess is now handled on its own, and a legitimate one is never
  touched.** Production carried 13,185 lock files, 12,907 of them one
  237-byte file written on December 8-9 into plugin, theme and wp-includes
  folders. One of them was written over akismet 5.7.2's own .htaccess. Before
  this change, a lock in a site root was always left in place, and a lock
  that spelt php several ways without the word "suspected" was not found at
  all. Now:
  - A lock that is a whole file in any folder whose PHP the site runs is
    quarantined. That covers plugins, themes, wp-includes, wp-admin and site
    roots.
  - A lock written over a file a plugin ships is replaced with
    wordpress.org's file for the installed version. The file is accepted only
    if it matches the published sha256. The lock is kept as a backup and Undo
    puts it back. If no verified copy can be fetched, the lock is quarantined
    like any other.
  - A lock that shares its file with WordPress's block or a plugin's section
    is still left in place and reported.
  - A plugin's own .htaccess is never a finding, in the scanner or the live
    monitor.
  - A deny-all in an uploads, log, cache or backup folder is never a finding,
    and neither are Wordfence, AIOS, iThemes, LiteSpeed or W3TC rules. Each
    of these has a fixture in `tests/fixtures/htaccess/`.

- **The live monitor no longer removes official plugin files.** In docker,
  12 official zips were copied into 3 accounts. The monitor removed 8 files
  per copy: 5 deleted and 3 quarantined, from CF7, copy-delete-posts,
  kivicare, wp-travel-engine, AIOSEO, cookie-law-info and WooCommerce. It
  then fingerprinted them, and the next scan acted on every other copy.
  - **Cause:** the monitor only read the scanner's checksum cache, and it
    remembered a miss until restart. On production the monitor sees every
    plugin update before any scan does.
  - **Fetching:** the monitor now fetches a list it lacks. It shares the
    scanner's cache and its one-day `.miss` marker.
  - **Expiry:** an in-memory miss now lasts one minute. A plugin's version is
    re-read every 30 seconds, so an update is picked up.
  - **Policy check:** the PHP policy that receives the monitor's findings
    checks the file against wordpress.org's list itself. A matching file is
    neither acted on nor learned from, and the finding is withdrawn.
  - **Self-learned fingerprints** never fire on an official file. Shipped
    incident hashes still do.
- **Files written while the kernel event queue overflowed are now
  contained.** 148 files were missed in docker: 104 in `uploads/k` and 44 in
  `br<hex>` folders. The folders were created in the second of the overflow,
  so no watch existed and the rescan listed only watched folders. The rescan
  now watches any unwatched folder it finds and queues everything inside it.
- **The monitor's debounce now skips only unchanged bytes.** It used to skip
  any repeat event for the same path within the window. A file that `cp`
  had just created empty was scanned at 0 bytes, and the write that followed
  was skipped. That is the likely cause of the scan and the monitor
  disagreeing on one `.htaccess` fixture.

- **Checksum suppression now covers more of a busy server in its first scan.**
  The December 11 production rescan still reported 46 hits on files identical
  to wordpress.org's releases. These were in backup-backup, copy-delete-posts,
  backuply, google-sitemap-generator, kivicare-clinic-management-system,
  wp-travel-engine and cookie-law-info.
  - Each of those seven plugins is now in the plugin gate. On every one of
    them, every gated-rule match is suppressed by checksum.
  - A single run may now fetch 1,000 checksum lists instead of 300. The likely
    cause of the 46 hits is that 300 is fewer than the slug and version pairs
    on a server with 174 WordPress sites, but this has not been confirmed on
    the server.

- **Official wordpress.org files are no longer heuristic findings.** A
  read-only production dry run of this week's build found 1,392 high and
  critical hits on plugin files byte-identical to wordpress.org's releases
  (Elementor's ClassLoader.php, WooCommerce's wc-user-functions.php,
  Jetpack's SSO class, and more across 20 plugins): charmap_obfuscation 845,
  login_token_plant 203, auth_cookie_from_request 140, admin_creator 100,
  self_healing_dropper 47, self_deleting_script 40, session_cookie_harvest
  15, upload_backdoor_gifmask 2. With auto-quarantine on, each would have
  been a working plugin file moved out of a live site.
  - A file in `wp-content/plugins/<slug>/` whose sha256 matches
    wordpress.org's published checksums for the installed version, or a
    core file matching the core checksums, skips the heuristic rules.
    Fingerprints still apply. Lists are cached; offline, over budget (1,000
    lookups a day, 300 a scan) or for a premium plugin, nothing is
    suppressed. The live monitor reads the same cache and never fetches.
  - The eight rules were narrowed to what separates the attack from the
    plugin: one 2,000-character literal rather than 2,000 characters between
    any two quotes; a hard-coded login rather than a variable; a token that
    is never consumed; the cookie's value rather than its name; GIF bytes
    sent out rather than compared; core and bundled libraries (vendor/)
    excluded for the behaviour rules. The plugin gate now holds them at zero
    on 50 official releases (25 plugins, 5 themes, core) and fails closed.
  - The engine is faster than v4.39.2 on that corpus: literal gates in
    front of the costliest regexes, and the old charmap pattern, which
    scanned most large files to the end, is gone.

- **The live monitor no longer loses events behind a plugin update.** After
  seven plugin updates and a core update the monitor took 1,914 s to go
  idle, and a burst written during that backlog lost 1,031 of 3,600 files
  (then 223 of 600) without a warning, while the coverage line said 100%:
  it scanned each event before reading the next batch, the kernel queue
  overflowed, and the overflow was never read. Now the kernel queue is
  drained at least every half second into a deduplicated queue; files in a
  plugin or theme folder that is mid-update wait behind everything else;
  a kernel or queue overflow is logged, raised as an event, shown on the
  coverage line and followed by a rescan of every watched folder for files
  changed since the last clean read. A deleted folder's watch is released
  (IN_IGNORED), so the watch count and coverage no longer grow with every
  plugin update.

- **The live monitor watches the folders that matter first, and as many as
  the server allows.** Production has 639,742 folders under
  `/home/*/public_html`; the watch cap was 100,000 and could not be set
  above 500,000. The set-up walk took folders in directory order and
  stopped at the cap, so about 84% of folders were only seen by the
  900-second poll, and an account walked last could have no watch at all,
  its site root included. Now the cap is sized to the folder count plus 20%
  when the kernel's `max_user_watches` and memory allow it (about 1 KB a
  watch, at most 10% of RAM; `rt_watch_autosize=0` turns this off), the
  bound is 2,000,000, and when the cap still binds, every docroot, its
  top-level folders, wp-content, mu-plugins, uploads, plugins, themes,
  wp-includes and wp-admin are watched before anything else. A folder
  created while running is watched even at the soft cap. The panel and the
  morning report say what share of folders is watched and whether the
  high-risk set is complete.

### Fixed

- **The random-directory web-shell kit is now found.** In December 2026 a kit
  was dropped onto a production server and ServerScrub found none of it:
  about 11,600 files across 64+ accounts had to be removed by hand, over a
  day. Its most common file was a 105-byte `php.ini` (6,088 copies) that
  turns `exec` and `shell_exec` on and lifts `disable_functions` and
  `open_basedir`. The pattern engine never opened a `php.ini` or an
  `.htaccess`, so shipping its fingerprint alone would have matched nothing.
  The monitor never opened them either.

  Scans and the real-time monitor now read `php.ini` and `.htaccess` (up to
  1 MiB) for the kit's rules and the learned exact match. Nothing else is
  applied to those files, so admitting them adds no other findings. There
  are six new high-severity rules, on with no setting:
  `SG.WP.kit_php_ini`, `kit_htaccess`, `lock_htaccess`, `fake_well_known`,
  `random_dir_chain` (PHP two or three levels down a chain of random
  seven-character directories that also holds the kit's `php.ini` or
  `.htaccess`; scan only) and `kit_upload_stub`.

  `fake_well_known` is PHP under a directory named `well-known` without the
  dot, and only with the kit's marks beside it: its `php.ini` or `.htaccess`
  between that directory's parent and the file, two random seven-character
  directories below it, `acme-challenge` or `pki-validation` followed by
  single-letter directories, or a hash already known. It never fires under
  `wp-content/plugins`, `themes`, `mu-plugins`, `vendor` or `node_modules`.
  The first build fired on the name alone, and Elementor 4.4.2 ships eleven
  PHP files in `modules/agents/components/discovery/well-known/`. In testing,
  one scan with the default `policy_high_action=delete` deleted all eleven,
  with no quarantine copy. The real `.well-known` never matches. A
  `well-known` nested under it fires only with the same kit marks.

  A kit `php.ini` that is only the kit's lines is removed like any high
  finding. If the kit's lines were added to the customer's own `php.ini`, the
  file is flagged, alerted and left in place. `action_taken` says why:
  removing it would remove their settings too. Kit `.htaccess` files are left
  in place by HtaccessGuard, as every `.htaccess` is.

  The 733 kit files seen twice or more ship as learned fingerprints
  (`SG.Learned.exact.web-shell-kit-2026-12`). Three more were already in the
  seed. All of them were screened against 141,049 files from WordPress core
  (4.9 to latest), the 30 most-installed plugins, three themes, Laravel,
  Symfony, common Composer packages, Joomla 3/4/5 and Drupal 10/11, and none
  matched. A shipped fingerprint's explanation used to read "first seen at ?".
  It now says where the fingerprint came from.

- **With ClamAV installed, the pattern engine never ran.** `runClamScan()`
  handed every file to clamscan and returned. The heuristics and learned
  fingerprints ran only on servers *without* ClamAV. Any server with ClamAV
  would have missed the kit even with every rule above in place. The ClamAV
  walk now also runs the kit's rules and the learned exact match on PHP,
  `php.ini` and `.htaccess` files, in the same walk. The other heuristics and
  the flat patterns still do not run there, and that gap is reported
  separately rather than closed here.

- **A million empty directories no longer stall a scan.** The kit left one
  account with about 1,000,000 empty nested directories under a fake
  `well-known`. The walk bounds counted files, not directories. A quick scan
  therefore spent its whole hour on that account. A full or custom scan walked
  every directory, and the monitor's set-up walk spent its watch ceiling there
  and left later accounts unwatched. Every scan type and both walks now stop
  descending into a subtree once 10,000 directories have been walked in it
  with fewer than one file per 100. The cut lands on the junk tree's own
  root. It is never the scan's root, a home, `public_html`, a docroot or
  anything above one, `wp-content` or its `plugins`, `themes`, `uploads` and
  `mu-plugins`, or a directory with a non-empty file of its own. It is never
  a directory with a real subdirectory beside the junk either, so the junk
  inside `assets/{css,js,well-known}` is cut at `well-known` and `css/` and
  `js/` are scanned whatever order readdir returns. A subdirectory counts
  as junk only when its first 500 entries hold no non-empty file and there
  are at least 100 of them. An empty folder counts as real. Junk directly in a
  home, such as `~/well-known`, is cut. The home is not. Everything beside
  the cut and above it is still scanned. Earlier builds cut the highest
  sparse directory, which was `wp-content`, `~/sites` or `assets/` when the
  junk was walked first. Plugin shells, whole addon docroots and `css/` and
  `js/` went unscanned, and the finding called `wp-content` junk. One build
  never cut junk directly in a home, so 30,000 such directories took the
  monitor's whole watch cap.
  Recognised page caches (`wp-content/cache`, `litespeed`, `wpo-cache`,
  `et-cache` and `lscache`) are scanned but not counted, so a purged cache no
  longer makes its account incomplete. The cut is reported once per job as
  `SG.Anomaly.empty_dir_tree` (medium), and the job is `incomplete` with the
  account and path in the reason. The reason counts accounts, not cuts:
  three trees cut in one account used to read "3 of 1 home dir(s)
  incomplete". The monitor applies the same cut and gives
  back the watches the tree took. Full, custom and per-user scans are now
  bounded at 64 directory levels (quick keeps 25).

  A directory finding is report only on every path. The row offers no
  checkbox, View, Quarantine or Delete. Bulk actions, `contain-active` and
  `apply-policy` skip it, and `quarantine()`, `deleteThreat()`,
  `deleteInfected()` and `disableFile()` refuse any directory, whatever the
  finding is called. In the first build, Quarantine moved the whole tree into
  quarantine. Restore brought it back at mode 0600, which the web server
  cannot traverse, and the CLI restore reported it "not on disk".

- **The mass bound now covers heuristic findings.** The pattern scan applied
  the policy to a heuristic finding without its name or job. The
  per-signature bound on destructive action therefore never counted those
  findings. It does now, so 600 copies of the kit `php.ini` in one scan
  remove 499 and flag the rest, as the bound already did for every other
  signature.

- **The self-healing loader rule no longer takes Elementor, WooCommerce,
  Wordfence, UpdraftPlus, WPvivid, WP File Manager, Sucuri, NinjaFirewall or
  Really Simple Security files, and an upgrade forgets what it learned from
  them.** The `self_healing_dropper` rule was written for a malware framework
  that kept its code in the database and wrote it back to disk whenever it was
  deleted. The rule fired on any plugin file that read a setting, wrote a file,
  and decoded something or printed `<?php`, even when those three things had
  nothing to do with each other. Most large plugins do all three. On 16,120
  files from nine popular plugins it flagged 13 ordinary files as critical, in
  both the scanner and the real-time monitor: Elementor's
  `core/files/uploads-manager.php` (4.4.2, 3.25.11, 3.5.6) and
  `includes/template-library/sources/local.php` (those three and 2.9.14),
  WooCommerce's `includes/admin/class-wc-admin-settings.php` and
  `includes/emails/class-wc-email.php`, and Wordfence's `lib/wfConfig.php`,
  `lib/wfUtils.php`, `lib/wordfenceClass.php` and `waf/bootstrap.php`. Across
  73 popular plugins and themes it flagged 46 files in 19 of them, including
  UpdraftPlus, WPvivid, WP File Manager, Sucuri, NinjaFirewall and Really
  Simple Security. With auto-quarantine on, the default policy **deletes** a
  critical finding outright, and the monitor acts the moment a file is
  written: the next install or update of Elementor would have deleted
  `uploads-manager.php`, and Elementor stops working without it.

  The rule now fires only when the value read from the database is the value
  written to the file, and it was decoded on the way, or is PHP code, or is
  written to a `.php` file. It follows the value through variables,
  properties, function arguments and return values, `foreach`, `list()` and
  closures, across the whole file. Hundreds of lines of ordinary code between
  the steps, `;` inside a string or a comment, or non-ASCII variable names do
  not hide a real loader. The same reads count as a store when they come from
  `get_site_option()`, `get_theme_mod()`, network options and `$wpdb`, and
  writes through `fputs()` count as writes. A value passed through a hash or a
  numeric cast is inert. So is a value passed through a serialiser, unless
  the written data also runs code: `"<?php eval(" . var_export($v, true)`
  embeds the value, it does not neutralise it. Exactly one quoted shape is
  data: a whole `define('NAME', '" . $value . "');` line written into
  `wp-config.php`, which is how Really Simple Security stores its key. The
  same line written anywhere else, or with anything more in it, counts as
  payload, as does any other stored value spliced between quotes into
  generated code, whether it runs through `eval()`, a variable function,
  `call_user_func()`, backticks or `include`. Splitting the word across two
  strings, `\u{..}` escapes and comments do not hide it. One limit remains: a
  value that contains a quote can break out of that `define()` line, and
  statically that is Really Simple Security's code. A plugin that fills the
  `advanced-cache.php` template shipped in its own directory with
  `str_replace()` and writes it to `advanced-cache.php` is not a loader,
  unless a setting is decoded on the way. Hyper Cache does this. The same fill
  aimed at any other file, a template path with `..` in it, a search taken
  from a stored map, or a write through `fwrite()` is still caught. A plugin
  that reads a file from a path held in a setting and writes it back to the
  same path is editing that file, not writing the setting. WP Time Capsule
  rewrites a staging site's `index.php` this way. Splicing a stored value in
  or decoding the content on the way, or pointing the path somewhere else
  before the write, is still caught. A plugin that reads `wp-config.php`, splices
  a stored value in as code and writes it back is caught; that is how the
  October infection put itself back. A PHP 8
  attribute (`#[...]`) is no longer mistaken for a comment that hides the
  rest of the line. Every plugin file above is clean in both engines. Every
  loader sample is still caught in `db.php`, `object-cache.php`,
  `advanced-cache.php`, `mu-plugins`, plugins and themes, including 53 shapes
  written to get past earlier versions of this fix. The 22 plugin files,
  Hyper Cache's `plugin.php` and WP Time Capsule's `Pro/Staging/init.php` are
  committed as test fixtures, and a test fails if the scanner and the monitor
  disagree on any file.

  Fixing the rule was not enough on a server that had already run 4.39.2.
  Every critical finding is fingerprinted before the policy runs, even with
  auto-quarantine off. A test server that scanned those plugins once on 4.39.2
  held 14 fingerprints taken from them and kept flagging the same 7 files
  after the upgrade, as `SG.Learned.exact.SG.WP.self_healing_dropper`. The
  findings also stayed Active for the upgrade's containment sweep. The upgrade
  now runs `serverscrub learned withdraw self_healing_dropper` before that
  sweep. It does the work the first time a given list ships, and every later
  upgrade prints "Already done". The files are read and re-checked before the
  database write lock is taken, so a server with thousands of findings does
  not lock out the scanner during the upgrade.

  It acts only on files on the list: the 56 wordpress.org plugin files, by
  sha256, in `backend/data/withdrawn-false-positives.json`. It forgets what
  was learned from them and closes their findings as `not_malware`, with the
  reason recorded. Nothing else is forgotten, closed or tombstoned. It does
  not judge files by whether the corrected rule still flags them: a loader
  the rule misses must not be closed as `not_malware` by an upgrade. A
  listed file an operator taught by hand is never touched. `serverscrub
  learn` on a file whose fingerprints were already learned used to record
  nothing. Those fingerprints now become the operator's and point at the file
  they taught, so a shared fingerprint cannot keep a false positive learned.
  `--dry-run` reports what the real run will do.

### Known limitations

- While the monitor is working through a large plugin backlog, it can take
  up to about 34 seconds to act on a new indicator, instead of a few
  seconds.
- A deny-only `.htaccess` inside a plugin folder is quarantined as a lock
  file even when the plugin shipped it. It can be put back with Undo in
  Settings.
- The Elementor plugin gate covers Elementor but not yet Elementor Pro.

## [4.39.2] - 2026-12-04

### Changed

- **The panel now looks like serverscrub.com.** The site and the app looked
  like two companies' products. The app still showed the old shield logo, used
  a dark-only purple-on-charcoal palette and loaded Inter from Google Fonts on
  every open. The cPanel page used colours sampled from the shield. There were
  171 hard-coded colours in the WHM app's markup and scripts, and none of them
  had been checked for contrast.

  The WHM app, the cPanel page, both menu icons and the panel's own login,
  loading and activation screens now show the "Switch S" mark. The app uses
  the site's lavender, navy and mint palette, its system fonts, spacing and
  button shapes. The app is **light by default and dark when the operating
  system is dark**, with a lavender logo in dark mode. There is no manual
  switch. If an admin's OS is set to light, the app that was always dark
  turns light. Mint is used only on action buttons, never to mean "healthy".
  The status colours mean healthy. Colours now come from named tokens, each
  with its contrast ratio, and a test recomputes every pair in both modes.
  The app makes no request to Google Fonts or any other third party.

  The cPanel page keeps its 4.22.x rules: no dark mode of its own, cPanel's
  font and background. It takes the brand colours and the mark. One of its
  table rules was unscoped (`td`) and padded every table in the control panel.
  It is now scoped to the plugin. cPanel's and WHM's own login pages are not
  touched. The icons are rendered from the site's SVGs by
  `scripts/render-app-icons.py`, and the cPanel icon is still 48x48.

  The on/off switches now render at full size. Since at least 4.39.1, they
  had collapsed to a sliver about 1.6 px wide: the firewall rule switches,
  Auto-Quarantine and Email Alerts among them. Only the knob showed. During
  this rework the "on" knob was briefly the colour of the card, which would
  have hidden the switched-on state. Testing caught it before release.

  The small light in the corner of each stat tile is neutral. A first version
  coloured it from the tile's fixed category. It showed green beside "Mode:
  Unknown" and "Last sweep: Never", and that was caught in testing too.

### Fixed

- **Open security events showed as "Resolved" on PHP 7.4 to 8.0.** These
  PHP versions return the `resolved` column as the string `"0"`, and the page
  treated any non-empty value as resolved. Every open event got a grey
  "Resolved" badge and no Resolve button, while the header above said
  "3 unresolved". The page now reads the value as a number.

### Note for admins

- **The WHM app is now light by default.** It follows the operating system's
  dark mode: dark when the OS is dark, light otherwise. There is no switch in
  the app. If you were used to the old always-dark panel and your OS is set to
  light, the panel will open light after this update. That is expected.

### Known limitations

- **Not yet seen in a real cPanel/WHM.** Testing ran against the docker
  panel. How WHM's plugin list shows the new 256 px icon, whether Jupiter
  drops its cached copy of the old 48 px icon, and how the cPanel user page
  looks inside real Jupiter are unchecked. If WHM shows the old icon after the
  update, a browser refresh should clear it.
- **Problems that were already in 4.39.1 are still there.** This release does
  not fix them: at 768 px width the top navigation hides Events and Settings
  behind a scroll; "+ Add Rule" on the Firewall page opens nothing; each scan
  adds another threat row for the same unchanged file; and the dashboard
  sparklines show fixed trend lines rather than your server's numbers.
- **Rolling back does not put the old icons back.** If you roll back from
  4.39.2 to 4.39.1, the WHM and Jupiter menu icons keep the new artwork while
  the code returns to 4.39.1. This is cosmetic.
- **The full click-through ran on PHP 7.4 only.** PHP 8.2 was covered by the
  automated suite (7105 tests passing on both 7.4 and 8.2), not by hand.

## [4.39.1] - 2026-12-03

### Security

- Reports, scan status, scan requests and `.htaccess` settings are now written
  as the account. Please update. 4.37.12 and earlier are affected; how far back
  was not checked.

### Fixed

- **Fixes a quarantine issue that could delete files it should have kept.**
  Quarantined files were deleted early, and findings lost track of files still
  held. The clean-up went by file modification time, which moving a
  file within a filesystem keeps. A file last changed 30 days ago was
  quarantined and deleted the same night, while the panel said seven days; on
  another filesystem the same file survived. Findings quarantined by the
  button recorded no path and no time, got a deadline counted from detection, and were closed with the file still on
  disk. "Run Cleanup Now" with retention 0 deleted everything. A quarantine
  volume that was not mounted looked like every file having gone.

  A file is now deleted automatically only when a finding records that it was
  quarantined, when, and a deadline that has passed; everything missing,
  unreadable or ambiguous is kept. A time before detection, or before the last
  clean-up when it was written, is not believed, nor a deadline before the
  quarantine. The nightly clean-up, `quarantine prune`
  and "Run Cleanup Now" share that one rule, and modification time is not part
  of it. The button keeps files for the retention period (7 days by default),
  whatever the severity; automatic quarantine keeps its 5 and 7 days. Retention
  0 means never delete automatically, everywhere; blank or nonsense deletes
  nothing and is shown as invalid. The clean-up, `quarantine
  prune` and the panel do not close, archive or remove a finding while its file
  is known to be held, nor when that cannot be established: a directory not
  mounted, or more than one copy. Such findings stay and say why. Marking a
  finding "not malware" still closes it with the file kept. Deleting a
  quarantined finding from the panel deletes its quarantined copy, not whatever
  is at the original path. A copy is deleted for a finding only at
  the path it recorded or, where the quarantine was moved, under the same date
  with the same bytes; after a reinstall, having an older file's name and number
  is not enough.

  If the clock has moved more than 3 days since the last clean-up (10 on a
  weekly schedule), or back by more than an hour, the clean-up deletes nothing
  and says so. If the clock is right, it resumes once three runs agree over two
  days. After a clean-up or delete the Storage page counts again, and it says
  when it counted.

  Also fixed on the way: a blank or non-numeric `policy_medium_days` or
  `policy_low_days` deleted findings outright with no copy; quarantining the
  same finding twice in a day, or moving the quarantine, could overwrite a file
  already held; the installer's move without rsync could delete a file
  quarantined while it ran; changing
  the quarantine directory forgot the old one; and the updater's low-disk hint
  suggested a command that deletes files.

  **The upgrade itself deletes no quarantined file.** A clean-up by the old
  version already running while the files are replaced can still finish, by its
  old rule. Files that match their finding, and whose quarantine time can be
  established, get at least seven
  days from the upgrade, unless an operator runs `quarantine prune` with a
  number of days, which goes by age alone. The rest are
  kept with no deadline until someone removes them, and the Storage page counts
  them and says why. **Quarantine will use more disk than before.** The panel
  warns below 10% free; nothing is deleted early to make room.

- **The site promised things the code does not do.** It said ServerScrub
  reconciles with cPHulk (it reads only whether cPHulk is on), that scans and
  the whole product stand aside for backups (only the real-time monitor
  pauses, while a JetBackup or rsync job runs), that its rules live in a namespaced chain
  (with CSF they are ordinary `csf.deny` entries), that it falls back to
  nftables without CSF (on cPanel the installer adds `cpanel-csf` in TESTING
  mode), and that a false positive is always recoverable (the daily clean-up
  normally removes a file last changed more than a week ago the first time it
  runs, and afterwards ServerScrub may be unable to restore a file even if it
  is still on disk). It also called quarantined files evidence that an upgrade
  never removes, beside that same clean-up. The removal text named
  `/home/malscan_quarantine`, which is not where quarantine is kept, and did not
  say that the database goes, taking the ability to restore with it. The
  wording is corrected, and `tests/test_site_redesign.py` now fails if any of
  these claims returns.
  It also no longer says every account is scanned, that the WAF arrives
  configured, or that blocks lift the moment they expire, and it now shows the
  3-day trial instead of asking for a key first.

## [4.39.0] - 2026-12-03

### Added

- **ServerScrub ships with fingerprints learned from a real incident.** 164
  fingerprints of the shells, loaders, droppers and spam tooling removed from a
  compromised production server in December 2026 are included in
  `backend/data/learned-seed.json` and read alongside each server's own learned
  file, so a server that never saw that attack still recognises it. Customer
  paths and account names are stripped. A "not malware" verdict on a server
  keeps the matching shipped fingerprint switched off there, even when a later
  release ships it again.
- **Injected gambling SEO is detected.** Static sites on a production server
  were overwritten wholesale with 300-600 KB Indonesian slot-gambling doorway
  pages, which no PHP rule could see. HTML pages are now read (page caches are
  not), and two rules flag a doorway page, whose title is a gambling term and
  which carries the spam's sign-up and login calls to action, or a page stuffed
  with three or more commercial gambling terms (gacor, maxwin, RTP slot...).
  Both only report: the page is recorded and an alert raised, and nothing is
  moved, because a news page about a gambling crackdown reads the same to a
  pattern; legitimate on-topic SEO, a page about Bandar Seri Begawan and
  booking "time slots" are left alone. A report-only match never ends the
  check: a doorway page with a backdoor, a known shell or a one-line command
  shell appended is still caught by the rule for that code and acted on, in
  the scheduled scan and in the real-time monitor. The monitor checks for
  doorway pages only; stuffed pages are found by the scan.
- **SEO cloaking is detected**: code that checks for Googlebot and serves
  content fetched from another server. It is medium, so it is quarantined with a
  copy; prerender services and a caching plugin's user-agent rules are not
  flagged.
- **One-line command shells are caught.** A request value passed straight to
  `system()`, `exec()`, `passthru()` and the like is critical. The 30-byte
  backdoor dropped into the server's default web root was too small to learn a
  fingerprint from and matched no existing rule.
- **Administrators made by a shell tool are reported as critical** in the
  WordPress database check: logins shaped `wp2_<hex>`, `w2s_<hex>` and
  `wp_admin_<hex>`, and email addresses at `wp2shell`, `local.host` and reserved
  domains such as `.invalid` and `.local`.
- **A new Google Search Console verification file raises an alert** in the
  real-time monitor. A spam campaign planted 68 of them to claim customer sites
  in Search Console; an owner verifying their own site will see the alert too.

### Known limitations in this release

- A legitimate news page about a gambling crackdown is still flagged. It is
  report-only, so the page stays where it is, but it appears as a finding.
- Not yet tested in cPanel mode, against a live monitor daemon, at
  132-account scale, through the UI, or with the WordPress administrator check
  against a real database.

## [4.38.1] - 2026-12-03

### Fixed

- **The real-time monitor quarantined system files through cPanel's
  `/home/virtfs` jail mirrors.** Those folders are bind mounts of system
  directories, one per jailed user, so quarantining
  `/home/virtfs/<user>/usr/local/backuply/license.php` moved the real file and
  broke Backuply's and Softaculous's licences until their own jobs re-downloaded
  them, after which it happened again. The scheduled scanner already pruned
  `/home/virtfs`; the monitor now skips it in every directory walk and before a
  file is opened, and the scanner's skip list names it too.

### Known limitations in this release

- The fix was proved with plain directories standing in for `/home/virtfs`;
  the test container refused a real bind mount.
- It was checked against the monitor's watch walk, not live inotify events.
- Not yet tested against real cPanel jails, a live daemon, or 132-account
  scale.

## [4.38.0] - 2026-12-03

### Added

- **ServerScrub learns from malware it confirms.** Every critical finding is
  fingerprinted before it is removed, and the fingerprint is kept in
  `database/learned-signatures.json`, which the scanner and the real-time
  monitor both read. The next identical copy, or the same code re-dropped with
  fresh random names, is found without anyone writing a rule; so is a file that
  fetches code from a server a confirmed loader used. A learned match is
  reported as medium severity, so policy quarantines it with a copy kept and
  never deletes on a fingerprint alone. Marking a finding "not malware" forgets
  everything learned from it. `serverscrub learn <file...>` teaches it from
  samples an operator removed by hand; `serverscrub learned` lists what it knows.
- **Detection for a December 2026 server compromise.** Five rules, in the
  scanner and the real-time monitor: a shell that evals the compressed tail of
  its own file (dropped into 117 accounts at once), a loader that downloads and
  runs PHP from a remote server, an eval hidden behind an escaped close tag,
  goto-scrambled droppers, and xNcrypt-packed shells. Extensionless payloads in
  the random `wp-content/im<hex>/` and five-hex folders are now read.
- **The real-time monitor looks for a compromise no file scan can see**, once a
  minute: programs running from a deleted file in `/dev/shm`, `/tmp` or
  `~/.local`, a process hidden behind a bind mount over `/proc/<pid>`, hidden
  files in `/etc/cron.d`, crontabs that decode and run a payload, and systemd
  units that hide their own process. Each is raised as a critical event; with
  auto-quarantine on, a self-deleted program running from a temp folder is
  paused, not killed (`kill -CONT <pid>` resumes it).

### Fixed

- **serverscrub.com told customers to run an installer that 404s.** The
  install command on the home and install pages pointed at
  `/serverscrub/code/get.sh`, a path the plugin's own global Alias shadows on
  the CDN host. Every page now gives `https://serverscrub.com/releases/get.sh`
  (plus the wget form on the install page), and the site validator refuses
  the old path.
- **`deploy-site.sh` left `status.html` owned by root.** The ownership step
  named four pages by hand and missed the fifth. It now walks the deploy
  manifest itself, so every published file belongs to the account user.
- **A 403 or 404 under `/releases/`, `/serverscrub/` or `/.well-known/` was
  redirected.** Those paths are promised never to be, but Apache fetches the
  error page (`/404.shtml`) with an internal request whose address is not
  exempt, so the error left as a 301 to `www.serverscrub.com/404.shtml`. A
  reader saw a redirect where there was a missing file, and a site deploy with
  no manifest published would have rolled back a correct block. The redirects
  now fire only on the client's own request. The CORS header on `/releases/`
  also survives an error page, so `status.html` can read a 403 instead of
  reporting that it could not tell. The Apache test now runs with
  ErrorDocument set and with DNS off.
- **The site's copy overclaimed.** "Fifteen modules" sat over sixteen cards,
  the home page said "15+", "installed in about a minute" had nothing behind
  it, and the WAF copy said "see what was blocked" about a WAF that can run in
  DetectionOnly. The counts and the timing are gone, and the WAF copy now says
  what it matched and whether it is blocking or only detecting.
- **The release status page could give a verdict from no reading.** When the
  browser could not read the CDN at all, the verdict fell through to "the
  manifest is current but the archive is missing". It now says it could not
  tell, in the neutral colour, and the status page reads the CDN at the apex
  URL that servers use rather than a relative path that would resolve on www.
  One row, the CDN's extracted `latest/VERSION`, still said "not published"
  when it had not been read; it now says so only on a real 404.
- **The site deploy checked `/releases/` on HTTPS only.** Its post-write
  check read `https://serverscrub.com/releases/latest.json` and nothing else,
  so a rule block that redirected `/releases/` on plain HTTP was verified and
  left live, and the deploy exited 0. It now probes `/releases/latest.json`,
  `/.well-known/` and `/serverscrub/` on both schemes, on the apex and on www
  when the rules send traffic there, and rolls back if any of them is
  redirected. Its `.htaccess` backups also no longer overwrite each other
  when two changes land in the same second, and each new backup is always
  named above the newest, so pruning can never delete the one just written.
- **Preflight lost the mock-env suite's output on Windows.** It decoded the
  suite's UTF-8 box drawing as cp1252, the reader thread died, and the pass
  count and any failure details disappeared; once decoded, echoing the
  suite's check mark aborted preflight. Suite output is now read and printed
  as UTF-8.
- **A detection could take a site's `.htaccess` away.** The automatic policy
  treated it like any other file, so one matched line could delete it,
  quarantine it or make it unreadable, and with it the site's rewrites, PHP
  handler and access rules. Such a finding is now left in place, kept active
  and raised as a high-severity event once per path, signature and content.
  The exception is a whole-file hash match on unchanged bytes, which may be
  quarantined but is never deleted outright. Bulk quarantine and delete skip
  `.htaccess` and say so; acting on one file works as before.
- **Four update and CDN tests "flaked" depending on the shell.** They took
  the first `bash` on PATH, which from PowerShell is WSL's empty launcher, so
  every preflight started from PowerShell failed them and every one started
  from Git Bash passed. That looked like a crash in two runs of three. All the
  Python tests that run shell scripts now share one locator
  (`tests/_bash.py`) that skips the WSL stub and finds Git Bash.

### Changed

- **New website design and logo.** The marketing site is redesigned around
  an original SVG mark and wordmark (website only; the plugin keeps its
  logo), on one shared stylesheet with no inline styles, no third-party
  resources and system fonts. Icons are rendered from `mark.svg` by
  `scripts/render-site-icons.py`, and `favicon.ico`, `robots.txt` and
  `sitemap.xml` now publish to the docroot.
- **One canonical address: `https://www.serverscrub.com/`.** `deploy-site.sh`
  merges a marked block into the docroot `.htaccess` (prepended, cPanel's
  own rules left byte-for-byte, backup first, refuses malformed markers) that
  sends HTTP to HTTPS and the apex to www and sets HSTS for a year without
  `includeSubDomains`. `/releases/`, `/serverscrub/` and `/.well-known/` are
  never redirected on either scheme or host, because the panel's update check
  treats a 301 in front of `latest.json` as unreadable. The apex-to-www rule
  is only enabled when `https://www` answers with a valid certificate, and
  after writing the block the deploy checks `/releases/latest.json` live and
  restores the backup if it is redirected, fails, or anything loops or 5xxs.

### Known limitations in this release

- **The tested build was not byte-identical to this one.** Shakaal's retest
  ran on 4.37.12-labelled code; only the version bump differs.
- **Learned variants miss some re-drops.** A copy of a learned shell with one
  extra comment line, or with a printable-text tail such as base64, does not
  match the learned signature. The `shell_self_tail_decompress` heuristic
  still catches those copies.
- **Not tested:** upgrade from 4.37.12, the UI, the monitor as a live daemon,
  cPanel mode, real ModSecurity, Exim and ClamAV, and 132-account scale.

## [4.37.12] - 2026-11-27

### Fixed

- **Every CSF reload on a migrated server printed an error for a file
  ServerScrub had deleted.** Sentinel Gate added
  `Include /etc/sentinel-gate/csf_allow.txt` to `csf.allow` and
  `…/csf_ignore.txt` to `csf.ignore`. The legacy WAF cleanup removes
  `/etc/sentinel-gate` but never looked in `/etc/csf`, so from then on every
  `csf -r` said `*Error* File does not exist: [/etc/sentinel-gate/csf_allow.txt]`.
  On prod the lines sat at `csf.allow:72` and `csf.ignore:30`. The firewall
  still loaded; the cost was an operator learning to scroll past a CSF
  `*Error*`, which is how a real one gets missed.

  install.sh now removes exactly those lines: an `Include` of a path under
  `/etc/sentinel-gate/`, and nothing else. Comments that mention
  sentinel-gate, our own `/etc/serverscrub` includes, IPs and blank lines stay
  byte-for-byte, and a file with nothing to remove is not rewritten. It runs
  outside the legacy-directory block (which has already run once on every
  affected server and will not run again) and outside every `--register-only`
  guard, so the upgrade that ships it applies it. Each removed line is printed.
  The existing CSF reload applies the change; no second reload was added.
  uninstall.sh runs the same function before its reload.

- **"Protected" is now earned only by a complete server scan.** Green meant
  "the newest job row has no open threats", whatever happened to that job.
  Every release cancels running scans ("stopped by the 4.37.x update"), so
  after each update the dashboard and the topbar pill read "Protected / The
  last scan finished and nothing is open" about a scan that had not finished;
  a failed or interrupted scan did the same. And while any scan ran, the
  newest row had no finish time, so a server scanned every night read "Not
  yet scanned". Now green needs a `done` scan that covered the whole server
  (scheduled, or an operator or `serverscrub scan` CLI scan over every
  account home or `/home`),
  at most 8 days old. A customer's one-account scan never counts toward it.
  A scan that was cancelled, failed or interrupted shows amber "Last scan did
  not finish" unless a complete scan within 8 days exists, in which case the
  green title says a later scan did not finish. A complete scan older than 8
  days shows amber "Last complete scan N days ago". The decision is made once,
  in `Scanner::protectionStatus()`, and the card and the pill both render it.

### Known limitations in this release

- **The "Protected" change was tested in automated tests only.** It was not
  checked in the browser panel or in cPanel mode, against real scans, or at
  the scale of a 132-account server. If the dashboard card or the topbar pill
  shows something unexpected after upgrading, report it; a fix ships the
  following Friday.

## [4.37.11] - 2026-11-24

### Changed

- **Quick scan now covers each account's whole home directory, mail
  included, and no scan skips `.cache` any more.** The April 2026 dropper sat
  at `/home/accto/.cache/.<41 hex>`. Quick walked only
  `public_html`, and every scan type, full included, pruned `cache`, `.cache`,
  `node_modules`, `.git` and `.svn` by name at every depth, so no scan could
  ever have opened the directory it was in; the 57-hour full scan walked
  straight past it. Quick now covers every cPanel account's home (accounts
  with no `public_html` included), and those five names are no longer pruned
  anywhere; only `virtfs`, snapshot, CageFS and our own directories still are.
  Quick stays quicker than full through a bound per account (1,000,000 files,
  depth 25, 60 minutes) and 20 hours for the run. These figures are estimates,
  not measurements. Full and custom scans are not bounded. The Settings page,
  the scan target label and the CLI help now say what quick covers.

### Fixed

- **A bounded or unreadable scan is reported as incomplete, not clean.** An
  account that hits a bound, or whose home cannot be opened, ends the job as
  **incomplete** (amber, naming the accounts and bounds), never `done`, which
  the dashboard and the customer's page show as "Clean". The dashboard card
  and top-bar pill show it as "Last scan incomplete", not "Protected".
- **A customer's own quick scan stays in their own home.** The quick branch
  ignored the path whenever any account existed, so one customer's "scan my
  account" walked every account; with the change above it would have walked
  every mailbox, for up to 20 hours, with the backup wait waived. Only a scan
  root, or no path, now expands to every home.

### Known limitations in this release

- Real ClamAV was not tested; detection ran against a stub.
- The 60-minute and 20-hour time limits were not exercised.
- Mail-heavy accounts may show "incomplete" until the limits are tuned on
  prod.
- Full scans now walk `node_modules`, `.git` and `cache` directories and will
  take longer.
- A scan path containing `..` is not normalised. Customer paths come from
  passwd, so this is minor.

## [4.37.10] - 2026-11-24

### Fixed

- **"Already up to date — v4.37.7", printed minutes after v4.37.8 was
  published.** The operator upgraded production right after the release and was
  told the server was current. The claim was produced honestly from evidence
  that was five minutes stale, and nothing in the output hinted that it might
  be. On a security product a confident wrong negative about patch level is the
  same class of defect as the WAF reporting `action='block'` while blocking
  nothing.

  Both mitigations that exist for exactly this were already in the copy that
  ran — `git diff v4.37.7 HEAD -- update.sh` was empty — and both fail on the
  GitHub channel, measured 2026-11-23:

  * `?cb=` does not defeat `raw.githubusercontent.com`'s edge cache. Same
    object, two consecutive requests: plain → `X-Cache: MISS`, `?cb=…` →
    `X-Cache: HIT`, identical ETag. The branch path carries `max-age=300`,
    which is the five-minute window the operator landed in.
  * `…/main/latest/VERSION` is a **404** — there is no `latest/` tree in the
    repo — so the cross-check written specifically to catch a cached manifest
    has never been able to fire on the channel that is now the only working
    one. A 404 was being treated as nothing to disagree with, which reads
    downstream as a cross-check that passed.

  The version now comes from a path that NAMES it and so cannot be served
  stale: the newest release tag, and the manifest committed under that tag,
  carrying that tag's `url` and `sha256` so the download stays
  checksum-verified. When no such path can be reached the branch answer still
  stands — a firewalled server must still be able to update — but it is
  labelled, and "Already up to date" is not printed: the output says which
  channel answered, that the answer may be up to five minutes old, and that
  this is not a confirmation that the install is current. Exit status stays 0,
  because cron and the one-click updater both read it. `update.sh`,
  `upgrade.sh` and `UpdateChecker` all resolve on these terms.

  The per-version manifest fetch was also asking for the wrong path on this
  channel: on raw, a version is a git ref and REPLACES the branch component,
  so `…/<repo>/main/v4.37.8/latest.json` is a 404 and always was.

  The unconfirmed case says its one thing and stops: what is true first, the
  channel and the staleness bound with it, three lines. The cache measurements
  behind `--verbose` (or `SG_VERBOSE=1`), and the two by-hand `curl` commands
  only when a terminal is attached. It was six warning lines plus two commands
  on every daily cron run of a server where nothing was wrong — and on a
  firewalled server, where nothing can be — with the operative sentence last.
  A block that long and that frequent is how an operator learns to skip the
  one that will matter.

  And the confirmed case now states the reason that actually applies to the
  source it used. It said "(addressed by version; no cache can stale it)" for
  every source, including `latest/VERSION`, which is a mutable path whose cache
  purge is explicitly best-effort. The version was right and the stated reason
  was not, which is the defect this whole change is about.

- **A mirror frozen since September blocked the documented upgrade path
  outright.** `upgrade.sh` took the first channel that answered, with no cache
  buster and no cross-check — the pattern removed from `update.sh` at v4.28.10
  and left here. With the CDN first in the channel list and serving 4.37.0
  against an installed 4.37.7, it printed "Refusing to downgrade" and exited 1
  **without ever reaching `update.sh`**, which would have found 4.37.9 on
  GitHub. It now asks every channel, takes the highest, names every channel and
  the version it gave, reports a channel behind the others as a stalled mirror,
  and only refuses as a downgrade on the basis of the highest **corroborated**
  version anywhere. It also fetches the updater from the version-pinned tree
  that ships with the release being installed, rather than from a mirror
  frozen three weeks earlier.

- **Nine releases were reported as mirrored when none of them were.** 4.37.1
  through 4.37.9 are in git; the CDN has served 4.37.0 since 4.37.0, from
  origin and not from a cache (`latest.json` and `latest/VERSION` agree,
  `v4.37.8/latest.json` 404s). Nobody found out for a month because both ends
  of the release process reported success:

  * `cdn-sync.sh` already read the public url back, already reached the right
    diagnosis and already logged `WARNING:` — and then logged
    `published v<ver>` anyway and exited 0. A failed read-back is now a failed
    publish: it says it did not publish, skips the retention prune rather than
    deleting builds in a state nobody has verified, and exits non-zero.
  * `publish.sh` asked the CDN exactly once, immediately after the push — the
    one moment it is guaranteed to still be serving the previous version — and
    printed "it pulls <ver> within ~10 min". It now waits for the mirror (every
    30s for up to 12 minutes, one full `*/10` sync cycle plus runtime) and
    requires both halves of done: `latest.json` serving the new version on a
    **plain** request, and `v<version>/latest.json` returning 200. If either
    fails the release fails, non-zero, stating that it is in git and not
    mirrored and printing the force-sync and read-only diagnosis commands. No
    sentence anywhere now promises a mirror that has not been observed. Its
    GitHub-side check reads the tag path too, so it cannot be satisfied by a
    cached copy of the previous release.

- **A release blocked at the mirror gate could not be finished.** The CDN check
  runs after the tag is pushed — a mirror cannot be verified before the thing it
  mirrors is on origin — so failing it left the tag on origin, and the re-run
  then died on the "tag already exists on origin" guard. The two routes that
  guard offered were burning a version number or deleting a pushed tag, and
  `update.sh` now resolves versions **from** tags, so deleting one withdraws
  that release from every server in the field.

  `publish.sh` now recognises its own tag — same object, same commit — as a
  **resume**, and a resume **does not rebuild**. The release artifacts are
  committed and `make-release.sh` is not byte-reproducible (the zip records
  file mtimes), so a rebuild changes the zip, the `sha256` in `latest.json`
  derived from it, and `dist/latest.json` — which would either refuse the run
  or publish a different build under a tag that describes the first one. The
  committed artifacts at the tag *are* the release: a resume verifies the tag,
  the GitHub channel and the mirror, and nothing else. It leaves an existing
  Release page alone, and refuses if the committed zip is not on disk, because
  then this checkout is not the tree that was released.

  The mirror failure text ends with the exact command to finish the release and
  says not to bump or delete anything. A tag of that name on any other commit
  is still a hard refusal. If the tree is dirty during a resume the run stops
  before anything is pushed, and the recovery it prints is
  `git reset --hard HEAD` — not `git checkout -- <paths>`, which restores the
  working tree *from the index* and so exits 0 having changed nothing when the
  index is the dirty side.

- **`upgrade.sh` blamed the release mirrors when it could not read the installed
  version.** `sort -V` puts the literal string `unknown` above every real
  version, so a missing or unreadable `VERSION` — the broken install the script
  exists to repair — took the "every channel is behind this install" branch and
  told the operator a mirror's sync had stalled, four lines after correctly
  reporting the newest version. An unreadable installed version is now handled
  before any comparison: it says what it could not read and hands over to the
  updater.

- **The dashboard had no element to show a failed update check in.** `app.js`
  has written to `#dash-update-error` since the unreachable-channel fix and no
  element with that id existed anywhere in `index.html`, so a server that had
  not reached a release channel for weeks looked identical to a patched one.
  The element now exists, and it carries the third state as well: a check that
  could not be corroborated is no longer rounded down to a clean dot. A second
  element reports a release channel that is behind the newest version seen,
  which is where nine unmirrored releases would have surfaced.

- **`publish.sh` refused to run from a git worktree.** The check was
  `[[ -d .git ]]`, and in a worktree `.git` is a *file* holding
  `gitdir: …` rather than a directory, so the script died on its fourth
  line with "Not a git repo" about a directory that is one, having built
  nothing. This release is the first cut from a worktree, which is itself the
  safer way to do it: the main checkout held three unrelated workstreams, and
  the staging step would have swept them into a customer release. The check is
  now `git rev-parse --is-inside-work-tree` plus a comparison of the toplevel
  against the script's own root — the second half matters, because being
  *inside* a repository is also true of a copy of this script sitting in some
  other project's subdirectory, and this script stages and commits.

### Known limitations in this release

- **The CDN freeze itself is not fixed.** serverscrub.com/releases still serves
  4.37.0. The production host could not be reached while this was built, and
  the read-only commands that would show why the mirror stopped (open question
  1 in the spec) have still not been run. This release makes the next failed
  mirror impossible to miss and lets a blocked publish be finished; it cannot
  make the mirror publish. Until the mirror is repaired, servers update from
  GitHub, which this release now reads correctly.
- **A firewalled server will always see "could not confirm".** A server that
  can reach neither the GitHub tags API nor the CDN's `latest/VERSION` has no
  path that names a version, so it now always shows the "not confirmed" note
  instead of "Already up to date". That is deliberate: it is the honest answer
  for that server. It still updates, and the exit status is still 0.
- **cPanel-mode integration is untested.** All verification ran on a
  standalone install: cpsrvd, the WHM AppConfig registration, LiveAPI and the
  CGI wrappers were not exercised.
- **`publish.sh` has not been run against the real origin or the real GitHub
  API.** Its new mirror wait and resume were tested end to end against a local
  bare repository with the CDN stubbed. This release is its first real run, and
  is expected to push the tag and then stop at the mirror gate while the CDN is
  still frozen.
- **No real ModSecurity, Exim or ClamAV** in the test environment, and 8 seeded
  accounts rather than a full server.

## [4.37.9] - 2026-11-23

### Changed

- Version bump so servers still reading a cached 4.37.7 manifest see a newer
  release and rotate onto it. No product code changed since 4.37.8 — the scan
  reconciliation work shipped there. The update-channel and CDN-mirror defects
  that left 4.37.8 invisible are specified and not yet fixed.

## [4.37.8] - 2026-11-23

### Fixed

- **A scan whose worker was gone kept the daily schedule from running for two
  days, and the panel reported it as "running" throughout.** From a live
  server: a scheduled full `/home` scan sat at `status='running'` for 57 hours
  with 289,200 files recorded, and the daily sweep did not start once in that
  time. Reported as "Scanner logs still show its running, thats ridiculous."

  Reconciliation was built, shipped and being called from five places. It was
  returning **zero**, because liveness was decided by
  `is_dir('/proc/' . $pid)` — which asks whether *some* process holds that
  number, never whether it is this job's scan worker. On a host with 132
  accounts the pid space wraps in hours, so the dead worker's pid had been
  reused by a php-fpm child or a cron and the row read alive for ever. Every
  fifteen minutes the scheduler then found a scan "already running", declined
  to stack a second one — correctly — left the task due, and logged one line
  nobody was tailing. The same row also blocked `update.sh`'s post-update
  resume.

  A worker is now judged alive only when `/proc/<pid>/cmdline` names
  `backend/cron/scan.php` **and this job's id** — the way `scanWorkerPids()`
  has always identified one, which `jobWorkerAlive()` only ever reached for
  when the pid was *absent*. The job id is matched as a whole number too:
  `--job-id=124` was a prefix match for the worker of job 1247, which could
  adopt one job's worker onto another job's row.

- **A scan worker that was alive but had stopped working was never
  reconciled.** `recordProgress()` wrote two counters per batch and no
  timestamp, so nothing could tell a scan that was scanning from one wedged in
  uninterruptible IO. The only stall detection in the product was in the
  browser, which could print a hint and take no action.

  `scan_jobs` gains a `progress_at` heartbeat, written by the same statement
  that already wrote the counters — same cadence, no extra write. A job whose
  worker is alive and identity-confirmed but has reported nothing for
  `scan_stall_timeout` (default 1800s, clamped 300–86400) is stopped through
  the existing `stopScan()` path and the row closed out. A row that cannot be
  made true by killing is still made honest: if the process survives, the
  reason says so. A scan asleep on purpose for a backup is **not** stalled and
  is left alone, however old its heartbeat.

- **Nothing reconciled on a tick of its own.** The pass now runs at the start
  of every scheduler tick, before the task loop and independently of
  `scan_schedule` — a server whose schedule is `off` is exactly the one where a
  stuck row would never be looked at again, because reconciliation only
  happened as a side effect of a scan being due. `GET scanner/jobs` reconciles
  before it lists, so the Scanner page an operator is staring at can no longer
  be the one place guaranteed to keep showing a dead scan. The pass also runs
  once from `install.sh --register-only`, so the row already stuck on a server
  is closed out by installing the release rather than by an operator running a
  command.

  Bounded, because this is a 132-account server: at most 50 candidate rows per
  pass, and **one** look at the process table on a pass that finds nothing
  wrong — which is every pass on a healthy server. A pass that is about to
  change a row takes **one more**, shared by every candidate, before it writes
  anything. Nothing under `/home` is touched and no directory is walked.

- **No reconcile acts on evidence older than the job it is judging.** Found in
  review, on the first scheduled tick: the snapshot of the process table is
  cached for seconds and shared across a process, and the scheduler is one
  process that runs for minutes. It reconciled at the top of a tick, the scan
  task started the daily scan, and a later task in the same tick reconciled
  again from the cached snapshot — which predated the worker. The row was
  rewritten to `interrupted`, `worker pid 36488 is gone`, while pid 36488 was
  running that exact job.

  Three faults at once, and all three are the thing this release exists to
  prevent: a false claim that a worker is gone; a worker orphaned with no row
  able to find or stop it; and `liveScans()` reading zero, which defeated the
  one-scan-at-a-time cap and let a **second** clamscan sweep start on a server
  where each one loads the whole signature database into its own memory. It
  also reinstated the original bug in a new form — the daily scan starts, is
  orphaned, never finishes.

  Three rules now stop it. The 120-second startup grace covers a job that
  **has** recorded a pid, not only one that has not (the row exists before the
  process does). A judgement from a process-table read taken before the job
  settled returns `unknown`, not `dead`. And a pass re-reads both the rows and
  `/proc` before it acts, so a heartbeat that moved in between, or a worker the
  first read missed, is seen.

- **A backup pause left behind by a worker no longer switches the stall rule
  off for ever.** `waitOutBackup()` wrote `scan_paused_for_backup=1` and
  cleared it only when the backup finished: a scan cancelled while waiting, or
  one that gave up after `scan_backup_max_wait` (four hours), left it set. From
  then on every worker was judged "paused" however long it had been silent, and
  the panel reported a backup that had been over for hours. It is now given
  back on every exit from the wait, and the flag is checked against the machine
  before it is believed — a pause nothing is running is cleared on sight.

  That check is made on a **fresh** reading of the process table, not the
  30-second cached one. Revoking a pause is a destructive decision: a cached
  "no backup" was enough to throw away a pause that was genuinely in force, and
  the reconcile would then have stopped a scan that was deliberately waiting.
  The wait loop itself now asks freshly too — its comment has claimed that
  since before there was a way to ask, so a wait could run up to 30 seconds
  past the end of a backup.

- **A dead `rsync` is no longer reported as a running backup.**
  `/proc/<pid>/comm` survives into the zombie state — unlike `cmdline`, which
  empties — and the backup probe matched on the name alone. So an exited,
  unwaited backup process stood the whole gate up: the Scanner page claimed a
  backup, the stall watchdog stood down, and the real-time monitor, which
  suspends itself while a backup runs, stayed suspended with a corpse holding
  the pid. The state is now checked for any process about to be counted as a
  backup — one stat read per candidate, not one per process on the server.

- **The refusal card no longer claims a job is in progress after the product
  has closed it out.** It was built from four stored settings and computed the
  blocking job's age without asking whether that job was still running, so the
  Scanner page said "in progress for 2d 9h", with the age still climbing, for a
  job that had just been marked `interrupted` — and for one that did not exist
  at all. The age is only sent when the job really is in progress; otherwise
  the card says what became of it.

- **`scan_stall_timeout` is now floored at three batch timeouts.** The two
  settings were clamped independently (`scan_batch_timeout` 60–3600, the stall
  300–86400), and progress is only recorded when a batch *completes*, so a
  legal pair — a 3600s batch against the default 1800s stall, or the documented
  minimum 300s stall against the default 600s batch — had the watchdog stopping
  a scan that was working through one slow archive. The defaults were safe; the
  combination was not. One definition of the batch limit now feeds both.

- **A zombie worker is read as gone, which it is.** Liveness was
  `is_dir('/proc/<pid>')`, true for a process that has exited and not yet been
  waited on. Two false statements came out of that: `stopScan()` reporting that
  a worker "would not die" when it had died correctly, and a reconcile blaming
  "another process" for a pid that was still the same worker, unreaped — and
  that second sentence is the one that is supposed to identify pid reuse for
  whoever reads the row next.

- **A full `install.sh` over an existing install reconciles too.** The pass sat
  above the install-only section, where on a full install the CLI it calls does
  not exist yet — the old code directory has been removed and the new one is
  copied further down — so the guard was false and the whole step was skipped
  in silence, on one of the two paths its own comment claimed. It now runs
  after the files are in place, on both paths, and says so when it cannot run.

- **A reconciled scan now says what happened to it.** It ends at
  `interrupted` — the status the UI already renders red — with `finished_at`
  and a specific `stop_reason`: `worker pid <n> is gone (that pid now belongs
  to another process)`, `no pid recorded within 120s of starting`, or `no
  progress for <n>m (last file at <time>); worker <n> stopped`. It also raises
  a warning security event, so it appears in Recent events on the dashboard
  rather than only in a log file. `serverscrub scan-reap` reports its decision
  per job, including the jobs it deliberately left alone and the ones it could
  not judge — "Stale jobs cleared: 0" was true and useless on the server that
  needed it. Partial results are kept: `files_scanned`, `threats_found` and
  the `threats` rows stand, and a reconciled job is never reported as `done`.

- **Where liveness cannot be established, it is reported as unknown.** On a
  host with no readable process table, a pid that exists cannot be confirmed as
  this scan, so the row is left exactly as it was and the pass says it could
  not judge — a wrong "dead" verdict would kill scans that are working. A pid
  that provably does not exist anywhere is still closed out; that claim can
  still be verified.

- **Two days of silent 15-minute refusals are now visible on the Scanner
  page.** Declining to start a second scan is the correct outcome and was
  invisible outside one cron log line. The scheduler records the refusal, and
  the page says what is in the way and how long it has been running — which is
  the part of this incident that made it undiagnosable.

### Known limitations in this release

Stated rather than left to assume. All of this was verified in a container on
AlmaLinux 8 against PHP 7.4 and 8.2, a real `/proc` and a real sqlite — but a
container is not your server.

- **Nothing in this release was run against production.** Which of the two
  mechanisms — a reused pid or a silent heartbeat — actually stalled the 57-hour
  job on the live server is still read out of the code, not observed. After this
  release the row's own `stop_reason` answers it the next time it happens.
- **There is still no cap on how long a scan may run, deliberately.** A full
  `/home` scan on that server took 57h41m against a *daily* schedule. This
  release makes the resulting overlap visible on the Scanner page instead of
  silent; it does not decide what should happen. That policy call is still
  open.
- **Only the standalone install path was exercised.** cpsrvd, WHM AppConfig,
  LiveAPI and the CGI wrappers are proven by installing on a cPanel box, and
  that has not been done for this build.
- **Scale was 8 seeded accounts, not 132.** The resource bounds (one process
  table read on a healthy pass, two on a pass that acts, 50 candidate rows per
  pass, nothing under `/home` walked) were measured, not estimated — but at
  that size.
- **ModSecurity, Exim and ClamAV were stubbed.** Audit-log parsing, `exim -bp`
  and EICAR only. Every sweep timing recorded for this work is therefore a
  floor, not a worst case.

## [4.37.7] - 2026-11-20

### Fixed

- **The containment fix in 4.37.4 never ran. The updater left the monitor
  stopped.** This is the root cause of "malware detected in realtime is left
  Active on the server" surviving three releases that claimed to fix it.

  `update.sh` stops the daemon near the top of the script so the files
  underneath it can be replaced, and started it again about 400 lines later.
  **"Fixing permissions" sits between the two** -- the section that could walk
  a path read out of the database without bound, and that hung on a live
  server. The walk hung, the operator killed the update, and the monitor was
  left stopped while the panel happily reported the new version. Real-time
  protection was simply off, and the only evidence was that a log line the new
  code writes on every containment decision never appeared once.

  The restart now happens as soon as the files are in place and the migrations
  have run -- all the daemon was ever waiting for -- which puts it *before*
  everything that can hang. An **EXIT trap** guarantees it regardless: an
  update that dies, hangs and is killed, or rolls back still leaves the
  monitor running. A security daemon that is down is the one outcome an
  updater must never produce. It will not, however, start a monitor that was
  deliberately stopped before the update.

  It also now uses `systemctl restart`, not `start`. **`start` is a no-op on a
  unit that is already active**, so wherever the stop had not taken effect the
  pre-update process kept running the old code while the update reported
  success. And the update checks `is-active` afterwards rather than trusting
  the restart command's exit status, because a unit that starts and dies
  immediately still exits 0.

  The daemon logs its **version** on startup. "Which code is this process
  running?" had no answer, which is why diagnosing this took an argument from
  a missing log line.

  A comment in `update.sh` claiming install.sh restarts the monitor on
  `--register-only` has been removed: it does not, that block is inside
  `if ! $REGISTER_ONLY`, and the false comment is what let the gap survive.

- **Findings already sitting at Active are now contained retroactively.**
  Changing the code path only changed what happens to the *next* detection.
  Every finding the old gate declined was still on disk, still executable and
  still listed as Active -- and those are the ones an operator is looking at.

  New `serverscrub contain-active` walks them and applies the policy, critical
  first, with `--dry-run` and a bound. It does not reimplement anything: every
  row goes through `Scanner::applyThreatPolicy`, so the mass-detection bound,
  report-only feeds, the auto-quarantine switch and the severity mapping apply
  exactly as they would to a fresh finding. A row whose file has gone is
  reported as missing rather than flipped to "deleted", which would credit the
  run with removing something it never touched.

  It runs automatically on upgrade from `install.sh --register-only` -- the
  new copy, not one release late -- so nobody has to know the command exists.

- **The Detected Threats table now pages: 50 / 100 / 200 / 500 / All.** The
  previous release paginated the wrong table. The Malware Scanner page holds
  two -- the scan history log, and Detected Threats, the list of findings an
  operator actually works in -- and only the first was fixed. The second ran
  `ORDER BY detected_at DESC LIMIT 200` with no offset and no total, so a
  server with months of findings showed its newest 200 with no way to reach
  the rest and no sign a rest existed. The only control on the card was a
  status filter whose first option is "All", which looks like a page size and
  is not one.

  Same controls, order and wording as the scan log and the WAF events table.
  The total is counted under the same filter as the rows, "All" is bounded at
  5,000 with a flag when it truncates, and changing either the page size or
  the status filter returns to the first page.

### Verified

Exercised in the repo's docker cPanel environment rather than asserted
against source text: a live monitor quarantining a MEDIUM detection and
deleting a CRITICAL one; `contain-active` containing two stuck findings and
leaving a vanished file alone; the sweep running inside a real
`install.sh --register-only`; and the paging driven in a browser against the
real API across 137 findings -- first page, last page, past-the-end, All, and
size changes resetting to page one. The `systemctl` behaviour is covered by
tests and ordering rather than a live run: the container has no systemd.

## [4.37.6] - 2026-11-20

### Fixed

- **An admin's deliberate quarantine relocation was undone by every update.**
  install.sh moves quarantine off the root partition, because quarantine MOVES
  infected files into its directory and a busy scan filling `/` took a live
  server down. That part is right. What it also did was compute the first
  writable big volume and write it into `quarantine_dir` *unconditionally*, on
  every `--register-only` run -- which is every update.

  So an admin who relocated quarantine through the panel, because the volume it
  was on had filled up, had the setting silently moved back on the next update,
  and every new detection began landing on the full volume again. Filling a
  volume with quarantined files is the exact production incident this block
  exists to prevent, and it was reintroducing it once a release. The empty
  directory on the abandoned volume was recreated each time too.

  Already-quarantined files were never lost: every `threats` row stores its own
  absolute `quarantine_path`, so a restore still resolves. But the recovery
  path that reconstructs a location from the setting looks in the wrong
  directory after a clobber, and new quarantines go to the wrong volume.

  The installer now reads the setting before writing it, and writes only when
  there is nothing deliberate to respect: when it is unset, when it still
  points inside the install directory -- on the root partition, the case this
  block exists for -- or when it holds a value that is not a quarantine
  directory at all. A path that is safe and off the root partition was chosen
  on purpose, so it is kept, announced, and used as the destination for any
  files still waiting in the install directory.

  `_sg_quarantine_path_ok()` is byte-identical in install.sh and update.sh, and
  a test asserts that: update.sh refuses to *walk* such a path, install.sh
  refuses to *keep* one, and `Scanner::moveQuarantine()` refuses to *write*
  one. Three scripts, one rule — if they disagree, the one that is wrong is the
  one nobody notices.

## [4.37.5] - 2026-11-20

### Fixed

- **The installer hung on "Fixing permissions", and the hang was the mild
  symptom.** That section was four bare recursive calls -- the last of them
  over a path read out of the database -- with nothing printed between its
  header and "Permissions applied". Two defects, and the bug report is the
  signature of both at once.

  It was **unbounded**. `chmod -R` walks straight through a mount point, and
  `quarantine_dir` is routinely a mount to the big volume -- that is why the
  installer relocates quarantine off the root partition in the first place.
  Worse, `moveQuarantine()` accepted any path that was absolute, existing and
  writable, so `/home` was a legal value. On a cPanel server that made the
  step `chmod -R 700 /home`, and `/home/virtfs` bind-mounts a copy of the
  whole filesystem once per account: the walk is multiplied by the account
  count and re-enters `/usr`, `/lib` and `/etc` through the mounts. It does
  not finish, and what it completes on the way has set `700` on customer
  `public_html` directories. Scanner, Heuristics, the path walker and the CDN
  setup all prune `/home/virtfs` for exactly this reason. The installer was
  the one place that did not.

  It was also **silent**. With no output, an operator watching a stalled
  installer cannot tell which path is being walked, so the single fact needed
  to diagnose it was the one fact not on the screen.

  Every tree is now walked with `find -xdev`, which stops at the filesystem
  boundary and therefore cannot follow a bind mount -- also the correct scope,
  since files on the far side of a mount belong to that volume's permissions,
  not to ours. Each walk is bounded by a 300-second timeout, and a timeout is
  reported with the path, the note that the update itself succeeded, and the
  command to finish the hardening by hand, rather than being swallowed. Each
  path is printed before it is walked.

  The database read is bounded too, at 60 seconds. `Database::get()` runs
  migrations on connect and six processes share that SQLite file, so a locked
  or mid-migration database could stall on that line with the section header
  as the last thing on screen.

- **`quarantine_dir` could be set to a whole volume.** `moveQuarantine()`
  checked that the path was absolute, that it was not the current location,
  that it existed or could be created, and that it was writable. `/home`
  passes all four. The depth of the path is now checked first, before
  anything is created, so a single-component path is refused with a usable
  suggestion built from what was typed; `/home/virtfs` is refused by name, and
  so are `/proc`, `/sys` and `/dev`. `update.sh` independently refuses to walk
  such a path, because a server that already holds a bad value got it from the
  version before this one.

## [4.37.4] - 2026-11-19

### Fixed

- **Real-time detection identified malware and then left it running.** The
  monitor matched the file, wrote a threats row, logged a warning and raised a
  security event — and then did this, and only this:

  ```python
  if db_get(conn, 'auto_quarantine') == '1':
      quarantine(conn, path, tid)
  ```

  Two defects in two lines. It was a **plain move with no notion of
  severity**, so a critical finding the scanner would have deleted was merely
  relocated; and when the gate read anything other than `'1'` **nothing
  happened at all** — no quarantine, no disable, no flag, and no log line
  saying so. Live malware stayed executable on a server whose monitor had
  just named it. A detector that contains nothing is an alarm, not a defence.

  It also skipped the mass-detection bound, report-only signature feeds, the
  disable-before-acting step, and the owner/mode capture a restore needs —
  all of which already existed, in the scanner.

  Real-time detection now applies **the same policy as a scan**: critical and
  high are deleted (`policy_high_action` defaults to `delete`), everything
  else is quarantined with an expiry. It does not reimplement that policy in
  Python — a second copy would drift from the first the next time either
  changed. The daemon calls `serverscrub apply-policy <id>`, a new CLI command
  that invokes `Scanner::applyThreatPolicy()`, so all five detection paths now
  share one set of rules.

  If the policy cannot be reached — no PHP, a timeout — the daemon falls back
  to the containment it always had rather than leaving a known-malicious file
  alone, and says so in the log. When a file **is** left in place, that is now
  logged explicitly: the original defect was not merely inaction, it was
  silent inaction, with nothing to distinguish "contained" from "ignored".

  The monitor restarts as part of `update.sh`, so this takes effect on upgrade
  with no manual step.

- **The scanner log could not show more than its newest 50 rows.** The page
  requested a fixed `limit=50`, the API clamped `limit` to 200 and had no
  `offset` at all, and the footer read "last 50 scan(s)" — which looks like a
  total. A server with months of nightly sweeps showed fifty rows and gave no
  way to reach the rest, nor any sign that a rest existed.

  The log now pages: **50 per page by default, with 50 / 100 / 200 / 500 / All**,
  Previous and Next, and a count of the form "51–100 of 137" so the total is
  never in doubt. The choice is remembered for the session. "All" is bounded
  at 5,000 rows — a browser asked to lay out a hundred thousand rows stops
  responding — and the response flags when it had to truncate, rather than
  showing a prefix and calling it everything.

  Deliberately the same controls, in the same order, with the same wording as
  the WAF events table: two tables that page differently are two things to
  learn.

- **Raising the real-time watch ceiling did nothing until the monitor was
  restarted.** The watch list is built by walking the tree once at startup and
  nothing re-ran that walk, so a raised `rt_max_watches` added no watches,
  `rt_watch_capped` could only ever be set and never cleared, and the panel
  reported a count against a ceiling that was no longer binding — "20,000 /
  100,000" alongside "Watch limit reached", a state the kernel cannot be in.

  The daemon now re-walks on its reload tick when the ceiling moves, taking up
  the watches the lower ceiling refused and rewriting the count and the flag
  from what the kernel actually accepted. It also records **why** it capped,
  so the panel names the limit that is really binding: our own setting, which
  the page can raise, or the host's `fs.inotify.max_user_watches`, which it
  cannot. The old message named both in one breath, so whichever an operator
  fixed, the text still told them to fix the other.

  The effective-limit row is republished on every change too; it was written
  once at startup, so it described the settings the process booted with and
  nothing since.

- **Refresh on the Real-Time Monitor page did not refresh the controls.** It
  reloaded the status and left every field showing whatever it was last filled
  with, and the values loader had a one-shot guard that returned early — so
  pressing Refresh right after saving a limit was a no-op for exactly the
  fields that had just been edited. The button now forces a re-read; the
  periodic auto-refresh keeps the guard, so a timer tick still cannot
  overwrite a number being typed.

## [4.37.3] - 2026-11-19

### Fixed
- **The WAF regeneration added in 4.37.1 would not have run on the update that
  shipped it.** An update runs the installed `update.sh`, which re-execs a copy
  of itself, never the newly downloaded one, so a step added there only runs
  one release later. The step now lives in `install.sh --register-only`, which
  the updater always runs from the freshly installed files. Servers coming
  from 4.37.0 therefore pick up the 4.37.1/4.37.2 WAF limits and the editor-save
  rule as part of this update. It runs only where a WAF config exists, keeps
  the current mode, and is validated by `apachectl` with automatic rollback.
  It was removed from `update.sh` so Apache is not reloaded twice.

## [4.37.2] - 2026-11-19

### Fixed
- **Large WordPress editor saves timed out behind the WAF.** With the 4.37.1
  limits, a large Elementor/Gutenberg save was accepted, but then took too long
  to inspect. Several CRS 4.7 rules (941160, 941330, 933110, 944140, ...) take
  time that grows with the square of field length, and EA4's ModSecurity runs
  without PCRE JIT: a 200 KB save took 26 s and 500 KB hit the 60 s proxy
  timeout (504). New built-in rule `id:30100` skips body inspection only for
  a non-multipart body over 64 KB, sent to `admin-ajax.php`, `post.php` or
  `/wp-json/wp/v2/`, by a session carrying a `wordpress_logged_in_` cookie.
  All other requests are inspected as before. The chain was validated against
  ModSecurity 2 + CRS 4.7.0, including that `ctl` must sit on the chain's last
  link: on the first link it disabled inspection for every admin-ajax request.

## [4.37.1] - 2026-11-19

### Fixed
- **WAF rejected page-builder saves over 128 KB with a 413.** The generated
  WAF config set `SecRequestBodyNoFilesLimit 131072` with
  `SecRequestBodyLimitAction Reject`, so Elementor and Gutenberg saves of any
  mid-sized page failed with "Server Error 413 (Request Entity Too Large)".
  Raising ModSecurity's limits in cPanel's own config had no effect, because
  ours loads later and wins. The limits are now 10 MB without files and
  128 MB in total (ea-nginx's own default), with an explicit 128 KB in-memory
  limit so larger bodies spool to disk rather than RAM.
- **WAF config changes never reached existing servers.** The config is
  generated, so a release that changed it only took effect after someone
  changed the WAF mode by hand. `update.sh` now re-renders it in its current
  mode through `reapplyConfig()`, validated by `apachectl` and rolled back if
  Apache rejects it; servers without the WAF set up are left alone.

## [4.37.0] - 2026-11-16

### Added

- **`cpu_limit_percent` is now an actual ceiling, not a priority.** It mapped
  to a `nice` value and nothing else, and `nice` caps nothing — it decides who
  yields when processes *compete*. On the production server:

  ```
  PID 781423 root 39 19 1136888 983912 R 97.0 1.6 0:13.26 clamscan
  ```

  `NI 19` — the floor — holding 97% of a core with 44.8% of the machine idle,
  and `scan_max_concurrent` already at 1. Both levers the product had were at
  their stops, and neither of them was a ceiling. A setting that says "50%"
  and cannot enforce 50% is a promise nothing is keeping.

  Each clamscan batch now runs in a transient cgroup scope
  (`systemd-run --scope -p CPUQuota=N%`), which the kernel enforces whether
  the box is busy or idle. `CPUWeight`/`IOWeight` are set low as well, so a
  capped scan still loses to real work — the quota alone would let it hold its
  full share against a busy server. `nice` and `ionice` are kept: the quota is
  the ceiling, `nice` is the yielding, and they answer different questions.

  **On by default**, because the setting already claimed to be a limit.
  Scans take longer with it on; the toggle is in the new Resource Usage card.

  The mechanism is *proven* before use, by running `/bin/true` under it and
  caching the result — `systemd-run` exists on every systemd host and still
  fails without root or where the cgroup hierarchy refuses `CPUQuota`, and a
  prefix that fails is a scan that does not run. Hosts that refuse it fall
  back to `cpulimit`, then to `nice` alone, exactly as before. **The card says
  which of the three is in force**, in those words, rather than showing a
  percentage next to a mechanism that caps nothing.

- **Resource-usage controls on the Real-Time Monitor page.** The limits were
  already settable and already enforced — in Settings, several screens from the
  page an operator is looking at when they decide the monitor is costing too
  much. Being asked "how much of this server may it take?" and having to leave
  the page to answer is the complaint, so the controls are now beside what they
  govern: the four profiles (Light / Balanced / Thorough / Custom), the six
  individual limits, and the CPU ceiling that governs the on-demand and
  scheduled scanners as well as the monitor.

  The row along the top reports what the **daemon** says is in force, not what
  the settings say. Those differ for up to a minute after a save, because the
  daemon re-reads its limits on a cycle, and permanently when a value was out
  of range and got clamped. It also shows the watch count against the ceiling
  and says plainly when the kernel has refused more watches — that state is
  partial coverage, and it used to render as a healthy monitor.

  Saving reads the stored values back rather than echoing what was typed, so a
  clamped number is shown as what it became.

### Fixed

- **The daemon published only two of the limits it was enforcing.** The panel
  could infer nice, the watch ceiling, the file-size cap and the debounce
  window from the profile *name*, which works for a preset and says nothing at
  all for `custom` — the one case where the operator typed the numbers and most
  needs them confirmed. `monitor.py` now publishes all of them and
  `RealTimeMonitor::status()` exposes them.

## [4.36.3] - 2026-11-15

### Fixed
- Quarantining a threat from the UI now makes the file inert before it moves it,
  and records who owned it. Both steps existed, but only on the automatic path
  (`handleByPolicy`), so a scheduled scan did the right thing and the Quarantine
  button did not. Two consequences, and the second is the one that bites on a
  hosting server: the file stayed executable by the web server until the move
  completed — microseconds for a `rename()`, but `rename()` is not what runs
  when quarantine lives on another filesystem, and `install.sh` deliberately
  relocates quarantine to `/home` for exactly that reason, so the copy path is
  the normal path and the window was as long as the copy took. And nothing wrote
  `orig_uid`/`orig_gid`/`prev_mode`, so a restore had to infer the owner from the
  destination directory and fall back to mode `0644` — the state the 154,323
  files from job 12457 came back in, and the reason those columns exist. Both
  now happen inside `Scanner::quarantine()`, so every caller gets them; a failed
  move puts the original mode back rather than leaving an unreadable file that
  is still infected; `prev_mode` is never recorded as `0000`; and the `0600` on
  the quarantined copy is read back instead of trusted, the way
  `disableInfected()` already did.

### Changed
- The packaging rules are now actually checked when a release is cut.
  `tests/test_packaging.php` asserts against the finished zip, but it looked
  only in `dist/` — and `preflight.py` runs *before* `publish.sh` builds, so
  between a version bump and the build there was no zip and the file printed
  `SKIP` and returned. Its 57 assertions, including the four-list agreement
  between `make-release.sh`, `build.py`, `install.sh` and `update.sh`, did not
  run in the one check that gates a release; they ran afterwards against the
  previous version. A skipped assertion is indistinguishable from a passing one
  in a count, so the suite reported green throughout. Preflight now builds a
  package into a scratch directory when none exists and points the suite at it
  (`SG_PACKAGE_ZIP`), a missing package fails instead of skipping, and the zip
  under `dist/` — whose sha256 the live manifest and the CDN advertise — is
  never rewritten by a check. The regression suite went from 4811 to 4868
  assertions, which is the 57 that had been disappearing.

## [4.36.2] - 2026-11-14

### Releases now carry the CDN scripts, so a fix to them can deploy itself

`scripts/` was never packaged. That is the reason 4.36.1 could not clear the
stale `latest.json` it was released to fix: the fix lived in
`scripts/cdn-sync.sh`, no release shipped `scripts/cdn-sync.sh`, and the only
route onto the server was a human copying a raw GitHub URL. A fix that cannot
reach the machine it fixes is not shipped.

The directory is still not packaged wholesale, and must not be — it holds
`publish.sh`, `make-release.sh`, `preflight.py`, `build.py`, the `check-*`
gates and `webhook.php`, which are release machinery and site infrastructure
with no business on a server. Three names ship: `cdn-sync.sh`, `cdn-setup.sh`
and `cdn-trigger-watch.sh`.

That list lives in three files which have to agree — `make-release.sh` puts
them in the zip, `install.sh` copies them on a fresh install, `update.sh`
refreshes them on every update — so `tests/test_release_payload.php` derives
the list from each and compares them, rather than grepping for a string it was
handed. A name added to one file and not the others gives a script that ships
but never updates, or updates but was never installed; both read as "it is
there" to anyone checking by eye. The same test pins the exclusions, so release
tooling cannot drift into the payload, and a named ops script missing from the
tree now fails the build instead of producing a zip quietly without it.

**One manual step remains on the host that serves the releases.** Its cron
invokes a hand-placed path, and a cron line pointing outside the install
directory keeps running the old file however many updates land. Repoint it at
`/usr/local/serverscrub/scripts/cdn-sync.sh` once and it maintains itself from
then on.

### The installer and updater had not been tested since 23 September

`tests/run-tests.sh` is the only thing that exercises `install.sh` and
`update.sh` end to end against a mock server — the paths by which the product
reaches a machine at all. It was failing 26 of its 27 assertions, and had been
since 23 Sep, for one reason: `install.sh` stopped trusting PHP by name that
day and started asking each candidate `php -r 'echo PHP_SAPI;'`, taking the
first that answered `cli`. The stub, untouched since May, did not recognise
that `-r` and answered `[stub-php] -r executed`, so the installer rejected it
and died at step 1.2. Every later assertion then failed on a missing install
directory. None of the 26 was about the product.

Nothing gated on it, so nothing noticed. Fixed, along with four other
expectations that had gone stale underneath it:

- The suite demanded four cron jobs — `scan.php quick`, `scan.php full`,
  `update-sigs` and an `update-check.php` line at 08:00. There are two
  (`scheduler.php` every 15 min, `user-scans.php` every minute); the rest moved
  into Settings. Worse, `update-check.php` was asserted *present* and passed on
  the comment explaining why it is deliberately not scheduled — a grep for a
  filename cannot tell an entry from the prose about it. Its absence is now
  asserted outright, and every active line is checked for well-formedness,
  since cron skips a malformed line silently rather than rejecting it.
- The update mock was still a GitHub Releases API response. `update.sh` reads a
  `latest.json` manifest from whichever channel answers first, so the mock
  described an endpoint nothing requests, every channel came back empty, and
  three assertions failed on a stale fixture. The manifest now carries the real
  sha256 of the zip the suite builds, so the download verification runs for
  real.
- Backup integrity demanded `quarantine/` in the pre-update backup. It is
  deliberately not copied: the update rsyncs `backend/`, `frontend/` and `whm/`
  and touches nothing else, while copying quarantine duplicated it onto the
  root partition and made updating impossible on exactly the servers that
  needed it. The assertion is inverted, and `mode.php` and `custom.sig` are now
  checked as present.
- The PNG magic-byte check piped the whole file through `od | head -1`. `head`
  closes the pipe, `od` dies of SIGPIPE, and under `pipefail` the test could
  not pass on any machine. It had reported "od unavailable or format differs"
  since the day it was written, and the skip made that look like a local quirk.

118 assertions, 0 failures, 0 skips.

### A release can no longer be cut over an unrun test suite

`preflight.py` already ran `tests/run.php`, so the unit and regression tests —
the WAF rollback tests pinning the 7 Nov 502 outage among them — have been
release-blocking all along. `tests/run-tests.sh` was not run by anything, which
is how it stayed broken for seven weeks.

It now runs as part of preflight, and **a suite that cannot be run fails the
preflight rather than being skipped.** Verified by removing the script: exit
127, `PREFLIGHT FAILED`. `SG_SKIP_TESTS=1` opts out loudly, in the same shape
as `SG_SKIP_VERSION_CHECK`.

Also closed in passing: the regression-suite step was guarded by `if php:` with
no `else`, so a machine with no interpreter skipped the whole suite and still
printed `PREFLIGHT PASSED`. The parse gate fails first in practice, so it never
bit — but a check that quietly does not run is the thing this file exists to
prevent. And preflight's own docstring still described the four checks it had
in its first version, while the static analysis, the API smoke test and the
regression suite had all grown in unlisted; that omission is why the suites
were believed ungated when they were not.

## [4.36.1] - 2026-11-14

### Fixed

- **The v4.36.0 release was invisible to every installed copy, and so was
  every release before it for a while.** After v4.36.0 was published and the
  CDN sync ran, `https://serverscrub.com/releases/latest.json` served 4.35.1,
  with `Server: nginx` and a `Last-Modified` of the 4.35.1 publish six days
  earlier. Reproduced twice, back to back:

  | request | answer |
  | --- | --- |
  | plain `GET` | 4.35.1 |
  | `-H 'Cache-Control: no-cache' -H 'Pragma: no-cache'` | 4.35.1 |
  | `?cb=<timestamp>` (a cache key it had not seen) | **4.36.0** |

  The origin files were correct the whole time: `v4.36.0/latest.json` and
  `latest/VERSION` both read 4.36.0. cPanel's nginx reverse-proxy cache was
  holding the old object and ignoring client revalidation, so only a different
  url missed it. The same nginx layer is what served stale WAF-event JSON at
  4.35.1 — this cache is a known hazard of this deployment, not a surprise.

  Three defects, all fixed:

  - `update.sh` treated the `latest/VERSION` cross-check as informational. It
    read 4.36.0, printed "channel mid-sync", and went ahead with the cached
    4.35.1 manifest — so `update.sh --yes` compared 4.35.1 against the
    installed 4.35.1 and reported "Already up to date". The correct answer was
    in hand and being discarded. `latest/VERSION` is now authoritative when it
    is NEWER than the manifest (and only then — a manifest ahead of the tree is
    a sync still extracting, and there is nothing to download there). The
    per-version manifest at `v<ver>/latest.json` is then fetched for that
    build's url and sha256, so the download stays checksum-verified; a url
    requested about once ever cannot be in any cache. The tree reading is also
    kept from channels whose manifest LOSES the version comparison — the CDN
    can serve a stale manifest and a current tree at the same time, which is
    exactly what it did.

  - `backend/lib/UpdateChecker.php` had the same bug from the panel side, plus
    the original first-answer bug: `fetchManifest()` returned the first channel
    that replied, and `httpGet()` sent only `User-Agent` and `Accept`.
    Reproduced with the product's exact headers: 4.35.1. The in-panel update
    notification would not have fired for any operator. It now polls every
    channel and takes the newest, cross-checks `latest/VERSION` the same way
    `update.sh` does, and reports a version with no url or checksum rather
    than presenting a stale manifest's hash as verification of a different
    build.

  - `scripts/cdn-sync.sh` replaced `${DOCROOT}/latest.json` and never touched
    the cache in front of it. This was never specific to 4.36.0: EVERY release
    has had a window in which the canonical manifest advertised the previous
    version, with nothing in any log to say so. That is the likely source of
    the long-standing impression that installs "silently fell back to the
    GitHub mirror" — they were not falling back, they were being told the old
    version was current. The sync now writes a cache-control block into the
    docroot's `.htaccess` marking `latest.json`, `VERSION` and `get.sh`
    uncacheable (the zips stay cached hard — the version is in the filename),
    attempts a purge, and reads the PUBLIC url back, logging a warning when it
    disagrees with what was just published instead of reporting success. The
    `.htaccess` is written as a marked block appended to whatever is already
    there, never as an overwrite: that docroot is shared with the website.

  Every version-bearing fetch in both clients now carries a single-use query
  parameter, since that is the only thing demonstrated to miss this cache.

  `scripts/cdn-sync.sh` runs from `/home/serversc/bin/cdn-sync.sh` on the
  production server and **must be copied there by hand** — the repo copy is the
  source of truth and nothing deploys it.

- **38 consecutive releases created no git tag at all, and each one reported
  success.** Tagging was never a step in `scripts/publish.sh`. The tag existed
  only as a side effect of creating the GitHub Release, and that step is
  skipped when neither `gh` nor `GH_TOKEN` is present — which is the permanent
  state of the release machine. So every release took the `else` branch,
  printed a warning worded as if only the Release *page* needed making by
  hand, and silently left no tag.

  `v4.25.1` through `v4.35.1` — 38 releases — pushed a release commit and no
  tag, locally and on origin. `v4.36.0` exists only because it was tagged by
  hand on 2026-11-13.

  Tagging is now step 4b: annotated, unconditional, before the Release step,
  and the release fails if it does not end with that tag in place. The
  no-`gh` warning now states separately that the tag and the commit are
  pushed and that the Release page alone is outstanding, so the two can no
  longer be read as one item. The dirty-tree gate moved ahead of the push, so
  a refusal no longer leaves a pushed commit behind.

- **The version bump gate passed without testing the release.**
  `check-version-bump.sh` takes the newest tag as its baseline, so while tags
  were missing it compared the wrong range. For the v4.36.0 release it
  compared `4.25.0 -> 4.36.0`, classified 85 commits spanning eleven
  releases, found `feat` subjects in pre-4.35.1 history, and printed
  `consistent`. A passing gate that had not looked at the batch is worse than
  no gate.

  It now tests its own baseline first and refuses to run when the baseline is
  not trustworthy: any untagged `Release vX.Y.Z` commit after the newest tag,
  or a newest tag more than one minor behind `VERSION`. Both are listed
  explicitly rather than folded into the old one-line "a release may have been
  missed" warning, which did print for v4.36.0 and was passed over.

- **The tag baseline was repaired, and only the baseline.** `v4.35.1` is now
  an annotated tag on `8552261`, dated to that commit rather than to the day
  it was created, and pushed. The 37 older missing tags (`v4.25.1` ..
  `v4.35.0`) were deliberately left alone: the version gate needs a baseline
  it can trust, not a complete tag history, and 37 cosmetic tags pushed to a
  published repo buy nothing. `docs/findings/2026-11-14-missing-release-tags.md`
  records what is missing and the commit each one would point at, so the
  decision can be revisited without re-deriving it.

## [4.36.0] - 2026-11-13

### Fixed

- **One visit to the Firewall page and one click removed every country block on
  the server, and the toast was green.** This is not new in this batch: the
  code is in the v4.35.1 release commit and dates back to 3.1.2, so it has been
  live and destructive for as long as the page has existed.

  `renderGeoGrid()` read the saved list with
  `Database?.setting?.('geo_block_countries')` — a PHP class, called in the
  browser. Optional chaining does not guard an *undeclared* identifier, so it
  threw `ReferenceError: Database is not defined` on every load, the exception
  escaped `loadFirewallStages()`, and the grid rendered with every country
  unselected. Nothing in the product read that setting back; there was no
  endpoint to read it from. "Nothing is selected" and "this server blocks no
  countries" are the same picture, so **Save Geo Rules** posted `[]`,
  `setGeoBlock([])` wrote `CC_DENY = ""`, ran `csf -r`, and returned success —
  which it returned unconditionally, having checked neither the write to
  `csf.conf` nor the exit status of the reload.

  Both halves are fixed. There is a `GET firewall/geo-block` that reports the
  saved list *and*, separately, what CSF's own `CC_DENY` actually holds — never
  merged, because if they disagree then something outside this product changed
  one of them. The grid gets its selection from that; when the read fails it
  says so instead of drawing an empty grid, because an empty grid is a factual
  claim and it was false. Save refuses to write a list the page never managed
  to read, an intentional "block nothing" is confirmed by a human, and clearing
  a non-empty list is refused unless the caller says so explicitly — the
  refusal names how many countries it would have removed. The write, the
  absence of a `CC_DENY` line, a short write and a `csf -r` that will not
  reload are each reported as failures: "saved in the panel but NOT applied" is
  something an operator must be told, and `enforced: false` is now distinct
  from `success: true`.

  **If you are upgrading, check this by hand.** The wipe has been live since
  3.1.2, so the list may already be gone on a server that never looked:

      grep -n '^CC_DENY' /etc/csf/csf.conf

  An empty `CC_DENY = ""` on a server where countries were once blocked is
  this bug, not a setting. Restore the list, then save it again from the
  Firewall page and confirm the panel and `csf.conf` now agree.

- **The WAF card claimed "ModSecurity is installed and logging matches" with no
  rule files loaded, and printed rpm's error message as the version.** On a
  server whose OWASP CRS directory existed and was empty, the card rendered
  `WAF ENGINE Installed`, "ModSecurity is installed and logging matches, but
  not blocking them yet", `ModSecurity installed package
  ea-apache24-mod_security2 is not installed`, `OWASP CRS vunknown`, and
  "holds no rule files that could be read" — all at the same time.

  `crs_installed` was `crsPath() !== null`, which tests only that a directory
  exists, and `ready` was derived from it, so an empty rule set read as a
  working one and the install button disappeared. A rule engine with no rules
  inspects nothing, logs nothing and blocks nothing. The claim now follows from
  the rule files: they are counted (`crs_rule_files`), `crs-setup.conf` and
  zero-byte files do not count as rules, and the operator-facing sentence is
  composed in PHP from that count, the mode, and whether Apache actually
  includes our config — a mode of "on" with the include gone is a blocking WAF
  filtering no requests, which `status()` has reported all along and the card
  ignored. An unreadable mode says so instead of falling through to "logging
  matches", and the badge has states for "No rules loaded" and "Not in force".

  `modsecVersion()` ran `rpm -q --qf "%{VERSION}" … 2>/dev/null`. rpm prints
  `package <name> is not installed` on **stdout** and exits 1, so the wrong
  stream was redirected and the exit code was never read. It uses `exec()`,
  checks the status, requires the output to look like a version, and returns
  null otherwise — the panel shows "installed, version unknown", which is true.

  This held the release because it is a protection claim the product had not
  verified, which is the shape of the defect that took 132 accounts down for
  two minutes on 7 November: `setMode()` reporting success for a config Apache
  had rejected. That server has one line of defence and no second scanner, and
  April's ransomware went unnoticed for six months partly because nothing
  contradicted the impression that things were fine.

- **`quarantine restore --signature='*' --apply` restored a webshell to a live
  docroot and exited 0.** `selector()` refused a restore with *no* scope but
  never checked that the scope was narrow, so `--signature='*'` became
  `threat_name LIKE '%'` — every quarantined row, every job, every account,
  every signature — and `--ext=md` alone was the same hole by another route: on
  job 12457 that is 154,252 files, which are the 30 April ransom notes.

  A signature wildcard now needs at least eight characters before the `*`, the
  same floor `04aefc1` applies to a suppression prefix — and that one only
  switches detection off, while this one writes attacker code back onto a
  customer's disk. An extension may *narrow* a restore and can no longer
  *define* one: `--job=N --ext=tar,gz,zip`, the documented way to hand back the
  72 archives from that job, is unaffected. The floor is in `selector()`, which
  is where every caller gets its WHERE clause, so the CLI and the API are held
  to it equally. An operator reaching for restore is by definition mid-incident
  and must not be one wildcard away from handing the attacker's files back.

- **The bound on destructive action at scale had no operator-visible lever, and
  the alarm handed over the one command that must not be run.**
  `scan_mass_signature_max` existed only as a settings row — no command, no
  field, no help text. Past the bound a real mass event leaves its findings
  flagged and in place by design, and the ways on from there are suppressing
  the signature (wrong: it hides a live compromise), a per-file verdict on
  153,800 files, or raising the bound. A conservative default with no visible
  lever is a dead end in the incident it exists for.

  `serverscrub scan mass-bound [N]` shows and sets it, is listed in `--help`,
  records the change as a high-severity event, and prints the last trip with
  its evidence and the next step for that verdict —`lastTrip()` was being
  written and read by nothing outside the test suite.

  And the alarm no longer pre-composes `signatures suppress add <signature>`
  for a detection the product has just said it cannot judge. That text was
  shown for the `undetermined` and mass-identical cases as well as the noisy
  one: a ready-to-paste instruction for switching off detection of a live
  root-level ransomware run, at 03:00, to somebody who has been woken up. It is
  written out for `varied-content` only, where every matched file differs; a
  mass-identical verdict says *do not* suppress and names the bound instead,
  and an undetermined one asks for a file to be read before either command.

- **The panel's "already excluded automatically" list omitted the four prunes
  that matter.** `node_modules`, any directory named `cache` or `.cache`, and
  the bind-mounted trees (`virtfs`, `.snapshot`, `.zfs`, `.cagefs`) are pruned
  by name at every depth, in both walkers, for every scan type — and none of
  them were disclosed, so the panel showed a server as covered while four
  categories of directory were never opened. A scan that skipped directories
  must not report clean coverage.

  `.cache` is the one that cost something: the hidden PHP droppers on this
  server lived in `/home/accto/.cache/`, re-executed every minute
  from a user crontab, and were invisible to a *full* scan for that reason.
  (`.cpanel/caches/` was reachable only because `caches` is not `cache`.)
  Removing the prune needs per-account depth and file-count bounds that do not
  exist yet — an unpruned walk of npm and composer caches across 132 accounts,
  with `/home/virtfs` multiplying it by 118, is the scan that ran for 59 hours
  — so for now the blind spot is at least stated, in the panel, where the
  operator decides what to scan.

- **The product quarantined 154,323 customer files from one signature and
  nothing stopped it.** Scan job 12457 ran for 59 hours doing it, across at
  least twelve unrelated accounts, and raised no alarm. Whatever the signature
  was right or wrong about, moving that many files out of customers' accounts
  unattended is not a thing a scanner may decide by itself.

  So past a bound — 500 files from one signature in one scan, as a setting —
  a finding is **flagged and left in place**: nothing further is quarantined,
  disabled or deleted for that signature. The finding is still recorded and
  still shown, with the reason written on the row, and a **critical** security
  event carries the facts that make the case readable at a glance: how many
  accounts, which extensions, how many distinct files, and the commands that
  undo what has already been taken and stop it recurring.

  **The scan is not stopped, and that is a correction to this patch rather
  than a description of it.** The bound as first written also halted the run,
  on the assumption that a signature matching implausibly many files must be
  wrong about them. That assumption is false, and this server is the
  counter-example. The 154,323-file detection on 10 November was **correct** —
  genuine qTox ransom notes, verified by reading the files and matching the
  attacker's TOX ID — left by a root-level ransomware run on 30 April that
  wrote a note into nearly every directory of nearly every account and renamed
  every database-shaped file to `*.sorry`. It never touched `/var/lib/mysql`
  and never touched site content, so all 118 sites kept serving and nobody
  noticed for six and a half months. A 500-file halt would have ended that
  scan at its 500th ransom note and left roughly 153,800 real ransomware files
  on 132 live accounts, while showing the operator a message that read like a
  false-positive warning. A bound that stops detection fails safe in the wrong
  direction: it fails toward leaving malware in place. Nothing in the bound
  stops, halts or shortens a scan now, and both the test suite and the class
  assert the absence by name.

  Count alone cannot tell the two cases apart, and neither can extensions or
  account spread: both events were ~154,000 matches of one signature, almost
  all `.md`, server-wide — `README.md` is the name of a changelog in
  `node_modules` and the name the attacker gave the note. What separates them
  is how many **distinct files** those matches are. A rule hunting hex strings
  through changelogs full of git SHAs matches files that all differ; ransom
  notes are the same few files repeated across thousands of paths. The product
  now weighs that, from the content hash recorded at detection — one bounded
  query of at most 2,000 rows per signature per job, no file re-read — and
  says which of the three answers it has: a mass event, a noisy signature, or
  that it cannot tell. Where it cannot tell it says so, and it names the next
  step for both readings rather than steering toward one. The verdict changes
  what the operator is told; it does not restart destructive action.

  An absolute count rather than a share: share-of-files-scanned is unknowable
  at the moment it matters, since the walk may be 1% done; share-of-detections
  is 100% on a three-file scan and cannot distinguish the case it is for; and
  per-account spread, which is strong evidence, is also what a reseller's mass
  defacement looks like — so it is reported in the alarm and not used to
  decide. The bound is per signature, so the one finding in that run which
  might have been real is still acted on. A long hex string, for the record, is
  not evidence of a false positive: ransomware contact IDs, wallet addresses
  and campaign identifiers are all long hex strings.

- **A scan's own threat count was wrong by five-fold.** Job 12457 recorded
  `threats_found = 32,003` while the threats table held 154,323 rows for it:
  32,003 was the first account's share. A server-wide sweep calls the scan once
  per account web root — about 120 of them — and both progress counters were
  local to one call, so each path overwrote the previous path's totals, and
  `files_scanned` went *down* whenever a smaller account started. The counters
  are cumulative across paths now, and the figure a finished job records is
  counted from the rows rather than from whatever the worker held in memory.
  The one number an operator would have looked at was understating the incident
  while it happened.

- **Customer scan requests had been silently refused for two and a half days,
  on every account.** A customer clicked "Scan my account", the request landed
  in their home, the page said "Queued", and nothing ever happened.

  The pickup takes an `flock` on `/tmp/serverscrub/user-scans.lock` and keeps
  the handle open, because closing it drops the lock. It then spawns the scan
  worker as a detached child — and **the child inherited the open descriptor,
  and with it the lock**. The pickup exits; the lock lives as long as the scan.
  Established on the server with `fuser`, not inferred:

  ```
  $ fuser -v /tmp/serverscrub/user-scans.lock
  root  2223916  F....  php          <- the pickup, long gone
  root  3824534  F....  sh
  root  3824535  F....  timeout
  root  3824536  F....  clamscan     <- holding a lock it knows nothing about
  ```

  The nightly sweep had started on Sunday at 02:00 and was still running two
  days and eleven hours later, so the lock's lifetime had become the *scan's*
  lifetime instead of the pickup's, and every customer request on a 132-account
  server was refused from Sunday onwards.

  The descriptors are now closed in the child by the shell that spawns it, so
  nothing the worker runs — the worker, `sh`, `timeout`, `clamscan` — can hold
  a lock it never asked for. The pickup also releases the lock where the pickup
  ends, rather than relying on its own process exiting, and records which PID
  holds it so a refusal can say something useful. The container demonstrates
  both halves: a child spawned the new way does not hold the file and the next
  pickup can take the lock while that child is still running; the same child
  spawned the old way does inherit it.

- **The same bug suppressed the only evidence of itself.** A refused pickup
  returned with no log line, exit 0, and without updating the timestamp that
  shows when requests were last looked at — so the one clue pointed at
  "nothing is running" while the service was running fine every five seconds
  and refusing every time. Finding it meant converting a Unix timestamp by
  hand on the server.

  There are two timestamps now, because they answer different questions: an
  *attempt* is recorded before the lock is taken, on every tick, and a *run*
  only when the pickup actually got the lock. A fresh attempt beside a stale
  run is the signature of this fault, and both are printed by
  `serverscrub-scheduler --status`, which is the command an operator already
  runs to ask whether anything is happening. A refusal is logged on the first
  occurrence and then at most once every ten minutes — the pickup runs every
  five seconds, so a line per refusal is 17,280 a day — with how many
  customers are waiting, and a diagnosis that names the holder: *"the pickup
  that took this lock was PID 2223916, which no longer exists, so the lock is
  held by a descriptor it leaked to a child"*, plus the live processes holding
  the file. That sentence is what an afternoon with `fuser` produced.

- **The customer's page said "Queued" indefinitely.** A request that nothing
  has acted on for five minutes now reads "Not started" in amber rather than
  "Queued" in green, says it has not started, and says why when the privileged
  side knows — and that it is the host's side, not theirs, because a stuck
  lock is not something a customer can do anything about. The decision comes
  from the age of the request file in their own home, which is the one signal
  on that page that does not depend on the hourly report, the database, or the
  pickup working at all.

- **The topbar said "Protected" on every page, and nothing ever set it.** The
  status pill was static markup — a green dot and the word Protected, from the
  moment the page loaded until it was closed. Rendered in a browser, it said
  Protected above the scanner card's own grey "Not yet scanned" on a server
  that had never been scanned, and it said Protected, in green, directly above
  the card's own "API unreachable" while the API was answering 500.

  It is the same defect as `MODE = 'On'`, `action = 'block'` on 148,551 events,
  `Coverage 98.7%` and "944 Java Attack / Disabled", and it outlived all four
  because it lived in the HTML rather than in the JavaScript, where no amount
  of reading the code would surface it. A badge that cannot be wrong because it
  never changes is not a status.

  It is driven from the same two figures as the scanner card — the open-threat
  count, and whether any scan has ever finished — by the same code, so the two
  cannot disagree. Five states: the API not answering, the count unreadable,
  nothing scanned yet, threats open with the count, and "No open threats" —
  which is the only green one, the only one that pulses, and reachable only
  after a scan that actually ran. The markup now ships grey and says
  "Checking…", which is also what stays on screen if the script never runs.

- **A licence key dated in the future never expired.** The age of a cached key
  is `(now − checkdate)`, which goes negative for a future date and stays under
  the key lifetime for ever: the key read as freshly verified, never degraded,
  and the product silently stopped re-verifying it. Not reachable by an
  outsider — forging a key needs the salt, which is 32 random bytes in a 0700
  root-owned database — and it fails open, so no customer loses protection; a
  clock set ahead, or corrected backwards after a key was issued, gets there
  without trying. The age is clamped at zero, so such a key counts as checked
  now and expires on schedule once the clock is right.

- **The dashboard contradicted itself on one card.** At the same moment, in
  the same panel, after a scan that had found a threat:

  ```
  ⚠️ 1 Active Threat
  Last scan: 12s ago · 0 new threats
  1,339 Scanned   1,339 Clean   0 Quarantined   0 Deleted
  Coverage 98.7%
  ```

  with the threat listed immediately below. Four of those figures did not come
  from the data: the count beside "Last scan" was a hardcoded zero while
  `threats_found` was being read correctly at four other places in the same
  file; "Clean" was the last scan's file count minus two *all-time* threat
  counts, so a file that is open as a threat right now counted as clean;
  "Deleted" was a literal zero; and the coverage percentage was a constant
  chosen by `total > 0`.

  The two headline numbers do measure different things — "Active Threats" is
  what is open now across every scan, `threats_found` is what the last scan
  found — so each now says which it is: *"Last scan: 12s ago · 1 found by that
  scan"*. `Scanner::getStats()` returns the last scan's own figures (examined,
  found, clean, quarantined, deleted, still open) and the all-time deleted
  count that `app.js` read and the server never sent. Coverage shows nothing,
  because the product counts the files it examined and not how many exist to
  examine.

  And `sc?.active || 0` painted undefined, a failed fetch and a genuine zero
  the same green. A card that could not read the threat count now says
  "Unknown" in grey: nothing must look like success.

  The same applies one step earlier. A freshly installed server showed a green
  "✅ Protected" directly above its own "Last scan: never", because the
  zero-threats branch never asked whether a scan had happened — so "never
  looked" and "looked and found nothing" rendered identically, and that is the
  first thing a new customer sees. Zero open threats across zero scans is not a
  clean bill of health: it reads "Not yet scanned" until a scan has actually
  run, and green is only reachable after one.

  Also in that area: the duplicate-rule-id explanation was spliced into the
  middle of the rollback sentence, producing `…defines an id twice., so it was
  rolled back:`. It follows Apache's own words now, which is also where it
  belongs in the reading order.

- **A database that could not be opened answered every API route with a PHP
  stack trace.** The first query runs inside the authentication check, before
  the handler that produces the JSON envelope, so the client — which expects
  JSON — showed its generic "Server error, please try again", and the response
  body disclosed absolute paths and the internal call graph. The database
  directory is 0700 and root-owned by design, so a panel running as anything
  but root hit exactly this on every request.

  `Database::ready()` is now asked before anything touches the database, and a
  failure is one sentence, HTTP 503, with the path and the reason in the log
  rather than in the response. `auth/status` is deliberately exempt — it reads
  only constants and it is what the panel polls to find out whether the API is
  alive — and it reports `db_available: false`, because "online" on its own
  would be half the truth. `serverscrub-scheduler --status`, which is the
  command an operator runs when something is already wrong, said the same
  uncaught exception; it now names the file and the likely cause.

- **A second ModSecurity ruleset on the server is now named when it collides
  with ours.** Apache answers a duplicate rule id with the file it was
  *reading* — which is our tree, and ours is clean — so the operator was sent
  to look in the wrong place. cPanel ships a vendor ruleset, so this is a
  configuration to expect. The rejection message now names the other ruleset
  and the id, or says plainly that it could not identify it and where it
  looked. The rollback already made this safe; this is about making it
  diagnosable.

- **`waf exclude add` on a server where the WAF has never been armed said
  "Invalid mode".** The CLI passed `currentMode()` — which is the literal
  `unknown` before the first `waf mode` — straight back into `setMode()`, so
  the operator was told their own command was invalid, advised to resolve
  something that was not broken, and given a non-zero exit for an action that
  had worked. The exclusion was saved all along and takes effect the first time
  the mode is set, which is the opposite of what the message said. It now says
  that, names the command that arms the WAF, and exits zero.

- **A licence the server rejects cost a round trip on every single request.**
  The back-off window was only recorded when the licence server could not be
  reached. A server that answers "Invalid" is not a failure — but nothing is
  cached for a key that is not active, so the check was repeated on every page
  load: measured at 1,456 ms for the first call and ~500 ms for each one after.
  A definitive negative answer is now backed off too. The refresh button, the
  scheduler and `license activate` clear or bypass the window, so an operator
  who has just fixed their licence still sees it immediately.

  The cached-key branches either side of that — a stale key inside the 10-day
  grace window, and one past it — had been established by reading the code
  rather than by running it, because every key the signer produces is dated
  today and the date is bound into both of its hashes, so no test could age one
  without forging a signature. The signer takes an optional date now (nothing
  in production passes one), and the grace window, the degraded state and the
  gate past grace are each exercised.

- **`install.sh`'s self-test reported eight failures and exited 1 on a
  successful `--mode standalone` install.** The WHM plugin checks were gated on
  `/usr/local/cpanel` existing rather than on the mode the operator chose, so a
  deliberate standalone install on a cPanel server was told to re-upload the
  zip and re-run the installer — for a plugin it had been asked not to install.
  The exit code is load-bearing: it killed the test container's panel before the
  server started, and any provisioning script that trusts it reads a correct
  install as a failed one. Gated on the mode, reported as "not applicable", and
  a real failure still exits non-zero.

- **An incremental log reader could decide a log had not grown when it had.**
  PHP's stat cache is process-wide and an append does not invalidate it, so a
  cached `filesize()` compared equal to the stored offset and the whole read was
  skipped. Harmless from cron, where every run is a fresh process; wrong in the
  daemon and in anything long-running. Fixed in the brute-force collector and
  in the WAF audit-log ingester, which has the same shape.

- The rollback's byte-count check was built on a claim that is not true:
  `file_put_contents()` answers a partial write with `false` and a suppressed
  warning, not with a short count — that is `fwrite()`'s behaviour. So the
  restore writes through a small helper built on `fwrite()`, and a full
  filesystem now produces *"only 500 of its 1,080 bytes were written"* instead
  of "it could not be written": the first tells an operator the file on disk is
  truncated and the filesystem is full.

- Smaller, all of them found by testing something else:
  - The OWASP CRS version was read as `unknown` from any tree the product did
    not install itself — including cPanel's vendor tree — because the pattern
    expected `OWASP_CRS` before `ver`, and the real file writes
    `ver:'OWASP_CRS/4.7.0'`. The panel rendered that as `vunknown`.
  - An authentication refusal set HTTP 401 but did not carry the code in the
    JSON envelope, so anything reading the envelope rather than the response —
    a cron caller, a shell script, a sweep — could not tell a refusal from a
    success. The licence gate always included its 402.
  - `WAFInstaller::setCrsPath()` and `Scanner::setCpanelUsersDir()` exist for
    the same reason `setConfDir()` does: without them, the code that reads the
    CRS rule files and the code that lists accounts could only be tested on a
    machine that looks nothing like a cPanel server, and the bounding of a
    "quick" scan — the thing standing between a customer and a scan that walks
    all 132 home directories — was verified only where it does not matter.

- **The rollback added above could fail and still be reported as a rollback.**
  Shakaal reproduced it: the config path was replaced with a directory during
  the `apachectl -t` window, `restoreConfig()` wrote nothing, the Apache
  include stayed in place pointing at the rejected config, `currentMode()`
  reported the rejected mode — and `setMode()` returned

  ```
  "error": "Apache rejected the change, so it was rolled back: ...",
  "rolled_back": true
  ```

  That is the 7 Nov outage state, reached through the fix for the 7 Nov
  outage. The earlier version left the rejected file behind *by choice*; this
  one left it behind *by accident* and told the operator to stop looking.

  `restoreConfig()` discarded the result of both of its writes:
  `@file_put_contents` and `@unlink`. It now returns a per-path result, and
  each path is checked three ways rather than assumed: the byte count against
  `strlen()` (a full filesystem returns a **short count**, not `false`, so
  `=== false` would accept a truncated ModSecurity config as a restored one),
  a read-back comparison against the snapshot, and for a file that did not
  exist before, `file_exists()` after the unlink. `rolled_back` is read off
  that result and is never a literal `true` anywhere in the product.

  When the rollback itself fails the product no longer claims one. It says
  what happened, names the file, and — because a config Apache has already
  refused is an outage waiting for the next restart — removes our config and
  its Apache include instead, so Apache will still start with no WAF rather
  than refuse to start at all. If even that fails the message is explicit:
  *move that file aside by hand, now, before anything restarts Apache.*

  The old message also blamed a pre-existing fault for a file the call had
  just left behind (*"Apache may already have been unable to restart before
  this change"*). That sentence is now only printed when the restore is
  confirmed, which is the only case in which it can be true.

- **"Apache rejected the change" was printed on servers where Apache was
  never asked.** With no `apachectl` on the host, `validateApache()` returned
  "could not check" and `setMode()` rendered it as a rejection — sending the
  operator to look for a syntax error that no program had ever reported, and
  rolling back a config that was fine.

  "Could not check" and "checked and rejected" are different facts and are now
  reported as different facts: the result carries `ran` as well as `ok`, and
  with no checker the mode is **not changed and nothing is written** at all.
  Writing an unvalidated ModSecurity config to a server that cannot be asked
  about it is exactly how 7 Nov stayed invisible for ten hours.

  The candidate loop also could not get past its first entry: it returned on
  the first binary that produced any output, and `sh()` folds stderr into
  stdout, so an absent binary's *"No such file or directory"* counted as a
  verdict. On any Debian or Ubuntu host — which `includePath()` claims to
  support — `/usr/sbin/apachectl` does not exist, `apache2ctl` was never
  reached, and a WAF mode could therefore never be set. Every candidate is now
  tried, and one that cannot be executed is skipped rather than believed.

- **One API call could write a rule Apache cannot parse into a live config and
  then restart Apache.** `WAF::addCustomRule()` appended to a file registered
  with cPanel's `modsec2.user.conf`, ran `service httpd graceful`, and
  returned `['success' => true]` unconditionally — no syntax check anywhere,
  and the return of neither the write nor the restart examined. The API
  defaulted the rule id to `uniqid('SG')`, so the ordinary call wrote
  `id:SG6910abc12def3`; ModSecurity ids are numeric, so that is a syntax error.
  This was the 7 Nov outage in a code path the rollback fix never touched.

  The id must now be digits and inside the band reserved for custom rules, the
  pattern must be something that can be rendered into a quoted directive at
  all (a quote is refused, not escaped), `block` and `log` both do what they
  say instead of everything being `deny`, the file is snapshotted before it is
  touched, `apachectl -t` runs **before** any reload, a rejection is rolled
  back through the same verified restore, and the result reports whether
  Apache actually re-read the file — a rule on disk that Apache has not loaded
  is filtering nothing.

- **The two features that generate ModSecurity rules could pick the same id,
  which stops Apache starting.** `WAFExclusions` generates ids from 15,000 and
  documented everything below as available to `WAF::addCustomRule()`, which
  validated nothing: a custom rule at `id:15001` was accepted, and Shakaal
  reproduced the production error from it — *"Found another rule with the same
  id (id:15001)"*, Apache refusing the entire configuration.

  The bands are now disjoint and enforced at both ends: 15,000–19,999 for
  generated exclusions, 20,000–29,999 for custom rules, nothing generated
  below 15,000 where an operator's hand-written rules live. A custom rule is
  also checked against the ids the exclusion generator has actually emitted and
  against the configs we have already written, so the check still holds if a
  band is widened later.

- **The OWASP CRS tree on the production server was corrupt, and the installer
  reported it as fine.** Two definitions of rule 913100 existed in one
  extracted tree, so Apache refused the whole configuration and the WAF had
  not loaded once since 6 Oct while the panel showed it armed. A clean
  re-extraction of the identical 4.7.0 tarball parsed, which is what proves
  the tree was the fault and not the ruleset.

  `installCrs()` ran `tar -xzf` into the live directory and assumed it had
  worked. tar **merges**: a rule file renamed between CRS versions stays
  behind next to its replacement, and a half-finished download replaces a
  working ruleset with a broken one. It now extracts into a fresh staging
  directory, refuses a tree that defines any id twice (named, with the files),
  swaps the tree into place with the previous one kept aside until the new one
  is known good, and validates with `apachectl -t` when our config already
  points at it. A CRS tree that is *already present* is read rather than
  trusted, which is the check that would have caught the production state on
  any day in the preceding month.

- **The product did not parse on PHP 7.4, which `install.sh` accepts.** Thirty
  `match()` expressions — PHP 8.0 — across `backend/api/index.php` (27, the
  whole route table), `Firewall.php` and `RootkitScanner.php`, plus 48 calls
  to `str_contains()`, `str_starts_with()` and `str_ends_with()`, which parse
  at 7.4 and fatal at run time with *Call to undefined function*. On a 7.4 host
  the installer's own gate passed and then every API route was a fatal: 70 test
  files, every one with the same parse error.

  The floor stays where `install.sh` says it is — a server the installer
  accepts must run the product. The `match()` expressions are `switch`
  statements and the three string functions are `strpos()`/`substr()` forms.
  Behaviour is unchanged: every subject is a string, and the arms, their order
  and their expressions are the same.

  `scripts/preflight.py` cannot catch this class. It lints with whatever
  interpreter it finds — 8.5 on the development machine — so "all 55 PHP files
  parse" was true and irrelevant. Linting at the declared floor is Shakaal's
  to close, in the container.

- Smaller things in the same paths:
  - `install.sh` registered `custom_rules.conf` with `Include`, not
    `IncludeOptional`. If that file is ever removed — a partial uninstall, an
    operator tidying up — **Apache will not start**. Every other include the
    product writes is optional for exactly this reason.
  - `WAFInstaller::status()` now reports `include_present` and which validator
    the host has. Our config is only read by Apache if the include that points
    at it exists, and `install()`'s failure path removes the include and leaves
    the config — so the panel could report a blocking WAF that Apache was not
    loading at all.
  - `reloadApache()` returned void, so every caller assumed it had worked. It
    reports whether anything actually reloaded.
  - The CRS version read out of `crs-setup.conf` came back as `.4.7.0`: the
    pattern captured the separator from `ver.4.7.0` as part of the number.

- **A WAF mode change Apache refused left the rejected config on disk, and
  the next Apache restart took every site on the server down.**

  `setMode()` wrote the config, ran `apachectl -t`, and on failure returned
  the error — leaving the rejected file exactly where Apache reads it. Nothing
  looks wrong when that happens: Apache keeps serving the config it parsed at
  its last start, and the operator reads the error as "the mode did not
  change".

  On the production server the file was written at 00:02, the failure was
  reported at 05:02, and at 10:18 the first restart found it:

  ```
  AH00526: Syntax error on line 56 of .../REQUEST-913-SCANNER-DETECTION.conf
  ModSecurity: Found another rule with the same id
  httpd.service: Control process exited, code=exited status=1
  [RESTART FAILURE] httpd.conf rebuild exited 25 during forced restart
  ```

  cPanel retried three times, rebuilt `httpd.conf`, and gave up. nginx
  returned 502 for all 132 accounts until the include was moved aside by hand.

  Both files are now snapshotted before the write and restored on any
  failure, byte for byte — and restored to *absent* when there was nothing
  there before, because an empty config and no config are different things to
  Apache. The restored config is then validated too: if it was already
  unparseable, the operator is told while they are still looking at a
  terminal, instead of at the next reboot.

- **The WAF could not be armed at all on any server upgraded from Sentinel
  Gate.** `serverscrub waf mode on` failed every time with

  ```
  AH00526: Found another rule with the same id
  ```

  The rename left `/etc/sentinel-gate/waf/` in place, holding a complete
  second copy of the OWASP CRS, along with the Apache include that loads it.
  Both copies define `id:913100`, so Apache rejected the config. The failure
  was reported and `apachectl -t` ran before any reload, so nothing was ever
  broken — but the panel showed the WAF as installed with a mode, and the
  engine had never once been armed.

  The installer's migration step renamed one include called
  `sentinel-waf.conf` and matched on that filename. The real include had a
  different name, so it and the directory both survived.

  The cleanup now finds a stale include by the path it *references* rather
  than by its name, and runs on every install rather than only when
  `/usr/local/sentinel-gate` still exists — inside that condition it could
  never run again on a server that had already migrated, which is every server
  with the fault. A file is removed only when every non-comment line in it
  refers to the old path; cPanel's own `modsec2.user.conf` mentions the old
  name too, and deleting that would take ModSecurity's whole configuration
  with it. The old vendor directory under `modsec_vendor_configs/` is
  deliberately left alone for the same reason: cPanel loads it with `Include`,
  not `IncludeOptional`, so removing it stops Apache starting.

### Added

- **`serverscrub quarantine restore` — there was no supported way to put a
  quarantined file back.** On 10 Nov one third-party ClamAV signature
  quarantined 154,323 customer files in a single scan, across at least twelve
  unrelated accounts, 154,252 of them named `README.md`.

  That was first read here as a false positive, on the grounds that the
  signature matches long hex strings and a changelog full of git SHAs looks
  like one. **It was not a false positive.** Every one of those files was a
  ransom note, and the long hex string was the attacker's qTox TOX ID —
  `3D7889AE…` — which is exactly what the signature
  `linux.ransom.sessionscribe.qtox.toxid` is written to find. The detection was
  correct, and the scan was the only reason anyone found out: a root-level
  ransomware run on 2026-04-30 had dropped a note into nearly every directory
  of nearly every account on the server and gone unnoticed for six months,
  because it encrypted only `.sql`, `.db` and `.sqlite` files, never touched
  `/var/lib/mysql`, and left every site serving normally.

  **A long hex string is not evidence of a false positive.** Ransomware
  contact IDs, wallet addresses and campaign identifiers are long hex strings,
  and a signature that matches them matching many files is what a mass event
  looks like from the inside. Restore exists for the case where a detection is
  genuinely wrong, which does happen — not as the remedy for a scan finding a
  lot of malware. The scoping and the dry-run default below matter more under
  that reading, not less: an operator reaching for this during an incident is
  one unscoped `--apply` away from putting 154,252 attacker files back.

  The CLI
  had status, sweep, prune and move; the one restore function took a single id,
  was reachable only from an API route, guessed the quarantine directory from a
  date instead of reading the path it had recorded, verified nothing, restored
  no ownership, and returned a bare boolean.

  Restore is scoped — by job, signature (exact or one trailing `*`), account,
  extension, absolute path, or a list of finding ids — and an unscoped restore
  is refused, because "everything" would put real detections back alongside the
  false ones. It is a **dry run by default**: `--apply` is the only thing that
  moves a file, and the dry run prints the signatures, accounts and extensions
  the scope covers so it can be checked before anything happens.

  Everything else follows from the file being a customer's: the quarantined
  copy is hashed against the hash recorded when it was taken and a mismatch is
  a failure rather than a skip; a file that exists at the original path again
  is never overwritten and is reported separately, because the customer may
  have replaced it; ownership and mode come from the record where there is one
  and from the directory the file is going back into where there is not, with
  the report saying which, since root writing a customer's file back as
  root:root breaks the site a different way; the work is paged by id in batches
  so 154,323 files is not one transaction and an interrupted run re-runs
  without doing anything twice; and the report is restored, skipped-with-reason
  and failed-with-reason with examples, never a bare count. The legacy
  quarantine directories are searched too — `quarantine status` reports
  `/home/.sentinel-gate/quarantine`, and a file quarantined before the rename
  is not under the current path — and the CLI prints where it looked when it
  says a copy is missing.

  Owner, group and mode are now recorded **at quarantine time**, so a future
  restore is exact rather than inferred.

- **A way to switch off one signature by name**, instead of switching off
  ClamAV. `serverscrub signatures suppress add|list|rm`, and a card on the
  Scanner page. A suppression names a signature exactly, or a family with one
  trailing `*` (a prefix under eight characters is refused — `{HEX}*` would
  disable a whole class of rules from six characters).

  It lives in the product's own database, not in a signature file: freshclam
  replaces the whole database and a third-party feed rewrites its own
  directory, so a suppression written there would expire at the next update,
  silently. The check sits where detections are recorded, which every source
  passes through.

  And it is never invisible. Every match is counted and the last one
  timestamped, the panel lists each suppression with how many files it has
  hidden since and who added it and why, and both suppressing and restoring a
  signature are security events. A hole in the defence that nobody can see is
  indistinguishable from a scanner that has stopped working.

- **WAF rule exclusions**, so the engine can be armed without breaking a
  customer's site. Triage could already say a rule looked like it was
  matching a site's own application rather than an attack, and there was
  nothing to do about it. The choice was to leave all 132 accounts in
  DetectionOnly, or arm the engine and find out which sites broke.

  Rule 420047 is the live example: "Bad user-agent (Mozilla/5.0)", 617 hits
  across 150 sites, firing on `/livewire/update`, `/` and `/wp-login.php` — a
  Laravel Livewire endpoint and two ordinary pages, not probes. Arming the
  engine with that rule active would have broken real application traffic on
  150 accounts.

  An exclusion names one rule and may be narrowed to one domain and one URI
  prefix, so switching off a rule for one shop no longer leaves the other 131
  accounts unprotected against what it catches.

  ```
  serverscrub waf exclude add 420047 --domain=shop.example --uri=/shop/checkout \
      --reason="real checkout traffic"
  serverscrub waf exclude list
  serverscrub waf exclude show      # the directives, before they are written
  serverscrub waf exclude rm 3
  ```

  Exclusions are held in the database and re-rendered into the Apache config
  every time it is written. Kept in the config file they would have been erased
  by the next `waf mode on`, silently, at the moment they mattered most. A
  render failure now aborts the mode change rather than writing a config
  missing an exclusion.

- `waf triage` prints the exact `waf exclude add` command for each rule it
  judges a false-positive risk, with the domain and path it actually fired on.
  Retyping a rule id by hand is how the wrong rule gets disabled, or the right
  rule gets disabled everywhere.

### Known limitations in this release

Shakaal passed this build with caveats. They are recorded here because they
describe what the product does **not** do, and an operator deciding what to
rely on needs them.

- **`cache` and `.cache` are still invisible to every scan type, at every
  depth, including a full scan.** Now disclosed in the panel's exclusions
  list, not closed. Malware ran from `.cache` on a production server. See the
  entry above for why removing the prune needs bounds that do not exist yet.
- **The mass-detection work has no WHM card yet.** The CLI lever
  (`serverscrub scan mass-bound`) and the recorded trip evidence stand in for
  it.
- **The geo-block fix was verified against a stub `csf`, not a real CSF
  install.** The failed-write branch of the save could not be executed in test
  at all; that one assertion is structural and labelled as such in the test
  suite.
- **Untested in this cycle:** cpsrvd/AppConfig/LiveAPI, real ModSecurity, real
  Exim, real ClamAV, scale (8 accounts, not 132), and a real 204 MB
  quarantine.
- **Two known minor defects ship.** The restore refusal message says a
  wildcard "cannot define" a scope when an 8-or-more character one does, and
  `MailQueue.php:463` renders an exim failure as "0 messages queued". Both are
  queued for next cycle.

## [4.35.1] - 2026-11-06

### Fixed

- **WAF events named the proxy, not the attacker.** On a live server the
  attacker list opened with the machine's own address, `203.0.113.24`, at
  1,780 hits, and loopback fourth at 848. Neither was an attack from the box:
  both are cPanel's nginx, which proxies to Apache for accounts with caching
  enabled, and ModSecurity writes its audit-log section A from the
  *connection*. The report's top line invited the operator to firewall their
  own web server.

  Those events were not noise. The loopback ones were asking for
  `/....//....//....//..../.env`, `/.aws/credentials`, `/.git/config` and
  `proc/self/environ` -- real credential theft, with no recorded source.

  `mod_remoteip` was **not** at fault, which is where this was first wrongly
  pinned. cPanel points it at a secret-suffixed header name, nginx sends the
  plain `X-Forwarded-For`, and it rightly declines to trust an unsigned one.
  Section A comes from the connection regardless. The address was in the
  request headers the whole time, and the parser was reading `Host` and
  `User-Agent` out of the same section while walking past it.

  The ingest now resolves the client from `X-Forwarded-For`, taking the
  **rightmost** hop rather than the leftmost: nginx builds that header with
  `$proxy_add_x_forwarded_for`, which appends what it saw to whatever the
  client sent, so the left of the chain is attacker-controlled text. Reading
  the leftmost entry -- the conventional "original client" reading -- would
  let any scanner choose who gets reported and firewalled by sending
  `X-Forwarded-For: 8.8.8.8`. Headers are consulted only when section A gave
  a proxy address; a request that reached Apache directly already has a
  trustworthy source.

  `CF-Connecting-IP` is preferred for sites behind Cloudflare, where the
  nearest hop is an edge rather than the visitor -- but only when the nearest
  hop is in fact Cloudflare, which corroborates it. Without that check a
  forged header on any non-Cloudflare site would be believed.

- **The triage told the operator to fix working configuration.** Its note
  asserted that `mod_remoteip` was not reading `X-Forwarded-For`. Wrong, and
  actionable, which is the bad combination. It now separates rows that predate
  this release -- unrepairable, because the header is in the audit log and not
  in the table -- from rows that arrived with no usable header at all.

- **The attacker list filtered private ranges, so a public address that
  happened to be this server led the report.** It now also excludes the
  `RemoteIPInternalProxy` entries cPanel writes into `httpd.conf` and the
  hostname's own resolution. CIDR blocks in that list are skipped -- those are
  Cloudflare's edge, a real intermediary rather than this machine.

### Added

- `waf_events.ip_source` and `waf_events.forwarded_for`, so attribution can be
  audited rather than trusted. An operator about to block an address can see
  whether it came from the connection, from a header, or not at all. Existing
  rows are left labelled empty: not backfilled, because they genuinely cannot
  be -- the header lives in the audit log, not in the table.

## [4.35.0] - 2026-11-06

### Fixed

- **The PHP side opened SQLite with no `busy_timeout`.** The Python monitor
  set ten seconds; PHP set none. Six writers share that file -- the
  scheduler, the API under cpsrvd, the CLI, the customer pages, the user-scan
  picker and the monitor -- and a PHP writer meeting a held lock failed
  instantly with `SQLITE_BUSY` rather than waiting the milliseconds the other
  writer needed. Every one was a lost write that nothing retried. Now ten
  seconds, matching the daemon.
- **One-time migrations were not atomic.** The shape was: check for the
  marker, do the work, write the marker -- three statements, no transaction,
  in code that runs on *every* connection. Three processes opening the
  database inside the same window each found no marker and each independently
  did the whole thing, which for 4.33.0 meant three concurrent rewrites of
  148,551 rows. They now run under `BEGIN IMMEDIATE` with the marker written
  inside the same transaction, and the marker is re-checked after the lock is
  taken.
- **The WAL was unbounded.** A mass UPDATE grew it without limit until
  something checkpointed. `wal_autocheckpoint=1000`.

### Added

- **`serverscrub db-check`** — SQLite's `integrity_check`, exiting non-zero
  with the rebuild steps printed when it fails.
- **A nightly integrity check** at 04:30 raising a `database_corruption`
  security event. The first anyone knew of a damaged database was every
  command answering "database disk image is malformed"; a miscounted freelist
  and a doubly-referenced page do not appear at the moment they are noticed.

### Changed

- **The WAF triage's probe pattern was far too strict**, and it showed on real
  data: anchoring `.env` on a preceding slash missed `/config.env`,
  `/secrets.env` and `/ses.env`, and the optional-suffix form missed
  `/.env.supabase`. Rules whose every URI was an env-file probe scored 0% and
  came back as "check a few before arming" -- 33 of them on a live server,
  which leaves the operator reading the exact list the tool was meant to read
  for them. It now also recognises known shell filenames, `proc/self/environ`,
  traversal encodings and backup-file extensions.
- **Loopback and private addresses are excluded from the attacker list.**
  `127.0.0.1` appeared on a live server with 862 hits across 39 rules and 84
  sites -- not an attacker but the real client address being lost to a reverse
  proxy. The report now says what share of events are unattributable and warns
  that nothing in that group should be blocked.

## [4.34.0] - 2026-11-06

### Added

- **`serverscrub waf triage [days]`** — what arming the rule engine would
  actually do, answered from the events already recorded rather than by
  switching it on and finding out. For each rule it reports whether the
  traffic looks like *somebody scanning the internet* or like *one site's own
  traffic*, from three signals: how many distinct addresses tripped it, how
  many distinct sites, and what fraction of its URIs are paths nobody requests
  by accident (`/.env`, `/wp-config.php.bak`, `/.aws/credentials`). Verdicts
  are `arm`, `likely-arm`, `review`, `false-positive-risk` and `too-few`, each
  with its reasoning, example URIs and the sites it would affect — the
  judgement has to be checkable, not taken on trust. Also lists addresses that
  tripped two or more different rules, which is a scanner rather than a
  misfire. Read-only, aggregated in SQL, capped at 200,000 rows, and `--json`
  for a machine-readable copy.
- **Indexes on `waf_events(timestamp)` and `(rule_id, timestamp)`.** Every WAF
  read filters by time and there was no index; 148,551 rows is a fast scan but
  not a free one, several times per page load.

### Notes

- The report leads with what would break, not with what is safe: the safe
  rules need no decision. A tool that says "safe to block" about a rule that
  is not costs a customer's site.
- Counts in the report are distinct rule+IP observations, not requests —
  `saveWafEvent()` drops a repeat from the same IP within 60 seconds. Right
  for comparing rules against each other, wrong as a measure of attack
  volume, and the report says so where the numbers appear.

## [4.33.1] - 2026-11-06

### Fixed

- **The WAF had two mode controls that wrote different files, and one of them
  did nothing.** The page header's "Apply Mode" called `WAF::setMode()`, which
  rewrote the *vendor* config (`modsec_vendor_configs/modsecurity.conf`). The
  WAF Engine card's selector called `WAFInstaller::setMode()`, which writes
  `serverscrub-waf.conf` -- the file we own, included after the vendor's, and
  therefore the one whose `SecRuleEngine` decides. Editing the vendor file
  changed nothing a request would ever notice, so pressing Apply Mode left the
  card below it still reading "detectiononly". Both controls now go through
  one implementation, which writes the file that counts, runs `apachectl -t`
  before reloading, and reports a failure as a failure.
- **`WAF::setMode()` could not fail.** The edit sat behind `is_readable`, so
  on a server where that path does not exist -- most of them, since cPanel
  keeps ModSecurity's config elsewhere -- the whole block was skipped and the
  method returned `success: true` regardless. No write check, no syntax check,
  no check that the reload worked.
- **The Mode tile was the hard-coded string `'On'`.** It read nothing, so it
  said "On" beside an engine running in detection only, and would have said
  "On" with ModSecurity not installed at all.
- **The status read the mode from the wrong file.** Our own config is read
  first now, because it overrides the vendor's. An unreadable config reports
  `unknown`, never `On`.
- **Applying a mode refreshed only the engine card**, leaving the header
  selector and the Mode tile showing their previous values -- which is how a
  change that did not take looked exactly like one that did. Both are re-read
  from the server now, and the header selector is set from the engine's
  reported mode.
- **The header's options read as a heading, not a choice** ("Enforcement
  Mode"). Worded as the card's are, since they are now the same control.

### Added

- **`serverscrub waf mode [on|detectiononly|off]`.** Reads back from the
  config Apache actually loads after writing, exits non-zero if the config
  still disagrees, and prints the mode on its own when given no argument.
  Added because reporting the *requested* value is precisely the mistake the
  panel made, and a control that cannot be trusted needs a path that shows its
  working.

## [4.33.0] - 2026-11-06

### Added

- **An Action column on the WAF event log**, saying what ModSecurity actually
  did: Blocked, Dropped, Redirected, or Logged (matched and served anyway).
  Rendered through one function shared by the table and the detail dialog, so
  the two cannot disagree about whether a request was stopped.
- **Pagination on the WAF event log**, the same control as Bot Shield's --
  Previous/Next, a "showing x of y" note and a 50/100/200/500 page size kept
  in `sessionStorage` for the session. `getEvents()` now returns
  items/total/limit/offset, and the total is counted under the same filter as
  the rows: counting the whole table while listing a filtered page would claim
  120 matching events under ten.

### Fixed

- **The WAF recorded an action it never observed.** `saveWafEvent()` wrote the
  literal string `'block'` on every row it ever inserted, and the detail
  dialog displayed it as fact. It was never parsed from the audit log, so on
  an engine running in `DetectionOnly` -- a mode this product offers and sets
  itself -- every row claimed a request had been blocked when it had been
  served. 148,551 rows on the server that prompted this. The action is now
  read from the Message preamble (`Access denied`, `Warning.`), from section
  H's `Action: Intercepted`, and from `Engine-Mode: DETECTION_ONLY`, which is
  decisive against any individual rule's claim. Where a transaction matched
  several rules the most consequential outcome wins: four warnings and one
  denial is a blocked request.
- **Existing WAF events are reset to `unknown`** by a one-time migration and
  shown as a dash that explains itself. The value was never observed, so there
  is nothing to recover, and a confident wrong answer is worse than an
  admitted gap.
- **The WAF event log showed only the newest 100 events** of however many
  existed, with nothing to say more existed. An attack from last week was in
  the database and unreachable from the product.
- **Changing the severity filter kept the page offset**, so filtering while on
  a later page landed past the end of the filtered set and showed an empty
  table -- which reads as "no critical events" when there are plenty.
- **A test asserted on a fixed 2,200-character window of `loadWAFEvents()`.**
  When the function grew past that, five assertions about escaping failed
  while the escaping was exactly where it should be. It reads the whole
  function now: a test that depends on the length of the code it reads reports
  on its own window, not on the product.

## [4.32.0] - 2026-11-06

### Fixed

- **The WordPress database sweep never scanned anything.** `sweep()` read its
  inventory with `$i['cms']` and `$i['path']`, but `CMSGuard::getInstalls()`
  returns rows from `cms_installs`, whose columns are `cms_type` and
  `install_path`. So the comparison was always `'' !== 'wordpress'` and every
  install on the server was skipped: the sweep examined none of hundreds of
  WordPress sites, recorded nothing, and the panel reported `Read 0 of 0
  installs - 0 new finding(s)` in green. Nothing threw, nothing was logged as
  an error, and every count printed was truthful -- only the premise was
  wrong. This is the module whose whole purpose is the half of a compromise
  that is not a file, and it was answering "clean" without having looked.
- **An empty sweep is no longer reported as a success.** A sweep that found no
  installs warns and says what to check, rather than toasting a result
  indistinguishable from a clean server.
- **A recorded install whose directory has gone is dropped** rather than
  counted in `installs` and never scanned.
- **`WPDatabaseScanner` did not require `CMSGuard`**, so the sweep would fatal
  in cron, where nothing else loads it.
- **The scanner-log Refresh button gave no feedback.** It worked -- but it was
  wired as a bare `onclick`, so there was no disabled state, no icon and no
  confirmation, and between two scans the table comes back identical. A click
  that repaints the same rows cannot be told apart from a click that did
  nothing. Now routed through `doRefresh()`, as 20 of the other 23 refresh
  controls already were; the bot-blocked and brute-force buttons had the same
  defect and are fixed too.

### Added

- **The real-time monitor watches directories created after it started.**
  inotify watches are per-directory and do not recurse, and the watch list was
  built once by walking the tree at startup -- so a directory created
  afterwards had no watch, and every file created inside it was invisible for
  the lifetime of the daemon. Creating a directory and dropping a payload in
  it is the ordinary shape of a web-shell drop, and a restart was the only
  thing that closed the gap. New trees are now watched recursively, bounded by
  `rt_max_watches`, and swept once on arrival: between the directory being
  created and the watch being added, files can land and inotify never delivers
  those events to anybody.
- **A loading icon on refresh.** `.btn-spin`, reusing the existing keyframes,
  in the button's own colour so it works on a ghost button in either theme,
  and static under `prefers-reduced-motion`.
- **Queued mail older than 72 hours is deleted automatically.** Exim retries
  until a message's retry data expires -- days -- so a message queued for
  three days is stuck, not waiting, and they accumulate until the queue is
  unreadable and an active relay is invisible in it. Runs hourly via a new
  `mailqueueprune` task, through the existing `MailGuard::deleteMessages()`.
  Settings: `mq_autodelete` (on), `mq_max_age_hours` (72),
  `mq_autodelete_cap` (500 per run, which is also exim's per-call ceiling
  here). The age is clamped to **at least 24 hours** whatever is configured:
  the field is in hours, and a `1` meant as "one day" would otherwise delete
  an hour-old queue mid-retry. Deletions are logged by id before they happen
  and raise a `mailqueue_pruned` security event.

### Notes

- The WordPress database scanner remains **report-only** by design, as asked:
  it opens read-only connections and records findings as `open` for an
  operator to judge. It issues no destructive SQL against a customer database.
  A test now enforces that.

## [4.31.2] - 2026-11-05

### Changed

- **Scans no longer stand down for JetBackup or rsync.** The gate was never a
  pause: `waitOutBackup()` sleeps up to `scan_backup_max_wait` (four hours) and
  then gives up, abandoning the rest of the sweep until the next scheduled run
  a day later. On a server whose backup windows overlap the scan window that
  bought whole nights with no malware scan, traded against I/O contention --
  which makes both jobs slower but loses neither. `scan_pause_on_backup` is now
  seeded off, and an existing install is switched off once by migration, since
  `INSERT OR IGNORE` never revisits a row that already exists. The refusal and
  the wait cap are both still in the code: set `scan_pause_on_backup` to `1` to
  put the gate back.

### Fixed

- **`scan_pause_on_backup` did not govern the scheduled sweep.** `startScan()`
  and `waitOutBackup()` both honoured it; the scheduler called
  `Scanner::backupRunning()` directly and deferred whatever the setting said.
  So the setting controlled the two callers that barely matter and not the
  nightly scan, the only one coverage depends on -- turning the gate off left
  the sweep exactly as blocked as before, while reporting a state it did not
  have.
- **The two readers of `scan_pause_on_backup` fell back to `'1'` while the seed
  said `'0'`.** An install missing the row behaved the opposite way to one that
  had it.
- **`scan_paused_for_backup` could be left set.** A scan parked by the old gate
  left the flag at `1`, so the dashboard showed a pause that could no longer
  end. The migration clears it.

## [4.31.1] - 2026-11-05

### Fixed

- **A scan the updater stopped was lost when it could not restart at once.**
  On a live server the restart was refused because rsync was running --
  correctly, since a full /home sweep competes with it for the same disks --
  and the marker file was then deleted regardless. The nightly sweep was
  simply gone until its next slot a day later.

  The refusal is transient, so the right answer is to try again rather than
  give up. Anything deferred stays on disk, and a new scheduler task picks
  it up on its ordinary tick: one stat of an absent file on almost every
  run. A path that is already scanning again is dropped rather than started
  twice, because several workers on one tree is how six clamscans came to be
  running at once.

- **It printed 132 paths on one line.** A scheduled sweep's `scan_path` is
  every account's docroot joined with commas, so the one thing the operator
  needed -- why it was refused -- sat at the end of a wall of text. A
  multi-account scan is summarised by count now.

- **And it reported the failure with a green tick.** "0 scan(s) resumed"
  next to a checkmark is exactly how a missed nightly sweep goes unnoticed.
  Nothing resumed is a warning, and says that the scheduler will retry.

## [4.31.0] - 2026-11-05

### Added

- **Two third-party signature feeds, in report-only mode.** Linux Malware
  Detect (rfxn) and PHP-malware-finder, fetched into the ClamAV database
  directory on the existing weekly signature task. ClamAV loads `.ndb`,
  `.hdb` and YARA from there natively, so nothing is patched and nothing is
  forked -- a fork would mean owning a C codebase and losing upstream
  security fixes for a feature ClamAV already has.

  Both chosen for this workload: LMD is written by a hosting operator for
  shared-hosting PHP malware, and PHP-malware-finder is YARA aimed at
  webshells. ClamAV is weak on precisely that ground.

  **A feed cannot touch a customer's file until it is promoted.** These rules
  were written by other people for other environments; one that is merely
  noisy on a workstation takes a working website down here, across every
  account at once, and the first anyone hears of it is the customer. A
  detection from an unpromoted feed is recorded, displayed, and nothing else
  -- even with auto-quarantine on and a critical severity.

  The download is capped at 32 MB, fetched over verified TLS, written aside
  and renamed in, and rejected if it turns out to be an HTML error page: a
  captive portal's response written into the ClamAV database directory stops
  clamscan starting at all, which is worse than being out of date.

- **Disabling a file is now an answer, not just a step.** It was only ever a
  moment before quarantine or deletion. It is the right action for anything
  short of certainty: the file stops executing immediately, nothing is
  destroyed, and a false positive costs one `chmod` to undo rather than a
  restore from backup. `threats.prev_mode` records what was taken away, so
  `reEnable()` puts the file back exactly as it was found rather than
  guessing 0644.

  It is honest about being weaker than quarantine: the account still owns the
  file and can put the bit back, so it contains an accident better than it
  contains an attacker who still has a shell. For a confirmed compromise,
  quarantine moves the file somewhere the account cannot reach.

  It also refuses to lie. If the permissions cannot actually be removed, the
  action fails and the threat stays open -- reporting a file as neutralised
  when nothing changed would leave a live webshell marked handled, and nobody
  looks at those again. Windows proved that path on the first run of the
  test, since `chmod` there only toggles a read-only bit.

## [4.30.0] - 2026-11-05

### Added

- **Detection patterns live in the database, mirrored to a file.** They were
  twenty regexes in `Scanner`'s constructor: they could only change by
  shipping a release, a single false positive on a customer's live site could
  not be switched off, and nothing could add to them from a threat feed. The
  only thing that updated at all was ClamAV's own database, weekly, through
  freshclam.

  Three places, each narrower than the last:

  - the **database** is the working set -- queryable, and one rule can be
    disabled with `serverscrub signatures disable <name>`
  - **signatures.json** beside it is a mirror, rewritten after every change.
    A lost or corrupted database does not mean losing rules learned from
    feeds, which exist nowhere in the code
  - the **BUILTIN array** is the floor. With no database and no mirror, the
    scanner still runs on the twenty shipped patterns

  That last one is the point: a scanner running on zero patterns finds
  nothing and reports a clean server, which is the one wrong answer nobody
  questions.

  A pattern that does not compile is refused on the way in and skipped on the
  way out of the mirror -- stored, it would emit a warning per file and match
  nothing.

  `serverscrub signatures` shows the counts and where they came from;
  `export` and `restore` handle the mirror by hand.

## [4.29.9] - 2026-11-03

### Fixed

- **Our own updater was cancelling every nightly scan.** `install.sh` calls
  `Scanner::stopAllScans()`, and `update.sh` runs `install.sh` on every
  update -- with no `--register-only` guard around that call. So each update
  killed whatever was scanning. On a server taking several releases in a day,
  the nightly `/home` sweep never completed once, and the scan log filled
  with `cancelled` rows that said nothing about who had cancelled them.

  Stopping is still correct: an upgrade replaces the code underneath a
  detached worker, and a worker running half-old code against a freshly
  migrated database is worse than a stopped one. **Losing the scan is not.**

  The installer now records what was running before it stops it, and the
  update starts those scans again when it finishes -- one per path, skipping
  anything already running, because several workers on one tree is how six
  clamscans came to be running at once.

- **Every stopped scan said only "cancelled".** A nightly sweep killed by our
  updater was indistinguishable from one an operator stopped deliberately,
  which is why a log that was almost entirely "cancelled" could not be read
  at all, and why this went unnoticed for months. `scan_jobs` carries a
  `stop_reason` now, written by `stopScan()`, and both scan logs show it
  beside the status.

## [4.29.8] - 2026-11-03

### Fixed

- **A /home scan walked every account's files once per account.** cPanel
  jailshell bind-mounts a copy of the filesystem under `/home/virtfs` for
  EVERY account. `Scanner` had two walks with two different ideas of what to
  skip: `getPhpFiles()` pruned virtfs, and `walkFiles()` did not -- and
  `walkFiles()` is the one that feeds ClamAV.

  Straight out of the live database:

      account  job    status   n
      virtfs   12439  deleted  1

  The single finding on that server had the path `/home/virtfs/...`, so it
  was attributed to an "account" called virtfs. That account does not exist,
  so the finding appeared on nobody's page and no customer could act on it --
  which is why the threats dialog had nothing to show even once reports were
  writing again. The same `/home` scans reported 104-121 threats and ran for
  nine to seventeen hours, on a server with 132 accounts.

  `virtfs`, `.snapshot`, `.zfs`, `.trash` and `.cagefs` are in
  `SCAN_SKIP_DIRS` now, and the other walk builds its pattern FROM that list
  instead of keeping a second hand-written copy. Two lists disagreeing was
  the bug; one list is the fix.

  Expect scan times and threat counts on `/home` scans to drop sharply. That
  is the duplicate work going away, not detection being lost -- the test
  asserts the real file is still scanned exactly once while the bind-mounted
  copy is skipped.

## [4.29.7] - 2026-11-03

### Fixed

- **A skipped account now says why it was skipped.** `writeAll()` returned
  two integers, and the CLI announced that skipped accounts "have no usable
  home directory, or one that is a symlink or owned by another user" -- a
  cause it had no way to know.

  When `build()` threw `Class "UserScanRequest" not found` on all 132
  accounts, that invented sentence is what the operator was told. The real
  error went to a log nobody was pointed at, and three rounds of debugging
  went looking at home directories. A caught exception reported as a
  confident guess about the filesystem is worse than no message at all.

  The reason is carried back per account and printed, grouped by distinct
  cause -- 132 copies of one error is not more informative than one, and
  would bury anything else. A thrown error appears as itself, with class,
  message, file and line. A write refused despite a good home is
  distinguished from a bad home, because those have nothing in common. What
  it would have printed on the first run:

      Per-user reports: 0 written, 132 skipped

      Why they were skipped:
        132 account(s): Error: Class "UserScanRequest" not found at UserReport.php:478
          e.g. accta, acctlog, aditihospitality

## [4.29.6] - 2026-11-03

### Fixed

- **`serverscrub user-reports` wrote nothing, on every account, because of a
  missing `require`.** The real error was

      Error: Class "UserScanRequest" not found
      at /usr/local/serverscrub/backend/lib/UserReport.php:478

  `UserReport::build()` calls `UserScanRequest::statusFor()`, and
  `UserReport.php` required nothing at all -- it relied on each caller having
  loaded its dependencies. `scheduler.php` and `user-scans.php` load
  `UserScanRequest`; the CLI does not. `writeAll()` catches `Throwable` per
  account and counts it as a skip, so 132 code errors were reported as "no
  usable home directory" -- a cause it invented, which sent everyone looking
  at home directories.

  Every customer's `report.json` has therefore been frozen since 4.29.0. The
  cPanel page reads that file for everything, so no amount of fixing the page
  could make the threats link appear: the page was right, the data was three
  releases old.

- **Every lib now requires what it calls.** 27 of 36 did not. A class whose
  correctness depends on the caller's include list breaks the moment a new
  caller appears, and breaks silently wherever that caller catches
  `Throwable`. `require_once` is idempotent and safe across the cycles these
  classes form (Scanner <-> UserReport <-> UserScanRequest), which is
  verified rather than assumed.

- **`scripts/check-lib-standalone.php`** loads each lib in a fresh process
  and fails the build if it cannot stand alone. Its first version only
  checked that a file declared its own class -- and passed with the
  `UserScanRequest` require removed again, because `UserReport.php` still
  declares `UserReport` perfectly well. The class that goes missing is one
  the file CALLS, so it now requires every referenced sibling to be loadable
  too. That is what found the remaining 26.

  It also caught two self-inflicted breakages while being written: requires
  inserted above `declare(strict_types=1)`, which must stay the first
  statement, and a require inserted inside a method body where a lazy one
  already sat.

## [4.29.5] - 2026-11-03

### Fixed

- **Per-user reports stopped being written entirely in 4.29.0.**
  `serverscrub.php user-reports` returned **0 written, 132 skipped** -- every
  account on the server.

  The per-scan findings query added in 4.29.0 used `inClause()` as if it
  returned `['sql' => ..., 'params' => ...]`. It returns `[placeholders,
  values]` positionally, and the placeholders are bare `?,?,?` with no
  `IN(...)` around them. So `build()` raised two "Undefined array key"
  warnings and then

      TypeError: array_merge(): Argument #1 must be of type array, null given

  `writeAll()` catches `Throwable` per account and counts it as a skip, so
  the failure was reported as 132 unusable home directories -- which is a
  completely different problem, and sent everyone looking in the wrong place.

  Every customer's `report.json` has therefore been frozen at whatever was
  last written before 4.29.0. The cPanel page kept serving that stale file,
  which is why the Threats link never appeared no matter what shipped: the
  page was correct, the data was three releases old.

- **The tests for that feature all read source code; none of them ran it.**
  A dozen assertions matched the source exactly as written and every one
  passed, because the source was exactly what I wrote. A call that cannot
  execute is invisible to a grep. There is now a test that inserts a scan and
  two findings, calls `build()`, and checks what comes back -- including that
  the other account's finding from the same `/home` sweep does not appear,
  and that the row's count matches the list. Reverting the fix fails five of
  its assertions; the string-matching ones still pass.

## [4.29.4] - 2026-11-03

### Fixed

- **The repository had drifted from what shipped.**
  `cpanel/serverscrub/index.live.php` had not been committed since v4.27.0
  while six releases changed it -- the scan log, the Started-by column, the
  threat dialog -- and `test.sh` had not been committed since the rename.

  The published zips were correct, because `make-release.sh` packages from
  the working tree, so every customer got the right files. The repository did
  not, so a fresh clone would have built a product missing the entire
  customer-facing plugin's recent work, and anyone reading the source saw
  code that had not shipped for weeks.

  The cause was `publish.sh` staging a hand-written list of directories.
  That list exists because of the same bug in v4.6.0, where two new library
  modules shipped uncommitted; the fix then was to enumerate the source
  trees, and the enumeration omitted `cpanel/`. Enumerating is the bug, not
  the particular list.

  So the release now asks the artifact: every path inside the built zip is
  checked against the repository, and a release is **refused** if any file
  that is about to ship is dirty or untracked. It tests the working-tree
  column specifically -- a staged file is about to be committed and must not
  trip it, since a guard that refuses every release is a guard somebody turns
  off. When `unzip` is unavailable it says the check did not run rather than
  passing quietly.

- Five assignments in `publish.sh` read from pipelines without `|| true`.
  Under `set -e` plus pipefail one failing stage ends the release silently
  and part-way, which is the failure this project already hit in `update.sh`.
  `scripts/check-shell-pipefail.py` only covers shipped scripts, so the
  release script itself was never checked.

## [4.29.3] - 2026-11-03

### Fixed

- **The customer-side threats link did nothing.** It set the URL fragment and
  no dialog appeared.

  The link was rendered from the scan row's `threats_found`; the dialog was
  rendered from the report's `scan_threats` map. Those are two different
  sources, and on a `report.json` written before 4.29.0 the map is absent
  while the count is not -- so the page offered a link to a `#fragment` with
  no element behind it. Clicking it matched no `:target` and did precisely
  nothing, which is what it looked like.

  A dead anchor is worse than a plain number: it looks clickable, consumes
  the click, and leaves the reader thinking the page is broken.

  The map is read once, before the table, and the link is offered only when
  the dialog will actually be rendered -- so the two cannot disagree. Where
  the map exists the COUNT comes from it too, making the number and the list
  the same fact rather than two that can drift apart. A count with no stored
  detail stays plain text and explains itself on hover.

  An older report self-heals on the next rebuild; `serverscrub.php
  user-reports` forces it immediately.

## [4.29.2] - 2026-11-03

### Fixed

- **The install self-test failed on a healthy install, and told the operator
  to re-run install.sh.** `PASS: 47  FAIL: 2`, a verification failure, and
  advice that would have written exactly the same file again.

  Both failures were `test.sh` demanding `RewriteRule` and `SetHandler` in
  the generated Apache config regardless of install mode. Both live in the
  `<Directory>` block for the aliased API, which cPanel installs stopped
  emitting in 4.28.9 -- correctly, because there the dashboard runs under
  cpsrvd and nothing routes to an aliased PHP directory at all. The check was
  written when Apache served the app and was never revisited.

  A check that cannot be satisfied is worse than no check: it teaches the
  operator to ignore the suite. The Apache tests branch on the install mode
  now. cPanel is checked for the exact-path `AliasMatch` it actually gets,
  **and fails if a subtree alias reappears** -- that is what shadowed
  `/serverscrub/*` on every hosted site. Standalone still requires the
  rewrite rules it genuinely needs.

- The API `.htaccess` check had the same problem one severity down, warning
  about a file that is deliberately absent on cPanel.

## [4.29.1] - 2026-11-03

### Fixed

- **`--yes` silently rolled a server BACK a version.** On a live server:

      Updated from v4.28.10 -> v4.28.9

  Nobody asked for that. The guard warned that the offered version was not
  newer, skipped its confirmation prompt because `--yes` was given, and then
  fell straight through to the install. A mirror serving an older build plus
  `--yes` was enough to replace a newer install with an older one and report
  "Update complete".

  `--yes` means "do not ask me the routine question". It does not mean "do
  anything at all without asking". Installing an older build over a newer one
  is a different act from updating -- it is how a server quietly loses fixes
  -- and it now has to be asked for by name with `--allow-downgrade`.
  Otherwise the updater refuses and exits non-zero.

  The refusal explains the likely cause, which is a mirror that has fallen
  behind rather than a withdrawn release, and gives both commands: the one
  that takes the newest build from a named channel, and the one that performs
  a rollback that really is intended. An interactive rollback now names both
  versions and the word OLDER instead of asking to "force reinstall".

## [4.29.0] - 2026-11-03

### Added

- **The Threats count in the scan log leads somewhere.** Both logs showed a
  number and nothing behind it, so a customer could be told a scan found
  three things in their account and had no way to learn which files, or what
  had become of them. The threats table is server-wide and ordered by time,
  so answering "which three" meant reading past every other finding from that
  night.

  A non-zero count is now a link, and it opens a dialog **inside the app**
  listing each finding: the full path, what it was detected as, severity,
  when it was found, and what happened to it -- quarantined, deleted,
  cleaned, judged safe, or still on disk with no action taken. Where the
  quarantined copy went is shown too, because otherwise "quarantined" is a
  claim the reader cannot check. Zero stays plain text: a link that opens an
  empty dialog costs a click and returns nothing.

  On the root side this is a new `scanner/threats?job_id=` filter, which
  deliberately drops the status filter -- "what happened to it" is half the
  question, and a scan that found two and cleaned both would otherwise read
  as a scan that found none.

  On the customer side it needs no JavaScript at all. The page is
  server-rendered on purpose, so the dialog opens on `:target` and the data
  is already in the report the page was built from -- nothing to fetch and
  nothing that can fail. The back button closes it.

### Fixed

- **A customer's scan log was showing a number about somebody else.**
  `scan_jobs.threats_found` is server-wide, so a nightly `/home` sweep that
  found three webshells in three OTHER accounts displayed "3" on this
  customer's own page. The count is recomputed from their own findings, and
  the dialog's list is scoped the same way the threats table already is --
  a `/home` scan covers every account, and listing it unfiltered would hand
  one customer the paths and filenames inside another customer's site.

- The customer-side list does **not** hide deleted findings the way the
  Detected-threats card does. A scan that found two and removed both would
  otherwise read as a scan that found nothing.

- **Modal styling is a class now, not a sixth entry in five id lists.** Every
  dialog's CSS named each modal by id across five separate rules; a new one
  missing from all five rendered as unstyled inline markup -- present in the
  DOM, correctly populated, and simply not on screen. Which is exactly what
  happened the first time this dialog was built. Existing dialogs are left
  alone; new ones use `.wem-modal` and need nothing else.

## [4.28.11] - 2026-11-03

### Fixed

- **A stale mirror pinned every server to an old version, silently.** The
  updater walked its channel list and stopped at the first one that replied.
  That was right while a broken channel 404d -- it fell through to the next.
  It is wrong when a channel replies with OLD data.

  The CDN's sync died before writing its manifest, so serverscrub.com served
  v4.28.9 while GitHub had v4.28.10. The updater asked the CDN, got an
  answer, never asked GitHub, and reported "Already up to date" on a server
  two releases behind. The CDN being BROKEN worked better than the CDN being
  WRONG: a channel that fails loudly is safe, one that is confidently wrong
  is not.

  Every channel is asked now and the newest version wins, with the download
  base following the channel that won -- fetching 4.28.10 from a mirror still
  serving 4.28.9 would only 404. Comparison is by `sort -V`, because a string
  compare puts 4.28.9 after 4.28.10 and would have preserved the exact bug.
  Channels that already answered get a single retry instead of the full
  budget, so the common path does not pay for the rare one.

- **And it says when they disagree.** Taking the newest fixes the update; it
  does not fix the mirror, and nothing else on the server would ever mention
  that one had stopped syncing.

- `scripts/check-shell-pipefail.py` **crashed while reporting a finding.**
  Windows consoles default to cp1252 and the script prints offending source
  lines verbatim; `update.sh` is full of arrows, so a `UnicodeEncodeError`
  killed the run mid-report. The first finding containing a non-ASCII
  character hid every finding after it, and the traceback read as a broken
  tool rather than as a problem in the code. It found a real bug in this
  release and then died printing it.

## [4.28.10] - 2026-11-03

### Fixed

- **A successful CDN publish printed what looked like a fault.** `cdn-setup.sh`
  starts the sync with `su -c`, which changes the user but not the working
  directory, so it ran from root's home. `find(1)` saves its cwd and restores
  it afterwards, and an unprivileged user cannot stat `/root`, so every run
  put two of these between "archived" and "published":

      find: Failed to restore initial working directory: /root: Permission denied

  Nothing was wrong, in the one output an operator reads to decide whether
  the setup worked. The sync now moves to its own work directory first, with
  `/` as a fallback and never aborting on it -- being in an awkward directory
  is cosmetic, not a reason to publish nothing.

## [4.28.9] - 2026-11-03

### Fixed

- **Our Apache alias claimed `/serverscrub` on every website this server
  hosts, not just ours.** `install.sh` writes
  `/etc/apache2/conf.d/serverscrub.conf`, and `conf.d` applies to every vhost
  on the machine, so `Alias /serverscrub <dir>` captured that URL path on all
  of them. Any account with a directory of that name in its docroot had those
  URLs silently served out of our directory instead of theirs, with nothing
  on their side to explain it.

  That is the other half of the 4.28.8 bug: it is how
  `serverscrub.com/serverscrub/code/latest.json` returned 404 for six
  releases while the file sat on disk with correct ownership under a vhost
  with the correct DocumentRoot.

  **On cPanel the alias is now an exact match.** `/serverscrub/` there serves
  one static signpost that redirects to the WHM plugin -- it makes no API
  calls, and the dashboard's API candidates are all page-relative, so from
  `/cgi/serverscrub/` they resolve under cpsrvd and never touched this alias
  anyway. `AliasMatch "^/serverscrub/?$"` answers the signpost and lets
  `/serverscrub/<anything>` fall through to whatever site was asked for. The
  API alias and its `<Directory>` block are not emitted in that mode at all,
  since nothing routes to them.

  **Standalone is unchanged**, because it is the opposite case: there is no
  cpsrvd, Apache is the application server, the dashboard is served from this
  alias, and the subtree genuinely belongs to us.

  Existing servers get it on upgrade -- `update.sh` re-runs
  `install.sh --register-only`, which rewrites this config. A fix that landed
  only on fresh installs would leave every current server shadowing its
  customers' URLs indefinitely.

## [4.28.8] - 2026-11-03

### Fixed

- **The product was shadowing its own download URL.** `install.sh` writes
  `/etc/apache2/conf.d/serverscrub.conf` containing

      Alias /serverscrub  ${SG_WEB_DIR}

  and `conf.d` applies to EVERY vhost on the machine. So every URL beginning
  `/serverscrub/` is served out of the plugin's own directory and never
  reaches `public_html` -- which is why
  `serverscrub.com/serverscrub/code/latest.json` returned 404 for six
  releases while the file sat on disk with correct ownership and permissions,
  under a vhost with the correct DocumentRoot, reachable by a fingerprinted
  probe. Nothing about the file, the directory or the vhost was ever wrong.

  It only breaks on a machine that both runs ServerScrub and hosts the CDN,
  which is one machine: ours. That is why no customer ever hit it and why
  every check of the file, the permissions and the vhost came back clean.

  **The download path moves from `/serverscrub/code/` to `/releases/`** in
  `publish.sh`, `cdn-sync.sh`, `cdn-setup.sh`, `update.sh`, `upgrade.sh`,
  `get.sh`, `UpdateChecker.php` and `latest.json`. The reason is written
  beside the setting, and a test refuses any download URL beginning
  `/serverscrub` -- the mistake is invisible on any machine that does not
  host both, so it would otherwise be tidied straight back in.

  Existing installs lose nothing: that URL has 404d since the domain moved,
  and they fall back to the GitHub mirror exactly as they do today.

## [4.28.7] - 2026-11-03

### Fixed

- **`--diagnose` was interrogating the wrong vhost and drawing confident
  conclusions from the answers.** Apache selects a vhost by IP:port FIRST and
  ServerName second, and cPanel binds each account's vhost to that account's
  own IP. A request sent to `127.0.0.1` can therefore match no vhost on that
  address and fall through to the DEFAULT one -- which answers 200 for `/`
  (the server's own page) and 404 for every other path.

  By status code alone that is indistinguishable from "Apache cannot see this
  directory", and on a live server it produced precisely that reading: 200 for
  `/`, 404 for a brand-new file written beside the working homepage, and a
  verdict about stale bind mounts derived entirely from a vhost that was not
  the site.

  The probe now sends to the vhost's IP from cPanel as well as the loopback,
  **fingerprints the real site's `/` first** and compares every answer against
  it, and reports which site replied. When nothing reaches the right vhost it
  says so, disclaims the numbers above it, and prints the `httpd -S` lines
  naming the default server and the namevhosts -- which is the question at
  that point. The two-file test then uses the address proven to reach the
  site, not the assumption that produced the wrong reading.

- The "Apache is not reading that directory" verdict states the precondition
  that makes it meaningful, and when it is not VirtFS the script **runs**
  `findmnt -T` on the docroot instead of printing it for the operator to run
  -- with `/proc/mounts` as a fallback. Suggesting a command the script could
  have executed is another round trip for nothing.

## [4.28.6] - 2026-11-02

### Fixed

- **"Paused - rsync" and "Active" sat on the same screen, both true, and the
  page never said which was which.** The Monitor Status card reports whether
  the daemon is SCANNING; the System Service card reports whether the PROCESS
  is up. During a backup the daemon deliberately keeps running and stops
  scanning, so both answers are correct -- and side by side with no
  explanation they read as the product contradicting itself.

  The behaviour is right and has not changed: the daemon sets a flag on itself
  and stays up. It must. A process that exited would need restarting, would
  lose its inotify watches, and would leave nothing running to notice the
  backup finish -- which is exactly why systemd still reports it healthy.

  What changed is that the words now carry their subject. The service badge
  says **Running**, or **Running - scanning paused**, and stays green, because
  the service is healthy and that is the point. The scanning badge says
  **Scanning** or **Scanning paused - rsync**. Nothing says a bare "Active"
  any more: "active" is the word that invited the two to be compared as if
  they were the same claim. The service card explains itself when paused,
  leading with "The service is running", why it stays up, and that scanning
  resumes on its own.

- **Three cards spelled those states out three times, in three vocabularies.**
  They now come from one `scanStateLabel()`, and the service badge from one
  `renderServiceBadge()` that reads both systemd's answer and the daemon's --
  rendering from systemd alone is what produced the bare "Active".

- **On the monitor page the service card had no way to know.**
  `loadMonitor()` never recorded the monitor state; only `loadMonitorStats()`
  did, and that does not run on the monitor page -- the one page showing both
  cards. It records it now, and re-renders the service badge, so whichever of
  the two parallel loaders lands last the pair ends up consistent.

- The dashboard alert says "Real-time scanning is paused while rsync runs --
  the service is still running", naming what is paused and what is not,
  instead of reading as an outage beside a panel reporting the unit healthy.

## [4.28.5] - 2026-11-02

### Added

- **`--diagnose` now separates "this path" from "this disk".** It writes two
  brand-new files -- one at the document root beside the homepage that is
  known to work, one in the published directory -- requests both from Apache,
  and removes them. Three outcomes, three unrelated problems:

  - both served: the published files themselves are what Apache will not serve
  - only the root served: something path-specific (an Alias, a Location or a
    rewrite in the vhost include), and it prints where to grep
  - neither served: Apache is not reading that directory at all. On cPanel
    that is jailed Apache, where a vhost is served out of a per-account bind
    mount under `/home/virtfs` which can be stale or predate the directory.
    It checks whether that mount exists before saying so, and gives
    `/scripts/clear_orphaned_virtfs_mounts` when it does and `findmnt` when it
    does not.

  Everything before this could report five facts that were each correct --
  vhost works, DocumentRoot right, permissions right, one account, file on
  disk 644 -- and still not say which of two unrelated things was wrong.

### Fixed

- **A named `.htaccess` with nothing printed under it read as a clean bill of
  health.** The walk grepped for `Rewrite`, `Deny` and friends, matched
  nothing in a `.htaccess` that was sitting right there, and printed only the
  path. These files are a few lines; they are printed whole now.

- The probe files are written into a live customer's document root, so the
  removal is registered as a trap **before** the first write rather than
  trusted to be reached -- a `^C` in between would otherwise leave litter in
  somebody's `public_html`.

- The probe uses the port Apache actually answered on. On the server this was
  written for that is `:81`, which is not where a list of likely ports starts.

## [4.28.4] - 2026-11-02

### Fixed

- **`--diagnose` read cPanel's source of truth and called it the state.** It
  printed `/var/cpanel/userdata` as "what cPanel thinks" and stopped. On a live
  server that directory read perfectly -- correct account, correct
  `documentroot` -- while Apache 404d the site root. userdata is what cPanel
  will GENERATE `httpd.conf` from; it is not what Apache is running, and the
  two diverge whenever the config has not been rebuilt since the domain was
  created or moved. Every source of truth then agrees except the one actually
  serving requests.

  It now reads the generated `httpd.conf`, pulls the `DocumentRoot` out of the
  vhost block for that `ServerName`, and says plainly whether there is no
  vhost at all or a stale one -- with `/scripts/rebuildhttpdconf &&
  /scripts/restartsrv_httpd` in both cases. Reading the source and calling it
  the state is the same mistake as writing a cron and not reading it back,
  which this script already refuses to make twenty lines earlier.

- **One 404 could not tell two failures apart.** The probe asked Apache only
  about the published file. A 404 there means the path is missing from a vhost
  that otherwise works; a 404 for the site root as well means there is no
  working vhost for that Host at all and the request is landing on the default
  one. Same status code, unrelated fixes. It now asks for both and names the
  combination.

- **A healthy account looked like a finding.** The domain-collision check
  counted vhost FILES, and every domain has a plain one and an `_SSL` one, so
  a perfectly normal account printed "vhost files naming serverscrub.com: 2".
  A number that reads as a problem and is not sends the reader after the wrong
  thing. It counts accounts now, and only flags more than one.

## [4.28.3] - 2026-11-02

### Added

- **`cdn-setup.sh --diagnose`**, for the one failure the script could report
  and not resolve: the sync published, `latest.json` is on disk with the right
  owner and mode, and the public URL still 404s. Its advice at that point was
  three things to go and check, which is what the operator already had.

  It now runs them. It asks **Apache directly**, with the Host header, on the
  port cPanel records -- bypassing whatever proxy is in front of it, which is
  the test that splits the problem in half. It walks the directory permissions
  from `/` down to the file, because a parent without `o+x` makes the file
  unreachable while an `ls` of the file itself looks perfect. It counts every
  vhost on the machine that claims the domain, since the one that wins may not
  be the one just published into. And it shows the `.htaccess` files in
  between.

### Fixed

- Three bugs in that diagnostic, found by running it rather than reading it:
  the `.htaccess` walk appended a path segment before testing, so
  `public_html/.htaccess` -- the likeliest culprit -- was the one file it never
  looked at; the connection probe printed `HTTP 000` **and** `no answer`,
  because curl prints its `-w` line and exits non-zero when it cannot connect,
  so both branches fired (the same shape as the `404000` fixed in 4.27.1); and
  a header was labelled `Server=` while printing the content type.

## [4.28.2] - 2026-11-02

### Fixed

- **The CDN sync could not take its own lock, and died before doing
  anything.** On the first live run:

      /home/serversc/bin/cdn-sync.sh: line 53: /tmp/sg-cdn-sync.lock: Permission denied

  A fixed name in `/tmp` belongs to whoever created it first. `cdn-sync.sh`
  runs as an unprivileged cPanel user on a machine full of other accounts, so
  if root -- or any of them -- got there first, this user cannot open it for
  writing, and the sync dies every ten minutes for ever having published
  nothing. The same name is also squattable as a symlink, and `curl -o`
  follows one that is already in place.

  The lock, the download staging directory and the `get.sh` comparison file
  all moved to `~/.serverscrub-cdn`, mode 700. Nothing of this script's is in
  `/tmp` any more.

- **`cdn-setup.sh` pins that directory in the cron line.** cron often runs
  with no `HOME`, so left to the fallback the cron run and the one-off run
  would lock different files -- and a lock two processes cannot both see is
  not a lock.

- **A failed setup said two contradictory things in one breath.** It printed
  "The sync did its job; something between that directory and the web has not"
  and then, four lines later, "latest.json is NOT in <docroot> -- the sync did
  not publish". It now checks which failure it is before suggesting a cause,
  and stops rather than sending anyone to `dig` and certificates when the sync
  never ran. Printing a diagnosis and its own contradiction underneath it is
  how the CDN 404 survived six releases; it does not get to happen in the
  script written to end that.

## [4.28.1] - 2026-11-02

### Fixed

- **CDN setup is a script now, not five commands in a release note.** Those
  commands hard-coded `/home/serversc/public_html/serverscrub/code`, which is
  the right docroot only if serverscrub.com is that account's MAIN domain. On
  an addon domain or a subdomain, `cdn-sync.sh` would publish into a directory
  no vhost serves, log "published", and exit 0 -- leaving the CDN at 404 and
  the operator holding a success message that said otherwise.

  `scripts/cdn-setup.sh` reads the docroot out of cPanel's own userdata and
  refuses to guess when it is not there; installs the 10-minute cron and reads
  it back; runs the first sync; and then fetches the public URL, and the build
  that URL's manifest names, before claiming anything is live. A manifest
  pointing at a zip that 404s is worse than a 404 manifest -- the updater
  announces an update and then fails to download it. `--check` re-runs the
  verification on its own and changes nothing.

## [4.28.0] - 2026-11-02

### Added

- **A scan log on the root side, which did not exist.** The WHM Scanner page
  showed the scan running at that instant and the threats it had found, and
  nothing whatever about any scan before it. "Did last night's sweep finish?"
  had no answer short of opening the database. There is now a Scanner logs
  table on that page, with a **Started by** column naming the account that
  asked, or Scheduled scan / WHM / Command line. Root is the one place the
  actual account name is both safe and useful to show.

### Fixed

- **A scan you had just started was missing from your own scan log.** The
  customer-facing table was rendered entirely out of `report.json`, which the
  privileged side rebuilds hourly. You could press "Scan my account", watch the
  Home card count files in real time, open Scanner logs — and find no row for
  the scan you were at that moment running, for up to an hour. The live job is
  now merged in from `scan-status.json`, matched by job id so it is updated in
  place rather than appearing twice once the rebuild catches up.

- **And the log now moves while the scan does.** It is a polled region like the
  Home card, so files and status climb without the reader pressing anything.
  Only the region actually on screen is fetched.

- **Scans started by anyone else reach your log within seconds too.** The
  resident watcher rebuilds the per-user reports when the set of running scans
  changes — at the edges of a scan, not every pass. A server-wide sweep of
  `/home` covers every account and belongs in every account's log; previously
  it took up to an hour to appear there.

- **A finished scan was grey.** The status colour was checked against
  `completed`, a status this product has never written; the status it writes is
  `done`. Every row looked equally unremarkable, including the good ones.

- **A running scan showed no elapsed time** in either log, because duration was
  measured against `finished_at`, which a running scan does not have. The one
  row anybody is watching was the one row with a dash in the Took column.

## [4.27.1] - 2026-11-02

### Fixed

- The CDN probe added in 4.26.2 printed `HTTP 404000`. `curl -f` exits
  non-zero on a 404, so the `|| echo 000` fallback fired as well and the two
  concatenated. It also printed "CDN will pick it up within ~10 min" directly
  under "CDN IS NOT SERVING ANYTHING" — saying both is how the 404 stayed
  invisible in the first place.

## [4.27.0] - 2026-11-02

### Added

- **Customer scans start in about five seconds, not "within a minute".** A
  cron is the wrong mechanism for something a person is sitting in front of: a
  minute is its floor, and whether it runs at all depends on a file in
  `/etc/cron.d` an administrator can tidy away — which is exactly what was
  found on a live server. `user-scans.php --watch` now runs as a systemd
  service (`serverscrub-scans`) and looks every five seconds. The cron entry
  remains for hosts without systemd and the scheduler remains as a floor under
  both; all three take the same lock, so running all three is harmless.

  The licence is checked on every pass rather than once at startup. Checking
  at startup meant an unlicensed box exited immediately and systemd restarted
  it every five seconds forever, and a licence renewed later was never
  noticed. The process recycles hourly rather than being trusted to run for
  weeks, handles `SIGTERM` so a stop cannot kill a pass half-way through, and
  survives a failed pass — an exiting watcher is the failure this whole
  mechanism exists to prevent.

- **The scan log says what started each scan.** Every row read "full" with no
  way to tell the nightly server sweep from the account owner's own request.
  Jobs now record their trigger — the account name, or the reserved markers
  `@schedule`, `@operator`, `@cli`. The `@` prefix cannot collide with a
  cPanel username, so a marker can never be mistaken for an account and an
  account cannot name itself `@schedule` to borrow its privileges.

  The raw name never reaches the page. A scan of `/home` appears in **every**
  customer's log, and the name on such a row is not theirs to see, so anything
  that is not this account is described by role: *Nightly scan*, *Your hosting
  provider*. Rows from before this was recorded show "—" rather than guessing
  "schedule", which would be wrong for every scan an operator started by hand.

### Fixed

- **A false alarm on the scan card.** It warned after five minutes that the
  scan "will not start on its own" — untrue on a server running the 15-minute
  floor, and shown for ten minutes out of every fifteen. There are three
  pickups with three different cadences, and one threshold cannot describe
  them. Under 90 seconds it promises seconds; up to twenty minutes it says
  requests are being picked up every fifteen and yours will start shortly;
  past twenty minutes — two whole scheduler cycles missed — it raises the
  alarm.

## [4.26.2] - 2026-11-02

### Fixed

- **The installer announced cron entries it had not verified.** A live server
  was found running a current build with **no `user-scans` line at all** in
  `/etc/cron.d/serverscrub`. Every customer who pressed "Scan my account" saw
  *Queued* and nothing else — for eight hours — because nothing was scheduled
  to pick the request up, and every install and update had printed success on
  its way past. `install.sh` now greps the file it just wrote for both
  entries, says plainly when one is missing, and checks that the PHP those
  lines reference is executable before 03:00 proves otherwise.

- **`update.sh` now repairs a missing cron entry instead of only reporting
  it.** An update that can see the line is absent and leaves it absent has
  told the operator about a problem it could have fixed. It backs the file up
  first, since an administrator may have edited it too, and is idempotent.

- **Releases never checked whether the CDN was serving anything.**
  `publish.sh` printed "CDN mirrors automatically" and stopped. The CDN had in
  fact never been populated under the account the domain moved to, so every
  `serverscrub.com` download URL returned 404 — release after release.
  Installs kept working because they fall back to the GitHub mirror, which is
  precisely why nobody noticed. It now fetches `latest.json` from the CDN,
  reports which version is live, and prints the one-time setup when there is
  nothing there.

- `publish.sh` and `scripts/cdn-trigger-watch.sh` still named the old hosting
  account (`srvacct`) after the move to `serverscrub.com`, so the "force a sync"
  instruction pointed at a path that does not exist.

## [4.26.1] - 2026-11-02

### Fixed

- **"Cancel does nothing."** It did work — the page deletes the request file,
  which it owns and can remove instantly — but the card went on saying
  *Queued* afterwards, and would have until the next hourly report. Queued was
  decided as `$requested || !empty($sr['pending'])`, and `$sr` comes out of
  `report.json`, which is rebuilt **hourly**. The card was reading an hour-old
  "pending" and putting the screen straight back the way it was. The fresh
  request file *was* read — two lines further down, and then not used for this.
  Queued is now decided from that file and nothing else.

- **A card that said a scan was fine and then that it was stuck**, in
  consecutive sentences: "It usually starts within a minute" followed by "the
  server has not checked for scan requests since 8h ago". The reassurance is
  now suppressed when the pickup is stale, and the warning leads: *Your scan
  has not started, and will not start on its own* — with what to do about it,
  and that it is the provider's side rather than the customer's.

- **A server whose minute cron is not running picked requests up never.**
  4.26.0 removed the scheduler's pickup to stop a double start. That was the
  wrong fix: it left the minute cron as the only route, so a cron file that
  never got written, a PHP path that moved, or a tidied `/etc/cron.d` meant
  nothing ever looked at a request. Reported from a live server whose pickup
  had not run for eight hours — the button worked, the card said *Queued*, and
  nothing was ever going to happen.

  The scheduler picks requests up again, every 15 minutes, as a floor under
  the minute cron. The double start is fixed properly instead: the lock moved
  into `UserScanRequest::process()`, so every caller shares one lock rather
  than each script holding its own, which excluded only other copies of
  itself. The fallback is unconditional and sits outside the task table — it
  is a customer waiting, not an operator's nightly job, and must not be
  pushed out by setting some schedule to weekly.

## [4.26.0] - 2026-11-02

### Added

- **Customers can watch their scan, and stop it.** Reported with a screenshot:
  press "Scan my account", and the card says *Queued* — and goes on saying it
  while the scan runs and finishes. There was no progress, no finish, and no
  way to cancel.

  It could not have shown anything else. The page is rendered from
  `report.json`, which is rebuilt hourly, so the card was displaying an answer
  from before the click. Three separate things were missing:

  - **Progress had nowhere to come from.** The page runs as the customer and
    the database is `0700 root` — deliberately, because a page every hosting
    customer can load must not reach the whole server's security data. So the
    privileged side now publishes the one job they are entitled to see into
    their own home, as `~/.serverscrub/scan-status.json`, written every batch
    by the scan worker and on every way a scan can end (done, error, cancelled,
    skipped, and interrupted when a worker dies). A file in their own home is
    the only channel that does not widen anything.

  - **Cancelling is a root action.** The button cannot perform it. A request
    not yet picked up is cancelled by deleting it, which the page does itself —
    instant, and the common case. A scan already running belongs to a root
    process, so the page leaves the ask and the privileged side checks it
    against the job row before acting. The test is `requested_by`, not the scan
    path: a customer may stop the scan they started and nothing else — not the
    scheduled sweep, not an operator's scan, not another customer's, all of
    which read their files too.

  - **The page never re-read itself.** The card now states whether anything is
    moving, and a small poller re-fetches just that card every five seconds
    while it is. It stops when the card says to, pauses in a background tab,
    and holds one timer. Every control remains a real form submit, so the page
    is still correct with scripting off — it just stops moving on its own.

  The card now distinguishes queued, scanning (with files checked, threats so
  far and elapsed time), stopping, clean, threats found, cancelled, not
  started, and stopped-responding. All nine states were rendered and read back.

### Changed

- **The scheduler no longer picks up scan requests.** `user-scans.php` has
  owned that since 4.25.0, every minute. While both did it there were two
  processes holding two different locks reading the same request file, so one
  request could be started twice — the second refused by `scan_max_concurrent`
  and logged as a failure nobody could explain.

- `UserReport`'s safe-write path is now `writeInHome()`, shared by the report
  and the live status. It is the only genuinely dangerous code in that class —
  root writing into a directory a hostile user can rearrange between one call
  and the next — and a second copy of those checks would have been the one to
  fall behind.

## [4.25.1] - 2026-10-31

### Changed

- **A scan a customer asks for no longer waits for JetBackup or rsync.** The
  backup gate was written for the scheduled server-wide sweep, where standing
  down is obviously right: nothing is waiting on it, and walking all of `/home`
  competes with rsync for exactly the same disks. A cPanel customer pressing
  "Scan my account" is the opposite case on both counts — someone is sitting in
  front of the page, and the work is one home directory.

  Two gates had to give way, not one. `Scanner::startScan()` refused outright
  while a backup was running, and the worker called `waitOutBackup()` between
  every batch — so a backup starting *after* the scan began parked it for up to
  four hours (`scan_backup_max_wait`) and then abandoned the rest of it.
  Waiving only the first would have been the worse bug of the two: the scan
  starts, the page says "running", and then it silently stalls.

  The waiver is recorded on the job row (`scan_jobs.ignore_backup`) rather than
  decided by the caller, because the worker is a separate process and by the
  time it re-checks, that row is all it knows about the scan. The lookup sits
  behind the "is a backup even running" test, so an idle server pays nothing
  per batch. The decision is logged — "did this scan run during the backup
  window" is exactly what gets asked after a slow night.

  Unchanged: the scheduled sweep, the operator UI and the CLI all still stand
  down for a backup, and `scan_max_concurrent` still bounds everything, so
  removing this wait did not uncap ClamAV.

## [4.25.0] - 2026-10-31

### Changed

- **Customer scans start within a minute, and the limit is two per twelve
  hours.** Three separate things used to make a customer wait, and only one of
  them was the actual limit:

  - a **cooldown** between scans, which forced an even spacing nobody asked
    for — somebody who scanned, found something, cleaned it and wanted to
    confirm was made to wait the full gap;
  - a **per-tick cap**, which queued accounts behind each other and reported
    "2 accounts ahead of you";
  - the **15-minute scheduler**, which meant pressing the button and watching
    nothing happen for a quarter of an hour — long enough to press it again
    and then open a ticket.

  The cooldown and the cap are gone. The allowance is now a rolling window:
  **two scans per twelve hours per account** (`user_scan_per_window`,
  `user_scan_window_hours`). A new cron, `backend/cron/user-scans.php`, picks
  requests up **every minute** and does nothing else.

  Removing our cap did not uncap ClamAV. `Scanner::startScan()` already
  enforces `scan_max_concurrent` and refuses while a backup is running, so a
  minute interval cannot pile work onto a busy server — the worst a flood of
  requests can do is get refused quickly, with the reason recorded. Requests
  are still served oldest first, because the scanner can still refuse and the
  account that has waited longest should get the slot when one frees.

  The window is stored as a **list of start times**, not a counter, so the
  page can say when the next scan becomes available. The wait is measured from
  the **oldest** start in the window — measuring from the newest would hold an
  account out for a further twelve hours after its second scan. A timestamp in
  the future is discarded: it would never expire, and would lock the account
  out permanently the first time a clock moved.

  The page now says what is left — "You have 1 of 2 scans left for the next 12
  hours" — rather than only refusing when the allowance is spent.

- **The page says so when the pickup has stalled.** "It usually starts within a
  minute" is a promise, and if that cron is not running it is a lie the
  customer cannot see through. If the server has not checked for requests in
  over five minutes, the page says so and suggests raising it with their host.

## [4.24.1] - 2026-10-31

### Fixed

- **The cPanel user page used invented branding.** Its header carried a
  hand-drawn SVG shield that resembled the product's logo without being it,
  and a palette (`#1976b6`, `#1d7a46`) chosen rather than taken from the
  artwork.

  The palette is now the logo's, measured rather than picked. Counting pixels
  by hue family in `frontend/images/logo.png` gives:

  | | |
  |---|---|
  | green — the word "Scrub" and the swoosh | `#00b03c`, 10,948 px |
  | navy — the shield body | `#001a3d`, 21,096 px |
  | blue — the shield highlight | `#0090f0` |

  A brand colour is not a judgement call when the logo is sitting there to be
  measured. The header now uses the real shield icon the installer already
  places beside the page, with "Server" in navy and "Scrub" in green, matching
  the logo's own treatment.

  The marketing site is repalleted to match: navy footer and code blocks, the
  logo's green on primary actions, and the real artwork shipped in place of
  the drawn one.

  One thing worth recording about the site header: the full lockup is 480x304
  with its wordmark filling the lower half, so at a 38px header height it
  rendered "ServerScrub" about six pixels tall and read as a smudge. The
  header uses the **shield mark** with the words set in type; the full lockup
  is kept for the footer, where it has the width to be legible.

## [4.24.0] - 2026-10-31

### Added

- **The cPanel user page is now a panel, not a report.** It has a branded
  header and tabs, in the shape a cPanel customer already recognises from
  cPGuard: **Home**, **Virus scanner** (with a dropdown for *Manual scan* and
  *Scanner logs*), **CMS threats**, **WAF**, **Attacks** and **File changes**.

  Home leads with thirty-day counters — threats found, attacks blocked, CMS
  issues, and how many threats are still active — then the scan button and the
  ten most recent findings.

  The tabs are **server-side**. The page already runs PHP and already renders
  the panels, so each tab is a plain link to `?tab=<name>`: it survives a
  reload, a bookmark and the back button, and works with scripting off. There
  is no JavaScript on the page at all. Links are relative so cPanel's
  `/cpsessNNN/` session prefix is preserved, and the tab name is whitelisted
  before it picks a branch. The Virus scanner dropdown opens on hover *and* on
  keyboard focus, and its parent is itself a link to the scanner — so on a
  touch device, where there is no hover, the menu is a shortcut rather than the
  only way in.

- **Three new per-account data sets in the report.** The page can only show
  what the privileged side puts in its report, so `UserReport` now also
  collects:

  - **WAF events** for this account's domains
  - **Attacks** recorded against those domains
  - **Scan history** for this account, for the Scanner logs tab
  - **Thirty-day counters** for the dashboard tiles

  A WAF event is keyed on a **host**, which is the only thing that ties one to
  a customer, so `UserReport::domainsFor()` reads the account's own cPanel file
  (`DNS=` and `DNS1..n`). Every value is validated as a hostname before it goes
  near SQL or a page, because that file is written by cPanel rather than by us
  — traversal, wildcards, spaces and overlong names are all rejected.

  An account with **no** domains runs no query at all rather than one with an
  empty `IN` clause: `host IN ()` is a syntax error, and `IN (NULL)` silently
  matches nothing while looking like it worked.

  The Attacks tab states plainly that it shows only events naming this
  account's own domains, rather than implying the customer is being shown the
  whole server. Nothing on the page reaches the server-wide database — it still
  reads exactly one file, in the customer's own home.

## [4.23.1] - 2026-10-31

### Fixed

- **The updater corrupted itself mid-run.** Updating to 4.23.0 applied every
  file and then died:

  ```
  ✔  Updated: update.sh
  /usr/local/serverscrub/update.sh: line 642: ater: command not found
  ⚠  Update failed — rolling back to v4.22.5
  ```

  `ater` appears in no file in this repository. `update.sh` is in
  `UPDATE_FILES`, so the updater copies the new version over **itself** while
  bash is still reading it. Bash does not read a script in one go: it reads
  incrementally and remembers a byte **offset**. Replace the file underneath it
  and execution resumes at that offset in different content — landing mid-word
  and running the tail of one as a command.

  This has been in the updater for its whole life. It only fires when a release
  changes the length of `update.sh` enough to move the offset somewhere
  harmful, so every previous update survived on luck. 4.23.0 added ten lines
  for the legacy download channel and moved it.

  `update.sh` now re-execs from a private copy under `/tmp` before doing any
  work, so the file bash is reading is never the file being overwritten. The
  copy is unlinked immediately — the descriptor keeps it alive, so an
  interrupted run leaves nothing behind. Only the **installed** copy re-execs:
  `upgrade.sh` already runs a fetched updater out of `/tmp`, which is why it
  was never affected. A server that cannot stage a temp copy still updates
  rather than refusing outright.

  **If you are on 4.22.5 or earlier, update with `upgrade.sh`, not
  `update.sh`** — the copy of `update.sh` already on disk still has the bug,
  and it is the running script that matters. `upgrade.sh` fetches the current
  updater into `/tmp` and runs it from there:

  ```
  bash /usr/local/serverscrub/upgrade.sh --yes
  ```

  After that, every future update is safe either way.

- **Three copy errors during every update.** `install.sh --register-only` runs
  from the install directory, so `cp "${SCRIPT_DIR}/install.sh"
  "$INSTALL_DIR/"` and its two siblings were copying each file onto itself and
  printing `cp: ... are the same file` to stderr. Harmless — this script sets
  `pipefail` but not `errexit`, so it carried on — but printing three copy
  errors during every update is how an operator learns to ignore an updater's
  output. The copies are now skipped when the source and destination are the
  same directory, and it says so.

## [4.23.0] - 2026-10-31

### Changed

- **Downloads moved to serverscrub.com.** The product has its own domain and
  cPanel account, so the release channel moved from
  `https://defender.example-prod.net/serverscrub/code` to
  `https://serverscrub.com/serverscrub/code`. The path is unchanged — only the
  host — so published URLs keep the same shape.

  Updated across the installer (`get.sh`), the updater (`update.sh`,
  `upgrade.sh`), the update checker, the build and publish scripts, the CDN
  sync script, the webhook, the install docs and the tests. The CDN-side paths
  moved with the account: `/home/srvacct/...` became `/home/serversc/...`, and
  the sync script's docroot is now `/home/serversc/public_html/serverscrub/code`
  — the new account serves the domain from `public_html` directly rather than
  from a per-domain folder.

  **The old host is kept as a channel, tried after the new one.** The risk in
  a move like this is not the new URL, it is the servers already running: each
  has the old host baked into the `update.sh` on its disk and only learns the
  new one by taking an update. That direction is covered by the old host
  continuing to serve. The legacy channel covers the other direction — a
  server that *has* taken this update, on a day the new host is not yet
  reachable, still has somewhere to go. It can be removed once no installation
  predates the move.

  The changelog still records the old host in entries where releases genuinely
  used it. Rewriting those to match a later move would make the record lie.

## [4.22.5] - 2026-10-30

### Fixed

- **A queued scan looked like nothing had happened.** The page said "Your scan
  is waiting to run. Scans are started a few at a time." — which tells a
  customer nothing they can act on and nothing that distinguishes a working
  queue from a broken one. A feature that was behaving correctly produced "is
  this thing on?"

  Every reason for a wait lives on the privileged side: the per-tick cap, the
  cooldown, the backup that refused the scan. The page had none of it, so the
  privileged side now records the reason and the page explains it:

  - `There are 2 accounts ahead of you in the queue. The server starts 1 scan
    each time it checks, so that other customers' sites stay fast while scans
    run.`
  - `The server could not start it yet: A backup is running (jetbackup5d).
    It will start automatically once that clears — you do not need to ask
    again.`
  - `This account has been scanned recently, so this request is held until the
    next one is allowed.`

  Each now also carries **when the request was made** and **when the server
  last checked**, so a wait has a shape rather than being open-ended, and a
  plain "Nothing is wrong — the server picks up requests on a schedule"
  fallback for when there is no recorded reason, because silence reads as
  failure.

  The request time is read from the customer's **own request file** rather
  than the report. The report is rewritten only when the scheduler runs, so
  somebody who clicked and reloaded was told nothing had been requested. A
  recorded reason older than the current request is ignored, or a customer
  would be shown why their *previous* scan waited.

## [4.22.4] - 2026-10-30

### Fixed

- **No icon beside the cPanel menu entry.** The installer copied the WHM
  artwork — **256x256 and 87KB**. `install_plugin` accepted it, placed it
  correctly in `assets/application_icons/serverscrub.png`, reported "Plugin
  installed ok", and Jupiter drew nothing.

  Every icon Jupiter renders from that directory is **48x48** (cPGuard's is
  48x48 and 967 bytes). An oversized one is silently ignored rather than
  scaled, and nothing anywhere reports a problem — the file is present, the
  registration is valid, and the icon simply does not appear.

  A 48x48 copy now ships beside the page at `cpanel/serverscrub/serverscrub.png`
  and the installer prefers it, falling back to the WHM artwork if it is
  missing so a absent asset costs an icon rather than the whole registration.
  WHM keeps the large version: it serves the file directly from
  `addon_plugins` and is not size-constrained. Same artwork, two sizes, because
  the two panels resolve icons by completely different mechanisms.

- **The plugin page ignored cPanel's theme.** It carried its own
  `prefers-color-scheme: dark` block, so a customer whose operating system
  asked for dark got a dark panel inside cPanel's light one. A plugin does not
  get a vote on the control panel's theme. That block is gone, the page
  inherits cPanel's font rather than setting its own, and the remaining
  palette is taken from Jupiter's panels and buttons — so if cPanel gains a
  dark mode this page follows it for free.

## [4.22.3] - 2026-10-30

### Fixed

- **The cPanel plugin threw the customer out of cPanel.** Clicking the Security
  entry replaced the control panel with a bare page — no left-hand menu, no
  navigation, no way back except the browser's Back button. A plugin that
  takes the customer out of the panel does not look like part of it.

  The page emitted a complete HTML document of its own. It now renders through
  cPanel's LiveAPI (`$cpanel->header()` / `->footer()`), inside the normal
  frame, and is named `index.live.php` to match the convention cPGuard uses on
  the same server. The standalone document is kept as a fallback for when the
  LiveAPI class cannot be loaded — rendering without chrome beats rendering
  nothing.

  All of the page's CSS is now scoped to a `.sscrub` container. It previously
  defined its variables on `:root` and styled `body` and `*` directly, which
  was harmless in a document of its own and reaches cPanel's own markup inside
  the frame: `--bg`, `--fg` and `--line` are generic enough to collide with the
  theme's, and a bare `*` would reset `box-sizing` for the whole control panel.
  The container takes no background and inherits its colour, so it sits on
  whatever cPanel is using instead of painting a different shade in the middle
  of it.

  An upgraded server still has the old `index.php` beside the new file, and it
  would serve the old standalone page to anyone reaching that path directly.
  Registration now removes it.

## [4.22.2] - 2026-10-30

### Fixed

- **No icon appeared in cPanel's Security section.** Everything was installed
  — plugin directory, icon, `install.json`, dynamicui conf, AppConfig, all
  present — and cPanel drew nothing. No error anywhere, which is what made it
  expensive: every check said the plugin was registered.

  The dynamicui conf was written as `key=value` lines. cPanel's parser wants
  **one line of comma-separated `key=>value` pairs**, Perl-hash style, so the
  file was read and silently discarded. cPGuard sits in the same Security
  group on the same cPanel, and its conf is the single-line form — that is
  where the correct shape was taken from.

  Two other things were wrong in the same file. The `url` was absolute
  (`/frontend/<theme>/serverscrub/index.php`); it has to be **relative** to the
  theme directory. And the entry now carries the `type`, `subtype`, `width`
  and `height` keys that cPGuard's does, without which the item has no icon to
  draw.

  There is deliberately **no `feature=>` key**: gating is what hid this entry
  from every account whose feature list belongs to a reseller rather than the
  default, which on a reseller box is most accounts.

- **cpsrvd was restarted only when registration failed.** `register_appconfig`
  restarts cpsrvd for the AppConfig it just registered and knows nothing about
  the dynamicui conf, which is theme data cached separately — and that restart
  is what makes the menu entry appear. So on every install where everything
  else went right, the icon did not show up. It is now restarted
  unconditionally, and says so when the script is missing instead of silently
  not restarting.

  Two existing tests asserted the old `group=security` spelling. They were
  encoding the bug: the assertion passed while no icon ever appeared.

## [4.22.1] - 2026-10-30

### Security

- **A reseller's WHM API token granted root inside this product.** The WHM
  plugin is registered `acls=any`, so every reseller on the server can open
  it. Signing in with a password correctly gave a reseller the `user` role and
  settings were refused. Signing in with a **WHM API token** gave them `root`
  — the top of the hierarchy — because `validateWhmToken()` only asks WHM
  whether the token works at all, and the endpoint it calls,
  `/json-api/version`, answers for every WHM account including resellers.

  So two routes into one panel disagreed about who you are, and the token
  route was the generous one. A reseller could change server-wide settings:
  scan paths, quarantine behaviour, `user_scan_max_per_run`, anything.

  Both cPanel branches now decide the role from the username, by the same
  rule. `validateWhmToken()` says plainly at the function that it establishes
  identity and nothing else, because the next caller will otherwise read its
  `true` as "this is an administrator" exactly as the last one did.

### Added

- **`Auth::deny()` can be tested.** It exits, which is right in production and
  meant the refusal path was untestable — a test asserting "a reseller is
  denied" cannot assert anything after the process has gone. Under `SG_TEST`
  it now throws instead. That constant is defined only by `tests/bootstrap.php`
  and `tests/` is excluded from the release zip, so the seam cannot exist on a
  server.

## [4.22.0] - 2026-10-30

### Added

- **cPanel users can scan their own account.** The per-account plugin already
  appeared in cPanel's Security section for every user and showed the findings
  from the last server scan, but it was read-only — it ended by telling the
  customer to email their host. It now has a **Scan my account** button, which
  is what cPGuard offered and what customers actually want.

  The page runs as the customer and must never reach the database (0700 root)
  or the API (admin role). `UserReport` already solved the outbound direction
  by having root write a report into the customer's own home; this is the same
  boundary in reverse. The button writes a small request file into that same
  directory, and the privileged side picks it up on its next tick.

  **Nothing in that file is trusted.** The path to scan is derived from the
  account's passwd entry, as root — never read from the request. A request
  naming `/root` would otherwise be a request to scan `/root`. The file is
  refused if it is a symlink, if it is not owned by the account it claims to
  come from, if it exceeds 4 KB, or if its timestamp is in the future or more
  than a day old. It is written aside and renamed into place, so the
  privileged side never reads a half-written file and discards the request as
  malformed.

  **Both limits are enforced as root, not in the page.** One scan per account
  per cooldown window (default 6 hours, `user_scan_cooldown_hours`) and at most
  a fixed number started per tick server-wide (default 1,
  `user_scan_max_per_run`, hard-capped at 10). A button every customer can
  press that starts a ClamAV run is a denial-of-service feature unless it is
  bounded — this product runs on an 8-core server whose recurring problem is
  load. A customer who edits their own request file gains nothing, because
  this side decides.

  Pending requests are served **oldest first**: directory order would let an
  account early in the alphabet starve one late in it every time the cap bites.
  A request that is declined for cooldown is **kept**, not discarded, so the
  customer's click does not vanish silently and leave them clicking again. The
  existing refusal to scan while a backup is running applies here too, so a
  customer cannot start a scan that competes with JetBackup for the same disks.

  The whole integration remains cPanel-only, gated on `/usr/local/cpanel`
  existing, and the page still reaches nothing but the one file in its own
  home. Operators can switch the feature off entirely with
  `user_scan_enabled=0`.

## [4.21.5] - 2026-10-30

### Fixed

- **Googlebot was blocked.** On a live server this product put
  `66.249.73.8` into `csf.deny`. Nothing stopped it: Bot Shield has a good-bot
  check, but it matches on the **user agent** and exists only in Bot Shield —
  HttpFlood and BruteForce had no concept of a good bot at all, so a crawler
  working through a site with dead links tripped the not-found threshold and
  was blocked outright.

  The cost is asymmetric, which is why this now sits ahead of the attacker
  case: a blocked crawler drops a customer's pages out of the search index,
  which they discover weeks later as unexplained lost traffic. A crawler we
  decline to block costs a few requests.

  Verification is by **address**, never by user agent — anyone can send
  `Googlebot`, and scrapers do precisely because so many products allow-list
  on that string. Published crawler ranges are checked first, then
  forward-confirmed reverse DNS, the method Google and Bing both document: the
  rDNS name must end in the operator's domain *on a dot boundary*, and a
  forward lookup of that name must return the same address. Whoever owns an
  address owns its PTR, so the forward check is what makes it the operator's
  claim about its own name rather than an attacker's claim about someone
  else's.

  Like the proxy guard, the check lives in `Firewall::blockIP()` — the one
  gate every block passes through — rather than in each detector. A check only
  Bot Shield performed is exactly what let this through.

  Google Cloud addresses are deliberately **not** covered: a rented VM is not
  a crawler, and treating Google's whole address space as untouchable would
  hand an allow list to anyone who can start an instance for an hour.

  Every DNS lookup on this path is bounded (`+time=2 +tries=1`) and there is
  no fallback to PHP's resolver, which cannot be given a timeout. On a loaded
  server DNS is the first thing to go slow, so an unbounded call would stall
  the response to an attack exactly when the attack is what made it slow.

## [4.21.4] - 2026-10-28

### Fixed

- **Blocked Bots said "bot" on every row.** The Type column was useless: it
  showed the same word for a SQL injection tool, an SEO crawler and a
  WordPress exploit attempt, which warrant completely different reactions.

  The cause was not a missing feature. `threat_type` has been recorded since
  the first version, and the panel already fell back to it — the grouped query
  simply never selected the column, so the fallback fired on every row. It is
  selected now, and each row carries a one-line description saying what the
  bot was doing and which tool it was, with the full user agent on hover:

  - `Scanning for known vulnerabilities (sqlmap)`
  - `Crawling the site for its own index (AhrefsBot)`
  - `Attacking WordPress login or XML-RPC (a Python script)`

  Rows from before the type was recorded read `Automated client`, and an empty
  user agent is called out as such — an ordinary browser always sends one, so
  its absence is itself the finding.

- **Recent Bot Events labelled anything unclassified as a scanner.** The badge
  defaulted to the literal string `scanner` when no type was stored, so an
  unrecognised client was reported as an attack. Both tables now say
  `unclassified` and mean it.

- **Bot Shield blocked around the firewall gate.** It shelled out to `csf -d`
  itself, so it bypassed every check `Firewall::blockIP()` performs —
  including the proxy guard added yesterday, which meant Bot Shield could
  still put a Cloudflare edge into `csf.deny` after that guard shipped. It now
  goes through the gate, and asks the firewall *before* writing the event
  rather than after, so a refused block is never recorded as a block.

## [4.21.3] - 2026-10-28

### Fixed

- **Cloudflare edge addresses were being blocked.** Two of them were sitting in
  `/etc/csf/csf.deny` on a live server with our name on them. A site behind a
  CDN logs the *edge* as its client, because the visitor's address only ever
  arrives in a header — so a few hundred failed logins arriving through one
  edge looked like one attacker, crossed the threshold, and got the proxy
  blocked.

  That is wrong twice over. The attacker returns through another of thousands
  of edges, so the block achieves nothing; and every genuine visitor routed
  through that edge is dropped, invisibly, because those requests never reach
  the server to be logged.

  Blocking now goes through a guard in `Firewall::blockIP()` — the one gate
  every block in the product passes through, rather than a check each detector
  has to remember. A proxy address is refused with the provider named and the
  remedy stated, and HTTP log parsing now reads the originating client out of
  the line when the proxy recorded one, so the attacker is counted instead of
  the edge. An explicit `force` still allows an operator who means it.

  The forwarded address is matched on *shape* — a quoted field that is entirely
  a list of IP addresses — rather than on field position, so it works across
  log formats and can never hand back the user agent.

- **The scheduler had no lock, and was running twice.** 49 of 141 addresses in
  that same `csf.deny` had been written **twice**, the pairs 0–1 seconds apart,
  always on a quarter hour — one cron tick overlapping the next. A run that
  takes longer than fifteen minutes is still going when the following one
  starts, and then both parse the auth logs, both read the mail queue and both
  block the same offenders.

  The duplicate deny lines were only the visible part: on a busy server — which
  is exactly when a run overruns — the product was doing all of its work twice,
  and the overlap grew the busier the box got. `scan.php` has guarded itself
  since 3.x; the entry point that runs everything else never did. It now takes
  a non-blocking exclusive lock and stands aside, while `--status` and
  `--dry-run` deliberately take no lock.

- **A refusal from the proxy guard is no longer overwritten by CSF.** Those two
  Cloudflare addresses were already in `csf.deny`, so the brute-force panel
  would have reported "already in csf.deny" and buried the only reason an
  operator can act on.

## [4.21.2] - 2026-10-27

### Fixed

- **The Firewall page was manufacturing its own rules.** A live server had
  **343,000** firewall rules in a table the operator had added about a dozen
  entries to. The schema seeds ten default rules with `INSERT OR IGNORE`, and
  `firewall_rules` carried no UNIQUE constraint for `OR IGNORE` to conflict
  against — so all ten were appended again on *every database open*, which is
  every API request. Roughly 34,000 page loads is all it takes to reach six
  figures. The development machine here had 5,064 copies of each.

  The rule identity now has a unique index, so `OR IGNORE` has something to
  ignore, and an upgrade collapses what has already piled up, keeping the
  earliest row of each set. `port`, `source_ip` and `dest_ip` are nullable and
  SQLite treats NULLs as distinct, so the index is on `COALESCE`'d expressions
  — a plain one would have let `BLOCK_NULL_PACKETS` keep duplicating.

  Adding a rule that already exists is now reported as a duplicate and hands
  back the existing rule, rather than raising a constraint error.

- **The Firewall page loaded every rule at once.** Independently of the count
  above, the rules table rendered the entire table into one `innerHTML`
  assignment. That is not slow, it is fatal: the tab stops responding long
  before the request finishes, so the page "takes forever to load" with no clue
  why. The table is now paged at **100 rules a page**, each page fetched on
  request, with the product's spinner while one is in flight — a table that
  simply sits there is indistinguishable from one that has broken, which is
  exactly how 343,000 rules presented itself.

  A per-page selector offers **100 / 250 / 500** and is remembered for the
  browser session, and a search box covers name, port, protocol and source or
  destination address, because paging to rule 200,000 is not a way to find it.

## [4.21.1] - 2026-10-27

### Added

- **Pagination on Blocked Bots and Recent Bot Events.** 50 per page by default,
  with a per-page selector offering **50 / 100 / 200 / 500** that is remembered
  for the browser session.

  Each page carries its own total, so the tables now say *"Showing 51–100 of
  137"* instead of filling with rows and leaving you to guess. Changing the
  page size resets both tables to the first page — page 3 of 50 is not page 3
  of 500, and landing past the end would show an empty table.

  The size lives in `sessionStorage`: a reading preference, not server
  configuration. Every read and write is wrapped, because `sessionStorage`
  throws in a private window and returns nothing with site data blocked —
  neither of which should break a table.

### Fixed

- **Recent Bot Events silently showed 50 of however many there were.** The
  route returned up to 100 rows and the renderer then did `events.slice(0, 50)`
  on top. A server with thousands of events displayed fifty and said nothing.
  A table that shows part of the data without saying so invites exactly the
  wrong conclusion — that there is nothing more to see.

- **The blocked-address total counts addresses, not events.** That query groups
  by IP, so counting rows would have reported 137 where there were 7 addresses
  and offered pages that do not exist.

- **Log-derived text is now escaped.** Both tables interpolated `user_agent`,
  `uri` and `ip_address` straight into HTML and into a `title` attribute. Those
  come from web logs, so the user-agent is whatever a stranger chose to send —
  a request with `<img src=x onerror=…>` as its UA would have put that into the
  page. Verified with exactly that payload: it renders as text.

- The Unblock button no longer interpolates an address into its `onclick`; it
  passes the row index, like every other action in the product.

## [4.21.0] - 2026-10-27

### Added

- **HTTP flood and scanner detection**, on the Bot Shield page, running every
  scheduler tick.

  Built after a live incident: one address took all eight cores of a server to
  **load 22 with 1.2% idle**, and this product reported nothing.
  `185.177.72.49` sent 1,963 of 2,000 requests on a single vhost, brute-forcing
  filenames across *every* site on the box — `/.env`, `/.git/config`,
  `/settings.py`, `~/.aws/credentials`.

  Every request was a **404**. No failed logins, no malware on disk, no error
  spike — nothing any existing check watches. But WordPress serves 404s in PHP,
  so each miss was a full framework boot plus database queries.

  **Why Bot Shield missed it**, both reasons now fixed here:
  1. it reads `/var/log/nginx/access.log`, which on a cPanel box carries almost
     nothing — per-vhost traffic goes to `/var/log/nginx/domains/*`
  2. it classifies by **user-agent**, and the attack had no distinctive one

  So this keys on shape instead:

  | shape | catches |
  |---|---|
  | **404 storm** — one address, many misses, several sites | secret-hunting scanners |
  | **Endpoint flood** — many addresses, one costly path | `/xmlrpc.php`, `/wp-login.php` |
  | **Rate** — one address far above the rest | brute hammering |

  The endpoint detector exists because in the same incident ten addresses sent
  509 requests to `/xmlrpc.php` while **no single one** was busy enough to trip
  a per-address rate rule.

### Safety

An automatic blocker that locks the administrator out of the server it is
defending has done more damage than the attack. Three rails, all tested:

- the **Brute Force allow list** governs both modules, so there is one list
- **this server's own addresses**, read from the interfaces
- **any address that has reached the panel** in the last 24 hours, recorded on
  every authenticated request. On the day this was built the operator's own
  address appeared in the logs with 261 requests — inside some thresholds.

Loopback and private ranges are never candidates. Thresholds are clamped, and
the panel re-reads them from the server after saving so it cannot display a
value the detector is not using. **Monitor-only** is available and reports what
it *would* block.

Bounded throughout — at most 25 logs, 4,000 lines and 4 MB each, tailed never
read whole. `/var/log/nginx/domains` was 5.4 GB on the server this was written
for. Logs are chosen by **last write, not size**: during the incident, sorting
by size picked files eleven days stale while the live attack sat in a smaller
one.

A refused block records the firewall's own reason, is logged at error level,
and is surfaced in the UI.

## [4.20.1] - 2026-10-27

### Fixed

- **The Mail Queue filter did nothing.** Type `accti`, press Search, get
  *"57 of 57 matching"*.

  Text was only honoured when a **Field** had also been chosen, and the default
  Field was *"— no text search —"*. So the obvious action — type a word, press
  Search — matched everything and reported a number that looked like a result.
  A filter that ignores what you typed is worse than no filter: it answers a
  question you did not ask and looks like it worked.

  The default is now **Sender, recipient or ID**, all of which are already in
  the snapshot and cost nothing extra. Text with no field selected searches
  those rather than being discarded. Subject stays an explicit choice and is
  labelled *"slower — reads each message"*, because it is a file read per
  message.

### Removed

- **The queue inside Spam Monitor, and its filter.** It duplicated the Mail
  Queue section with fewer capabilities, and the weaker of the two was the one
  an operator met first. Finding a message among thousands is now one job in
  one place.

  The QUEUE and FROZEN cards still work — they cross to Mail Queue, carrying
  the frozen filter with them. `reloadMailQueue()`, `openMailQueue()`,
  `showAllQueue()`, `toggleAllQueue()`, `deliverSelectedQueue()` and
  `deleteSelectedQueue()` are deleted rather than left orphaned.

### Changed

- Spam Monitor's tabs are now **Findings · Settings · Logs**. With the queue
  gone, "Mail view" held only the findings card, so the tab is named after what
  is actually on it.

## [4.20.0] - 2026-10-27

### Added

- **Mail Queue, as its own section.** Spam Monitor answers *"who is sending too
  much, from which script"*. This answers *"find me that one message among nine
  thousand and tell me whether it goes out"*. Two different jobs; bolting one
  onto the other gave a tab where neither was answered properly.

  - **Inbound / outbound split**, decided by whether the recipient domain is in
    `/etc/localdomains`. On a cPanel box that one distinction separates *"my
    customers' mail is stuck"* from *"we are relaying spam"*. When
    `/etc/localdomains` cannot be read the page says so rather than guessing.
  - **Search** on sender, recipient, subject or message id, with
    *contains / begins with / ends with / equals* and a **NOT** toggle, plus
    filters for direction, state (normal, frozen, bounces) and age.
  - **Cached snapshot.** `exim -bp` on a large queue is expensive, and a UI
    that re-runs it for every search and page is unusable exactly when the
    queue is big enough to need searching. Refining a filter or paging reads
    the snapshot; **Rebuild snapshot** forces a fresh one.
  - **Delivery log per message** via `exigrep`, under a timeout — it scans the
    whole of `exim_mainlog`, which on a busy server is hundreds of megabytes.
    An empty result after a timeout is reported as *"may have been missed
    rather than absent"*, because those are not the same thing.
  - Deliver and Delete reuse Spam Monitor's existing implementations rather
    than duplicating the id validation, the caps, and the *did it actually
    leave the queue* check. Two copies of a destructive path is one too many.

- **Already-delivered recipients are marked.** `exim -bp` prefixes them with
  `D`, meaning the message is still queued only for the *others*. Listing them
  as pending told the operator the opposite of the truth. This also corrects
  the Spam Monitor queue listing.

### Note on prior art

Modelled on **ConfigServer Mail Queue**, now discontinued. cmq is **GPL-3.0**
(Copyright 2006–2025 Jonathan Michaelson) and ServerScrub is not GPL, so **no
code from it is used**. What is reused is knowledge that is not anyone's to
own: which `exim` command does what, and which questions an operator actually
needs to ask of a queue.

## [4.19.0] - 2026-10-26

### Added

- **Subjects in the queue listing.** `exim -bp` does not report one, so the
  listing was a wall of message ids and addresses with no way to tell a receipt
  from a relay at a glance — which is most of why ConfigServer Mail Manage was
  pleasant to use.

  Read from the spool header file **directly**, never by forking `exim -Mvh`
  per message: on a 93,000-message queue that is the difference between 200
  file reads and 200 forks. Bounded three ways — at most 250 header files per
  listing, each read capped at 64 KB, and only for messages already selected
  for display. `split_spool_directory` is handled (the subdirectory is the
  sixth character of the message id), and RFC 2047 encoded subjects are
  decoded.

### Fixed

- **Mail view had no mail in it.** The queue card hid itself until somebody
  clicked the QUEUE stat card, so the tab looked empty — and because the card
  declared no hidden state, a tab switch revealed it with nothing loaded,
  leaving a permanent *"Loading…"*. The queue is now simply what the Mail view
  tab **is**, and the page loader fetches it.

  Cards that genuinely do hide themselves (findings, delivery problems) now
  declare `data-mg-hidden="1"` in the markup, so an unset flag can never again
  be read as "show it".

- **"Senders, last 24 hours" moved to Logs.** It is history, not live mail.

- **The queue's "Close" button emptied the tab.** With the queue as the tab's
  only content, hiding it left a blank page. Replaced with **Show all**, which
  clears the filter — what an operator actually wants from a button beside a
  search box.

### Note

The queue filter matches sender and recipient, not subject: filtering happens
before the spool headers are read, and reading every header in a large queue to
support it would cost far more than the feature is worth. The search box says
so rather than implying otherwise.

## [4.18.0] - 2026-10-26

### Added

- **Message view.** A **View** button on every queued message opens sender,
  recipients, subject, date, the sending script, every attachment, and the
  **first 1,000 characters** of the body.

  This module read headers and never bodies on purpose — *"the body is a
  customer's private mail and nothing here needs it to tell a relay from a
  receipt"*. That still holds for **everything automatic**: the log collector
  is unchanged and never reads a body. What changed is that an operator can
  open one specific message, and the safeguards are that it is capped at 1,000
  characters, admin only, **written to the security timeline**, and bounded at
  the pipe (`head -c`) so a 50 MB message costs 2 MB of I/O rather than being
  read whole to show a preview.

- **Flag an attachment as malicious**, with its sha256 recorded so the malware
  scanner recognises the same bytes if they ever land on disk. Flagging
  **records, it does not alter the message** — exim has no clean way to strip
  one part from a queued mail, and a half-rewritten message is worse than a
  flagged one. Delete the whole message if that is what you want.

  Attachments whose extension or type is commonly used to deliver malware
  (including double extensions like `shipment.pdf.exe`) carry a **risky type**
  hint. A hint, never a verdict — the flag is the operator's to set.

  An attachment that ran past the 2 MB read cap is reported as *"not hashed —
  message too large"* rather than given a hash of part of a file. A hash of a
  fragment is not that file's hash, and acting on it later would be acting on
  a fiction.

- **Tabs: Mail view · Settings · Logs.** The page was five stacked cards mixing
  live mail, policy and history, so the thing an operator came for was never on
  screen. The KPI row stays visible on every tab — those four numbers are the
  reason to open the page. Cards that hide themselves (the queue, findings,
  delivery problems) keep their own state across a tab switch, so an empty card
  never gets forced open to look broken.

- **A Logs tab listing everything flagged**, with hash, message, who flagged it
  and when, and a one-click withdrawal.

## [4.17.0] - 2026-10-23

### Added

- **Brute Force now reconciles with the defences already on the server.** A
  cPanel box runs CSF's lfd, and usually cPHulk, before this product is
  installed. Reporting *"Not blocked"* while lfd dropped the address minutes
  ago was true of ServerScrub and false of the server — and it invited an
  operator to go and fix a problem that did not exist.

  | what is true | what the row says |
  |---|---|
  | lfd already denied it | **Blocked by lfd** *(green — the server is protected)* |
  | it is in `csf.allow` | **In csf.allow** · CSF will not deny it |
  | genuinely nothing blocking it | **Not blocked** |

  Read from CSF's own files — `csf.deny`, `csf.allow`, `lfd.log` — parsed once
  per page rather than forking `csf -g` per row.

- **When CSF refuses a block, CSF explains why.** The generic *"the firewall
  refused the block"* is replaced by the actual cause, which is almost always
  one of three knowable things: the address is in `csf.allow`, it is already in
  `csf.deny`, or CSF is in TESTING mode.

- **`TESTING = "1"` is now called out.** It is the single most common reason
  blocks do not hold: CSF writes every rule it is given and a cron flushes them
  minutes later, so *no* block holds — ours or lfd's. The banner says so and
  gives the fix (`TESTING = "0"`, then `csf -r`), and it overrides every other
  message, because nothing else is worth reading while that is true.

- **A line naming the other engines**: *"Also defending this server: CSF/lfd ·
  1,842 denied · cPHulk"*, or plainly that none was detected. The page used to
  imply ServerScrub was the only thing between the server and the internet.

`ExternalDefence` is strictly read-only and bounded — capped file reads, a
tailed `lfd.log`, no writes and no shell-outs — and a test enforces that.

### Changed

- `t_fn_body()` moved into `tests/assert.php`. Fixed-size `substr()` windows in
  three tests silently truncated when the functions grew and then reported bugs
  that were not there.

## [4.16.2] - 2026-10-23

### Fixed

- **CSF was never detected, so nothing was ever blocked.** Backend detection
  ran `command -v csf`. A CGI does not inherit a login shell's PATH — under
  cPanel it is typically `/usr/local/bin:/bin:/usr/bin`, with **no
  `/usr/sbin`** — so `csf` was not found on a server with CSF plainly
  installed, detection fell through to `none`, and every block was refused.

  The engine now carries its own PATH for firewall tools, locates CSF **on
  disk** (`/usr/sbin`, `/usr/local/sbin`, `/usr/bin`, `/usr/local/csf/bin`,
  confirmed by `/etc/csf`), and invokes `csf` by absolute path. Which backend
  answered is reported alongside every result.

- **The real reason was discarded twice.** `FirewallEngine::block()` returned
  `No firewall backend available`; `Firewall::blockIP()` passed back only
  `success` and `output`, never `error`; and the brute-force escalation reads
  `error`, so it substituted a generic *"the firewall refused the block"*. The
  tool's own message now survives to the panel.

- **A refused block was still recorded as a block.** `blockIP()` wrote the
  `blocked_ips` row *before* checking whether the firewall accepted anything,
  so the Firewall page listed addresses as blocked while packets from them
  arrived normally. The row is now written only on success — the most
  expensive kind of wrong a security tool can be is the kind that makes the
  operator stop looking.

### Changed

- **One banner instead of twenty red badges.** When blocking is broken it is
  broken for every address; repeating the same sentence on each row buried the
  one fact that mattered. The offenders table now carries a single alert
  naming the reason, the usual cause, and the consequence — *"detection is
  still running but nothing is being blocked"* — and each row reads simply
  **Not blocked**.

## [4.16.1] - 2026-10-23

### Fixed

- **The Brute Force settings form could save two fields but never read them
  back, so opening the page and pressing Save silently discarded them.**

  `bf-set-whitelist` and `bf-set-retention` were posted by Save and were never
  populated from the server, because `BruteForce::stats()` did not return them.
  The allow-list box therefore always rendered empty and the retention box
  always rendered the markup's hard-coded `7`. Change the threshold, press
  Save, and the allow list was emptied and retention reset — with no warning.

  Clearing an allow list makes the product block **more**, including
  potentially the address you administer the server from.

- **An empty allow list looked like a configured one.** Its placeholder was
  `203.0.113.5, 198.51.100.0` — RFC 5737 documentation addresses — which reads
  as a live setting in a greyed-out box. Same mistake as the Settings page
  naming `/usr/local/serverscrub/quarantine`. Placeholders on configuration
  fields now read as examples (`e.g. …`, `blank = none`), and the allow list
  states its effective contents beneath the box: either *"Never blocked: …"* or
  a warning that **nothing** is allow-listed.

  The escalation-ladder placeholder got the same treatment.

### Changed

- Offender status labels quote **your** threshold and window — *"Watching ·
  blocks at 4 in 5m"* — read from settings rather than from constants in the
  UI, and a test now fails if either is hard-coded into the label.

## [4.16.0] - 2026-10-23

### Fixed

- **Brute Force said "Watching" for four different things, one of them a
  fault.** Every offending address rendered the same amber badge — including
  one with 398 port-scan hits. That status is produced whenever `blocked=0`,
  and `blocked=0` has four very different causes:

  | cause | now reads |
  |---|---|
  | below the auto-block threshold | **Watching** · blocks at 5 in 10m |
  | auto-block switched off | **Would block** · auto-block is off |
  | the firewall refused the block | **Block FAILED** · *with the reason* |
  | address is on the allow list | **Allow-listed** |

  Three of those mean nothing is protecting the server and one is an outright
  bug, so showing them identically is how an address knocking 398 times sat
  there looking as though that were the plan.

- **A refused block vanished without trace.** Escalation only set `blocked=1`
  when `Firewall::blockIP()` reported success; a refusal fell through with no
  log line, no event and no record, leaving the row at `blocked=0`. The reason
  is now persisted on the offender, logged at error level, and raised as a
  `brute_force_block_failed` security event. Nothing about a failure to defend
  the server should be quiet.

- **Every row offered "Release", including rows that were never blocked.** On
  those, `release()` does not unblock anything — it **deletes the strike
  history**, close to the opposite of what the label implies. Unblocked rows
  now offer **Block** and **Forget**; blocked rows keep **Release**. An
  allow-listed row offers only Forget, since blocking it would contradict the
  allow list.

### Added

- **Block now**, straight from the offenders table, for an address that has
  earned it but has not been blocked. The answer to "why is this still only
  being watched" should not be "go to the Firewall page and retype it". Its
  failure reports the firewall's actual reason rather than "failed".

## [4.15.2] - 2026-10-23

### Fixed

- **Settings named the wrong quarantine directory.** Storage Management showed
  `/usr/local/serverscrub/quarantine`, which was a **hard-coded placeholder in
  the markup**. That is only the last-resort default: `config.php` prefers
  `/home/.serverscrub` or `/var/.serverscrub` whenever either is writable, so on
  a cPanel server quarantine lives under `/home` and the panel named the wrong
  partition on every such install.

  Not cosmetic — an operator reading it sizes the wrong filesystem. This product
  has already shipped one bug from the same assumption: an update rolled itself
  back after `chmod`-ing `${INSTALL_DIR}/quarantine` on a server whose
  quarantine was at `/home/.serverscrub/quarantine`.

  Both cards now show **In use now** — the real path, from the server — and the
  "blank = default" placeholder is the default that machine would actually use.

- **The whole Storage Management card was never loaded.** Files held, status,
  log sizes and every database row count read `--` until you pressed Refresh,
  which reads as "nothing is stored" rather than "this was never loaded".
  `loadStorageStats()` was reachable only from its own Refresh button and was
  missing from the Settings page loader.

### Changed

- `scripts/check-js-wiring.py` now follows a loader into its renderer. It
  existed to catch exactly this bug and missed it, because `loadStorageStats()`
  touches no element itself — it hands the payload to `populateStorageUI()`.
  It now follows a helper that has **exactly one caller in the file**, which
  distinguishes a loader's private renderer from a shared utility like
  `toast()`; page loaders and click handlers are excluded, since what those
  write to is not the calling loader's responsibility.

## [4.15.1] - 2026-10-23

### Fixed

- **"New version available — v4.15.0" shown directly above "You are running
  v4.15.0".** Not a display glitch. The banner, the Update Now button, the
  sidebar dot, the auto-updater's go/no-go decision and the daily cron all read
  one field, and that field was a **stored boolean**.

  `update_available` is a function of `(latest, current)`. Persisting the
  *answer* meant it was computed against whatever version was installed at
  **check** time — and then the install was upgraded, which is the single event
  guaranteed to invalidate it. Upgrades run from a shell script that has no
  reason to touch this database, so there was no moment at which the flag could
  have been cleared.

  So every user saw this after **every** successful upgrade, and the
  auto-updater would have cheerfully tried to "upgrade" 4.15.0 to 4.15.0.

  It is now derived at read time by comparing the stored latest version against
  the running one, which is self-correcting whatever did the upgrading — the
  panel's own updater, `/home/upgrade.sh`, or an rsync by hand. The stale
  stored value is also repaired on read, so nothing reading the raw setting can
  disagree with the panel.

  A genuinely newer version is still announced; a manifest that is empty,
  malformed, `v`-prefixed or *older* than the installed build is not an update.

## [4.15.0] - 2026-10-22

### Added

- **Deliver queued mail from Spam Monitor**, selected or in bulk — the action
  cPanel's Mail Queue Manager calls *Deliver*. It runs `exim -M`, which attempts
  delivery immediately and ignores the retry schedule. That is usually the right
  tool: mail sits in this queue because a timer has not expired, not because
  anything is permanently wrong. A Gmail `421-4.7.0` rate limit or a full
  recipient mailbox parks a genuine customer message for hours.

  Three things this had to get right that deletion does not:

  - **It thaws.** The Exim specification is explicit: with `-M`, frozen messages
    "are automatically thawed before the delivery attempt". Frozen means Exim
    already gave up, so this is not a neutral retry. The dialog says how many of
    the selected messages are frozen and what delivering them will do.

  - **It blocks on the network.** Deletion is a local unlink; a delivery attempt
    is an SMTP conversation with a remote server that may be slow or
    black-holing. Each attempt is bounded by its own `timeout`, the batch has an
    overall wall-clock budget, and anything not reached is reported as
    *not attempted* rather than silently dropped. Capped at **100** per call
    against deletion's 500, because the cost per item is a round trip.

  - **Exit 0 does not mean delivered.** `exim -M` exits 0 for an attempt that
    deferred — the message is still queued and Exim is perfectly happy.
    Reporting that as success would be a lie an operator then acts on, so the
    queue is re-read afterwards and *delivered* means **left the queue**. The
    result separates delivered from still-queued and names what failed.

  Admin-only, and it refuses an unconfirmed request: this is the only route in
  the module that sends. There is still no "flush the whole queue" action.

### Fixed

- **`confirm()` and `alert()` replaced with in-app dialogs** in Spam Monitor.
  Once a page has shown a few dialogs, Chrome and Firefox offer *"prevent this
  page from creating additional dialogs"*; after that `confirm()` returns false
  and `alert()` does nothing, silently. Every handler shaped like
  `if (!confirm(...)) return;` becomes a button that does nothing when clicked —
  which is exactly how the two "Not malware" controls shipped dead. **Delete
  selected** and **Headers** were both exposed to this.

  Correcting the record: 4.14.0 attributed that failure to cPanel's iframe
  suppressing modals. The plugin runs at a top-level URL, so dialog suppression
  in the browser is the likelier cause. The fix was right either way; the
  explanation was not.

  Eight other `confirm()`/`prompt()` calls remain elsewhere in the product with
  the same exposure — listed in the commit, not yet converted.

## [4.14.1] - 2026-10-22

### Fixed

- **Marking findings not-malware left every counter reading the old number.**
  The rows correctly flipped to *Not malware*, and a red **5** went on sitting
  beside the filter while the sidebar badge also said **5**. From the panel that
  is indistinguishable from the action having silently failed — which is the
  complaint the feature was built to fix in the first place.

  Two separate causes:

  - The red count was `data.length` — **rows on screen**, resolved ones
    included. It is now the number of findings still `active`, computed by the
    server with the same query the dashboard and sidebar already use, so there
    is one definition of "outstanding" rather than a second invented in
    JavaScript. It also turns grey at zero: red means something needs you, and
    a cleared scanner that stays red still reads as a compromised one.

  - The sidebar badge is written by `refreshDashboard()`, which only runs when
    the Dashboard page is opened. It therefore went stale after **every** threat
    action — quarantine and delete overstated it too, not just this feature.
    `loadThreats()` now updates it from the response it already has, costing no
    extra request (it is polled while a scan runs).

  The findings themselves stay listed, which is deliberate: the record of what
  was flagged and who judged otherwise is the audit trail.

### Added

- A **Not malware** option in the Scanner's status filter. Once a row stops
  being red it is otherwise very hard to find again, and reviewing what has been
  cleared is the whole basis of auditing this.

## [4.14.0] - 2026-10-22

### Added

- **"Not malware" is now a verdict, not an exclusion.** Marking a finding as
  not malware records the file's **sha256** and stops reporting it — while the
  file is still scanned on every pass. Change one byte and it is flagged again
  at full severity.

  This matters because the alternative on offer was a path exclusion. Silencing
  the five findings against `/opt/ai-bolit/` — Imunify360's own scanner, which
  genuinely contains `eval(base64_decode(...))` because a malware scanner
  carries the patterns it hunts for — would also have hidden anything an
  attacker dropped in that directory afterwards. On a shared host that is a
  permanent blind spot bought to tidy a table.

  | | Exclusion | Not-malware verdict |
  |---|---|---|
  | File still scanned | no | **yes, every pass** |
  | If the contents change | still hidden | **reported again** |
  | Keyed on | path / glob | **path + sha256** |

  Exclusions remain for operators who really do want a path skipped. They are
  just no longer what the button does.

- **A "Marked not malware" panel** on the Scanner page listing every verdict,
  who recorded it and why. Each row shows its state: *Active*, *Lapsed* (the
  file changed, so it is being reported again) or *Gone*. A lapsed verdict is
  indistinguishable from a live one in a plain list of paths, and an operator
  who cannot tell them apart cannot audit this at all. Any verdict can be
  withdrawn in one click.

### Fixed

- **Both "Not malware" buttons did nothing when clicked.** Each opened with
  `prompt()` or `confirm()`. This plugin renders inside cPanel's iframe, and an
  iframe without `allow-modals` makes both return `null` **instantly and
  silently** — which the handler read as "cancelled" and returned on. No error,
  no console output, nothing. The function existed, the route existed, the
  button was enabled, and it was dead. Replaced with an in-app dialog, which
  also gives somewhere to record *why* the file is safe.

- **Realtime detections recorded no hash and no size**, which is why every
  realtime row in the UI read **0 B** — and why there was nothing for a verdict
  to be keyed on. The daemon now streams a sha256 (not read-whole: some of
  these files are gigabytes) and stores the size.

- Suppressed realtime findings no longer write a `THREAT` line to the log or an
  entry to the security timeline. A cleared file that still announced itself is
  exactly what made the feature look broken.

### Changed

- All six detection writers — five in `Scanner.php`, one in the Python daemon —
  now go through a single gate (`ThreatStore::record()`), so "respect the
  operator's verdict" is enforced in one place rather than copy-pasted into six.
  `scripts/check-threat-gate.py` fails the build if a seventh appears. This
  codebase has been bitten twice by a rule duplicated across call sites: three
  divergent file lists in `update.sh` shipped an empty cPanel menu for two
  releases, and a hardcoded id list left a bulk button dead on arrival.

## [4.13.5] - 2026-10-21

### Fixed

- **The bulk "Not malware — exclude" button did nothing.** `updateBulkBar()`
  enabled buttons from a **hardcoded list of two ids**:

  ```js
  [document.getElementById('threat-bulk-quarantine'),
   document.getElementById('threat-bulk-delete')].forEach(...)
  ```

  The new button was given the `threat-bulk-btn` class on the assumption that
  was what drove it. It was never enabled, stayed `disabled` from the markup,
  and could not be clicked. Selection is now applied **by class**, so a bulk
  button added tomorrow works without anyone editing that line.

- **The Scan exclusions card never loaded.** `loadExclusions()` was not in the
  Scanner page's loader, so "Already excluded automatically" was blank and the
  textarea showed only its placeholder — which reads as *"you have no
  exclusions"* rather than *"this was never loaded"*.

- **Two more sections on the Real-Time Monitor page were never populated.**
  `loadMonitorDetections()` and `loadMonitorLog()` were called by nothing, so
  "Recent detections" and the log panel sat on *Loading…* permanently. **Found
  by the new check, not by inspection.**

### Added

- `scripts/check-js-wiring.py`, in preflight. It fails the build on:
  - a control that ships `disabled` and is never enabled by anything
  - a no-argument `load*` function that fills a page but is absent from that
    page's loader entry

  Verified by re-injecting both real bugs into a copy and confirming it fires,
  then confirming it is clean on the fixed tree.

### Notes

- **On the tests.** The assertion covering the bulk button checked that it
  *carried* the `threat-bulk-btn` class — which it did, while nothing acted on
  that class. It now asserts the bar enables **by class** and that enabling is
  driven by the selection rather than set to a fixed value.

- Writing this check took three attempts, and the first two **failed their own
  proof**:
  1. A different selector set `.disabled = true` during an operation; the check
     saw the class in use and called it wired.
  2. A `finally` block set `.disabled = false` after that operation; the check
     accepted any non-`true` value.

  The working rule is that enabling must be **conditional** — a literal
  `true`/`false` brackets an operation, it is not a control responding to a
  selection. Both earlier versions would have passed the dead button.

## [4.13.4] - 2026-10-21

**This is the root cause behind five consecutive failed updates.** 4.13.2 and
4.13.3 fixed real bugs that were not it.

### Fixed

- **`rsync` was skipping files that had changed.**

  `rsync`'s default quick check is **size + mtime**. `make-release.sh` pinned
  every entry in the release archive to the ZIP epoch:

  ```python
  zi = zipfile.ZipInfo(rel, date_time=(1980, 1, 1, 0, 0, 0))
  ```

  So after extraction every file carried an identical timestamp, and any file
  whose **size** had not changed looked identical to the one already installed
  and **was never transferred**.

  `backend/config/config.php` sat at **4.10.0 through five consecutive
  updates**, because `'4.10.0'` and `'4.13.3'` are both six characters and the
  size never moved. `frontend/index.html` was stuck the same way, for the same
  reason.

  The rsync reported success every time — it *had* finished, having decided
  there was nothing to do. So the updater printed "Update complete" while the
  panel correctly reported 4.10.0, and every feature shipped since 4.10.0 was
  simply absent.

  Both rsyncs now pass **`--checksum`**, comparing content rather than a
  timestamp we do not control. The rollback path needed it too: silently
  keeping a same-size file from the failed version leaves a half-reverted
  install, which is worse than either version on its own.

- **The archive carries real modification times.** `--checksum` means the
  updater no longer depends on them, but a timestamp that is a lie breaks
  every other tool that compares files.

### Notes

- Three symptoms, one cause: the stale sidebar version, the stale
  `SG_VERSION` the API reports, and the missing features. I chased all three
  separately. The `install.sh` double-space `sed` fixed in 4.13.3 was a genuine
  bug found on the way, but it was never going to help — the file it was meant
  to repair was not being delivered at all.

- The 4.13.2 partial-update check is what made this findable: it refused to
  report success, which is the only reason the mismatch stayed visible long
  enough to trace.

## [4.13.3] - 2026-10-21

### Fixed

- **The version-sync in `install.sh` never worked.** It keeps `SG_VERSION` in
  `config.php` in step with the `VERSION` file, and the pattern had **two**
  spaces after the comma:

  ```
  s/define('SG_VERSION',  '[0-9.]*')/.../
  ```

  while the file has one:

  ```php
  define('SG_VERSION', '4.13.3');
  ```

  It matched nothing, and `|| true` swallowed the result. **The one mechanism
  meant to rescue a `config.php` out of step with `VERSION` was a no-op for its
  entire life** — which is how a server came to run 4.10.0 code while its
  `VERSION` file, the updater and the upgrade script all reported 4.13.x.

  The 4.13.2 partial-update check caught the symptom; this is the cause.

  It is now whitespace-tolerant, and it **verifies the result** rather than
  assuming — a `sed` that silently matches nothing is precisely what caused
  this. It prints the version it confirmed, or warns that `config.php` still
  reports the wrong one and that the panel reads that value.

### Notes

- `tests/test_version.php` now applies `install.sh`'s own pattern to the real
  line in `config.php`. This is a **cross-file assumption** — a regex in a shell
  script about the exact text of a PHP file — and nothing links the two, so the
  test has to. Verified both directions before shipping: the new pattern
  repairs a deliberately-staled `config.php` from 4.10.0 to 4.13.2, and the old
  two-space pattern leaves it at 4.10.0.

## [4.13.2] - 2026-10-21

### Fixed

- **The "Release Notes" link 404'd.** It pointed at
  `https://defender.example-prod.net/serverscrub/code/v<version>/CHANGELOG.md`, and
  that CDN has never been populated — every `defender.example-prod.net` path returns
  404. The *download* survives this because `update.sh` walks both channels and
  falls back to the GitHub mirror; **a single link in the panel has no
  fallback**, so it simply broke.

  It now points at `dist/notes-<version>.md` on GitHub, which `publish.sh`
  commits — so the URL is live the moment a release is pushed, GitHub renders
  the markdown, and it shows that version's notes rather than the whole
  history.

  The link is also **hidden** when a manifest carries no notes URL. A link with
  nowhere to go looks like a feature and does nothing.

- **The updater claimed success on a half-applied update.** On a live server
  `VERSION` read 4.13.1 while `backend/config/config.php` still defined 4.10.0:
  the top-level files were copied by `cp` and the backend was never delivered
  by the `rsync`. The panel correctly reported **4.10.0**, because the API
  reads `SG_VERSION` — and the updater had already printed *"Update
  complete"*.

  `update.sh` now reads `SG_VERSION` back out of the installed `config.php`
  and compares it with the `VERSION` file **before** the success banner. On a
  mismatch it reports a partial update, names both versions, records the run
  as failed and exits non-zero.

  An updater that can leave those out of step and still claim success is worse
  than one that fails outright — the operator believes they are patched.

### Notes

- `tests/test_packaging.php` asserts both release generators agree on the
  notes URL and that neither points at the unpopulated CDN. They write the same
  manifest, so whichever ran last wins — the same reason their file lists have
  to match.

## [4.13.1] - 2026-10-21

### Fixed

- **The per-row "Not malware" button did nothing when clicked.** It rendered:

  ```
  onclick="excludeThreatPath(${JSON.stringify(t.file_path || '')})"
  ```

  `JSON.stringify` emits **double** quotes. Inside a double-quoted HTML
  attribute the first one terminates the attribute, so the browser saw
  `onclick="excludeThreatPath("` and **never bound a handler**. The control was
  completely dead, and it shipped that way.

  It now passes the numeric id like every other button in the row, and the path
  is resolved from a map rebuilt when the table renders. **No event attribute
  anywhere carries a file path** — a path can contain an apostrophe, a space or
  a backslash, and single quotes do not save it either.

### Added

- **Bulk exclusion.** Five findings from one vendor tree is the normal case —
  it is exactly what ai-bolit produced — so excluding them one prompt at a time
  was the wrong shape of work. Tick the rows, press **Not malware — exclude**.

  Selected files collapse to their **parent folders** and de-duplicate, so five
  files in one directory become one rule rather than five. Otherwise the
  exclusion list becomes its own unreadable mess within a week. Capped at 200
  per call for the same reason.

### Notes

- **Why nothing caught the dead button, and what does now.** Every existing
  check passed: `check-ui-handlers.php` confirmed the function existed, which
  it did; `check-js-syntax.py` balanced brackets, which balanced; and the test
  asserted `excludeThreatPath` appeared in `app.js`, which it did. None of that
  is evidence a control *works*.

  `scripts/check-js-attrs.py` now fails the build on any non-numeric value
  interpolated into an HTML event attribute, and unconditionally on
  `JSON.stringify` in one. Verified both ways: clean against the current tree,
  and it flags the original bug when re-injected.

  The tests were rewritten to assert the **shape of what is rendered**
  (`onclick="excludeThreatPath(${id})"`) rather than that an identifier exists
  somewhere in the file.

## [4.13.0] - 2026-10-21

### Added

- **Scan exclusions, with a UI.** On a live server this product reported five
  **HIGH** threats against `ai-bolit` — Imunify360's own malware scanner,
  shipped by CloudLinux. Every one was `SG.RT.eval_base64`, and every one was
  correct in the narrow sense: those files genuinely contain
  `eval(base64_decode(...))`, because **a malware scanner carries the patterns
  it hunts for**.

  A scanner that flags other scanners is not merely noisy. It teaches the
  operator that HIGH findings are usually wrong, and the next one that matters
  gets the same shrug. The signature was right and the product was still wrong.

  Excluded by default now: ai-bolit, Imunify360, `/opt/alt` (CloudLinux),
  maldet, cPGuard, ClamAV and rkhunter databases, and cPanel's own bundled
  third-party code. All vendor trees owned by root, outside any customer home —
  if one is compromised the machine is lost in ways this module cannot help
  with. **No customer path is ever excluded by default.**

  Operators can add their own from **Scanner → Scan exclusions**: plain paths
  and `*`/`**` globs, one per line. Deliberately *not* regular expressions — a
  path should not be able to switch scanning off through a stray character. `/`
  and `*` alone are refused outright for the same reason.

  There is also a **"Not malware" button on every threat row**, because the
  moment an operator is looking at a finding is the only moment they have the
  context to judge it wrong, and a "would this path be scanned?" test so a rule
  can be checked before it is trusted.

  **Both engines honour them.** These detections came from the real-time
  daemon, not the scanner; if only one side excluded them a file would be
  quarantined in real time and then declared clean by the next scheduled scan.

### Fixed

- **A finished scan was polled for ever and never showed complete.**
  `followScan()` cleared its timer only on `done` or `error`. The backend also
  writes `cancelled`, `skipped` and **`interrupted`** — the last whenever a
  worker dies and `reapStaleJobs()` closes the row out. None of those stopped
  the poll.

  It now lists the **active** states and treats everything else as finished, so
  a status added later ends the poll rather than looping silently. Having that
  the wrong way round is what caused this.

- **The Scanner page had no Refresh button** — the only module page without
  one, which is why a completed scan could not simply be re-read.

## [4.12.1] - 2026-10-20

### Fixed

- **Real-Time Monitor never loaded when you opened it.** The page dispatch was
  a sixteen-arm `switch` and `monitor` was simply not one of the arms. Every
  other page had a case; that one did not. So the panel sat on "Loading…" and
  "Checking…" indefinitely and had to be refreshed by hand every single time.

  The Refresh button worked, because it calls the loader directly — which made
  it look like a refresh problem rather than a missing wire.

  It also needed **two** loaders, not one: `loadMonitor()` fetches the daemon's
  status but not the systemd unit, which is why the Service panel stayed on
  "Checking…" even after a manual refresh.

- **Only one page in the product showed that it was loading.** `API.withBusy()`
  existed and was called exactly once, from `loadFirewall()`. Every other page
  loaded in silence, so a slow endpoint was indistinguishable from a broken
  one.

  The dispatch is now a **table**, and every page goes through one call site
  that wraps the load in the busy overlay. A page added tomorrow gets the
  indicator automatically and cannot be missed. Each entry returns its promise,
  so the overlay lifts when the work actually finishes rather than flashing.

- **A failed load left the page claiming to be loading.** `loadMonitor()`
  returned silently when the API call failed, so an error and a page that was
  never wired looked identical — both just sat on the placeholder text the
  markup ships with. That is precisely how the missing dispatch went unnoticed.
  It now shows "Status unknown" and says the monitor API could not be reached.

### Notes

- `tests/test_navigation.php` asserts **every** `data-page` in the sidebar has
  a loader, and every loader corresponds to a real page. A missing arm in a
  long switch is invisible; a missing key in a table now fails the build.

- Six existing tests pinned the exact `case 'x':` text or took a fixed-length
  slice of a function. They failed on a correct refactor, for reasons unrelated
  to what they were checking — the same brittleness that made `test_update_space`
  fail when `cpanel/` was added to the packager. They now assert the property
  rather than the spelling.

## [4.12.0] - 2026-10-20

Both fixes come from a live incident: a mail queue stuck for four days while
the panel reported nothing wrong.

### Added

- **Delivery failures, with the reason the receiving server gave.** The Spam
  Monitor only ever counted what was *sent*. A queue that had not moved in four
  days therefore showed as silence — and the answer was in the log the whole
  time:

  ```
  421-4.7.0 [IP] Gmail has detected an unusual rate of unsolicited mail
  452-4.2.2 The recipient is out of storage space
  routing defer: retry time not reached
  ```

  Three problems that all present as "mail is stuck" and need three completely
  different responses. `==` deferral lines were previously discarded entirely.

  Each is explained rather than just counted:
  - **421 / rate limit** → high. The IP's reputation is damaged. **And the
    advice says not to run `exim -qff`** — against a 421 that sends the
    provider exactly the burst it is objecting to, which is what happened
    during the incident.
  - **452 / full mailbox** → medium, and says plainly that nothing is wrong
    with this server; somebody needs telling their mail is bouncing.
  - **routing defer** → low, a symptom not a cause, pointing at
    `exinext <address>` where the real error lives.

  Reasons are normalised — IPs, message ids, addresses and digits collapsed —
  so a thousand identical refusals aggregate into one row instead of a thousand
  distinct strings. A failure at volume becomes a finding; a handful does not,
  because every server defers some mail.

### Fixed

- **The queue viewer named the wrong customer.** Every
  `acctb@host.example-prod.net` row was attributed to `srvacct`, because it resolved
  the *domain* — and the server's own hostname belongs to `srvacct`. Technically
  correct ownership, materially useless: seventy messages pointed the operator
  at an account that had nothing to do with them.

  WordPress sends as `<account>@<server hostname>` whenever a site has no From
  address configured, which is most of them. When the domain is the server
  itself, the **local part is the account** — checked against
  `/var/cpanel/users` so a system user or a hostile string can never become an
  "account".

- `mail_delivery` is pruned alongside `mail_activity`; the new table would
  otherwise have grown without bound.

## [4.11.1] - 2026-10-20

### Fixed

- **The Spam Monitor invented its own numbers, and sent an operator hunting a
  backdoor that was never there.**

  `collect()` computed one hour bucket from `time()` and filed **every log line
  it read** into it. A first run starts at offset 0 and reads up to 8 MB of
  **history** — days of mail on a busy server — so all of it was recorded as
  having happened in the last sixty minutes.

  On a live server that produced:

  > **critical** — accti sent 5,036 messages to 5,036 recipients in the last
  > hour (threshold 500)
  > **medium** — 19,862 messages passed through the system account "mailnull"

  The real figure was **22 messages across 300,000 log lines** — a normal
  multi-site reseller account doing nothing wrong. The subjects were WordPress
  update notices and password-change confirmations.

  The cost of that false alarm: an evening spent looking for a backdoor, and a
  25-domain reseller account capped to 100 messages an hour, which broke its
  password resets, contact forms and order mail. All of it caused by a number
  this module made up.

  Each line is now dated from **its own timestamp**. An unreadable timestamp
  returns null so the caller decides, instead of the parser quietly guessing
  "now" — which was the whole mistake. Undated lines are counted and logged, so
  a log this module cannot date is reported rather than silently producing soft
  rates.

  A monitor that cannot say *when* something happened cannot say how fast it is
  happening, and a rate is the only thing this module reports.

- **Existing records are discarded on upgrade.** The rows written before this
  fix cannot be corrected — the hour they belonged to was never recorded — so
  they are deleted and the log offset is reset, rebuilding history with correct
  timestamps. Without this, an upgraded server would keep showing the false
  critical until it aged out.

## [4.11.0] - 2026-10-20

### Fixed

- **The Spam Monitor's loudest alarm was a false positive, on a live server.**
  It reported `mailnull` as the top sender at **3,114 messages an hour**,
  marked it **critical**, ranked it above a real customer account, and offered
  a "Cap rate" button beside it.

  `mailnull` is the user **exim itself runs as** on cPanel. That traffic is
  exim processing mail, overwhelmingly bounces — not an account sending spam.
  `magicspam` appeared for the same reason: it is MagicSpam's own system user.
  Capping either would have run `whmapi1 modifyacct` against something that is
  not a cPanel account at all.

  A detector whose loudest alarm is always the same false positive trains the
  operator to ignore it, which costs more than having no detector. Mail-system
  accounts are now excluded from send-burst findings.

  Their volume is **not** discarded: 3,114/hour through exim's own user is
  almost always bounces, and a flood of bounces means spam has already left and
  is being rejected elsewhere. It is reported as `system_mail_volume` at
  medium, with advice that says plainly not to cap it and to look at the
  per-account table for who actually sent it.

### Added

- **The Queue and Frozen cards are clickable** and list the messages behind
  them — age, size, sender, owning cPanel account, recipients and state — with
  a filter by sender or recipient.

- **Per-message deletion.** Select messages, confirm, delete. **There is still
  no "empty the queue" button and there will not be one:** during the incident
  this module was built after, 92,954 of 93,255 queued messages were the relay,
  which still left **301 that a real customer was waiting for**. A flush
  destroys those with no record of what they were.

  Deletion is capped at 500 per call so one click cannot clear a 93,000-message
  queue, every id is validated against exim's id format before it can reach a
  root command, and what is being destroyed is logged **before** it is
  destroyed — afterwards there is nothing left to log.

- **Message header inspection**, including cPanel's `X-Source` headers, which
  name the script that generated the mail. That is the same answer exim's
  `cwd=` gives in the log, from the other side — and on servers whose log does
  not carry `cwd=`, it is the only place the script name exists. **Headers
  only, never the body:** the body is a customer's private mail and nothing
  here needs it to tell a relay from a receipt.

- The list says when it is showing a page of a larger queue. A table showing
  200 of 93,000 with nothing saying so invites a "delete selected" that looks
  complete and is not.

### Notes

- Input validation in `deleteMessages()` now runs **before** the exim binary is
  located. Validation must not depend on a binary being present, or a server
  without exim would answer "exim not found" to a hostile id and never record
  that it was hostile.

## [4.10.1] - 2026-10-20

### Changed

- **Renamed "Outbound Mail" to "Spam Monitor"** in the left navigation, so the
  protection is obvious at a glance. Two words, matching every other entry
  (Bot Shield, CMS Guard, Brute Force). The page subtitle now leads with
  **"Outgoing mail"** and notes that incoming is handled separately — on a
  server also running MagicSpam, an operator must not have to guess which
  direction this one covers.

- **Settings are now editable from the page**: monitor on/off, messages per
  hour per account, queue depth, frozen-message threshold, history retention,
  and the bulk-sender exemption list.

  Values save through `MailGuard`'s own clamps and **the stored value is the
  effective value**. Writing a raw number and letting the getter clamp it on
  read would mean the panel displays a threshold that is not in force — an
  operator who sets 10/hour, sees 10/hour and never gets an alert has been
  misled by their own security tool. Anything adjusted is reported back in
  words and the form is refilled from the server. Each field shows its
  accepted range before a value is rejected, not after.

### Fixed

- **The exemption list could silently exempt an account nobody named.** It
  split on whitespace as well as commas, so `bad name!` became `bad` plus
  `name!` — the second was rejected and the first, which looks like a perfectly
  valid account, was quietly added. An exemption stops all rate reporting for
  that account, so this disabled the alerts the module exists for with nothing
  appearing to go wrong. It now splits on commas and newlines only, and rejects
  an invalid entry whole.

## [4.10.0] - 2026-10-20

Outbound mail monitoring — the gap that had already cost this server its mail
reputation once.

### Added

- **Outbound mail monitoring (`MailGuard.php`), and a page for it.**

  On 2026-10-18 a single Contact Form 7 autoresponder relayed **92,954
  messages** off a live server in about a day, roughly 1,690 an hour. **No file
  was modified**, so the malware scanner had nothing to find, and no tool
  noticed. It was discovered by hand, afterwards, by reading `exim_mainlog`.
  Every signal needed to catch it inside the first hour was already on the
  server the whole time.

  What it watches, all from data already present:
  - **Queue depth** (`exim -bpc`). 93,255 queued is not a busy day.
  - **Send rate** per account per hour, default 500.
  - **The sending script.** exim's `cwd=` on a locally injected message names
    the directory that sent it. This is the signal that turns *"accti is
    sending a lot"* into *"this form on this site is the relay"* — the part
    that took hours to establish manually.
  - **Authenticated sends** (`A=dovecot_login:…`), which are a *different*
    incident: a real mailbox password is in use, so credentials leaked rather
    than a script being exploited. Reported separately, with different advice,
    because changing a password fixes one and does nothing for the other.
  - **Failures and frozen messages.** A frozen spike is usually the first
    outside sign of a relay, because the spam is being refused by its targets.

- **`serverscrub`-side throttling** through cPanel's own per-account hourly
  limit — the mechanism cPanel already enforces and reports on, rather than a
  second one exim would not consult.

### Notes

- **Outbound only.** Inbound filtering belongs to whatever handles it on the
  server (MagicSpam here), and two tools fighting over inbound policy is worse
  than one. Nothing in this module reads a message body or makes a spam/ham
  judgement — it counts and attributes.

- **It does not clear the queue and does not suspend accounts.** 92,954 of
  93,255 queued messages were the relay, which still left **301 that a customer
  was waiting for**. Throttling requires an explicit number: there is no
  default, because the right cap for a newsletter is not the right cap for a
  contact form.

- **Nothing was adopted from the projects suggested for this.** `spamscanner`
  is under the **Business Source License**, whose Additional Use Grant forbids
  using it for "a commercial offering that allows third parties… to access the
  functionality" — which is precisely this product. GitHub reports it as
  `NOASSERTION`, so the LICENSE file has to be opened to see that.
  `smtp-monitor` (MIT) watches outbound SMTP *connections*, but on cPanel PHP
  `mail()` hands off to local exim, so it would attribute sends to exim rather
  than to the account. `outgoer` (MIT) is an SMTP *proxy*, unmaintained since
  October 2023, and would sit in the mail path of every account.

- **Cost control.** The log grew by hundreds of megabytes during the incident,
  so reads are incremental with a remembered offset and capped at 8 MB a pass.
  A cap defers work rather than losing it, and rotation is detected by the file
  being smaller than the offset. A monitor that read "everything new" would
  have read all of it at once on a server already in trouble.

- **An unreadable queue reports as "unknown", never as 0.** Those mean opposite
  things, and "0 queued" on a server whose exim cannot be reached is the most
  misleading thing the panel could say.

- 3× the configured threshold is critical, not 4×. The relay ran at 3.4× the
  default and sustained it for a day — at 4× the one incident this was built
  from would have been reported merely as "high".

### Fixed

- **A duplicate top-level JavaScript function would have silently changed every
  number in the product.** A `fmtNum()` helper was written for the new page
  without noticing `app.js` already had one 4,600 lines earlier. JavaScript
  allows this and the later declaration replaces the earlier for every caller
  in the file; the two were not identical. `scripts/check-js-duplicates.py` now
  fails preflight on any top-level `function` or `var fn =` declared twice.

## [4.9.0] - 2026-10-20

Network-layer guards, so the built-in firewall covers what CSF covers rather
than being a fallback for it.

### Added

- **Port-scan detection.** A connection to a port nothing is listening on
  leaves a short-lived SYN_RECV entry and no established socket, so reading
  which ports one address has touched that are *not* in the local listening set
  separates a scan from traffic — a real client connects to the one port it
  wants. Default threshold: 10 distinct closed ports.

- **Connection flood limits.** Concurrent connections per source address, over
  a configurable ceiling (default 150). **Ports 80 and 443 are exempt by
  default and that is load-bearing:** a browser opens six connections per page,
  a corporate NAT or CDN presents hundreds of real users as one address, and
  this product's own dashboard is served over 443 — a flood limit there locks
  the operator out of the page they would need to turn it off.

- **Egress filtering**, off by default, with no automatic enable anywhere. A
  wrong *inbound* rule blocks visitors and you hear about it. A wrong
  *outbound* rule breaks the server's own updates, DNS, NTP, mail, licence
  checks and backups — quietly, usually at the next cron run. So it previews by
  default, refuses an empty allow-list, and **refuses any policy that does not
  allow port 53**, because without resolution nothing works and every
  downstream failure looks like something else.

### Notes

- **No new blocking path.** The detectors record into the brute-force table
  under their own service names, and `BruteForce::evaluate()` escalates them
  through the ladder that already exists (3h → 6h → 24h → permanent), honours
  the same whitelist, and `releaseExpired()` lets them go again. A second
  blocking path would mean a second set of rules about who must never be
  blocked — and that list includes the operator's own address and two
  JetBackup servers. A backup server opening dozens of parallel connections
  looks exactly like a flood, and losing backups to a false positive is worse
  than the attack being guarded against.

- **Clean-room, and the provenance is recorded in the source.** These
  capabilities exist in CSF (`PS_INTERVAL`, `CT_LIMIT`, `TCP_OUT`) and
  capabilities are not copyrightable; code is. CSF and both surviving forks are
  GPLv3, so deriving from them would make this product a derivative work and
  oblige it to ship under GPLv3 — incompatible with licensing it commercially.
  Everything here is written against the kernel's own interfaces: `/proc/net`,
  nftables and iptables. No CSF or CPGuard source was consulted.

- **It samples rather than watches**, on the scheduler's 15-minute tick. A
  continuous watcher means a daemon reading kernel connection state in a loop
  on a shared host, and an unbounded read of that is itself a performance
  incident — this server had one in October. A sample is sufficient: a scanner
  touching enough closed ports to matter is still mid-scan or in TIME_WAIT when
  the sample lands, and a flood persists by definition.

- **Refusing to guess.** If the local listening set cannot be read, every port
  looks closed and every ordinary visitor looks like a scanner. Rather than
  reporting that, the detector stops and says it declined to guess — reporting
  the whole internet as scanning and escalating it through the ladder would
  take the server off the air.

- `tests/test_networkguard.php` (66 assertions) covers the `/proc/net` byte
  order against three IPv4 addresses and IPv6 — decoding that wrong does not
  fail loudly, it blocks the wrong address — plus every refusal, the clamps,
  and CIDR whitelisting of the five addresses the October handoff says must
  never be blocked.

### Not built, deliberately

- **Country blocking** needs a GeoIP feed. MaxMind now requires an account and
  licence key; the free CIDR-per-country sources vary in accuracy and update
  cadence. That is a data-sourcing decision, not a coding one, and it should be
  made explicitly rather than by whichever feed was easiest to wire in.
- **Cluster mode** (sharing blocks between servers) is a protocol and trust
  design, not a feature — it needs authentication between nodes before any of
  it is safe.

## [4.8.0] - 2026-10-20

ServerScrub now installs the third-party tools it integrates with, so a fresh
install is a complete security stack rather than a list of prerequisites.

### Added

- **ModSecurity is installed during setup**, from the package manager, and left
  in **detection-only**. Installing the engine is what makes this a complete
  package; deciding what to block is not an installer's call — a rule that
  matches ordinary traffic blocks paying customers. `--no-waf-pkg` declines.

- **CSF is installed on cPanel servers** from `cpanel-csf`, cPanel's maintained
  fork (source: github.com/cpanel/cpanel-csf). It is left in CSF's own
  **TESTING mode** — rules not enforced, lfd down — because turning a brand-new
  firewall live on a production server unattended is not a decision an
  installer should make. The SSH port is read from `sshd_config` (not assumed
  to be 22) and added to `TCP_IN` first, since losing SSH is the one failure
  here that cannot be undone remotely. `--no-csf` declines.

- **A CSF upstream check.** Way to the Web Ltd closed on **2025-08-31** and
  `download.configserver.com` no longer resolves. CSF's updater **runs as
  root**, so a server still running the retired vendor's build with
  `AUTO_UPDATES` on would fetch and execute code from an unregistered domain
  the day somebody buys it. ServerScrub now reports this, entirely locally —
  it never contacts those hosts. A build newer than 15.00, the vendor's final
  release, is recognised as a maintained community fork and not flagged.

- **`serverscrub deps`** — what is installed, where it came from, and what is
  degraded without each one, so the "complete package" claim is auditable on a
  real server rather than taken on trust.

### Notes

- **Everything comes from the OS package manager. Nothing is downloaded.** This
  is a security decision, not a convenience one:
  - A tarball fetched at install time is **pinned forever** — the server's own
    `dnf update` does not know it exists. The package manager *is* the patch
    channel, so downloading to "always have the latest" achieves the opposite.
  - ModSecurity must match Apache's ABI. On EasyApache 4 it has to be
    `ea-apache24-mod_security2`; a generic binary or a wrong-headers build means
    httpd will not start, which on a shared host is every site down at once.
  - CSF and ClamAV are GPL. Installing them as separate OS packages is
    aggregation and carries no obligation onto this product. Vendoring either
    would. `FirewallEngine.php` is a clean-room implementation for the same
    reason.

- **CSF is an integration, not a prerequisite.** ServerScrub manages
  nftables/iptables through its own engine and `FirewallEngine::detect()` simply
  prefers CSF where it already exists. Off cPanel, `cpanel-csf` refuses to
  install by design, so ServerScrub uses its own engine — a supported
  configuration, not a degraded one.

- **The community fork is documented, not installed.** Black-HOST's fork
  (github.com/Black-HOST/csf) is actively maintained and has no cPanel
  dependency, which makes it the only maintained CSF for a non-cPanel server.
  ServerScrub detects it and uses it as the firewall backend, but will not
  install it: its installer is `bash <(curl -sL …)` from a third-party domain,
  and CSF runs as root. That is the same shape as the configserver.com problem,
  untriggered. Handing root to a third party is a decision to leave with the
  operator rather than make silently on every server this product touches. The
  guidance points at a pinned release rather than the one-liner.

### Fixed

- **`t_code()` was a PHP tokeniser being applied to shell scripts.** Four tests
  asserted on `install.sh`, `update.sh`, `make-release.sh` and `build.py`
  through it. `install.sh` writes PHP heredocs, so `token_get_all()` entered PHP
  mode at the first `<?php` and stripped `#` comments and syntax from there on
  — the assertions were being evaluated against mangled text. `t_code()` now
  refuses a non-PHP file, and `t_shell()` handles `#`-comment languages,
  leaving `#` inside quoted strings alone.

## [4.7.2] - 2026-10-20

Three bugs found by one real upgrade on a production server. The rollback did
its job — the server came back on 4.4.2 with nothing lost — but it should never
have been triggered.

### Fixed

- **A completed update was rolled back by a `chmod` on an optional directory.**
  v4.7.1 applied in full on a live server: files copied, user data restored,
  migrations run, plugin re-registered. Then:

      chmod: cannot access '/usr/local/serverscrub/quarantine': No such file or directory
      Update failed — rolling back to v4.4.2…

  Quarantine is **configurable** and routinely sits outside the install
  directory — that server had it at `/home/.serverscrub/quarantine`, because
  `/home` is the big volume. So the assumed path did not exist, `chmod` exited
  non-zero, `set -e` called that a failed update, and a successful upgrade was
  undone by a permissions tweak on a directory that was never there.

  `database`, `quarantine` and `logs` are now tightened only when present, and
  the real quarantine path is read from settings instead of assumed.

- **Updates never delivered `cpanel/`, `test.sh` or `upgrade.sh`.** `update.sh`
  carried its own list — `UPDATE_DIRS=( backend frontend whm )` — which was a
  **third** description of what this product consists of, alongside
  `build.py`'s `ITEMS` and `make-release.sh`'s allowlist. All three disagreed.

  The release zip was correct the whole time, which makes this the hardest
  version of the bug to see: nothing is missing from the package and a fresh
  install is perfect. Only servers that *updated* were affected, and the
  consequences were:

  - `cpanel/` holds the page every **customer** opens from their own cPanel.
    Any server updated after that directory was introduced showed an **empty
    menu entry to every user on it**. The only symptom was two lines in an
    installer log: `cPanel user page missing from the package`.
  - `test.sh` missing meant every update ended `test.sh not found — skipping
    verification`. Post-install verification had silently not run in months.
  - `upgrade.sh` missing meant the one script whose purpose is to fetch a newer
    updater could never arrive by update.

  `tests/test_packaging.php` now asserts all three lists are identical, and
  names these three individually.

### Notes

- After updating to 4.7.2, cPanel users get their menu entry back. It arrives
  with the first update that carries the corrected copy list.

## [4.7.1] - 2026-10-20

### Fixed

- **The updater could abort in total silence, and did, on a production server.**
  A v4.4.2 install ran `update.sh` twice; both times it printed
  `Checking releases channel for latest version…` and returned to the prompt,
  having changed nothing and reported nothing.

  The cause was one informational line cross-checking
  `<channel>/latest/VERSION` to print a nicer message. Under `set -e` a plain
  assignment takes the exit status of its command substitution, and under
  `pipefail` a pipeline fails if any stage fails — so

      LIVE_VER="$(curl -fsSL "$URL" 2>/dev/null | tr -d '[:space:]')"

  does not leave `LIVE_VER` empty on a 404. It terminates the script, and
  because stderr went to `/dev/null`, without a word. It failed on the *first*
  channel, so the GitHub mirror that was working perfectly was never tried.

  **Eleven assignments in `update.sh` had this shape**, and every one of them
  was already followed by an `[[ -z … ]]` check or a fallback: the code was
  written expecting an empty value and the shell options silently defeated it.
  Two others were live landmines of their own — a `df` that cannot stat the
  install directory killed the updater one step before it started, and
  `ls -1dt "$BACKUP_ROOT"/*/` killed it mid-prune on any server whose backup
  directory exists but holds nothing, which is the second update a server ever
  runs.

- `scripts/check-shell-pipefail.py`, wired into preflight, fails the build on
  any new pipeline assignment in a shipped script that is not guarded.
  Dev-only scripts are reported as advisory: the same bug there fails on a
  maintainer's laptop with someone watching, not at 04:30 on a customer's
  server.

## [4.7.0] - 2026-10-20

Unattended updating. ServerScrub already checked for new versions daily and
cached the result; nothing installed anything. A security product that is
itself months out of date behind an "update available" badge nobody reads is
the wrong default, so updates now install themselves.

### Added

- **Automatic updates, on by default** (`Updater.php`). `update.sh` already
  knew how to apply a release safely — verify the SHA-256, back up, rsync,
  restart, roll back if the new version does not answer. What was missing was
  the decision to run it. That decision is the whole of the risk here, because
  it replaces the security software on a production server with nobody
  watching, so it refuses in five cases and **states the reason in words**:
  - a **major** version (X is reserved for a breaking change — opt in with
    "Include major versions" if you want them)
  - a **scan** is running (`update.sh` rsyncs over the install directory with
    `--delete`, which would pull the scanner's code out from under a worker)
  - a **backup** is running
  - an update is **already running** — and a state file claiming to run but
    untouched for 15 minutes is treated as a crash, not as slow, so one failed
    attempt cannot block that server for ever
  - after a failure it **backs off** 1h → 2h → 4h, and after three it stops and
    names the log to read. Each attempt rsyncs over a live install directory; a
    daily retry of an update that cannot work is not harmless.

- **A `wpdbscan`-style `autoupdate` scheduler task**, daily at 04:30 — after
  the 03:30 database sweep and 04:00 CMS discovery, so a service restart does
  not land on top of either. It reconciles the *previous* run first, because
  the updater rsyncs over its own code and cannot be relied on to record its
  own outcome.

- **An Updates panel** in Settings: installed vs available, when it last
  checked, when it last succeeded, the toggles, and — the important line — what
  it will do next, verbatim from the server. "Automatic updates: on" must never
  quietly mean "blocked by something".

- **`upgrade.sh`**, for upgrading a server by hand. It fetches the *current*
  `update.sh` from the release channel before handing over, because the copy on
  a server is always the one that shipped with the version already installed —
  so a fix to the updater can never reach the servers that need it. It
  downloads nothing else and replaces nothing itself; `update.sh` keeps that
  job and its rollback. Refuses to downgrade, warns on a major version, and
  rejects a downloaded updater that is not valid shell.

### Fixed

- **The update checker and the updater read different sources, and disagreed.**
  `UpdateChecker` asked the GitHub Releases API; `update.sh` downloads
  `latest.json` from the release channel. `publish.sh` skips creating the
  GitHub Release when the machine doing the release has no `gh` and no
  `GH_TOKEN` — **which is exactly how 4.6.0 shipped** — so the API still
  described 4.5.1 while the manifest, the CDN and the committed zip all
  described 4.6.0.

  The panel would have reported "up to date" on a server a version behind, and
  automatic updating, which asks this class whether to run, **would never have
  fired at all**. Both now read `latest.json`, CDN first and GitHub raw second,
  in the same order. The Releases API is not consulted even as a fallback: a
  fallback to a source that can lag would reintroduce the same disagreement
  under a rarer condition, which is worse than not having one.

- **An unreachable release channel no longer reads as "up to date."** A failed
  check kept the previous `checked_at`, so the dashboard showed a recent
  successful check on a server that had not reached the channel in weeks —
  which is the state an unpatched install sits in, looking healthy throughout.
  The error is now stored and shown.

- **`POST update/run` existed in the API and was called by nothing.** The
  "update" button showed a toast telling the operator to SSH in and run
  `update.sh` — the exact script that route starts, detached, with locking. The
  button now works, with progress and an honest outcome: the API goes away
  mid-update, so a failed poll is expected and only the state file decides
  whether it worked.

- **Two owners for update checking.** `install.sh` wrote a second cron entry at
  08:00 that only cached a notice, while the scheduler's task checks and
  installs. New installs get one entry; `update.sh` removes the duplicate from
  existing ones, after copying the cron file aside, matching only the line this
  project wrote.

### Changed

- `publish.sh` now commits the source the release zip was built from.
  `STAGE_LIST` is release metadata and has never covered `backend/lib`,
  `backend/daemon`, `frontend/js` or `tests`, while `make-release.sh` packages
  from the working tree — so 4.6.0 shipped a zip containing two new library
  modules and committed a repository without them. The tag described something
  other than what customers received, and nothing reported the difference.

### Notes

- `tests/test_autoupdate.php` is almost entirely refusals: the one "yes" is a
  line, and the rest is the conditions under which this must not touch a live
  server. It also asserts that `UpdateChecker` and `update.sh` read the same
  manifest and know the same two channels, which is the defect above expressed
  as a test.
- Automatic updates can be switched off in Settings → Updates. Turning them off
  does not disable the daily check, so the panel still tells you what is
  available.

## [4.6.0] - 2026-10-20

Everything in this release comes out of two days of incident response on a live
118-account cPanel server with 503 WordPress installs, compromised since at
least June 2025. 187 malicious files were removed and 235 quarantined, and 150
fake administrator accounts deleted. **Not one of the files that mattered would
have been found by the scanner as it shipped in 4.5.1**, and most of what
mattered was not a file at all.

### Added

- **A heuristic rule engine (`Heuristics.php`).** The existing signatures ask
  one question per rule: "does this regex appear?" Every genuinely dangerous
  file found during the incident answered no to all of them. A rule here is a
  conjunction of conditions, optionally scoped to a path, and it can match
  files that are not PHP at all. Three cases drove it:

  - An arbitrary-file-upload backdoor whose only tell was
    `hash_equals('<32 hex>', $_POST['api_key'])` sitting next to
    `move_uploaded_file()`. Each of those three things is ordinary; together
    they are a shell. Eight live copies, two on accounts a previous sweep had
    declared clean. One of them was `wp-content/advanced-cache.php`.
  - `health-monitor.php`, 456 bytes of entirely documented WordPress calls:
    read `?_wplogin=`, match a token in usermeta, call `wp_set_auth_cookie()`.
    No obfuscation, no eval, no base64 — **no signature will ever match it**.
    What condemns it is that it sits in `mu-plugins`, where nothing has any
    business logging a user in from a query string.
  - A self-healing framework spread across 22 files, including
    `wp-content/db.php` and `object-cache.php` — WordPress drop-ins, which load
    before every plugin on every request. Deleting the mu-plugin and declaring
    it stopped was wrong twice: each of those files could rebuild the other 21.

- **A WordPress database scanner (`WPDatabaseScanner.php`), and a page for it.**
  Until now every module in this product looked at files. Most of what mattered
  was a database row:
  - 148 administrator accounts on one site, inserted straight into `wp_users`.
  - A payload mirrored across `wp_options`, `wp_postmeta` and a draft post
    titled "Cache compatibility notes". Removing every malicious file on that
    site changed nothing; it rebuilt itself on the next request.
  - A login backdoor keyed on one usermeta row, whose loader was the
    456-byte file above and whose dropper had already deleted itself.
  - **92,954 spam messages** relayed in a day through one Contact Form 7 form's
    autoresponder, with nothing on disk modified.

  It reports: rogue administrators, fabricated roles, login tokens, payload
  options, draft-post stashes, mail relays and injected `wp-config.php`. It is
  read-only and has no delete button — see "Notes" below.

- **Sentinel paths in the real-time monitor.** A daemon can report something no
  scanner ever can: that a file has *appeared* somewhere it should not change.
  `wp-content/{db,object-cache,advanced-cache}.php`, anything in `mu-plugins`,
  `wp-config.php` and theme `functions.php` are now reported on sight,
  regardless of content — because the worst backdoor on that server was clean
  by every test available.

- **Recurrence detection.** If a file the monitor has already dealt with comes
  back, that is escalated to critical and labelled as a recurrence, with advice
  to look for the executor rather than delete it again. A mu-plugin was deleted
  and returned twice during the incident, and each round was reported a success.

- **Nightly `wpdbscan` task**, weekly at 03:30, with a wall-clock budget that
  resumes where it stopped rather than scanning the first 200 installs every
  week and the rest never.

### Changed

- **The scanner reads files it never used to.** The hardcoded `*.php` filter is
  gone. The framework stashed an encrypted copy of itself at
  `wp-content/uploads/.<64 hex>.cache` — no PHP extension, so invisible to
  every scan this product had ever run. Selection is now
  `Heuristics::shouldInspect()`, which still takes PHP by extension and adds
  the three drop-in names plus hidden hex-named blobs under `wp-content`. It
  stays bounded; it does not become "read every file on the server".
- **`getPhpFiles()` is a generator and prunes `/home/virtfs`.** It used to
  collect every path before examining any of them. cPanel bind-mounts a copy of
  the filesystem there for *every* account, so walking it makes the cost
  multiplicative — 118 times over on that server. An unbounded walk of `/home`
  pushed load past 35 during the incident. Snapshot and CageFS trees are pruned
  too, and symlinks are no longer followed.
- Threat records carry a `detail` column: why a rule fired, in a sentence. A
  conjunction rule cannot be read off its name, and an operator deciding
  whether to delete a customer's file needs to be told what the file does.
- The real-time daemon evaluates the same conjunction rules as the scanner, so
  an alert and a follow-up scan agree. They must: an operator who sees an alert
  and then runs a scan that finds nothing stops trusting both.

### Notes

- **Nothing in the database scanner is auto-remediated, and that is deliberate.**
  These are judgements about a customer's users and content, and they are wrong
  often enough to matter. On that server an account matching three rogue-admin
  signals was the client's real administrator on a VPN; a site flagged on ten
  `302` responses turned out to be WP Toolkit redirecting bots.
- **`wp-config.php` is parsed as text, never executed.** Running `wp-cli`
  against one compromised site during the incident executed its injected
  `wp-config.php` as root and re-created, as root, the malware that had just
  been deleted.
- **The hash-format test for fake admins is no longer sufficient.** "A raw
  32-char MD5 means SQL insertion" is still true and still found 148 accounts —
  but one tool on that server created administrators with proper bcrypt hashes
  and `user_registered` backdated to 2020–2024. A fabricated *role* turned out
  to be the better detector, and that is now checked in both modules.
- Failed queries are reported as failures, never folded into a finding count. A
  query that errors and a clean site produce the same empty result set, and
  reading one as the other is the easiest way there is to call a compromised
  server healthy.
- `tests/test_heuristics.php` (171 assertions) and `tests/test_wpdb_scanner.php`
  (48) carry real samples from the incident alongside the legitimate code that
  sits next to them — WordPress's own nonce checking, a Redis object cache,
  W3 Total Cache writing generated PHP, a nonce-checked SSO plugin, and
  WooCommerce's `shop_manager` role. The clean samples are the point: a high or
  critical finding deletes without a copy by default. Two real false positives
  were caught by these tests during development and fixed in the rules.

## [4.5.1] - 2026-10-16

### Changed
- The running-scan label shows **paths** rather than account names:
  `/home/alice/public_html` instead of `alice`. The path says which account
  and which part of it is being walked, and since quick and full scans cover
  different trees that second half is the half worth knowing. Many web roots
  are listed as paths too, abbreviated past three rather than collapsed into a
  bare count, with the full list still on hover.
- The label shown the instant a scan starts now uses the same paths the server
  reports on the first poll, so it no longer changes from `alice` to
  `/home/alice` two seconds later.

## [4.5.0] - 2026-10-16

### Added
- **A running scan now says what it is covering.** The job row has always
  carried the scan path and the progress card always ignored it, so a custom
  scan of three accounts looked identical to a full scan of the whole server.
  Paths map back to account names -- "alice", not `/home/alice/public_html` --
  with many web roots counted rather than listed, and a long selection
  abbreviated with the full list kept on hover. It appears the moment the scan
  starts rather than at the first poll two seconds later.

### Fixed
- **The stall warning never cleared.** It was set once and left, so a scan that
  paused briefly -- loading the ClamAV signature database, or working through
  one large file -- displayed "the scan process may not be running" for the
  rest of its life while the counter beside it climbed past 5,600 files. A
  warning that contradicts the number next to it teaches an operator to ignore
  both.
- That warning told operators to check `logs/scanner.log`, which has never
  existed anywhere in the product. Each worker writes to
  `logs/scan_<job>.log`, and the scan status payload now carries the real name.

## [4.4.3] - 2026-10-16

### Fixed
- **Stopping a running scan is now obvious.** The control existed, but it was a
  ghost extra-small button at the far right of the progress row -- the least
  visible element on the page, for the one action an operator urgently wants
  while a scan is loading the server. The toolbar button, which is where they
  are actually looking, read "Scanning..." and was disabled. That button is now
  the stop control while a scan runs: red, enabled, and labelled **Stop Scan**.
  The control beside the progress bar is a full-size danger button.
- Five separate places set that button's label and disabled state by hand,
  which is how it came to disagree with itself. One function owns it now, and
  stopping or finishing a scan clears the followed job so the button reliably
  returns to starting one.

## [4.4.2] - 2026-10-15

### Fixed
- **The custom-scan account picker never appeared, and two other features were
  dead on arrival.** `g()` -- the element lookup nearly every handler uses --
  was declared as a `const g` *inside* two functions and nowhere else, so every
  module-scope caller threw `ReferenceError` the instant it ran: silently,
  inside an event handler, with nothing logged. Three shipped features did
  nothing at all as a result -- the account picker and the adoption of an
  already-running scan (both 4.3.0), and the brute-force ladder preview
  (4.2.0). `g()` is now defined once at module scope.
- The picker is a dialog rather than an inline panel: checkboxes, a filter that
  preserves what is already ticked, select all and clear, and a button that
  stays disabled until at least one account is chosen. Pressing Start Scan with
  Custom selected and nothing ticked reopens it rather than failing.

### Added
- `scripts/check-js-scope.py`, wired into preflight: it fails the build when a
  helper is called from module scope but only declared inside some other
  function. Bracket balance and handler resolution both passed while these
  three features were broken, so neither gate could have caught it.

## [4.4.1] - 2026-10-15

### Fixed
- **Daily and weekly tasks now run at the time they are configured for.**
  `isDue()` required 23h55m to have elapsed since the *last run* before it
  would look at the clock at all, so a single late run pinned a task to that
  later time permanently: every run could drift later and none could drift
  back. On the server that reported this, a malware scan configured for 09:00
  was running at 20:30, `iprep` set for 03:00 ran at 04:18, and `rootkit` set
  for 00:00 ran at 04:19 -- with cron firing correctly the entire time. The
  time-of-day check alone already prevents a double-fire and lets a drifted
  task recover its proper hour.
- An unrecognised `*_schedule` value ran its task exactly once and then never
  again: the never-run shortcut came before the schedule was validated. A
  misconfigured schedule now simply does not fire.

### Changed
- The scheduling decision moved to `backend/lib/Schedule.php` so it can be
  tested. It never had been -- it lived inside a script that runs its tasks on
  include, so the only way to exercise it was to let it fire real scans.

## [4.4.0] - 2026-10-15

### Added
- **`serverscrub schedule`** lists every scheduled task with its schedule, when
  it last ran, and whether it is overdue. There was previously no way to answer
  "is my nightly scan actually running?": the scheduler writes to stdout and
  cron redirects that into `logs/cron.log`, one file holding every task's
  output interleaved. The report is built from the scheduler's own task table,
  so it cannot drift from what is really scheduled.

### Fixed
- **The installer could install a version older than the one just published.**
  `get.sh` reads `latest.json` through raw.githubusercontent.com, which serves
  via a CDN with a short TTL, so for a few minutes after a release it kept
  returning the previous manifest and the installer believed it. Reported
  directly: 4.3.0 was published and the server ended up on 4.2.0. Manifest
  reads are now cache-busted. The archive deliberately is not -- its sha256 in
  the manifest is what guards it, and busting that would defeat mirroring.
- `dist/latest.json` is tracked but was never staged by `publish.sh`, so it sat
  at 4.1.5 while three releases shipped. A tracked manifest that lies is a trap
  for anyone pointing a mirror at `dist/`.

## [4.3.0] - 2026-10-15

### Added
- **Custom scan now picks accounts, with checkboxes.** It previously offered a
  free-text directory box; on a shared server an operator thinks in accounts,
  not paths. The list comes from `/var/cpanel/users` where cPanel is present
  and from the configured scan roots otherwise, and each entry says whether it
  has a `public_html`. Select all and Clear are there for the common cases. The
  request names accounts and the server resolves them against the real account
  list, so a path in the request body cannot send the scanner elsewhere.

### Fixed
- **The nightly scan never ran.** The scheduler marks a task as having run
  whenever its closure returns normally, and the scan task returns normally
  when it defers for a backup. On a server whose JetBackup window covers the
  02:00 scan time, every nightly scan was deferred *and* recorded as run, and a
  `daily` task is not due again for 24 hours -- so it was skipped every night,
  indefinitely. The deferral was right; counting it as a run was not. A task
  that returns `false` now stays due and is retried on the next tick. The same
  applies when a scan is already running at the scheduled time.
- **Quick, Full and Custom scanned exactly the same thing.** `scan_type` was
  written to the database and never read again, so all three walked the same
  tree and took the same time. Quick now scans every account's web root, where
  public code runs and where almost everything gets in; Full scans the
  configured roots entire; Custom scans the chosen accounts. Quick falls back
  to a full scan where no web root exists and says so, rather than silently
  scanning everything under the word "quick".
- **A running scan can now be stopped from any page load.** The Stop button
  lived inside a progress card that appeared only for a scan the current
  browser tab had started, so a scan launched by cron, by another admin, or
  before a page reload could not be stopped from the interface at all. The
  Scanner page now adopts whatever scan is in progress and follows it.
- A custom scan with nothing selected is refused, in the interface and in the
  API, instead of falling back to scanning the whole server.

## [4.2.0] - 2026-10-15

### Added
- **Escalating blocks for repeat offenders.** More than four failed logins from
  one address inside the window now earns a three-hour block; coming back after
  serving it earns six hours, then twenty-four, then a permanent block. The
  strike count — not the attempt count — drives the ladder, so an address that
  returns patiently still climbs it. The ladder is editable per-server
  (`bf_ladder`, in the Brute Force settings panel); leaving off the final `0`
  means the last term repeats and nothing is ever blocked permanently, which is
  a deliberate choice an operator is allowed to make.
- The offenders table now says which term is being served and how long is left,
  and for an address merely being watched, what its next offence will cost.

### Fixed
- **Expired firewall blocks are now actually lifted.** `blockIP()` has written
  `expires_at` since the firewall module shipped, and nothing anywhere ever read
  it: every "temporary" block was permanent at the firewall while the database
  reported a deadline. An operator who believes a block is temporary does not go
  looking for the customer it is silently holding out. `Firewall::expireBlocks()`
  now sweeps them on the schedule. Permanent blocks are never touched.
- **Brute force now blocks at all.** The block path required the address to have
  never been blocked before, and since nothing ever cleared that flag, an address
  was blocked at most once ever — in practice, with nothing expiring anything,
  addresses accumulated hundreds of failures while the page showed "Watching"
  and did nothing. Reported from a live server with 234 and 266 failures listed
  as watched.
- The strike count is no longer pruned on the attempts clock. Attempts are
  evidence and expire in a week; strikes are history and are kept for 30 days
  (`bf_offence_memory_days`), or an attacker returning every eighth day would
  have been blocked for three hours for ever.
- Attempts recorded before a block are discarded when its term ends, so a
  released address is not instantly re-blocked on evidence it has already been
  punished for — which would have collapsed the whole ladder to "permanent"
  within minutes.

### Changed
- The failure threshold default drops from 10 to 5. Existing installs are
  migrated once; a threshold an operator sets afterwards is left alone.
- `bf_block_duration` is removed. It no longer drove anything once the ladder
  landed, and the settings panel offering it was a control that did nothing.

## [4.1.7] - 2026-10-14

### Fixed
- **Quarantine directories the product used to use are now swept.** The
  default quarantine path is derived from the product name, so the rename to
  ServerScrub changed where the product *looks* without moving a single file.
  A server holding two hundred quarantined files in
  `/home/.sentinel-gate/quarantine` had `quarantine status` report `files: 0`
  against the new, empty `/home/.serverscrub/quarantine`. The sweep follows
  each threat row's recorded path and so still expires those files, but
  anything whose record had been retired had nothing left to find it, and
  `pruneQuarantine()` walked only the configured directory — so the old
  location leaked for ever. It is now swept too, and the same applies whenever
  an operator relocates quarantine.
- In a directory that is merely inferred, only files we can name as ours
  (`*.quarantine`) are removed. An operator's own file sitting there is left
  alone however old it is.
- `quarantine status` now lists previous locations and what they hold, so
  `files: 0` can no longer describe the wrong directory without saying so.
- `serverscrub quarantine` usage now lists `sweep`, which it had omitted since
  the subcommand was added in 4.1.6 — running it on an older build printed the
  usage line instead, which read as though the command did not exist.

## [4.1.6] - 2026-10-14

### Fixed
- **Our own working directories are now skipped by name**, not only by
  resolved path. The path check added in 4.1.5 is the precise one, but it
  trusts `quarantine_dir` to still point where the files actually are — and on
  a server renamed from the old product, with quarantine left at
  `/home/.sentinel-gate/quarantine`, a stale setting is exactly when that check
  stops protecting anything. `.serverscrub` and `.sentinel-gate` are skipped
  wherever they appear. A customer's own dot-directory is still scanned; this
  is not a blanket rule.

- **The quarantine sweep can be run on demand.** It only ever ran from the
  nightly scheduler, so a backlog could not be cleared without waiting until
  04:30. `serverscrub quarantine sweep` now applies the retention immediately:
  expiries, reconciliation of records whose file has gone, and retirement of
  resolved records.

  `quarantine prune` deletes files by age and does not touch the log, which is
  why running it left the entries in place.

## [4.1.5] - 2026-10-14

### Fixed
- **The scanner was re-scanning its own quarantine.** Quarantined files *are*
  malware, and nothing stopped the walk entering the quarantine directory. With
  quarantine moved to `/home/.serverscrub/quarantine` — sensible, since that is
  where the disk space is — it sat directly inside the default scan path. Every
  scan then re-detected every file it had already caught, wrote a fresh threat
  record for each, and quarantined the quarantined file.

  That is where a log full of 200 identical entries came from, all pointing at
  quarantine paths, with the account column showing the install directory
  rather than a customer. The quarantine directory is now excluded by resolved
  path (it is configurable, so matching on its name would not do), and any
  stray `.quarantine` file is skipped wherever it sits.

- **The log kept saying "Quarantined" for files that had been deleted.**
  `pruneQuarantine()` removed files by age and never touched the database, so a
  status outlived the thing it described by days. Rows whose quarantined file
  has gone are now reconciled to `deleted`.

- **Records written before per-threat deadlines existed were never swept.**
  Nothing before 3.37.0 has a `quarantine_expires_at`, and the policy pass only
  looks at rows that have one — so they sat at "Quarantined" indefinitely while
  their files were quietly removed underneath. They are now given a deadline
  derived from when they were detected, and the normal rules apply.

- **Threat records were never pruned at all.** Resolved records are now retired
  after `threat_retention_days` (7). Anything still **active** is kept
  regardless of age — an unresolved threat is exactly what the log is for.

### Notes
- The threat list is ordered `detected_at DESC` — newest first. That is now
  pinned by a test, since a log that silently reversed would be read upside
  down without anyone noticing.

## [4.1.4] - 2026-10-06

### Fixed
- **The sidebar still showed the old logo on an updated server.** The markup
  and the file were both correct — the browser was serving a cached
  `icon-64.png`. That filename held the old cropped shield in 4.0.0 and the new
  mark in 4.1.0: same name, different picture. A file whose *contents* change
  between releases is cached exactly as hard as one whose name never changes,
  and images were not being cache-busted at all.

  This is the second half of the same lesson as `charts.js` in 4.1.3. Images
  are now stamped alongside css and js.

- **Images built in JavaScript are stamped too.** Stamping the markup alone
  missed them: the loading mark and the dashboard cards each build their own
  `<img>`. `window.SG_ASSET_V` carries the release version and `assetUrl()`
  applies it, with a test that fails if any image is built without it.

  The product name stays to the right of the mark, unchanged.

## [4.1.3] - 2026-10-06

### Fixed
- **The new dashboard's donut and both bar charts were blank.** The
  cache-busting step stamped a hand-kept list of three files — `app.css`,
  `api.js`, `app.js` — and **`charts.js` was not on it**. So after updating, a
  browser kept the pre-4.1.0 `charts.js`: `Charts` was defined and the older
  charts still drew, but `donut()` and `bars()` did not exist. The dashboard's
  guards correctly skipped those panels rather than throwing, so three sections
  were simply empty with nothing in the console to explain it.

  Everything else on the page — the headline cards, the comparison bars, the
  legend, the alerts — rendered from data, which is why the page looked half
  alive.

- **The release script now stamps every local `css/` and `js/` reference by
  pattern**, not by name. A guard that is a list of filenames is out of date
  the first time someone adds a file, which is exactly what happened here.

- `tests/test_asset_cache.php` fails if any local asset is unstamped or carries
  a stale version, and pins the chart methods the dashboard depends on.
  Verified against the shipped state: an unstamped `charts.js` fails two
  assertions, a stale stamp fails a third.

## [4.1.2] - 2026-10-06

### Fixed
- **The app would not load: the splash covered it permanently.** The call that
  removes the first-load splash was inserted into the wrong function in 4.1.0.
  It landed *after a `return`* in `reltime()`, where it could never run, so
  `openPage()` never dismissed anything. On any server with a session — which
  is every cPanel install — the first and only thing shown was the logo.

  Nothing errored. The app was running perfectly behind a cover that never
  lifted, which is why there was no clue on screen.

  The browser check at the time only exercised the *unauthenticated* path,
  where a separate timer happened to clear it. The broken path was the one
  nobody looked at.

- **The splash can no longer strand anyone.** It is now also removed when the
  window finishes loading, and on a timer, whether or not the render path
  remembered to. Verified by deleting the render-path call entirely: the app
  still becomes usable. A cover that can stick is worse than no cover.

- `tests/test_splash.php` reproduces the exact accident — a `dismissSplash()`
  placed after a `return` — and fails on it, as well as on the failsafes being
  removed or nested where they would never arm.

## [4.1.1] - 2026-10-06

### Added
- **The navigation is pinned by a test.** The dashboard rebuild in 4.1.0 worked
  by inserting markup into the dashboard page, and a mis-placed insertion point
  is one of the easiest ways to damage a single-file UI: land inside the sidebar
  and nav entries vanish; land past the wrong closing tag and a whole page ends
  up nested in another. Neither fails a syntax check, and the only symptom is a
  menu entry that is quietly gone.

  `tests/test_navigation.php` now names all fifteen sidebar entries explicitly
  (a count still passes when one item is swapped for another), checks each has
  a page container and each page is reachable, keeps the three group headings,
  and asserts every piece of the new dashboard markup sits inside the dashboard
  page rather than in the nav or a neighbouring page.

  Verified against both accidents: removing one nav entry fails three
  assertions, and moving dashboard markup into the sidebar fails the
  containment check.

## [4.1.0] - 2026-10-06

### Added
- **The dashboard is rebuilt around period comparison.** Three headline
  figures — threats stopped, web attacks blocked, connections blocked — each
  showing this period, the change against the period before it, and the overall
  total. Below them an attacks-overview donut with this-period-against-last
  bars, an alerts panel, per-day charts for web attacks and for threats, and a
  summary list. The period is selectable (7 / 30 / 90 days).

  A number on its own says nothing about direction, which is why the comparison
  is the centre of the layout rather than a detail.

- **The product icon replaces every spinner.** The full lockup is the
  first-load splash; the icon with a caption underneath is the blocking
  overlay and the per-page loading state. A mark the user already associates
  with the product says *which* thing is working, where a generic ring could
  belong to anything on the page. It sits still for anyone who has asked for
  reduced motion.

- The new icon is now the browser tab icon, the touch icon, and the WHM and
  cPanel plugin icon.

### Fixed
- **Every chart guarded by `window.Charts` has been silently disabled.**
  `charts.js` declares `const Charts`, and a top-level `const` is not a
  property of `window` — so `window.Charts?.timeline` was always `undefined`
  and the guard meant to be defensive turned the chart off instead. The
  brute-force chart added in 3.36.0 had therefore **never drawn once**. Found
  by rendering the new dashboard in a browser rather than trusting it.

### Notes
- The summary reports only what the product actually measures. A metric we do
  not collect is left out rather than shown as zero: "Database infections: 0"
  on a product that never looks at a database is a claim, not a reading, and
  there is now a test that fails if one is added.
- Percentage change has awkward cases. A period with no predecessor reports
  "no earlier period" rather than a fabricated figure.

## [4.0.2] - 2026-10-06

### Fixed
- **The firewall page was never the problem.** Three previous attempts looked
  only at firewall code. The cost was on the licence gate, which runs on
  **every** API request: with a licence key whose cached local key has gone
  stale, `License::status()` called the licence server with a 12-second
  timeout — and a failure was recorded nowhere, so the next request tried
  again, and the next. The firewall page fires three requests and cpsrvd
  serialises them, which is why it was the worst page rather than the only slow
  one.

  A failed check now backs off for 15 minutes, and a check that happens while
  someone is waiting for a page gets a 3-second timeout instead of 12. The
  scheduler and the Refresh button still get a full, unthrottled check, so a
  licence that comes back is picked up promptly.

  Measured: first request 535ms, every request after it **0–1ms**. Each one
  previously paid the full timeout.

### Changed
- **The firewall page loads in stages, behind a blocking overlay.** The three
  calls were awaited together, so the slowest decided when *any* panel
  appeared and the page sat blank until the last landed. Now the counts render
  first, then the rules table, then the blocked list — each drawn as its data
  arrives. The overlay is up for the whole sequence, so the page cannot be
  clicked into a queue of overlapping work while it fills in.

## [4.0.1] - 2026-10-06

### Fixed
- **The installer banner still spelled SENTINEL.** It is ASCII art — the name
  drawn in block characters, not written as text — so no search for the old
  name could find it, and it was the first thing an operator saw when
  installing ServerScrub. It now reads SERVER over SCRUB, in the silver and
  green of the logo. Two lines because eleven letters in that font is 99
  columns, which wraps on an 80-column terminal and turns the banner into
  noise.

  There is now a test that asserts the drawn letters, so a brand name hidden in
  art cannot survive the next rename either.

- **Two more references the sweep could not match**, both because the product
  name wrapped across two comment lines: one in `install.sh` about exempting
  the daemons from LFD, one in `FirewallEngine.php` about licensing. A
  line-by-line replacement cannot see a name split over a newline.

- `backend/signatures/custom.sig` still carried the old name in its header;
  `.sig` was not in the swept extension list.

### Note on what you saw
The install in that session downloaded **3.37.2**, not 4.0.0 — the CDN still
serves the old layout at `/sentinel-gate/code/`, so `get.sh` resolved an old
`latest.json` and fetched an old release. That install was genuinely Sentinel
Gate; it was not 4.0.0 showing old names. The CDN needs the new
`/serverscrub/code/` path before the primary channel will serve 4.x.

## [4.0.0] - 2026-10-06

### Changed — the product is now ServerScrub

Everything that answered to "Sentinel Gate" now answers to ServerScrub: the
install directory, the systemd units, the WHM and cPanel registrations, the
command-line tool, the database file, the WAF include and the logo.

| Was | Is |
|---|---|
| `/usr/local/sentinel-gate` | `/usr/local/serverscrub` |
| `sentinel-gate-monitor.service` | `serverscrub-monitor.service` |
| `sentinel-gate-web.service` | `serverscrub-web.service` |
| `/usr/bin/sentinel` | `/usr/bin/serverscrub` |
| `database/sentinel.db` | `database/serverscrub.db` |
| `sentinel-waf.conf` | `serverscrub-waf.conf` |
| WHM plugin `sentinel_gate` | `serverscrub` |

**Upgrading migrates in place; it does not install alongside.** An existing
server has its database, its quarantined files and its settings under the old
path, so the installer stops the old services, kills the detached scan workers
that outlive them, removes the old cron entries, deregisters the old WHM plugin
and Driver module, and then **moves** the directory — a move, not a copy, so
several hundred quarantined files cannot be left half-written. The database is
renamed along with its write-ahead log, so an uncheckpointed transaction is not
stranded. If something already exists under the new name, the old install is
set aside rather than either being overwritten.

The WAF include is renamed rather than deleted: Apache references it by name,
and removing it would silently drop every rule.

### Added
- The new logo throughout: the login screen, the header mark, the activation
  card, the browser tab icon, and the WHM and cPanel plugin icons. The two
  hand-drawn shield marks are gone — two different shields in one interface is
  one too many.

### Notes
- **You will be signed out once.** The session secret is derived from the
  product name, so existing tokens stop validating. Signing in again is all
  that is needed.
- The release history below is left as it was written. It records what the
  product was called at the time; rewriting it would be a false record rather
  than a rename.
- The internal `SG_` constant prefix is unchanged. It appears in roughly 400
  places, is never shown to a user, and renaming it would multiply the chance
  of one missed reference becoming a runtime fatal for no visible benefit. Say
  the word and it can follow as its own change.

## [3.37.2] - 2026-10-06

### Fixed
- **The firewall page is fast now, and cannot go slow again.** This was
  reported three times. The first fix removed a pointless `csf -l`; the second
  bounded the commands and cached them for 60 seconds. Both missed the real
  problem: **the work was still on the request path.**

  A 60-second cache still means one request a minute pays for an `iptables -L`
  that can sit waiting on the xtables lock — and because cpsrvd serialises
  requests, that one request stalls every other page behind it. Caching made
  the slowness intermittent, which is why it kept being reported after being
  "fixed".

  Nothing on a page load spawns a process any more. `iptables` and CSF are
  measured by the scheduler, once at install, and the page only reads what they
  left behind. Measured with 3,000 blocked addresses: `getStats()` returns in
  **0.4ms**, and the test fails if any shell call reappears on that path.

- **"Not measured yet" is now distinguishable from "zero rules".** Reporting an
  unmeasured server as `0 iptables rules` reads as "no firewall", which is a
  very different claim. There are three states: measured, measured-and-failed,
  and not yet measured.

### Added
- **Every API response carries how long it took** (`ms`), and anything over a
  second is logged as a slow request. Two attempts at this page were spent
  reasoning about which call was slow without ever timing one.

## [3.37.1] - 2026-10-06

### Added
- **Values printed on the attack timeline.** The chart showed the shape of a
  line and nothing else, so a peak could be seen but not read.

  Not on every point: thirty days across three series is ninety numbers on one
  small chart, which is less readable than none. Labels go on the regularly
  spaced points, the most recent one, and **each series' own peak** — never on
  a zero, because a flat run of "0 0 0 0 0" hides the numbers that matter.
  They carry thousands separators, since 97,400 beside 3,174 is otherwise hard
  to compare at a glance.

  Labels are placed around each other rather than at a fixed offset. Offsetting
  by series alone is not enough — two series at *adjacent* dates with similar
  values collide, which put "120" and "58" on top of one another in testing.
  Each label is now moved clear of the ones already placed, flipping below the
  point when there is no room above.

- **Every day has a hover value**, including the unlabelled ones: hovering a
  date shows all three series for it. That covers the rest of the chart without
  printing ninety numbers on it.

### Fixed
- **The timeline only ever showed its first render.** It replaced the `<svg>`
  with `outerHTML`, and the markup it generated carried no `id` — so from the
  second refresh onward `getElementById('timeline-chart')` found nothing and
  the update silently did nothing. `refreshDashboard()` is called from six
  places, so the chart on screen was whatever was true when the page was
  opened. It now replaces the contents and leaves the element alone.

## [3.37.0] - 2026-10-03

### Added
- **What happens to an infected file now depends on how bad it is.**

  | Severity | Action |
  |---|---|
  | high / critical | disabled, then deleted outright |
  | medium | disabled, quarantined, deleted after 5 days |
  | low | disabled, quarantined, deleted after 7 days |

  All three detection paths previously ran the same three lines — "if
  auto-quarantine is on, quarantine it" — so a webshell and a suspicious
  comment were treated identically. They now share one decision in
  `applyThreatPolicy()`.

- **Files are made inert before anything else happens.** Between detection and
  the move, a file is still executable by the web server; every permission bit
  is removed first. If the move or delete then fails, the original mode is put
  back — leaving a customer with an unreadable file *and* the malware still
  present would be the worst of both outcomes.

- **Quarantine is swept on a schedule.** Each file goes when its own deadline
  passes, and anything still present beyond the retention period goes
  regardless — which is what clears files quarantined before deadlines existed
  at all.

### Changed
- **Quarantine retention is 7 days, down from 30.** The seed is
  `INSERT OR IGNORE` and cannot change an existing row, so there is an explicit
  one-time migration. It only ever *shortens* the setting, so an operator who
  deliberately chose less than 7 keeps it, and it is marked so a later
  deliberate change is not overruled by the next upgrade.

### Security
- **A high-severity detection is deleted with no copy kept, so a false positive
  destroys a customer's file permanently.** That is the behaviour that was
  asked for and it is what ships, but it is the sharpest edge in this product,
  so: the path, size and SHA-256 are recorded in the threat row, the log and a
  security event *before* the file is removed, and a note is left in its place
  saying what was taken and that recovery means going to backups. None of that
  restores the file — it means an operator can see exactly what happened.
  `policy_high_action` can be set to `quarantine` to give high severity the
  same grace period as the rest, without turning protection off.
- Per-severity periods are capped by the global retention, so a deadline can
  never promise a grace period the sweep will not honour.

## [3.36.0] - 2026-10-01

### Added
- **Brute-force detection, which the dashboard had been charting since it was
  written.** The attack timeline queries `security_events` for
  `type='brute_force'`; nothing had ever written one, so the line sat flat at
  zero on servers that were certainly being attacked. `rate_limit_ssh` was
  seeded as a setting and read by nothing at all.

  `BruteForce` reads authentication logs — SSH (`/var/log/secure`,
  `auth.log`), cPanel's `login_log`, Exim/Dovecot and pure-ftpd — counts
  failures per source address, and acts when one crosses a threshold inside a
  window. Reading is incremental: an auth log on a server under attack grows
  quickly, and re-reading it from the top every few minutes is how a detector
  becomes the load problem it was meant to report on.

- **A Brute Force page** in the sidebar: counts for 24 hours and 7 days, a
  14-day chart, the offending addresses with the usernames they tried, and
  which log sources were actually found — because "nothing is attacking you"
  and "we are reading nothing" otherwise look identical.

- **Settings that do something**: detection on/off, automatic blocking on/off,
  failures before blocking, the window they are counted in, how long a block
  lasts, retention, and an allow list. Minutes in the interface, seconds in the
  setting.

- **Counts on the dashboard** beside the timeline, with a link through to the
  new page.

- Automatic blocking goes through the existing firewall. Loopback, private
  ranges and allow-listed addresses are never blocked: locking the operator out
  of the server while defending it is not a trade worth making. One event per
  offender per window, not one per failed password, so a single attack cannot
  bury everything else on the dashboard.

### Fixed
- **A found-while-building defect worth recording.** PDO's SQLite driver binds
  every parameter as TEXT. A *column* comparison is unaffected, because SQLite
  applies the column's INTEGER affinity to the text operand — but `COUNT(*)` is
  an expression with no affinity, so `HAVING COUNT(*) >= ?` is false for every
  count. The detector collected failures correctly and then silently never
  crossed its own threshold. The comparison now casts, and a test proves both
  halves rather than trusting the explanation.

## [3.35.0] - 2026-10-01

### Added
- **rkhunter and chkrootkit are installed with the product.** The Rootkit
  Scanner page offered both tools and then reported them "Not installed",
  leaving the operator to work out what to do about it. A tool the product
  offers should be there when the product is.

  On RHEL-family hosts these live in EPEL, and cPanel cautions against enabling
  it because it can shadow packages cPanel manages. So the configured
  repositories are tried first, and only if that fails is EPEL added — with the
  repository left **disabled** and enabled for that single transaction
  (`--enablerepo=epel`). Nothing else on the server is exposed to it, then or
  at any later update.

  Nothing here can fail the install: `RootkitEngine` is built in and needs
  neither tool. `--no-rootkit-tools` declines them outright.

- **rkhunter's file property database is initialised at install**, in the
  background. Until it exists every system binary looks modified, so the first
  scan is a wall of warnings that means nothing.

- `sentinel install-rootkit-tools` retries the install — for a host with no
  network at install time, or an operator who declined and changed their mind.
  The Rootkit page now says this rather than just showing "Not installed".

### Changed
- **Rootkit scanning is nightly by default** (03:00, after the usual backup
  window). The schedule, its settings and its scheduler task all already
  existed and were fully wired, but shipped *unseeded* — so it fell back to the
  code default of weekly. A rootkit that arrives on Monday should not wait
  until Sunday to be noticed.

### Fixed
- The new installer step first landed inside the cPanel-only Apache restart
  block, where a standalone install would have skipped it entirely. There is
  now a test asserting it sits at top level, ahead of that section.

## [3.34.1] - 2026-10-01

### Fixed
- **The newest WAF event was never stored.** The parser only flushed an entry
  when it met the *next* one, so the most recent was always left pending — and
  because the read offset still advanced to the end of the file, it was never
  seen again either. On a quiet server that is every event. Entries are now
  committed when their `-Z--` terminator is read, and the offset only advances
  past entries that are complete, so one still being written is read in full
  next time rather than half-parsed and skipped.

- **The IP column, third attempt — this time tested against the real thing.**
  Both previous fixes were positional and each missed a real layout:

  - The original looked for an address immediately after the timestamp's
    closing bracket, which is where the unique id sits. It matched nothing.
  - 3.34.0 assumed the unique id was always present. Servers without
    `mod_unique_id` have no such token, and it missed all of them.

  Addresses are now found by tokenising the line and taking those that validate
  as IPs, which is true of both layouts and of IPv6. More importantly,
  `tests/test_waf_parse.php` now writes audit logs in each layout, runs the
  real ingester over them, and checks what reaches the database — the only kind
  of assertion that would have caught either bug.

### Added
- `sentinel waf-parse-test [n]` and `waf/parse-test`: show the raw section-A
  lines from this server's log beside what the parser extracted. After getting
  this wrong twice from assumptions about the format, the fix is to be able to
  look.
- `sentinel waf-reingest [--clear]` and `waf/reingest`: read the audit log
  again from the beginning. Events already stored keep whatever was parsed when
  they were ingested, so a parser fix does nothing for them on its own — the
  offset has long since moved past. `--clear` removes the existing rows first,
  because re-reading without it stores a second copy of everything older than
  the 60-second dedup window.

## [3.34.0] - 2026-10-01

### Added
- **Clicking a WAF event opens a detail dialog.** The table truncates the
  message and the URI — the two fields that say what was actually attempted —
  so a row could be read but not understood, and there was no way to see the
  rest. The dialog shows every stored field in full, wrapped rather than cut
  off, and offers the actions that follow from reading one: block the source
  address, check its reputation, or copy the details. Rows are reachable by
  keyboard, and the two IP actions are disabled for events that have no source
  address.

### Fixed
- **Every event was stored with an empty source IP.** ModSecurity's section A
  is `[time] uniqueId clientIp clientPort serverIp serverPort`, and the pattern
  looked for an address immediately after the closing bracket — where the
  unique id actually is. It never matched. The WAF page was therefore listing
  attacks with no way to act on their source, which is most of the value of
  having the log. The server address is now captured separately, and IPv6
  parses.
- **`user_agent` had a column and nothing ever filled it.** It is parsed now
  and shown in the dialog.

### Security
- **The WAF table rendered attacker-controlled data as raw HTML.** Every field
  in it arrives in an HTTP request from whoever is probing the server — the
  URI, the user agent, and the rule message, which quotes the data that
  matched. The renderer interpolated them straight into `innerHTML`, so a
  request crafted to carry markup would execute as script in the dashboard of
  whoever read the log. An attack log is the last place that should be true.

  Every column is escaped now, and the dialog sets `textContent` rather than
  `innerHTML`. Verified in a browser against the shipped renderer with a
  payload in the URI, the user agent and the rule message: it renders as text
  and does not execute.

## [3.33.0] - 2026-10-01

### Fixed
- **The WAF recorded nothing, on every install.** `ingestModSecLog()` existed
  and worked, but its only caller was an API route nothing ever invoked — no
  scheduled run, no call on page load. `waf_events` therefore stayed empty for
  ever, and the WAF page showed no attacks on servers that were certainly
  receiving some. Without events there is nothing to judge a ruleset by, which
  is the point of having them.

  It now runs on every scheduler tick (every 15 minutes).

- **It was also reading the wrong file.** `MODSEC_AUDIT` is
  `/var/log/modsec_audit.log` — the Debian default, and the path our own
  installer writes into its config. cPanel's EasyApache 4 logs to
  `/var/log/apache2/modsec_audit.log`, so on a server using cPanel's own
  ModSecurity there was never a file at our path. The ingester checked
  `file_exists()` and returned 0 silently, which is indistinguishable from a
  quiet server. The path is now resolved against the places ModSecurity is
  actually known to write, remembered once found, and re-resolved if it
  disappears. `waf_audit_log_override` covers anything unusual.

- **Reading is now incremental.** The old version opened the file and read from
  the top on every call. Put on a schedule, that would re-parse the entire
  audit log every 15 minutes — gigabytes of I/O on a busy server — and
  duplicate every entry older than the 60-second dedup window. It now resumes
  from the recorded offset and restarts only when the file shrinks, which means
  rotation.

- **An empty WAF table now explains itself.** "No attacks were blocked" and
  "nothing is reading a log" rendered identically. The page now says which,
  names the paths it looked in, and offers a button to read the log
  immediately.

### Added
- **A blocking busy overlay for actions.** Every request that changes something
  raises it, so the page cannot be clicked into a queue of overlapping work.

  Deliberately not shown for plain reads: the monitor page polls itself every
  15 seconds and an overlay flashing on each poll would be worse than none.
  Showing it is delayed by 180ms so a fast request does not produce a flash
  that reads as a glitch; the count is released in a `finally`, so a thrown
  fetch or an early return cannot strand it and lock the user out of the error
  it is reporting. `API.withBusy()` is available for slow reads.

- `scripts/check-cron-requires.php`, wired into preflight: every class a cron
  script names must be required by it. A scheduled task referencing an unloaded
  class fatals the moment it becomes due, and cron output goes to a log nobody
  reads — so the symptom is a feature that silently never runs. This had
  happened three times: `UserReport`, `RealTimeMonitor` and now `WAF`.

## [3.32.0] - 2026-09-29

### Added
- **Malware scans now stand down during a backup, as the real-time monitor
  already did.**

  Reported with a `top` capture taken during a JetBackup run: the monitor was
  sitting at 1% CPU, correctly suspended, while `clamscan` ran at 58% in
  uninterruptible I/O wait against the same disks rsync was using. The pause
  added in 3.30.0 lives inside the monitor daemon, and a malware scan is a
  separate process that knew nothing about it. The quiet half of the product
  stood down and the loud half did not — and the loud half is the one that
  reads every file on the server.

  A running scan now checks between batches and waits while a backup is in
  progress, rather than abandoning the scan: it resumes and finishes, and a
  sleeping worker costs one idle process. It keeps its lock slot while waiting,
  since a second scan starting because this one is politely asleep would defeat
  the purpose. A stop request still takes effect while it waits, and after
  `scan_backup_max_wait` (4 hours) it gives up and leaves the work to the next
  scheduled run rather than sleeping indefinitely.

  A scan will not *start* into a backup either — `startScan()` refuses, and the
  scheduler defers with a log line instead of trying.

  `scan_pause_on_backup`, on by default. Both halves use the same probe, so
  they cannot disagree about what counts as a backup.

## [3.31.1] - 2026-09-28

### Fixed
- **"Paused — jetbackup" over a server with no backup running.** The detector
  added in 3.30.0 matched `jetbackupd` by name and `/jetapps/` in the command
  line. JetBackup runs a *permanent* daemon, and every JetBackup process lives
  under `/usr/local/jetapps` whether or not a backup is happening — so on any
  server with JetBackup installed the monitor suspended itself immediately and
  never resumed. Real-time scanning was permanently off on exactly the servers
  the feature was written for, and the process responsible was an idle daemon
  at 0% CPU, invisible in a CPU-sorted `top`.

  Matching now asks "does this mean a backup is running", not "is this part of
  the backup software". The always-on daemons are excluded explicitly
  (`rt_backup_exclude`), and a JetBackup match requires a command line naming a
  queue or job rather than an install path. `rsync` is unchanged: it only runs
  while it is transferring.

  The same defect was in `RealTimeMonitor::backupProcesses()`, the PHP probe
  added in 3.31.0 — which means auto-resume could never have fired either, as
  the probe always believed a backup was in progress.

- **A pause now records what matched.** The pid and command line are stored and
  shown in the UI, so "Paused — jetbackup" can be checked rather than argued
  with.

- **A suspension could outlive the daemon that set it.** The flags live in the
  database and only the daemon writes them; one killed while suspended never
  reaches its resume path, and its replacement starts with no suspension in
  memory so it never clears them either. The daemon now clears a leftover
  suspension at startup, and the status API refuses to report a suspension when
  the daemon is not running or when the flag has outlived the configured
  maximum.

- **The Real-Time Monitor page never refreshed itself.** It loaded once when
  opened and then showed that snapshot until Refresh was pressed — so a state
  that changes on its own, which is the entire point of pausing and
  auto-resuming, was routinely wrong on screen. The page and the dashboard
  widget now poll every 15 seconds while visible, and stop when they are not,
  when a start/stop is mid-flight, or when the tab is in the background.

## [3.31.0] - 2026-09-28

### Fixed
- **The monitor could not be turned on at all once a backup had finished.**
  `stop()` gained `systemctl reset-failed` in 3.30.1; `start()` did not. A unit
  sitting in `failed` will not start, and once systemd's start rate limit is
  reached it refuses outright with "start request repeated too quickly" -- so
  pressing Start achieved nothing, however many times it was pressed. Starting
  now clears a failed unit first, and recognises the rate-limit refusal and
  retries after resetting it.

### Added
- **Monitoring comes back on its own once the backups are done.** A `rtguard`
  task runs on every scheduler tick -- cron already fires the scheduler every
  15 minutes -- probes for JetBackup and rsync directly in `/proc`, and starts
  the monitor once they have gone.

  This is a different problem from the pause added in 3.30.0. That one lives
  inside the daemon and suspends its scanning; it works only while the daemon
  is running. A daemon that has been *stopped* can do nothing for itself, so
  something outside it has to notice the backup has ended. Without that, a
  monitor that went down during a backup window stays down until a person
  notices and presses Start.

- **It will not overrule a deliberate decision.** Stopping the monitor while no
  backup is running records that somebody wanted it off, and auto-resume leaves
  it off. Stopping it *during* a backup does not record that: it reads as "off
  for the backup", which is the case this exists to undo. Starting it by hand
  clears the flag either way.

- `rt_autostart_after_backup` (on by default) and a toggle in the Real-Time
  Monitor settings card. Auto-starts are recorded as security events, so the
  monitor coming back is visible rather than silent.

- An `every` schedule cadence, meaning every scheduler tick. Previously a
  schedule string the scheduler did not recognise fell through to "not due",
  which is indistinguishable from being switched off.

## [3.30.6] - 2026-09-28

### Fixed
- **Killing a clamscan did nothing, because the worker immediately started
  another.** Reported as processes being "spawned immediately" however often
  they were killed. That is the worker doing exactly what it is built to do: it
  forks one `clamscan` per batch, so killing one ends that batch and the next
  begins. The worker is what has to die, and it has to die *first*.

  `Scanner::killRunawayScans()` does it in the only order that works: note each
  worker's `clamscan` children while the parent link still exists, kill the
  workers so nothing can spawn a replacement, then kill the children that were
  noted. Doing it the other way round is what makes `clamscan` look immortal.

- **A running scan could become invisible, and nothing could then stop it.**
  Two faults combined:

  `reapStaleJobs()` marked any job with no recorded `worker_pid` as
  `interrupted`. Workers started before 3.30.1 never recorded one, because the
  column did not exist then -- so after an upgrade a perfectly live scan was
  declared dead. Its row stopped showing as running, `liveScans()` could no
  longer see it, and `stopAllScans()` found nothing to stop.

  Meanwhile `isCancelled()` accepted only `cancelling` and `cancelled` as a
  reason to stop, so a worker whose job had just been marked `interrupted` read
  that as "carry on" -- and carried on scanning, forking a `clamscan` per batch,
  with no row anywhere accounting for it.

  Jobs with no recorded pid are now matched against the processes actually
  running (by `--job-id=` in the command line) and the live worker is adopted
  rather than declared dead. `isCancelled()` now treats any status that is not
  `running` or `pending` as a stop -- including a row that has been deleted
  outright.

- `Scanner::scanWorkerPids()` finds scan workers in `/proc` rather than trusting
  the database about what is executing, and `stopAllScans()` kills the ones no
  row accounts for. `sentinel scan-reap` and `scan-stop-all` now report what is
  actually running rather than what the table believes.

  Only `clamscan` processes parented by our own workers are ever killed. cPanel
  runs its own `clamscan` for mail, and nothing here matches on process name.

## [3.30.5] - 2026-09-28

### Changed
- **One scanner process. `scan_max_concurrent` now defaults to 1**, reverting
  the 2 that shipped in 3.30.4.

  The reasoning that makes 1 the right number rather than a cautious one: each
  `clamscan` loads the entire ClamAV signature database into its own memory --
  650MB to 1.3GB per process on the reporting server. A second concurrent scan
  therefore buys a second copy of that database and two processes queued on the
  same disks. It does not halve the runtime, and it is the mechanism by which a
  server ends up with six of them and no CPU left.

  The value remains a setting, still clamped to 1-4, so an operator who wants
  more can have it deliberately.

### Fixed
- **An upgrade from 3.30.4 would silently have kept the old limit of 2.** The
  settings seed is `INSERT OR IGNORE`, which by design cannot change a row that
  already exists -- so changing the shipped default alone would have left every
  3.30.4 install running two scanners. There is now an explicit migration that
  resets the stored value.

  It is marked so it runs exactly once: an operator who later sets this to 2 on
  purpose keeps that choice rather than having every subsequent upgrade quietly
  overrule them.

## [3.30.4] - 2026-09-28

### Fixed
- **Upgrading did not stop the scans that were already running.** 3.30.3 added
  the guard that prevents new scans from stacking, but nothing dealt with the
  ones already on the server. Those workers are detached, so nothing else stops
  them: they keep running the *old* code against a database the installer has
  just migrated, and they keep their `clamscan` processes. Installing now stops
  every running scan as its own step, before the new scheduler can start any,
  and clears stale slot locks.
- **`Scanner::reapOrphanClamscans()` was never going to help here.** It
  deliberately skips any process group whose worker is still alive, because it
  is an *orphan* reaper -- so on a server with several live scans it correctly
  reported them and killed nothing. That is right for a reaper and wrong as a
  cleanup tool, which is what was missing.
- **`stopScan()` stops one job.** With several scans stacked up, stopping them
  meant finding every job id first. Added `Scanner::stopAllScans()`, the
  `scanner/stop-all` route, and `sentinel scan-stop-all`.

### Changed
- **The concurrency limit is now 2 by default, and configurable, rather than
  a hard 1.** 3.30.3 enforced a single scan; that was a choice made without
  being asked for. `scan_max_concurrent` defaults to 2 and is clamped to 1-4 --
  clamped because each `clamscan` loads the entire ClamAV signature database
  into its own memory (650MB-1.3GB observed), so raising it multiplies memory
  and disk contention rather than dividing the work.
- The worker's lock is now one file per permitted slot rather than a single
  exclusive lock, so the cap is enforced at the filesystem no matter what
  started the scan.
- `scanner/running` reports the live scans and the cap, not just the newest job.

## [3.30.3] - 2026-09-28

### Fixed
- **Nothing limited how many scans ran at once.** Reported from a live server:
  six `clamscan` processes together, each holding 650MB-1.3GB of RSS and taking
  roughly half the CPU.

  `Scanner::startScan()` inserted a job and spawned a detached worker with no
  check for one already in progress, and every route into it -- the UI button,
  the CLI, the scheduler -- did exactly that. Concurrency is not a tuning
  question for this program: every `clamscan` process loads the entire ClamAV
  signature database into its own memory, so six scans meant six copies of the
  same database and six processes competing for the same disks. One scan that
  finishes sooner is strictly better.

  There is now a single-flight guard in `startScan()`, and an exclusive
  `flock()` in the worker that covers what the guard cannot see: a cron entry
  firing during a manual scan, duplicate cron entries left by an upgrade, or
  the script run by hand. A worker that loses the race records `skipped` and
  exits 0, because declining to stack a second scan is the correct outcome and
  not something to page anybody about.

- **The scheduler started one scan per configured path, in parallel.** It
  called `startScan()` in a loop, and each call spawns a detached worker
  immediately -- so three scan paths meant three scans and three `clamscan`
  processes every scheduled run, by design. It now starts one job covering
  every path, and the worker walks them in turn, honouring a stop request
  between paths as well as between batches.

- **A killed worker left its job at `running` for ever**, since a process that
  is killed never reaches the code that sets a final status. Enough of those
  and the database claims several scans are in progress when none are. Stale
  jobs are now reaped and recorded as `interrupted` -- never as `done`, which
  would report an abandoned scan as a completed one.

- **A single `clamscan` invocation had no time limit.** One was found holding
  13 minutes of CPU and 1.3GB of RSS on one file, blocking its worker for all
  of it. Each batch is now bounded by `timeout(1)` (`scan_batch_timeout`,
  600s); threats reported before the cut-off are kept, and only the rest of
  that batch is lost.

- New `scanner/reap` route and `sentinel scan-reap` command to clear dead jobs
  and kill `clamscan` processes their workers left behind. Orphans are matched
  by process group against a dead worker, never by process name: cPanel runs
  its own `clamscan` for mail, and a name-based reaper would kill that too.

### Security
- **Stopping a scan could have signalled the web server.** `posix_setsid()`
  fails when the process is already a group leader, and 3.30.1 fell back to
  whatever `posix_getpgid(0)` returned -- the process group of whatever
  launched the worker, which is cpsrvd or php-fpm. `stopScan()` signals that
  group, so stopping a scan would have sent `SIGTERM` to every process in it.
  The group is now recorded only when the worker genuinely leads it; otherwise
  nothing is stored and only the worker pid is signalled.

## [3.30.2] - 2026-09-23

### Fixed
- **The dashboard's Real-Time Monitor widget did the opposite of its label.**
  It was populated only by `toggleMonitor()`, so on a fresh dashboard it kept
  whatever the markup shipped with -- a green "Active" badge -- while the
  module-level `monitorRunning` stayed `false`. The button reads "Stop" in the
  HTML, so the first click called **start**. Reported as "I cannot turn it
  off"; it was turning it on.

  The dashboard now loads the monitor status when it refreshes, the widget
  ships as "Checking…" with the button disabled rather than asserting a state
  it has not read, and `toggleMonitor()` refuses to act before the first status
  load rather than acting on a guess.
- **The Scanner page never read the auto-quarantine setting.** The
  "auto-quarantine off" line was hard-coded in the markup and corrected only by
  `loadSettings()`, which runs on the Settings page. Opening the Scanner page
  directly showed the default whatever the toggle was set to, so the toggle
  looked like it did nothing. The setting itself was always honoured by the
  scanner; only the display was wrong. The page now reads it on load, and says
  "state unknown" if the read fails instead of asserting "off".
- **The firewall page could hang the whole dashboard.** `iptables -L` takes the
  xtables lock, and on a CSF server lfd rewrites rules continuously, so that
  call can sit waiting for a lock another process holds. cpsrvd serialises
  requests, so one stuck call stops every page responding -- not just the
  firewall one.

  Every shell command on that path is now bounded twice over: `-w 2` gives
  iptables a limited wait for the lock instead of an unlimited one, and
  `timeout(1)` bounds the command in case the binary ignores `-w`. The iptables
  count and the CSF status are cached for a minute, since neither changes
  between page refreshes and each costs a fork. The cheap database counts are
  read before anything forks, and a failing call can no longer reject the whole
  page load.
- A count that could not be taken was reported as `0` rules and the status line
  printed "iptables active" regardless -- both of which read as a working
  firewall with nothing in it. An unavailable count now says so.
- The Real-Time Monitor **page** badge showed a green "● Running" for a monitor
  that was up but scanning nothing, and for one deliberately paused for a
  backup. Both now have their own state, as they already did on the dashboard.

## [3.30.1] - 2026-09-23

### Fixed
- **The scanner's Stop button did not stop anything.** It cleared the progress
  poller, hid the progress card and announced "Scan stopped" — without telling
  the server. The scan carried on at full speed with clamscan running flat out.
  The button did not fail to stop something; it reported a stop that had never
  happened.

  Two things are worth separating here. The real-time monitor's Stop button
  stops the monitor daemon, which never runs clamscan — it uses its own pattern
  engine. clamscan belongs to a **scan**, and there was no way to stop a scan
  at all: once started it ran to completion whatever the operator did.

  Stopping now happens on both sides, because either alone is unreliable. The
  job is marked `cancelling`, which the batch loop checks between batches and
  exits cleanly with its partial results recorded; and the worker's process
  **group** is signalled, which reaches the clamscan it is currently blocked
  on. Signalling the worker alone would leave that clamscan to finish its
  batch, which on a large file takes a while — the reported symptom.

  The worker now detaches into its own session (`posix_setsid`) and records its
  pid and process group on the job row, so there is something to signal. A
  scan stopped part-way is recorded as `cancelled`, never as `done`: writing
  `done` over a partial scan tells the operator the tree was examined when most
  of it was not. Any clamscan still present after the signal is counted and
  reported rather than glossed over.

- **A failed systemd unit could not be cleared from the dashboard.**
  `systemctl stop` on a failed unit succeeds and leaves the state exactly where
  it was, so the service card showed "failed" indefinitely — and once systemd's
  start rate limit is reached it refuses to start the unit again until it is
  reset. Stopping now runs `systemctl reset-failed` when the unit is in that
  state, which is what leaves the service in a condition Start can act on.
- The `reset-failed` check read `$detail['state']`, a key `serviceDetail()`
  does not return; it returns `active`. The check would never have fired.
- The PID fallback in the monitor's stop path signalled only the process, not
  its group.

### Added
- `scanner/stop` and `scanner/running` routes, and `Scanner::stopScan()`,
  `runningJob()` and `isCancelled()`.

## [3.30.0] - 2026-09-23

### Added
- **Real-time monitoring now stands down while a backup or bulk transfer is
  running, and resumes when it finishes.** JetBackup walks every account on the
  server and rsync streams the result off-box; a real-time scanner trying to
  keep up is competing with the backup for the same disks at the moment the
  server can least afford it.

  While one is detected the monitor keeps reading inotify events -- so the
  kernel queue does not overflow, which is not a state it recovers from
  cleanly -- and discards them instead of scanning. The polling fallback skips
  its filesystem walk entirely, and deliberately does **not** refresh its
  baseline while paused: doing so would adopt everything the backup window
  changed as the new normal, so a file planted during the pause would never be
  reported. The first pass after resuming compares against the state from
  before the backup.

  Detection reads `/proc` directly rather than forking `pgrep` every twenty
  seconds, matches on process name with a JetBackup command-line fallback, and
  cannot match the monitor itself. Both the inotify and polling loops consult
  it, so the behaviour does not depend on whether `inotify_simple` happens to
  be installed.

- **Settings for it**, in the Real-Time Monitor card that saves them: an
  on/off toggle (on by default), the process names to watch for
  (`jetbackup,rsync` by default), how long to wait after they disappear before
  resuming, and a maximum suspension.

### Security
- **The pause is capped, because it is a trigger anyone on the box can pull.**
  Matching on a process name means a process merely *named* `rsync` is enough
  to suspend scanning, so someone who can start a process could otherwise
  suppress monitoring indefinitely. Past `rt_backup_max_suspend_secs` -- four
  hours by default -- the monitor resumes regardless and raises a security
  event, and a wildcard in the process list is rejected rather than matching
  everything. Suspending and resuming are both recorded as events, with the
  length of the gap, so an unusual pause is visible rather than silent.
- **A pause is reported as its own state, not as "Active".** The daemon is
  running while suspended, so a check for "running" alone rendered a green
  badge over a monitor that is deliberately not scanning -- claiming protection
  that is paused. The badge now reads "Paused", names what is running, and the
  card states plainly that changes made during the window are not scanned in
  real time and that the next scheduled scan covers them.

### Fixed
- The first `poll()` of the detector waited out a full check interval before
  looking at anything. Starting the daemon in the middle of a nightly backup
  therefore meant scanning hard for the first twenty seconds -- precisely the
  case this feature exists to avoid.

## [3.29.0] - 2026-09-23

### Added
- **Sentinel Gate now appears in the Security section of cPanel for every
  user**, not only in WHM, and the page behind it is a real one.

  Two things stood in the way. The menu entry was gated on a cPanel feature
  that was only ever enabled in `/var/cpanel/features/default`, so every account
  on a reseller's own feature list -- which is most accounts on a reseller box
  -- had the entry hidden. And the page behind it was a redirect to the WHM
  dashboard, which authenticates against WHM, so any user who did reach it
  landed on a login they could never pass. The entry is no longer feature-gated,
  and the flag is written to every feature list rather than only `default` for
  operators who want to add the gate back.

- **A per-user security page.** It shows that account's detected threats, its
  WordPress/Joomla/Drupal installations with versions and whether an update is
  available, and any changed files -- with paths relative to the account's home.

  It reads exactly one file: `~/.sentinel-gate/report.json`, written by the
  privileged side after each scan. It does not talk to the API or the database,
  and it must not: the database directory is `0700 root` and the data is
  server-wide, so reaching it from a page every hosting customer can load would
  require either a setuid helper or loosening those permissions, and both would
  hand every customer on the box a route to the whole server's security data.
  Reading a file in the caller's own home makes cross-account disclosure
  impossible by construction rather than by a filter someone has to maintain.

- **`UserReport`**, which generates those files as root. Every write here is
  root writing into a directory a hostile user can rearrange, so it refuses to
  follow a symlinked home or report directory, verifies the home is owned by
  the account it names, creates the directory without creating parents, and
  renames the report into place rather than opening whatever is already there.
  It is scheduled hourly, generated during install so the plugin is not empty on
  day one, and rebuildable with `sentinel user-reports`.

### Fixed
- A table a module has not created yet -- `cms_installs` before CMS Guard has
  ever run -- raised a PDOException that aborted report generation. As the
  hourly task, for every account on the server. A module that has not run yet
  means nothing to report, not that reporting is broken.
- `scripts/preflight.py` walked only `backend/` and `scripts/`, so the new
  `cpanel/` page -- the file with the widest audience in the product -- had
  neither the empty-file nor the parse gate applied to it. That is the same
  blind spot that shipped a zero-byte `config.php` in 3.19.2.
- The release archive now carries `cpanel/`, and `tests/test_packaging.php`
  fails the build if the user page is missing: without it the installer has
  nothing to copy and the menu entry opens a blank page for every customer.

## [3.28.0] - 2026-09-23

Six reported faults and four requested features, from one production session.

### Fixed
- **The Log Analyzer showed a blank window.** The sidebar has carried a
  `data-page="logs"` entry since the navigation was written, but no matching
  page section ever existed and `showPage()` had no case for it, so clicking it
  hid whatever was open and rendered nothing. It had never been built. There is
  now a Log Analyzer page with per-day selection, level filtering, search and
  download, backed by two new routes. A test asserts that every sidebar entry
  has a page and every page is reachable from the sidebar, so a nav item
  pointing at nothing cannot ship again.
- **Scanner settings had no save control.** The schedule, run time, day and
  scan type could all be changed, and the only save button sat in a different
  card further up the page. The Scanner card now has its own, which re-reads
  the settings afterwards and states when the next scan will run.
- **IP reputation never checked the server's own addresses.** The scheduled job
  re-checks addresses that have *attacked* the server -- a different question --
  and the UI only pre-filled the first server IP into a manual lookup box. A
  server IP landing on a blocklist, which is what quietly breaks outbound mail,
  was checked by nothing at all. Every address the host sends from is now listed
  with its own verdict, checkable on demand and swept by the daily job, which
  raises a security event when one is listed.
- **File integrity monitoring detected changes and then reported none.**
  Detection was correct the whole time; the return values were not.
  `createBaseline()` never returned the `hashed` count the UI displayed, so
  every baseline said "0 files hashed", and `runCheck()` returned *arrays* of
  affected files under keys the UI added together as if they were numbers --
  and the scheduler logged a `changed` key that did not exist, so a scheduled
  check reported "0 change(s)" however much tampering it found. Both now return
  scalar counts alongside the detail. `tests/test_integrity.php` baselines a
  real tree, edits, adds and deletes files, and asserts each is reported.
- **CMS Guard could not justify its own verdict.** The minimum versions were
  hard-coded -- WordPress 6.4, a 2023 release -- so sites well behind current
  were reported as up to date, and the table showed a version and a bare "!"
  with no indication of what it was compared against. Thresholds are now
  settings with current defaults, each row carries the version it was judged by
  and a risk level, and the list is ordered worst-first.
- **The firewall page was slow for three avoidable reasons.** `iptables -L
  INPUT` ran without `-n`, so it resolved every address in the ruleset back to
  a hostname one DNS lookup at a time; `csf -l` was executed and its output
  discarded without ever being read; and `csf --version` was forked on every
  call. The first is the one that turns a page load into tens of seconds on a
  server with a few hundred blocks.

### Added
- **Bulk resolve for security events**, with a select-all checkbox and a bar
  that stays visible with its buttons disabled until rows are ticked. Resolving
  a single event previously returned success unconditionally, including for an
  id that matched no row; it now reports what actually changed. Resolving is
  also admin-gated, which it was not.
- **The quarantine location is visible and editable in Settings**, with a
  read/write test that actually writes and reads back rather than trusting
  `is_writable()`, and a move that relocates existing files. Quarantined files
  are evidence and are moved, never deleted. The settings page no longer names
  the old root-partition path as fact.
- **A rootkit scan schedule**, which the scheduler has honoured since it was
  written -- nothing in the UI could set it, so it ran on its weekly default.
  The intervals offered are only those `isDue()` implements: an option outside
  that set saves cleanly and then never fires.
- **Confirmation that cPanel users and resellers follow the server version.**
  The WHM UI copy is refreshed from the installed frontend on every
  registration, an update re-runs registration, and the cPanel user entry point
  redirects to the live install rather than holding its own copy. Asserted by
  test rather than assumed.

### Security
- Security event fields -- type, source IP and target -- were interpolated into
  the events table unescaped. They come from the requests of whoever attacked
  the server, so this rendered attacker-controlled markup into the page of the
  operator reviewing that attack. The same applied to CMS install paths, which
  a hosting customer chooses. Both are escaped.
- The events table declared seven columns and rendered six: the Description
  cell was missing entirely, so every cell after it was shifted one column left
  and the Status column rendered empty.

## [3.27.5] - 2026-09-23

Fixes for five faults seen in one production install run, none of which
anything in the pipeline had an opinion about.

### Fixed
- **The firewall engine was initialised with php-cgi**, which rejects `-r`
  outright, so the installer reported its firewall backend as a php-cgi usage
  screen and then warned that initialisation had failed. `php` and
  `/usr/bin/php` are not interchangeable on a cPanel box: the latter is
  routinely a symlink to php-cgi, and the former is often the EasyApache Perl
  wrapper. The installer now resolves one interpreter at startup by asking each
  candidate what SAPI it is and taking the first that answers `cli`, and every
  PHP call -- including the cron entries and the boot-time firewall restore
  unit, which bake in an absolute path -- goes through it.
- **`install.sh: line 622: : No such file or directory`, twice.** `MANIFEST`
  was defined further down the script than the firewall section that appends to
  it, so those two redirects ran with an empty filename. The definition block
  also opens the file with `>`, so even had they worked the keys would have been
  truncated away and the uninstaller would never have known about the firewall
  service it was meant to remove. `MANIFEST` is now defined at the top, outside
  the `--register-only` guard, since the cPanel registration section appends to
  it in both modes.
- **ClamAV signatures downloaded successfully and were then reported missing.**
  The search list held distro paths only; cPanel keeps its database under
  `3rdparty/share/clamav`. The installer now asks `clamconf` where the database
  lives and derives a path from the `clamscan` actually in use before falling
  back to a fixed list.
- **`install_plugin` failed for both cPanel themes** with `lacks the required
  parameter "icon"`, leaving the plugin to appear only through the legacy
  dynamicui fallback. The icon is now copied in beside `install.json` and
  declared in it, and in the dynamicui conf.
- **The post-install self-test failed a working installation.** It demanded a
  cPanel Perl shebang on the WHM CGI and ran `perl -cw` over it -- left over
  from when that CGI was Perl. It is a `/bin/sh` dispatcher, and the
  installer's own API check returned JSON in the very same run. The test now
  takes the interpreter from the shebang, checks it exists, and syntax-checks
  with it. Two further false alarms in the same run: the AppConfig check looked
  for `acls=all` while the installer deliberately writes `acls=any` and called
  the field missing, and `pgrep -x cpsrvd` never matches because cpsrvd
  rewrites its process title, so it warned that cpsrvd was down on a server
  actively serving WHM.

### Added
- `tests/test_install_wiring.php`: asserts the interpreter resolution, that no
  call bypasses it, the manifest ordering, the ClamAV search paths, the plugin
  icon, and that the self-test no longer contains the three stale assertions.

## [3.27.4] - 2026-09-23

### Fixed
- **The release package carried build leftovers.** v3.27.3 shipped
  `backend/daemon/__pycache__/monitor.cpython-310.pyc` and `-312.pyc` --
  bytecode compiled on the maintainer's machine for interpreters no target
  server runs, since cPanel hosts are on Python 3.6. Nothing broke, because
  Python only loads a `.pyc` matching its own version, but the staging step
  should copy the source tree rather than whatever happens to be sitting in it.
  `__pycache__`, `*.pyc`, `*.pyo` and `.DS_Store` are now pruned, and
  `tests/test_packaging.php` fails the build if any reappear.
- **The release could not be built on the maintainer's machine at all.**
  `make-release.sh` called `zip`, which Git Bash on Windows does not ship, so
  publishing stopped at `zip: command not found`. It now falls back to Python's
  `zipfile`, setting the mode bits explicitly so the packaged shell scripts stay
  executable (zipfile would otherwise write them 0600).

## [3.27.3] - 2026-09-23

### Fixed
- **A routine update aborted and rolled itself back**, printing
  `Unsuccessful stat on filename containing newline at
  /var/cpanel/ea4/ea_php_cli.pm line 87`.

  On cPanel the `php` on PATH is not PHP. It is a Perl wrapper that selects an
  EasyApache interpreter, and when the argument it is given contains a newline
  it tries to stat that argument as a filename and dies -- before any PHP runs
  at all. The scripts passed several multi-line `php -r "..."` payloads, so the
  wrapper exited non-zero, `set -euo pipefail` turned that into an abort, and
  the error trap restored the previous version. A working update was discarded
  over how the script that applied it was formatted.

  All ten payloads across `install.sh`, `update.sh`, `test.sh` and
  `uninstall.sh` are now single-line, which the wrapper accepts. Two `//`
  comments inside one of them became `/* ... */` so they could share a line.
  Nothing else about them changed.
- **Database migrations no longer run from a `-r` payload at all**, and can no
  longer fail the update. They run from a temporary file using a verified CLI
  interpreter, and a failure is now a warning: `Database::get()` applies
  migrations on first use anyway, so throwing away a good code update over a
  hiccup here was the worse outcome.
- **The update printed a wall of 404s before succeeding.** The download chain
  tried `builds/` and `v<version>/` ahead of `dist/`, which is the path that
  actually exists, and asked every channel for all three. It now tries `dist/`
  first and gives up on a host after two failures -- a host that is down does
  not come back for the next URL.

### Added
- `tests/test_shell_php.php`: asserts no shipped script contains a multi-line
  `php -r`, and parses every payload with `php -l` so a collapsed line cannot
  hide a `//` comment that swallows the rest of it. The shell scripts are the
  one part of the product nothing else exercises -- they run as root on the
  customer's server, where a mistake is found by the customer.

## [3.27.2] - 2026-09-23

### Fixed
- **The bulk Quarantine/Delete buttons were missing from the malware scanner.**
  They shipped in 3.26.0, but into the wrong table: the patch anchored on the
  first `<thead>` in the file, which belongs to the dashboard's events table.
  They were also a `<div>` placed directly inside `<table>`, which browsers
  hoist out of the table or discard. The buttons existed in the source and were
  absent from the page they were asked for.

  They now sit above the threats table, outside the table element.
- **The bar was hidden until something was selected**, so anyone looking for a
  way to act on several files saw nothing and reasonably concluded it had not
  been built. The bar is always visible and the buttons enable once rows are
  ticked.
- The empty-state row still spanned 8 columns after the checkbox and View
  columns were added, so "no threats detected" rendered short of the table.

### Notes
- The test that should have caught this asserted only that `threat-bulk-bar`
  existed *somewhere* in the markup - true of a bar in the wrong table, in
  invalid HTML. It now asserts where it sits, that it is not nested inside a
  table, that the buttons are present and enabled by selection, and that the
  empty-state colspan matches the real column count.

## [3.27.1] - 2026-09-23

### Fixed
- **Updating was impossible on the server that most needed the update.**
  `update.sh` copied `${INSTALL_DIR}/quarantine` and `logs` into
  `/var/backups/sentinel-gate` on every run - duplicating, on the same root
  partition, the very directory that had filled it. The update replaces only
  `backend/`, `frontend/` and `whm/`, so neither was ever at risk and neither
  needed copying. The backup now holds the database, `mode.php` and custom
  signatures: the things an update can actually destroy.
- **Nothing ever pruned those backups**, so every update since installation was
  still on disk. The most recent three are kept (`SG_KEEP_BACKUPS` to change it).
- **The update now checks for free space before touching anything**, and refuses
  with the sizes of quarantine and backups plus the commands that free them,
  rather than failing part-way through.

## [3.27.0] - 2026-09-22

Quarantine filled a live server's root partition. Three separate faults, any one
of which was enough on its own.

### Fixed
- **Quarantine defaulted to a directory on the root filesystem.**
  `QUARANTINE_DIR` was `SG_ROOT . '/quarantine'`, i.e.
  `/usr/local/sentinel-gate/quarantine`. Quarantine *moves* infected files
  there, so on a hosting server - where customer data is a separate and far
  larger volume - a busy scan fills `/` and takes the machine down. A security
  tool must not be the cause of the outage.

  It now defaults to `/home/.sentinel-gate/quarantine`, which is where the files
  being quarantined already live: there is space for them, and the move stays on
  one filesystem, which is also faster. `quarantine_dir` still overrides it.
- **Nothing ever removed anything.** Quarantine grew without limit, so a server
  scanning nightly keeps every infected file it has ever seen until the disk is
  gone. Files older than `quarantine_retention_days` (30 by default, 0 to keep
  everything) are pruned daily, along with per-scan logs, which were also one
  file per scan and never cleaned up.
- **Nothing checked free space before writing.** Quarantining now refuses if the
  move would take the target volume below 5% free, and says so. Leaving the file
  in place is recoverable; a full disk is not.

### Added
- Existing installs are **migrated on update**: if quarantine sits on a
  different filesystem to `/home`, its contents are *moved* there and the
  setting updated. Files are never deleted - they are evidence, and one may be a
  customer's only copy of something. Anything that cannot be moved is left where
  it is and reported.
- `sentinel quarantine status | prune [days] | move <dir>` - see where it lives
  and how much it holds, prune it, or relocate it to another volume without
  editing the database by hand.

## [3.26.0] - 2026-09-22

### Fixed
- **Quarantine and delete failed with no explanation.** `quarantine()` used
  `rename()`, which cannot cross a filesystem boundary - and on a hosting server
  `/home` is routinely a separate volume from `/usr/local`, so it failed with
  EXDEV on exactly the files it exists to handle. It now falls back to
  copy-then-unlink, verifying the copy before removing the original: losing a
  customer's file while trying to protect it is worse than leaving the malware
  in place.

  Both routes also returned `['success' => bool]` and nothing else, so the
  reason never reached the user. They return the reason now - cross-device move,
  unwritable directory, or a file marked immutable with `chattr +i`, which looks
  like a permissions problem and is not.
- **Delete marked a threat removed even when the file was still there.**
  `@unlink()` failing was ignored and the row was updated regardless, so the
  dashboard could report malware deleted while it sat untouched on disk. The row
  is only updated after the unlink is checked.
- **The threats table rendered file paths unescaped.** A file name is
  attacker-controlled; interpolating it into `innerHTML` made the table an XSS
  sink in the dashboard of a security product. Every value in the row is escaped.
- **Refresh buttons appeared dead.** They always refetched - which is why the
  handler check passed - but nothing on screen changed, so on an idle server a
  working refresh and a dead button looked identical. They now disable, show
  progress and stamp the time data last arrived.

### Added
- **Select-all and bulk actions** in the malware scanner: tick individual rows
  or the header box, then quarantine or delete the selection. Destructive
  actions are confirmed first, each file is attempted independently, and
  failures are reported per file with their reason rather than one pass/fail
  for the batch.
- **A read-only file viewer.** Inspect what is inside an infected file without
  running it: the server reads the bytes with `file_get_contents` - never
  including or evaluating them - and the dialog inserts them with `textContent`,
  so a payload made of markup is displayed as characters. Binary files are
  described rather than dumped, and the read is capped at 256 KB.
- `scripts/check-js-syntax.py`, in preflight. There is no Node on the build
  machine, so the only JavaScript validation this project ever had was a regex
  brace counter that mis-handled template literals - it reported a different
  imbalance for correct code and could not distinguish a real error from its own
  confusion. Every front-end change until now shipped unparsed.

## [3.25.2] - 2026-08-28

### Fixed
- **The real-time monitor daemon never started.** It died on its first line with
  `ValueError: Unrecognised argument(s): force` - `logging.basicConfig(force=)`
  requires Python 3.8, and cPanel's RHEL-family hosts ship 3.6. systemd
  relaunched it in a loop, `systemctl start` returned 0 because the process HAD
  launched, and the dashboard reported "Monitor started" over a daemon that had
  already crashed. The logging setup is 3.6-compatible now.
- **A crash loop was indistinguishable from a running daemon.** `is-active`
  answers "active" while systemd is restarting a process on a loop. Status now
  reads `ActiveState` *and* `SubState`: `running` means up, `auto-restart` means
  it is being resurrected. `start()` waits for the unit to settle and returns
  failure - with the restart count and the daemon's last log lines - instead of
  reporting success over something that is crashing.

### Added
- `scripts/check-python-compat.py`, in preflight: the daemon and cron scripts
  are checked against **Python 3.6**, the oldest version the target servers ship.
  The test suite runs on the development machine's interpreter, which is far
  newer, so it proved nothing about the customer's - which is exactly how a
  3.8-only keyword argument shipped.

  Its own first version used a line-by-line regex and reported "compatible"
  about the very call that was crashing the daemon, because `basicConfig(`
  spanned five lines. It uses the AST now.

## [3.25.1] - 2026-08-28

### Fixed
- **"Threat Breakdown - Loading..." never resolved on a clean server.** Every
  chart returned early on empty data, leaving the static placeholder in place.
  So the *good* outcome - a scan finding nothing - rendered as a panel stuck
  loading. Charts now draw an explicit empty state.
- **Monitor start/stop felt laggy and unreliable.** `systemctl` takes seconds and
  the daemon needs longer still to write its PID file, but the button returned
  immediately: a second click could race the first, and the state it flipped to
  was assumed rather than observed.

  It now disables both buttons while working, shows "Starting…"/"Stopping…",
  polls the server until the reported state matches what was asked for, and says
  so plainly when a command was accepted but did not take effect - instead of a
  success toast over a monitor that is not running.

## [3.25.0] - 2026-08-28

### Changed
- **Auto-quarantine now ships disabled.** Quarantine *moves* a detected file
  into `/usr/local/sentinel-gate/quarantine`, which is on the root partition. On
  a hosting server whose customer data lives on a separate volume, an
  enthusiastic scan can fill `/` - and a security tool that takes the server
  down has done more damage than the file it moved. Detection is unchanged;
  threats are recorded either way, and acting on them is now opt-in.

- **Existing installs are not touched.** Settings are seeded with
  `INSERT OR IGNORE`, so a server where quarantine was deliberately enabled
  keeps it. Silently disabling a protective action during an update is not a
  change to make on someone's behalf without saying so - turn it off in
  Settings, or with the command in the release notes.

### Fixed
- The scanner page stated "auto-quarantine enabled" as fixed text regardless of
  the setting. It reports the live value now.
- The Settings toggle explains what enabling it costs, and that detection
  continues without it.

## [3.24.1] - 2026-08-28

### Added
- **A Save button in the Real-Time Monitor section.** The limits were committed
  only by the page-level "Save Changes" at the top of Settings, so editing a
  value here meant leaving the section to commit it, with no confirmation that
  these particular values had landed.

  It reports the outcome in place, and reads the stored values back from the
  server afterwards rather than echoing what was typed - a value outside the
  accepted range is clamped, so showing the typed number would misreport what is
  actually in force.

## [3.24.0] - 2026-08-28

### Fixed
- **A scan did nothing at all.** Under cpsrvd the API runs as `php-cgi`, so
  `PHP_BINARY` *is* `php-cgi` - and php-cgi refuses to run a script from the
  command line without `REDIRECT_STATUS`. The background worker exited on its
  first line, the job row stayed at zero, and the scan appeared to hang. This
  was introduced in 3.20.0, replacing "the bare `php` might not be on PATH" with
  "the interpreter is definitely the wrong SAPI". The worker now uses a binary
  confirmed to report `PHP_SAPI === 'cli'`, asked rather than guessed from the
  filename.
- **Failing requests were invisible.** `if (!res?.success) return;` appears
  throughout the UI: it renders nothing and logs nothing, so a failing endpoint
  looks exactly like a button that was never wired up. HTTP failures are now
  reported centrally, with the server's own explanation. 401 and 402 keep their
  existing handling.
- **Monitor start/stop said only "Action failed".** It now reports why - the
  daemon script missing, systemd refusing, the unit not installed - which is the
  part that makes it actionable.
- **The resource limits could not be edited without first selecting Custom**, and
  the fields were hidden until you did, so the section read as preset-only. The
  limits are always visible, always editable, and editing one switches the
  profile to Custom automatically, so a typed value is never discarded because
  the profile was left on a preset. Selecting a preset fills the fields with the
  numbers that preset stands for.

### Added
- `scripts/check-ui-handlers.php`, in preflight: every `onclick`/`onchange` in
  the markup must resolve to a function that exists. A handler pointing at a
  renamed or never-written function does nothing when clicked - no error, no
  request, nothing - and no other check in this project could see it.

## [3.23.1] - 2026-08-28

### Fixed
- **A licence with no renewal date displayed the customer's name as its expiry.**
  The expiry fell back to `registeredname` when `nextduedate` was absent, which
  is not a date and not something to show in that field.
- A "Free Account" licence returns `nextduedate` as `0000-00-00`. That was shown
  verbatim; it now reads "No expiry".

Both are display-only - validity has always come from the licence status, not
from these dates.

## [3.23.0] - 2026-08-28

Licensing now works against the WHMCS Licensing Addon v3.1.

### Fixed
- **Activation failed on a correctly licensed server.** `diagnose-hash` against
  the live server showed the addon signs with `md5(check_token)` - an **empty**
  secret - and its configuration stores no secret at all. Every release from
  3.21.1 treated that normal state as a misconfiguration, refused to activate,
  and directed the operator to find a value in WHMCS that does not exist.

  The client verifies against the empty secret now. An explicit
  `SG_LICENSE_SECRET` is still honoured for a licence server that does use one.

### Changed
- **The verification secret and the local-key salt are now separate values**,
  which they always should have been. They serve different purposes: one must
  match the licence server, the other only has to be stable and secret on this
  machine.

  Using one value for both was wrong in both directions, and actively harmful
  once that value turned out to be empty - anyone who knew the scheme could mint
  an "Active" local key for any server. The local salt is now 32 random bytes
  generated per installation, stored locally and never transmitted.
- Cached local keys from earlier versions no longer validate and are re-checked
  against the licence server once. No action is needed.
- The "licensing secret is not set" warning is gone from the licence panel: on
  this addon that is the correct state, so the warning would have shown on every
  properly configured server.

## [3.22.2] - 2026-08-28

### Added
- **`sentinel license diagnose-hash`** - identifies how the licence server
  actually signs its replies, by testing candidate formulas against a real
  response.

### Notes
- The WHMCS Licensing Addon v3.1 stores **no secret** in its configuration.
  Confirmed against a live install: `tbladdonmodules` holds only `version`,
  `access`, `clientverifytool`, `maxreissues` and `logprune`. The premise behind
  every licensing message since 3.21.1 - that a shared secret exists and must be
  copied across - was therefore wrong, and no amount of searching the WHMCS UI
  would ever have produced one.

  The client's verification formula, `md5(secret + check_token)`, comes from
  WHMCS's published sample client. Since this addon has no secret to configure,
  either that sample does not apply to v3.1 or the value is derived elsewhere.
  Guessing further is not worth another release, so this command determines it
  from the wire instead.

## [3.22.1] - 2026-08-28

### Added
- **`sentinel license try-secret <value>`** - tests a candidate secret against
  the live licence server without storing it. Finding the right value otherwise
  meant writing each guess into `mode.php` and re-running activation: editing
  live configuration to answer a question, and leaving the wrong value in place
  when the guess was wrong.

### Notes
- `probe` should have existed before any of the licensing fixes, not after
  seven releases of changing one variable at a time. Three genuinely different
  failures all surface as "Invalid" from the client side, and the tool that
  distinguishes them is worth more than any wording change to the messages that
  cannot.

## [3.22.0] - 2026-08-28

### Added
- **`sentinel license probe`** - sends exactly what the real licence check sends
  and shows exactly what comes back, including the raw response.

  Several genuinely different failures all surface as "Invalid", and no message
  can distinguish them from the client side alone: the addon not being installed
  at the configured URL, the key being unknown to WHMCS, and the shared secret
  not matching. probe() reports which one it is, and prints the licence status
  the server actually returned. The secret is never included in the output, so
  the result can be pasted into a support conversation as-is.

## [3.21.5] - 2026-08-28

### Fixed
- **`sentinel license secret` accepted the example text from its own
  instructions.** The documented invocation was
  `sentinel license secret 'YOUR-WHMCS-ADDON-SECRET'`, and that literal string
  was pasted - which is exactly what a copy-pasteable example invites.

  The result was worse than setting nothing: the install reported
  `secret_configured: yes` while holding a value the licence server has never
  seen, so the diagnosis shifted from "no secret" to "secret mismatch" and sent
  the operator looking for a discrepancy between two values when only one of
  them was ever real.

  The documented placeholders are refused now, with a message saying where the
  real value lives and how to generate one. Values under 8 characters are
  refused too, since a licensing salt is not three letters.

## [3.21.4] - 2026-08-28

### Fixed
- **One condition was reported two different ways.** The unconfigured-secret
  guard added in 3.21.1 was only in `activate()`. `status()` therefore still
  contacted the licence server and reported *"the response was signed with a
  different secret than this server is configured with"* - describing an unset
  secret as a mismatch, and sending the operator to compare two values when one
  of them does not exist. Confirmed on a live server reporting
  `secret_configured: false` alongside the mismatch message.

  The guard now lives in `evaluate()`, the path every licence operation goes
  through, so status, activation and refresh give the same explanation and none
  of them contacts the licence server when no reply could be verified.
- Both messages name `sentinel license secret <value>` and say the value comes
  from WHMCS, rather than naming a file to hand-edit.

## [3.21.3] - 2026-08-28

### Added
- **`sentinel license secret <value>`** - sets the WHMCS licensing addon secret
  without hand-editing PHP. 3.21.1 correctly reported that the secret was unset,
  but the only remedy offered was editing `mode.php` over SSH. That file is
  required by `config.php`, so a stray quote there is a fatal on *every* request
  - a worse outcome than the licensing problem being fixed.

  The command edits only the one line, escapes the value properly (a secret is
  an arbitrary string; quotes and backslashes are legal), verifies the result
  parses with `php -l` *before* putting it in place, and keeps a backup. The
  value is never echoed back or logged: it is the salt that makes a cached local
  key unforgeable.
- The licence panel's warning now shows that command rather than telling the
  operator to edit a file.

## [3.21.2] - 2026-08-28

### Fixed
- **The version in the sidebar never changed, however many updates were
  applied.** An install first set up on 3.18.2 kept reporting 3.18.2.

  `mode.php` is written once at install time and recorded `SG_VERSION`. It is
  deliberately not rewritten by updates - `install.sh --register-only`, the path
  `update.sh` takes, leaves it alone so the licensing secret survives. In 3.19.6
  `config.php` was reordered to load `mode.php` FIRST, to silence a redefinition
  warning, and that frozen version started winning.

  This was a regression introduced by that reordering. The sidebar was the
  visible symptom; the update checker comparing against a frozen version was the
  serious one.

  `SG_VERSION` describes the code, not the installation, so `config.php` now
  defines it before including `mode.php` and the installer no longer records it
  there. Existing installs are migrated: the frozen line is stripped from
  `mode.php`, everything else - the licensing secret above all - is left exactly
  as set, and a backup is kept.
- The migration runs on `--register-only`, so an ordinary `update.sh` applies
  it. Placing it with the other install-time work would have skipped precisely
  the installs that need it.
- The **build now stamps the sidebar version label**. It had only ever been
  updated by hand as part of a release, so it drifted whenever a release was cut
  any other way.
- `build.py` stamps the frontend before running preflight rather than after. A
  test asserting the stamp could otherwise never pass: the build that would
  apply it refused to run because the test had not passed yet.

## [3.21.1] - 2026-08-28

### Fixed
- **A correct licence key was rejected as invalid on a server whose licensing
  secret was never set.** Activation reported "License response failed
  verification", which reads as a problem with the key. It is not: the response
  hash is `md5(secret . check_token)`, exactly as the WHMCS licensing addon
  computes it, so while `SG_LICENSE_SECRET` is still its shipped placeholder no
  reply from the licence server can ever verify and every key is refused.

  `secretConfigured()` had existed since licensing was added and **nothing ever
  called it**, so an unconfigured server was indistinguishable from a bad key.
  Activation now checks before contacting the licence server and reports
  `Unconfigured` with the file and setting to fix, stating plainly that the key
  is not the problem.
- A genuine hash mismatch on a *configured* server now says the response was
  signed with a different secret than this server holds - a configuration
  mismatch between the plugin and the WHMCS addon - rather than implying the key
  is bad.
- `status()` carries `secret_configured` on every result, and the licence panel
  warns before a key is entered rather than after it has been rejected.

### Notes
- The verification maths is unchanged and now pinned by a test. If it ever
  drifts, activation fails on correctly configured servers, which is a worse
  failure than the one fixed here.

## [3.21.0] - 2026-08-27

### Added
- **Resource profiles for the real-time monitor.** Reported as putting excessive
  load on a live server. Settings now offers Light / Balanced / Thorough /
  Custom, controlling files examined per second, maximum file size, process
  priority, poll interval, inotify watch ceiling, repeat-event window and
  directory exclusions. Custom values are clamped: a rate of 0 would mean an
  unthrottled monitor, so the floor is 1.
- Limits are **re-read roughly every minute**, so calming a loaded server down no
  longer needs a daemon restart.
- Status reports the profile the daemon actually applied and the live watch
  count, rather than only what was configured.

### Fixed
- **Polling mode was the real cost.** It walked every watched path and stat()ed
  EVERY file each interval, holding a path-to-mtime map for the whole tree.
  Against /home on a shared host that is millions of syscalls per pass, for ever.
  It now filters by extension *before* stat() (a string compare instead of a
  syscall), tracks only files it would ever scan, bounds the tracked set, and
  yields between directories.
- **inotify had no watch ceiling**, and an exhausted kernel watch limit was
  swallowed with every other error - leaving the monitor covering a fraction of
  the tree while reporting itself healthy. The cap is a setting, ENOSPC is
  reported explicitly, and the capped state is visible in status.
- **Repeated events for one file were each scanned in full.** An editor save or
  a deploy produces several events per path; they are coalesced now.
- The monitor asks for **idle I/O priority**. The load here is mostly disk, and
  `nice` only covers CPU.

### Notes
- The existing CPU slider only ever set process priority and the pause between
  scans. It could not stop the monitor walking the filesystem, which is what
  actually loaded the server; it remains, and applies to scans as before.

## [3.20.0] - 2026-08-27

Module audit, items 2 to 5. Minor rather than patch: modules that were never
run now run on a schedule, and the write paths became testable.

### Fixed
- **Real-Time Monitor showed "Active" beside empty counters.** `service_active`
  was actually `isServiceEnabled()` - enabled means "starts at boot", not
  "running now". `isRunning()` also trusted only the PID file, which the daemon
  writes itself into tmpfs, so a lost file made a running monitor look stopped.
  Systemd is consulted now, and enabled/active/installed are reported
  separately. A monitor that is running but has reported no activity for an hour
  is shown as "No activity" rather than green.
- **Bot Shield, CMS Guard, rootkit and file integrity were never run by
  anything.** The cron dispatcher had exactly three tasks: scan, sigs, iprep.
  Every one of those panels reads a database table, and nothing wrote to those
  tables unless a human pressed a button, so they showed zero for ever. All four
  are scheduled now.
- **Security Events had two writers in the whole product** - a failed login and
  one firewall path - so the page was empty even on a server actively finding
  malware. Malware detections and bot blocks now raise events.
- **The scan file count never moved.** `files_scanned` was written once, when
  the job finished, and the value was `countFiles()` re-walking the directory
  afterwards - a census of files present, not a count of files examined. A scan
  stopped part-way left 0 for ever. ClamAV is now run in batches with progress
  recorded after each, and the pattern engine reports as it walks.
- **The scan worker was launched with a bare `php`.** That relies on PATH; the
  API runs under cpsrvd, which is not a login shell. It uses PHP_BINARY now.
- **`Firewall` and `IPReputation` ended the request from inside a library** -
  printing their own JSON and calling `exit()` on an invalid address. That
  bypassed the router's envelope and would have killed a cron task mid-run. They
  throw now, and the router maps bad input to 400 instead of 500.

### Added
- `tests/test_monitor.php`, `test_scheduler.php`, `test_scanner_progress.php`,
  `test_write_paths.php` - 86 new assertions. The suite is 211.
- Command runners are injectable in `RealTimeMonitor`, `FirewallEngine` and
  `WAFInstaller`. The write paths all end in `nft`, `csf` or `apachectl`, none of
  which exist on a development machine, which is precisely why they were the
  last untested part of the product. The tests assert the decisions - which
  command would be issued, what happens when Apache rejects the config, whether
  state is persisted only on success - without pretending the tools are present.
- `scripts/check-calls.php` now checks `(new Foo())->bar()` as well as static
  calls. It immediately caught `(new FileIntegrity())->checkAll()`, a method
  that does not exist, in the new scheduler code.

## [3.19.10] - 2026-08-27

Module audit, item 1 of 5: CMS Guard.

### Fixed
- **CMS Guard reported "0 websites" on a server hosting several WordPress
  sites.** Two independent bugs, either of which alone produced that number.

  Discovery only ever looked at `glob("/home/*/public_html")` - the primary
  document root of each account. On cPanel every addon domain and subdomain has
  its own document root, and WordPress is routinely installed in a subdirectory
  (`/public_html/blog`). Against a fake hosting tree the old logic finds 1 of 3
  installs; it now reads document roots from `/var/cpanel/userdata`, which is
  cPanel's own authoritative record of every domain, and searches up to three
  levels below each one. `wp-content`, `vendor`, `node_modules` and similar are
  skipped so a plugin's sample config cannot register as a phantom install.

  The panel also read `d.total` while the API returns `total_installs`, so the
  counter displayed 0 regardless of what was found. The demo fixture used
  `total`; the real shape had drifted and only the demo was ever exercised.

- **"No scan has run yet" was indistinguishable from "no CMS found".** Both
  showed 0, and the first is what every fresh install shows - which reads as a
  broken product rather than as a next step. `getStats()` now reports
  `last_scan_at` and `ever_scanned`, and the panel says which case it is.

### Added
- `tests/test_cmsguard.php` - builds a fake hosting tree (document-root install,
  subdirectory install, addon domain, CMS-free account, `/var/www/html`, and a
  document root known only to cPanel userdata) and asserts each is classified
  correctly. Includes a demo-versus-real shape check, which caught the `total`
  drift the moment it was written.

## [3.19.9] - 2026-08-27

### Fixed
- **The scan progress percentage was `Math.random()`.** A scan that had examined
  zero files displayed "51 per cent". The value was
  `Math.min(99, Math.floor(Math.random() * 5) + 50)` - a number between 50 and
  54, refreshed every two seconds, with no relationship to anything. In a
  security product this is not cosmetic: it makes a dead scan indistinguishable
  from a working one, and once one number on screen is known to be invented,
  none of them can be trusted.

  There is no honest percentage available - a scan walks the filesystem without
  counting it first, so the total is genuinely unknown until it finishes. The
  bar is now indeterminate while running, and the panel shows the real file
  count from the job row, which was always available and always truthful.
- **A stalled scan looked identical to a running one.** The scan runs detached,
  so the UI cannot observe it dying. A job whose file count has not moved for
  about 30 seconds now says so and points at `logs/scanner.log`.
- **Log Analyzer had no client code at all.** The `logs` module has existed
  server-side throughout; `api.js` simply had no method that called it, so the
  page could never load anything.

### Added
- `tests/test_ui_honesty.php` - fails the build if `Math.random()` or a demo
  fixture value reaches a rendered element outside clearly-named demo code, and
  asserts that every server module has at least one client method. That second
  check is what catches a page like Log Analyzer shipping as navigation with no
  backing calls.

## [3.19.8] — 2026-08-27

A regression suite, and a guarantee that none of it ships.

### Added
- `tests/` — 93 assertions across six files, run in preflight so no release can
  be packaged while any of them fails. Every test is pinned to a fault that
  actually reached a production server, and names it: the truncated and then
  zero-byte `config.php`; `getallheaders()` under the CGI SAPI; the WHM login
  form that should never have appeared; `Database::getSetting()`, which does not
  exist; `Logger::write()`, which is private; routing that searched for a
  literal `api` path segment; `error_reporting(0)` hiding *and* discarding
  errors.
- `tests/test_packaging.php` asserts against the **finished zip**, not the build
  script's intentions — the two have diverged before. It checks that `tests/`,
  `scripts/`, and the 36MB bundled PHP interpreter are absent, that every file
  the product needs is present, that no packaged PHP file is empty, and that the
  package declares the version its filename claims. `build.py` runs it after
  zipping and deletes the archive if it fails.

### Fixed
- **The trial marker path was machine-global and unmockable.** `installedAt()`
  read `/var/lib/sentinel-gate/installed-at` directly, so tests both depended on
  and corrupted real state — a marker left by an earlier run reported an expired
  trial on a fresh install. `License::markerPath()` honours `SG_INSTALL_MARKER`,
  which the test bootstrap points into its sandbox. The default is unchanged.

### Changed
- The test runner treats a crashed test file as a failure. Its first version
  reported "71 assertions passed" while two files had died with fatals — a
  harness that cannot fail is not a harness, and that is the same false-pass
  shape as `php -l` accepting an empty file and the call checker skipping an
  unreadable one.
- `build.py` names `tests/`, `scripts/` and `php/` as never-packaged and fails
  the build if any appears in the archive, rather than relying on them merely
  being absent from the include list.

## [3.19.7] — 2026-08-27

Nothing in this project's pipeline had ever *run* the code it shipped. Every
gate checked it statically, so a method that did not exist was invisible until
the one request that used it reached a customer. That is the actual defect
behind the blank dashboard, the failing scanner, firewall, WAF and IP
reputation — one runtime `Error` each, in code that parsed perfectly.

### Fixed
- **`Database::getSetting()` does not exist — the method is `setting()`.** It was
  called from **11 sites** across `License.php` (7), `cron/scheduler.php` (2),
  `Scanner.php` and `WAFInstaller.php`. Because `License::status()` fatals and
  every feature route consults the licence, this single typo took down the
  dashboard, scanner, firewall, WAF and IP reputation together.
- `sys_getloadavg()` is called without a guard. It is absent on some hosts (and
  on Windows), which turned the whole dashboard payload into a 500.
- API errors now return the exception message, file and line. "Internal server
  error" with the cause hidden in a log file cost several diagnosis cycles that
  one line on screen would have ended.

### Added
- `scripts/check-calls.php` — verifies every `Foo::bar()` exists on `Foo` and is
  public, using `token_get_all()` rather than regex. A regex draft of this check
  missed 7 of the 11 call sites above, because its string-stripping ate real
  code; PHP's own lexer classifies strings, comments and heredocs exactly. An
  unreadable file aborts the run rather than reporting a pass.
- `scripts/smoke.php` — executes all 25 read-only API routes through the real
  router in a throwaway install and requires JSON from each. Only
  side-effect-free routes: nothing starts a scan, writes a firewall rule or
  touches the network. This is what would have caught every fault in this
  release, and in the three before it.
- Both run in preflight, so no release can be packaged without them passing.

## [3.19.6] — 2026-08-27

The dashboard reaches the API now. These are the faults behind the panels that
loaded but stayed empty.

### Fixed
- **Every page that consults a licence went blank.** `License::log()` called
  `Logger::write()`, which is **private** — an `Error`, not a warning, so the
  leading `@` suppressed nothing. Worse, `log()` is called from the `catch` block
  in `status()`, so the fatal *replaced* whatever it was reporting. It now uses
  the public `Logger::info()`, wrapped so logging can never be the thing that
  breaks a request.
- **"Constant already defined" on every request.** `config.php` defined
  `SG_ROOT`/`SG_VERSION` and then included `mode.php`, which set them again.
  `mode.php` is now loaded first and every define in `config.php` is guarded, so
  the file is correct against any vintage of `mode.php` — which matters because
  `install.sh --register-only`, the path `update.sh` takes, does not rewrite it.
- **Scheduled tasks still died with "Undefined constant SG_DB".** Cron entries
  written before 3.19.4 load `mode.php` only, and `update.sh` does not rewrite
  cron, so fixing the installer was not enough on its own. `Database.php` now
  derives `SG_DB` from `SG_ROOT` when it is absent.
- The dashboard shows the server's actual error rather than directing the reader
  to a log file they then have to go and read.

### Added
- Preflight scans for calls to non-public methods across classes. `php -l`
  cannot see these — they are runtime `Error`s, not syntax errors — and this one
  cost a release. Verified by reintroducing the bug: the gate rejects it.

## [3.19.5] — 2026-08-27

### Fixed
- **The dashboard showed a login screen that could never succeed on cPanel.**
  cpsrvd refuses to execute any CGI in the WHM docroot that is not registered
  with AppConfig, answering with a 403 HTML page:

      WHM is configured to disallow execution of unregistered applications
      when logged in as root or a reseller with the "all" ACL

  Only `sentinel_gate.cgi` was registered, so the dashboard loaded while every
  request to the separate `api.cgi` was refused. `api.js` could not parse the
  403 HTML, every candidate endpoint failed, auto-login never completed, and the
  page fell back to its default state — the login form.

  This survived several releases because the shell bypasses cpsrvd entirely:
  invoking `api.cgi` from a root prompt worked perfectly, and did so right up
  until the browser was finally asked to make the same call.

  The registered CGI now serves both. A request carrying `?r=` is handled as the
  API; anything else returns the dashboard. Static assets are unaffected —
  cpsrvd serves css/js/images as files rather than as applications, which is why
  they always loaded.

  Registering a second application would also have worked but adds a second WHM
  menu entry, and `permit_unregistered_apps_as_root` would weaken the server to
  suit this plugin. Neither is acceptable when one entry point does the job.

- The stale `api.cgi` is removed on upgrade, and `./api.cgi` is kept in the
  client's candidate list only so a part-upgraded install still finds an
  endpoint.

## [3.19.4] — 2026-08-27

The backend reached a working state in 3.19.3 — `auth/auto-login` returns a valid
token and `auth/status` is clean. These are the faults its own error logs then
exposed.

### Fixed
- **Every scheduled task died with "Undefined constant SG_DB".** Three CLI entry
  points (the cron scheduler, the update checker, the firewall boot unit) loaded
  `mode.php` instead of `config.php`. `mode.php` records the install mode and
  paths but does not define `SG_DB`, so `Database::get()` threw on every run —
  meaning scheduled scans, signature updates and IP reputation checks were all
  failing silently. They now load `config.php`, which includes `mode.php` itself.
- **A PHP warning on every request.** `config.php` defines `SG_ROOT` and
  `SG_VERSION` and then includes `mode.php`, which redefined both. The defines in
  `mode.php` are now guarded, so it can be included from either direction.
- **`https://<host>/sentinel-gate/` served a dashboard that could never work.**
  On cPanel that Apache copy has no PHP handler and would run as the web user
  regardless, yet it looks identical to the real UI and fails every API call —
  an old bookmark lands on a login form that cannot succeed. It now redirects to
  the WHM plugin. The hostname is resolved client-side, so nothing is baked in.
- The plugin page is served `Cache-Control: no-store`, so an updated dashboard
  is never masked by a cached copy of the previous one.

## [3.19.3] — 2026-08-27

### Fixed
- **3.19.2 shipped a zero-byte `config.php`.** A bump script wrote it with
  `open(path,'w').write(open(path).read())` — opening for writing truncates the
  file *before* the read runs, so it read back empty and wrote nothing. Since
  every PHP file requires config.php, and the runtime guards test constants it
  defines, the API answered "Direct access denied" to everything. This is almost
  certainly what truncated the same file originally. Restored from the last good
  commit, repaired, and re-stamped.
- **The WHM plugin still showed a login form.** SSO was attempted only when
  `detectMode()` had already succeeded, so one failed request left the user at a
  password prompt on a server where WHM had authenticated them. SSO is now
  attempted unless the install is positively known to be standalone; the
  endpoint refuses in standalone mode anyway, so asking is always safe.

### Changed
- The dashboard **opens in its own tab** instead of inside the WHM content
  frame. When framed it moves to a new tab, falling back to a single prominent
  link when the popup is blocked (a blocked popup is expected, not an error).

### Added
- `scripts/preflight.py` and `scripts/build.py`. The release was being built by a
  throwaway script in a temp directory, so every gate lived in `make-release.sh`
  — which cannot run on the machine releases are cut on, because there is no
  `zip` and no system `php`. Both now live in the repository and run everywhere.
- Preflight rejects **empty** PHP files. `php -l` reports success on a zero-byte
  file, so the parse gate passed 3.19.2's empty config.php cleanly. It also
  asserts config.php defines the constants the runtime guards require, and that
  its `SG_VERSION` matches `./VERSION`.
- The packaged zip is re-checked after zipping, so a payload cannot ship with an
  empty or absent config.php even if the source tree looked fine.

## [3.19.2] — 2026-08-27

### Fixed
- **`backend/config/config.php` was truncated mid-file and had been for at least
  eight releases.** It ended part-way through a string literal in the `RBL_FEEDS`
  array — `'spamco` — so the file was a parse error, and since every other PHP
  file requires it, *nothing* server-side could run. It never surfaced because
  the API returned 501 before PHP was ever asked to parse it; the moment 3.19.1
  got PHP actually executing, this was the first thing it hit. The array is
  closed and the missing entries restored.

### Changed
- The build's syntax gate now uses a repository-local PHP interpreter and
  **fails the build when no interpreter is available**, instead of warning and
  continuing. The gate added in 3.19.0 looked for `php` on PATH; releases are
  built on Windows, where there is none, so it skipped itself every time while
  printing a reassuring line. That is precisely how a file truncated mid-string
  shipped eight times. Set `SG_ALLOW_UNVERIFIED=1` to build without it
  deliberately.
- All 27 PHP files now parse. This is the first release where that has ever been
  verified rather than assumed.

## [3.19.1] — 2026-08-27

### Fixed
- **Every authenticated request died under cpsrvd.** `Auth::requireAuth()` called
  `getallheaders()`, which exists under mod_php and PHP-FPM but not under the CGI
  SAPI that cpsrvd uses — an undefined-function fatal on each call. The header is
  now read from `$_SERVER` first (`HTTP_AUTHORIZATION`, then
  `REDIRECT_HTTP_AUTHORIZATION`), with `getallheaders()` used only where it
  exists. CGI also drops the Authorization header outright on many servers, which
  this covers too.
- **The WHM plugin asked for a username and password.** Arriving through WHM the
  request is already authenticated as root, and cpsrvd sets `REMOTE_USER`. That
  is now accepted, so no sign-in form appears inside WHM — as the wiki always
  said it would not.
- **`api.cgi` could emit its own shebang into the response body.** The CGI SAPI
  does not reliably strip a `#!` line, and when it does not, the body begins with
  the interpreter path followed by JSON — unparseable, and surfacing as the same
  generic "Server error". The endpoint is now a `/bin/sh` wrapper that hands
  php-cgi the target via `SCRIPT_FILENAME`, so the file parsed as PHP has no
  shebang, and status codes (401, 402) still come through.
- The installer's API self-test now requires the body to *begin* with `{` rather
  than merely contain a brace, since the failure it guards against is stray bytes
  in front of otherwise valid JSON.

## [3.19.0] — 2026-08-26

Minor, not patch: this changes how the plugin is served on cPanel.

### Fixed
- **The dashboard loaded but nothing in it worked on cPanel.** Every API call
  returned `501 Not supported`, so each panel independently rendered "Server
  error" or stayed blank. The plugin CGI redirected to an Apache alias, and
  Apache only executes PHP in an aliased directory when a loaded module claims
  the handler — on EA4 that may be mod_php, mod_lsapi, PHP-FPM or suPHP. The
  installer guessed the handler from the CLI PHP binary, which is not
  necessarily an EasyApache build.
- **The API ran as the web user.** Even where the handler resolved, Apache would
  have executed it as `nobody`, which cannot run nft/iptables, quarantine a file
  or read `/proc` — the things this product exists to do.
- **A failed dashboard load left "Protected" on screen.** The markup ships that
  state pre-rendered and the failure path returned silently, so a server whose
  API answered 501 to every request displayed a green tick and a clean bill of
  health. It now shows "Status unknown / API unreachable" and blanks the tiles.
- Errors were both hidden and unlogged (`error_reporting(0)`), so a failure could
  only ever appear as "Server error" with no trace on the server. Errors are now
  logged to `logs/php-error.log`, never displayed, and a shutdown handler
  guarantees a JSON envelope even on a fatal.
- Route parsing searched for a literal `api` path segment and mis-parsed under
  any path without one.

### Changed
- On cPanel the UI and API are now served by **cpsrvd** from the WHM CGI
  directory, as CSF and other established WHM plugins do. cpsrvd runs them as
  root, is always present, and puts the UI and API on one origin. The Apache
  alias remains for standalone Linux, where it is the right mechanism.
- Routing travels in `?r=module/action`, which needs neither mod_rewrite nor
  PATH_INFO and therefore behaves identically under cpsrvd, Apache and the
  standalone router.
- The API client discovers its endpoint by probing candidates and caching the
  first that returns JSON, instead of assuming one relative path.

### Added
- The installer now **invokes the API and requires JSON back** before reporting
  success. The previous installer declared success without ever calling it.
- `make-release.sh` runs `php -l` over `backend/` and refuses to build on a parse
  error.

### Documentation
- The wiki claimed PHP 7.4+. The code uses `match()` and `str_contains()`, both
  PHP 8.0+, so it could never have run on 7.4. Corrected to 8.0+.

## [3.18.2] — 2026-08-11

### Fixed
- Release notes published to the CDN are now the notes for that one version.
  Every `v<version>/CHANGELOG.md` was a verbatim copy of this whole file, so a
  user opening the notes for the release they just installed got the entire
  project history instead of what changed. `scripts/extract-notes.sh` pulls the
  single section; `make-release.sh` writes it to `dist/notes-<version>.md` and
  into the version folder.
- `cdn-sync.sh` no longer falls back to the repo-root `CHANGELOG.md` when the
  per-version notes are missing — that fallback was what produced the full-history
  copies in the first place. It now reports missing notes and publishes none.
- The `notes` URL in `latest.json` points at the version's own notes rather than
  the full changelog on GitHub.

`CHANGELOG.md` in the repository remains the complete history; only what ships
per release changed.

## [3.18.1] — 2026-08-08

### Added
- `scripts/check-version-bump.sh` — compares the bump in `VERSION` against the
  commit subjects since the last tag and fails the release when they disagree.
  `publish.sh` runs it in strict mode.

### Note
- The versioning convention was already stated at the top of this file and was
  still not followed. 3.14.0, 3.16.0 and 3.17.0 all bumped the minor for work
  that was a fix or UI on an already-shipped feature — 3.16.0's own commit
  subject begins `fix:`. A rule that lives only in a document gets ignored, so
  it is now enforced by the release script. Verified by replaying 3.16.0
  through the checker, which correctly rejects it.
- This release is itself a patch: tooling and docs, no new product capability.

## [3.18.0] — 2026-08-08

### Added
- **3-day trial from install.** A fresh installation runs with full protection
  for three days, so the product is usable immediately and licensing can be
  completed afterwards. The dashboard shows a banner with the days remaining —
  protection stopping one day with no warning would look like a fault rather
  than an expiry.
- The installer stamps the trial start at install time, not first login. A
  server set up and left alone would otherwise still show three full days
  whenever someone eventually opened the dashboard.

### Trial cannot be reset
- It applies **only to an install that has never had a key entered**. Storing a
  key — even one that is rejected — sets `license_ever_entered` permanently, so
  a customer whose licence expires cannot clear it and be handed another free
  period, repeatedly.
- The install timestamp is written to both the database and
  `/var/lib/sentinel-gate/installed-at`, and the **earliest** of the two is
  used. Either alone would be trivial to reset; the marker is outside the
  install directory so an update, which rsyncs it with `--delete`, cannot clear
  it, and a missing copy is restored from the other rather than starting fresh.
- Verified across seven scenarios including "expired key cleared on day 1",
  which correctly grants nothing.

## [3.17.0] — 2026-08-08

### Changed
- **Installing is open to everyone; the product asks to be licensed in the UI.**
  Enforcement is unchanged — nothing runs unlicensed — but the unlicensed state
  is now a designed step instead of a failure state.
- **New activation screen.** Shown on first sign-in in place of the dashboard,
  with the key field, what a licence includes, and a re-check link. Previously
  the 402 surfaced as a red error toast plus a jump into Settings, which made a
  working install look broken.
- The gate runs **before** the dashboard loads, not after. Letting the pages
  load first meant every panel fired a request that was refused and rendered
  empty behind the message.
- Each verdict gets its own wording. "Enter your key" is wrong advice for a key
  that exists but has expired, so Expired, Suspended, Invalid and Unknown each
  say what actually applies.
- A licence check that cannot complete no longer blocks the dashboard. The API
  still refuses every gated route, so nothing is exposed — but a paying customer
  is not locked out of their own interface by a network blip.
- The installer now ends by telling the operator to activate. Without it they
  open the dashboard, find everything refused, and reasonably conclude the
  install failed.

## [3.16.0] — 2026-08-08

### Fixed
- **ClamAV was installed and then never used on cPanel servers.** `runClamScan`
  tested the hardcoded `CLAMSCAN_BIN` (`/usr/bin/clamscan`), but cPanel ships
  ClamAV at `/usr/local/cpanel/3rdparty/bin/clamscan`. The installer detects the
  real path and stores it in `clamscan_path` — which nothing read. Every scan on
  those servers silently fell back to the pattern engine while ClamAV sat
  installed and idle. The scanner now resolves the stored path, then the
  constant, then the known locations.
- **Scans no longer run against an empty signature database.** A freshly
  installed ClamAV has no signatures until `freshclam` completes, and clamscan
  errors on every file until then. The scanner now checks for a signature
  database and uses the pattern engine — which needs none — when it is absent.
- **Signature download on Debian/Ubuntu.** The `clamav-freshclam` daemon starts
  automatically on install and locks the database directory, so the installer's
  manual `freshclam` run failed with a lock error. That surfaced only as a vague
  "signature update failed" and left the scanner with no signatures at all. The
  daemon is now stopped for the initial fetch and handed the job afterwards.

### Changed
- The initial signature download is bounded (15 min) so a slow or blocked mirror
  cannot hang the installer indefinitely.
- The installer **verifies** the signature database exists rather than assuming
  the download worked, and says plainly when it does not — reporting the scanner
  as ready when it cannot match anything is worse than admitting the gap.
- `clamav-freshclam` is enabled so signatures stay current between the
  scheduler's weekly update.
- When ClamAV is absent entirely the installer now states that scanning
  continues via the built-in pattern engine, which needs no signature database —
  ClamAV broadens coverage rather than being required.

## [3.15.0] — 2026-08-08

### Added
- **WAF engine provisioning** (`backend/lib/WAFInstaller.php`). Sentinel Gate
  installs and configures ModSecurity and the OWASP Core Rule Set itself,
  closing the last wrapper-without-an-engine gap. Detects the platform
  (EA4/cPanel, RHEL httpd, Debian) and installs the right package.
- WAF page shows engine status and offers a one-click install with a
  step-by-step log, then a mode selector once it is running.
- `GET waf/engine-status`, `POST waf/engine-install`, `POST waf/engine-mode`.

### Safety decisions
- A fresh install runs in **DetectionOnly** — attacks are logged, not blocked.
  A WAF that rejects legitimate traffic is worse than none, because the operator
  hears about it from customers. Switching to blocking is deliberate and
  confirmed.
- **Apache config is validated before any reload.** An invalid include would
  otherwise take the web server down on restart, and with it every hosted site.
  If validation fails the include is removed and nothing is reloaded.
- `/sentinel-gate` is exempted from the rules, so a false positive cannot lock
  the operator out of the page needed to turn the WAF off.
- The install button only appears when a supported package manager exists — a
  button that always fails is worse than no button.
- The uninstaller removes the Apache include; left behind it would reference a
  deleted config and Apache would fail its next restart.

## [3.14.0] — 2026-08-08

### Added
- **Blocklist matrix UI** on IP Reputation. Shows all 25 services with the
  server's own IP prefilled, listed entries sorted to the top and highlighted,
  each with its reason and a delisting link. `refused` is shown distinctly from
  `clean`, since a refused query is an unknown result rather than a pass.
- **Built-in rootkit scan UI** on Rootkit Scan — a second button that runs the
  native engine, with findings sorted by severity and each showing why it
  matters.

### Fixed
- **XSS in the new tables.** They interpolated values into `innerHTML` through
  an `esc()` helper that did not exist anywhere in the codebase, so the calls
  would have thrown. Escaping is not optional here: blocklist reasons derive
  from DNS answers and rootkit findings embed filesystem paths, so a file named
  `<img onerror=…>` would have executed script in the admin's browser — from
  inside the tool meant to detect that attacker. `esc()` is now defined and
  verified against several payloads.

### Known gaps
- **WAF has no engine of its own.** It reads ModSecurity's configuration and
  audit log; with ModSecurity absent it reports status and nothing else. Unlike
  the firewall, rootkit and blocklist modules, no built-in replacement is
  provided — real request filtering has to sit in the request path (an Apache
  module or a PHP prepend), which is a different architecture rather than an
  addition to this class. Documented rather than silently left looking complete.

## [3.13.0] — 2026-08-08

### Added
- **Built-in rootkit engine** (`backend/lib/RootkitEngine.php`). Detection now
  works on a bare server. The previous scanner wrapped rkhunter/chkrootkit and
  returned "rkhunter is not installed" when neither was present — inert on
  exactly the machines most likely to need it. rkhunter is still layered on top
  when available for its curated signature database; this is the floor, not a
  replacement.

  Checks are mostly **behavioural rather than signature-based**, because
  signature lists age badly. A rootkit can rename its files; it cannot hide a
  process or preload a library without ceasing to be a rootkit:
  - `/etc/ld.so.preload` and global `LD_PRELOAD` — the standard userland hook
  - **Hidden processes**: `/proc` compared against `ps`. A PID visible in one and
    not the other means the userland tool is lying, which catches a rootkit whose
    files are entirely unknown to us
  - **Package integrity**: `rpm -Vf` / `dpkg --verify` on core binaries — the
    strongest check available, comparing against the distribution's own hashes
    rather than any list we ship
  - Orphaned kernel modules, unexpected SUID binaries, hidden files in system
    directories, UID 0 accounts, empty passwords, promiscuous interfaces,
    cron droppers (`curl|sh`), and sshd misconfiguration
  - Every finding carries a severity **and an explanation** of why it is
    suspicious, since several checks have legitimate causes
- `POST rootkit/scan-builtin`

- **Full blocklist matrix** (`backend/lib/BlocklistRegistry.php`). IP reputation
  now checks **25 DNSBL/RBL services** and reports each one separately, instead
  of four collapsed into a single score. Delisting requires knowing *which*
  service lists you, which a single number cannot tell an operator — each result
  carries the return code, the decoded reason, and the delisting URL.
  - Lists are **weighted by category**: an exploit/botnet listing scores far
    higher than a policy listing such as a dynamic-IP range, which is normal for
    residential space and not evidence of abuse. A flat count would rank those
    equally.
  - **Refusal answers are not treated as listings.** Several zones (Spamhaus in
    particular) return `127.255.255.x` to public resolvers meaning "query
    refused". Counting that as a hit would report every address on the internet
    as blacklisted. Reported as `refused` — result unknown, explicitly not clean.
  - `iprep/server-ips` detects the host's own public addresses, which is what an
    operator most wants checked.
- `GET iprep/blocklists?ip=…` and `GET iprep/server-ips`

## [3.12.0] — 2026-08-08

### Added
- **Built-in firewall engine** (`backend/lib/FirewallEngine.php`). Sentinel Gate
  now manages the packet filter itself — no separate firewall has to be
  downloaded, installed or learned first.
  - Backends, in precedence order: **CSF** (respected if already installed),
    **firewalld**, **nftables**, **iptables**. Order matters: detecting iptables
    first would be wrong on every modern RHEL host, where iptables exists but
    firewalld owns the ruleset and would flush our rules on its next reload.
  - All rules live in a dedicated namespace — `table inet sentinel_gate` or the
    `SENTINEL_GATE` chain — so nothing belonging to another tool or the operator
    is ever touched, and the uninstaller can remove exactly what we added.
  - nftables uses named sets, so matching stays O(1) no matter how many
    addresses are blocked. One rule per IP degrades badly past a few thousand.
  - `flags interval` sets accept CIDR, so a whole offending range can be blocked.
- **Automatic firewall provisioning.** If no packet filter exists at all, the
  installer installs nftables rather than leaving the firewall UI inert.
- `GET firewall/engine` and `POST firewall/engine-init`.

### Fixed
- **Blocked IPs no longer disappear on reboot.** nftables and iptables keep
  rules in kernel memory only, and nothing was persisting them — so after a
  restart every block was gone while the database still listed them as active.
  The product was reporting protection it was not providing. Rules are now saved
  to `/etc/sentinel-gate/` and re-applied by a `sentinel-gate-firewall` boot
  unit ordered before the network comes up.
- **No longer writes loose rules into INPUT.** The previous fallback ran
  `iptables -I INPUT -s <ip> -j DROP`, which is indistinguishable from anyone
  else's rules, cannot be cleanly removed, and is silently erased by firewalld.
- `latest.json` had drifted to 3.9.1 while `VERSION` said 3.11.0, so the update
  channel was advertising an old build. Realigned.

### Note on provenance
- The engine is a **clean-room implementation**, deliberately not derived from
  CSF or CPGuard. CSF was discontinued on 2025-08-31 and released as-is under
  **GPLv3**; code derived from it would make Sentinel Gate a derivative work and
  oblige us to publish its source under GPLv3, which is incompatible with
  licensing it commercially. CPGuard is proprietary. Behaviour and features are
  not copyrightable — only code is — so the same capabilities are implemented
  from first principles against the kernel's own interfaces.

## [3.11.0] — 2026-08-08

### Added
- **One-click update from the dashboard.** A pulsing amber button appears top
  right when a new version is published. Clicking it runs the update behind a
  progress overlay; on success the dashboard reloads, on failure the previous
  version is restored automatically. Settings, database and quarantine are
  preserved either way.
- **Automatic rollback in `update.sh`.** It previously backed up user data only
  and, on failure, printed manual restore instructions — a half-applied overlay
  left a mixed-version install with no way back. It now snapshots the current
  code before the overlay begins, arms an ERR trap, and on any failure restores
  code then data (data last, so settings always win) and reports `rolled_back`.
- Progress is published to `/var/lib/sentinel-gate/update-state.json` —
  deliberately outside the install directory, which the updater rsyncs with
  `--delete` mid-run.
- `POST update/run` starts the updater **detached** via `setsid nohup`; a
  synchronous run would be killed partway through, because the update replaces
  the very PHP serving the request. `GET update/progress` reports state, marks a
  run that stops writing for 15 minutes as failed rather than spinning forever,
  and refuses to start a second run over a live one.
- The poller tolerates the API being unavailable for ~80 seconds. Mid-update the
  backend is being overwritten, so failed polls are expected rather than errors.
- The update button honours `prefers-reduced-motion`.

### Fixed
- Asset cache-busting reinstated (`app.css?v=<version>`, stamped by
  `make-release.sh`). It was reverted with the logo work in 3.10.4, and for this
  feature it is not cosmetic: a cached `app.js` has no `startUpdate()`, so the
  update button would silently do nothing after an upgrade.

## [3.10.4] — 2026-08-08

### Reverted
- **All logo work from 3.10.0–3.10.3 is reverted.** `frontend/css/app.css` is
  byte-identical to 3.9.1 and `frontend/index.html` differs only by the version
  string. Restored:
  - The inline SVG shield mark plus HTML wordmark in the topbar
  - The violet palette (#7f5af0 primary, #0d0d10 background)
  Removed: the image-based lockup, the white brand plate, the crop rules,
  `scripts/prep-logo.py`, and the generated logo assets.

### Note
- Asset cache-busting (`app.css?v=<version>`) was introduced during the logo work
  and is reverted with it, so the stylesheet is served from a plain URL again.
  That is an independent fix worth reinstating on its own — without it a browser
  keeps serving a cached stylesheet after an update, which is exactly why this
  revert appeared not to work until the cache was bypassed.

## [3.10.3] — 2026-08-08

### Added
- `scripts/prep-logo.py` — prepares supplied artwork for the dark UI. It reports
  what the file actually is (transparency, content box) and writes three
  variants: a trimmed transparent lockup with a light wordmark for the dark UI,
  one with original colours for light surfaces, and a 256x256 shield icon.

  Two problems it solves, both hit repeatedly by hand:
  - An untrimmed export is mostly empty margin, so a `contain` fit sizes the
    MARGINS to the box and the logo renders at roughly a third of the space.
  - A wordmark drawn dark for white backgrounds is dark-on-dark once placed on
    the topbar. Only near-neutral dark pixels are recoloured, so the shield's
    blues survive — a blanket invert would destroy the artwork. Measured on a
    representative asset: 116,476 dark pixels lightened, 98,923 blue retained.

### Changed
- The brand panel is transparent again; the white plate added in 3.10.2 is gone.
  It only existed to keep a dark wordmark readable, and preprocessing removes
  that need.

## [3.10.2] — 2026-08-08

### Changed
- **The topbar brand column is now a single logo space.** It previously held a
  cropped icon plus separate HTML text, which read as two elements rather than
  one brand. It is now one image filling the panel, with no text beside it — the
  supplied lockup already contains the wordmark.
- The panel has a light background. The lockup is dark-navy artwork on white, so
  knocking the white out would leave the wordmark dark-on-dark and effectively
  invisible. Swapping in a transparent asset with light text reduces this to
  `background: transparent`.
- Sizing uses `cover`, not `contain`. The artwork occupies a ~3.2:1 band across
  the middle of a 3:2 frame, so `contain` fitted the empty margins and left the
  logo at 35% of the panel width; `cover` crops the blank top and bottom instead
  and fills 90%. The crop only removes whitespace, never the wordmark.

## [3.10.1] — 2026-08-08

### Changed
- Logo artwork switched to the shield/server/firewall mark. It carries no
  wordmark, so the product name is now always rendered as text on the login
  screen rather than only as an error fallback — otherwise the login would show
  a picture and no product name. The topbar crop was retuned for the new
  composition (the mark occupies roughly the left half of a 3:2 frame).

### Fixed
- **Frontend assets are now cache-busted with the version.** A browser holding a
  cached `app.css` rendered the unstyled logo at its natural 1536px, covering the
  entire page. On a customer server the same staleness would silently pair new
  markup with old styles after an update. `index.html` references
  `app.css?v=<version>`, and `make-release.sh` re-stamps it on every build so it
  cannot drift.
- Both `<img>` tags carry intrinsic `width`/`height`. If the stylesheet is
  cached, delayed or missing, the image is still bounded instead of rendering at
  full size, and the box is reserved so the topbar does not reflow while loading.

## [3.10.0] — 2026-08-08

### Changed
- **New logo, and the UI palette now follows it.** The interface was violet
  (#7f5af0) from the 3.4.0 redesign while the new logo is blue; a blue mark on a
  violet interface reads as inconsistent, most obviously in the topbar where the
  two sit side by side. The logo is the fixed brand asset, so the UI moved:
  primary is now #1e6fe8 sampled from the wordmark, with #4a9eff highlights, and
  backgrounds shifted from neutral charcoal to navy-tinted (#0a0d16) so the
  artwork sits in the surface rather than on top of it. Emerald is retained for
  success states — it matches the server LEDs in the logo.
- The topbar and login screen use the full horizontal lockup. The wordmark is
  part of the artwork, so the separate HTML "Sentinel Gate" text is gone —
  keeping both would render the name twice, which is the duplication fixed in
  3.9.1.
- The lockup is constrained by height, not width, so a wide horizontal asset
  cannot push the navigation out of the topbar.
- If the logo file is missing the markup falls back to styled text, rather than
  leaving a broken-image box in the header.

## [3.9.1] — 2026-08-08

### Fixed
- **The Sentinel Gate brand appeared twice.** The topbar brand already occupies
  the sidebar-width column, and a second identical lockup was added directly
  below it in the sidebar — so the logo and name rendered twice, stacked. The
  sidebar copy is removed, along with its now-dead CSS.
- **Removed the "cPANEL" pill from the top right.** The install mode is already
  shown in the sidebar footer; repeating it in the header added nothing.
- **The brand collided with the navigation below 900px.** `--sidebar-w` drops to
  `0` at that breakpoint so the sidebar can slide away, which also collapsed
  `.topbar-brand` to its padding — the name then wrapped to two lines and
  overlapped the first nav item. The brand lives in the topbar, which is always
  visible, so it now keeps a 200px floor independent of the sidebar, and the
  name and tagline no longer wrap. Verified at 735px and 1280px.

## [3.9.0] — 2026-08-08

### Added
- **User-configurable schedules.** `scan_schedule` existed as a setting and the
  UI already had the dropdown, but nothing consumed it — the crontab was
  hardcoded, so changing it did nothing. `backend/cron/scheduler.php` now runs
  every 15 minutes and decides what is due from the settings, which are the
  single source of truth.
- **Scheduled IP reputation refresh** (default daily, configurable hourly /
  daily / weekly / off). Previously reputation was only ever checked on demand.
  Each run re-checks addresses seen attacking the server in the last 7 days,
  capped at 200, so the work does not grow without bound.
- Settings → Scanner now exposes scan schedule, run time, day, and scan type;
  Virus Definitions exposes update frequency, day, last-updated and an "Update
  now" button; IP Reputation exposes refresh frequency with last-run and count.
- Timing fields are shown only when the chosen schedule uses them, so nobody
  sets a "day of week" on a daily schedule and wonders why it is ignored.

### Changed
- The installer writes one cron line (the dispatcher) instead of four fixed
  jobs. Rewriting `/etc/cron.d` whenever a dropdown changes would need root at
  runtime, race with the file being read, and drift from the UI if any single
  write failed.
- Scheduling is elapsed-time based, not wall-clock match: a task that misses its
  window because of a reboot or a slow tick runs late rather than being skipped
  until the next day. Verified with 13 cases including missed windows and that
  40 consecutive ticks after a completed daily run produce zero re-fires.

### Fixed
- The License panel still stated that protection continues without a license.
  That stopped being true in 3.8.1, when every feature became licensed.

### Note
- Weekly virus-definition updates already existed (`0 1 * * 0`) and continue,
  now driven by the setting rather than the crontab.

## [3.8.3] — 2026-08-08

### Fixed
- **The reported server IP differed between web and CLI contexts**, which would
  have broken one-license-per-IP enforcement. `$_SERVER['SERVER_ADDR']` only
  exists during a web request, so the dashboard reported the address Apache bound
  to while cron and the CLI reported the DNS answer. On multi-homed, NAT'd or
  proxied hosts those differ, and WHMCS would see one license checking in from
  two addresses — which reads as a conflict and can invalidate a paying customer.
  Resolution is now deterministic in every context and pinned on first use, so a
  transient DNS change cannot silently re-identify the server.

### Added
- `sentinel license identity` and an `identity` block on `license status`,
  showing the exact domain/IP/dir sent to WHMCS. A one-license-per-server
  rejection is almost always explained by these values, and previously there was
  no way to see them.
- An `Invalid` verdict now explains that the license may already be active on
  another server and points at reissue. WHMCS returns `Invalid` both for an
  unknown key and for one bound elsewhere; the customer cannot tell those apart,
  and the second becomes the common support case once conflicts are enforced.

## [3.8.2] — 2026-08-08

### Fixed
- **The local-key cache never worked.** The client read `localkey` from the
  WHMCS response, but the addon does not send one — the client is required to
  build it from the reply. Nothing was ever cached, so every page load, cron run
  and CLI call would have made a fresh remote check, hammering the licensing
  server and failing closed the moment it was briefly unreachable.
- **`decodeLocalKey()` used the wrong layout.** It read 8 bytes off the front as
  a date; in the real format the first 32 bytes after `strrev` are
  `md5(checkdate + secret)`, and `checkdate` lives *inside* the serialised
  payload, so it can only be verified after unserialising. Any key that had been
  written would have failed to validate.
- Both are now implemented to the addon's actual format and proven by a
  round-trip test: build → decode recovers `Active`, and wrong secret, flipped
  byte, truncation, host copy and a key forged without the secret are all
  rejected.

### Changed
- `SG_WHMCS_URL` defaults to the real licensing server. Verified live: a POST to
  `/modules/servers/licensing/verify.php` returns `<status>Invalid</status>` for
  an unknown key, matching the parser.
- The local-key salt is read from `SG_LICENSE_SECRET` in `mode.php`, written by
  the installer, rather than being a constant in a public repository.
- The local key is bound to the issuing hostname and IP at build time, so a key
  lifted from one server is rejected on another.

## [3.8.1] — 2026-08-08

### Changed
- **Every feature now requires a valid license.** 3.8.0 gated only the
  management UI; scanning, firewall, WAF, IP reputation and real-time monitoring
  kept running unlicensed, which gave the product away. Enforcement now covers
  every path that can do work:
  - **Web API** — all modules. Only `auth` and `license` stay reachable, because
    without them an unlicensed server could never be given a key and would be
    unrecoverable.
  - **Cron** — `backend/cron/scan.php` exits unless licensed. Scheduled scans
    never touch the API, so without this an unlicensed server kept scanning
    hourly forever.
  - **Monitor daemon** — checked at startup *and* re-checked periodically. A
    startup-only check would let a license that lapses keep a long-running
    daemon alive indefinitely.
  - **CLI** — `scan`, `update-sigs`, `reputation` and firewall write operations.
    `firewall list` stays open so an operator can still inspect state.
- The daemon is Python and cannot validate a signed local key, so PHP publishes
  its decision to the settings table and the daemon reads it. The flag carries a
  timestamp and is rejected once older than 3 days: otherwise a customer could
  license once, remove the cron that refreshes it, and run indefinitely on a
  permission that is never re-verified.
- The grace window is retained and is the only softness: a license that verified
  successfully keeps working for 10 days if the licensing server later becomes
  unreachable. It cannot be reached without having been licensed, since it
  requires a local key already signed for that hostname. It exists so an outage
  at the licensing server does not disable protection across every paying
  customer at the same moment.

## [3.8.0] — 2026-08-08

### Added
- **Licensing (WHMCS Licensing Addon).** `backend/lib/License.php` verifies the
  license against the WHMCS licensing server and caches the returned signed local
  key, so the server is contacted roughly every 15 days rather than on every page
  load. Local keys are validated through both md5 layers and bound to the issuing
  hostname, so a key cannot be copied to another server. The `md5hash` echo of our
  `check_token` is verified with `hash_equals` to reject replayed responses.
- `sentinel license status | activate <key> | refresh` CLI subcommands. `activate`
  and `refresh` exit non-zero on a rejected key so scripted installs can branch.
- `GET license/status`, `POST license/activate`, `POST license/refresh` API routes.
- **Settings → License** panel: status badge, expiry, last-checked time, key entry
  and a manual re-check.

### Behaviour
- **Protection never stops for licensing reasons.** Scanning, firewall
  enforcement, the real-time monitor and quarantine run regardless of license
  state — they do not pass through the API and are not gated. Only management
  endpoints are. An unreachable license server is a warning for a 10-day grace
  period, not a failure; only an explicit Invalid/Expired/Suspended verdict locks
  the UI. A licensing fault must never turn into a fleet-wide security incident.
- `auth`, `license` and `system` routes stay reachable when unlicensed, so an
  operator can always sign in and enter a key rather than being locked out.
- Gated calls return `402` with `needs_license`; the UI intercepts this centrally
  and opens the License panel instead of showing a generic error.

## [3.7.1] — 2026-08-07

### Fixed
- **Unattended standalone installs hung forever.** When the installer ran piped
  (`curl … | bash`) in standalone mode it still prompted for an admin password.
  `read` hit EOF on the pipe, `ADMIN_PASS` stayed empty, and the minimum-length
  loop spun indefinitely. The installer now never prompts on a non-TTY: supply a
  password via `--admin-pass` / `SG_ADMIN_PASS`, or one is generated and printed
  in the completion summary.
- **Piped installs picked the wrong mode on non-cPanel servers.** A
  non-interactive install with no prior config defaulted to `cpanel`
  unconditionally, so plain Linux servers ran the whole WHM registration path
  against nothing and ended up with no working dashboard. Mode is now probed
  from `/usr/local/cpanel` and falls back to `standalone`.

### Added
- **Self-hosted install channel.** `get.sh` and `update.sh` now resolve releases
  from `https://defender.example-prod.net/sentinel-gate/code` first and fall back to
  the GitHub raw mirror automatically. This keeps installs and updates working on
  servers whose firewall blocks github.com. The `sha256` in `latest.json` is
  verified no matter which channel served the file, so fallback is safe.
- `--admin-user` / `--admin-pass` installer flags (and `SG_ADMIN_USER` /
  `SG_ADMIN_PASS` env equivalents — preferred, since flags are visible in `ps`).
- `scripts/upload-cdn.sh` publishes a release to the CDN and then verifies the
  live manifest version and zip checksum before reporting success.

## [3.7.0] — 2026-07-23

### Added
- **`sentinel` command-line interface.** New `/usr/bin/sentinel` wrapper backed by
  `backend/cli/sentinel.php`, reusing the same config and library classes as the
  web app. Subcommands: `version`, `status`, `scan [path] [--full|--quick]`,
  `firewall list|block|unblock|allow`, `reputation <ip>`, `update-sigs`. Add
  `--json` to any command for machine-readable output. (Parity with CPGuard's `cpgcli`.)
- **OS dependency bootstrap in the installer.** On a bare server the installer now
  best-effort installs missing runtime dependencies via apt/dnf/yum
  (`sqlite3`, `python3`, `ipset`, `inotify-tools`, ClamAV, and — on non-cPanel
  hosts only — PHP + sqlite PDO). Non-fatal; skip with `--no-deps`. PHP is never
  auto-installed on cPanel servers, which manage their own PHP.

### Notes
- The CLI is installed in the always-run section, so existing installs pick it up
  automatically on their next update via `--register-only`.

## [3.6.0] — 2026-07-23

### Added
- **CSF / LFD firewall integration.** The installer now registers persistent CSF
  includes (`csf.allow`, `csf.ignore`) and exempts Sentinel Gate's long-running
  root daemons from LFD process tracking via `csf.pignore`, then reloads CSF.
- **ModSecurity Apache hook.** The installer injects an `Include` into
  `modsec2.user.conf` pointing at the WAF module's custom rules file, so WAF rules
  load inline in Apache instead of staying app-level only.
- **WHM plugin icon.** A 48×48 icon generated from the brand logo is installed to
  `addon_plugins/` and referenced by the WHM AppConfig entry.

### Fixed
- **Real-time monitor watch limit.** The installer now raises
  `fs.inotify.max_user_watches` (to 1048576) via `/etc/sysctl.d/`. Previously the
  monitor could silently stop receiving events on busy servers once the low
  default limit was exhausted.
- **SELinux cron execution.** On SELinux-enforcing hosts the installer applies the
  `system_cron_spool_t` context to `/etc/cron.d/sentinel-gate` so scheduled scans
  actually run.

### Uninstaller
- All new artifacts (sysctl file, CSF includes, ModSecurity include, plugin icon,
  CLI wrapper, config dir) are removed symmetrically on uninstall.
