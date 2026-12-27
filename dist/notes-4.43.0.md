# ServerScrub 4.43.0

[4.43.0] - 2026-12-26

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

---

Full history: https://github.com/admin-lagoonspace/cP-Defender/blob/main/CHANGELOG.md
