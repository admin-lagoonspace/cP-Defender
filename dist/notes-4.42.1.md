# ServerScrub 4.42.1

[4.42.1] - 2026-12-21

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

---

Full history: https://github.com/admin-lagoonspace/cP-Defender/blob/main/CHANGELOG.md
