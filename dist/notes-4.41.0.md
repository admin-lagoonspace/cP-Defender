# ServerScrub 4.41.0

[4.41.0] - 2026-12-16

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

---

Full history: https://github.com/admin-lagoonspace/cP-Defender/blob/main/CHANGELOG.md
