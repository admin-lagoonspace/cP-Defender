# ServerScrub 4.40.4

[4.40.4] - 2026-12-15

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

---

Full history: https://github.com/admin-lagoonspace/cP-Defender/blob/main/CHANGELOG.md
